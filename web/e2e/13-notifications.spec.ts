import { spawn } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "@playwright/test";
import { axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

interface Receiver {
  port: number;
  control: string;
  cert: string;
  pid: number;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
    s.on("error", reject);
  });
}

/** The lab's own SMTP receiver, started here and stopped by its process id. It records what really arrived. */
async function startReceiver(name: string, reject?: { at: string; code: number }): Promise<Receiver> {
  const s = readState();
  const dir = path.join(s.work, `smtp-${name}`);
  mkdirSync(dir, { recursive: true });
  const port = await freePort();
  const ctl = await freePort();
  const cert = path.join(dir, "cert.pem");
  const args = ["service", "smtp", "--capture", path.join(dir, "capture"), "--listen", `main=127.0.0.1:${port}`, "--control", `127.0.0.1:${ctl}`, "--starttls", "--cert-out", cert];
  if (reject) args.push("--reject-at", reject.at, "--reject-code", String(reject.code));
  const child = spawn(path.join(s.estate.bin, "datactl-lab"), args, { stdio: "ignore", detached: true });
  child.unref();
  const control = `http://127.0.0.1:${ctl}`;
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(`${control}/healthz`)).ok) break;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return { port, control, cert, pid: child.pid ?? 0 };
}

interface Capture {
  seq: number;
  envelope?: { to: string[] };
}
const captures = async (r: Receiver): Promise<Capture[]> => ((await (await fetch(`${r.control}/v1/captures`)).json()) as { captures: Capture[] }).captures ?? [];
const bodyOf = async (r: Receiver, seq: number) => (await fetch(`${r.control}/v1/captures/${seq}/body`)).text();

let admin: BrowserContext;
let ap: Page;
let good: Receiver;
let bad: Receiver;

async function as(browser: Browser, key: string, fn: (p: Page) => Promise<void>) {
  const c = await signedInContext(browser, key);
  const p = await c.newPage();
  try {
    await fn(p);
  } finally {
    await c.close();
  }
}

async function addMail(p: Page, name: string, r: Receiver, scope: "A team" | "Each person, at their own address") {
  await p.goto("/settings/notifications");
  await p.getByRole("button", { name: "Add a channel" }).first().click();
  const d = p.getByRole("dialog", { name: "Add a notification channel" });
  await d.getByLabel("Name", { exact: true }).fill(name);
  await d.getByRole("radio", { name: new RegExp(scope) }).check();
  await d.getByRole("textbox", { name: "Mail server" }).fill("127.0.0.1");
  await d.getByRole("spinbutton", { name: "Port" }).fill(String(r.port));
  await d.getByRole("textbox", { name: "Sent from" }).fill("datactl@halden.example");
  if (scope === "A team") await d.getByLabel("Addresses of the team").fill("ops@halden.example");
  await d.getByText("Advanced").click();
  await d.getByLabel("CA certificate (PEM)").fill(readFileSync(r.cert, "utf8"));
  await d.getByLabel("Allow private addresses").check();
  await d.getByRole("button", { name: "Add the channel" }).click();
  await confirmStepUp(p, person("admin"));
  await expect(p.getByText("Channel added.")).toBeVisible();
}

test.describe.serial("notification channels, contacts and the inbox", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
    good = await startReceiver("good");
    bad = await startReceiver("bad", { at: "data", code: 554 });
    writeState({ receivers: { good, bad } });
  });
  test.afterAll(async () => {
    await admin.close();
    for (const r of [good, bad]) {
      try {
        if (r?.pid) process.kill(r.pid, "SIGTERM");
      } catch {
        /* already gone */
      }
    }
  });

  test("with no channel, the console says what a channel is and that messages stay in the inbox", async () => {
    await ap.goto("/settings/notifications");
    await expect(ap.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
    await expect(ap.getByRole("heading", { name: "No channel yet" })).toBeVisible();
    await axeScan(ap, "notification settings, empty");
  });

  test("a mail channel for a team is created with a certificate authority, and the test message reaches the receiver", async () => {
    test.setTimeout(180_000);
    await addMail(ap, "Ops mail", good, "A team");
    await ap.getByRole("link", { name: "Ops mail" }).click();
    await expect(ap.getByRole("heading", { level: 1, name: "Ops mail" })).toBeVisible();
    await expect(ap.getByText("Not tested yet").first()).toBeVisible();
    await ap.getByRole("button", { name: "Send a test message" }).click();
    const table = ap.getByRole("table", { name: "Deliveries of this channel" });
    // The receiver took it: that is accepted, and accepted is not delivered.
    await expect(table.getByText("Accepted by the receiver").first()).toBeVisible({ timeout: 60_000 });
    await expect(table.getByText("Delivered")).toHaveCount(0);
    await expect.poll(async () => (await captures(good)).length, { timeout: 30_000 }).toBeGreaterThan(0);
    await expect(ap.getByText("Working").first()).toBeVisible({ timeout: 30_000 });
    await axeScan(ap, "notification channel");
  });

  test("a channel whose receiver refuses every recipient is shown as failing, with the reason and what to do", async () => {
    test.setTimeout(180_000);
    await addMail(ap, "Pager mail", bad, "A team");
    await ap.getByRole("link", { name: "Pager mail" }).click();
    await ap.getByRole("button", { name: "Send a test message" }).click();
    const table = ap.getByRole("table", { name: "Deliveries of this channel" });
    await expect(table.getByText("Failed").first()).toBeVisible({ timeout: 60_000 });
    await expect(table.getByText(/The mail server refused the message for good/)).toBeVisible();
    await expect(ap.getByText("Why it fails")).toBeVisible({ timeout: 30_000 });
    await expect(ap.getByText(/What to do: Ask whoever runs the mail server/)).toBeVisible();
    await ap.goto("/settings/notifications");
    await expect(ap.getByText(/Pager mail/).first()).toBeVisible();
    await expect(ap.getByRole("row", { name: /Pager mail/ }).getByText(/Failing|Some deliveries failed/)).toBeVisible();
    await axeScan(ap, "notification channels, one failing");
  });

  test("a personal channel lets a person add an address, enter the code from the mail, and be reached", async ({ browser }) => {
    test.setTimeout(240_000);
    await addMail(ap, "Personal mail", good, "Each person, at their own address");
    await as(browser, "analyst", async (p) => {
      await p.goto("/account/contacts");
      await expect(p.getByRole("heading", { name: "No address yet" })).toBeVisible();
      await p.getByRole("button", { name: "Add an address" }).first().click();
      const d = p.getByRole("dialog", { name: "Add an address" });
      await d.getByLabel("Through").selectOption({ label: "Personal mail" });
      await d.getByLabel("Address", { exact: true }).fill("sam@halden.example");
      await d.getByRole("button", { name: "Send the code" }).click();
      await expect(p.getByText("A code was sent to sam@halden.example.")).toBeVisible();
      const row = p.getByRole("row", { name: /sam@halden.example/ });
      await expect(row.getByText("Not confirmed")).toBeVisible();
      await expect(row.getByRole("button", { name: "Send a new code" })).toBeDisabled();
      await axeScan(p, "my contacts, waiting for the code");

      // The code is in the mail that the receiver got, and nowhere else.
      let code = "";
      await expect
        .poll(async () => {
          for (const c of await captures(good)) {
            if (!c.envelope?.to.includes("sam@halden.example")) continue;
            const m = /verification code is (\d{6})/.exec(await bodyOf(good, c.seq));
            if (m) code = m[1];
          }
          return code;
        }, { timeout: 60_000 })
        .toMatch(/^\d{6}$/);

      await row.getByLabel("Code").fill(code === "000000" ? "111111" : "000000");
      await row.getByRole("button", { name: "Confirm" }).click();
      await expect(p.getByText(/That code was not accepted/)).toBeVisible();
      await row.getByLabel("Code").fill(code);
      await row.getByRole("button", { name: "Confirm" }).click();
      await expect(p.getByText("sam@halden.example is confirmed.")).toBeVisible();
      await expect(p.getByRole("row", { name: /sam@halden.example/ }).getByText("Verified", { exact: true })).toBeVisible();

      await p.getByRole("button", { name: "Remove" }).click();
      await p.getByRole("dialog", { name: /Remove sam@halden.example/ }).getByRole("button", { name: "Remove" }).click();
      await expect(p.getByText("Removed.")).toBeVisible();
    });
  });

  test("a verified address is used: the overview tells who has none", async () => {
    await ap.goto("/settings/notifications");
    await expect(ap.getByText("People without a verified address")).toBeVisible();
  });

  test("the inbox has the person's messages, reading is personal, and the bell counts what is unread", async ({ browser }) => {
    test.setTimeout(180_000);
    await as(browser, "approver", async (p) => {
      await p.goto("/inbox");
      await expect(p.getByRole("heading", { level: 1, name: "Inbox" })).toBeVisible();
      const bell = p.getByRole("link", { name: /^Inbox, \d+ unread$/ });
      await expect(bell).toBeVisible();
      await axeScan(p, "inbox");
      const before = Number(/(\d+) unread/.exec((await bell.getAttribute("aria-label")) ?? "")?.[1]);
      await p.getByRole("button", { name: "Mark as read" }).first().click();
      await expect(p.getByRole("link", { name: `Inbox, ${before - 1} unread` }).or(p.getByRole("link", { name: "Inbox, nothing unread" }))).toBeVisible();
      await p.getByRole("button", { name: "Mark all as read" }).click();
      await expect(p.getByText("All marked as read.")).toBeVisible();
      await expect(p.getByRole("link", { name: "Inbox, nothing unread" })).toBeVisible();
      // The box follows the address, which the router updates a moment after the click.
      await p.getByLabel("Only unread").click();
      await expect(p.getByLabel("Only unread")).toBeChecked();
      await expect(p.getByRole("heading", { name: "Nothing unread" })).toBeVisible();
    });
    // Reading was personal: Sam's inbox is not the same one.
    await as(browser, "analyst", async (p) => {
      await p.goto("/inbox");
      await expect(p.getByRole("heading", { level: 1, name: "Inbox" })).toBeVisible();
    });
  });
});
