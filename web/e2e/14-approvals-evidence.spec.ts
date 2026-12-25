import { spawnSync } from "node:child_process";
import { copyFileSync, createReadStream, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "@playwright/test";
import { addRole, api, axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

let admin: BrowserContext;
let ap: Page;

async function as(browser: Browser, key: string, fn: (p: Page) => Promise<void>) {
  const c = await signedInContext(browser, key);
  const p = await c.newPage();
  try {
    await fn(p);
  } finally {
    await c.close();
  }
}

const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
const sha256 = (file: string) =>
  new Promise<string>((resolve, reject) => {
    const h = createHash("sha256");
    createReadStream(file).on("data", (d) => h.update(d)).on("end", () => resolve(h.digest("hex"))).on("error", reject);
  });

test.describe.serial("an intended access is approved by a second person", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("a person asks that an access is intended, with a reason and an end date", async ({ browser }) => {
    test.setTimeout(180_000);
    await ap.goto("/");
    const obj = (await api(ap, "GET", "/api/v1/objects?q=payroll&kind=table")).json.items[0].id;
    const readers = (await api(ap, "GET", `/api/v1/objects/${obj}/access?action=read&limit=100`)).json as unknown as { items: { principal: { id: string; name: string; kind: string }; state: string }[] };
    const who = readers.items.find((r) => r.state === "allowed" && r.principal.name !== "app_ai_support_agent" && r.principal.kind !== "anonymous");
    if (!who) throw new Error("nobody but the agent reads payroll in the lab estate");
    writeState({ approval: { object: obj, principal: who.principal.id, name: who.principal.name } });
    await as(browser, "analyst", async (p) => {
      await p.goto(`/explore/objects/${obj}/access/${encodeURIComponent(who.principal.id)}?action=read`);
      await expect(p.getByRole("heading", { name: "This access is intended" })).toBeVisible();
      await p.getByRole("button", { name: "This access is intended" }).click();
      const d = p.getByRole("dialog", { name: "Ask to approve this access" });
      await expect(d.getByRole("button", { name: "Ask for the approval" })).toBeDisabled();
      await d.getByLabel("Why the access is needed").fill("Payroll runs on this account every month.");
      await d.getByLabel("Until").fill(day(-1));
      await expect(d.getByText("Choose a day in the future.")).toBeVisible();
      await d.getByLabel("Until").fill(day(90));
      await d.getByRole("button", { name: "Ask for the approval" }).click();
      await expect(p.getByText("The approval was asked for. Somebody else decides.")).toBeVisible();
      await expect(p.getByText("An approval for this access waits for a decision.")).toBeVisible();
      await axeScan(p, "access explanation, approval asked");
    });
  });

  test("the person who asked cannot decide; a second person approves, and the readers list shows it", async ({ browser }) => {
    test.setTimeout(240_000);
    await as(browser, "analyst", async (p) => {
      await p.goto("/approvals?state=asked");
      await expect(p.getByRole("heading", { level: 1, name: "Approved accesses" })).toBeVisible();
      const row = p.getByRole("row", { name: new RegExp(readState().approval ? (readState().approval as { name: string }).name : "") });
      await expect(row.getByText("Waiting for a decision")).toBeVisible();
      await expect(row.getByRole("button", { name: "Decide" })).toHaveCount(0);
    });
    const a = readState().approval as { object: string; principal: string; name: string };
    await as(browser, "omar", async (p) => {
      await p.goto("/approvals?state=asked");
      await axeScan(p, "approvals, one waiting");
      await p.getByRole("row", { name: new RegExp(a.name) }).getByRole("button", { name: "Decide" }).click();
      const d = p.getByRole("dialog", { name: "Approve this access as intended?" });
      await expect(d.getByText(/It gives the account no new right/)).toBeVisible();
      await d.getByLabel("Approve").check();
      await d.getByLabel("Your reason").fill("The finance team runs payroll on this account.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Approved.", { exact: true })).toBeVisible();
    });
    await as(browser, "analyst", async (p) => {
      await p.goto(`/explore/objects/${a.object}?tab=access`);
      await expect(p.getByText(/Approved as intended until .* by Omar Haddad: Payroll runs on this account every month/)).toBeVisible();
      await p.goto("/approvals?state=approved");
      const row = p.getByRole("row", { name: new RegExp(a.name) });
      await expect(row.getByText("Approved", { exact: true })).toBeVisible();
      await row.getByRole("button", { name: "Take back" }).click();
      const d = p.getByRole("dialog", { name: "Take this approval back?" });
      await d.getByLabel("Why").fill("The job moved to another account.");
      await d.getByRole("button", { name: "Take back" }).click();
      await expect(p.getByText("The approval was taken back.")).toBeVisible();
    });
  });
});

test.describe.serial("evidence for an auditor", () => {
  let bundleId = "";
  const dir = () => path.join(readState().work, "evidence");

  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("a person without the permission sees why, and an auditor role opens the area", async ({ browser }) => {
    test.setTimeout(240_000);
    await as(browser, "viewer", async (p) => {
      await p.goto("/evidence");
      await expect(p.getByText("You do not have access to this")).toBeVisible();
      await expect(p.getByText(/evidence\.export/)).toBeVisible();
    });
    await addRole(ap, person("admin"), "Sam Rivera", "Auditor");
  });

  test("a bundle is asked for by time range without names, built in the background, and its content and gaps are listed", async ({ browser }) => {
    test.setTimeout(300_000);
    await as(browser, "analyst", async (p) => {
      await p.goto("/evidence");
      await expect(p.getByRole("heading", { name: "No bundle yet" })).toBeVisible();
      await p.getByRole("button", { name: "Ask for a bundle" }).click();
      const d = p.getByRole("dialog", { name: "Ask for an evidence bundle" });
      await d.getByRole("textbox", { name: "From" }).fill(day(-30));
      await d.getByRole("textbox", { name: "To" }).fill(day(-31));
      await expect(d.getByText("The end must come after the start.")).toBeVisible();
      await d.getByRole("textbox", { name: "To" }).fill("");
      await d.getByRole("button", { name: "Ask for the bundle" }).click();
      await expect(p.getByText("The bundle was asked for. It is built in the background.")).toBeVisible();
      await p.getByRole("link", { name: /\d{4}/ }).first().click();
      await expect(p.getByRole("heading", { level: 1, name: /^Bundle evd_/ })).toBeVisible();
      bundleId = new URL(p.url()).pathname.split("/").pop() as string;
      writeState({ bundle: bundleId });
      await expect(p.getByText("Ready", { exact: true }).first()).toBeVisible({ timeout: 150_000 });
      await expect(p.getByText("Files in the bundle")).toBeVisible();
      await expect(p.getByRole("table", { name: "Files in the bundle" }).getByRole("row").nth(1)).toBeVisible();
      await expect(p.getByRole("heading", { name: "What is declared as missing" })).toBeVisible();
      await expect(p.getByText(`datactl-verify ${bundleId}.zip --key keys.txt`)).toBeVisible();
      await expect(p.getByText(/This file holds the names of people/)).toHaveCount(0);
      await axeScan(p, "evidence bundle");
    });
  });

  test("the bundle is downloaded, its digest matches, and the real datactl-verify checks it with the keys from the console", async ({ browser }) => {
    test.setTimeout(240_000);
    mkdirSync(dir(), { recursive: true });
    const zip = path.join(dir(), `${bundleId}.zip`);
    const keys = path.join(dir(), "keys.txt");
    let shown = "";
    await as(browser, "analyst", async (p) => {
      await p.goto(`/evidence/${bundleId}`);
      await expect(p.getByText(/^sha256:[0-9a-f]{64}$/).first()).toBeVisible();
      shown = (await p.getByText(/^sha256:[0-9a-f]{64}$/).first().innerText()).trim().replace(/^sha256:/, "");
      const [download] = await Promise.all([p.waitForEvent("download"), p.getByRole("link", { name: "Download" }).first().click()]);
      await download.saveAs(zip);
      await p.goto("/evidence/keys");
      await expect(p.getByText("Hand the keys over by a different path from the bundle")).toBeVisible({ timeout: 20_000 });
      await expect(p.getByText(/Keep every key, including retired ones/)).toBeVisible();
      const text = await p.getByRole("region", { name: "The key file" }).innerText();
      writeFileSync(keys, text.trim() + "\n");
      await axeScan(p, "evidence keys");
    });
    expect(await sha256(zip)).toBe(shown);
    const verify = path.join(readState().estate.bin, "datactl-verify");
    const ok = spawnSync(verify, [zip, "--key", keys], { encoding: "utf8" });
    // 0: valid. 2: valid with declared gaps, which is what a bundle that covers a range usually is.
    expect([0, 2], ok.stdout + ok.stderr).toContain(ok.status);
    expect(ok.stdout).toMatch(/VALID/);
    // A bundle that was changed after signing does not pass.
    const bytes = readFileSync(zip);
    bytes[Math.floor(bytes.length / 2)] ^= 0xff;
    const cut = path.join(dir(), "tampered.zip");
    writeFileSync(cut, bytes);
    const bad = spawnSync(verify, [cut, "--key", keys], { encoding: "utf8" });
    expect([1, 3]).toContain(bad.status);
    copyFileSync(zip, path.join(dir(), "kept.zip"));
  });

  test("a bundle for chosen changes with names says that it holds personal data", async ({ browser }) => {
    test.setTimeout(300_000);
    await as(browser, "analyst", async (p) => {
      await p.goto("/evidence");
      await p.getByRole("button", { name: "Ask for a bundle" }).click();
      const d = p.getByRole("dialog", { name: "Ask for an evidence bundle" });
      await d.getByRole("radio", { name: /Chosen changes/ }).check();
      await d.getByRole("group", { name: "Changes" }).getByRole("checkbox").first().check();
      await d.getByLabel("Include the names of people").check();
      await expect(d.getByText(/This file holds the names of people/)).toBeVisible();
      await d.getByRole("button", { name: "Ask for the bundle" }).click();
      await expect(p.getByText("The bundle was asked for. It is built in the background.")).toBeVisible();
      await expect(p.getByRole("row").filter({ hasText: "With names" }).first()).toBeVisible();
      await expect(p.getByText(/1 change and what is related to it/)).toBeVisible();
      await p.goto("/evidence/check");
      await expect(p.getByText("What a valid result does not prove")).toBeVisible();
      await axeScan(p, "evidence, how to check");
    });
  });
});
