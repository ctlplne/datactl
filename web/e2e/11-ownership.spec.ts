import type { Browser, BrowserContext, Page } from "@playwright/test";
import { api, axeScan, expect, person, signedInContext, scanSource, test } from "./helpers";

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

async function ask(p: Page, who: string, why: string) {
  await p.goto("/ownership/unowned");
  const row = p.getByRole("row", { name: /Halden app database/ });
  await row.getByRole("button", { name: "Propose an owner" }).click();
  const d = p.getByRole("dialog", { name: /Ask a person to answer for Halden app database/ });
  await d.getByLabel("Person", { exact: true }).selectOption({ label: who });
  await d.getByLabel("Why this person").fill(why);
  await d.getByRole("button", { name: "Ask the person" }).click();
  await expect(p.getByText(`${who} was asked.`)).toBeVisible();
}

test.describe.serial("who answers for data", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("a source with sensitive data and no owner is in the queue, worst first, never asked", async () => {
    test.setTimeout(180_000);
    await scanSource(ap);
    await ap.goto("/ownership/unowned");
    await expect(ap.getByRole("heading", { level: 1, name: "Owners" })).toBeVisible();
    const row = ap.getByRole("row", { name: /Halden app database/ });
    await expect(row).toBeVisible();
    await expect(row.getByText("Never asked")).toBeVisible();
    await expect(row.getByText(/sensitive objects, \d+ restricted/)).toBeVisible();
    await axeScan(ap, "unowned queue");
  });

  test("a person is asked; nobody can answer for somebody else; the waiting request is listed for others", async ({ browser }) => {
    test.setTimeout(180_000);
    await ask(ap, "Omar Haddad", "Runs the finance team that owns these tables.");
    await expect(ap.getByRole("row", { name: /Halden app database/ }).getByText("Asked, waiting for an answer")).toBeVisible();

    await ap.goto("/ownership/others");
    const waiting = ap.getByRole("row", { name: /Omar Haddad/ });
    await expect(waiting).toBeVisible();
    await axeScan(ap, "ownership waiting for others");

    // The server refuses an answer from anybody but the person who was asked.
    const open = await api(ap, "GET", "/api/v1/stewardships?status=open");
    const id = open.json.items[0].id;
    await as(browser, "analyst", async (sp) => {
      await sp.goto("/");
      const r = await api(sp, "POST", `/api/v1/stewardships/${id}/answer`, { accept: true, note: "" });
      expect(r.status).toBe(403);
      expect((r.json as unknown as { code: string }).code).toBe("personal_answer");
    });
  });

  test("declining needs a reason, and the data returns to the queue", async ({ browser }) => {
    test.setTimeout(180_000);
    await as(browser, "omar", async (p) => {
      await p.goto("/ownership");
      await expect(p.getByRole("heading", { name: "Waiting for your answer" })).toBeVisible();
      await expect(p.getByText("Halden app database").first()).toBeVisible();
      await expect(p.getByText("Decides who may use the data and answers for it.")).toBeVisible();
      await axeScan(p, "ownership, waiting for my answer");
      await p.getByRole("button", { name: "Decline" }).click();
      const d = p.getByRole("dialog", { name: "Decline this responsibility?" });
      await expect(d.getByRole("button", { name: "Decline" })).toBeDisabled();
      await d.getByLabel("Why you decline").fill("Ask Priya, she knows the data.");
      await d.getByRole("button", { name: "Decline" }).click();
      await expect(p.getByText(/You declined\. The data returns to the list of data without an owner/)).toBeVisible();
      await expect(p.getByText("Nobody is waiting for an answer from you.")).toBeVisible();
    });
    await ap.goto("/ownership/unowned");
    await expect(ap.getByRole("row", { name: /Halden app database/ }).getByText("Declined")).toBeVisible();
  });

  test("the next person accepts, confirms again, and the queue is empty", async ({ browser }) => {
    test.setTimeout(180_000);
    await ask(ap, "Priya Nair", "Approved the change account and knows the tables.");
    await as(browser, "approver", async (p) => {
      await p.goto("/ownership");
      await p.getByRole("button", { name: "Accept" }).click();
      const d = p.getByRole("dialog", { name: "Accept this responsibility?" });
      await d.getByRole("button", { name: "Accept" }).click();
      await expect(p.getByText("You accepted the responsibility.")).toBeVisible();
      const mine = p.getByRole("table", { name: "Your responsibilities" });
      await expect(mine.getByRole("row", { name: /Halden app database/ })).toBeVisible();
      await expect(mine.getByText("Owner")).toBeVisible();
      await mine.getByRole("button", { name: "Confirm again" }).click();
      await expect(p.getByText(/Confirmed\. You answer for it for another six months/)).toBeVisible();
      await axeScan(p, "ownership, what I answer for");
    });
    await ap.goto("/ownership/unowned");
    await expect(ap.getByRole("heading", { name: "Every source with sensitive data has an owner" })).toBeVisible();
  });

  test("the source shows who answers for it and where that comes from; away shows in the route", async ({ browser }) => {
    await ap.goto("/sources");
    await ap.getByRole("link", { name: "Halden app database" }).click();
    const card = ap.locator("section", { has: ap.getByRole("heading", { name: "Who is responsible" }) });
    await expect(card.getByText("Priya Nair")).toBeVisible();
    await expect(card.getByText(/Accepted for source/)).toBeVisible();
    await expect(card.getByRole("button", { name: "Propose an owner" })).toBeVisible();

    await as(browser, "approver", async (p) => {
      await p.goto("/ownership");
      const away = new Date(Date.now() + 5 * 86_400_000).toISOString().slice(0, 10);
      await p.getByLabel("Away until").fill(away);
      await p.getByRole("button", { name: "Set", exact: true }).click();
      await expect(p.getByText(/Away until/).first()).toBeVisible();
    });
    await ap.reload();
    await expect(ap.locator("section", { has: ap.getByRole("heading", { name: "Who is responsible" }) }).getByText(/Away until/)).toBeVisible();
    await as(browser, "approver", async (p) => {
      await p.goto("/ownership");
      await p.getByRole("button", { name: "I am back" }).click();
      await expect(p.getByText("Marked as present.")).toBeVisible();
    });
    expect(person("approver").name).toBe("Priya Nair");
  });
});
