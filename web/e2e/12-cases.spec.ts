import { execFileSync } from "node:child_process";
import type { Browser, BrowserContext, Page } from "@playwright/test";
import { api, axeScan, confirmStepUp, expect, person, scanSource, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

const psql = (sql: string) => {
  const est = readState().estate;
  execFileSync(est.psql, [est.adminDsn, "-v", "ON_ERROR_STOP=1", "-c", sql], { stdio: "pipe" });
};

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
const found = /The agent app_ai_support_agent can read/;

async function openMore(p: Page) {
  const d = p.locator("details", { hasText: "Other things you can do" });
  await d.waitFor();
  if (!(await d.evaluate((e) => (e as HTMLDetailsElement).open))) await d.locator("summary").click();
}

test.describe.serial("a case from a rule to its closing", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("a rule finds an agent that reads restricted data, and the person who owns the data is asked", async ({ browser }) => {
    test.setTimeout(300_000);
    // The earlier specs left the agent without its way to payroll; put it back so that the rule has something to find.
    psql("REVOKE grp_finance_reporting FROM grp_support_tools; GRANT grp_finance_reporting TO grp_support_tools;");
    // The rule is about accounts that belong to an AI agent, so say that this account does.
    await ap.goto("/");
    const agent = (await api(ap, "GET", "/api/v1/principals?q=app_ai_support_agent")).json.items[0];
    const linked = await api(ap, "PUT", `/api/v1/principals/${encodeURIComponent(agent.id)}/identity`, { identity_id: "", name: "app_ai_support_agent", email: "", kind: "agent", service_id: "" });
    expect(linked.status).toBe(200);
    await scanSource(ap);
    await as(browser, "approver", async (p) => {
      await p.goto("/cases?mine=true");
      await expect(p.getByRole("heading", { level: 1, name: "Cases" })).toBeVisible();
      const link = p.getByRole("link", { name: found }).first();
      await expect(link).toBeVisible({ timeout: 120_000 });
      await expect(p.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Cases/ })).toContainText(/wait for you/);
      await axeScan(p, "cases list");
      await link.click();
      await expect(p.getByRole("heading", { level: 1, name: found })).toBeVisible();
      writeState({ caseUrl: new URL(p.url()).pathname });

      // What is wrong, since when, and whether the last look still saw it.
      await expect(p.getByText(/The problem was still there when datactl last looked/)).toBeVisible();
      await expect(p.getByText(/Found .* and last seen/)).toBeVisible();
      // Who is asked now, and as what; the deadline with its countdown.
      await expect(p.getByText("Priya Nair, as owner")).toBeVisible();
      await expect(p.getByText(/^in (\d+ (hours?|days?|minutes?)|less than a minute)/).first()).toBeVisible();
      // Who is asked next.
      await expect(p.getByText(/Step 1: ask the owner and the responder/)).toBeVisible();
      await expect(p.getByText(/then step 2 starts/)).toBeVisible();
      // Every message with its real state. The inbox stores a message, so it is delivered, never read before it was opened.
      const msgs = p.getByRole("table", { name: "Messages about this case" });
      await expect(msgs.getByRole("row", { name: /Priya Nair/ }).getByText("Delivered")).toBeVisible();
      await expect(p.getByRole("button", { name: "Take this case" })).toBeVisible();
      await axeScan(p, "case, open");
    });
  });

  test("somebody else is told they were too late; the problem is as real as before", async ({ browser }) => {
    test.setTimeout(180_000);
    const sam = await signedInContext(browser, "analyst");
    const sp = await sam.newPage();
    try {
      // Sam looks at the case while nobody has taken it.
      await sp.goto(readState().caseUrl as string);
      await expect(sp.getByRole("button", { name: "Take this case" })).toBeVisible();
      await as(browser, "approver", async (p) => {
        await p.goto(readState().caseUrl as string);
        await p.getByRole("button", { name: "Take this case" }).click();
        const d = p.getByRole("dialog", { name: "Take this case?" });
        await expect(d.getByText(/The problem stays until it is repaired and datactl has looked again/)).toBeVisible();
        await d.getByRole("button", { name: "Take", exact: true }).click();
        await expect(p.getByText("You took the case.")).toBeVisible();
        await expect(p.getByText("Taken", { exact: true }).first()).toBeVisible();
        await expect(p.getByText(/taking a case stops the escalation and nothing else/i)).toBeVisible();
        await expect(p.getByText(/The problem was still there when datactl last looked/)).toBeVisible();
      });
      await sp.getByRole("button", { name: "Take this case" }).click();
      const d = sp.getByRole("dialog", { name: "Take this case?" });
      await d.getByRole("button", { name: "Take", exact: true }).click();
      await expect(d.getByText(/Somebody else was faster and has taken this case/)).toBeVisible();
      await expect(d.getByText("Priya Nair")).toBeVisible();
      await axeScan(sp, "case, take refused");
    } finally {
      await sam.close();
    }
  });

  test("saying it is fixed changes nothing: the next look says the problem is still there", async ({ browser }) => {
    test.setTimeout(240_000);
    await as(browser, "approver", async (p) => {
      await p.goto(readState().caseUrl as string);
      await openMore(p);
      await p.getByRole("button", { name: "It is fixed" }).click();
      const d = p.getByRole("dialog", { name: "Say it is fixed?" });
      await expect(d.getByText(/This changes nothing at the source/)).toBeVisible();
      await d.getByLabel("How was it fixed").fill("Asked the data team to remove the group.");
      await d.getByRole("button", { name: "It is fixed" }).click();
      await expect(p.getByText("A fresh look shows that the problem is still there").first()).toBeVisible({ timeout: 150_000 });
      await expect(p.getByText("Taken", { exact: true }).first()).toBeVisible();
      await expect(p.getByText("Verified gone")).toHaveCount(0);
    });
  });

  test("the repair goes through a change that is linked to the case, and an independent person approves it", async ({ browser }) => {
    test.setTimeout(420_000);
    let change = "";
    await as(browser, "approver", async (p) => {
      await p.goto(readState().caseUrl as string);
      await p.getByRole("link", { name: "Propose a repair" }).first().click();
      // A case that a rule opened names the account, so the link leads straight to the explanation of its access.
      await expect(p).toHaveURL(/\/explore\/objects\/obj_[^/]+\/access\/prn_/);
      await expect(p.getByRole("heading", { name: "How to end it" })).toBeVisible();
      // From the list of readers to the explanation of the agent, as in the change spec.
      await p.goto("/explore?view=objects&q=payroll");
      await p.getByRole("link", { name: "public/payroll" }).first().click();
      await p.getByRole("link", { name: "Who can reach this" }).click();
      await p.getByRole("link", { name: "app_ai_support_agent" }).click();
      await p.getByRole("region", { name: "Option 1" }).getByRole("button", { name: "Propose this change" }).click();
      const d = p.getByRole("dialog", { name: "Propose this change" });
      await d.getByLabel("Why").fill("The support agent must not reach payroll through finance reporting.");
      await d.getByRole("button", { name: "Propose", exact: true }).click();
      await expect(p.getByRole("heading", { level: 1, name: /End app_ai_support_agent access/ })).toBeVisible();
      await expect(p.getByText("Waiting for approval").first()).toBeVisible({ timeout: 60_000 });
      change = new URL(p.url()).pathname;
      writeState({ repairUrl: change });
      // The change offers to be linked to a case, and then shows it.
      await p.getByRole("button", { name: "Link to a case" }).click();
      const l = p.getByRole("dialog", { name: "Link this change to a case" });
      await l.getByLabel("Case", { exact: true }).selectOption((await l.getByRole("option", { name: found }).getAttribute("value")) as string);
      await l.getByRole("button", { name: "Link to a case" }).click();
      await expect(p.getByText("The change is linked to the case.")).toBeVisible();
      await expect(p.getByRole("link", { name: found })).toBeVisible();
      await axeScan(p, "change with its case");
    });
    await as(browser, "omar", async (p) => {
      await p.goto(change);
      await p.getByRole("button", { name: "Approve" }).click();
      const d = p.getByRole("dialog", { name: "Approve this plan?" });
      await d.getByLabel("Your note").fill("Read the statements and the keep list.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Approved, not run yet").first()).toBeVisible();
    });
    await as(browser, "approver", async (p) => {
      await p.goto(change);
      await p.getByRole("button", { name: "Run it" }).click();
      await p.getByRole("dialog", { name: "Run this change now?" }).getByRole("button", { name: "Run it" }).click();
      await confirmStepUp(p, person("approver"));
      await expect(p.getByText("Verified").first()).toBeVisible({ timeout: 150_000 });
    });
  });

  test("only a fresh look closes the case, and it closes itself", async ({ browser }) => {
    test.setTimeout(300_000);
    // The change ended one of the two ways. The case stays: the agent still reads another restricted object. Somebody
    // ends that way at the database, outside datactl, and says so.
    await as(browser, "approver", async (p) => {
      await p.goto(readState().caseUrl as string);
      await expect(p.getByRole("heading", { level: 1, name: /The agent app_ai_support_agent can read/ })).toBeVisible();
      await expect(p.getByText("Verified gone")).toHaveCount(0);
      psql("REVOKE grp_support FROM grp_support_tools;");
      await openMore(p);
      await p.getByRole("button", { name: /it is fixed/i }).first().click();
      const d = p.getByRole("dialog", { name: "Say it is fixed?" });
      await d.getByLabel("How was it fixed").fill("Ended the way through the support group at the database.");
      await d.getByRole("button", { name: "It is fixed" }).click();
      await expect(p.getByText("Verified gone").first()).toBeVisible({ timeout: 200_000 });
      await expect(p.getByText("A fresh look shows that the problem is gone").first()).toBeVisible();
      await expect(p.getByRole("link", { name: /chg_/ })).toBeVisible();
      await axeScan(p, "case, verified");
    });
  });

  test("an exception needs a second person, and the person who asked cannot decide it", async ({ browser }) => {
    test.setTimeout(240_000);
    let url = "";
    await as(browser, "approver", async (p) => {
      await p.goto("/cases");
      await p.getByRole("button", { name: "Open a case" }).click();
      const d = p.getByRole("dialog", { name: "Open a case" });
      await d.getByLabel("What is wrong, in a few words").fill("Old export folder is still shared");
      await d.getByLabel("Source").selectOption({ label: "Halden app database" });
      await d.getByRole("button", { name: "Open the case" }).click();
      await expect(p.getByRole("heading", { level: 1, name: /Old export folder is still shared/ })).toBeVisible();
      url = new URL(p.url()).pathname;
      await p.getByRole("button", { name: "Take this case" }).click();
      await p.getByRole("dialog", { name: "Take this case?" }).getByRole("button", { name: "Take", exact: true }).click();
      await openMore(p);
      await p.getByRole("button", { name: "Ask for an exception" }).click();
      const e = p.getByRole("dialog", { name: "Ask for an exception" });
      await e.getByLabel("Why it cannot be fixed now").fill("The folder is needed until the migration ends.");
      await e.getByLabel("Until").fill(day(30));
      await e.getByRole("button", { name: "Ask for the exception" }).click();
      await expect(p.getByText("The exception was asked for. Somebody else decides.")).toBeVisible();
      await expect(p.getByText("Waiting for the second person")).toBeVisible();
      await expect(p.getByRole("button", { name: "Decide about the exception" })).toHaveCount(0);
    });
    await as(browser, "omar", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Decide about the exception" }).click();
      const d = p.getByRole("dialog", { name: "Decide about the exception" });
      await d.getByLabel("Approve").check();
      await d.getByLabel("Your reason").fill("The migration ends next month; the folder holds nothing new.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Exception approved.")).toBeVisible();
      await expect(p.getByText("Accepted until a date").first()).toBeVisible();
      await axeScan(p, "case, accepted");
    });
  });

  test("a case that only people can judge is handed over, noted, linked and closed with a reason", async ({ browser }) => {
    test.setTimeout(240_000);
    let url = "";
    await as(browser, "approver", async (p) => {
      await p.goto("/cases");
      await p.getByRole("button", { name: "Open a case" }).click();
      const d = p.getByRole("dialog", { name: "Open a case" });
      await d.getByLabel("What is wrong, in a few words").fill("Retention rule for the archive is unclear");
      await d.getByLabel("Severity").selectOption({ label: "Low" });
      await d.getByLabel("Source").selectOption({ label: "Halden app database" });
      await d.getByRole("button", { name: "Open the case" }).click();
      await expect(p.getByRole("heading", { level: 1, name: /Retention rule for the archive/ })).toBeVisible();
      url = new URL(p.url()).pathname;
    });
    await as(browser, "analyst", async (p) => {
      await p.goto(url);
      await openMore(p);
      await p.getByRole("button", { name: "Add a note" }).click();
      const n = p.getByRole("dialog", { name: "Add a note" });
      await n.getByLabel("Note").fill("Checked with legal: seven years.");
      await n.getByRole("button", { name: "Add a note" }).click();
      await expect(p.getByText("Note added.")).toBeVisible();
      await expect(p.getByText("Checked with legal: seven years.")).toBeVisible();
      await openMore(p);
      await p.getByRole("button", { name: "Link something" }).first().click();
      const l = p.getByRole("dialog", { name: "Link something to this case" });
      await l.getByLabel("What kind of thing").selectOption({ label: "Outside datactl" });
      await l.getByLabel("Identifier or address").fill("https://tickets.halden.example/ARCH-12");
      await l.getByRole("button", { name: "Link something" }).click();
      await expect(p.getByRole("link", { name: "https://tickets.halden.example/ARCH-12" })).toBeVisible();
      await openMore(p);
      await p.getByRole("button", { name: "Hand over" }).click();
      const h = p.getByRole("dialog", { name: "Hand this case to somebody" });
      await h.getByLabel("Person").selectOption({ label: "Priya Nair" });
      await h.getByRole("button", { name: "Hand over" }).click();
      await expect(p.getByText("The case was handed over.")).toBeVisible();
    });
    await as(browser, "approver", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Take this case" }).click();
      await p.getByRole("dialog", { name: "Take this case?" }).getByRole("button", { name: "Take", exact: true }).click();
      await p.getByRole("button", { name: /it is fixed/i }).first().click();
      const f = p.getByRole("dialog", { name: "Say it is fixed?" });
      await f.getByLabel("How was it fixed").fill("Wrote the retention rule into the handbook.");
      await f.getByRole("button", { name: "It is fixed" }).click();
      await expect(p.getByText(/datactl cannot see by itself whether this is solved/)).toBeVisible();
      await p.getByRole("button", { name: "Close the case" }).click();
      const c = p.getByRole("dialog", { name: "Close this case?" });
      await expect(c.getByRole("button", { name: "Close with a reason" })).toBeDisabled();
      await c.getByLabel("Why it is done").fill("The rule is written down and agreed.");
      await c.getByRole("button", { name: "Close with a reason" }).click();
      await expect(p.getByText("The case is closed.")).toBeVisible();
      await expect(p.getByText("Closed by a person").first()).toBeVisible();
    });
  });

  test("settings: who is asked in plain sentences, with the effect of a tighter plan; rules; rooms", async () => {
    test.setTimeout(180_000);
    await ap.goto("/cases/settings");
    await expect(ap.getByRole("heading", { level: 1, name: "Case settings" })).toBeVisible();
    await expect(ap.getByText(/Step 1: ask the owner and the responder/).first()).toBeVisible();
    await axeScan(ap, "case plans");
    await ap.getByRole("button", { name: "Change the plan" }).nth(1).click();
    const d = ap.getByRole("dialog", { name: /Plan for high cases/ });
    await d.getByLabel("Time to answer, in minutes").first().fill("60");
    await expect(d.getByText(/This gives people less time \(1 hour instead of 4 hours to answer in step 1\)/)).toBeVisible();
    await expect(d.getByText(/starts a day after you save it/)).toBeVisible();
    await d.getByLabel("Count only working hours").check();
    await d.getByLabel("Time zone").fill("Mars/Olympus");
    await expect(d.getByText("That time zone is not known.").first()).toBeVisible();
    await expect(d.getByRole("button", { name: "Save the plan" })).toBeDisabled();
    await d.getByLabel("Time zone").fill("Europe/Berlin");
    await expect(d.getByText(/Time counts only on Monday to Friday, 09:00 to 17:00, in Europe\/Berlin/)).toBeVisible();
    await d.getByRole("button", { name: "Save the plan" }).click();
    await expect(ap.getByText(/Plan saved\. It starts/)).toBeVisible();
    await expect(ap.getByText("Not in force yet")).toBeVisible();

    await ap.goto("/cases/settings/rules");
    await expect(ap.getByRole("table", { name: "Rules" }).getByText("An AI agent can read restricted data", { exact: true })).toBeVisible();
    // Switching a rule off asks first, so the box only changes after the confirmation.
    await ap.getByLabel("Rule Sensitive data has no owner on or off").click();
    await ap.getByRole("dialog", { name: "Switch this rule off?" }).getByRole("button", { name: "Switch off" }).click();
    await expect(ap.getByText("Rule saved.")).toBeVisible();
    await ap.getByLabel("Rule Sensitive data has no owner on or off").click();
    await expect(ap.getByLabel("Rule Sensitive data has no owner on or off")).toBeChecked();
    await expect(ap.getByText("Rule saved.").first()).toBeVisible();
    await axeScan(ap, "case rules");
    await ap.goto("/cases/settings/rooms");
    await expect(ap.getByRole("heading", { name: "Team rooms" }).or(ap.getByText("A paging service sees the incident as triggered"))).toBeVisible();
    await axeScan(ap, "case rooms");
  });
});
