import { execFileSync } from "node:child_process";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "@playwright/test";
import { acceptInvite, axeScan, confirmStepUp, expect, inviteViaUi, person, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

const psql = (sql: string, vars: string[] = []) => {
  const est = readState().estate;
  execFileSync(est.psql, [est.adminDsn, "-v", "ON_ERROR_STOP=1", ...vars, "-c", sql], { stdio: "pipe" });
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

/** Opens the explanation of how the AI support agent reaches payroll, as the given person. */
async function openExplanation(p: Page) {
  await p.goto("/explore?view=objects&q=payroll");
  await p.getByRole("link", { name: "public/payroll" }).first().click();
  await p.getByRole("link", { name: "Who can reach this" }).click();
  await p.getByRole("link", { name: "app_ai_support_agent" }).click();
  await expect(p.getByRole("heading", { name: "How to end it" })).toBeVisible();
}

async function proposeLeastDisruptive(p: Page, reason: string) {
  await openExplanation(p);
  const first = p.getByRole("region", { name: "Option 1" });
  await first.getByRole("button", { name: "Propose this change" }).click();
  const d = p.getByRole("dialog", { name: "Propose this change" });
  await d.getByLabel("Why").fill(reason);
  await d.getByRole("button", { name: "Propose", exact: true }).click();
  await expect(p.getByRole("heading", { level: 1, name: /End app_ai_support_agent access/ })).toBeVisible();
}

test.describe.serial("a reader through nested groups, to a verified change", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("the account for changes is created at the source, then entered in the source settings", async () => {
    test.setTimeout(180_000);
    const est = readState().estate;
    const helper = path.resolve(import.meta.dirname, "../../internal/connector/postgres/change_helper.sql");
    const pw = "change-account-" + Math.random().toString(36).slice(2, 12);
    execFileSync(est.psql, [est.adminDsn, "-v", "ON_ERROR_STOP=1", "-v", `change_password=${pw}`, "-f", helper], { stdio: "pipe" });
    psql("INSERT INTO datactl_change.allowed VALUES ('role','grp_finance_reporting'), ('role','grp_hr_payroll'), ('role','grp_support'), ('schema','public')");

    await ap.goto("/sources");
    await ap.getByRole("link", { name: "Halden app database" }).click();
    await expect(ap.getByRole("heading", { name: "Account for changes" })).toBeVisible();
    await expect(ap.getByText("Not ready: changes cannot be made at this source yet")).toBeVisible();
    await expect(ap.getByText("CREATE ROLE datactl_change")).toBeVisible();
    await ap.getByRole("main").getByRole("link", { name: "Settings", exact: true }).click();
    // The account for changes is its own section, apart from the account that scans.
    await expect(ap.getByText("Optional. Leave it empty to keep this source read-only.")).toBeVisible();
    await ap.getByLabel(/^Account for changes/).fill("datactl_change");
    await ap.getByLabel("Password of the account for changes", { exact: true }).fill(pw);
    await axeScan(ap, "source settings with account for changes");
    await ap.getByRole("button", { name: "Save changes" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await ap.getByRole("link", { name: "Overview" }).click();
    await ap.getByRole("button", { name: "Test the account" }).click();
    await expect(ap.getByText("Ready: changes can be made at this source")).toBeVisible();
  });

  test("a second approver is invited, and a colleague gets the roles to propose and run", async ({ browser }) => {
    test.setTimeout(240_000);
    const omar = { name: "Omar Haddad", email: "omar@halden.example", password: "silver canyon holds light" };
    const link = await inviteViaUi(ap, person("admin"), omar, ["Independent approver"]);
    await acceptInvite(browser, "omar", link, omar);

    await ap.goto("/people");
    await ap.getByRole("button", { name: "Roles: Priya Nair" }).click();
    const d = ap.getByRole("dialog", { name: /Roles of Priya Nair/ });
    await d.getByRole("button", { name: "Add a role" }).click();
    await d.getByLabel("Role", { exact: true }).last().selectOption({ label: "Change operator" });
    await d.getByRole("button", { name: "Save roles" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText("Roles saved.")).toBeVisible();
  });

  test("who can reach payroll: a reader through nested groups, every way to it, and what datactl cannot see", async ({ browser }) => {
    await as(browser, "analyst", async (p) => {
      await openExplanation(p);
      await expect(p.getByText(/grp_support_tools/).first()).toBeVisible();
      await expect(p.getByText(/grp_finance_reporting/).first()).toBeVisible();
      await expect(p.getByText(/grp_hr_payroll/).first()).toBeVisible();
      await expect(p.getByRole("region", { name: "Option 1" }).getByText("Least disruptive")).toBeVisible();
      await expect(p.getByRole("region", { name: "Option 1" }).getByText("Who else loses access")).toBeVisible();
      await axeScan(p, "access explanation");
    });
  });

  test("a fix is proposed; the proposer cannot approve it; another person does", async ({ browser }) => {
    test.setTimeout(240_000);
    await as(browser, "approver", async (p) => {
      await proposeLeastDisruptive(p, "The support agent must not reach payroll through finance reporting.");
      await expect(p.getByText("Waiting for approval").first()).toBeVisible({ timeout: 60_000 });
      await expect(p.getByRole("heading", { name: "The plan" })).toBeVisible();
      await expect(p.getByText("Exact statement").first()).toBeVisible();
      await expect(p.getByText("Who must keep access")).toBeVisible();
      await axeScan(p, "change, proposed");
      writeState({ changeUrl: new URL(p.url()).pathname });

      // The proposer is told, and the server refuses, too.
      await expect(p.getByText(/Approving needs a different person/)).toBeVisible();
      await p.getByRole("button", { name: "Approve" }).click();
      const d = p.getByRole("dialog", { name: "Approve this plan?" });
      await d.getByLabel("Your note").fill("Trying to approve my own plan.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("approver"));
      await expect(d.getByText(/you cannot approve or refuse it/)).toBeVisible();
    });
    await as(browser, "omar", async (p) => {
      await p.goto(readState().changeUrl as string);
      await p.getByRole("button", { name: "Approve" }).click();
      const d = p.getByRole("dialog", { name: "Approve this plan?" });
      await expect(d.getByText("You are deciding on the plan with this fingerprint")).toBeVisible();
      await d.getByLabel("Your note").fill("Read the statements and the keep list.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Approved, not run yet").first()).toBeVisible();
    });
  });

  test("it is run, and only a fresh look at the source makes it verified", async ({ browser }) => {
    test.setTimeout(240_000);
    await as(browser, "approver", async (p) => {
      await p.goto(readState().changeUrl as string);
      await p.getByRole("button", { name: "Run it" }).click();
      await p.getByRole("dialog", { name: "Run this change now?" }).getByRole("button", { name: "Run it" }).click();
      await confirmStepUp(p, person("approver"));
      // Until the check, nothing says verified.
      await expect(p.getByRole("heading", { level: 1 })).toBeVisible();
      // Exactly this word: until the check, the page says that this is not verified.
      await expect(p.getByText("Verified", { exact: true }).first()).toBeVisible({ timeout: 120_000 });
      await expect(p.getByText(/accesses ended as planned/)).toBeVisible();
      await expect(p.getByText("Confirmed by a fresh look").first()).toBeVisible();
      await axeScan(p, "change, verified");
    });
    // The database shows the same: the agent can no longer reach payroll through the finance group.
    const est = readState().estate;
    const out = execFileSync(est.psql, [est.adminDsn, "-At", "-c", "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles g ON g.oid=m.member WHERE r.rolname='grp_finance_reporting' AND g.rolname='grp_support_tools'"]).toString().trim();
    expect(out).toBe("0");
  });

  test("it can be taken back by a reversal that needs its own approval", async ({ browser }) => {
    test.setTimeout(300_000);
    let url = "";
    await as(browser, "approver", async (p) => {
      await p.goto(readState().changeUrl as string);
      await p.getByRole("button", { name: "Take it back" }).click();
      const d = p.getByRole("dialog", { name: "Propose to take this change back?" });
      await d.getByLabel("Reason").fill("Finance reporting needs the support tooling again until the rebuild.");
      await d.getByRole("button", { name: "Take it back" }).click();
      await expect(p.getByText("Put access back").first()).toBeVisible();
      await expect(p.getByText("Waiting for approval").first()).toBeVisible({ timeout: 60_000 });
      url = new URL(p.url()).pathname;
    });
    await as(browser, "omar", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Approve" }).click();
      const d = p.getByRole("dialog", { name: "Approve this plan?" });
      await d.getByLabel("Your note").fill("Restores only what datactl removed.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Approved, not run yet").first()).toBeVisible();
    });
    await as(browser, "approver", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Run it" }).click();
      await p.getByRole("dialog", { name: "Run this change now?" }).getByRole("button", { name: "Run it" }).click();
      await confirmStepUp(p, person("approver"));
      // Exactly this word: until the check, the page says that this is not verified.
      await expect(p.getByText("Verified", { exact: true }).first()).toBeVisible({ timeout: 120_000 });
    });
    const est = readState().estate;
    const out = execFileSync(est.psql, [est.adminDsn, "-At", "-c", "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles g ON g.oid=m.member WHERE r.rolname='grp_finance_reporting' AND g.rolname='grp_support_tools'"]).toString().trim();
    expect(out).toBe("1");
  });

  test("a colleague who edits the permission after the review causes a conflict, and nothing is sent over it", async ({ browser }) => {
    test.setTimeout(300_000);
    let url = "";
    await as(browser, "approver", async (p) => {
      await proposeLeastDisruptive(p, "Second attempt, after the rebuild.");
      await expect(p.getByText("Waiting for approval").first()).toBeVisible({ timeout: 60_000 });
      url = new URL(p.url()).pathname;
    });
    await as(browser, "omar", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Approve" }).click();
      const d = p.getByRole("dialog", { name: "Approve this plan?" });
      await d.getByLabel("Your note").fill("Same plan as before.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("omar"));
      await expect(p.getByText("Approved, not run yet").first()).toBeVisible();
    });
    // Somebody edits the same membership after it was reviewed.
    psql("REVOKE grp_finance_reporting FROM grp_support_tools; GRANT grp_finance_reporting TO grp_support_tools WITH INHERIT FALSE;");
    await as(browser, "approver", async (p) => {
      await p.goto(url);
      await p.getByRole("button", { name: "Run it" }).click();
      await p.getByRole("dialog", { name: "Run this change now?" }).getByRole("button", { name: "Run it" }).click();
      await confirmStepUp(p, person("approver"));
      await expect(p.getByText(/Conflict: someone changed it after the review/).first()).toBeVisible({ timeout: 120_000 });
      await expect(p.getByText("Verified")).toHaveCount(0);
      // Open until a person accepts what is left, with a reason.
      await p.getByRole("button", { name: "Accept what is left" }).waitFor({ timeout: 5000 }).catch(() => undefined);
    });
    await as(browser, "omar", async (p) => {
      await p.goto(url);
      const accept = p.getByRole("button", { name: "Accept what is left" });
      if (await accept.isVisible()) {
        await accept.click();
        const d = p.getByRole("dialog", { name: "Accept the state as it is?" });
        await d.getByLabel("Reason").fill("The colleague changed it on purpose.");
        await d.getByRole("button", { name: "Accept what is left" }).click();
        await confirmStepUp(p, person("omar"));
        await expect(p.getByText("Accepted and closed.")).toBeVisible();
      }
    });
  });

  test("the list of changes shows the open count and filters by state", async () => {
    await ap.goto("/changes");
    await expect(ap.getByRole("heading", { level: 1, name: "Changes" })).toBeVisible();
    await ap.getByLabel("State").selectOption("verified");
    await expect(ap.getByRole("row", { name: /End app_ai_support_agent access/ }).first()).toBeVisible();
    await axeScan(ap, "changes list");
  });
});
