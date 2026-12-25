import type { Browser, BrowserContext, Page } from "@playwright/test";
import { axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

let author: BrowserContext;
let ap: Page;

async function asApprover(browser: Browser, fn: (p: Page) => Promise<void>) {
  const c = await signedInContext(browser, "approver");
  const p = await c.newPage();
  await fn(p);
  await c.close();
}

test.describe.serial("policy from template to deployment", () => {
  test.beforeAll(async ({ browser }) => {
    author = await signedInContext(browser, "analyst");
    ap = await author.newPage();
  });
  test.afterAll(async () => {
    await author.close();
  });

  test("a template becomes a draft through the rule builder, next to its text", async () => {
    await ap.goto("/policies");
    await expect(ap.getByRole("heading", { name: "No policies yet" })).toBeVisible();
    await ap.getByRole("link", { name: "New policy" }).first().click();
    await expect(ap.getByRole("heading", { name: "Ready policies" })).toBeVisible();
    await axeScan(ap, "template gallery");
    await ap.getByRole("button", { name: "Show the rules in plain language" }).first().click();
    await expect(ap.getByText(/when the action is/).first()).toBeVisible();
    const card = ap.getByRole("listitem").filter({ has: ap.getByRole("heading", { name: "No restricted data to external models" }) });
    await card.getByRole("button", { name: "Use this template" }).click();

    await expect(ap.getByRole("heading", { level: 1, name: "Create the policy" })).toBeVisible();
    await expect(ap.getByText("No errors. The server accepts this policy.")).toBeVisible();
    // The equivalent text is shown next to the builder.
    await expect(ap.getByRole("heading", { name: "The same policy as text" })).toBeVisible();
    await expect(ap.getByRole("region", { name: "The same policy as text" })).toContainText("schema: datactl.policy/v1");
    // Each rule is also written in plain language by the server.
    await expect(ap.getByText(/Restricted data never goes to an external model/).first()).toBeVisible();
    await axeScan(ap, "policy builder");

    // Edit one rule with the builder: the text follows.
    await ap.getByRole("button", { name: /Show the details: restricted-not-to-external-model/ }).click();
    await ap.getByLabel("What it does, in a few words").first().fill("Restricted data never reaches an outside model");
    await expect(ap.getByRole("region", { name: "The same policy as text" })).toContainText("Restricted data never reaches an outside model");
    // Add a rule built from facts; an invalid one is explained by the live check.
    await ap.getByRole("button", { name: "Add a rule" }).click();
    await expect(ap.getByText(/rule-5|rule-\d/).first()).toBeVisible();

    // The text view edits the same document.
    await ap.getByRole("button", { name: "Edit the text" }).click();
    const box = ap.getByLabel("The same policy as text");
    await expect(box).toHaveValue(/Restricted data never reaches an outside model/);
    await ap.getByRole("button", { name: "Builder" }).click();
    await expect(ap.getByText(/rule-\d/).first()).toBeVisible();

    await ap.getByLabel("What this revision is for").fill("First draft from the ready template");
    await ap.getByRole("button", { name: "Save as a draft" }).click();
    await expect(ap.getByRole("heading", { level: 1, name: /revision 1/ })).toBeVisible();
    await expect(ap.getByText("Draft. Nothing is enforced")).toBeVisible();
    writeState({ policyUrl: new URL(ap.url()).pathname });
  });

  test("a bad rule is explained and cannot be saved", async () => {
    const url = readState().policyUrl as string;
    await ap.goto(url.replace(/\/revisions\/\d+$/, "/edit"));
    await ap.getByRole("button", { name: "Add a rule" }).click();
    // Give the new rule the id of an existing one: the live check refuses a duplicate.
    await ap.getByRole("button", { name: /Show the details: rule-\d+/ }).last().click();
    await ap.getByLabel("Rule id").last().fill("restricted-not-to-external-model");
    await expect(ap.getByText(/error/i).first()).toBeVisible({ timeout: 15_000 });
    await expect(ap.getByRole("button", { name: "Save as a new draft" })).toBeDisabled();
  });

  test("the draft can be simulated, and the author proposes it", async () => {
    await ap.goto(readState().policyUrl as string);
    await expect(ap.getByRole("heading", { name: "Rules in plain language" })).toBeVisible();
    await ap.getByRole("button", { name: "Run the simulation" }).click();
    await expect(ap.getByText(/No recorded decisions in this period/)).toBeVisible();
    await ap.getByRole("button", { name: "Propose for approval" }).click();
    await ap.getByRole("dialog").getByRole("button", { name: "Propose for approval" }).click();
    await expect(ap.getByText("Proposed. Someone else can now approve it.")).toBeVisible();
    // Separation of duties is explained to the author.
    await expect(ap.getByText("Someone else has to decide")).toBeVisible();
    await expect(ap.getByText(/you cannot approve or reject it/)).toBeVisible();
    await expect(ap.getByRole("button", { name: "Approve" })).toHaveCount(0);
    await axeScan(ap, "revision, proposed");
  });

  test("a second person approves it", async ({ browser }) => {
    await asApprover(browser, async (p) => {
      await p.goto(readState().policyUrl as string);
      await expect(p.getByRole("heading", { name: "Decide on this revision" })).toBeVisible();
      await p.getByRole("button", { name: "Approve" }).first().click();
      const d = p.getByRole("dialog", { name: "Approve" });
      await d.getByLabel("Your note").fill("Reviewed the rules and the plain language text.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("approver"));
      await expect(p.getByText("Approved.").first()).toBeVisible();
      await expect(p.getByText(/Approved\. It can now be deployed/)).toBeVisible();
    });
  });

  test("the author deploys it in observe mode, and the group shows what it runs", async () => {
    await ap.goto(readState().policyUrl as string);
    await expect(ap.getByText(/Approved\. It can now be deployed/)).toBeVisible();
    await ap.getByRole("button", { name: "Deploy" }).click();
    const d = ap.getByRole("dialog", { name: "Deploy to a gateway group" });
    await expect(d.getByRole("radio", { name: /Observe/ })).toBeChecked();
    await expect(d.getByText(/now runs|runs no policy yet/)).toBeVisible();
    await d.getByLabel("Reason").fill("Watch the effect first");
    await d.getByRole("button", { name: "Deploy", exact: true }).click();
    await confirmStepUp(ap, person("analyst"));
    await expect(ap.getByText(/Deployed\./)).toBeVisible();
    await ap.goto("/gateway");
    const group = ap.getByRole("heading", { name: "default" });
    await expect(group).toBeVisible();
    await expect(ap.getByText("No restricted data to external models").first()).toBeVisible();
    await expect(ap.getByRole("table", { name: "Rollout history" })).toContainText("Deployed");
    await axeScan(ap, "gateway overview");
  });

  test("a second revision is compared, approved, deployed and rolled back", async ({ browser }) => {
    const url = readState().policyUrl as string;
    await ap.goto(url.replace(/\/revisions\/\d+$/, "/edit"));
    await ap.getByRole("button", { name: /Show the details: restricted-not-to-external-model/ }).click();
    await ap.getByLabel("Owner").first().fill("security-team");
    await ap.getByLabel("What changed and why").fill("Name the owning team");
    await ap.getByRole("button", { name: "Save as a new draft" }).click();
    await expect(ap.getByRole("heading", { level: 1, name: /revision 2/ })).toBeVisible();
    await expect(ap.getByRole("heading", { name: /What changed since revision 1/ })).toBeVisible();
    await expect(ap.getByText(/security-team|owner/i).first()).toBeVisible();
    await ap.getByRole("button", { name: "Propose for approval" }).click();
    await ap.getByRole("dialog").getByRole("button", { name: "Propose for approval" }).click();
    await expect(ap.getByText("Proposed. Someone else can now approve it.")).toBeVisible();
    await asApprover(browser, async (p) => {
      await p.goto(url.replace(/\/revisions\/\d+$/, "/revisions/2"));
      await p.getByRole("button", { name: "Approve" }).first().click();
      const d = p.getByRole("dialog", { name: "Approve" });
      await d.getByLabel("Your note").fill("Owner added, nothing else changed.");
      await d.getByRole("button", { name: "Approve" }).click();
      await confirmStepUp(p, person("approver"));
      await expect(p.getByText(/Approved\. It can now be deployed/)).toBeVisible();
    });
    await ap.reload();
    await ap.getByRole("button", { name: "Deploy" }).click();
    const d = ap.getByRole("dialog", { name: "Deploy to a gateway group" });
    await d.getByRole("radio", { name: /Enforce/ }).check();
    await expect(d.getByText(/It will run revision 2/)).toBeVisible();
    await d.getByLabel("Reason").fill("Observe mode showed no surprises");
    await d.getByRole("button", { name: "Deploy", exact: true }).click();
    await confirmStepUp(ap, person("analyst"));
    await expect(ap.getByText(/Deployed\./)).toBeVisible();

    await ap.goto("/gateway");
    await expect(ap.getByText("Enforce").first()).toBeVisible();
    const row = ap.getByRole("row", { name: /Revision 1/ }).filter({ hasText: "Deployed" });
    await row.getByRole("button", { name: "Roll back to this" }).click();
    const rb = ap.getByRole("dialog", { name: "Deploy to a gateway group" });
    await expect(rb.getByRole("checkbox", { name: /rollback to a revision/ })).toBeChecked();
    await rb.getByLabel("Reason").fill("Back to the first revision while we check the owner field");
    await rb.getByRole("button", { name: "Deploy", exact: true }).click();
    await confirmStepUp(ap, person("analyst"));
    await expect(ap.getByText(/Deployed\./)).toBeVisible();
    await expect(ap.getByRole("row", { name: /Rolled back/ })).toBeVisible();
  });
});
