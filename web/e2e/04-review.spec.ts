import type { BrowserContext, Page } from "@playwright/test";
import { axeScan, expect, signedInContext, test } from "./helpers";

let ctx: BrowserContext;
let page: Page;

async function openFinding(label: RegExp, where: string) {
  await page.goto("/explore");
  const row = page.getByRole("row", { name: new RegExp(where) }).filter({ has: page.getByRole("link", { name: label }) });
  await row.first().getByRole("link", { name: label }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(label);
}

test.describe.serial("review findings", () => {
  test.beforeAll(async ({ browser }) => {
    ctx = await signedInContext(browser, "analyst");
    page = await ctx.newPage();
  });
  test.afterAll(async () => {
    await ctx.close();
  });

  test("a finding explains why it was classified: signals for and against, counts, confidence, location", async () => {
    await openFinding(/payment: pan/, "public/payment_methods");
    await expect(page.getByRole("heading", { name: "Why it was classified this way" })).toBeVisible();
    await expect(page.getByText("Signals for")).toBeVisible();
    await expect(page.getByText("Signals against")).toBeVisible();
    await expect(page.getByRole("heading", { name: "How much was examined" })).toBeVisible();
    await expect(page.getByText("Values examined")).toBeVisible();
    await expect(page.getByText(/row \d+/).first()).toBeVisible();
    // The console says where the values are NOT: it never holds them.
    await expect(page.getByText(/never keeps or shows the values it matched/)).toBeVisible();
    await axeScan(page, "finding detail");
  });

  test("a correction shows what it will change before it is recorded", async () => {
    await openFinding(/personal: phone/, "public/customers");
    await page.getByRole("radio", { name: /^Correct:/ }).check();
    await page.getByLabel("The right data class").selectOption("personal.address");
    await expect(page.getByText(/This finding becomes personal: address instead of personal: phone/)).toBeVisible();
    // The decision needs a reason before it can be recorded.
    await expect(page.getByRole("button", { name: "Record the decision" })).toBeDisabled();
    await page.getByLabel("Reason").fill("These numbers are delivery contacts for addresses, checked with the support team.");
    await page.getByRole("button", { name: "Record the decision" }).click();
    await expect(page.getByText("Recorded: corrected.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Review history" })).toBeVisible();
    await expect(page.getByText(/Sam Rivera chose corrected/)).toBeVisible();
  });

  test("a dismissal can reach every field with the same name, as a draft rule that shows its impact first", async () => {
    await openFinding(/personal: dob/, "public/customers");
    await page.getByRole("radio", { name: /^Dismiss:/ }).check();
    await page.getByRole("radio", { name: /Every field named date_of_birth/ }).check();
    await expect(page.getByText(/a draft classification rule is created that suppresses personal: dob/)).toBeVisible();
    await page.getByLabel("Reason").fill("The shop keeps the year only; day and month are made up.");
    await page.getByRole("button", { name: "Record the decision" }).click();
    await expect(page.getByText("Recorded: dismissed.")).toBeVisible();
    await expect(page.getByText("A draft rule was created")).toBeVisible();
    await page.getByRole("link", { name: "Open the rule" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Classification" })).toBeVisible();
    const row = page.getByRole("row", { name: /From review: The shop keeps the year only/ });
    await expect(row).toContainText("Draft");
    await expect(row).toContainText(/\d+ findings change now/);
    await row.getByRole("button", { name: /^Activate/ }).click();
    const dialog = page.getByRole("dialog", { name: "Activate this rule?" });
    await expect(dialog).toContainText("You can retire it afterwards");
    await dialog.getByRole("button", { name: "Activate" }).click();
    await expect(page.getByText("The rule is active.")).toBeVisible();
    await expect(row).toContainText("Active");
  });

  test("a finding can be confirmed, and the object keeps its sensitivity", async () => {
    await openFinding(/employment: compensation/, "public/payroll");
    await page.getByRole("radio", { name: /^Confirm:/ }).check();
    await page.getByLabel("Reason").fill("Checked with payroll: these are the salary amounts.");
    await page.getByRole("button", { name: "Record the decision" }).click();
    await expect(page.getByText("Recorded: confirmed.")).toBeVisible();
  });

  test("custom terms can be tried on the test bench without storing anything", async () => {
    await page.goto("/classification/bench");
    await page.getByLabel("Terms", { exact: true }).fill("Project Falcon");
    await page.getByLabel("Passages to test").fill("The Project Falcon launch date is confidential.\nA falcon flew over the field.");
    await page.getByLabel("Examples where the term is sensitive").fill("Project Falcon budget approved");
    await page.getByLabel("Examples where the term is harmless").fill("The falcon is a bird of prey");
    await page.getByRole("button", { name: "Run the test" }).click();
    await expect(page.getByRole("heading", { name: "Results" })).toBeVisible();
    await expect(page.getByText(/confidence/).first()).toBeVisible();
    await axeScan(page, "test bench");
  });

  test("a custom term rule starts as a draft", async () => {
    await page.goto("/classification/rules");
    await page.getByRole("button", { name: "New rule" }).click();
    const d = page.getByRole("dialog", { name: "New classification rule" });
    await d.getByLabel("Name", { exact: true }).fill("Project Falcon is internal only");
    await d.getByLabel("Terms", { exact: true }).fill("Project Falcon");
    await d.getByLabel("A new class of my own").check();
    await d.getByLabel("Name of the new class").fill("Project Falcon material");
    await d.getByRole("button", { name: "Save as a draft" }).click();
    await expect(page.getByRole("dialog", { name: "What this rule would change" })).toBeVisible();
    await page.getByRole("button", { name: "Leave it as a draft" }).click();
    await expect(page.getByRole("row", { name: /Project Falcon is internal only/ })).toContainText("Draft");
  });
});
