import { axeScan, expect, signIn, person, test } from "./helpers";

// The same console in the other engines: sign in with the second factor, then the screens that differ most between engines
// (native dialog, form controls, sticky table columns, the rule builder).
test.describe("another engine", () => {
  test("sign in, sources, policy builder and a dialog work and pass axe", async ({ page, browserName }) => {
    test.setTimeout(240_000);
    await signIn(page, person("analyst"));
    await page.goto("/sources");
    await expect(page.getByRole("heading", { level: 1, name: "Sources" })).toBeVisible();
    await axeScan(page, `sources in ${browserName}`);
    await page.goto("/policies/new");
    await expect(page.getByRole("heading", { name: "Ready policies" })).toBeVisible();
    await page.getByRole("button", { name: "Use this template" }).first().click();
    await expect(page.getByText("No errors. The server accepts this policy.")).toBeVisible();
    await axeScan(page, `builder in ${browserName}`);
    await page.goto("/account/tokens");
    await page.getByRole("button", { name: "Create a token" }).click();
    const d = page.getByRole("dialog", { name: "Create a token" });
    await expect(d).toBeVisible();
    await d.getByLabel("Name", { exact: true }).fill("x");
    await page.keyboard.press("Escape");
    await expect(d).toBeHidden();
  });
});
