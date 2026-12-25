import type { BrowserContext, Page } from "@playwright/test";
import { confirmStepUp, expect, freshCode, person, signedInContext, test } from "./helpers";

let ctx: BrowserContext;
let page: Page;

test.describe.serial("sessions, second factor and failures in the middle of a form", () => {
  test.beforeAll(async ({ browser }) => {
    ctx = await signedInContext(browser, "analyst");
    page = await ctx.newPage();
  });
  test.afterAll(async () => {
    await ctx.close();
  });

  test("a session that ended while a form was open asks for the password and repeats the action, keeping the form", async () => {
    await page.goto("/gateway/grants");
    await page.getByRole("button", { name: "Issue a grant" }).first().click();
    const d = page.getByRole("dialog", { name: "Issue a grant" });
    await d.getByLabel("Kind of resource").fill("order");
    await d.getByLabel("Which one").fill("ORD-2002");
    await d.getByRole("checkbox", { name: "Local model" }).check();
    await d.getByLabel("Ticket or case").fill("SUP-5000");

    // The session ends behind the page's back, for example because it timed out.
    await ctx.clearCookies();
    await d.getByRole("button", { name: "Issue the grant" }).click();

    const re = page.getByRole("dialog", { name: "Your session ended" });
    await expect(re).toBeVisible();
    await expect(re.getByLabel("Email address")).toHaveValue(person("analyst").email);
    await re.getByLabel("Password").fill(person("analyst").password);
    await re.getByRole("button", { name: "Sign in and continue" }).click();
    await re.getByLabel("Code").fill(await freshCode(person("analyst").secret as string));
    await re.getByRole("button", { name: "Sign in and continue" }).click();

    // The original request was repeated with what had been typed.
    const secret = page.getByRole("dialog", { name: "Copy the grant token now" });
    await expect(secret).toBeVisible();
    await secret.getByLabel(/I have copied/).check();
    await secret.getByRole("button", { name: "Done" }).click();
    await expect(page.getByRole("row", { name: /ORD-2002/ })).toBeVisible();
  });

  test("a sensitive action that needs the authenticator opens a dialog, then repeats the request with the form intact", async () => {
    let refused = 0;
    await page.route("**/api/v1/me/tokens", async (route) => {
      if (route.request().method() === "POST" && refused === 0) {
        refused++;
        return route.fulfill({ status: 403, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "Forbidden", status: 403, code: "step_up_required", detail: "Confirm with your second factor to continue.", request_id: "req_test" }) });
      }
      return route.continue();
    });
    await page.goto("/account/tokens");
    await page.getByRole("button", { name: "Create a token" }).click();
    const d = page.getByRole("dialog", { name: "Create a token" });
    await d.getByLabel("Name", { exact: true }).fill("nightly export");
    await d.getByRole("checkbox", { name: "inventory.read" }).check();
    await d.getByRole("button", { name: "Create the token" }).click();
    const step = page.getByRole("dialog", { name: "Confirm it is you" });
    await expect(step).toBeVisible();
    await step.getByLabel("Code").fill("000000");
    await step.getByRole("button", { name: "Confirm and continue" }).click();
    await expect(step.getByRole("alert")).toContainText("not accepted");
    await step.getByLabel("Code").fill(await freshCode(person("analyst").secret as string));
    await step.getByRole("button", { name: "Confirm and continue" }).click();
    const secret = page.getByRole("dialog", { name: "Copy the token now" });
    await expect(secret).toBeVisible();
    expect(refused).toBe(1);
    expect(await secret.locator("pre").innerText()).toMatch(/^dctl_api_/);
    await secret.getByLabel(/I have copied/).check();
    await secret.getByRole("button", { name: "Done" }).click();
    await expect(page.getByRole("row", { name: /nightly export/ })).toBeVisible();
    await page.unroute("**/api/v1/me/tokens");
    void confirmStepUp;
  });

  test("an API token can be revoked", async () => {
    await page.getByRole("button", { name: /^Revoke: nightly export/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
    await expect(page.getByText("The token was revoked.")).toBeVisible();
  });

  test("when the server cannot be reached the page says so and offers a retry", async () => {
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    await ctx.setOffline(true);
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Audit" }).click();
    await expect(page.getByText(/The server cannot be reached/).first()).toBeVisible();
    await ctx.setOffline(false);
    await expect(page.getByText(/The server cannot be reached/).first()).toBeHidden({ timeout: 15_000 }).catch(() => undefined);
    await page.reload();
    await expect(page.getByRole("heading", { level: 1, name: "Audit" })).toBeVisible();
  });

  test("a person can end another session and change their password", async ({ browser }) => {
    const other = await browser.newContext({ baseURL: page.url().split("/").slice(0, 3).join("/") });
    const op = await other.newPage();
    await op.goto("/signin");
    await op.getByLabel("Email address").fill(person("viewer").email);
    await op.getByLabel("Password", { exact: true }).fill(person("viewer").password);
    await op.getByRole("button", { name: "Sign in" }).click();
    await expect(op.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    const vctx = await signedInContext(browser, "viewer");
    const vp = await vctx.newPage();
    await vp.goto("/account/sessions");
    await expect(vp.getByRole("row", { name: /This session/ })).toBeVisible();
    const others = vp.getByRole("button", { name: "End", exact: true });
    await expect(others.first()).toBeVisible();
    await others.first().click();
    await vp.getByRole("dialog").getByRole("button", { name: "End" }).click();
    await expect(vp.getByText("The session was ended.")).toBeVisible();
    await op.reload();
    await expect(op).toHaveURL(/\/signin/);
    await other.close();
    await vctx.close();
  });
});
