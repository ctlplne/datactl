import type { BrowserContext, Page } from "@playwright/test";
import { acceptInvite, axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { type Person } from "./state";

let ctx: BrowserContext;
let page: Page;

async function invite(p: Person, roles: string[]): Promise<string> {
  await page.goto("/people");
  await page.getByRole("button", { name: "Invite a person" }).click();
  const dialog = page.getByRole("dialog", { name: "Invite a person" });
  await dialog.getByLabel("Name", { exact: true }).fill(p.name);
  await dialog.getByLabel("Email address").fill(p.email);
  if (!roles.includes("Viewer")) await dialog.getByRole("checkbox", { name: /^Viewer/ }).uncheck();
  for (const r of roles) await dialog.getByRole("checkbox", { name: new RegExp(`^${r}`) }).check();
  await dialog.getByRole("button", { name: "Create the invitation" }).click();
  await confirmStepUp(page, person("admin"));
  const secret = page.getByRole("dialog", { name: new RegExp(`Send this link to ${p.name}`) });
  await expect(secret).toBeVisible();
  const link = (await secret.locator("pre").innerText()).trim();
  expect(link).toContain("/invite#");
  await secret.getByLabel("I have copied it and stored it safely").check();
  await secret.getByRole("button", { name: "Done" }).click();
  return link;
}

test.describe.serial("people and roles", () => {
  test.beforeAll(async ({ browser }) => {
    ctx = await signedInContext(browser, "admin");
    page = await ctx.newPage();
  });
  test.afterAll(async () => {
    await ctx.close();
  });

  test("an administrator invites three people with different roles", async ({ browser }) => {
    test.setTimeout(240_000);
    const people: [string, Person, string[]][] = [
      ["analyst", { name: "Sam Rivera", email: "sam@halden.example", password: "violet lantern sails home" }, ["Security analyst", "Policy author", "AI developer"]],
      ["approver", { name: "Priya Nair", email: "priya@halden.example", password: "amber orchard keeps time" }, ["Independent approver"]],
      ["viewer", { name: "Vic Tran", email: "vic@halden.example", password: "quiet harbor lights green" }, ["Viewer"]],
    ];
    for (const [key, p, roles] of people) {
      const link = await invite(p, roles);
      await acceptInvite(browser, key, link, p);
    }
    await page.goto("/people");
    await expect(page.getByRole("link", { name: "Sam Rivera" })).toHaveCount(0);
    await expect(page.getByText("sam@halden.example")).toBeVisible();
    await axeScan(page, "people");
  });

  test("roles can be changed for others but not for oneself", async () => {
    await page.goto("/people");
    await page.getByRole("button", { name: "Roles: Ada Okafor" }).click();
    await expect(page.getByText("You cannot change your own roles")).toBeVisible();
    await expect(page.getByRole("button", { name: "Save roles" })).toBeDisabled();
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("button", { name: "Roles: Vic Tran" }).click();
    await expect(page.getByText(/After this, Vic Tran will have: viewer\./)).toBeVisible();
    await page.getByRole("button", { name: "Cancel" }).click();
  });

  test("a person with the viewer role is told what they cannot do and which role can", async ({ browser }) => {
    const vctx = await signedInContext(browser, "viewer");
    const vp = await vctx.newPage();
    await vp.goto("/audit");
    await expect(vp.getByRole("heading", { name: "You do not have access to this" })).toBeVisible();
    await expect(vp.getByText("Your account does not include the permission audit.read.")).toBeVisible();
    await expect(vp.getByText(/These roles include it:.*Auditor/)).toBeVisible();
    await vp.goto("/people");
    await expect(vp.getByRole("heading", { name: "You do not have access to this" })).toBeVisible();
    // Navigation says which areas are closed, instead of hiding them.
    await expect(vp.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /Audit/ })).toContainText("Needs a role you do not have");
    await vp.goto("/policies");
    await expect(vp.getByRole("link", { name: "New policy" })).toHaveCount(0);
    await expect(vp.getByText(/Needs the permission policies.author\. Roles with it:/)).toBeVisible();
    await vp.goto("/sources");
    await expect(vp.getByRole("link", { name: "Add a source" })).toHaveCount(0);
    await expect(vp.getByText(/Needs the permission sources.manage\./)).toBeVisible();
    await axeScan(vp, "denied page");
    await vctx.close();
  });
});
