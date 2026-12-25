import { execFileSync } from "node:child_process";
import type { BrowserContext, Page } from "@playwright/test";
import { axeScan, expect, readStateKey, signedInContext, test } from "./helpers";

let ctx: BrowserContext;
let page: Page;

test.describe.serial("connect a source and see the first findings", () => {
  test.beforeAll(async ({ browser }) => {
    ctx = await signedInContext(browser, "admin");
    page = await ctx.newPage();
  });
  test.afterAll(async () => {
    await ctx.close();
  });

  test("the wizard shows what will be read, kept and never sent before any scan", async () => {
    const est = readStateKey().estate;
    await page.goto("/sources");
    await expect(page.getByRole("heading", { name: "No sources yet" })).toBeVisible();
    await page.getByRole("link", { name: "Add a source" }).first().click();

    // Step 1: the kind comes from what the server offers.
    await expect(page.getByRole("heading", { level: 1, name: "Add a source" })).toBeVisible();
    await page.getByRole("radio", { name: /PostgreSQL/ }).check();
    await page.getByRole("button", { name: "Next" }).click();

    // Step 2: the exact least-privilege grants are listed before any connection is made.
    await expect(page.getByText("Create the read-only account first")).toBeVisible();
    await expect(page.getByText("CREATE ROLE datactl_scan").first()).toBeVisible();
    await page.getByRole("button", { name: "Next" }).click(); // required fields are checked first
    await expect(page.getByText("Name is required")).toBeVisible();
    await page.getByLabel("Name", { exact: true }).fill("Halden app database");
    await page.getByLabel("Host or hosts").fill("127.0.0.1");
    await page.getByLabel("Default port").fill(String(est.pgPort));
    await page.getByLabel("Database", { exact: true }).fill(est.dbName);
    await page.getByLabel("User", { exact: true }).fill(est.dbUser);
    await page.getByLabel("TLS mode").selectOption("disable");
    await page.getByLabel("Password", { exact: true }).fill(est.dbPassword);
    await axeScan(page, "wizard connection step");
    await page.getByRole("button", { name: "Next" }).click();

    // Scope, then load budget and schedule.
    await expect(page.getByText("How much to read")).toBeVisible();
    await page.getByRole("button", { name: "Next" }).click();
    await page.getByLabel("Bytes per second").fill("2000");
    await page.getByLabel("How often to scan").selectOption("manual");
    await page.getByRole("button", { name: "Add a quiet window" }).click();
    await page.getByLabel("Time zone", { exact: true }).fill("Not/AZone");
    await expect(page.getByText("Use a time zone name such as Europe/Berlin or UTC.")).toBeVisible();
    await page.getByRole("button", { name: "Remove this window" }).click();
    await axeScan(page, "wizard load step");
    await page.getByRole("button", { name: "Next" }).click();

    // Nothing is saved until the person says so; then the check shows the data flow and the load.
    await expect(page.getByText("Nothing has been saved yet")).toBeVisible();
    await page.getByRole("button", { name: "Save the draft and check the connection" }).click();
    await expect(page.getByRole("heading", { name: "What a scan does with the data" })).toBeVisible();
    await expect(page.getByText("What never leaves the source")).toBeVisible();
    await expect(page.getByText("matched values")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Expected load" })).toBeVisible();
    await expect(page.getByText(/About \d+ objects to list/)).toBeVisible();
    // The lab role cannot read one schema: the report says exactly which privileges are missing.
    await expect(page.getByRole("heading", { name: "Missing privileges" })).toBeVisible();
    await axeScan(page, "wizard check result");
  });

  test("a scan can be watched, survives a refresh and can be cancelled", async () => {
    await page.getByRole("button", { name: "Start the first scan" }).click();
    await expect(page.getByRole("heading", { name: "Scan progress" })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("heading", { name: "Scan progress" })).toBeVisible();
    await page.getByRole("button", { name: "Cancel the scan" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Cancel the scan" }).click();
    await expect(page.getByText("The scan was cancelled.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Scan progress" })).toBeHidden({ timeout: 30_000 });
  });

  test("settings can be changed, and a change made by someone else is not lost", async ({ browser }) => {
    const url = page.url();
    await page.getByRole("main").getByRole("link", { name: "Settings", exact: true }).click();
    await expect(page.getByText("Changing the address or account")).toBeVisible();
    // The stored password stays unless the person replaces it.
    await expect(page.getByRole("radio", { name: "Keep the stored value" })).toBeChecked();
    await page.getByLabel("Bytes per second").fill("");
    await page.getByLabel("Description").first().fill("Application database of the shop");

    // Another administrator saves first.
    const other = await browser.newContext({ baseURL: readStateKey().url, storageState: await ctx.storageState() });
    const op = await other.newPage();
    await op.goto(url.replace(/\/$/, "") + "/edit");
    await op.getByLabel("Description").first().fill("Changed by a colleague");
    await op.getByRole("button", { name: "Save changes" }).click();
    await expect(op.getByText("Saved.")).toBeVisible();
    await other.close();

    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(page.getByText("Someone else changed this source")).toBeVisible();
    // What was typed is still there.
    await expect(page.getByLabel("Description").first()).toHaveValue("Application database of the shop");
    await page.getByRole("button", { name: "Load the current version and keep my entries" }).click();
    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(page.getByText("Saved.")).toBeVisible();
  });

  test("the first scan finishes with distinct coverage states and a first finding", async () => {
    await page.getByRole("link", { name: "Overview" }).click();
    await page.getByRole("button", { name: "Start a scan" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Start the scan" }).click();
    await expect(page.getByRole("heading", { name: "Scan progress" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Scan progress" })).toBeHidden({ timeout: 80_000 });
    await expect(page.getByText(/\d+ inspected/).first()).toBeVisible();
    await expect(page.getByText(/\d+ unreadable/).first()).toBeVisible();
    await page.getByRole("link", { name: "Scans", exact: true }).click();
    await expect(page.getByText("Finished with gaps").first()).toBeVisible();
    await expect(page.getByText(/Some objects could not be read, so the result is partial/).first()).toBeVisible();
    await page.goto("/explore");
    await expect(page.getByRole("link", { name: /payment: pan/ }).first()).toBeVisible();
    await expect(page.getByText("never keeps or shows the values it matched")).toBeVisible();
  });

  test("activation waits for a clean check; after the grant is made the source is activated with a reason", async () => {
    await page.goto("/sources");
    await page.getByRole("link", { name: "Halden app database" }).click();
    let dialog = page.getByRole("dialog");

    // The person with access to the database makes the grant the check asked for, outside datactl.
    const est = readStateKey().estate;
    execFileSync(est.psql, [est.adminDsn, "-v", "ON_ERROR_STOP=1", "-c", `GRANT USAGE ON SCHEMA lab TO ${est.dbUser}; GRANT SELECT ON ALL TABLES IN SCHEMA lab TO ${est.dbUser};`], { stdio: "pipe" });
    await page.getByRole("button", { name: "Check connection" }).click();
    await expect(page.getByText("The account can read what datactl needs.")).toBeVisible();

    await page.getByRole("button", { name: "Activate" }).click();
    dialog = page.getByRole("dialog");
    await expect(dialog.getByText("Scheduled scans run according to the schedule")).toBeVisible();
    await dialog.getByLabel("Reason").fill("Ready for daily use");
    await dialog.getByRole("button", { name: "Activate" }).click();
    await expect(page.getByText("The source is now active.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Pause" })).toBeVisible();
  });
});
