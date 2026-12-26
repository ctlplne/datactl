import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { axeScan, expect, freshCode, noteUsed, setTheme, test, totpAt } from "./helpers";
import { readState, setPerson } from "./state";

// Exercise the operator command on demand. Do not copy the one-time code
// into the saved fixture or include its contents in a failed assertion.
function hostCode() {
  const { estate, work } = readState();
  const result = spawnSync(path.join(estate.bin, "datactl"), ["setup-code", "--data", path.join(work, "data")], {
    encoding: "utf8", timeout: 20_000, maxBuffer: 4096,
  });
  if (result.status !== 0 || !result.stdout.trim()) throw new Error("Could not read the private setup code");
  const code = result.stdout.trim();
  if (readFileSync(path.join(work, "server.log"), "utf8").includes(code)) throw new Error("Setup code reached service logs");
  return code;
}

test.describe.serial("first run", () => {
  test("an unclaimed installation sends a stranger to sign in, and offers setup", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/signin/);
    await expect(page.getByRole("link", { name: "Set it up now" })).toBeVisible();
    await axeScan(page, "sign in (light)");
    await setTheme(page, "dark");
    await axeScan(page, "sign in (dark)");
  });

  test("the setup code is checked", async ({ page }) => {
    await page.goto("/setup");
    await page.getByLabel("Setup code").fill("dctl_clm_wrong");
    await page.getByLabel("Organisation name").fill("Halden Outfitters");
    await page.getByLabel("Your name").fill("Ada Okafor");
    await page.getByLabel("Email address").fill("ada@halden.example");
    await page.getByLabel("Password", { exact: true }).fill("correct horse battery staple");
    await page.getByLabel("Repeat the password").fill("correct horse battery staple");
    await page.getByRole("button", { name: "Create the administrator" }).click();
    await expect(page.getByRole("alert")).toContainText("setup code is not valid");
    // Nothing the person typed is lost.
    await expect(page.getByLabel("Organisation name")).toHaveValue("Halden Outfitters");
  });

  test("short and mismatched passwords are explained before anything is sent", async ({ page }) => {
    await page.goto("/setup");
    await expect(page.getByLabel("Setup code")).toHaveAttribute("type", "password");
    await page.getByLabel("Setup code").fill(hostCode());
    await page.getByLabel("Organisation name").fill("Halden Outfitters");
    await page.getByLabel("Your name").fill("Ada Okafor");
    await page.getByLabel("Email address").fill("ada@halden.example");
    await page.getByLabel("Password", { exact: true }).fill("short");
    await page.getByLabel("Repeat the password").fill("different");
    await page.getByRole("button", { name: "Create the administrator" }).click();
    await expect(page.getByText("Use at least 12 characters.")).toBeVisible();
    await expect(page.getByText("The two passwords are not the same.")).toBeVisible();
  });

  test("create the administrator, set up the authenticator and keep the recovery codes", async ({ page }) => {
    const password = "correct horse battery staple";
    await page.goto("/setup");
    await axeScan(page, "setup, step 1");
    await expect(page.getByLabel("Setup code")).toHaveAttribute("type", "password");
    await page.getByLabel("Setup code").fill(hostCode());
    await page.getByLabel("Organisation name").fill("Halden Outfitters");
    await page.getByLabel("Your name").fill("Ada Okafor");
    await page.getByLabel("Email address").fill("ada@halden.example");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByLabel("Repeat the password").fill(password);
    await page.getByRole("button", { name: "Create the administrator" }).click();

    await expect(page.getByText("Step 2 of 3")).toBeVisible();
    await page.getByRole("button", { name: "Create an authenticator secret" }).click();
    const qr = page.getByRole("img", { name: "QR code for your authenticator app" });
    await expect(qr).toBeVisible();
    // The code is drawn in the browser: vector paths, no image file, no request to anywhere.
    expect(await qr.locator("path").count()).toBeGreaterThan(0);
    const secret = (await page.locator("pre").first().innerText()).trim();
    expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
    await axeScan(page, "setup, authenticator");

    await page.getByLabel("6 digit code").fill("000000");
    await page.getByRole("button", { name: "Turn on the authenticator" }).click();
    await expect(page.getByRole("alert")).toContainText("not right");

    await page.getByLabel("6 digit code").fill(await freshCode(secret));
    await page.getByRole("button", { name: "Turn on the authenticator" }).click();
    noteUsed(secret);

    await expect(page.getByText("Step 3 of 3")).toBeVisible();
    await expect(page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")).toHaveCount(10);
    const cont = page.getByRole("button", { name: "Continue" });
    await expect(cont).toBeDisabled();
    await page.getByLabel("I have saved these codes somewhere safe").check();
    await axeScan(page, "setup, recovery codes");
    await cont.click();

    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    setPerson("admin", { name: "Ada Okafor", email: "ada@halden.example", password, secret });
    // An empty installation shows first steps, not zeros.
    await expect(page.getByRole("heading", { name: "First steps" })).toBeVisible();
    await expect(page.getByRole("list", { name: "First steps" }).getByRole("listitem")).toHaveCount(5);
    await expect(page.getByText("Connect your first data source")).toBeVisible();
  });

  test("setup is closed once the administrator exists", async ({ page }) => {
    await page.goto("/setup");
    await expect(page.getByRole("heading", { name: "This installation is already set up" })).toBeVisible();
  });

  test("sign in failures say what to do and keep what was typed", async ({ page }) => {
    await page.goto("/signin");
    await page.getByLabel("Email address").fill("ada@halden.example");
    await page.getByLabel("Password", { exact: true }).fill("not the password at all");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert")).toContainText("email address or password is not right");
    await expect(page.getByLabel("Email address")).toHaveValue("ada@halden.example");
  });

  test("a wrong second factor code is refused, the right one lets the person in", async ({ page }) => {
    const p = readState().people.admin;
    await page.goto("/signin");
    await page.getByLabel("Email address").fill(p.email);
    await page.getByLabel("Password", { exact: true }).fill(p.password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/factor/);
    await axeScan(page, "second factor");
    await page.getByLabel("Authenticator or recovery code").fill("123456");
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText("not accepted");
    await page.getByLabel("Authenticator or recovery code").fill(await freshCode(p.secret as string));
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    void totpAt;
  });
});
