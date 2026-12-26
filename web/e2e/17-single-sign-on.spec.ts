import { createServer, type Server } from "node:http";
import { execFileSync } from "node:child_process";
import { createSign, generateKeyPairSync } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { api, axeScan, confirmStepUp, expect, freshCode, person, screenshotDir as shots, setTheme, signedInContext, test } from "./helpers";

// A provider of our own in this process, so that the page is tested against a real round trip.
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig", alg: "RS256" };
const b64 = (b: Buffer | string) => Buffer.from(b).toString("base64url");

let idp: Server;
let issuer = "";
const nonces = new Map<string, string>();

function startProvider(): Promise<void> {
  idp = createServer((req, res) => {
    const u = new URL(req.url ?? "/", issuer);
    const json = (o: unknown) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(o));
    };
    if (u.pathname === "/.well-known/openid-configuration") return json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` });
    if (u.pathname === "/jwks") return json({ keys: [jwk] });
    if (u.pathname === "/authorize") {
      const code = `c${nonces.size}`;
      nonces.set(code, u.searchParams.get("nonce") ?? "");
      res.statusCode = 302;
      res.setHeader("Location", `${u.searchParams.get("redirect_uri")}?code=${code}&state=${u.searchParams.get("state")}`);
      return res.end();
    }
    if (u.pathname === "/token") {
      const now = Math.floor(Date.now() / 1000);
      const code = [...nonces.keys()].pop() ?? "";
      const head = b64(JSON.stringify({ alg: "RS256", kid: "k1", typ: "JWT" }));
      const body = b64(JSON.stringify({ iss: issuer, sub: "sub-ada", aud: "datactl-e2e", exp: now + 300, iat: now, auth_time: now, nonce: nonces.get(code), email: "ada@halden.example", email_verified: true, name: "Ada", groups: ["analysts"] }));
      const sig = createSign("RSA-SHA256").update(`${head}.${body}`).sign(privateKey).toString("base64url");
      return json({ token_type: "Bearer", access_token: "x", id_token: `${head}.${body}.${sig}` });
    }
    res.statusCode = 404;
    res.end();
  });
  return new Promise((resolve) =>
    idp.listen(0, "127.0.0.1", () => {
      issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
      resolve();
    }),
  );
}

let ctx: BrowserContext;
let page: Page;

async function stepUp(p: Page): Promise<void> {
  const me = person("admin");
  await api(p, "POST", "/api/v1/session/factor", { code: await freshCode(me.secret as string) });
}

test.describe.serial("single sign-on in the console", () => {
  test.beforeAll(async ({ browser }) => {
    await startProvider();
    mkdirSync(shots, { recursive: true });
    ctx = await signedInContext(browser, "admin");
    page = await ctx.newPage();
    await page.goto("/");
  });
  test.afterAll(async () => {
    // While a provider is active the people of its domain cannot use their passwords, and the specs after this one do.
    await stepUp(page);
    const list = await (await page.request.get("/api/v1/identity-providers")).json();
    for (const p of list.items as { id: string; status: string }[]) {
      if (p.status !== "active") continue;
      const r = await api(page, "POST", `/api/v1/identity-providers/${p.id}/disable`, {});
      expect(r.status, "switch the provider off again").toBeLessThan(300);
    }
    await ctx.close();
    idp.close();
  });

  test("an empty page explains itself and has no accessibility violations in either theme", async () => {
    await page.goto("/settings/sign-in");
    await expect(page.getByRole("link", { name: "Sign-in" })).toHaveAttribute("aria-current", "page");
    await expect(page.getByText("No identity provider yet.")).toBeVisible();
    await axeScan(page, "sign-in settings, empty (light)");
    await setTheme(page, "dark");
    await axeScan(page, "sign-in settings, empty (dark)");
    await setTheme(page, "light");
  });

  test("a provider is added as a draft from the form", async () => {
    await page.getByRole("button", { name: "Add provider" }).first().click();
    const d = page.getByRole("dialog", { name: "Add provider" });
    // Even a slow first frame must keep the form and its actions legible.
    await expect(d).toBeVisible();
    const fadesText = await d.evaluate((dialog) => dialog.getAnimations().some((animation) =>
      animation.effect instanceof KeyframeEffect && animation.effect.getKeyframes().some((frame) =>
        frame.opacity !== undefined && Number(frame.opacity) < 1)));
    expect(fadesText).toBe(false);
    await d.getByLabel("Name").fill("Example registry");
    await d.getByLabel("Mail domains (separated by commas)").fill("registry.example");
    await d.getByLabel("Issuer").fill("https://idp.registry.example");
    await d.getByLabel("Client ID").fill("datactl-registry");
    await d.getByLabel("Client secret").fill("a secret that is stored sealed");
    await axeScan(page, "add provider dialog");
    await d.getByRole("button", { name: "Create draft" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByRole("cell", { name: "Example registry" })).toBeVisible();
    await expect(page.getByText("Not tested").first()).toBeVisible();
  });

  test("a provider is tested with a real sign-in, shown once, then turned on and off", async () => {
    await stepUp(page);
    const made = await api(page, "POST", "/api/v1/identity-providers", {
      kind: "oidc", name: "Halden sign-in", domains: ["halden.example"], allow_private: true, just_in_time: false,
      oidc: { issuer, client_id: "datactl-e2e", allow_http: true }, client_secret: "e2e secret",
    });
    expect(made.status).toBe(201);
    await page.goto("/settings/sign-in");
    const me = page.getByRole("row", { name: new RegExp(person("admin").email) });
    await me.getByRole("button", { name: "Name as emergency account" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(me.getByText("Emergency account", { exact: true })).toBeVisible();
    const row = page.getByRole("row", { name: /Halden sign-in/ });
    await expect(row.getByRole("button", { name: "Activate" })).toBeDisabled();
    await row.getByRole("button", { name: "Test sign-in" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByRole("heading", { name: "Result of the test sign-in" })).toBeVisible();
    await expect(page.getByText("sub-ada").first()).toBeVisible();
    await expect(page.getByText("groups: analysts")).toBeVisible();
    await axeScan(page, "test result");
    await page.screenshot({ path: path.join(shots, "sso-test-result.png"), fullPage: true });
    await page.reload();
    await expect(page.getByText("Not found").or(page.getByText(/could not be found|not found/i)).first()).toBeVisible();
    await page.goto("/settings/sign-in");
    const row2 = page.getByRole("row", { name: /Halden sign-in/ });
    await expect(row2.getByText("Tested", { exact: true })).toBeVisible();
    await row2.getByRole("button", { name: "Activate" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(row2.getByText("Active", { exact: true })).toBeVisible();
    await row2.getByRole("button", { name: "Disable" }).click();
    const c = page.getByRole("dialog", { name: "Disable Halden sign-in?" });
    await expect(c).toBeVisible();
    await c.getByRole("button", { name: "Disable" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(row2.getByText("Disabled", { exact: true })).toBeVisible();
  });

  test("the mapping of groups to roles is previewed and saved", async () => {
    await page.goto("/settings/sign-in");
    await page.getByLabel("Groups to roles").fill("analysts = security_analyst\nreaders = viewer");
    await page.getByRole("button", { name: "Preview" }).click();
    await expect(page.getByText(/0 of \d+ people would change/)).toBeVisible();
    await page.getByLabel("Groups to roles").fill("analysts = platform_admin");
    await page.getByRole("button", { name: "Save mapping" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByRole("alert")).toBeVisible();
    await page.getByLabel("Groups to roles").fill("analysts = security_analyst");
    await page.getByRole("button", { name: "Save mapping" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByText("Mapping saved.")).toBeVisible();
  });

  test("a provisioning credential is shown once", async () => {
    await page.goto("/settings/sign-in");
    await page.getByLabel("Name", { exact: true }).last().fill("Entra");
    await page.getByRole("button", { name: "Create credential" }).click();
    await confirmStepUp(page, person("admin"));
    const d = page.getByRole("dialog", { name: "Provisioning credential" });
    await expect(d).toBeVisible();
    await expect(d.getByText(/dctl_scm_/)).toBeVisible();
    await expect(d.getByRole("button", { name: "Done" })).toBeDisabled();
    await axeScan(page, "provisioning credential dialog");
    await d.getByLabel(/I have copied/).check();
    await d.getByRole("button", { name: "Done" }).click();
    await expect(page.getByRole("cell", { name: "Entra" })).toBeVisible();
    await expect(page.getByText("dctl_scm_")).toHaveCount(0);
  });

  test("the sign-in page offers the provider of a mail domain and only that", async ({ browser }) => {
    await stepUp(page);
    const list = await page.request.get("/api/v1/identity-providers");
    const first = (await list.json()).items.find((p: { name: string }) => p.name === "Halden sign-in");
    expect(first.status).toBe("disabled"); // a disabled provider can still be tested
    await page.goto("/settings/sign-in");
    const row = page.getByRole("row", { name: /Halden sign-in/ });
    await row.getByRole("button", { name: "Test sign-in" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByRole("heading", { name: "Result of the test sign-in" })).toBeVisible();
    await page.goto("/settings/sign-in");
    await page.getByRole("row", { name: /Halden sign-in/ }).getByRole("button", { name: "Activate" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByRole("row", { name: /Halden sign-in/ }).getByText("Active", { exact: true })).toBeVisible();

    const fresh = await browser.newContext({ baseURL: page.url().split("/settings")[0], viewport: { width: 390, height: 844 } });
    const p = await fresh.newPage();
    await p.goto("/signin");
    await expect(p.getByRole("button", { name: /Continue with/ })).toHaveCount(0);
    const outside = p.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.pathname === "/api/v1/sso/offers" && url.searchParams.get("email") === "someone@elsewhere.example";
    });
    await p.getByLabel("Email address").fill("someone@elsewhere.example");
    const offers = await outside;
    expect(offers.status()).toBe(200);
    expect((await offers.json()).providers).toHaveLength(0);
    await expect(p.getByRole("button", { name: /Continue with/ })).toHaveCount(0);
    await p.getByLabel("Email address").fill("someone@halden.example");
    await expect(p.getByRole("button", { name: "Continue with Halden sign-in" })).toBeVisible();
    await axeScan(p, "sign in with one provider (390 light)");
    await p.screenshot({ path: path.join(shots, "sso-signin-390-light.png"), fullPage: true });
    await setTheme(p, "dark");
    await axeScan(p, "sign in with one provider (390 dark)");
    await p.screenshot({ path: path.join(shots, "sso-signin-390-dark.png"), fullPage: true });
    await p.setViewportSize({ width: 1440, height: 900 });
    for (const theme of ["light", "dark"] as const) {
      await setTheme(p, theme);
      await axeScan(p, `sign in with one provider (1440 ${theme})`);
      await p.screenshot({ path: path.join(shots, `sso-signin-1440-${theme}.png`), fullPage: true });
    }
    await p.setViewportSize({ width: 390, height: 844 });
    // An existing local account is never taken over by an address: the page says why.
    await p.getByRole("button", { name: "Continue with Halden sign-in" }).click();
    await expect(p.getByRole("alert")).toContainText("account_exists");
    await expect(p.getByRole("alert")).toContainText("Ask an administrator to link it");
    await axeScan(p, "sign in after a refusal (390 dark)");
    await p.screenshot({ path: path.join(shots, "sso-signin-refused-390-dark.png"), fullPage: true });
    // The administrator offers the link, and the next sign-in takes it.
    await page.goto("/settings/sign-in");
    await page.getByLabel("Address of a local account to link").fill("ada@halden.example");
    await page.getByLabel("Provider", { exact: true }).selectOption(first.id);
    await page.getByRole("button", { name: "Allow the link" }).click();
    await confirmStepUp(page, person("admin"));
    await expect(page.getByText(/is linked to that account/)).toBeVisible();
    await p.getByLabel("Email address").fill("someone@halden.example");
    await p.getByRole("button", { name: "Continue with Halden sign-in" }).click();
    // The provider proved no second factor that the tenant trusts, so datactl asks for its own.
    await expect(p).toHaveURL(/\/factor/, { timeout: 20_000 });
    await p.getByLabel("Authenticator or recovery code").fill(await freshCode(person("admin").secret as string));
    await p.getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(p).toHaveURL(/\/$/, { timeout: 20_000 });
    await expect(p.getByRole("heading", { level: 1 })).toBeVisible();
    await fresh.close();
  });

  test("a SAML provider is added from its metadata address and follows a certificate rollover", async () => {
    // Two self-signed certificates and a metadata address that moves from the first to the second.
    const cert = (name: string) =>
      execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/dev/null", "-days", "30", "-subj", `/CN=${name}`], { stdio: ["ignore", "pipe", "ignore"] })
        .toString()
        .replace(/-----[^-]+-----|\s/g, "");
    let current = cert("idp-before");
    const md = createServer((_req, res) => {
      res.end(
        `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://saml.example/idp"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${current}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:1/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
      );
    });
    await new Promise<void>((resolve) => md.listen(0, "127.0.0.1", resolve));
    try {
      await stepUp(page);
      const made = await api(page, "POST", "/api/v1/identity-providers", {
        kind: "saml", name: "Vendor SAML", domains: ["vendor.example"], allow_private: true,
        saml: { idp_entity_id: "https://saml.example/idp", metadata_url: `http://127.0.0.1:${(md.address() as { port: number }).port}/metadata` },
      });
      expect(made.status).toBe(201);
      await page.goto("/settings/sign-in");
      await expect(page.getByText(/Pinned certificate .*CN=idp-before/)).toBeVisible();
      await expect(page.getByRole("link", { name: /\/metadata$/ })).toBeVisible();
      current = cert("idp-after");
      await page.getByRole("row", { name: /Vendor SAML/ }).getByRole("button", { name: "Read metadata again" }).click();
      await confirmStepUp(page, person("admin"));
      await expect(page.getByText(/Pinned certificate .*CN=idp-after/)).toBeVisible();
      await expect(page.getByText(/CN=idp-before/)).toHaveCount(0);
      await axeScan(page, "sign-in settings with a SAML provider");
      await page.screenshot({ path: path.join(shots, "sso-settings-saml-1440.png"), fullPage: true });
    } finally {
      md.close();
    }
  });

  test("screenshots of the settings page at both widths in both themes", async ({ browser }) => {
    for (const size of [{ w: 390, h: 844 }, { w: 1440, h: 900 }]) {
      const c = await signedInContext(browser, "admin", { width: size.w, height: size.h });
      const p = await c.newPage();
      await p.goto("/settings/sign-in");
      await expect(p.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
      await expect(p.getByRole("link", { name: "Sign-in", exact: true })).toHaveAttribute("aria-current", "page");
      for (const theme of ["light", "dark"] as const) {
        await setTheme(p, theme);
        await axeScan(p, `sign-in settings ${size.w} ${theme}`);
        const over = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(over, `sign-in settings is ${over}px too wide at ${size.w}`).toBeLessThanOrEqual(1);
        await p.screenshot({ path: path.join(shots, `sso-settings-${size.w}-${theme}.png`), fullPage: true });
      }
      await c.close();
    }
  });
});
