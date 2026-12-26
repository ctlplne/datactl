import AxeBuilder from "@axe-core/playwright";
import { test as base, expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { readState, writeState, type Person } from "./state";

export { expect };

// Set E2E_SCREENSHOT_DIR per run to keep earlier captures intact.
export const screenshotDir = process.env.E2E_SCREENSHOT_DIR
  ? path.resolve(process.env.E2E_SCREENSHOT_DIR)
  : path.resolve(import.meta.dirname, "../.artifacts");

/** Every test opens pages on the real server that the global setup started. */
export const test = base.extend({
  // Playwright reads the fixture dependencies from this object pattern, so it has to stay, empty.
  // eslint-disable-next-line no-empty-pattern
  baseURL: async ({}, use) => {
    await use(readState().url);
  },
});

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32(s: string): Buffer {
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
export function totpAt(secret: string, step: number): string {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32(secret)).update(buf).digest();
  const o = h[19] & 15;
  const n = (((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1_000_000;
  return String(n).padStart(6, "0");
}

// The last step used with each secret. It is kept in a file, because every browser engine runs in a process of its own,
// and the server remembers what the one before has used.
const stepsFile = () => path.join(stateDir(), "used-steps.json");
const usedSteps = (): Record<string, number> => (existsSync(stepsFile()) ? (JSON.parse(readFileSync(stepsFile(), "utf8")) as Record<string, number>) : {});
function markUsed(secret: string, step: number): void {
  writeFileSync(stepsFile(), JSON.stringify({ ...usedSteps(), [secret]: step }), { mode: 0o600 });
}
/** A code the server has not seen yet: it refuses a step it already accepted, so wait for the next one when needed. */
export async function freshCode(secret: string): Promise<string> {
  for (;;) {
    const step = Math.floor(Date.now() / 30_000);
    if (step > (usedSteps()[secret] ?? 0)) {
      markUsed(secret, step);
      return totpAt(secret, step);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}
/** Marks the step the server accepted while enrolling, so that the next sign in waits for a later one. */
export function noteUsed(secret: string): void {
  markUsed(secret, Math.floor(Date.now() / 30_000));
}

export function person(key: string): Person {
  const p = readState().people[key];
  if (!p) throw new Error(`no person ${key} in the e2e state`);
  return p;
}

export async function signIn(page: Page, p: Person): Promise<void> {
  await page.goto("/signin");
  await page.getByLabel("Email address").fill(p.email);
  await page.getByLabel("Password", { exact: true }).fill(p.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(/\/(factor|enroll)?(\?|$)/);
  if (page.url().includes("/factor")) {
    if (!p.secret) throw new Error("the account needs a second factor but no secret is known");
    await page.getByLabel("Authenticator or recovery code").fill(await freshCode(p.secret));
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    await page.waitForURL((u) => !u.pathname.startsWith("/factor"));
  }
  await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
}

const stateDir = () => path.dirname(process.env.E2E_STATE as string);

/** A browser context that is already signed in as the person. The first call signs in; later calls reuse the session. */
export async function signedInContext(browser: Browser, key: string, size = { width: 1440, height: 900 }): Promise<BrowserContext> {
  const file = path.join(stateDir(), `session-${key}.json`);
  const baseURL = readState().url;
  // A reviewer can be idle for the entire screen sweep. Check once before
  // starting a journey. An expired session mid-journey must still fail it.
  if (existsSync(file)) {
    const saved = await browser.newContext({ baseURL, storageState: file, viewport: size });
    const session = await saved.request.get("/api/v1/session", { maxRedirects: 0 });
    const status = session.status();
    await session.dispose();
    if (status === 200) return saved;
    await saved.close();
    if (status !== 401) throw new Error(`Checking the saved sign-in returned HTTP ${status}`);
  }
  const ctx = await browser.newContext({ baseURL, viewport: size });
  const page = await ctx.newPage();
  await signIn(page, person(key));
  await ctx.storageState({ path: file });
  await page.close();
  return ctx;
}

export async function axeScan(page: Page, label: string): Promise<void> {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const bad = result.violations.map((v) => `${v.id} (${v.impact}): ${v.help}\n   ${v.nodes.slice(0, 3).map((n) => n.target.join(" ") + " :: " + (n.failureSummary ?? "").split("\n").slice(0, 3).join(" | ")).join("\n   ")}`);
  expect(bad, `axe violations on ${label}`).toEqual([]);
}

// A running spinner can loop indefinitely. Wait for finite transitions to
// finish and for the text to be laid out using the installed fonts.
export async function settledLayout(page: Page): Promise<void> {
  await expect(page.getByRole("status", { name: "Loading" })).toHaveCount(0);
  await expect.poll(() => page.evaluate(async () => {
    await new Promise<void>((done) => requestAnimationFrame(() => done()));
    return document.fonts.status === "loaded" && !document.getAnimations().some((a) =>
      (a.pending || a.playState === "running") && Number.isFinite(a.effect?.getComputedTiming().endTime),
    );
  })).toBe(true);
}

export async function capture(page: Page, name: string): Promise<void> {
  if (!process.env.E2E_SCREENSHOTS) return;
  mkdirSync(screenshotDir, { recursive: true });
  await settledLayout(page);
  await page.screenshot({ path: path.join(screenshotDir, name + ".png"), fullPage: true });
}

export async function setTheme(page: Page, theme: "light" | "dark"): Promise<void> {
  await page.evaluate((t) => {
    localStorage.setItem("datactl.theme", t);
    document.documentElement.classList.toggle("dark", t === "dark");
  }, theme);
  // Colours ease between themes; measure contrast once they have settled.
  await settledLayout(page);
}

/** Posts to the API as the page's signed-in person, with the token of their session. Setup shortcuts only. */
export async function api(page: Page, method: string, url: string, body?: unknown): Promise<{ status: number; json: { items: { id: string; name?: string }[] } }> {
  return page.evaluate(
    async ([m, u, b]) => {
      const session = (await (await fetch("/api/v1/session")).json()) as { csrf?: string };
      const res = await fetch(u as string, {
        method: m as string,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf ?? "", "Idempotency-Key": crypto.randomUUID() },
        body: b === undefined ? undefined : JSON.stringify(b),
      });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    },
    [method, url, body] as const,
  );
}

export { writeState };
export const readStateKey = readState;

/** If the server asks for the authenticator code before a sensitive action, answer it the way a person would. */
export async function confirmStepUp(page: Page, p: Person): Promise<void> {
  const dialog = page.getByRole("dialog", { name: "Confirm it is you" });
  try {
    await dialog.waitFor({ state: "visible", timeout: 2500 });
  } catch {
    return;
  }
  await dialog.getByLabel("Code").fill(await freshCode(p.secret as string));
  await dialog.getByRole("button", { name: "Confirm and continue" }).click();
  await expect(dialog).toBeHidden();
}

/** Opens an invitation link in a fresh context, chooses a password, sets up the authenticator when asked, and keeps the session. */
export async function acceptInvite(browser: Browser, key: string, link: string, p: Person): Promise<Person> {
  const baseURL = readState().url;
  const ctx = await browser.newContext({ baseURL, viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(link);
  await expect(page).toHaveURL(/\/invite$/); // the token left the address bar
  await page.getByLabel("Password", { exact: true }).fill(p.password);
  await page.getByLabel("Repeat the password").fill(p.password);
  await page.getByRole("button", { name: "Create my account" }).click();
  let secret: string | undefined;
  await page.waitForURL(/\/(enroll)?$/);
  if (page.url().endsWith("/enroll")) {
    await page.getByRole("button", { name: "Create an authenticator secret" }).click();
    secret = (await page.locator("pre").first().innerText()).trim();
    await page.getByLabel("6 digit code").fill(await freshCode(secret));
    await page.getByRole("button", { name: "Turn on the authenticator" }).click();
    noteUsed(secret);
    await page.getByLabel("I have saved these codes somewhere safe").check();
    await page.getByRole("button", { name: "Continue" }).click();
  }
  await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  const done = { ...p, secret };
  const { setPerson } = await import("./state");
  setPerson(key, done);
  await ctx.storageState({ path: path.join(stateDir(), `session-${key}.json`) });
  await ctx.close();
  return done;
}

/** Invites a person from the People page and returns the one time link. */
export async function inviteViaUi(page: Page, admin: Person, p: Person, roles: string[]): Promise<string> {
  await page.goto("/people");
  await page.getByRole("button", { name: "Invite a person" }).click();
  const dialog = page.getByRole("dialog", { name: "Invite a person" });
  await dialog.getByLabel("Name", { exact: true }).fill(p.name);
  await dialog.getByLabel("Email address").fill(p.email);
  if (!roles.includes("Viewer")) await dialog.getByRole("checkbox", { name: /^Viewer/ }).uncheck();
  for (const r of roles) await dialog.getByRole("checkbox", { name: new RegExp(`^${r}`) }).check();
  await dialog.getByRole("button", { name: "Create the invitation" }).click();
  await confirmStepUp(page, admin);
  const secret = page.getByRole("dialog", { name: new RegExp(`Send this link to ${p.name}`) });
  await expect(secret).toBeVisible();
  const link = (await secret.locator("pre").innerText()).trim();
  await secret.getByLabel("I have copied it and stored it safely").check();
  await secret.getByRole("button", { name: "Done" }).click();
  return link;
}

/** Gives a person one more role, the way an administrator does it on the People page. */
export async function addRole(admin: Page, adminPerson: Person, name: string, role: string): Promise<void> {
  await admin.goto("/people");
  await admin.getByRole("button", { name: `Roles: ${name}` }).click();
  const d = admin.getByRole("dialog", { name: new RegExp(`Roles of ${name}`) });
  await d.getByRole("button", { name: "Add a role" }).click();
  await d.getByLabel("Role", { exact: true }).last().selectOption({ label: role });
  await d.getByRole("button", { name: "Save roles" }).click();
  await confirmStepUp(admin, adminPerson);
  await expect(admin.getByText("Roles saved.")).toBeVisible();
}

/** Runs a full scan of the first source and waits until it is done, as an administrator does from the source page. */
export async function scanSource(admin: Page, source = "Halden app database"): Promise<void> {
  await admin.goto("/sources");
  await admin.getByRole("link", { name: source }).click();
  await admin.getByRole("button", { name: "Start a scan" }).click();
  await admin.getByRole("dialog").getByRole("button", { name: "Start the scan" }).click();
  await expect(admin.getByRole("heading", { name: "Scan progress" })).toBeVisible();
  await expect(admin.getByRole("heading", { name: "Scan progress" })).toBeHidden({ timeout: 120_000 });
}
