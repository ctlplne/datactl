import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, readdirSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { axeScan, capture, confirmStepUp, expect, person, signIn, test } from "./helpers";
import { readState } from "./state";

// A real backup of the running installation, restored into a second one, which is then released in the console.
let second: ChildProcess | undefined;

const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
    s.on("error", reject);
  });

async function held(url: string) {
  const res = await fetch(`${url}/api/v1/installation`, { signal: AbortSignal.timeout(5000) }).catch(() => undefined);
  if (!res?.ok) return undefined;
  return (await res.json() as { held: boolean }).held;
}

test.afterAll(async () => {
  // The server stops its own PostgreSQL. Wait for that to finish before
  // global teardown removes the restored directory.
  if (!second?.pid) return;
  const server = second;
  if (server.exitCode === null && server.signalCode === null) server.kill("SIGINT");
  await expect.poll(() => server.exitCode !== null || server.signalCode !== null, { timeout: 25_000 }).toBe(true);
});

test("a backup is restored into a second installation, which a platform administrator releases", async ({ browser }) => {
  test.setTimeout(600_000);
  const state = readState();
  const datactl = path.join(state.estate.bin, "datactl");
  const pg = path.dirname(state.estate.psql);
  const env = { ...process.env, PATH: `${pg}${path.delimiter}${process.env.PATH ?? ""}` };
  const data = path.join(state.work, "data");
  const keys = path.join(state.work, "recovery");
  const store = path.join(state.work, "backups");
  const restored = path.join(state.work, "restored");
  expect(await held(state.url)).toBe(false);
  mkdirSync(store, { mode: 0o700 });
  const run = (...args: string[]) => execFileSync(datactl, args, { env, stdio: "ignore", timeout: 300_000 });
  run("backup", "new-key", "--out", keys, "--root-key-file", path.join(data, "root.key"));
  run("backup", "create", "--data", data, "--to", store, "--recovery-key", path.join(keys, "recovery.pub"));
  const file = readdirSync(store).find((f) => f.endsWith(".dbk"));
  expect(file, "a backup file").toBeTruthy();
  run("restore", path.join(store, file as string), "--key", path.join(keys, "recovery.key"), "--signer", path.join(keys, "signer.pub"), "--data", restored, "--postgres-bin", pg);

  const port = await freePort();
  const gateway = await freePort();
  const url = `http://127.0.0.1:${port}`;
  second = spawn(datactl, ["start", "--data", restored, "--listen", `127.0.0.1:${port}`, "--gateway-listen", `127.0.0.1:${gateway}`, "--postgres-bin", pg], { env, stdio: "ignore" });
  await expect.poll(() => held(url), { timeout: 180_000 }).toBe(true);
  expect(await held(state.url)).toBe(false);

  const context = await browser.newContext({ baseURL: url });
  const page = await context.newPage();
  await signIn(page, person("admin"));
  await page.goto("/settings/restore");
  await expect(page.getByText(/^Held since/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Go through this list" })).toBeVisible();
  await axeScan(page, "held installation");
  await capture(page, "journey-restore-held");
  await page.getByLabel("What you checked").fill("Nothing was changed since the backup; this is a rehearsal.");
  const older = page.getByRole("checkbox", { name: "I accept that gateways go back to the older policy" });
  if (await older.count()) await older.check();
  await page.getByRole("button", { name: "Release the installation" }).click();
  const released = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/v1/installation/release" && r.request().method() === "POST" && r.ok(), { timeout: 60_000 });
  await page.getByRole("dialog", { name: "Release now?" }).getByRole("button", { name: "Release the installation" }).click();
  await confirmStepUp(page, person("admin"));
  await expect.poll(() => held(url), { timeout: 60_000 }).toBe(false);
  await released;
  await expect(page.getByText("The installation is released", { exact: true })).toBeVisible({ timeout: 60_000 });
  expect(await held(state.url)).toBe(false);
  await axeScan(page, "released installation");
  await capture(page, "journey-restore-released");
  await context.close();
});
