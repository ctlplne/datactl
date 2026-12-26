import { spawn, type ChildProcess } from "node:child_process";
import { writeFileSync } from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { axeScan, capture, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState } from "./state";

// A site read by a real worker, a destination for events, a replaced and revoked signing key, and a gateway moved between groups.
let admin: BrowserContext;
let ap: Page;
let worker: ChildProcess | undefined;

test.describe.serial("sites, export, keys and gateway groups", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
    await ap.goto("/");
  });
  test.afterAll(async () => {
    const child = worker;
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGINT");
      await expect.poll(() => child.exitCode !== null || child.signalCode !== null, { timeout: 20_000 }).toBe(true);
    }
    await admin.close();
  });

  test("a site is added, its worker gets a token once, and shows as connected", async () => {
    test.setTimeout(180_000);
    await ap.goto("/sources/sites");
    await ap.getByRole("button", { name: "Add a site" }).click();
    const d = ap.getByRole("dialog", { name: "Add a site" });
    await d.getByLabel("Name").fill("Lindau");
    await d.getByLabel("Who reads the sources of this site").selectOption("workers");
    await d.getByRole("button", { name: "Add a site" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText("No worker is connected, so nobody reads this site")).toBeVisible();

    await ap.getByRole("button", { name: "Add a worker: Lindau" }).click();
    const w = ap.getByRole("dialog", { name: "Add a worker for Lindau" });
    await w.getByLabel("Name of the worker").fill("lindau-1");
    await w.getByRole("button", { name: "Make the identity" }).click();
    await confirmStepUp(ap, person("admin"));
    const once = ap.getByRole("dialog", { name: "Copy the worker's token now" });
    const token = (await once.locator("pre").innerText()).trim();
    const state = readState();
    const file = path.join(state.work, "worker.token");
    writeFileSync(file, token, { mode: 0o600 });
    await once.getByRole("checkbox").check();
    await once.getByRole("button", { name: "Done" }).click();
    const cmd = ap.getByRole("dialog", { name: "Start the worker lindau-1" });
    await expect(cmd).toContainText("datactl worker --server");
    await expect(cmd).toContainText("docker compose -f worker.yaml");
    await expect(cmd).toContainText("--set server.enabled=false --set worker.enabled=true");
    await axeScan(ap, "worker commands");
    await capture(ap, "journey-instructions-worker");
    await cmd.getByRole("button", { name: "Done" }).click();

    worker = spawn(path.join(state.estate.bin, "datactl"), ["worker", "--server", state.url, "--token-file", file], { stdio: "ignore" });
    await expect(ap.getByRole("table", { name: "Workers" }).getByText("Connected", { exact: true })).toBeVisible({ timeout: 90_000 });
    await axeScan(ap, "sites and workers");
    await capture(ap, "journey-worker-connected");
  });

  test("a destination for events is added, and shows that nothing gets through", async () => {
    test.setTimeout(180_000);
    await ap.goto("/settings/export");
    await ap.getByRole("button", { name: "Add a destination" }).click();
    const d = ap.getByRole("dialog", { name: "Add a destination" });
    await d.getByLabel("Name", { exact: true }).fill("Collector");
    await d.getByLabel("Address").fill("https://127.0.0.1:1/events");
    await d.getByRole("button", { name: "Save" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByRole("heading", { name: "Collector" })).toBeVisible();
    await expect(ap.getByText("Failing", { exact: true })).toBeVisible({ timeout: 90_000 });
    await expect(ap.getByText(/Delivered: 0/)).toBeVisible();
    await ap.getByRole("button", { name: "Pause: Collector" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText("Paused", { exact: true })).toBeVisible();
    await axeScan(ap, "export");
    await capture(ap, "journey-collector-paused");
  });

  test("a signing key is replaced with a start time and the waiting key revoked", async () => {
    await ap.goto("/settings/keys");
    await ap.getByRole("button", { name: /^Replace: / }).first().click();
    const d = ap.getByRole("dialog", { name: /^Replace the key for / });
    await expect(d).toContainText("What you have to do");
    await d.getByLabel("Why").fill("Every year");
    await axeScan(ap, "replace a key");
    await d.getByRole("button", { name: "Replace" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText(/^Starts /)).toBeVisible();
    await ap.getByRole("row", { name: /Starts / }).getByRole("button", { name: /^Revoke: / }).click();
    const r = ap.getByRole("dialog", { name: "Revoke this key?" });
    await r.getByLabel("Why").fill("Trial of the steps.");
    await r.getByRole("button", { name: "Revoke" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText("Revoked", { exact: true })).toBeVisible();
  });

  test("a gateway is moved to another group, and back", async ({ browser }) => {
    test.setTimeout(180_000);
    // Groups and moves belong to those who deploy policy.
    const analyst = await signedInContext(browser, "analyst");
    const sp = await analyst.newPage();
    await sp.goto("/gateway");
    await sp.getByRole("button", { name: "Add a group" }).click();
    const d = sp.getByRole("dialog", { name: "Add a group of gateways" });
    await d.getByLabel("Name of the group").fill("spare");
    await d.getByRole("button", { name: "Add the group" }).click();
    await confirmStepUp(sp, person("analyst"));
    await expect(sp.getByRole("heading", { name: /spare/ })).toBeVisible();
    // A gateway without a policy refuses everything, so the server takes it only into a group that has one.
    await sp.goto(readState().policyUrl as string);
    await sp.getByRole("button", { name: "Deploy" }).click();
    const deploy = sp.getByRole("dialog", { name: "Deploy to a gateway group" });
    await deploy.getByLabel("Gateway group").selectOption("spare");
    await deploy.getByLabel("Reason").fill("So that a gateway can move here.");
    await deploy.getByRole("button", { name: "Deploy", exact: true }).click();
    await confirmStepUp(sp, person("analyst"));
    await expect(sp.getByText(/Deployed\./)).toBeVisible();
    await sp.goto("/gateway");
    for (const to of ["spare", "default"]) {
      await sp.getByRole("button", { name: /^Move .* to another group$/ }).first().click();
      const m = sp.getByRole("dialog", { name: /to another group$/ });
      await m.getByLabel("Group").selectOption(to);
      await m.getByLabel("Why").fill("Trial of a move.");
      await m.getByRole("button", { name: "Move the gateway" }).click();
      await confirmStepUp(sp, person("analyst"));
      await expect(sp.getByText(new RegExp(`now belongs to ${to}`))).toBeVisible();
    }
    await analyst.close();
  });
});
