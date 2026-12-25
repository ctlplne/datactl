import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState } from "./state";

test.describe.serial("running and leaving the installation", () => {
  let admin: BrowserContext;
  let ap: Page;
  const dir = () => path.join(readState().work, "leaving");
  const saveKeys = async () => {
    await ap.goto("/settings/keys");
    writeFileSync(path.join(dir(), "keys.txt"), (await ap.getByRole("region", { name: "The key file" }).innerText()).trim() + "\n");
  };

  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
    mkdirSync(dir(), { recursive: true });
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("the signing keys have a purpose, a fingerprint to compare and a key file", async () => {
    await ap.goto("/settings/keys");
    await expect(ap.getByText(/read the fingerprint of each key to them over another path/)).toBeVisible();
    await expect(ap.getByText(/^([0-9a-f]{4} ){3}[0-9a-f]{4}$/).first()).toBeVisible();
    await axeScan(ap, "signing keys");
  });

  test("leaving: the report says what to do, and the complete export passes the real datactl-verify", async () => {
    test.setTimeout(300_000);
    await ap.goto("/settings/leave");
    await expect(ap.getByRole("heading", { name: "1. Work that is under way" })).toBeVisible();
    await expect(ap.getByText("datactl never runs these statements")).toBeVisible();
    await expect(ap.getByRole("heading", { name: "4. Accounts and helpers that were set up for datactl" })).toBeVisible();
    await axeScan(ap, "leave datactl");
    const file = path.join(dir(), "export.zip");
    const downloading = ap.waitForEvent("download", { timeout: 200_000 });
    await ap.getByRole("button", { name: "Download everything" }).click();
    await confirmStepUp(ap, person("admin"));
    const download = await downloading;
    await download.saveAs(file);
    await expect(ap.getByText(/A download that broke off has no manifest/)).toBeVisible();
    // The key that signs exports is made when the first one is signed, so it is fetched after the download.
    await saveKeys();
    const checked = spawnSync(path.join(readState().estate.bin, "datactl-verify"), [file, "--key", path.join(dir(), "keys.txt")], { encoding: "utf8" });
    expect([0, 2], checked.stdout + checked.stderr).toContain(checked.status);
  });

  test("a changed address asks for the password again before anything is saved", async () => {
    await ap.goto("/sources");
    await ap.getByRole("link", { name: "Halden app database" }).click();
    await ap.getByRole("main").getByRole("link", { name: "Settings", exact: true }).click();
    await ap.getByLabel(/^Default port/).fill("6000");
    await ap.getByRole("button", { name: "Save changes" }).click();
    await expect(ap.getByText(/The stored one belongs to the old address/).first()).toBeVisible();
    await axeScan(ap, "source settings, changed address");
  });

  test("a group of gateways says what being cut off will mean before it is saved", async ({ browser }) => {
    test.setTimeout(180_000);
    const c = await signedInContext(browser, "analyst");
    const p = await c.newPage();
    try {
      await p.goto("/gateway");
      await p.getByRole("button", { name: "Add a group" }).click();
      const d = p.getByRole("dialog", { name: "Add a group of gateways" });
      await d.getByLabel("Name of the group").fill("Trial Group");
      await expect(d.getByText(/Use small letters, digits and dashes/)).toBeVisible();
      await d.getByLabel("Name of the group").fill("trial");
      await expect(d.getByText(/refuses every request until it hears again/)).toBeVisible();
      await d.getByRole("radio", { name: /Keep deciding with the last policy/ }).check();
      await expect(d.getByText(/keeps allowing and blocking by its last policy/)).toBeVisible();
      await d.getByRole("button", { name: "Add the group" }).click();
      await confirmStepUp(p, person("analyst"));
      await expect(p.getByRole("heading", { name: "trial" })).toBeVisible();
      await axeScan(p, "gateway groups");
      const move = p.getByRole("button", { name: /to another group$/ });
      if (await move.count()) {
        await move.first().click();
        const m = p.getByRole("dialog", { name: /to another group$/ });
        await m.getByLabel("Group").selectOption("trial");
        await expect(m.getByText(/This group has no policy yet/)).toBeVisible();
        await m.getByRole("button", { name: "Cancel" }).click();
      }
    } finally {
      await c.close();
    }
  });
});
