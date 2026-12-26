import type { Page } from "@playwright/test";
import { api, axeScan, capture, confirmStepUp, expect, person, signedInContext, test } from "./helpers";

async function save(page: Page) {
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, person("admin"));
}

// The editor retains its original snapshot while the other tab changes the
// resource. Verify the persisted result independently after each attempted PUT.
test("a stale site edit cannot undo a switch to workers with sealed names", async ({ browser }) => {
  test.setTimeout(240_000);
  const context = await signedInContext(browser, "admin");
  try {
    const editor = await context.newPage();
    const other = await context.newPage();
    await editor.goto("/sources/sites");
    await editor.getByRole("button", { name: "Add a site" }).click();
    const add = editor.getByRole("dialog", { name: "Add a site" });
    await add.getByLabel("Name", { exact: true }).fill("Harbour");
    await add.getByRole("button", { name: "Add a site" }).click();
    await confirmStepUp(editor, person("admin"));
    const change = { name: "Change: Harbour", exact: true };
    await editor.getByRole("button", change).click();
    const form = editor.getByRole("dialog", { name: "Change the site Harbour" });
    await form.getByLabel("Name", { exact: true }).fill("Harbour office");
    await other.goto("/sources/sites");
    await other.getByRole("button", change).click();
    await other.getByLabel("Who reads the sources of this site").selectOption("workers");
    await other.getByLabel("Detail sent to the server").selectOption("opaque_names");
    await save(other);
    await expect(other.getByRole("dialog")).toHaveCount(0);
    const sites = async () => (await api(other, "GET", "/api/v1/sites")).json.items;
    const sealed = { name: "Harbour", read_by: "workers", detail: "opaque_names" };
    expect(await sites()).toContainEqual(expect.objectContaining(sealed));
    await save(editor);
    await expect(form.getByText("Review the current site settings")).toBeVisible();
    await expect(form.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(await sites()).toContainEqual(expect.objectContaining(sealed));
    await axeScan(editor, "changed site");
    await capture(editor, "site-conflict");
    await form.getByRole("button", { name: "Discard edits and reload" }).click();
    await expect(form.getByLabel("Detail sent to the server")).toHaveValue("opaque_names");
    await expect(form.getByLabel("Name", { exact: true })).toHaveValue("Harbour");
    await form.getByLabel("Name", { exact: true }).fill("Harbour office");
    await save(editor);
    await expect(form).toHaveCount(0);
    expect(await sites()).toContainEqual(expect.objectContaining({ ...sealed, name: "Harbour office" }));
  } finally {
    await context.close();
  }
});

test("renaming a destination from an old tab cannot resume a paused export", async ({ browser }) => {
  test.setTimeout(240_000);
  const context = await signedInContext(browser, "admin");
  try {
    const editor = await context.newPage();
    const other = await context.newPage();
    await editor.goto("/settings/export");
    await editor.getByRole("button", { name: "Add a destination" }).click();
    const add = editor.getByRole("dialog", { name: "Add a destination" });
    await add.getByLabel("Name", { exact: true }).fill("Local rehearsal");
    await add.getByLabel("Address", { exact: true }).fill("https://127.0.0.1:1/rehearsal");
    await save(editor);
    await editor.getByRole("button", { name: "Change: Local rehearsal" }).click();
    const form = editor.getByRole("dialog", { name: "Change: Local rehearsal" });
    await form.getByLabel("Name", { exact: true }).fill("Local archive");
    await other.goto("/settings/export");
    await other.getByRole("button", { name: "Pause: Local rehearsal" }).click();
    await confirmStepUp(other, person("admin"));
    await expect(other.getByRole("button", { name: "Resume: Local rehearsal" })).toBeVisible();
    const streams = async () => (await api(other, "GET", "/api/v1/export-streams")).json.items;
    await save(editor);
    await expect(form.getByText("This destination changed elsewhere")).toBeVisible();
    await expect(form.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(await streams()).toContainEqual(expect.objectContaining({ name: "Local rehearsal", paused: true }));
    await axeScan(editor, "changed destination");
    await capture(editor, "export-conflict");
    await form.getByRole("button", { name: "Discard edits and reload" }).click();
    await expect(form.getByLabel("Name", { exact: true })).toHaveValue("Local rehearsal");
    await form.getByLabel("Name", { exact: true }).fill("Local archive");
    await save(editor);
    await expect(form).toHaveCount(0);
    expect(await streams()).toContainEqual(expect.objectContaining({ name: "Local archive", paused: true }));
  } finally {
    await context.close();
  }
});

test("Home names and all exposure factors remain readable on a phone and after resizing", async ({ browser }) => {
  const context = await signedInContext(browser, "analyst", { width: 375, height: 812 });
  try {
    const page = await context.newPage();
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Most exposed" })).toBeVisible();
    const shortNames = page.locator('a[href^="/exposure/obj_"]').filter({ hasText: /^(datactl_change\/(allowed|removed)|public\/(customers|reference_numbers))$/ });
    await expect(shortNames.first()).toBeVisible();
    const classes = page.locator('a[href^="/explore?view=objects&class="]');
    await expect(classes.first()).toBeVisible();
    await page.evaluate(async () => { await document.fonts.ready; });
    expect(await shortNames.evaluateAll((links) => links.every((a) => a.getBoundingClientRect().height <= parseFloat(getComputedStyle(a).lineHeight) + 1))).toBe(true);
    expect(await classes.evaluateAll((links) => links.every((a) => Array.from(a.children).every((s) => s.scrollWidth <= s.clientWidth + 1)))).toBe(true);
    await capture(page, "home-names-375");
    await shortNames.first().click();
    const name = "What the rank is made of";
    const list = page.getByRole("list", { name });
    await expect(list).toBeVisible();
    const cards = list.getByRole("listitem");
    await expect(cards).toHaveCount(13);
    for (const label of ["Weight", "Value", "Points"]) {
      await expect(list.getByText(label, { exact: true })).toHaveCount(13);
    }
    expect(await cards.evaluateAll((items) => items.every((item) => item.scrollWidth <= item.clientWidth + 1))).toBe(true);
    await axeScan(page, "exposure factor cards");
    await capture(page, "exposure-factors-375");
    await page.setViewportSize({ width: 1440, height: 900 });
    await expect(page.getByRole("table", { name }).getByRole("row")).toHaveCount(14);
    await expect(list).toHaveCount(0);
    await capture(page, "exposure-factors-1440");
  } finally {
    await context.close();
  }
});

test("a new reviewer journey signs in again after the previous session ended", async ({ browser }) => {
  test.setTimeout(180_000);
  const first = await signedInContext(browser, "approver");
  try {
    const page = await first.newPage();
    await page.goto("/");
    await page.getByRole("button", { name: person("approver").name }).click();
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.waitForURL(/\/signin/);
    expect((await first.request.get("/api/v1/session")).status()).toBe(401);
    const next = await signedInContext(browser, "approver");
    try {
      const reviewer = await next.newPage();
      await reviewer.goto("/exposure/challenges");
      await expect(reviewer.getByRole("button", { name: person("approver").name })).toBeVisible();
      expect((await next.request.get("/api/v1/session")).status()).toBe(200);
      expect((await first.request.get("/api/v1/session")).status()).toBe(401);
    } finally {
      await next.close();
    }
  } finally {
    await first.close();
  }
});
