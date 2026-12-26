import type { Browser, BrowserContext, Page } from "@playwright/test";
import { api, axeScan, capture, confirmStepUp, expect, person, signedInContext, test } from "./helpers";

// The ranked list, one object with its factors, a challenge confirmed by another person, and an access review worked with the keyboard.
let admin: BrowserContext;
let ap: Page;

async function as(browser: Browser, key: string, fn: (p: Page) => Promise<void>) {
  const c = await signedInContext(browser, key);
  const p = await c.newPage();
  try {
    await fn(p);
  } finally {
    await c.close();
  }
}

type Ranked = { items: { object_id: string; path: string }[] };
let object = "";

test.describe.serial("exposure and access reviews", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
    await ap.goto("/");
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("the home page leads to the ranked list, and one object shows every factor", async () => {
    test.setTimeout(240_000);
    // The source acquired an owner in the ownership journey. Choose a
    // measured, nonzero factor that survives that change.
    const restricted = "/api/v1/exposure?tier=restricted&limit=1";
    await expect.poll(async () => ((await api(ap, "GET", restricted)).json as unknown as Ranked).items.length, { timeout: 120_000 }).toBeGreaterThan(0);
    await ap.goto("/");
    await expect(ap.getByRole("heading", { name: "Most exposed" })).toBeVisible();
    await ap.getByRole("link", { name: "See the whole list" }).click();
    await expect(ap.getByRole("table", { name: "Data objects, most exposed first" })).toBeVisible();
    await axeScan(ap, "exposure list");
    // This estate has no complete activity history for the restricted table.
    const unmeasured = ((await api(ap, "GET", restricted)).json as unknown as Ranked).items[0];
    const certainty = ap.getByLabel("Certainty", { exact: true });
    const filtered = ap.waitForResponse((r) => {
      const u = new URL(r.url());
      return u.pathname === "/api/v1/exposure" && u.searchParams.get("certain") === "true";
    });
    await certainty.selectOption({ label: "Only ranks without unknowns" });
    const response = await filtered;
    expect(response.status()).toBe(200);
    const { items } = (await response.json()) as { items: { uncertain: boolean }[] | null };
    expect(items === null || items.every((item) => item.uncertain === false)).toBe(true);
    await expect(ap.locator(`a[href="/exposure/${unmeasured.object_id}"]`)).toHaveCount(0);
    await certainty.selectOption("");
    await ap.getByLabel("Sensitivity", { exact: true }).selectOption("restricted");
    const first = ((await api(ap, "GET", restricted)).json as unknown as Ranked).items[0];
    object = first.object_id;
    await ap.locator(`a[href="/exposure/${object}"]`).first().click();
    await expect(ap.getByRole("heading", { name: "What the rank is made of" })).toBeVisible();
    await expect(ap.getByRole("table", { name: "What the rank is made of" })).toContainText("Unused readers");
    await expect(ap.getByText("Unknown: counted at its worst").first()).toBeVisible();
    await axeScan(ap, "exposure of one object");
  });

  test("a challenge is asked by one person and confirmed by another", async ({ browser }) => {
    test.setTimeout(180_000);
    await as(browser, "analyst", async (p) => {
      await p.goto(`/exposure/${object}`);
      await p.getByRole("button", { name: "Challenge: Sensitivity" }).click();
      const d = p.getByRole("dialog", { name: "Challenge Sensitivity" });
      await d.getByLabel("Why it does not matter").fill("This training table holds invented examples only.");
      await d.getByRole("button", { name: "Ask for confirmation" }).click();
      await expect(p.getByText("Asked. Somebody else decides.")).toBeVisible();
    });
    await as(browser, "approver", async (p) => {
      await p.goto("/exposure/challenges");
      await p.getByRole("button", { name: "Confirm", exact: true }).click();
      const d = p.getByRole("dialog", { name: "Decide this challenge" });
      await d.getByLabel("Your reason").fill("I verified the training data and its expiry.");
      await d.getByRole("button", { name: "Confirm", exact: true }).click();
      await confirmStepUp(p, person("approver"));
      await expect(p.getByText("Confirmed", { exact: true })).toBeVisible();
      await axeScan(p, "challenges");
      await capture(p, "journey-challenge-confirmed");
    });
  });

  test("a preview shows what new weights would change", async () => {
    await ap.goto("/exposure/weights");
    await ap.getByRole("spinbutton", { name: "No owner" }).fill("500");
    await ap.getByLabel("Why are you changing them?").fill("Ownership matters more here.");
    await ap.getByRole("button", { name: "Show what would change" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText(/Nothing has changed yet/)).toBeVisible();
    await axeScan(ap, "weights preview");
    await capture(ap, "journey-weights-preview");
    const draft = ap.getByRole("row").filter({ hasText: "Ownership matters more here." });
    await draft.getByRole("button", { name: /^View version / }).click();
    const detail = ap.getByRole("dialog", { name: /^Weights for version / });
    await expect(detail.getByText(/Saved preview against version/)).toBeVisible();
    await expect(detail.getByText("500", { exact: true })).toBeVisible();
    await axeScan(ap, "saved weights");
    await capture(ap, "journey-weights-selected");
    await detail.getByRole("button", { name: "Done" }).click();
  });

  test("a campaign is started and worked through with the keyboard only", async ({ browser }) => {
    test.setTimeout(300_000);
    await ap.goto("/reviews/campaigns");
    await ap.getByRole("button", { name: "Start a campaign" }).click();
    const d = ap.getByRole("dialog", { name: "Start a campaign" });
    await d.getByLabel("Name", { exact: true }).fill("Quarterly review");
    const fallback = person("analyst");
    await d.getByRole("combobox", { name: "Fallback reviewer", exact: true }).selectOption({ label: `${fallback.name} (${fallback.email})` });
    await d.getByRole("button", { name: "Start a campaign" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByRole("heading", { level: 1, name: "Quarterly review" })).toBeVisible();
    await expect(ap.getByText("Open", { exact: true }).first()).toBeVisible({ timeout: 90_000 });
    await axeScan(ap, "campaign");
    await capture(ap, "journey-campaign-open");

    await as(browser, "approver", async (p) => {
      await p.goto("/");
      await p.getByRole("link", { name: "Review access", exact: true }).click();
      await expect(p.getByText("You are asked as the owner")).toBeVisible();
      await expect(p.getByRole("heading", { name: "What removing it takes away" })).toBeVisible();
      await p.keyboard.press("n");
      await expect(p.getByRole("radio", { name: "Not mine to decide" })).toBeChecked();
      await p.keyboard.press("ControlOrMeta+Enter");
      await expect(p.getByText("Saved.")).toBeVisible();
    });
    await as(browser, "analyst", async (p) => {
      await p.goto("/");
      await p.getByRole("link", { name: "Review access", exact: true }).click();
      await expect(p.getByText("You are asked as the fallback reviewer")).toBeVisible();
      await expect(p.getByRole("radio", { name: "Not mine to decide" })).toHaveCount(0);
      await expect(p.getByRole("heading", { name: "What removing it takes away" })).toBeVisible();
      await axeScan(p, "review queue");
      await capture(p, "journey-review-fallback");
      await p.keyboard.press("r");
      await expect(p.getByRole("radio", { name: "Remove" })).toBeChecked();
      await expect(p.getByLabel("Reason", { exact: true })).toBeFocused();
      await p.keyboard.type("Not needed for this job.");
      await p.keyboard.press("ControlOrMeta+Enter");
      await expect(p.getByText("Saved.")).toBeVisible();
    });
    await ap.reload();
    await expect(ap.getByRole("table", { name: "Accesses" })).toContainText("Not needed for this job.");
    // Proposing a change needs a right that the administrator does not have; the analyst has both.
    await expect(ap.getByRole("button", { name: "Propose the removals" })).toHaveCount(0);
    const campaign = ap.url();
    await as(browser, "analyst", async (p) => {
      await p.goto(campaign);
      await p.getByRole("button", { name: "Propose the removals" }).click();
      await p.getByRole("dialog", { name: "Propose the removals" }).getByRole("button", { name: "Propose the removals" }).click();
      await expect(p.getByRole("heading", { name: "Changes", exact: true })).toBeVisible();
    });
  });
});
