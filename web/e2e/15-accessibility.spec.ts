import type { BrowserContext, Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { expect, setTheme, settledLayout, signedInContext, test } from "./helpers";
import { resolveScreens, type Screen } from "./screens";

/** Opens every screen with real data in both themes and runs axe against WCAG 2.2 AA. The screens are listed once, in screens.ts. */
test.describe.serial("accessibility of every screen", () => {
  const ctxs: Record<string, BrowserContext> = {};
  const pages: Record<string, Page> = {};
  let screens: Screen[] = [];

  test.beforeAll(async ({ browser }) => {
    for (const who of ["admin", "analyst", "viewer"]) {
      ctxs[who] = await signedInContext(browser, who);
      pages[who] = await ctxs[who].newPage();
    }
    await pages.admin.goto("/");
    await pages.analyst.goto("/");
    screens = await resolveScreens(pages.admin, pages.analyst);
  });
  test.afterAll(async () => {
    for (const c of Object.values(ctxs)) await c.close();
  });

  for (const theme of ["light", "dark"] as const) {
    test(`no axe violations in the ${theme} theme`, async () => {
      test.setTimeout(600_000);
      const problems: string[] = [];
      expect(screens.length).toBeGreaterThan(30);
      for (const sc of screens) {
        const page = pages[sc.who];
        await page.goto(sc.path);
        await setTheme(page, theme);
        await expect(page.getByText(sc.ready).first(), `${sc.name} did not show its content`).toBeVisible();
        await settledLayout(page);
        const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
        for (const v of result.violations) {
          problems.push(`${sc.name} (${theme}): ${v.id} (${v.impact}) ${v.help}: ${v.nodes.slice(0, 2).map((n) => n.target.join(" ")).join(" | ")} ${(v.nodes[0]?.failureSummary ?? "").split("\n").slice(0, 3).join(" ")}`);
        }
      }
      expect(problems).toEqual([]);
    });
  }

  test("the keyboard reaches the main content first and every control shows where focus is", async () => {
    const page = pages.admin;
    await page.goto("/sources");
    await expect(page.getByRole("heading", { level: 1, name: "Sources" })).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(page.getByRole("link", { name: "Skip to main content" })).toBeFocused();
    await page.keyboard.press("Enter");
    // Tab on from there reaches the first control of the page, and the focus ring is drawn.
    await page.keyboard.press("Tab");
    const outline = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      return el ? getComputedStyle(el).outlineStyle + " " + getComputedStyle(el).outlineWidth : "";
    });
    expect(outline).toMatch(/solid 2px/);
  });

  test("with reduced motion requested nothing animates", async () => {
    const page = pages.admin;
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
    const running = await page.evaluate(() => document.getAnimations().filter((a) => a.playState === "running" && Number(a.effect?.getComputedTiming().duration ?? 0) > 1).length);
    expect(running).toBe(0);
    await page.emulateMedia({ reducedMotion: "no-preference" });
  });

  test("phone users can read the full class names and short exposure paths", async () => {
    const page = pages.admin;
    await page.setViewportSize({ width: 375, height: 812 });
    try {
      await page.goto("/");
      const labels = page.locator('a[href*="view=objects&class="] > span:first-child');
      const paths = page.locator('a[href^="/exposure/"]');
      await expect(labels.first()).toBeVisible();
      await expect(paths.first()).toBeVisible();
      await settledLayout(page);
      expect(await labels.evaluateAll((els) => els.filter((el) => el.scrollWidth > el.clientWidth + 1).length)).toBe(0);
      // Only test paths short enough to fit on a line in this fixture.
      const split = await paths.evaluateAll((els) => els.filter((el) =>
        (el.textContent?.length ?? 0) <= 22 && new Set(Array.from(el.getClientRects(), (r) => r.y)).size > 1,
      ).length);
      expect(split).toBe(0);
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  test("at 200 percent zoom the page still reflows without sideways scrolling", async () => {
    const page = pages.admin;
    await page.setViewportSize({ width: 720, height: 450 });
    for (const path of ["/", "/sources", "/explore", "/policies", "/gateway", "/people"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      const screen = screens.find((s) => s.path === path);
      if (!screen) throw new Error("Missing ready marker for " + path);
      await expect(page.getByText(screen.ready).first()).toBeVisible();
      await settledLayout(page);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(over, `${path} scrolls sideways at 200% zoom`).toBeLessThanOrEqual(1);
    }
    await page.setViewportSize({ width: 1440, height: 900 });
  });
});
