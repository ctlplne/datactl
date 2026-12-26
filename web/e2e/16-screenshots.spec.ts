import { mkdirSync } from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import type { BrowserContext, Page } from "@playwright/test";
import { expect, screenshotDir as out, setTheme, settledLayout, signedInContext, test } from "./helpers";
import { resolveScreens } from "./screens";

const sizes = [
  { w: 375, h: 812 },
  { w: 390, h: 844 },
  { w: 768, h: 1024 },
  { w: 1440, h: 900 },
];

// Taking and keeping the pictures costs minutes; ask for them with E2E_SCREENSHOTS=1. One test per width, so that a slow
// machine loses one width to its time limit and not all of them, and each says what it found.
test.skip(!process.env.E2E_SCREENSHOTS, "screenshots are taken only when E2E_SCREENSHOTS is set");
for (const size of sizes) {
  test(`screenshots of every screen at ${size.w} pixels in light and dark`, async ({ browser }) => {
    test.setTimeout(1_800_000);
    mkdirSync(out, { recursive: true });
    const overflow: string[] = [];
    const csp: string[] = [];
    const axe: string[] = [];
    const ctxs: Record<string, BrowserContext> = {};
    const pages: Record<string, Page> = {};
    for (const who of ["admin", "analyst", "viewer"]) {
      ctxs[who] = await signedInContext(browser, who, { width: size.w, height: size.h });
      pages[who] = await ctxs[who].newPage();
      pages[who].on("console", (m) => {
        if (/content security policy/i.test(m.text())) csp.push(who + " at " + new URL(pages[who].url()).pathname);
      });
    }
    await pages.admin.goto("/");
    await pages.analyst.goto("/");
    const screens = await resolveScreens(pages.admin, pages.analyst);
    expect(screens.length).toBeGreaterThan(30);
    for (const theme of ["light", "dark"] as const) {
      for (const sc of screens) {
        const page = pages[sc.who];
        await page.goto(sc.path);
        await setTheme(page, theme);
        await expect(page.getByText(sc.ready).first(), `${sc.name} at ${size.w}`).toBeVisible();
        await settledLayout(page);
        const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (over > 1) overflow.push(`${sc.name} at ${size.w} (${theme}) is ${over}px wider than the screen`);
        // The accessibility spec scans at 1440 pixels; the narrow layouts differ, so they are scanned here.
        if (size.w < 1440) {
          const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
          for (const v of result.violations) axe.push(`${sc.name} at ${size.w} (${theme}): ${v.id} ${v.help}: ${v.nodes.slice(0, 2).map((n) => n.target.join(" ")).join(" | ")}`);
        }
        await page.screenshot({ path: path.join(out, `${sc.name}-${size.w}-${theme}.png`), fullPage: true, timeout: 120_000 });
      }
    }
    for (const c of Object.values(ctxs)) await c.close();
    expect.soft(csp, "the content security policy blocked something").toEqual([]);
    expect.soft(overflow).toEqual([]);
    expect(axe).toEqual([]);
  });
}
