import { mkdirSync } from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { expect, setTheme, signedInContext, test } from "./helpers";
import { resolveScreens } from "./screens";

// Every screen with real data at three widths in both themes. The pictures are for people to look at, in web/.artifacts.
const out = path.resolve(import.meta.dirname, "../.artifacts");
const sizes = [
  { w: 390, h: 844 },
  { w: 768, h: 1024 },
  { w: 1440, h: 900 },
];

test("screenshots of every screen at 390, 768 and 1440 pixels in light and dark", async ({ browser }) => {
  test.setTimeout(1_200_000);
  mkdirSync(out, { recursive: true });
  const overflow: string[] = [];
  const csp: string[] = [];
  let screens = [] as Awaited<ReturnType<typeof resolveScreens>>;
  {
    const a = await signedInContext(browser, "admin");
    const s = await signedInContext(browser, "analyst");
    const ap = await a.newPage();
    const sp = await s.newPage();
    await ap.goto("/");
    await sp.goto("/");
    screens = await resolveScreens(ap, sp);
    await a.close();
    await s.close();
  }
  for (const size of sizes) {
    const ctxs: Record<string, BrowserContext> = {};
    const pages: Record<string, Page> = {};
    for (const who of ["admin", "analyst", "viewer"]) {
      ctxs[who] = await signedInContext(browser, who, { width: size.w, height: size.h });
      pages[who] = await ctxs[who].newPage();
      pages[who].on("console", (m) => {
        if (/content security policy/i.test(m.text())) csp.push(m.text());
      });
    }
    for (const theme of ["light", "dark"] as const) {
      for (const sc of screens) {
        const page = pages[sc.who];
        await page.goto(sc.path);
        await setTheme(page, theme);
        await expect(page.getByText(sc.ready).first(), `${sc.name} at ${size.w}`).toBeVisible();
        await expect(page.getByRole("status", { name: "Loading" })).toHaveCount(0);
        await page.waitForTimeout(300);
        const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (over > 1) overflow.push(`${sc.name} at ${size.w} (${theme}) is ${over}px wider than the screen`);
        await page.screenshot({ path: path.join(out, `${sc.name}-${size.w}-${theme}.png`), fullPage: true });
      }
    }
    for (const c of Object.values(ctxs)) await c.close();
  }
  expect(csp, "the content security policy blocked something").toEqual([]);
  expect(overflow).toEqual([]);
});
