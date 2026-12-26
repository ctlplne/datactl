import { existsSync, readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { defineConfig, devices } from "@playwright/test";

// Chromium is required. Firefox and WebKit run too when their builds are in the default cache.
const cache = process.env.PLAYWRIGHT_BROWSERS_PATH ?? (process.platform === "darwin" ? path.join(os.homedir(), "Library/Caches/ms-playwright") : path.join(os.homedir(), ".cache/ms-playwright"));
const installed = (prefix: string) => existsSync(cache) && readdirSync(cache).some((d) => d.startsWith(prefix));
const only = process.env.E2E_BROWSERS?.split(",");
const want = (name: string, prefix: string) => (only ? only.includes(name) : name === "chromium" || installed(prefix));

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  globalTeardown: "./e2e/global-teardown.ts",
  // One real server holds all state, and the specs build on each other in file order.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  outputDir: "test-results",
  // The real console shows single-use credentials and handles live sessions.
  // Only capture reviewed screen states, never the network or arbitrary failures.
  use: { trace: "off", screenshot: "off", video: "off", actionTimeout: 20_000, navigationTimeout: 30_000 },
  projects: [
    // The flows run once, in Chromium. The other engines repeat the screens that differ most between engines.
    { name: "chromium", use: { ...devices["Desktop Chrome"] }, testIgnore: /cross-browser/ },
    ...(want("firefox", "firefox") ? [{ name: "firefox", use: { ...devices["Desktop Firefox"] }, testMatch: /cross-browser/, dependencies: ["chromium"] }] : []),
    ...(want("webkit", "webkit") ? [{ name: "webkit", use: { ...devices["Desktop Safari"] }, testMatch: /cross-browser/, dependencies: ["chromium"] }] : []),
  ],
});
