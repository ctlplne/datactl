import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parse } from "yaml";
import config from "../playwright.config.ts";

test("a failed step cannot retain a session trace or capture a one-time credential dialog", () => {
  for (const project of config.projects) {
    const use = { ...config.use, ...project.use };
    for (const kind of ["trace", "screenshot", "video"]) {
      assert.equal(use[kind] ?? "off", "off", project.name + " must disable automatic " + kind);
    }
  }
});

test("CI only uploads deliberate sign-in screenshots from the browser job", () => {
  const workflow = parse(readFileSync(new URL("../../.github/workflows/ci.yml", import.meta.url), "utf8"));
  const paths = workflow.jobs.console.steps
    .filter((step) => step.uses?.startsWith("actions/upload-artifact@"))
    .map((step) => step.with.path.trim());
  assert.deepEqual(paths, ["web/.artifacts/sso-*.png"]);
});
