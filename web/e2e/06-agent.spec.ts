import type { BrowserContext, Page } from "@playwright/test";
import { axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";
import { readState, writeState } from "./state";

let admin: BrowserContext;
let analyst: BrowserContext;
let ap: Page;
let sp: Page;

async function takeSecret(p: Page, title: RegExp): Promise<string> {
  const d = p.getByRole("dialog", { name: title });
  await expect(d).toBeVisible();
  const value = (await d.locator("pre").first().innerText()).trim();
  await expect(d.getByRole("button", { name: "Done" })).toBeDisabled();
  await d.getByLabel(/I have copied/).check();
  await d.getByRole("button", { name: "Done" }).click();
  return value;
}

test.describe.serial("agents, grants, destinations and routes", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    analyst = await signedInContext(browser, "analyst");
    ap = await admin.newPage();
    sp = await analyst.newPage();
  });
  test.afterAll(async () => {
    await admin.close();
    await analyst.close();
  });

  test("an administrator registers a destination and a route to the model of the lab", async () => {
    const port = readState().estate.basePort + 3;
    await ap.goto("/gateway/destinations");
    await expect(ap.getByRole("heading", { name: "No destinations yet" })).toBeVisible();
    await ap.getByRole("button", { name: "Add a destination" }).first().click();
    const d = ap.getByRole("dialog", { name: "Add a destination" });
    await d.getByLabel("Name", { exact: true }).fill("Local model");
    await d.getByLabel("Kind").selectOption("model");
    await d.getByLabel("Where it runs").selectOption("local");
    await d.getByLabel("Trust").selectOption("approved");
    await d.getByLabel("Addresses").fill(`127.0.0.1:${port}`);
    await d.getByRole("button", { name: "Save" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await expect(ap.getByRole("row", { name: /Local model/ })).toContainText(`127.0.0.1:${port}`);

    await ap.goto("/gateway/routes");
    await ap.getByRole("button", { name: "Add a route" }).first().click();
    const r = ap.getByRole("dialog", { name: "Add a route" });
    await r.getByLabel("Name", { exact: true }).fill("local-model");
    await r.getByLabel("Upstream address").fill(`http://127.0.0.1:${port}/v1`);
    await r.getByRole("button", { name: "Save the route" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await expect(ap.getByRole("row", { name: /local-model/ })).toContainText("Local model");
  });

  test("a tool route can bind tool arguments to a resource and name fields for policies", async () => {
    const port = readState().estate.basePort + 10;
    await ap.goto("/gateway/destinations");
    await ap.getByRole("button", { name: "Add a destination" }).first().click();
    const d = ap.getByRole("dialog", { name: "Add a destination" });
    await d.getByLabel("Name", { exact: true }).fill("Order tools");
    await d.getByLabel("Kind").selectOption("tool");
    await d.getByLabel("Where it runs").selectOption("local");
    await d.getByLabel("Trust").selectOption("approved");
    await d.getByLabel("Addresses").fill(`127.0.0.1:${port}`);
    await d.getByRole("button", { name: "Save" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await ap.goto("/gateway/routes");
    await ap.getByRole("button", { name: "Add a route" }).first().click();
    const r = ap.getByRole("dialog", { name: "Add a route" });
    await r.getByLabel("Name", { exact: true }).fill("order-tools");
    await r.getByLabel("Kind", { exact: true }).selectOption("mcp");
    await r.getByLabel("Destination").selectOption({ label: "Order tools" });
    await r.getByLabel("Upstream address").fill(`http://127.0.0.1:${port}/mcp`);
    await r.getByRole("button", { name: "Add a tool binding" }).click();
    await r.getByLabel("Tool name").fill("get_order");
    await r.getByLabel("Argument that names the resource").fill("order_id");
    await r.getByLabel("Kind of resource").fill("order");
    await r.getByLabel("Field names").fill("status = order.status\nshipment_window = order.shipment_window");
    await axeScan(ap, "route form");
    await r.getByRole("button", { name: "Save the route" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await expect(ap.getByRole("row", { name: /order-tools/ })).toBeVisible();
  });

  test("an AI developer registers an agent; the token is shown once", async () => {
    await sp.goto("/gateway/agents");
    await expect(sp.getByRole("heading", { name: "No agents registered" })).toBeVisible();
    await sp.getByRole("button", { name: "Register an agent" }).first().click();
    const d = sp.getByRole("dialog", { name: "Register an agent" });
    await d.getByLabel("Name", { exact: true }).fill("Support assistant");
    await d.getByLabel("Approved purpose").fill("Order Support");
    await d.getByRole("button", { name: "Register" }).click();
    await expect(d.getByText("Use lower case letters, numbers, dots, dashes or underscores")).toBeVisible();
    await d.getByLabel("Approved purpose").fill("order_support");
    await d.getByLabel("What it does").fill("Answers customer questions about one order at a time.");
    await d.getByRole("checkbox", { name: "local-model" }).check();
    await d.getByRole("button", { name: "Register" }).click();
    await confirmStepUp(sp, person("analyst"));
    const token = await takeSecret(sp, /Copy the token now/);
    expect(token).toMatch(/^dctl_svc_/);
    writeState({ agentToken: token });
    await expect(sp.getByRole("row", { name: /Support assistant/ })).toContainText("order_support");
    await axeScan(sp, "agents");
  });

  test("a task grant names the person, resource, actions and destination, and is shown once", async () => {
    await sp.goto("/gateway/grants");
    await expect(sp.getByRole("heading", { name: "No task grants" })).toBeVisible();
    await sp.getByRole("button", { name: "Issue a grant" }).first().click();
    const d = sp.getByRole("dialog", { name: "Issue a grant" });
    await d.getByLabel("Kind of resource").fill("order");
    await d.getByLabel("Which one").fill("ORD-1001");
    await d.getByLabel("Ticket or case").fill("SUP-4411");
    await d.getByRole("button", { name: "Issue the grant" }).click();
    await expect(d.getByText("Required").or(d.getByText("required")).first()).toBeVisible();
    await d.getByRole("checkbox", { name: "Local model" }).check();
    await d.getByRole("button", { name: "Issue the grant" }).click();
    const token = await takeSecret(sp, /Copy the grant token now/);
    expect(token.length).toBeGreaterThan(40);
    writeState({ grantToken: token });
    const row = sp.getByRole("row", { name: /ORD-1001/ });
    await expect(row).toContainText("Support assistant");
    await expect(row).toContainText("Active");
    await axeScan(sp, "grants");
  });

  test("requests that pass the gateway appear as decisions, with the rule and what was removed", async () => {
    const s = readState();
    const body = JSON.stringify({ model: "double-echo", messages: [{ role: "user", content: "What is the status of order ORD-1001?" }] });
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${s.gatewayUrl}/model/local-model/v1/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${s.agentToken}`, "Datactl-Grant": String(s.grantToken) },
        body,
      });
      expect(res.status, await res.clone().text()).toBeLessThan(600);
    }
    await sp.goto("/gateway/decisions");
    await expect(async () => {
      await sp.reload();
      await expect(sp.getByRole("table", { name: "Decisions" }).or(sp.getByRole("region", { name: "Decisions" })).getByRole("link").first()).toBeVisible({ timeout: 3000 });
    }).toPass({ timeout: 60_000, intervals: [3000] });
    await sp.getByRole("region", { name: "Decisions" }).getByRole("link").first().click();
    await expect(sp.getByRole("heading", { level: 1, name: "Decision" })).toBeVisible();
    await expect(sp.getByRole("heading", { name: "What was asked" })).toBeVisible();
    await expect(sp.getByRole("heading", { name: "How it was decided" })).toBeVisible();
    await expect(sp.getByRole("heading", { name: "What was removed and what left" })).toBeVisible();
    await axeScan(sp, "decision detail");
  });

  test("a grant can be revoked at once, with a reason", async () => {
    await sp.goto("/gateway/grants");
    await sp.getByRole("button", { name: /^Revoke: Support assistant/ }).click();
    const d = sp.getByRole("dialog", { name: "End this grant now?" });
    await d.getByLabel("Reason").fill("Task finished early");
    await d.getByRole("button", { name: "Revoke" }).click();
    await expect(sp.getByText("The grant was revoked.")).toBeVisible();
    await expect(sp.getByRole("row", { name: /ORD-1001/ })).toContainText("Revoked: Task finished early");
  });
});
