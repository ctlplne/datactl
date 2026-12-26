import type { BrowserContext, Page } from "@playwright/test";
import { api, axeScan, confirmStepUp, expect, person, signedInContext, test } from "./helpers";

// Held mail, the AI inventory and activity, through the screens of the real server.
let admin: BrowserContext;
let ap: Page;

test.describe.serial("held mail, the AI inventory and activity", () => {
  test.beforeAll(async ({ browser }) => {
    admin = await signedInContext(browser, "admin");
    ap = await admin.newPage();
    await ap.goto("/");
  });
  test.afterAll(async () => {
    await admin.close();
  });

  test("a mail route keeps its settings, and held mail says that nothing waits", async () => {
    await ap.goto("/gateway/destinations");
    await ap.getByRole("button", { name: "Add a destination" }).first().click();
    const n = ap.getByRole("dialog", { name: "Add a destination" });
    await n.getByLabel("Name", { exact: true }).fill("Next mail server");
    await n.getByLabel("Where it runs").selectOption("local");
    await n.getByLabel("Trust").selectOption("approved");
    await n.getByLabel("Addresses").fill("127.0.0.1:2526");
    await n.getByRole("button", { name: "Save" }).click();
    await expect(ap.getByText("Saved.")).toBeVisible();
    await ap.goto("/gateway/routes");
    await ap.getByRole("button", { name: "Add a route" }).first().click();
    const d = ap.getByRole("dialog", { name: "Add a route" });
    await d.getByLabel("Name", { exact: true }).fill("mail-out");
    await d.getByLabel("Destination").selectOption({ label: "Next mail server" });
    await d.getByLabel("Kind").selectOption("mail");
    await d.getByLabel("Upstream address").fill("smtp://127.0.0.1:2526");
    await d.getByRole("textbox", { name: "Networks that may hand mail over" }).fill("10.0.0.0/24");
    await d.getByRole("textbox", { name: "Your own mail domains" }).fill("halden.example");
    await d.getByRole("spinbutton", { name: "How long held mail waits (hours)" }).fill("24");
    await axeScan(ap, "mail route form");
    await d.getByRole("button", { name: "Save the route" }).click();
    await expect(ap.getByRole("row", { name: /mail-out/ })).toContainText("Mail relay");
    await ap.getByRole("button", { name: "Edit: mail-out" }).click();
    await expect(ap.getByRole("textbox", { name: "Your own mail domains" })).toHaveValue("halden.example");
    await expect(ap.getByRole("spinbutton", { name: "How long held mail waits (hours)" })).toHaveValue("24");
    await ap.getByRole("button", { name: "Cancel" }).click();

    await ap.goto("/mail");
    await expect(ap.getByRole("heading", { name: "No mail is waiting" })).toBeVisible();
    await axeScan(ap, "held mail, empty");
  });

  test("a registered AI system is declared, and approving it asks for a second factor", async () => {
    await ap.goto("/ai");
    await ap.getByRole("button", { name: "Register a system" }).click();
    const d = ap.getByRole("dialog", { name: "Register a system" });
    await d.getByLabel("Name").fill("Support summariser");
    await d.getByLabel("Purpose").fill("Summarises support tickets");
    await d.getByRole("button", { name: "Register a system" }).click();
    await expect(ap.getByRole("heading", { level: 1, name: "Support summariser" })).toBeVisible();
    await expect(ap.getByText("Declared", { exact: true }).first()).toBeVisible();
    await expect(ap.getByRole("heading", { name: "What it can reach" })).toBeVisible();
    await axeScan(ap, "AI system");

    await ap.getByRole("button", { name: "Change the status" }).click();
    const s = ap.getByRole("dialog", { name: "Change the status of Support summariser" });
    await s.getByLabel("Why").fill("Reviewed for the support team.");
    await s.getByRole("button", { name: "Change the status" }).click();
    await confirmStepUp(ap, person("admin"));
    await expect(ap.getByText("Status changed.")).toBeVisible();
    await expect(ap.getByText("Approved", { exact: true }).first()).toBeVisible();

    for (const [path, ready] of [["/ai", "Support summariser"], ["/ai/reviews", "No change to review"], ["/ai/gaps", "Possible duplicates"], ["/ai/discovery", "No place is named yet"]] as const) {
      await ap.goto(path);
      await expect(ap.getByText(ready).first()).toBeVisible();
      await axeScan(ap, path);
    }
  });

  test("activity says what it cannot see, and a feed is added to a source", async () => {
    await ap.goto("/activity");
    await expect(ap.getByRole("heading", { name: "What this can and cannot see" })).toBeVisible();
    // A source without a feed is a gap in the timeline, never an empty list.
    await expect(ap.getByText(/A gap: nothing is known from/)).toBeVisible();
    await expect(ap.getByText(/the source has no feed/)).toBeVisible();
    await axeScan(ap, "activity without feeds");

    const source = (await api(ap, "GET", "/api/v1/sources")).json.items[0];
    await ap.goto(`/activity/feeds?source_id=${source.id}`);
    await ap.getByRole("button", { name: "Add a feed" }).click();
    const d = ap.getByRole("dialog", { name: "Add a feed" });
    await d.getByLabel("Name", { exact: true }).fill("Statement counters");
    await d.getByLabel("Where the records come from").selectOption("postgres_statements");
    await d.getByRole("button", { name: "Save" }).click();
    await expect(ap.getByText("Feed saved.")).toBeVisible();
    await expect(ap.getByRole("row", { name: /Statement counters/ })).toBeVisible();
    await axeScan(ap, "feeds");

    await ap.goto("/activity");
    await expect(ap.getByText(/Statement counters:/)).toBeVisible();
    for (const [path, ready] of [["/activity/alerts", "No unusual use"], ["/activity/settings", "Days of history compared with"]] as const) {
      await ap.goto(path);
      await expect(ap.getByText(ready).first()).toBeVisible();
      await axeScan(ap, path);
    }
  });
});
