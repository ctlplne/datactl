import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { factorNames } from "@/lib/exposure";
import { sealParts, shortSeal } from "@/lib/seal";
import { Exposure } from "./Exposure";
import { Challenges } from "./Challenges";
import { Weights } from "./Weights";

afterEach(() => vi.unstubAllGlobals());

const factor = (name: string, over: Record<string, unknown> = {}) => ({ name, value: 0, weight: 100, points: 0, why: `about ${name}`, ...over });
const detail = {
  object_id: "obj_1", source_id: "src_1", path: "shop.public.~mzxw6ytboi4dmnzz", score: 900, known_score: 300, uncertain: true, stale: false, data_multiplier: 1, computed_at: "2026-12-25T10:00:00Z", weights_version: 1,
  facts: { content: "complete", owned: false }, history: [], challenges: [],
  factors: [factor("public", { unknown: true, points: 300 }), factor("unowned", { value: 1, points: 50 })],
};

describe("exposure", () => {
  it("shows complete factor cards on a phone, keeps the challenge rules, and switches to a single table on resize", async () => {
    let resize: (() => void) | undefined;
    const viewport = {
      matches: true,
      addEventListener: (_: string, notify: () => void) => { resize = notify; },
      removeEventListener: () => { resize = undefined; },
    };
    vi.stubGlobal("matchMedia", () => viewport);
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "exposure.challenge"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure/obj_1", respond: () => ok(detail) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/exposure/*" element={<Exposure />} /></Routes>, "/exposure/obj_1");
    const name = "What the rank is made of";
    await screen.findByRole("heading", { name }, { timeout: 15_000 });
    const mobile = within(screen.getByRole("list", { name }));
    const cards = mobile.getAllByRole("listitem");
    expect(cards).toHaveLength(2);
    const unknown = within(cards[0]);
    expect(unknown.getByText("Unknown: counted at its worst")).toBeVisible();
    expect(unknown.getByText("about public")).toBeVisible();
    expect(unknown.getByText(/let datactl read the permissions and members again/)).toBeVisible();
    expect(unknown.getByText("Weight").nextElementSibling).toHaveTextContent("100");
    expect(unknown.getByText("Points").nextElementSibling).toHaveTextContent("300");
    expect(unknown.queryByRole("button")).not.toBeInTheDocument();
    expect(within(cards[1]).getByRole("button", { name: "Challenge: No owner" })).toBeEnabled();
    expect(screen.queryByRole("table", { name })).not.toBeInTheDocument();
    act(() => { viewport.matches = false; resize?.(); });
    expect(screen.getByRole("table", { name })).toBeVisible();
    expect(screen.queryByRole("list", { name })).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Challenge: No owner" })).toHaveLength(1);
  });

  it("retires a stale preview and reloads the newly active weights after an activation conflict", async () => {
    let version = 1;
    const weights = Object.fromEntries(factorNames.map((n) => [n, 100]));
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "exposure.weights"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure-weights", respond: () => ok({ items: [{ version, active: true, weights: { ...weights, unowned: version * 100 } }] }) },
      { method: "POST", path: "/api/v1/exposure-weights", respond: () => ok({ version: 2, based_on: 1, weights, preview: { objects: 0, higher: 0, lower: 0, unchanged: 0, top: [] } }) },
      { method: "POST", path: "/api/v1/exposure-weights/2/activate", respond: () => {
        version = 3;
        return fail(409, "wrong_state");
      } },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Weights />, "/exposure/weights");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Why are you changing them?", {}, { timeout: 15_000 }), "Check the ranking.");
    await user.click(screen.getByRole("button", { name: "Show what would change" }));
    await user.click(await screen.findByRole("button", { name: "Make these weights active" }));
    expect(await screen.findByText("Active weights: version 3")).toBeVisible();
    expect(screen.getByLabelText("No owner")).toHaveValue(300);
    expect(screen.getByText(/Preview again/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Make these weights active" })).not.toBeInTheDocument();
    expect(server.seen.filter((r) => r.url.endsWith("/activate"))).toHaveLength(1);
  });

  it("filters by sources beyond the first page", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "sources.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/sources", respond: (_, url) => ok(url.includes("after=next") ?
        { items: [{ id: "src_2", name: "Payroll" }] } : { items: [{ id: "src_1", name: "Training" }], next: "next" }) },
      { path: "/api/v1/exposure-status", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure", respond: () => ok({ items: [] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/exposure/*" element={<Exposure />} /></Routes>, "/exposure");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Show more" }, { timeout: 15_000 }));
    await screen.findByRole("option", { name: "Payroll" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Source" }), "src_2");
    await vi.waitFor(() => expect(server.seen.some((r) => r.url.includes("source=src_2"))).toBe(true));
  });

  it("lets a reader inspect the saved weights and impact of a prior version without activation rights", async () => {
    const previous = { version: 2, active: false, activated_by: "Robin", activated_at: "2026-01-01T10:00:00Z", weights: { sensitivity: 82 }, based_on: 1 };
    const preview = { objects: 12, higher: 3, lower: 1, unchanged: 8, top: [{ object_id: "obj_2", path: "training.table", position: 1, was: 2, score: 97, previous: 70 }] };
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure-weights", respond: () => ok({ items: [{ version: 3, active: true, weights: { sensitivity: 50 } }, previous] }) },
      { path: "/api/v1/exposure-weights/2", respond: () => ok({ ...previous, preview }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Weights />, "/exposure/weights");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "View version 2" }, { timeout: 15_000 }));
    const dialog = within(await screen.findByRole("dialog", { name: "Weights for version 2" }));
    expect(await dialog.findByText("training.table")).toBeVisible();
    expect(dialog.getByText("Sensitivity").nextElementSibling).toHaveTextContent("82");
    expect(dialog.getByText(/Activated by Robin/)).toBeVisible();
    expect(dialog.getByText(/3 higher, 1 lower, 8 unchanged/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Make these weights active" })).not.toBeInTheDocument();
    expect(server.seen.every((r) => r.method === "GET")).toBe(true);
  });

  it("uses identity when two people who ask for an exception have the same name", async () => {
    const common = { state: "asked", asked_by: "Ada Okafor", factor: "unowned", until: "2027-02-01T00:00:00Z" };
    const items = [
      { ...common, id: "xch_1", asked_by_id: "usr_1", path: "training.a" },
      { ...common, id: "xch_2", asked_by_id: "usr_2", path: "training.b" },
    ];
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "exposure.confirm", "exposure.challenge"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure-challenges", respond: () => ok({ items }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Challenges />, "/exposure/challenges");
    const rows = await screen.findAllByRole("listitem", {}, { timeout: 15_000 });
    expect(within(rows[0]).queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
    expect(within(rows[0]).getByRole("button", { name: "Take back" })).toBeVisible();
    expect(within(rows[1]).getByRole("button", { name: "Confirm" })).toBeVisible();
    expect(within(rows[1]).getByRole("button", { name: "Refuse" })).toBeVisible();
    expect(within(rows[1]).queryByRole("button", { name: "Take back" })).not.toBeInTheDocument();
  });

  it("shows an unknown factor at its worst with what would settle it, and lets only a known one be challenged", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "exposure.challenge"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure/obj_1", respond: () => ok(detail) },
      { method: "POST", path: "/api/v1/exposure/obj_1/challenges", respond: () => ok({}) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/exposure/*" element={<Exposure />} /></Routes>, "/exposure/obj_1");
    expect(await screen.findByText("Unknown: counted at its worst", {}, { timeout: 15_000 })).toBeInTheDocument();
    expect(screen.getByText(/let datactl read the permissions and members again/)).toBeInTheDocument();
    expect(screen.getByText("From known facts alone it would be 300.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Challenge: Anybody can read it" })).not.toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Challenge: No owner" }));
    const d = await screen.findByRole("dialog", { name: "Challenge No owner" });
    await user.type(within(d).getByLabelText("Why it does not matter"), "A public");
    expect(within(d).getByRole("button", { name: "Ask for confirmation" })).toBeDisabled();
    await user.type(within(d).getByLabelText("Why it does not matter"), " handbook.");
    await user.click(within(d).getByRole("button", { name: "Ask for confirmation" }));
    expect(server.seen.find((s) => s.url.endsWith("/challenges"))?.body).toMatchObject({ factor: "unowned", reason: "A public handbook." });
  }, 60_000);

  it("keeps a sealed name short and recognisable", () => {
    const seal = "~" + "mzxw6ytboi4dmnzz".repeat(4);
    expect(sealParts("shop." + seal + ".id").map((p) => p.sealed)).toEqual([false, true, false]);
    expect(sealParts("~reports/fixtures.txt")).toEqual([{ sealed: false, text: "~reports/fixtures.txt" }]);
    expect(sealParts(seal.toUpperCase())).toEqual([{ sealed: false, text: seal.toUpperCase() }]);
    expect(shortSeal("~mzxw6ytboi4dmnzz")).toBe("~mzxw6ytb…");
  });
});

describe("object headings", () => {
  it.each([false, true])("shows one concise object name and keeps the full sealed value out of the browser title (sealed=%s)", async (sealed) => {
    const path = sealed ? "shop.~" + "mzxw6ytboi4dmnzz".repeat(4) : "shop.customers";
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/exposure/obj_1", respond: () => ok({ ...detail, path }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/exposure/*" element={<Exposure />} /></Routes>, "/exposure/obj_1");
    await screen.findByRole("heading", { name: "What the rank is made of" });
    if (sealed) {
      expect(document.title).not.toContain(path);
      expect(document.body.textContent).not.toContain(path);
      expect(screen.getByText(shortSeal(path.slice(5)))).toBeVisible();
      expect(screen.getByRole("button", { name: "Copy the whole name" })).toBeEnabled();
    } else {
      expect(screen.getAllByText(path)).toHaveLength(1);
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(path);
    }
  });
});
