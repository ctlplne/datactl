import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { Reviews } from "./Reviews";
import { CampaignList } from "./Campaigns";

afterEach(() => vi.unstubAllGlobals());

const item = { id: "rvi_1", campaign_id: "rvw_1", object_id: "obj_1", source_id: "src_1", path: "shop.public.payroll", principal: { id: "pri_1", name: "kim", kind: "user" }, access_state: "allowed", way: "member of finance", since: "2026-01-01T00:00:00Z", tier: "restricted", state: "open", usage_known: false };

describe("the review queue", () => {
  it("refreshes an item that closed while the reviewer was deciding and never reports success", async () => {
    let closed = false;
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: [] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/review-items", respond: () => ok({ items: closed ? [] : [{ ...item, asked_as: "owner" }] }) },
      { path: "/api/v1/review-items/rvi_1", respond: () => ok({ ...item, asked_as: "owner", takes_away: { possible: true, total: 1, losses: [], steps: [] } }) },
      { method: "POST", path: "/api/v1/review-items/rvi_1/decision", respond: () => {
        closed = true;
        return fail(409, "wrong_state", "The review is over.");
      } },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/reviews/*" element={<Reviews />} /></Routes>, "/reviews");
    await screen.findByText("What removing it takes away", {}, { timeout: 15_000 });
    const user = userEvent.setup();
    await user.keyboard("n{Control>}{Enter}{/Control}");
    expect(await screen.findByText("Nothing waits for your decision")).toBeVisible();
    expect(screen.getByText(/Your answer was not saved/)).toBeVisible();
    expect(screen.queryByText("Saved.")).not.toBeInTheDocument();
    expect(server.seen.filter((r) => r.method === "POST")).toHaveLength(1);
  });

  it("shows the scope, fallback and retention date when auditing a campaign", async () => {
    const scope = { source_ids: ["src_1"], principal_ids: ["prn_1"], identity_ids: ["idy_1"], tiers: ["restricted"], outside_only: true, unused_days: 90 };
    const keep = { ...item, state: "keep", decided_by: "Robin", decided_at: "2026-01-02T12:00:00Z", reason: "Needed for payroll", keep_until: "2026-03-30T17:00:00Z" };
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["audit.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/reviews/rvc_1", respond: () => ok({
        id: "rvc_1", state: "closed", name: "Spring", items: 1, limits: [], deadline: "2026-02-01T12:00:00Z",
        counts: { keep: 1 }, scope, fallback_user_id: "usr_2", reminder_hours: 24,
      }) },
      { path: "/api/v1/reviews/rvc_1/items", respond: () => ok({ items: [keep] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/reviews/*" element={<Reviews />} /></Routes>, "/reviews/campaigns/rvc_1");
    await screen.findByText("Spring", {}, { timeout: 15_000 });
    expect(screen.getByText("Campaign scope")).toBeVisible();
    for (const id of ["src_1", "prn_1", "idy_1", "usr_2"]) expect(screen.getByText(id)).toBeVisible();
    expect(screen.getByText("Only accounts of other organisations")).toBeVisible();
    expect(screen.getByText("Unused for at least 90 days")).toBeVisible();
    const row = await screen.findByRole("row", { name: /Needed for payroll/ });
    expect(within(row).getByText("Keep until")).toBeVisible();
    expect(row.querySelector(`time[datetime="${keep.keep_until}"]`)).toBeInTheDocument();
    expect(row.querySelector(`time[datetime="${keep.decided_at}"]`)).toBeInTheDocument();
    expect(server.seen.some((r) => r.url.includes("/users") || r.url.includes("/sources"))).toBe(false);
  });

  it("keeps the reviewer selector stable while the directory is loading or unavailable", async () => {
    let finish!: (reply: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["reviews.manage", "users.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/users", respond: () => pending },
      { path: "/api/v1/reviews", respond: () => ok({ items: [] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<CampaignList />, "/reviews/campaigns");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Start a campaign" }));
    const dialog = within(await screen.findByRole("dialog"));
    const picker = dialog.getByRole("combobox", { name: "Fallback reviewer" });
    expect(picker).toBeDisabled();
    expect(dialog.queryByLabelText("Fallback reviewer (user ID)")).toBeNull();
    finish(fail(503, "unavailable", "Directory unavailable"));
    await dialog.findByRole("button", { name: "Try again" });
    expect(dialog.getByRole("combobox", { name: "Fallback reviewer" })).toBe(picker);
    expect(picker).toBeDisabled();
    expect(dialog.getByRole("button", { name: "Start a campaign" })).toBeDisabled();
  });

  it("distinguishes fallback reviewers who share a display name and sends the selected user's ID", async () => {
    const users = [
      { name: "Sam Rivera", status: "active", id: "usr_2", email: "sam@halden.example" },
      { name: "Sam Rivera", status: "active", id: "usr_3", email: "sam.finance@halden.example" },
    ];
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["reviews.manage", "users.read", "sources.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/users", respond: () => ok({ items: users }) },
      { path: "/api/v1/sources", respond: () => ok({ items: [] }) },
      { path: "/api/v1/reviews", respond: () => ok({ items: [] }) },
      { method: "POST", path: "/api/v1/reviews", respond: () => ok({ id: "rvc_1" }, 201) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<CampaignList />, "/reviews/campaigns");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Start a campaign" }, { timeout: 15_000 }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.type(dialog.getByLabelText("Name"), "Quarterly");
    const fallback = await dialog.findByRole("combobox", { name: "Fallback reviewer" });
    expect(dialog.getByRole("option", { name: "Sam Rivera (sam@halden.example)" })).toBeVisible();
    await user.selectOptions(fallback, dialog.getByRole("option", { name: "Sam Rivera (sam.finance@halden.example)" }));
    await user.click(dialog.getByRole("button", { name: "Start a campaign" }));
    expect(server.seen.find((r) => r.method === "POST")?.body).toMatchObject({ fallback_user_id: "usr_3" });
  });
  it("is decided with the keyboard alone, and says that last use is not known", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: [] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/review-items", respond: () => ok({ items: [item] }) },
      { path: "/api/v1/review-items/rvi_1", respond: () => ok({ ...item, takes_away: { possible: true, total: 1, losses: [], steps: [] } }) },
      { method: "POST", path: "/api/v1/review-items/rvi_1/decision", respond: () => ok(item) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/reviews/*" element={<Reviews />} /></Routes>, "/reviews");
    expect(await screen.findByText("Not known", {}, { timeout: 15_000 })).toBeInTheDocument();
    const user = userEvent.setup();
    await user.keyboard("r");
    expect(screen.getByRole("radio", { name: "Remove" })).toBeChecked();
    await waitFor(() => expect(screen.getByLabelText("Reason")).toHaveFocus());
    await user.keyboard("Left the team.");
    await user.keyboard("{Control>}{Enter}{/Control}");
    await vi.waitFor(() => expect(server.seen.find((s) => s.url.endsWith("/decision"))?.body).toEqual({ decision: "remove", reason: "Left the team." }));
  }, 60_000);

  it("holds decisions when the removal preview failed and never asks a fallback to pass on a review", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: [] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/review-items", respond: () => ok({ items: [{ ...item, asked_as: "fallback" }] }) },
      { path: "/api/v1/review-items/rvi_1", respond: () => fail(503, "offline", "Impact could not be loaded.") },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/reviews/*" element={<Reviews />} /></Routes>, "/reviews");
    await screen.findByText("Impact could not be loaded.", {}, { timeout: 15_000 });
    const user = userEvent.setup();
    await user.keyboard("n{Control>}{Enter}{/Control}");
    expect(screen.queryByRole("radio", { name: "Not mine to decide" })).not.toBeInTheDocument();
    await user.keyboard("r");
    await waitFor(() => expect(screen.getByLabelText("Reason")).toHaveFocus());
    await user.keyboard("Left the team.{Control>}{Enter}{/Control}");
    expect(screen.getByRole("button", { name: "Save and go on" })).toBeDisabled();
    expect(server.seen.some((s) => s.method === "POST")).toBe(false);
  });

  it("counts only decisions and shows separately what the provider verified and what it blocked", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["audit.read"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/reviews/rvc_1", respond: () => ok({
        id: "rvc_1", state: "closed", name: "Quarterly review", items: 7, limits: [], deadline: "2026-08-01T12:00:00Z",
        counts: { open: 1, keep: 1, remove: 4, gone: 1, "result.removed": 1, "result.not_verified": 2, blocked: 1 },
      }) },
      { path: "/api/v1/reviews/rvc_1/items", respond: () => ok({ items: [] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/reviews/*" element={<Reviews />} /></Routes>, "/reviews/campaigns/rvc_1");
    expect(await screen.findByRole("progressbar", { name: "5 of 7 decided" }, { timeout: 15_000 })).toHaveValue(5);
    expect(screen.getByText("Removed").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText("Not verified").nextElementSibling).toHaveTextContent("2");
    expect(screen.getByText("Blocked").nextElementSibling).toHaveTextContent("1");
    expect(screen.queryByRole("button", { name: "Propose the removals" })).not.toBeInTheDocument();
  });
});
