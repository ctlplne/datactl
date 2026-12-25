import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { CaseDetail } from "./CaseDetail";

afterEach(() => vi.unstubAllGlobals());

const later = new Date(Date.now() + 5 * 3600_000).toISOString();
const c = (over: Record<string, unknown> = {}) => ({
  id: "cas_1", name: "C-1", title: "Everybody can read payroll", kind: "exposure", severity: "high", state: "open", present: true, checkable: true, can_take: true, mine: true, overdue: false, reopened: 0,
  facts: { objects: 2 }, first_seen_at: "2026-12-24T10:00:00Z", last_seen_at: "2026-12-25T10:00:00Z", opened_at: "2026-12-24T10:00:00Z", checked_at: "2026-12-25T10:00:00Z",
  assignee_name: "Dana Weiss", asked_as: "owner", answer_by: later, fix_by: later,
  asked: [{ user_id: "usr_2", name: "Dana Weiss", role: "owner", step: 1, at: "2026-12-24T10:00:00Z", channels: ["Ops mail"] }],
  deliveries: [
    { at: "2026-12-24T10:00:01Z", channel: "Ops mail", name: "Dana Weiss", state: "accepted", subject: "Case" },
    { at: "2026-12-24T10:00:02Z", channel: "Ops mail", name: "Omar Haddad", state: "failed", problem: "smtp_auth_refused", subject: "Case" },
  ],
  plan: { fix_hours: 72, steps: [{ who: ["owner"], minutes: 240, channels: "all" }] }, current_step: 1, links: [], events: [{ at: "2026-12-24T10:00:00Z", event: "opened" }],
  ...over,
});

function setup(body: Record<string, unknown>, take?: () => Response) {
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["cases.read", "cases.work", "changes.approve"], user: { id: "usr_2", name: "Dana Weiss", email: "d@x.example", time_zone: "UTC" } })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/cases/cas_1", respond: () => ok(body) },
    { path: "/api/v1/case-rules", respond: () => ok({ items: [] }) },
    { method: "POST", path: "/api/v1/cases/cas_1/take", respond: () => take?.() ?? ok(body) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Routes><Route path="/cases/:id" element={<CaseDetail />} /></Routes>, "/cases/cas_1");
  return server;
}

describe("a case", () => {
  it("leads with taking it, and says that taking changes nothing about the problem", async () => {
    setup(c());
    expect(await screen.findByRole("heading", { level: 1, name: "C-1 Everybody can read payroll" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Take this case" })).toHaveClass("bg-primary");
    expect(screen.getByText(/Nobody has taken this case yet/)).toBeInTheDocument();
    const d = await screen.findByRole("button", { name: "Take this case" });
    await userEvent.setup().click(d);
    const dialog = await screen.findByRole("dialog", { name: "Take this case?" });
    expect(within(dialog).getByText(/The problem stays until it is repaired and datactl has looked again/)).toBeInTheDocument();
  });

  it("shows the last look apart from the state, and the countdown in words", async () => {
    setup(c({ state: "taken", taken_by: "Dana Weiss" }));
    expect(await screen.findByText(/The problem was still there when datactl last looked/)).toBeInTheDocument();
    expect(screen.getByText(/taking a case stops the escalation and nothing else/i)).toBeInTheDocument();
    expect(screen.getAllByText(/in 5 hours|in 4 hours and 59 minutes/).length).toBeGreaterThan(0);
  });

  it("shows accepted as accepted, never as delivered, and a failure with its reason", async () => {
    setup(c());
    const msgs = await screen.findByRole("table", { name: "Messages about this case" });
    const rows = within(msgs).getAllByRole("row");
    expect(within(rows[1]).getByText("Accepted by the receiver")).toBeInTheDocument();
    expect(within(rows[1]).queryByText("Delivered")).not.toBeInTheDocument();
    expect(within(rows[2]).getByText("Failed")).toBeInTheDocument();
    expect(within(rows[2]).getByText(/The mail server refused the account/)).toBeInTheDocument();
  });

  it("explains an already taken refusal in place and offers to look again", async () => {
    setup(c(), () => fail(409, "already_taken", "Omar Haddad"));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Take this case" }));
    const d = await screen.findByRole("dialog", { name: "Take this case?" });
    await user.click(within(d).getByRole("button", { name: "Take" }));
    expect(await within(d).findByText(/Somebody else was faster/)).toBeInTheDocument();
    expect(within(d).getByText("Omar Haddad")).toBeInTheDocument();
    expect(within(d).getByRole("button", { name: "Show the case as it is now" })).toBeInTheDocument();
  });

  it("asks the second person, not the asker, to decide about an exception", async () => {
    setup(c({ state: "taken", taken_by: "Dana Weiss", exception: { until: "2027-01-30T00:00:00Z", reason: "Rebuild", asked_by: "Omar Haddad" } }));
    expect(await screen.findByRole("button", { name: "Decide about the exception" })).toBeInTheDocument();
  });

  it("closes only with a reason, and a manual case needs a person's judgement", async () => {
    setup(c({ state: "fixed", checkable: false, present: false, severity: "low", taken_by: "Dana Weiss", fixed_by: "Dana Weiss", checked_at: undefined }));
    expect(await screen.findByText(/datactl cannot see by itself whether this is solved/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Close the case" }));
    const d = await screen.findByRole("dialog", { name: "Close this case?" });
    expect(within(d).getByRole("button", { name: "Close with a reason" })).toBeDisabled();
  });
});
