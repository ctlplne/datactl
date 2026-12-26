import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { channelDraft, channelSettings } from "@/lib/channelRoute";
import { Mail } from "./Mail";

afterEach(() => vi.unstubAllGlobals());

const hold = (over: Record<string, unknown> = {}) => ({
  id: "mhd_1", gateway: "svc_1", copy: "cpy_1", round: 1, copy_gone: false, route: "rte_1", message_id: "<a@b>", sender: "ana@halden.example", recipients: [{ address: "x@partner.example", state: "held", code: "" }],
  classes: ["payment.pan"], max_tier: "restricted", code: "approval_required", rule_id: "r1", decision_id: "dec_1", bytes: 100, needs_other: true, state: "held", held_at: "2026-12-25T10:00:00Z", expires_at: "2026-12-28T10:00:00Z", ...over,
});

function setup(h: Record<string, unknown>, release?: () => Response) {
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["mail.read", "mail.release"] })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/mail-holds/mhd_1", respond: () => ok(h) },
    { method: "POST", path: "/api/v1/mail-holds/mhd_1/release", respond: () => release?.() ?? ok(h) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Routes><Route path="/mail/*" element={<Mail />} /></Routes>, "/mail/mhd_1");
}

describe("held mail", () => {
  it("says that releasing a message whose delivery is unknown sends it again, and that a silent gateway delays the decision", async () => {
    setup(hold({ code: "delivery_unknown", copy_gone: true }));
    expect(await screen.findByText("Releasing sends it again", {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(screen.getByText(/does nothing if the hold has ended by then/)).toBeInTheDocument();
  });
  it("explains the server's refusal to let the sender's approval count", async () => {
    setup(hold(), () => fail(403, "separation_of_duties", "x"));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Release" }, { timeout: 10_000 }));
    const d = await screen.findByRole("dialog", { name: "Release this message?" });
    await user.type(within(d).getByLabelText("Your reason"), "Looked at it.");
    await user.click(within(d).getByRole("button", { name: "Release" }));
    expect(await within(d).findByText(/somebody other than the sender/)).toBeInTheDocument();
  });
  it("sends only the settings that belong to the kind of a route", () => {
    const d = { ...channelDraft(), networks: "10.0.0.0/8\n", holdHours: "24", proxies: "1.2.3.4", groups: "@halden.example = staff, finance" };
    expect(channelSettings("mail", d)).toEqual({ networks: ["10.0.0.0/8"], hold_hours: 24, groups: { "@halden.example": ["staff", "finance"] } });
    expect(channelSettings("icap", d)).toEqual({ trusted_proxies: ["1.2.3.4"], groups: { "@halden.example": ["staff", "finance"] } });
    expect(channelSettings("model", d)).toBeUndefined();
  });
});
