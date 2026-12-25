import { screen, within } from "@testing-library/react";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { ChannelDetail } from "./ChannelDetail";

afterEach(() => vi.unstubAllGlobals());

const channel = {
  id: "ntc_1", name: "Ops mail", kind: "smtp", scope: "shared", enabled: true, status: "failing", target: "smtp.example:587", consecutive_failures: 3, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z", version: 1,
  last_error_code: "tls_verification_failed", last_failure_at: "2026-12-25T10:00:00Z", settings: { host: "smtp.example", port: 587, security: "starttls" },
  secrets: [{ key: "password", set: true, updated_at: "2026-12-01T00:00:00Z" }],
};
const delivery = (state: string, extra: Record<string, unknown> = {}) => ({ id: `ntf_${state}`, state, audience: "room", attempts: 1, max_attempts: 6, created_at: "2026-12-25T10:00:00Z", subject: "Test", kind: "smtp", event: "notify", key: state, ref: { id: "", type: "" }, severity: "info", purpose: "message", ...extra });

describe("a notification channel", () => {
  it("says why it fails and what to do, never shows a secret, and never calls accepted delivered", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["settings.manage"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/notify/channels/ntc_1", respond: () => ok(channel) },
      { path: "/api/v1/notify/channels/ntc_1/deliveries", respond: () => ok({ items: [delivery("accepted"), delivery("failed", { error_code: "tls_verification_failed" }), delivery("queued")] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Routes><Route path="/settings/notifications/:id" element={<ChannelDetail />} /></Routes>, "/settings/notifications/ntc_1");
    expect(await screen.findByRole("heading", { level: 1, name: "Ops mail" })).toBeInTheDocument();
    expect(screen.getByText("Failing")).toBeInTheDocument();
    expect(screen.getAllByText(/certificate is not signed by a trusted authority/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Fix the certificate, or give the channel the right CA certificate/)).toBeInTheDocument();
    expect(screen.getByText(/Set, not shown/)).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Deliveries of this channel" });
    const rows = within(table).getAllByRole("row");
    expect(within(rows[1]).getByText("Accepted by the receiver")).toBeInTheDocument();
    expect(within(rows[1]).queryByText("Delivered")).not.toBeInTheDocument();
    expect(within(rows[3]).getByText("Queued")).toBeInTheDocument();
  });
});
