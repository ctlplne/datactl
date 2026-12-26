import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { Restore } from "./Restore";

afterEach(() => vi.unstubAllGlobals());

const review = (over: Record<string, unknown> = {}) => ({
  held: true, newer_policy: false, restored_at: "2026-12-25T12:00:00Z", restored_from: "2026-12-25T10:00:00Z",
  ended: { api_tokens: 2, approved_changes: 0, privacy_packages: 3, evidence_bundles: 0, invitations: 1, messages: 0, paused_changes: 1, task_grants: 0 },
  tenants: [{ slug: "halden", active_agents: 2, active_people: 5, administrators: 2, gateways: [{ id: "gw_1", known_sequence: 3, newer: true, sequence: 5, seen_at: "2026-12-25T12:01:00Z" }], last_audit_record: 900, paused_changes: 1, scanned_since: 0, sources: 3 }],
  ...over,
});

function setup(r: Record<string, unknown>) {
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["platform.settings"] })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/installation/restore", respond: () => ok(r) },
    { method: "POST", path: "/api/v1/installation/release", respond: () => ok(review({ held: false })) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Routes><Route path="/" element={<Restore />} /></Routes>);
  return server;
}

describe("finishing a restore", () => {
  it("shows the moment after which everything is missing, what was ended and the counts of the review", async () => {
    setup(review());
    expect(await screen.findByText(/Everything after .* is missing/, {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(screen.getByText("API tokens")).toBeInTheDocument();
    expect(screen.getByText("Privacy downloads").nextElementSibling).toHaveTextContent("3");
    expect(screen.getByText(/Now 5 people are active, 2 of them administrators/)).toBeInTheDocument();
    expect(screen.getByText("newer than the backup")).toBeInTheDocument();
  });
  it("marks a gateway without a post-restore heartbeat as unknown and explains partial scans", async () => {
    const tenant = { ...review().tenants[0], active_agents: 1, active_people: 1, administrators: 1, sources: 1,
      gateways: [{ id: "gw_2", known_sequence: 4, newer: false, sequence: 2 }] };
    setup(review({ tenants: [tenant] }));
    expect(await screen.findByText(/No report since the restore/, {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(screen.queryByText(/No gateway has a newer policy/)).not.toBeInTheDocument();
    expect(screen.queryByText(/bundle 2/)).not.toBeInTheDocument();
    expect(screen.getByText(/1 person is active/)).toBeInTheDocument();
    expect(screen.getByText(/1 active service identity/)).toBeInTheDocument();
    expect(screen.getByText(/1 change is paused/)).toBeInTheDocument();
    expect(screen.getByText(/0 of 1 active sources? .*partial scans count/i)).toBeInTheDocument();
  });
  it("asks for its own yes before releasing over a newer policy, and sends it", async () => {
    const server = setup(review({ newer_policy: true }));
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("What you checked", {}, { timeout: 10_000 }), "Looked at the list.");
    const release = screen.getByRole("button", { name: "Release the installation" });
    expect(release).toBeDisabled();
    await user.click(screen.getByLabelText("I accept that gateways go back to the older policy"));
    await user.click(release);
    const d = await screen.findByRole("dialog", { name: "Release now?" });
    await user.click(within(d).getByRole("button", { name: "Release the installation" }));
    expect(await screen.findByText("The installation is released", {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(server.seen.find((s) => s.url.endsWith("/release"))?.body).toEqual({ note: "Looked at the list.", accept_older_policy: true });
  });
  it("says when nothing is held", async () => {
    setup(review({ held: false }));
    expect(await screen.findByText("This installation is not held")).toBeInTheDocument();
  });
});
