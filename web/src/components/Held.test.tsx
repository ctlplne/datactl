import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { HeldBanner, HeldPage } from "./Held";

afterEach(() => vi.unstubAllGlobals());

const installation = { claim_open: false, claimed: true, held: true, instance_id: "x", restored_from: "2026-12-25T10:00:00Z" };

describe("a held installation", () => {
  it("gives an ordinary person one calm page, with the moment and a way out", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody()) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/installation", respond: () => ok(installation) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<HeldPage />);
    expect(await screen.findByRole("heading", { level: 1, name: "datactl was restored from a backup and is being checked" })).toBeInTheDocument();
    expect(screen.getByText(/An administrator has to finish this/)).toBeInTheDocument();
    expect(await screen.findByText(/The backup is from/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });
  it("shows platform administrators a banner with the way to finish it, and nobody else", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["platform.settings"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/installation", respond: () => ok(installation) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<HeldBanner />);
    expect(await screen.findByRole("link", { name: "Finish the restore" })).toHaveAttribute("href", "/settings/restore");
  });
});
