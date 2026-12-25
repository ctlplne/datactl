import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Route, Routes } from "react-router-dom";
import { Shell, allowed, navItems } from "./Shell";
import { mockServer, ok, renderApp, sessionBody } from "@/test/render";

afterEach(() => vi.unstubAllGlobals());

describe("permission aware navigation", () => {
  it("lists every area, and marks the ones the person's roles do not open", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody()) },
      { path: "/api/v1/roles", respond: () => ok({ items: [{ id: "auditor", name: "Auditor", description: "", permissions: ["audit.read"], privileged: true }] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<p>page</p>} />
        </Route>
      </Routes>,
    );
    const nav = (await screen.findAllByRole("navigation", { name: "Main" }))[0];
    expect(within(nav).getByRole("link", { name: "Home" })).not.toHaveTextContent("Needs a role");
    await waitFor(() => expect(within(nav).getByRole("link", { name: /Explorer/ })).not.toHaveTextContent("Needs a role"));
    expect(within(nav).getByRole("link", { name: /Audit/ })).toHaveTextContent("Needs a role you do not have");
    expect(within(nav).getByRole("link", { name: /People/ })).toHaveTextContent("Needs a role you do not have");
  });

  it("decides access from any one of an area's permissions", () => {
    const gateway = navItems.find((i) => i.to === "/gateway");
    expect(gateway && allowed(gateway, (p) => p === "decisions.read")).toBe(true);
    expect(gateway && allowed(gateway, () => false)).toBe(false);
    const home = navItems.find((i) => i.to === "/");
    expect(home && allowed(home, () => false)).toBe(true);
  });
});
