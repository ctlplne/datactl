import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { Sites } from "./Sites";

afterEach(() => vi.unstubAllGlobals());

const site = { id: "sit_1", name: "Lindau", region: "de", read_by: "workers", detail: "opaque_names", sources: 1, workers: 1, revision: "rev-2" };

function setup(permissions: string[]) {
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/sites", respond: () => ok({ items: [site] }) },
    { method: "POST", path: "/api/v1/sites", respond: () => ok(site, 201) },
    { path: "/api/v1/workers", respond: () => ok({ items: [] }) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Sites />, "/sources/sites");
  return server;
}

describe("sites and workers", () => {
  it("requires a fresh site after a competing change and keeps worker privacy when renaming", async () => {
    let changed = false;
    const before = { ...site, read_by: "server", detail: "full", revision: "rev-1" };
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["sources.read", "settings.manage"] })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { path: "/api/v1/sites", respond: () => ok({ items: [changed ? site : before] }) },
      { method: "PUT", path: "/api/v1/sites/sit_1", respond: () => {
        if (changed) return ok(site);
        changed = true;
        return fail(409, "conflict");
      } },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Sites />, "/sources/sites");
    const user = userEvent.setup();
    const writes = () => server.seen.filter((r) => r.method === "PUT").map((r) => r.body);
    await user.click(await screen.findByRole("button", { name: "Change: Lindau" }, { timeout: 15_000 }));
    const form = within(await screen.findByRole("dialog"));
    await user.type(form.getByLabelText("Name"), " office");
    await user.click(form.getByRole("button", { name: "Save" }));
    expect(writes()).toMatchObject([{ if_revision: "rev-1", read_by: "server", detail: "full" }]);
    expect(await form.findByText("Review the current site settings")).toBeVisible();
    expect(form.getByRole("button", { name: "Save" })).toBeDisabled();
    await user.click(form.getByRole("button", { name: "Discard edits and reload" }));
    const detail = await screen.findByLabelText("Detail sent to the server");
    expect(detail).toHaveValue("opaque_names");
    const fresh = within(screen.getByRole("dialog"));
    expect(fresh.getByLabelText("Who reads the sources of this site")).toHaveValue("workers");
    expect(writes()).toHaveLength(1);
    await user.type(fresh.getByLabelText("Name"), " office");
    await user.click(fresh.getByRole("button", { name: "Save" }));
    expect(writes()[1]).toMatchObject({ if_revision: "rev-2", read_by: "workers", detail: "opaque_names", name: "Lindau office" });
    expect(server.seen.some((r) => r.url.startsWith("/api/v1/workers"))).toBe(false);
  });

  it("uses the count from the site when the viewer cannot list workers", async () => {
    const server = setup(["sources.read"]);
    await screen.findByText("Lindau", {}, { timeout: 15_000 });
    expect(screen.queryByText(/No worker is connected/)).not.toBeInTheDocument();
    expect(server.seen.some((r) => r.url.startsWith("/api/v1/workers"))).toBe(false);
    expect(screen.getByText(/services.read/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add a site" })).not.toBeInTheDocument();
  });

  it("offers local name protection only to sites with workers and saves it explicitly", async () => {
    const server = setup(["sources.read", "services.read", "settings.manage"]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Add a site" }, { timeout: 15_000 }));
    const dialog = within(await screen.findByRole("dialog", { name: "Add a site" }));
    expect(dialog.queryByLabelText("Detail sent to the server")).not.toBeInTheDocument();
    await user.type(dialog.getByLabelText("Name"), "Seaside");
    await user.selectOptions(dialog.getByLabelText("Who reads the sources of this site"), "workers");
    await user.selectOptions(dialog.getByLabelText("Detail sent to the server"), "opaque_names");
    expect(dialog.getByText(/PostgreSQL/)).toBeVisible();
    await user.click(dialog.getByRole("button", { name: "Add a site" }));
    await vi.waitFor(() => expect(server.seen.find((r) => r.method === "POST")?.body).toEqual({
      name: "Seaside", region: "", read_by: "workers", detail: "opaque_names",
    }));
  });
});
