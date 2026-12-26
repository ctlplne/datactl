import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { SiemExport } from "./SiemExport";

afterEach(() => vi.unstubAllGlobals());

const stamp = "2026-12-21T14:12:02.123456Z";
const later = "2026-12-21T14:12:02.123457Z";
const active = { id: "exs_2", name: "Events", format: "https", address: "https://collector.example/", settings: {}, classes: ["audit"], paused: false, delivered: 0, updated_at: stamp };

function concurrentEdit(stream = active) {
  let current = stream;
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["export.manage"] })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/export-streams", respond: () => ok({ items: [current] }) },
    { method: "PUT", path: "/api/v1/export-streams/exs_2", respond: () => {
      if (current === stream) {
        current = { ...stream, name: "Reports", paused: true, updated_at: later };
        return fail(409, "stream_changed");
      }
      return ok(current);
    } },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<SiemExport />, "/settings/export");
  return () => server.seen.filter((r) => r.method === "PUT").map((r) => r.body);
}

it("keeps the unsaved edit on conflict, then reloads the paused stream only on request", async () => {
  const writes = concurrentEdit();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Change: Events" }, { timeout: 15_000 }));
  const dialog = within(await screen.findByRole("dialog"));
  await user.type(dialog.getByLabelText("Name"), " archive");
  await user.click(dialog.getByRole("button", { name: "Save" }));
  expect(writes()).toMatchObject([{ name: "Events archive", if_updated_at: stamp, paused: false }]);
  expect(await dialog.findByText("This destination changed elsewhere")).toBeVisible();
  expect(dialog.getByLabelText("Name")).toHaveValue("Events archive");
  expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
  await user.click(dialog.getByRole("button", { name: "Discard edits and reload" }));
  const latest = within(await screen.findByRole("dialog", { name: "Change: Reports" }));
  expect(latest.getByLabelText("Name")).toHaveValue("Reports");
  expect(writes()).toHaveLength(1);
  await user.type(latest.getByLabelText("Name"), " archive");
  await user.click(latest.getByRole("button", { name: "Save" }));
  expect(writes()[1]).toMatchObject({ name: "Reports archive", if_updated_at: later, paused: true });
});

it("uses the exact version for pause and resume and never retries a stale write silently", async () => {
  const writes = concurrentEdit();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Pause: Events" }, { timeout: 15_000 }));
  expect(writes()).toMatchObject([{ if_updated_at: stamp, paused: true }]);
  expect(await screen.findByText("This destination changed elsewhere")).toBeVisible();
  await user.click(await screen.findByRole("button", { name: "Resume: Reports" }));
  expect(writes()).toMatchObject([{ if_updated_at: stamp, paused: true }, { if_updated_at: later, paused: false }]);
});

it("disables edits and pause when the destination has no revision", async () => {
  const writes = concurrentEdit({ ...active, updated_at: "" });
  expect(await screen.findByRole("button", { name: "Pause: Events" }, { timeout: 15_000 })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Change: Events" })).toBeDisabled();
  expect(writes()).toHaveLength(0);
});

it("keeps Sentinel's sovereign token endpoint when an operator edits the stream", async () => {
  const settings = {
    entra_tenant_id: "directory", client_id: "client", rule_id: "rule", stream_name: "Custom_Events_CL",
    token_url: "https://identity.example/tenant/token",
  };
  const ca = "test trust anchor\r\n";
  const stream = { id: "exs_1", name: "Records", format: "sentinel", address: "https://logs.example/", settings, classes: ["audit"], has_token: true, ca_pem: ca, delivered: 0, updated_at: stamp };
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["export.manage"] })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/export-streams", respond: () => ok({ items: [stream] }) },
    { method: "PUT", path: "/api/v1/export-streams/exs_1", respond: () => ok(stream) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<SiemExport />, "/settings/export");
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Change: Records" }, { timeout: 15_000 }));
  const dialog = within(await screen.findByRole("dialog"));
  await user.type(dialog.getByLabelText("Name"), " archive");
  await user.click(dialog.getByRole("button", { name: "Save" }));
  const put = server.seen.find((r) => r.method === "PUT");
  expect(put?.body).toMatchObject({ name: "Records archive", settings, ca_pem: ca, if_updated_at: stamp });
  expect(put?.body).not.toHaveProperty("token");
  expect(put?.body).not.toHaveProperty("token_ref");
  await user.click(await screen.findByRole("button", { name: "Change: Records" }));
  const edit = within(await screen.findByRole("dialog"));
  await user.type(edit.getByDisplayValue(settings.token_url), "/other");
  expect(edit.getByRole("button", { name: "Save" })).toBeDisabled();
  await user.click(edit.getByRole("checkbox", { name: "Remove the stored credential" }));
  expect(edit.getByRole("button", { name: "Save" })).toBeEnabled();
});
