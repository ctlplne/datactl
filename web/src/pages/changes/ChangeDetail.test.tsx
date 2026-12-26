import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { ChangeDetail } from "./ChangeDetail";

afterEach(() => vi.unstubAllGlobals());

const change = (over: Record<string, unknown> = {}) => ({
  id: "chg_1", kind: "remove_access", state: "proposed", title: "End agent access", reason: "Too broad", source_id: "src_1", source_name: "Shop db",
  proposed_by: "Sam Rivera", proposed_at: "2026-12-25T10:00:00Z", digest: "sha256:abc", steps: 1, steps_done: 0,
  plan: { canary: 0, identity: "datactl_change", items: [{ id: "i1", text: "Remove membership", statement: "REVOKE a FROM b", undo: "GRANT a TO b", type: "membership", before: { applied: true } }], keeps: [], impact: { complete: true, examined: 3, identities: 1, objects: 1, total: 1, losses: [] }, recovery: "Put back by a reversal", kind: "remove_access", schema: 1, settings: "x", simulated_at: "2026-12-25T10:00:00Z", source_id: "src_1", source_name: "Shop db" },
  items: [{ id: "i1", text: "Remove membership", statement: "REVOKE a FROM b", undo: "GRANT a TO b", type: "membership", state: "sent", attempts: 1, before: { applied: true } }],
  events: [], ...over,
});

function setup(c: Record<string, unknown>, perms: string[], decide?: () => Response) {
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: perms, user: { id: "usr_1", name: "Priya Nair", email: "p@x.example", time_zone: "UTC" } })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/changes/chg_1", respond: () => ok(c) },
    { method: "POST", path: "/api/v1/changes/chg_1/decision", respond: () => decide?.() ?? ok(c) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Routes><Route path="/changes/:id" element={<ChangeDetail />} /></Routes>, "/changes/chg_1");
  return server;
}

describe("a change", () => {
  it("never calls a change that was only applied verified, and shows a sent step as sent", async () => {
    setup(change({ state: "applied" }), ["changes.read"]);
    expect((await screen.findAllByText("Applied, not checked yet")).length).toBeGreaterThan(0);
    expect(screen.queryByText("Verified")).not.toBeInTheDocument();
    expect(screen.getByText("Sent. Not confirmed yet")).toBeInTheDocument();
  });

  it("calls only a verified change verified", async () => {
    setup(change({ state: "verified", items: [{ id: "i1", text: "x", state: "done", attempts: 1, observed: "confirmed", statement: "", undo: "", type: "membership", before: { applied: true } }] }), ["changes.read"]);
    expect((await screen.findAllByText("Verified")).length).toBeGreaterThan(0);
  });

  it("says why the proposer cannot approve, and maps the refusal of the server to a next step", async () => {
    setup(change({ proposed_by: "Priya Nair" }), ["changes.read", "changes.approve"], () => fail(403, "own_work", "someone other than the author must decide"));
    const user = userEvent.setup();
    expect(await screen.findByText(/Approving needs a different person/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Approve" }));
    const d = await screen.findByRole("dialog", { name: "Approve this plan?" });
    await user.type(within(d).getByLabelText("Your note"), "Looks right");
    await user.click(within(d).getByRole("button", { name: "Approve" }));
    expect(await within(d).findByText(/you cannot approve or refuse it/)).toBeInTheDocument();
  });

  it("sends the digest that was shown", async () => {
    const server = setup(change(), ["changes.read", "changes.approve"]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    const d = await screen.findByRole("dialog");
    await user.type(within(d).getByLabelText("Your note"), "Fine");
    await user.click(within(d).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(server.seen.find((s) => s.url.endsWith("/decision"))?.body).toEqual({ approve: true, digest: "sha256:abc", note: "Fine" }));
  });

  it("offers each action only in the states where it applies", async () => {
    setup(change({ state: "approved" }), ["changes.read", "changes.execute", "changes.propose"]);
    expect(await screen.findByRole("button", { name: "Run it" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause" })).not.toBeInTheDocument();
  });

  it("asks for the word also when the source stopped answering after the plan was made", async () => {
    let asked = 0;
    const server = setup(change(), ["changes.read", "changes.approve"], () => (asked++ === 0 ? fail(409, "unconfirmed_impact", "some permissions could not be read again") : ok(change())));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    const d = await screen.findByRole("dialog");
    await user.type(within(d).getByLabelText("Your note"), "Fine");
    await user.click(within(d).getByRole("button", { name: "Approve" }));
    const box = await within(d).findByRole("checkbox", { name: /more or fewer people may lose access/ });
    expect(within(d).getByRole("button", { name: "Approve" })).toBeDisabled();
    await user.click(box);
    await user.click(within(d).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(server.seen.filter((s) => s.url.endsWith("/decision")).at(-1)?.body).toEqual({ approve: true, digest: "sha256:abc", note: "Fine", accept_unconfirmed: true }));
  });

  it("lets a plan with unread permissions be approved only after the approver has said so", async () => {
    const c = change();
    const server = setup({ ...c, plan: { ...c.plan, impact: { ...c.plan.impact, unconfirmed: true } } }, ["changes.read", "changes.approve"]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    const d = await screen.findByRole("dialog");
    await user.type(within(d).getByLabelText("Your note"), "Fine");
    expect(within(d).getByRole("button", { name: "Approve" })).toBeDisabled();
    await user.click(within(d).getByRole("checkbox", { name: /more or fewer people may lose access/ }));
    await user.click(within(d).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(server.seen.find((s) => s.url.endsWith("/decision"))?.body).toEqual({ approve: true, digest: "sha256:abc", note: "Fine", accept_unconfirmed: true }));
  });
});
