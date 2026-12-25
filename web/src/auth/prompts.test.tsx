import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, csrf } from "@/lib/api";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";

afterEach(() => {
  vi.unstubAllGlobals();
  csrf.clear();
});

function Form({ onDone }: { onDone: (v: string) => void }) {
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        try {
          await api.post("/api/v1/users", { name });
          onDone(name);
        } catch (x) {
          setErr(x instanceof Error ? x.message : "failed");
        }
      }}
    >
      <label>
        Person
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <button type="submit">Invite</button>
      <p role="status">{err}</p>
    </form>
  );
}

describe("step up in the middle of a form", () => {
  it("asks for the authenticator code, keeps the form and repeats the request", async () => {
    let attempts = 0;
    let factor = 0;
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ second_factor: "verified" })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      {
        method: "POST",
        path: "/api/v1/users",
        respond: () => (++attempts === 1 ? fail(403, "step_up_required", "Confirm with your second factor to continue.") : ok({ id: "usr_9" }, 201)),
      },
      {
        method: "POST",
        path: "/api/v1/session/factor",
        respond: (body) => {
          factor++;
          return (body as { code: string }).code === "123456" ? ok(sessionBody({ second_factor: "verified", step_up_fresh: true })) : fail(401, "wrong_credentials", "no");
        },
      },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    const done = vi.fn();
    renderApp(<Form onDone={done} />);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Person"), "Priya Nair");
    await user.click(screen.getByRole("button", { name: "Invite" }));

    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
    await user.type(within(dialog).getByLabelText("Code"), "000000");
    await user.click(within(dialog).getByRole("button", { name: "Confirm and continue" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("not accepted");
    await user.clear(within(dialog).getByLabelText("Code"));
    await user.type(within(dialog).getByLabelText("Code"), "123456");
    await user.click(within(dialog).getByRole("button", { name: "Confirm and continue" }));

    await waitFor(() => expect(done).toHaveBeenCalledWith("Priya Nair"));
    expect(attempts).toBe(2);
    expect(factor).toBe(2);
    // What the person typed was never cleared.
    expect(screen.getByLabelText("Person")).toHaveValue("Priya Nair");
    // Both attempts carried the same body.
    const posts = server.seen.filter((s) => s.method === "POST" && s.url === "/api/v1/users");
    expect(posts.map((p) => p.body)).toEqual([{ name: "Priya Nair" }, { name: "Priya Nair" }]);
  });

  it("reports that the action was not done when the person gives up", async () => {
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody({ second_factor: "verified" })) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { method: "POST", path: "/api/v1/users", respond: () => fail(403, "step_up_required") },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    const done = vi.fn();
    renderApp(<Form onDone={done} />);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Person"), "Priya");
    await user.click(screen.getByRole("button", { name: "Invite" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(await screen.findByText(/not done because it was not confirmed/)).toBeInTheDocument();
    expect(done).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Person")).toHaveValue("Priya");
  });
});

describe("a session that ended in the middle of a form", () => {
  it("signs in again, repeats the request and keeps the form", async () => {
    let n = 0;
    const server = mockServer([
      { path: "/api/v1/session", respond: () => ok(sessionBody()) },
      { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
      { method: "POST", path: "/api/v1/users", respond: () => (++n === 1 ? fail(401, "sign_in_required", "Your session has ended.") : ok({ id: "usr_9" }, 201)) },
      { method: "POST", path: "/api/v1/session", respond: () => ok({ ...sessionBody(), csrf: "dctl_csrf_new" }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    const done = vi.fn();
    renderApp(<Form onDone={done} />);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Person"), "Sam");
    await user.click(screen.getByRole("button", { name: "Invite" }));
    const dialog = await screen.findByRole("dialog", { name: "Your session ended" });
    expect(within(dialog).getByLabelText("Email address")).toHaveValue("ada@halden.example");
    await user.type(within(dialog).getByLabelText("Password"), "a long enough password");
    await user.click(within(dialog).getByRole("button", { name: "Sign in and continue" }));
    await waitFor(() => expect(done).toHaveBeenCalledWith("Sam"));
    expect(csrf.get()).toBe("dctl_csrf_new");
    expect(screen.getByLabelText("Person")).toHaveValue("Sam");
  });
});

