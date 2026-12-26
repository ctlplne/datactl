import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { csrf } from "@/lib/api";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { Setup } from "./Setup";

afterEach(() => {
  vi.unstubAllGlobals();
  csrf.clear();
});

const installation = { path: "/api/v1/installation", respond: () => ok({ claim_open: true, claimed: false, instance_id: "ins_1" }) };
const noSession = { path: "/api/v1/session", respond: () => fail(401, "sign_in_required") };

describe("first run form", () => {
  it("keeps every field when the setup code is refused, and moves on when it is accepted", async () => {
    let tries = 0;
    const server = mockServer([
      installation,
      noSession,
      {
        method: "POST",
        path: "/api/v1/installation/claim",
        respond: () => (++tries === 1 ? fail(403, "claim_invalid", "The setup code is not valid.") : ok({ ...sessionBody({ second_factor: "enrollment_required", permissions: [], roles: ["tenant_admin"] }), csrf: "dctl_csrf_1" })),
      },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Setup />);
    const user = userEvent.setup();
    const claim = await screen.findByLabelText("Setup code");
    expect(claim).toHaveAttribute("type", "password");
    expect(screen.getByText(/datactl setup-code/)).toBeInTheDocument();
    await user.type(claim, "dctl_clm_oops");
    await user.type(screen.getByLabelText("Organisation name"), "Halden Outfitters");
    await user.type(screen.getByLabelText("Your name"), "Ada Okafor");
    await user.type(screen.getByLabelText("Email address"), "ada@halden.example");
    await user.type(screen.getByLabelText("Password", { exact: true }), "correct horse battery staple");
    await user.type(screen.getByLabelText("Repeat the password"), "correct horse battery staple");
    await user.click(screen.getByRole("button", { name: "Create the administrator" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("setup code is not valid");
    expect(screen.getByLabelText("Organisation name")).toHaveValue("Halden Outfitters");
    expect(screen.getByLabelText("Email address")).toHaveValue("ada@halden.example");
    expect(screen.getByLabelText("Password", { exact: true })).toHaveValue("correct horse battery staple");

    await user.clear(screen.getByLabelText("Setup code"));
    await user.type(screen.getByLabelText("Setup code"), "dctl_clm_right");
    await user.click(screen.getByRole("button", { name: "Create the administrator" }));
    await waitFor(() => expect(screen.getByText(/Step 2 of 3/)).toBeInTheDocument());
    expect(csrf.get()).toBe("dctl_csrf_1");
    // The password never went into a URL.
    expect(server.seen.every((s) => !s.url.includes("battery"))).toBe(true);
  });

  it("explains short and different passwords before sending anything", async () => {
    const server = mockServer([installation, noSession]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Setup />);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Setup code"), "x");
    await user.type(screen.getByLabelText("Password", { exact: true }), "short");
    await user.type(screen.getByLabelText("Repeat the password"), "other");
    await user.click(screen.getByRole("button", { name: "Create the administrator" }));
    expect(await screen.findByText("Use at least 12 characters.")).toBeInTheDocument();
    expect(server.seen.some((s) => s.method === "POST")).toBe(false);
  });
});
