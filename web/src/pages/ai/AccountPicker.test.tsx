import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, expect, it, vi } from "vitest";
import type { Schemas } from "@/lib/api";
import { mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { AccountPicker } from "./AccountPicker";

afterEach(() => vi.unstubAllGlobals());

function Picker() {
  const [chosen, setChosen] = useState<Schemas["PrincipalSummary"][]>([]);
  return <AccountPicker chosen={chosen} setChosen={setChosen} />;
}

it("distinguishes identical account names across pages and lets a person remove the right one after a new search", async () => {
  const principal = { name: "reports", kind: "user" };
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read"] })) },
    { path: "/api/v1/roles", respond: () => ok({ items: [] }) },
    { path: "/api/v1/principals", respond: (_, url) => ok(url.includes("after=next") ?
      { items: [{ ...principal, id: "prn_2", source_name: "Rotterdam" }] } :
      { items: [{ ...principal, id: "prn_1", source_name: "Turin" }], next: "next" }) },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Picker />);
  const user = userEvent.setup();
  const q = await screen.findByRole("textbox", { name: /Find accounts to add/ }, { timeout: 15_000 });
  await user.type(q, "report");
  await user.click(await screen.findByRole("checkbox", { name: /Turin/ }));
  await user.click(screen.getByRole("button", { name: "Show more" }));
  await user.click(await screen.findByRole("checkbox", { name: /Rotterdam/ }));
  await user.clear(q);
  await user.click(screen.getByRole("button", { name: /Remove reports .*Turin/ }));
  expect(screen.getByRole("button", { name: /Remove reports .*Rotterdam/ })).toBeVisible();
  expect(screen.queryByRole("button", { name: /Remove reports .*Turin/ })).not.toBeInTheDocument();
});
