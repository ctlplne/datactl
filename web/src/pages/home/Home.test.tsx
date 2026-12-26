import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { fail, mockServer, ok, renderApp, sessionBody } from "@/test/render";
import { Home } from "./Home";

afterEach(() => vi.unstubAllGlobals());

function dashboard(over: Partial<Record<"reviews" | "cases" | "exposure" | "backups" | "installation", () => Response | Promise<Response>>>) {
  const empty = () => ok({ items: [] });
  const server = mockServer([
    { path: "/api/v1/session", respond: () => ok(sessionBody({ permissions: ["access.read", "platform.health", "platform.settings"] })) },
    { path: "/api/v1/roles", respond: empty },
    { path: "/api/v1/overview", respond: () => ok({ coverage: { sources: 1 }, attention: [], sensitive: { classes: [], by_tier: {} }, unknown: [] }) },
    { path: "/api/v1/installation", respond: over.installation ?? (() => ok({ held: false })) },
    { path: "/api/v1/backups", respond: over.backups ?? (() => ok({ protected: true })) },
    { path: "/api/v1/exposure", respond: over.exposure ?? empty },
    { path: "/api/v1/cases", respond: over.cases ?? empty },
    { path: "/api/v1/stewardships", respond: empty },
    { path: "/api/v1/review-items", respond: over.reviews ?? empty },
  ]);
  vi.stubGlobal("fetch", vi.fn(server.fn));
  renderApp(<Home />);
  return server;
}

it("does not declare a clear queue while pending, on error or until a retry succeeds", async () => {
  let finish!: (response: Response) => void;
  const first = new Promise<Response>((resolve) => { finish = resolve; });
  let calls = 0;
  dashboard({ cases: () => ++calls === 1 ? first : ok({ items: [] }) });
  await screen.findByText("Needs you");
  expect(screen.queryByText("Nothing waits for you.")).not.toBeInTheDocument();
  finish(fail(503, "unavailable"));
  await screen.findByText("Some work could not be checked.");
  expect(screen.queryByText("Nothing waits for you.")).not.toBeInTheDocument();
  await userEvent.setup().click(screen.getByRole("button", { name: "Check again" }));
  expect(await screen.findByText("Nothing waits for you.")).toBeVisible();
  expect(calls).toBe(2);
});

it("keeps a pending review reachable even when another list fails and marks counts as partial", async () => {
  const s = dashboard({ reviews: () => ok({ items: [{ id: "review_1" }], next: "more" }), cases: () => fail(503, "unavailable") });
  expect(await screen.findByRole("link", { name: "Review access" })).toHaveAttribute("href", "/reviews");
  expect(screen.queryByText("Nothing waits for you.")).not.toBeInTheDocument();
  expect(await screen.findByText("Some work could not be checked.")).toBeVisible();
  expect(screen.getByText("More items are available.")).toBeVisible();
  expect(s.seen.some((r) => r.url.includes("/review-items?") && r.url.includes("state=open"))).toBe(true);
});

it("distinguishes unavailable recovery and exposure data from healthy results", async () => {
  const down = () => fail(503, "unavailable");
  dashboard({ exposure: down, installation: down, backups: down });
  await screen.findByText("Nothing waits for you.");
  for (const title of ["Backup protection is unknown.", "Restore status is unknown.", "Exposure ranks are unavailable."]) {
    expect(await screen.findByText(title)).toBeVisible();
  }
});
