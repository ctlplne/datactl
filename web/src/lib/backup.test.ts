import { describe, expect, it } from "vitest";
import { commands, copiesOf, endedTotal, newerGateways, runTime } from "./backup";
import { clearHeld, isHeld, markHeld } from "./held";
import { ApiError, request } from "./api";
import { afterEach, vi } from "vitest";

afterEach(() => {
  vi.unstubAllGlobals();
  clearHeld();
});

describe("backup screens", () => {
  it("names the commands of the guide, for datactl start and for an own PostgreSQL", () => {
    expect(commands.start).toContain("--backup-to");
    expect(commands.create).toContain("datactl backup create");
    expect(commands.drill).toContain("datactl backup drill");
    expect(commands.drillStart).toContain("--data /var/lib/datactl");
    expect(commands.restoreStart.split("\n")).toHaveLength(2);
  });
  it("says how long a run took", () => {
    expect(runTime({ started_at: "2026-12-25T10:00:00Z", finished_at: "2026-12-25T10:00:07Z" })).toBe("7 s");
    expect(runTime({ started_at: "2026-12-25T10:00:00Z", finished_at: "2026-12-25T10:02:05Z" })).toBe("2 min 5 s");
    expect(runTime({ started_at: "2026-12-25T10:00:00Z" })).toBe("");
  });
  it("adds up what a restore ended, and finds gateways with a newer bundle", () => {
    expect(endedTotal({ api_tokens: 2, approved_changes: 1, evidence_bundles: 0, invitations: 1, link_offers: 1, mail_decisions: 2, messages: 3, paused_changes: 0, provisioning_credentials: 1, task_grants: 1 })).toBe(12);
    const t = { gateways: [{ id: "gw1", known_sequence: 3, newer: true, sequence: 5 }, { id: "gw2", known_sequence: 3, newer: false, sequence: 3 }] };
    expect(newerGateways(t as never).map((g) => g.id)).toEqual(["gw1"]);
  });
});

describe("the held installation", () => {
  it("is noticed from the first call that is refused with the code held", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ status: 503, code: "held", title: "held" }), { status: 503, headers: { "Content-Type": "application/problem+json" } })));
    expect(isHeld()).toBe(false);
    await expect(request("GET", "/api/v1/cases")).rejects.toBeInstanceOf(ApiError);
    expect(isHeld()).toBe(true);
  });
  it("is not noticed from another refusal", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ status: 503, code: "unavailable" }), { status: 503, headers: { "Content-Type": "application/problem+json" } })));
    await expect(request("GET", "/api/v1/cases")).rejects.toBeInstanceOf(ApiError);
    expect(isHeld()).toBe(false);
    markHeld();
    expect(isHeld()).toBe(true);
  });
});

describe("the copies of a gateway", () => {
  const copy = (over: Record<string, unknown>) => ({ id: "cpy_1", address: "", current: true, first_seen_at: "", heartbeat_at: "", record_gap: false, sequence: 5, version: "1", waiting: 0, ...over });
  it("counts the copies, the ones behind, the ones that went silent and the records that waited in them", () => {
    const c = copiesOf([copy({}), copy({ current: false }), copy({ gone: true, waiting: 7, current: false }), copy({})] as never);
    expect(c).toEqual({ total: 4, behind: 1, silent: 1, lost: 7 });
  });
});
