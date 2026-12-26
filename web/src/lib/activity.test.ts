import { describe, expect, it } from "vitest";
import { gapsOf, timeline, type Entry } from "./activity";

const e = (at: string) => ({ id: at, at, action: "read", actor: "a", actor_resolved: true, origin: "source", outcome: "success", received_at: at, transferred: false }) as Entry;

describe("a timeline", () => {
  const gaps = gapsOf([{ source_id: "src_1", source_name: "Shop", feeds: [], uncovered: [{ from: "2026-12-25T03:00:00Z", to: "2026-12-25T05:00:00Z", reason: "rotated_away" }] }]);
  it("puts each gap where it belongs in time", () => {
    const rows = timeline([e("2026-12-25T09:00:00Z"), e("2026-12-25T01:00:00Z")], gaps, false);
    expect(rows.map((r) => r.kind)).toEqual(["entry", "gap", "entry"]);
  });
  it("shows a gap even when nothing was recorded at all", () => {
    expect(timeline([], gaps, false).map((r) => r.kind)).toEqual(["gap"]);
  });
  it("keeps a gap older than what is loaded for its page", () => {
    expect(timeline([e("2026-12-25T09:00:00Z")], gaps, true).map((r) => r.kind)).toEqual(["entry"]);
  });
});
