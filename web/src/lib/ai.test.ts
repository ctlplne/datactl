import { describe, expect, it } from "vitest";
import { evidenceOf } from "./ai";

describe("how datactl knows about an AI system", () => {
  it("says declared, observed, both, or only mentioned by others", () => {
    expect(evidenceOf({ declared: true })).toEqual(["declared"]);
    expect(evidenceOf({ declared: false, first_seen_at: "2026-12-25T00:00:00Z" })).toEqual(["observed"]);
    expect(evidenceOf({ declared: true, last_used_at: "2026-12-25T00:00:00Z" })).toEqual(["declared", "observed"]);
    expect(evidenceOf({ declared: false })).toEqual(["secondhand"]);
  });
});
