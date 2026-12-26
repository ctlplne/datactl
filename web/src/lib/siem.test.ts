import { describe, expect, it } from "vitest";
import { duration, streamState } from "./siem";

describe("export streams", () => {
  it("says paused, failing, delivering or nothing yet, in that order of importance", () => {
    expect(streamState({ paused: true, last_error: "x", delivered: 1 })).toBe("paused");
    expect(streamState({ paused: false, last_error: "x", delivered: 1 })).toBe("failing");
    expect(streamState({ paused: false, delivered: 1 })).toBe("ok");
    expect(streamState({ paused: false, delivered: 0 })).toBe("new");
  });
  it("shows lag in the unit a person reads", () => {
    expect([duration(5), duration(600), duration(7200), duration(200_000)]).toEqual(["5 s", "10 min", "2 h", "2 d"]);
  });
});
