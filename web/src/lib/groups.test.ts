import { describe, expect, it } from "vitest";
import { groupName, staleConsequence, staleMinutes } from "./groups";

describe("gateway groups", () => {
  it("accepts only the names and limits the server accepts", () => {
    expect(groupName.test("default")).toBe(true);
    expect(groupName.test("Trial group")).toBe(false);
    expect(staleMinutes("5")).toBe(5);
    expect(staleMinutes("4")).toBeNull();
    expect(staleMinutes("43201")).toBeNull();
    expect(staleMinutes("1.5")).toBeNull();
  });
  it("says whether a cut off gateway closes or stays open", () => {
    expect(staleConsequence("deny", 60)).toContain("refuses every request");
    expect(staleConsequence("continue", 60)).toContain("keeps allowing");
    expect(staleConsequence("deny", 60)).toContain("1 hour");
  });
});
