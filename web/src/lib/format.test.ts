import { describe, expect, it } from "vitest";
import { className, endOfLocalDay, formatBytes, formatUtc, localDay, localMinute, relative } from "./format";
import { t, tn } from "@/i18n";

describe("format", () => {
  it("keeps dates and replay inputs in the viewer's zone until they go to the API", () => {
    const d = new Date(2026, 11, 31, 23, 45);
    expect(localDay(1, d)).toBe("2027-01-01");
    expect(localMinute(d)).toBe("2026-12-31T23:45");
    expect(endOfLocalDay("2026-12-31")).toBe(new Date(2026, 11, 31, 23, 59, 59).toISOString());
  });
  it("shows UTC for any instant", () => {
    expect(formatUtc("2026-12-25T06:30:15.123Z")).toBe("2026-12-25 06:30:15 UTC");
  });
  it("describes ages relative to a given now", () => {
    const now = Date.parse("2026-12-25T12:00:00Z");
    expect(relative("2026-12-25T11:59:50Z", now)).toBe(t("time.justNow"));
    expect(relative("2026-12-25T11:30:00Z", now)).toMatch(/30 minutes ago/);
    expect(relative("2026-12-23T12:00:00Z", now)).toMatch(/2 days ago/);
    expect(relative(undefined, now)).toBe(t("time.never"));
  });
  it("formats sizes and class names", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(className("payment.pan")).toBe("payment: pan");
    expect(className("personal.identity_bundle")).toBe("personal: identity bundle");
  });
  it("picks singular and plural from the catalogue", () => {
    expect(tn("list.count", 1)).toBe("1 item");
    expect(tn("list.count", 2000)).toBe("2,000 items");
  });
});
