import type { Schemas } from "./api";

export function streamState(s: Pick<Schemas["ExportStream"], "paused" | "last_error" | "delivered">): "ok" | "paused" | "failing" | "new" {
  if (s.paused) return "paused";
  if (s.last_error) return "failing";
  return s.delivered ? "ok" : "new";
}

/** A short age: seconds, minutes, hours or days. */
export function duration(seconds: number): string {
  if (seconds < 90) return `${seconds} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172_800) return `${Math.round(seconds / 3600)} h`;
  return `${Math.round(seconds / 86_400)} d`;
}
