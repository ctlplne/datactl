// A gap in the evidence is shown as a gap, never as "nothing happened". These turn the answer of the server into the rows
// of one timeline, newest first, with each stretch without evidence in its place.
import type { Schemas } from "./api";

export type Entry = Schemas["Entry"];
export type Stretch = Schemas["Stretch"] & { source: string };
export type Row = { kind: "entry"; at: string; entry: Entry } | { kind: "gap"; at: string; gap: Stretch };

export function gapsOf(coverage: Schemas["Coverage"][]): Stretch[] {
  return coverage.flatMap((c) => c.uncovered.map((u) => ({ ...u, source: c.source_name })));
}

/** While older entries are not loaded yet, a gap that lies wholly before the oldest loaded one waits for its page. */
export function timeline(entries: Entry[], gaps: Stretch[], more: boolean): Row[] {
  const oldest = entries.length ? entries[entries.length - 1].at : "";
  const rows: Row[] = [
    ...entries.map((e) => ({ kind: "entry" as const, at: e.at, entry: e })),
    ...gaps.filter((g) => !more || !oldest || g.to >= oldest).map((g) => ({ kind: "gap" as const, at: g.to, gap: g })),
  ];
  return rows.sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : a.kind === "gap" ? -1 : 1));
}
