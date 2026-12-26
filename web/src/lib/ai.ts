// How datactl knows about an AI system. "Second hand" is an entry that only others mention: it has never been seen itself.
import type { Schemas } from "./api";

export type Evidence = "declared" | "observed" | "secondhand";
export function evidenceOf(a: Pick<Schemas["AIAsset"], "declared" | "first_seen_at" | "last_used_at">): Evidence[] {
  const out: Evidence[] = [];
  if (a.declared) out.push("declared");
  if (a.first_seen_at || a.last_used_at) out.push("observed");
  if (!a.first_seen_at && !a.last_used_at && !a.declared) out.push("secondhand");
  return out;
}
