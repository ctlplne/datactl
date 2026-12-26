import type { MessageKey } from "@/i18n";

/** What would settle a factor that datactl cannot tell. */
export function settleKey(factor: string): MessageKey {
  if (factor === "sensitivity" || factor === "volume" || factor === "coverage") return "xp.settle.data";
  if (factor === "unused") return "xp.settle.usage";
  return "xp.settle.reach";
}

export const factorNames = ["sensitivity", "volume", "base", "public", "everybody", "outside", "agents", "unapproved", "people", "machines", "coverage", "unowned", "unused"] as const;
