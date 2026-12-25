// What the settings of a gateway group mean, in words, before anything is saved.
import { spanWords } from "./cases";
import { t } from "@/i18n";

export const groupName = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** Minutes a person may type: between 5 minutes and 30 days, the limits of the server. */
export function staleMinutes(text: string): number | null {
  const n = Number(text);
  return Number.isInteger(n) && n >= 5 && n <= 43_200 ? n : null;
}

/** The consequence of a setting: a gateway that is cut off for longer than the limit closes or stays open. */
export function staleConsequence(onStale: "deny" | "continue", minutes: number): string {
  return t(onStale === "deny" ? "gg.means.deny" : "gg.means.continue", { span: spanWords(minutes * 60_000) });
}
