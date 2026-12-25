const day = 86_400_000;

/** The end of the chosen day in the viewer's zone, and what is wrong with it. An approval ends within a year. */
export function approvalEnd(date: string, now = Date.now()): { iso: string; problem?: "past" | "far" } | null {
  if (!date) return null;
  const end = new Date(`${date}T23:59:00`);
  if (Number.isNaN(end.getTime())) return null;
  if (end.getTime() <= now) return { iso: end.toISOString(), problem: "past" };
  if (end.getTime() > now + 365 * day) return { iso: end.toISOString(), problem: "far" };
  return { iso: end.toISOString() };
}
