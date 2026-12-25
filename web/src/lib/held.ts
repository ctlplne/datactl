import { useSyncExternalStore } from "react";

// A restored installation is held: everybody but a platform administrator gets 503 with the code `held` on every call.
// The client notes it once, so that one calm page replaces many failed panels.
let held = false;
const listeners = new Set<() => void>();
export function markHeld(): void {
  if (held) return;
  held = true;
  listeners.forEach((l) => l());
}
export function clearHeld(): void {
  held = false;
  listeners.forEach((l) => l());
}
export const isHeld = (): boolean => held;
export function useHeld(): boolean {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => held,
  );
}
