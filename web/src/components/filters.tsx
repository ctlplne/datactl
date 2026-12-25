import { useSearchParams } from "react-router-dom";

/** Filters live in the address, so a filtered list can be shared, bookmarked and survives a refresh. */
export function useUrlFilters<K extends string>(keys: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const values = Object.fromEntries(keys.map((k) => [k, params.get(k) ?? ""])) as Record<K, string>;
  const set = (patch: Partial<Record<K | "view", string>>) => {
    const n = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) n.set(k, v as string);
      else n.delete(k);
    }
    setParams(n, { replace: true });
  };
  const active = keys.some((k) => params.get(k));
  const clear = () => {
    const n = new URLSearchParams();
    const view = params.get("view");
    if (view) n.set("view", view);
    setParams(n, { replace: true });
  };
  return { values, set, active, clear, params };
}
