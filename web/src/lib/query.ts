import { useInfiniteQuery, useMutation, useQuery, useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import { api, type Page, type Query } from "./api";

/** A GET that returns one object. */
export function useGet<T>(path: string | null, query?: Query, opt: { refetchInterval?: number | false | ((data: T | undefined) => number | false); keyExtra?: unknown[] } = {}) {
  return useQuery<T>({
    queryKey: [path, query ?? {}, ...(opt.keyExtra ?? [])] as QueryKey,
    queryFn: ({ signal }) => api.get<T>(path as string, query, signal),
    enabled: path !== null,
    refetchInterval: typeof opt.refetchInterval === "function" ? (q) => (opt.refetchInterval as (d: T | undefined) => number | false)(q.state.data) : opt.refetchInterval,
  });
}

/** A paged list. The server hands back an opaque cursor, so paging is stable while data changes. */
export function useList<T>(path: string | null, query: Query = {}, opt: { refetchInterval?: number | false } = {}) {
  const q = useInfiniteQuery({
    queryKey: [path, query, "list"] as QueryKey,
    queryFn: ({ pageParam, signal }) => api.get<Page<T>>(path as string, { limit: 50, ...query, after: pageParam || undefined }, signal),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    enabled: path !== null,
    refetchInterval: opt.refetchInterval,
  });
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

/** A write that refreshes whatever list or detail it affects. */
export function useWrite<In, Out>(fn: (input: In) => Promise<Out>, invalidate: (string | null)[] = [], onDone?: (out: Out, input: In) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: async (out, input) => {
      await Promise.all(invalidate.filter((p): p is string => !!p).map((p) => qc.invalidateQueries({ queryKey: [p] })));
      onDone?.(out, input);
    },
  });
}

/** Refreshes every list and detail whose path starts with the prefix, for example the queue of unowned data after a request. */
export function invalidatePrefix(qc: QueryClient, prefix: string): Promise<void> {
  return qc.invalidateQueries({ predicate: (q) => typeof q.queryKey[0] === "string" && q.queryKey[0].startsWith(prefix) });
}
