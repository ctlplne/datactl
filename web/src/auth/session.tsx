import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { ApiError, api, csrf, setApiHooks, type Page, type Schemas } from "@/lib/api";

export type SessionBody = Schemas["SessionBody"];
export type Role = Schemas["Role"];

export type SessionStatus = "loading" | "anonymous" | "offline" | "pending" | "ready";

interface SessionValue {
  status: SessionStatus;
  session?: SessionBody;
  error?: unknown;
  /** True when the permission applies to the whole tenant or to some sites or sources. */
  can: (permission: string) => boolean;
  canEverywhere: (permission: string) => boolean;
  /** Names of ordinary roles that include a permission, for "ask someone with this role". */
  rolesWith: (permission: string) => string[];
  /** Replaces the session after sign in, claim or invitation. */
  start: (s: SessionBody) => void;
  refresh: () => Promise<void>;
  end: () => void;
}

const Ctx = createContext<SessionValue | null>(null);

export const sessionKey = ["session"] as const;

export function SessionProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: sessionKey,
    queryFn: async (): Promise<SessionBody | null> => {
      try {
        return { ...(await api.get<SessionBody>("/api/v1/session")), csrf: undefined };
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    retry: (n, e) => !(e instanceof ApiError) && n < 1,
    staleTime: 60_000,
    refetchOnWindowFocus: true,
  });
  const session = q.data ?? undefined;
  const ready = !!session && session.second_factor !== "required" && session.second_factor !== "enrollment_required";
  const roles = useQuery({
    queryKey: ["roles"],
    queryFn: () => api.get<Page<Role>>("/api/v1/roles"),
    enabled: ready,
    staleTime: 10 * 60_000,
  });

  const end = useCallback(() => {
    csrf.clear();
    qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    qc.setQueryData(sessionKey, null);
  }, [qc]);

  useEffect(() => {
    setApiHooks({ signedOut: end });
  }, [end]);

  const value = useMemo<SessionValue>(() => {
    let status: SessionStatus = "loading";
    if (session) status = ready ? "ready" : "pending";
    else if (q.data === null) status = "anonymous";
    else if (q.error instanceof ApiError) status = q.error.code === "offline" ? "offline" : "anonymous";
    else if (!q.isPending) status = "anonymous";
    const perms = new Set(session?.permissions ?? []);
    const scoped = new Set(session?.scoped_permissions ?? []);
    return {
      status,
      session,
      error: q.error,
      can: (p) => perms.has(p) || scoped.has(p),
      canEverywhere: (p) => perms.has(p),
      rolesWith: (p) => (roles.data?.items ?? []).filter((r) => !r.platform && r.permissions.includes(p)).map((r) => r.name),
      start: (s) => {
        csrf.learn(s);
        qc.setQueryData(sessionKey, { ...s, csrf: undefined });
      },
      refresh: async () => {
        await qc.invalidateQueries({ queryKey: sessionKey });
      },
      end,
    };
  }, [session, ready, q.error, q.data, q.isPending, roles.data, qc, end]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession needs a SessionProvider");
  return v;
}
