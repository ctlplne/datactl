import { AlertTriangle, Info, Lock, RefreshCw, WifiOff } from "lucide-react";
import type { ReactNode } from "react";
import { ApiError } from "@/lib/api";
import { t } from "@/i18n";
import { useSession } from "@/auth/session";
import { Button, Skeleton, cn } from "./ui";

export function Banner({ tone = "info", title, children, actions }: { tone?: "info" | "caution" | "bad" | "good"; title?: ReactNode; children?: ReactNode; actions?: ReactNode }) {
  const Icon = tone === "info" || tone === "good" ? Info : AlertTriangle;
  const cls = {
    info: "border-info/40 bg-info/5",
    caution: "border-caution/50 bg-caution/5",
    bad: "border-destructive/50 bg-destructive/5",
    good: "border-primary/40 bg-primary/5",
  }[tone];
  const ic = { info: "text-info", caution: "text-caution", bad: "text-destructive", good: "text-primary" }[tone];
  return (
    <div role={tone === "bad" ? "alert" : "status"} className={cn("flex gap-3 rounded-panel border p-4", cls)}>
      <Icon className={cn("mt-0.5 size-5 shrink-0", ic)} aria-hidden />
      <div className="min-w-0 flex-1 text-body">
        {title ? <p className="font-semibold">{title}</p> : null}
        {children ? <div className={cn("grid gap-2", title && "mt-1")}>{children}</div> : null}
        {actions ? <div className="mt-3 flex flex-wrap gap-2">{actions}</div> : null}
      </div>
    </div>
  );
}

export function EmptyState({ title, children, action, icon }: { title: ReactNode; children?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-12 text-center">
      {icon ? <div className="text-muted-foreground" aria-hidden>{icon}</div> : null}
      <h3 className="text-title font-semibold">{title}</h3>
      {children ? <div className="max-w-prose text-body text-muted-foreground">{children}</div> : null}
      {action ? <div className="mt-2 flex flex-wrap justify-center gap-2">{action}</div> : null}
    </div>
  );
}

/** What went wrong and who can fix it, for any failed request. */
export function ErrorState({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = error instanceof ApiError ? error : undefined;
  const offline = e?.code === "offline";
  const denied = e?.status === 403 && e.code === "forbidden";
  const missing = e?.status === 404;
  const title = offline ? t("state.offline") : denied ? t("state.denied") : missing ? t("state.notFoundTitle") : t("state.error");
  const body = offline ? null : missing ? t("state.notFound") : (e?.detail ?? (error instanceof Error ? error.message : ""));
  return (
    <div className={cn("flex flex-col items-center gap-2 text-center", compact ? "px-4 py-6" : "px-6 py-12")} role="alert">
      {offline ? <WifiOff className="size-6 text-muted-foreground" aria-hidden /> : denied ? <Lock className="size-6 text-muted-foreground" aria-hidden /> : <AlertTriangle className="size-6 text-destructive" aria-hidden />}
      <h3 className="text-title font-semibold">{title}</h3>
      {body ? <p className="max-w-prose text-body text-muted-foreground">{body}</p> : null}
      {e?.code && !offline ? <p className="text-caption text-muted-foreground">{t("state.errorCode", { code: e.code })}</p> : null}
      {e?.requestId ? <p className="text-caption text-muted-foreground">{t("state.requestId", { id: e.requestId })}</p> : null}
      {onRetry ? (
        <Button onClick={onRetry} className="mt-2">
          <RefreshCw className="size-4" aria-hidden />
          {t("action.retry")}
        </Button>
      ) : null}
    </div>
  );
}

/** Inline error under a form or button. Shows the problem detail and request ID. */
export function InlineError({ error }: { error: unknown }) {
  if (!error) return null;
  const e = error instanceof ApiError ? error : undefined;
  return (
    <div role="alert" className="rounded-control border border-destructive/50 bg-destructive/5 px-3 py-2 text-data">
      <p className="font-medium text-destructive">{e?.detail || (error instanceof Error ? error.message : t("state.error"))}</p>
      {e?.requestId ? <p className="mt-0.5 text-caption text-muted-foreground">{t("state.requestId", { id: e.requestId })}</p> : null}
    </div>
  );
}

export function ListSkeleton({ rows = 6, cols = 4 }: { rows?: number; cols?: number }) {
  return (
    <div role="status" aria-label={t("app.loading")} className="grid gap-0">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="grid gap-4 border-b border-border px-4 py-3.5 last:border-0" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {Array.from({ length: cols }, (_, j) => (
            <Skeleton key={j} className={j === 0 ? "w-3/4" : "w-1/2"} />
          ))}
        </div>
      ))}
    </div>
  );
}

export function PageSkeleton() {
  return (
    <div role="status" aria-label={t("app.loading")} className="grid gap-5">
      <Skeleton className="h-8 w-64" />
      <Skeleton className="h-4 w-96 max-w-full" />
      <div className="grid gap-4 md:grid-cols-3">
        <Skeleton className="h-28" />
        <Skeleton className="h-28" />
        <Skeleton className="h-28" />
      </div>
      <Skeleton className="h-64" />
    </div>
  );
}

/** Explains that the signed-in person lacks a permission and which roles carry it. */
export function Denied({ permission }: { permission: string }) {
  const { rolesWith } = useSession();
  const roles = rolesWith(permission);
  return (
    <div className="mx-auto max-w-xl py-12">
      <div className="flex flex-col items-center gap-2 text-center">
        <Lock className="size-6 text-muted-foreground" aria-hidden />
        <h2 className="text-title font-semibold">{t("state.denied")}</h2>
        <p className="text-body text-muted-foreground">{t("state.deniedWhy", { permission })}</p>
        <p className="text-body text-muted-foreground">{roles.length ? t("state.deniedRoles", { roles: roles.join(", ") }) : t("state.deniedNoRoles")}</p>
      </div>
    </div>
  );
}

/** A short note for a control the person cannot use, naming the roles that can. */
export function NeedsRole({ permission }: { permission: string }) {
  const { rolesWith } = useSession();
  const roles = rolesWith(permission);
  return (
    <p className="flex items-center gap-1.5 text-caption text-muted-foreground">
      <Lock className="size-3.5 shrink-0" aria-hidden />
      {roles.length ? t("needs.role", { permission, roles: roles.join(", ") }) : t("needs.roleNone", { permission })}
    </p>
  );
}
