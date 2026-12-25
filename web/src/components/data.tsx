import { Check, Copy } from "lucide-react";
import { useState, type ReactNode } from "react";
import { hasMessage, t, tn } from "@/i18n";
import { formatTime, formatUtc, relative } from "@/lib/format";
import { Banner, EmptyState, ErrorState, ListSkeleton } from "./feedback";
import { Badge, Button, ScrollRegion, cn } from "./ui";

/** A time in the viewer's zone. The UTC time is in the tooltip and in the accessible name. */
export function Time({ value, relativeToo }: { value?: string | null; relativeToo?: boolean }) {
  if (!value) return <span className="text-muted-foreground">{t("time.never")}</span>;
  return (
    <time dateTime={value} title={formatUtc(value)} className="whitespace-nowrap">
      {relativeToo ? relative(value) : formatTime(value)}
    </time>
  );
}

export function CopyButton({ value, label }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setDone(true);
          setTimeout(() => setDone(false), 2000);
        } catch {
          /* clipboard unavailable: the value stays selectable in the page */
        }
      }}
      aria-label={label ?? t("action.copy")}
    >
      {done ? <Check className="size-4" aria-hidden /> : <Copy className="size-4" aria-hidden />}
      {done ? t("action.copied") : (label ?? t("action.copy"))}
    </Button>
  );
}

/** One-time secrets: shown in a selectable block with a copy button. */
export function SecretBlock({ value, label }: { value: string; label: string }) {
  return (
    <div className="grid gap-2">
      <p className="text-data font-medium">{label}</p>
      <pre className="overflow-x-auto rounded-control border border-border bg-muted p-3 font-mono text-data break-all whitespace-pre-wrap select-all">{value}</pre>
      <div>
        <CopyButton value={value} />
      </div>
    </div>
  );
}

export function tierTone(tier: string): "neutral" | "good" | "caution" | "bad" | "info" {
  return tier === "restricted" ? "bad" : tier === "confidential" ? "caution" : tier === "internal" ? "info" : "neutral";
}
export function TierBadge({ tier }: { tier?: string }) {
  if (!tier) return <Badge>{t("tier.unknown")}</Badge>;
  return <Badge tone={tierTone(tier)}>{labelFor("tier", tier)}</Badge>;
}

export function statusTone(s: string): "neutral" | "good" | "caution" | "bad" | "info" {
  switch (s) {
    case "active":
    case "approved":
    case "succeeded":
    case "confirmed":
    case "allow":
    case "success":
    case "complete":
    case "verified":
      return "good";
    case "running":
    case "queued":
    case "proposed":
    case "pending":
    case "open":
      return "info";
    case "partial":
    case "paused":
    case "suspended":
    case "draft":
    case "hold":
    case "allow_with_obligations":
    case "require_justification":
    case "stale":
    case "sampled":
    case "masked":
      return "caution";
    case "failed":
    case "revoked":
    case "rejected":
    case "deny":
    case "denied":
    case "quarantine":
    case "unreadable":
      return "bad";
    default:
      return "neutral";
  }
}

export function labelFor(prefix: string, v: string): string {
  // A value the catalogue does not know falls back to the raw word, which is still readable.
  const k = `${prefix}.${v}`;
  return hasMessage(k) ? t(k) : v;
}

export function StatusBadge({ status, prefix = "status", label }: { status: string; prefix?: string; label?: string }) {
  return <Badge tone={statusTone(status)}>{label ?? labelFor(prefix, status)}</Badge>;
}

export interface Column<T> {
  key: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** The first column stays visible while the rest scrolls on a narrow screen. */
  sticky?: boolean;
  hideBelow?: "sm" | "md" | "lg";
  className?: string;
  align?: "right";
}

const hide = { sm: "hidden sm:table-cell", md: "hidden md:table-cell", lg: "hidden lg:table-cell" };

export function DataTable<T>({ rows, columns, rowKey, caption, loading, error, onRetry, empty, footer }: {
  rows: T[];
  columns: Column<T>[];
  rowKey: (r: T) => string;
  caption: string;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  empty?: ReactNode;
  footer?: ReactNode;
}) {
  if (loading) return <ListSkeleton cols={Math.min(columns.length, 4)} />;
  // A refresh that failed does not take away what is already on screen; it says the rows may be out of date.
  if (error && !rows.length) return <ErrorState error={error} onRetry={onRetry} compact />;
  if (!rows.length) return <>{empty ?? <EmptyState title={t("state.empty")} />}</>;
  return (
    <div>
      {error ? (
        <div className="border-b border-border p-3">
          <Banner tone="caution" actions={onRetry ? <Button size="sm" onClick={onRetry}>{t("action.retry")}</Button> : undefined}>
            {t("state.staleRows")}
          </Banner>
        </div>
      ) : null}
      <ScrollRegion label={caption} className="relative overflow-x-auto">
        <table className="ui-table">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr>
              {columns.map((c) => (
                <th key={c.key} scope="col" className={cn(c.hideBelow && hide[c.hideBelow], c.sticky && "sticky left-0 bg-card", c.align === "right" && "text-right")}>
                  {c.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={rowKey(r)}>
                {columns.map((c) => (
                  <td key={c.key} className={cn(c.hideBelow && hide[c.hideBelow], c.sticky && "sticky left-0 bg-card", c.align === "right" && "text-right", c.className)}>
                    {c.cell(r)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      {footer}
    </div>
  );
}

/** Paging footer for cursor lists. Announces how many are loaded. */
export function LoadMore({ count, hasNext, loading, onMore }: { count: number; hasNext?: boolean; loading?: boolean; onMore: () => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-3 text-data text-muted-foreground">
      <p role="status">{hasNext ? t("list.shown", { n: count.toLocaleString() }) : `${tn("list.count", count)}. ${t("list.endOfList")}`}</p>
      {hasNext ? (
        <Button size="sm" onClick={onMore} loading={loading}>
          {t("action.loadMore")}
        </Button>
      ) : null}
    </div>
  );
}

export function DefinitionList({ items, className }: { items: { term: ReactNode; detail: ReactNode }[]; className?: string }) {
  return (
    <dl className={cn("grid gap-x-6 gap-y-3 sm:grid-cols-[minmax(8rem,14rem)_1fr]", className)}>
      {items.map((i, n) => (
        <div key={n} className="contents">
          <dt className="text-data font-medium text-muted-foreground">{i.term}</dt>
          <dd className="min-w-0 text-body break-words">{i.detail}</dd>
        </div>
      ))}
    </dl>
  );
}
