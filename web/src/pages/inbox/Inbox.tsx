import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { useState } from "react";
import { Time } from "@/components/data";
import { Banner, EmptyState, ErrorState, ListSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, cn } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { safeLink } from "@/lib/cases";
import { t, tn } from "@/i18n";

type Item = Schemas["InboxItem"];
type Inbox = Schemas["Inbox"];

export function InboxPage() {
  const [params, setParams] = useSearchParams();
  const unreadOnly = params.get("unread") === "true";
  const qc = useQueryClient();
  const toast = useToast();
  const q = useInfiniteQuery({
    queryKey: ["inbox", unreadOnly],
    queryFn: ({ pageParam, signal }) => api.get<Inbox>("/api/v1/notify/inbox", { limit: 30, unread: unreadOnly, after: pageParam || undefined }, signal),
    initialPageParam: "",
    getNextPageParam: (last) => last.page.next || undefined,
    refetchInterval: 30_000,
  });
  const [err, setErr] = useState<unknown>(null);
  const items = q.data?.pages.flatMap((p) => p.page.items) ?? [];
  const unread = q.data?.pages[0]?.unread ?? 0;
  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ["inbox"] });
    await qc.invalidateQueries({ queryKey: ["inbox-unread"] });
  };
  const mark = async (m: Item) => {
    setErr(null);
    try {
      await api.post(`/api/v1/notify/inbox/${m.id}/read`);
      await refresh();
    } catch (e) {
      setErr(e);
    }
  };
  const markAll = async () => {
    setErr(null);
    try {
      await api.post("/api/v1/notify/inbox/read-all");
      toast(t("ib.markAllDone"));
      await refresh();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <div className="grid gap-5">
      <PageHeader title={t("ib.title")} intro={t("ib.intro")} actions={<Button onClick={() => void markAll()} disabled={!unread}>{t("ib.markAll")}</Button>} />
      <div className="flex flex-wrap items-center gap-4">
        <Checkbox label={t("ib.onlyUnread")} checked={unreadOnly} onChange={(e) => setParams(e.target.checked ? { unread: "true" } : {}, { replace: true })} />
        <p role="status" className="text-data text-muted-foreground">{t("ib.count", { n: unread })}</p>
      </div>
      {err ? <Banner tone="bad">{err instanceof ApiError ? err.detail : t("state.error")}</Banner> : null}
      <Card>
        {q.isPending ? (
          <ListSkeleton cols={2} />
        ) : q.error && !items.length ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} compact />
        ) : !items.length ? (
          <EmptyState title={unreadOnly ? t("ib.emptyUnread") : t("ib.empty")}>{unreadOnly ? t("ib.emptyUnreadBody") : t("ib.emptyBody")}</EmptyState>
        ) : (
          <ul aria-label={t("ib.table")}>
            {items.map((m) => {
              const link = safeLink(m.link);
              const isRead = m.state === "read";
              return (
                <li key={m.id} className={cn("grid gap-1 border-b border-border px-5 py-4 last:border-0", !isRead && m.state !== "expired" && "bg-primary/5")}>
                  <p className="flex flex-wrap items-center gap-2 text-body">
                    <span className={isRead ? "" : "font-semibold"}>{m.subject}</span>
                    <Badge tone={isRead ? "neutral" : m.state === "expired" ? "neutral" : "info"}>{isRead ? t("ib.read") : m.state === "expired" ? t("ib.expired") : t("ib.unread")}</Badge>
                    {m.severity === "critical" || m.severity === "high" ? <Badge tone="bad">{t(`severity.${m.severity}`)}</Badge> : null}
                  </p>
                  <p className="max-w-3xl text-data text-muted-foreground">{m.text}</p>
                  <p className="flex flex-wrap items-center gap-3 text-caption text-muted-foreground">
                    <Time value={m.created_at} relativeToo />
                    {link ? <Link to={link} onClick={() => !isRead && void mark(m)} className="font-medium text-primary underline underline-offset-2">{t("ib.open")}</Link> : null}
                    {!isRead ? <Button size="sm" variant="ghost" onClick={() => void mark(m)}>{t("ib.markOne")}</Button> : null}
                  </p>
                </li>
              );
            })}
          </ul>
        )}
        {q.hasNextPage ? (
          <div className="border-t border-border p-3">
            <Button size="sm" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t("action.loadMore")}</Button>
          </div>
        ) : items.length ? (
          <p role="status" className="border-t border-border px-5 py-3 text-data text-muted-foreground">{tn("list.count", items.length)}. {t("list.endOfList")}</p>
        ) : null}
      </Card>
    </div>
  );
}
