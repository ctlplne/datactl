import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { DefinitionList, labelFor, LoadMore, Time, TierBadge } from "@/components/data";
import { Banner, EmptyState, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, RadioOption, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { endOfLocalDay, formatTime, localDay as day } from "@/lib/format";
import { invalidatePrefix, useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";

type Item = Schemas["AccessReviewItem"];
type Choice = "keep" | "remove" | "not_mine";

export function Queue() {
  const list = useList<Item>("/api/v1/review-items", { state: "open" });
  const [index, setIndex] = useState(0);
  if (list.isPending) return <PageSkeleton />;
  if (list.error) return <ErrorState error={list.error} onRetry={() => list.refetch()} />;
  if (!list.items.length) return <Card><EmptyState title={t("rv.queue.empty")}>{t("rv.queue.emptyBody")}</EmptyState></Card>;
  const at = Math.min(index, list.items.length - 1);
  const current = list.items[at];
  return (
    <div className="grid gap-4">
      <p className="text-caption text-muted-foreground">{t(current.asked_as === "fallback" ? "rv.keysFallback" : "rv.keys")}</p>
      <ItemForm
        key={current.id}
        id={current.id}
        brief={current}
        position={t("rv.queue.position", { n: at + 1, total: list.items.length })}
        go={(step) => setIndex(Math.max(0, Math.min(list.items.length - 1, at + step)))}
        refresh={() => void list.refetch()}
      />
      <Card>
        <CardHeader title={t("rv.queue.list")} />
        <CardBody className="p-0">
          <ul>
            {list.items.map((i, k) => (
              <li key={i.id} className="border-b border-border last:border-0">
                <button type="button" aria-current={k === at ? "true" : undefined} onClick={() => setIndex(k)} className={`w-full px-5 py-2.5 text-left text-data hover:bg-muted ${k === at ? "bg-muted font-medium" : ""}`}>
                  {i.principal.name} · <SealedName name={i.path} />
                </button>
              </li>
            ))}
          </ul>
          {list.hasNextPage ? <LoadMore count={list.items.length} hasNext loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        </CardBody>
      </Card>
    </div>
  );
}

function ItemForm({ id, brief, position, go, refresh }: { id: string; brief: Item; position: string; go: (step: number) => void; refresh: () => void }) {
  const q = useGet<Item>(`/api/v1/review-items/${id}`);
  const qc = useQueryClient();
  const toast = useToast();
  const item = q.data ?? brief;
  const [choice, setChoice] = useState<Choice | null>(null);
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(day(90));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const region = useRef<HTMLDivElement>(null);
  const why = useRef<HTMLTextAreaElement>(null);
  // Each new item takes the focus, so the keys work without a mouse.
  useEffect(() => {
    region.current?.focus();
  }, []);
  const needsReason = choice === "keep" || choice === "remove";
  const mayPass = item.asked_as !== "fallback";
  const ready = !!q.data?.takes_away && !q.error && item.state === "open" && choice !== null &&
    (choice === "not_mine" ? mayPass : reason.trim().length >= (choice === "keep" ? 10 : 3)) &&
    (choice !== "keep" || (until > day(0) && until <= day(365)));
  const save = async () => {
    if (!ready || busy) return;
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/v1/review-items/${id}/decision`, { decision: choice, ...(needsReason ? { reason: reason.trim() } : {}), ...(choice === "keep" ? { until: endOfLocalDay(until) } : {}) });
      toast(t("rv.saved"));
    } catch (e) {
      // A closed campaign, a reassignment and an already decided item all
      // invalidate the queue. Never retry the answer against another item.
      if (e instanceof ApiError && (e.code === "wrong_state" || e.code === "not_found")) {
        toast(t("rv.changed"), "bad");
      } else {
        setErr(e);
        setBusy(false);
        return;
      }
    }
    refresh();
    void invalidatePrefix(qc, "/api/v1/reviews");
  };
  const choose = (c: Choice) => {
    setChoice(c);
    if (c !== "not_mine") setTimeout(() => why.current?.focus(), 0);
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    const tag = (e.target as HTMLElement).tagName;
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      void save();
      return;
    }
    if (e.altKey || e.ctrlKey || e.metaKey || tag === "TEXTAREA" || tag === "SELECT" || (tag === "INPUT" && (e.target as HTMLInputElement).type !== "radio")) return;
    const k = e.key.toLowerCase();
    if (k === "k" || k === "r" || (k === "n" && mayPass)) {
      e.preventDefault();
      choose(k === "k" ? "keep" : k === "r" ? "remove" : "not_mine");
    } else if (k === "j" || k === "p") {
      e.preventDefault();
      go(k === "j" ? 1 : -1);
    }
  };
  const takes = item.takes_away;
  return (
    // The shortcuts work only while the focus is in this region.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
    <div ref={region} role="group" aria-label={`${item.principal.name}: ${item.path}`} tabIndex={-1} onKeyDown={onKeyDown}>
      <Card>
        <CardHeader title={item.principal.name} description={position} actions={item.asked_as ? <Badge>{t(`rv.askedAs.${item.asked_as}`)}</Badge> : undefined} />
        <CardBody className="grid gap-4">
          {item.unconfirmed_since ? <Banner tone="caution">{t("rv.item.unconfirmed", { since: formatTime(item.unconfirmed_since) })}</Banner> : null}
          <DefinitionList
            items={[
              { term: t("rv.who"), detail: `${item.principal.name}${item.principal.email ? ` · ${item.principal.email}` : ""} (${labelFor("oa.kind", item.principal.kind)})` },
              { term: t("rv.what"), detail: <SealedName name={item.path} copy /> },
              { term: t("rv.level"), detail: <TierBadge tier={item.tier} /> },
              { term: t("rv.how"), detail: item.way },
              { term: t("rv.since"), detail: <Time value={item.since} /> },
              { term: t("rv.lastUsed"), detail: item.last_used ? <Time value={item.last_used} relativeToo /> : item.usage_known ? t("rv.notUsed") : t("rv.notKnown") },
              ...(item.approved_by ? [{ term: t("rv.approvedBy"), detail: t("rv.approvedByLine", { by: item.approved_by, until: formatTime(item.approved_until) }) }] : []),
            ]}
          />
          {q.error ? <div><InlineError error={q.error} /><Button className="mt-2" onClick={() => void q.refetch()}>{t("action.retry")}</Button></div> : null}
          {takes ? (
            <div className="rounded-panel border border-border p-3 text-data">
              <h3 className="font-semibold">{t("rv.takes")}</h3>
              {!takes.possible ? <p className="text-caution">{t("rv.takes.impossible", { problem: takes.problem ?? "" })}</p> : null}
              <p>{tn("rv.takes.total", takes.total)}</p>
              {takes.others ? <p className="text-caution">{tn("rv.takes.others", takes.others)}</p> : null}
              <ul className="list-disc pl-5">{takes.losses.map((l) => <li key={l}>{l}</li>)}</ul>
              {takes.steps.length ? <><p className="mt-1 font-medium">{t("rv.takes.steps")}</p><ul className="list-disc pl-5">{takes.steps.map((s) => <li key={s}>{s}</li>)}</ul></> : null}
            </div>
          ) : null}
          <fieldset className="grid gap-2 sm:grid-cols-3">
            <legend className="mb-1 text-data font-medium">{t("rv.decision")}</legend>
            {(["keep", "remove", "not_mine"] as const).filter((c) => c !== "not_mine" || mayPass).map((c) => (
              <RadioOption key={c} name={`d-${id}`} title={t(c === "not_mine" ? "rv.notMine" : `rv.${c}`)} checked={choice === c} onChange={() => setChoice(c)} />
            ))}
          </fieldset>
          {needsReason ? <Field label={t("rv.reason")} hint={t("rv.reasonHint", { n: choice === "keep" ? 10 : 3 })}>{(p) => <Textarea {...p} ref={why} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />}</Field> : null}
          {choice === "keep" ? <Field label={t("rv.until")} hint={t("rv.untilHint")} className="max-w-xs">{(p) => <Input {...p} type="date" min={day(1)} max={day(365)} value={until} onChange={(e) => setUntil(e.target.value)} />}</Field> : null}
          <InlineError error={err} />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" disabled={!ready} loading={busy} onClick={() => void save()}>{t("rv.save")}</Button>
          </div>
        </CardBody>
      </Card>
    </div>
  );
}
