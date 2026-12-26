import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, labelFor, LoadMore, Time, type Column } from "@/components/data";
import { Banner, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader } from "@/components/page";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Textarea } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { settleKey } from "@/lib/exposure";
import { endOfLocalDay, formatNumber, formatTime, localDay as day } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { sealParts } from "@/lib/seal";
import { t } from "@/i18n";
import { ChallengeList } from "./Challenges";
import { OpenCases } from "./Exposure";

type Detail = Schemas["ExposureDetail"];
type Factor = Schemas["ExposureFactor"];
const factorWord = (n: string) => t(`xp.factor.${n as "base"}`);
const num = (n: number) => formatNumber(Math.round(n * 100) / 100);

function useFactorCards() {
  // One layout at a time keeps keyboard targets and screen-reader output
  // unique. The breakpoint matches the table's minimum useful width.
  const [query] = useState(() => window.matchMedia?.("(width < 48rem)"));
  const [cards, setCards] = useState(query?.matches ?? false);
  useEffect(() => {
    if (!query) return;
    const change = () => setCards(query.matches);
    query.addEventListener("change", change);
    return () => query.removeEventListener("change", change);
  }, [query]);
  return cards;
}

export function ExposureDetail() {
  const cards = useFactorCards();
  const { id = "" } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const q = useGet<Detail>(`/api/v1/exposure/${id}`, undefined, { refetchInterval: (d) => (d?.stale ? 3000 : false) });
  const [challenge, setChallenge] = useState<string | null>(null);
  const [dlg, setDlg] = useState<null | "case" | "change">(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const x = q.data as Detail;
  const sealed = sealParts(x.path).some((p) => p.sealed);
  const factors = [...(x.factors ?? [])].sort((a, b) => (a.name === "sensitivity" || a.name === "volume" ? 0 : 1) - (b.name === "sensitivity" || b.name === "volume" ? 0 : 1) || b.points - a.points);
  const asked = new Set((x.challenges ?? []).filter((c) => c.state === "asked").map((c) => c.factor));
  const badges = (f: Factor) => <>
    {f.unknown ? <p><Badge tone="caution">{t("xp.f.unknown")}</Badge></p> : null}
    {f.set_aside_by ? <p><Badge tone="info">{t("xp.f.setAside")}</Badge></p> : null}
  </>;
  const explanation = (f: Factor) => <>
    <p>{f.why}</p>
    {f.unknown ? <p className="text-caption text-muted-foreground">{t("xp.f.settle", { what: t(settleKey(f.name)) })}</p> : null}
  </>;
  const ask = (f: Factor) => {
    if (!can("exposure.challenge") || f.unknown || f.set_aside_by || !(f.value > 0) || f.name === "base" || asked.has(f.name)) return null;
    return <Button size="sm" className="justify-self-start" onClick={() => setChallenge(f.name)} aria-label={`${t("xp.f.challenge")}: ${factorWord(f.name)}`}>{t("xp.f.challenge")}</Button>;
  };
  const metrics: Column<Factor>[] = [
    { key: "value", header: t("xp.f.col.value"), cell: (f) => num(f.unknown ? 1 : f.value) },
    { key: "weight", header: t("xp.f.col.weight"), cell: (f) => f.weight },
    { key: "points", header: t("xp.f.col.points"), cell: (f) => num(f.points) },
  ];
  const cols: Column<Factor>[] = [
    { key: "factor", header: t("xp.f.col.factor"), sticky: true, cell: (f) => <div className="min-w-32"><span className="font-medium">{factorWord(f.name)}</span>{badges(f)}</div> },
    { key: "why", header: t("xp.f.col.why"), cell: (f) => <div className="min-w-48 max-w-md">{explanation(f)}</div> },
    ...metrics,
    { key: "act", header: <span className="sr-only">{t("xp.f.challenge")}</span>, cell: ask },
  ];
  return (
    <div className="grid gap-5">
      <PageHeader
        title={sealed ? t("xp.sealedObject") : x.path}
        intro={sealed ? <SealedName name={x.path} copy /> : undefined}
        crumbs={[{ to: "/exposure", label: t("xp.back") }]}
        actions={<><Badge tone="info">{t("xp.rank", { score: x.score })}</Badge>{x.uncertain ? <Badge tone="caution">{t("xp.uncertain")}</Badge> : null}</>}
      />
      {x.stale ? <Banner tone="caution">{t("xp.stale")}</Banner> : null}
      {x.known_score !== x.score ? <Banner tone="caution">{t("xp.knownRank", { n: x.known_score })}</Banner> : null}
      <div className="flex flex-wrap items-center gap-2">
        {can("changes.propose") ? <Button variant="primary" onClick={() => setDlg("change")}>{t("xp.change")}</Button> : null}
        {can("cases.work") ? <Button onClick={() => setDlg("case")}>{t("xp.case")}</Button> : null}
        <Link to={`/explore/objects/${x.object_id}`} className="text-primary underline underline-offset-2">{t("xp.open.object")}</Link>
        <Link to={`/explore/objects/${x.object_id}?tab=access`} className="text-primary underline underline-offset-2">{t("xp.open.access")}</Link>
      </div>
      <Card>
        <CardHeader title={t("xp.factors")} description={t("xp.formula", { m: num(x.data_multiplier) })} />
        {cards && factors.length ? (
          <ul aria-label={t("xp.factors")} className="divide-y divide-border">
            {factors.map((f) => (
              <li key={f.name} className="grid min-w-0 gap-2 px-5 py-4 text-data [overflow-wrap:anywhere]">
                <h3 className="font-semibold">{factorWord(f.name)}</h3>
                {badges(f)}
                {explanation(f)}
                <dl className="grid grid-cols-3 gap-2 rounded-control bg-muted p-2">
                  {metrics.map((m) => <div key={m.key}><dt className="text-caption text-muted-foreground">{m.header}</dt><dd className="font-medium tabular-nums">{m.cell(f)}</dd></div>)}
                </dl>
                {ask(f)}
              </li>
            ))}
          </ul>
        ) : <DataTable rows={factors} columns={cols} rowKey={(f) => f.name} caption={t("xp.factors")} />}
        <CardBody className="text-caption text-muted-foreground">{t("xp.computed", { when: formatTime(x.computed_at), v: x.weights_version })}</CardBody>
      </Card>
      <Card>
        <CardHeader title={t("xp.challenges")} />
        <CardBody className="p-0"><ChallengeList items={x.challenges ?? []} onDone={() => void q.refetch()} /></CardBody>
      </Card>
      {x.history?.length ? (
        <Card>
          <CardHeader title={t("xp.history")} />
          <CardBody>
            <ul className="grid gap-2 text-data">
              {x.history.map((h) => (
                <li key={h.at}>
                  {h.previous === undefined ? t("xp.historyFirst", { when: formatTime(h.at), score: h.score }) : t("xp.historyLine", { when: formatTime(h.at), score: h.score, previous: h.previous })}
                  {h.causes?.length ? <span className="block text-caption text-muted-foreground">{h.causes.map((c) => t("xp.cause", { factor: factorWord(c.factor), before: c.before ?? "-", after: c.after ?? "-" })).join("; ")}</span> : null}
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>
      ) : null}
      <p className="text-caption text-muted-foreground"><Time value={x.computed_at} relativeToo /></p>
      {challenge ? <Challenge id={x.object_id} factor={challenge} onClose={() => setChallenge(null)} onDone={async () => { setChallenge(null); toast(t("xp.challenge.sent")); await q.refetch(); }} /> : null}
      {dlg === "case" ? <OpenCases ids={[x.object_id]} onClose={() => setDlg(null)} onDone={async (m) => { setDlg(null); toast(m); }} /> : null}
      {dlg === "change" ? <Propose id={x.object_id} onClose={() => setDlg(null)} /> : null}
    </div>
  );
}

function Challenge({ id, factor, onClose, onDone }: { id: string; factor: string; onClose: () => void; onDone: () => Promise<void> }) {
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(day(90));
  return (
    <FormDialog title={t("xp.challenge.title", { factor: factorWord(factor) })} submitLabel={t("xp.challenge.send")} onClose={onClose} disabled={reason.trim().length < 10 || !(until > day(0) && until <= day(365))} onSubmit={async () => {
      await api.post(`/api/v1/exposure/${id}/challenges`, { factor, reason: reason.trim(), until: endOfLocalDay(until) });
      await onDone();
    }}>
      <p className="text-body text-muted-foreground">{t("xp.challenge.body")}</p>
      <Field label={t("xp.challenge.reason")} hint={t("xp.reasonHint")}>{(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />}</Field>
      <Field label={t("xp.challenge.until")} hint={t("xp.challenge.untilHint")} className="max-w-xs">{(p) => <Input {...p} type="date" min={day(1)} max={day(365)} value={until} onChange={(e) => setUntil(e.target.value)} />}</Field>
    </FormDialog>
  );
}

function Propose({ id, onClose }: { id: string; onClose: () => void }) {
  const nav = useNavigate();
  const readers = useList<Schemas["AccessReader"]>(`/api/v1/objects/${id}/access`, { action: "read", limit: 50 });
  const [chosen, setChosen] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [others, setOthers] = useState(false);
  return (
    <FormDialog wide title={t("xp.change")} submitLabel={t("xp.change.send")} onClose={onClose} disabled={!chosen.length || reason.trim().length < 10} onSubmit={async () => {
      const out = await api.post<Schemas["Change"]>(`/api/v1/exposure/${id}/change`, { principal_ids: chosen, reason: reason.trim(), ...(others ? { allow_others: true } : {}) });
      nav(`/changes/${out.id}`);
    }}>
      <p className="text-body text-muted-foreground">{t("xp.change.body")}</p>
      {readers.error ? <InlineError error={readers.error} /> : null}
      <fieldset className="grid max-h-56 gap-1.5 overflow-y-auto rounded-control border border-border p-3">
        <legend className="text-data font-medium">{t("xp.change.accounts")}</legend>
        {readers.data && !readers.items.length ? <p className="text-data text-muted-foreground">{t("xp.change.noAccounts")}</p> : null}
        {readers.items.map((r) => (
          <Checkbox key={r.principal.id} label={`${r.principal.name} (${labelFor("oa.kind", r.principal.kind)})`} disabled={r.state === "blocked" || (chosen.length >= 50 && !chosen.includes(r.principal.id))} checked={chosen.includes(r.principal.id)} onChange={(e) => setChosen(e.target.checked ? [...chosen, r.principal.id] : chosen.filter((c) => c !== r.principal.id))} />
        ))}
      </fieldset>
      {readers.hasNextPage ? <LoadMore count={readers.items.length} hasNext loading={readers.isFetchingNextPage} onMore={() => readers.fetchNextPage()} /> : null}
      <Field label={t("xp.change.reason")} hint={t("xp.reasonHint")}>{(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />}</Field>
      <Checkbox label={t("xp.change.others")} checked={others} onChange={(e) => setOthers(e.target.checked)} />
    </FormDialog>
  );
}
