import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DefinitionList, StatusBadge, TierBadge, Time, labelFor } from "@/components/data";
import { Banner, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Mono, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { className, formatNumber, formatPercent } from "@/lib/format";
import { useGet, useWrite } from "@/lib/query";
import { t } from "@/i18n";
import { confidenceLabel } from "./Explore";

type Finding = Schemas["Finding"];

export function locationText(l: Schemas["FindingLocation"]): string {
  const parts: string[] = [];
  if (l.row !== undefined) parts.push(t("finding.loc.row", { n: l.row }));
  if (l.line !== undefined) parts.push(t("finding.loc.line", { n: l.line }));
  if (l.part) parts.push(t("finding.loc.part", { part: l.part }));
  if (l.container?.length) parts.push(t("finding.loc.in", { path: l.container.join(" / ") }));
  return parts.join(", ");
}

export function FindingDetail() {
  const { id = "" } = useParams();
  const q = useGet<Finding>(`/api/v1/findings/${id}`);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const f = q.data;
  const limited = f.confidence < 0.8;
  return (
    <div className="grid gap-5">
      <PageHeader
        title={className(f.class)}
        intro={f.explanation}
        crumbs={[{ to: "/explore", label: t("finding.back") }]}
        actions={
          <>
            <TierBadge tier={f.tier} />
            <StatusBadge status={f.status} />
          </>
        }
      />
      <Banner tone="info">{t("explore.noValues")}</Banner>
      <div className="grid gap-5 lg:grid-cols-[1fr_minmax(0,26rem)]">
        <div className="grid min-w-0 content-start gap-5">
          <Card>
            <CardHeader title={t("finding.where")} />
            <CardBody className="grid gap-4">
              <DefinitionList
                items={[
                  { term: t("finding.object"), detail: <Link to={`/explore/objects/${f.object_id}`} className="break-all text-primary underline underline-offset-2">{f.object_path}</Link> },
                  { term: t("finding.source"), detail: <Link to={`/sources/${f.source_id}`} className="text-primary underline underline-offset-2">{f.source_name}</Link> },
                  { term: t("finding.field"), detail: f.field ? <Mono>{f.field}</Mono> : t("finding.noField") },
                  { term: t("findings.col.seen"), detail: <Time value={f.last_seen} /> },
                ]}
              />
              {f.locations.length ? (
                <div>
                  <h3 className="text-data font-semibold">{t("finding.locations")}</h3>
                  <p className="text-caption text-muted-foreground">{t("finding.locations.help")}</p>
                  <ul className="mt-1 flex flex-wrap gap-2">
                    {f.locations.map((l, i) => (
                      <li key={i}>
                        <Badge>{locationText(l)}</Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </CardBody>
          </Card>

          <Card>
            <CardHeader title={t("finding.why")} />
            <CardBody className="grid gap-5">
              <div>
                <p className="text-data text-muted-foreground">{t("finding.confidence")}</p>
                <div className="mt-1 flex items-center gap-3">
                  <div className="h-2.5 w-full max-w-xs overflow-hidden rounded-full bg-muted" role="img" aria-label={`${t("finding.confidence")}: ${formatPercent(f.confidence)}`}>
                    <div className="h-full bg-primary" style={{ width: formatPercent(f.confidence) }} />
                  </div>
                  <p className="text-title font-semibold tabular-nums">
                    {formatPercent(f.confidence)} <span className="text-data font-normal text-muted-foreground">{confidenceLabel(f.confidence)}</span>
                  </p>
                </div>
                <p className="mt-1 text-caption text-muted-foreground">{t("finding.confidence.help")}</p>
                {limited ? <p className="mt-1 text-data text-caution">{t("finding.evidence.limited")}</p> : null}
              </div>
              <div className="grid gap-5 md:grid-cols-2">
                <SignalList title={t("finding.why.for")} signals={f.signals} empty={t("finding.why.noFor")} />
                <SignalList title={t("finding.why.against")} signals={f.contrary} empty={t("finding.why.noAgainst")} />
              </div>
              {f.detectors.length ? (
                <p className="text-data">
                  <span className="font-medium">{t("finding.why.detectors")}: </span>
                  {f.detectors.map((d) => (
                    <Mono key={d} className="mr-2">
                      {d}
                    </Mono>
                  ))}
                </p>
              ) : null}
              {f.rule_id ? <p className="text-data">{t("finding.why.rule", { rule: f.rule_id })}</p> : null}
            </CardBody>
          </Card>

          <Card>
            <CardHeader title={t("finding.evidence")} />
            <CardBody>
              <DefinitionList
                items={[
                  { term: t("finding.evidence.examined"), detail: formatNumber(f.examined) },
                  { term: t("finding.evidence.matches"), detail: formatNumber(f.occurrences) },
                  { term: t("finding.evidence.distinct"), detail: f.distinct !== undefined ? `${formatNumber(f.distinct)} (${f.distinct_exact ? t("finding.evidence.distinctExact") : t("finding.evidence.distinctApprox")})` : "" },
                  { term: t("finding.evidence.inspection"), detail: <><StatusBadge status={f.inspection} prefix="inspection" /> <span className="text-data text-muted-foreground">{labelFor("inspection.help", f.inspection)}</span></> },
                  { term: t("finding.evidence.dataState"), detail: <DataStateWords state={f.data_state} signals={f.contrary ?? []} /> },
                ]}
              />
            </CardBody>
          </Card>
        </div>

        <div className="grid min-w-0 content-start gap-5">
          <ReviewPanel f={f} onDone={() => q.refetch()} />
          <Card>
            <CardHeader title={t("finding.reviews")} />
            <CardBody>
              {f.reviews?.length ? (
                <ol className="grid gap-3">
                  {f.reviews.map((r) => (
                    <li key={r.id} className="text-data">
                      <p className="font-medium">
                        {t("finding.reviews.entry", { name: r.by_name, action: t(`status.${r.action === "confirm" ? "confirmed" : r.action === "dismiss" ? "dismissed" : r.action === "correct" ? "corrected" : r.action === "reopen" ? "open" : "proposed"}`).toLowerCase() })}
                      </p>
                      <p className="text-caption text-muted-foreground">
                        <Time value={r.at} />
                        {r.to_class ? ` · ${className(r.to_class)}` : ""}
                      </p>
                      {r.reason ? <p className="mt-0.5">{r.reason}</p> : null}
                      {r.rule_id ? <p className="text-caption text-muted-foreground">{t("finding.reviews.rule", { rule: r.rule_id })}</p> : null}
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="text-data text-muted-foreground">{t("finding.reviews.none")}</p>
              )}
            </CardBody>
          </Card>
        </div>
      </div>
    </div>
  );
}

function SignalList({ title, signals, empty }: { title: string; signals: Schemas["FindingSignal"][]; empty: string }) {
  return (
    <div>
      <h3 className="text-data font-semibold">{title}</h3>
      {signals.length ? (
        <ul className="mt-1 grid gap-1.5">
          {signals.map((s, i) => (
            <li key={i} className="rounded-control border border-border px-3 py-2 text-data">
              <span className="font-medium">{s.detail}</span>
              <span className="block text-caption text-muted-foreground">
                {s.kind.replaceAll("_", " ")} · {t("finding.why.weight", { w: s.weight.toFixed(1) })}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-1 text-data text-muted-foreground">{empty}</p>
      )}
    </div>
  );
}

type Action = Schemas["FindingReviewInput"]["action"];

function ReviewPanel({ f, onDone }: { f: Finding; onDone: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const classes = useGet<Page<Schemas["Class"]>>("/api/v1/classes");
  const [action, setAction] = useState<Action>("confirm");
  const [toClass, setToClass] = useState("");
  const [applyTo, setApplyTo] = useState<Schemas["FindingReviewInput"]["apply_to"]>("finding");
  const [reason, setReason] = useState("");
  const [rule, setRule] = useState<Schemas["ClassifierRule"] | null>(null);
  const m = useWrite<void, Schemas["FindingReviewed"]>(
    () => api.post<Schemas["FindingReviewed"]>(`/api/v1/findings/${f.id}/review`, { action, apply_to: action === "dismiss" || action === "correct" ? applyTo : "finding", reason: reason.trim(), to_class: action === "correct" ? toClass : undefined }),
    ["/api/v1/findings", `/api/v1/findings/${f.id}`, "/api/v1/objects", "overview"],
    (out) => {
      toast(t("finding.review.done", { status: t(`status.${out.finding.status}`).toLowerCase() }));
      setRule(out.rule ?? null);
      setReason("");
      onDone();
    },
  );
  if (!can("findings.review")) {
    return (
      <Card>
        <CardHeader title={t("finding.review")} />
        <CardBody>
          <NeedsRole permission="findings.review" />
        </CardBody>
      </Card>
    );
  }
  const reachesRule = (action === "dismiss" || action === "correct") && applyTo !== "finding";
  const effect =
    action === "confirm"
      ? t("finding.review.change.confirm")
      : action === "dismiss"
        ? reachesRule
          ? t("finding.review.change.dismiss.rule", { class: className(f.class) })
          : t("finding.review.change.dismiss.finding")
        : action === "correct"
          ? reachesRule
            ? t("finding.review.change.correct.rule", { class: className(f.class), to: toClass ? className(toClass) : "…" })
            : t("finding.review.change.correct.finding", { class: className(f.class), to: toClass ? className(toClass) : "…" })
          : action === "appeal"
            ? t("finding.review.change.appeal")
            : t("finding.review.change.reopen");
  const needsClass = action === "correct" && (!toClass || toClass === f.class);
  const fieldless = reachesRule && !f.field;
  const err = m.error instanceof ApiError ? m.error : undefined;
  return (
    <Card>
      <CardHeader title={t("finding.review")} description={t("finding.review.intro")} />
      <CardBody>
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            m.mutate();
          }}
        >
          <fieldset className="grid gap-1.5">
            <legend className="mb-1 text-data font-medium">{t("finding.review.action")}</legend>
            {(["confirm", "dismiss", "correct", "appeal", "reopen"] as const).map((a) => (
              <label key={a} className="flex items-start gap-2.5 text-body">
                <input type="radio" name="action" className="mt-1" checked={action === a} onChange={() => setAction(a)} />
                {t(`finding.review.action.${a}`)}
              </label>
            ))}
          </fieldset>
          {action === "correct" ? (
            <Field label={t("finding.review.toClass")} error={toClass === f.class ? t("finding.review.sameClass") : undefined}>
              {(p) => (
                <Select {...p} value={toClass} onChange={(e) => setToClass(e.target.value)} required>
                  <option value="" />
                  {(classes.data?.items ?? [])
                    .filter((c) => c.id !== f.class)
                    .map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.id})
                      </option>
                    ))}
                </Select>
              )}
            </Field>
          ) : null}
          {action === "dismiss" || action === "correct" ? (
            <fieldset className="grid gap-1.5">
              <legend className="mb-1 text-data font-medium">{t("finding.review.applyTo")}</legend>
              {(["finding", "field_name", "source_field"] as const).map((a) => (
                <label key={a} className="flex items-start gap-2.5 text-body">
                  <input type="radio" name="apply" className="mt-1" checked={applyTo === a} onChange={() => setApplyTo(a)} />
                  {t(`finding.review.apply.${a}`, { field: f.field || "…", object: f.object_path.split("/").pop() ?? "" })}
                </label>
              ))}
            </fieldset>
          ) : null}
          <Field label={t("finding.review.reason")} hint={t("finding.review.reasonHint")}>
            {(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required minLength={3} />}
          </Field>
          <div className="rounded-control border border-border bg-muted/60 p-3">
            <p className="text-data font-semibold">{t("finding.review.change")}</p>
            <p className="mt-1 text-data" aria-live="polite">
              {effect}
            </p>
            {fieldless ? <p className="mt-1 text-data text-destructive">{t("finding.review.fieldNeeded")}</p> : null}
          </div>
          <InlineError error={err} />
          <div>
            <Button type="submit" variant="primary" loading={m.isPending} disabled={needsClass || fieldless || reason.trim().length < 3}>
              {t("finding.review.submit")}
            </Button>
          </div>
        </form>
        {rule ? (
          <div className="mt-4">
            <Banner tone="good" title={t("finding.review.ruleCreated")} actions={<Link to="/classification/rules" className="font-medium text-primary underline">{t("finding.review.openRule")}</Link>}>
              <p className="text-data">{rule.summary}</p>
            </Banner>
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
}

/** "unattributed" is a finding that is not tied to a person; say which of the two reasons applies. */
function DataStateWords({ state, signals }: { state: string; signals: Schemas["FindingSignal"][] }) {
  const words = labelFor("ds", state);
  const why = state === "unattributed" ? signals.find((x) => x.kind === "organisation" || x.kind === "untied") : undefined;
  return (
    <span>
      {words}
      {why ? <span className="block text-caption text-muted-foreground">{t(`ds.why.${why.kind as "organisation"}`)}</span> : null}
    </span>
  );
}
