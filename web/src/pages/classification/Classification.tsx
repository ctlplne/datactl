import { useState } from "react";
import { Link, Route, Routes } from "react-router-dom";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, StatusBadge, TierBadge, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, RadioOption, Select, Textarea } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";

type Cls = Schemas["Class"];
type Rule = Schemas["ClassifierRule"];

export function Classification() {
  const { can } = useSession();
  if (!can("inventory.read")) return <Denied permission="inventory.read" />;
  return (
    <div>
      <PageHeader title={t("cls.title")} intro={t("cls.intro")} />
      <Tabs
        label={t("cls.nav")}
        items={[
          { to: "/classification", label: t("cls.tab.classes"), end: true },
          { to: "/classification/rules", label: t("cls.tab.rules") },
          { to: "/classification/bench", label: t("cls.tab.bench") },
        ]}
      />
      <Routes>
        <Route index element={<Classes />} />
        <Route path="rules" element={<Rules />} />
        <Route path="bench" element={<Bench />} />
      </Routes>
    </div>
  );
}

function Classes() {
  const list = useGet<Page<Cls>>("/api/v1/classes");
  const [q, setQ] = useState("");
  const rows = (list.data?.items ?? []).filter((c) => !q || `${c.id} ${c.name} ${c.family}`.toLowerCase().includes(q.toLowerCase()));
  const cols: Column<Cls>[] = [
    {
      key: "name",
      header: t("classes.col.name"),
      sticky: true,
      cell: (c) => (
        <div className="min-w-44">
          <p className="font-medium">{c.name} {c.custom ? <Badge tone="info">{t("classes.custom")}</Badge> : null}</p>
          <p className="font-mono text-caption text-muted-foreground">{c.id}</p>
        </div>
      ),
    },
    {
      key: "tier",
      header: t("classes.col.tier"),
      cell: (c) => (
        <div>
          <TierBadge tier={c.tier} />
          {c.tier !== c.default_tier ? <p className="mt-1 max-w-40 text-caption text-muted-foreground">{t("classes.tierChanged", { tier: t(`tier.${c.default_tier as "public"}`) })}</p> : null}
        </div>
      ),
    },
    { key: "family", header: t("classes.col.family"), hideBelow: "md", cell: (c) => c.family },
    { key: "desc", header: t("classes.col.description"), hideBelow: "lg", cell: (c) => c.description },
    { key: "programs", header: t("classes.col.programs"), hideBelow: "lg", cell: (c) => (c.programs.length ? <span className="flex flex-wrap gap-1">{c.programs.map((p) => <Badge key={p}>{p}</Badge>)}</span> : null) },
    { key: "link", header: <span className="sr-only">{t("classes.explore")}</span>, cell: (c) => <Link to={`/explore?class=${encodeURIComponent(c.id)}`} className="text-primary underline underline-offset-2">{t("classes.explore")}</Link> },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("classes.intro")}</p>
      <Card>
        <form role="search" className="border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("classes.search")} className="max-w-sm">{(p) => <Input {...p} type="search" value={q} onChange={(e) => setQ(e.target.value)} />}</Field>
        </form>
        <DataTable rows={rows} columns={cols} rowKey={(c) => c.id} caption={t("classes.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("classes.empty")} />} />
      </Card>
    </div>
  );
}

const statuses = ["", "draft", "active", "retired"] as const;

function Rules() {
  const { can } = useSession();
  const toast = useToast();
  const [status, setStatus] = useState("");
  const list = useList<Rule>("/api/v1/classifier-rules", { status });
  const [creating, setCreating] = useState(false);
  const [acting, setActing] = useState<{ rule: Rule; kind: "activate" | "retire" } | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const act = useWrite<void, Rule>(() => api.post<Rule>(`/api/v1/classifier-rules/${acting?.rule.id}/${acting?.kind}`), ["/api/v1/classifier-rules", "/api/v1/findings", "/api/v1/classes", "overview"], () => {
    toast(t(acting?.kind === "activate" ? "rules.activate.done" : "rules.retire.done"));
    setActing(null);
  });
  const manage = can("classifiers.manage");
  const cols: Column<Rule>[] = [
    {
      key: "name",
      header: t("rules.col.name"),
      sticky: true,
      cell: (r) => (
        <div className="min-w-44">
          <button type="button" className="text-left font-medium text-primary underline-offset-2 hover:underline" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
            {r.name}
          </button>
          <p className="text-caption text-muted-foreground">{r.summary}</p>
          {open === r.id ? <RuleDetail r={r} /> : null}
        </div>
      ),
    },
    { key: "kind", header: t("rules.col.kind"), hideBelow: "sm", cell: (r) => t(`rules.kind.${r.kind}`) },
    { key: "class", header: t("rules.col.class"), hideBelow: "md", cell: (r) => <span className="font-mono text-data">{r.class}</span> },
    { key: "status", header: t("rules.col.status"), cell: (r) => <StatusBadge status={r.status} /> },
    { key: "impact", header: t("rules.col.impact"), hideBelow: "lg", cell: (r) => (r.impact ? t("rules.impact", { n: r.impact.findings_changed, m: r.impact.objects_rescan }) : "") },
    {
      key: "act",
      header: <span className="sr-only">{t("action.edit")}</span>,
      cell: (r) =>
        manage ? (
          <div className="flex gap-2">
            {r.status === "draft" ? <Button size="sm" variant="primary" onClick={() => setActing({ rule: r, kind: "activate" })} aria-label={`${t("rules.activate")}: ${r.name}`}>{t("rules.activate")}</Button> : null}
            {r.status !== "retired" ? <Button size="sm" variant="destructive-outline" onClick={() => setActing({ rule: r, kind: "retire" })} aria-label={`${t("rules.retire")}: ${r.name}`}>{t("rules.retire")}</Button> : null}
          </div>
        ) : null,
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("rules.intro")}</p>
        {manage ? (
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Plus className="size-4" aria-hidden />
            {t("rules.new")}
          </Button>
        ) : (
          <NeedsRole permission="classifiers.manage" />
        )}
      </div>
      <Card>
        <form role="search" className="border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("rules.filter.status")} className="max-w-xs">
            {(p) => (
              <Select {...p} value={status} onChange={(e) => setStatus(e.target.value)}>
                {statuses.map((s) => <option key={s} value={s}>{s ? t(`status.${s}`) : t("filter.all")}</option>)}
              </Select>
            )}
          </Field>
        </form>
        <DataTable rows={list.items} columns={cols} rowKey={(r) => r.id} caption={t("rules.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("rules.empty.title")} action={manage ? <Button variant="primary" onClick={() => setCreating(true)}>{t("rules.new")}</Button> : undefined}>{t("rules.empty.body")}</EmptyState>} />
      </Card>
      {creating ? <RuleForm onClose={() => setCreating(false)} /> : null}
      {acting ? (
        <ConfirmDialog
          open
          onClose={() => setActing(null)}
          onConfirm={() => act.mutate()}
          title={t(acting.kind === "activate" ? "rules.activate.title" : "rules.retire.title")}
          body={t(acting.kind === "activate" ? "rules.activate.body" : "rules.retire.body")}
          confirmLabel={t(acting.kind === "activate" ? "rules.activate" : "rules.retire")}
          destructive={acting.kind === "retire"}
          loading={act.isPending}
          error={<InlineError error={act.error} />}
        >
          <p className="rounded-control bg-muted/60 p-3 text-data font-medium">
            {acting.rule.name}: {acting.rule.impact ? t("rules.impact", { n: acting.rule.impact.findings_changed, m: acting.rule.impact.objects_rescan }) : t("rules.impact.none")}
          </p>
        </ConfirmDialog>
      ) : null}
    </div>
  );
}

function RuleDetail({ r }: { r: Rule }) {
  return (
    <div className="mt-2 grid gap-1 rounded-control bg-muted/60 p-3 text-data">
      {r.impact ? <p>{t("rules.impact", { n: r.impact.findings_changed, m: r.impact.objects_rescan })}</p> : null}
      {r.impact?.examples?.length ? (
        <div>
          <p className="font-medium">{t("rules.impact.examples")}</p>
          <ul className="list-disc pl-5 font-mono text-caption">{r.impact.examples.map((e) => <li key={e} className="break-all">{e}</li>)}</ul>
        </div>
      ) : null}
      {r.created_by ? <p className="text-muted-foreground">{t("rules.by", { name: r.created_by })} <Time value={r.created_at} /></p> : null}
      {r.activated_at ? <p className="text-muted-foreground">{t("rules.activatedBy", { when: "" })}<Time value={r.activated_at} /></p> : null}
    </div>
  );
}

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);
type Kind = Rule["kind"];

function RuleForm({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const classes = useGet<Page<Cls>>("/api/v1/classes");
  const [kind, setKind] = useState<Kind>("term");
  const [name, setName] = useState("");
  const [cls, setCls] = useState("");
  const [newClass, setNewClass] = useState(false);
  const [ncName, setNcName] = useState("");
  const [ncTier, setNcTier] = useState<Schemas["NewClass"]["tier"]>("confidential");
  const [ncDesc, setNcDesc] = useState("");
  const [terms, setTerms] = useState("");
  const [caseS, setCaseS] = useState(false);
  const [pos, setPos] = useState("");
  const [neg, setNeg] = useState("");
  const [values, setValues] = useState("");
  const [field, setField] = useState("");
  const [container, setContainer] = useState("");
  const [toClass, setToClass] = useState("");
  const [tier, setTier] = useState<Schemas["RuleInput"]["tier"]>("confidential");
  const [tried, setTried] = useState(false);
  const [saved, setSaved] = useState<Rule | null>(null);
  const create = useWrite<void, Rule>(
    () => {
      const base: Schemas["RuleInput"] = { kind, name: name.trim(), class: newClass ? "" : cls, new_class: newClass ? { name: ncName.trim(), tier: ncTier, description: ncDesc.trim() } : undefined };
      if (kind === "term") Object.assign(base, { term: { terms: lines(terms), case_sensitive: caseS || undefined, bias: 0 }, positive_examples: lines(pos), negative_examples: lines(neg) });
      if (kind === "exact") Object.assign(base, { values: lines(values) });
      if (kind === "suppress" || kind === "reclassify") Object.assign(base, { field: field.trim(), container: container.trim(), to_class: kind === "reclassify" ? toClass : undefined });
      if (kind === "tier") Object.assign(base, { tier });
      return api.post<Rule>("/api/v1/classifier-rules", base);
    },
    ["/api/v1/classifier-rules", "/api/v1/classes"],
    (r) => {
      toast(t("rf.saved"));
      setSaved(r);
    },
  );
  const problems: string[] = [];
  if (!name.trim()) problems.push(t("field.required"));
  if (!newClass && !cls) problems.push(t("rf.needClass"));
  if (newClass && !ncName.trim()) problems.push(t("field.required"));
  if (kind === "term" && !lines(terms).length) problems.push(t("rf.needTerms"));
  if (kind === "exact" && !lines(values).length) problems.push(t("rf.needValues"));
  if ((kind === "suppress" || kind === "reclassify") && !field.trim() && !container.trim()) problems.push(t("rf.field.needOne"));
  if (kind === "reclassify" && !toClass) problems.push(t("rf.needClass"));
  const submit = () => {
    setTried(true);
    if (!problems.length) create.mutate();
  };
  const activate = useWrite<void, Rule>(() => api.post<Rule>(`/api/v1/classifier-rules/${saved?.id}/activate`), ["/api/v1/classifier-rules", "/api/v1/findings", "overview"], () => {
    toast(t("rules.activate.done"));
    onClose();
  });
  if (saved) {
    return (
      <Dialog open onClose={onClose} title={t("rf.after")} footer={<><Button onClick={onClose}>{t("rf.after.later")}</Button><Button variant="primary" loading={activate.isPending} onClick={() => activate.mutate()}>{t("rf.after.activate")}</Button></>}>
        <div className="grid gap-3">
          <p className="text-body font-medium">{saved.name}</p>
          <p className="text-body">{saved.impact ? t("rules.impact", { n: saved.impact.findings_changed, m: saved.impact.objects_rescan }) : t("rules.impact.none")}</p>
          {saved.impact?.examples?.length ? <ul className="list-disc pl-5 font-mono text-caption">{saved.impact.examples.map((e) => <li key={e} className="break-all">{e}</li>)}</ul> : null}
          <InlineError error={activate.error} />
        </div>
      </Dialog>
    );
  }
  const clsOptions = (classes.data?.items ?? []);
  return (
    <Dialog open onClose={onClose} wide title={t("rf.title")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" onClick={submit} loading={create.isPending}>{t("rf.save")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <p className="text-body text-muted-foreground">{t("rf.intro")}</p>
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-data font-medium">{t("rf.kind")}</legend>
          {(["term", "exact", "suppress", "reclassify", "tier"] as const).map((k) => (
            <RadioOption key={k} name="kind" checked={kind === k} onChange={() => setKind(k)} title={t(`rules.kind.${k}`)} help={t(`rules.kind.help.${k}`)} />
          ))}
        </fieldset>
        <Field label={t("rf.name")} hint={t("rf.nameHint")} error={tried && !name.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
        {(
          <div className="grid gap-3">
            {!newClass ? (
              <Field label={t("rf.class")} error={tried && !cls ? t("rf.needClass") : undefined}>
                {(p) => (
                  <Select {...p} value={cls} onChange={(e) => setCls(e.target.value)}>
                    <option value="" />
                    {clsOptions.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.id})</option>)}
                  </Select>
                )}
              </Field>
            ) : (
              <div className="grid gap-3 rounded-control border border-border p-3 sm:grid-cols-2">
                <Field label={t("rf.classNewName")} error={tried && !ncName.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={ncName} onChange={(e) => setNcName(e.target.value)} maxLength={120} />}</Field>
                <Field label={t("rf.classNewTier")}>
                  {(p) => (
                    <Select {...p} value={ncTier} onChange={(e) => setNcTier(e.target.value as typeof ncTier)}>
                      {(["public", "internal", "confidential", "restricted"] as const).map((x) => <option key={x} value={x}>{t(`tier.${x}`)}</option>)}
                    </Select>
                  )}
                </Field>
                <Field label={t("rf.classNewDescription")} className="sm:col-span-2" optional>{(p) => <Input {...p} value={ncDesc} onChange={(e) => setNcDesc(e.target.value)} maxLength={500} />}</Field>
              </div>
            )}
            {kind === "term" || kind === "exact" ? <Checkbox label={t("rf.classNew")} checked={newClass} onChange={(e) => setNewClass(e.target.checked)} /> : null}
          </div>
        )}
        {kind === "term" ? (
          <>
            <Field label={t("rf.term.terms")} hint={t("rf.term.termsHint")} error={tried && !lines(terms).length ? t("rf.needTerms") : undefined}>{(p) => <Textarea {...p} className="font-mono" rows={3} value={terms} onChange={(e) => setTerms(e.target.value)} spellCheck={false} />}</Field>
            <Checkbox label={t("rf.term.case")} checked={caseS} onChange={(e) => setCaseS(e.target.checked)} />
            <Field label={t("rf.term.positive")} hint={t("rf.term.positiveHint")} optional>{(p) => <Textarea {...p} rows={3} value={pos} onChange={(e) => setPos(e.target.value)} />}</Field>
            <Field label={t("rf.term.negative")} hint={t("rf.term.negativeHint")} optional>{(p) => <Textarea {...p} rows={3} value={neg} onChange={(e) => setNeg(e.target.value)} />}</Field>
            <p className="text-data"><Link to="/classification/bench" className="text-primary underline underline-offset-2">{t("rf.term.try")}</Link></p>
          </>
        ) : null}
        {kind === "exact" ? <Field label={t("rf.exact.values")} hint={t("rf.exact.valuesHint")} error={tried && !lines(values).length ? t("rf.needValues") : undefined}>{(p) => <Textarea {...p} className="font-mono" rows={5} value={values} onChange={(e) => setValues(e.target.value)} spellCheck={false} autoComplete="off" />}</Field> : null}
        {kind === "suppress" || kind === "reclassify" ? (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("rf.field.field")} hint={t("rf.field.fieldHint")} error={tried && !field.trim() && !container.trim() ? t("rf.field.needOne") : undefined}>{(p) => <Input {...p} className="ui-input font-mono" value={field} onChange={(e) => setField(e.target.value)} />}</Field>
            <Field label={t("rf.field.container")} hint={t("rf.field.containerHint")} optional>{(p) => <Input {...p} className="ui-input font-mono" value={container} onChange={(e) => setContainer(e.target.value)} />}</Field>
            {kind === "reclassify" ? (
              <Field label={t("rf.field.toClass")} error={tried && !toClass ? t("rf.needClass") : undefined}>
                {(p) => (
                  <Select {...p} value={toClass} onChange={(e) => setToClass(e.target.value)}>
                    <option value="" />
                    {clsOptions.filter((c) => c.id !== cls).map((c) => <option key={c.id} value={c.id}>{c.name} ({c.id})</option>)}
                  </Select>
                )}
              </Field>
            ) : null}
          </div>
        ) : null}
        {kind === "tier" ? (
          <Field label={t("rf.tier.tier")}>
            {(p) => (
              <Select {...p} value={tier ?? "confidential"} onChange={(e) => setTier(e.target.value as typeof tier)} className="max-w-xs">
                {(["public", "internal", "confidential", "restricted"] as const).map((x) => <option key={x} value={x}>{t(`tier.${x}`)}</option>)}
              </Select>
            )}
          </Field>
        ) : null}
        <InlineError error={create.error} />
      </form>
    </Dialog>
  );
}

function Bench() {
  const [terms, setTerms] = useState("");
  const [samples, setSamples] = useState("");
  const [pos, setPos] = useState("");
  const [neg, setNeg] = useState("");
  const [tried, setTried] = useState(false);
  const run = useWrite<void, Schemas["TestResult"]>(
    () => api.post<Schemas["TestResult"]>("/api/v1/classifier-rules/test", { term: { terms: lines(terms), bias: 0 }, samples: lines(samples), positive_examples: lines(pos), negative_examples: lines(neg) }, { idempotent: false }),
    [],
  );
  const res = run.data;
  const lineSamples = lines(samples);
  return (
    <div className="grid gap-5">
      <p className="max-w-3xl text-body text-muted-foreground">{t("bench.intro")}</p>
      <Card>
        <CardBody>
          <form
            className="grid gap-4 md:grid-cols-2"
            onSubmit={(e) => {
              e.preventDefault();
              setTried(true);
              if (lines(terms).length && lineSamples.length) run.mutate();
            }}
          >
            <Field label={t("bench.terms")} hint={t("bench.termsHint")} error={tried && !lines(terms).length ? t("bench.needTerms") : undefined}>{(p) => <Textarea {...p} className="font-mono" rows={3} value={terms} onChange={(e) => setTerms(e.target.value)} spellCheck={false} />}</Field>
            <Field label={t("bench.samples")} hint={t("bench.samplesHint")} error={tried && !lineSamples.length ? t("bench.noSamples") : undefined}>{(p) => <Textarea {...p} rows={3} value={samples} onChange={(e) => setSamples(e.target.value)} />}</Field>
            <Field label={t("bench.positive")} hint={t("bench.exampleHint")} optional>{(p) => <Textarea {...p} rows={3} value={pos} onChange={(e) => setPos(e.target.value)} />}</Field>
            <Field label={t("bench.negative")} hint={t("bench.exampleHint")} optional>{(p) => <Textarea {...p} rows={3} value={neg} onChange={(e) => setNeg(e.target.value)} />}</Field>
            <div className="md:col-span-2">
              <Button type="submit" variant="primary" loading={run.isPending}>{t("bench.run")}</Button>
            </div>
            <div className="md:col-span-2"><InlineError error={run.error} /></div>
          </form>
        </CardBody>
      </Card>
      {res ? (
        <Card>
          <CardHeader title={t("bench.results")} description={t("bench.threshold", { n: Math.round(res.threshold * 100) })} />
          <CardBody className="grid gap-4" aria-live="polite">
            {res.separation ? <Banner tone="info" title={t("bench.separation")}><p>{res.separation}</p></Banner> : null}
            <div>
              <h3 className="text-data font-semibold">{t("bench.context")}</h3>
              {res.context.length ? <ul className="mt-1 flex flex-wrap gap-2">{res.context.map((c) => <li key={c.word}><Badge tone={c.weight >= 0 ? "good" : "caution"}>{c.word} {c.weight > 0 ? "+" : ""}{c.weight.toFixed(1)}</Badge></li>)}</ul> : <p className="text-data text-muted-foreground">{t("bench.context.none")}</p>}
            </div>
            <ul className="grid gap-3">
              {res.samples.map((s, i) => (
                <li key={i} className="rounded-control border border-border p-3">
                  <p className="text-body">{lineSamples[i]}</p>
                  <p className="mt-1 flex flex-wrap items-center gap-2 text-data">
                    <Badge tone={s.reported ? "bad" : "neutral"}>{s.reported ? t("bench.result.reported") : t("bench.result.notReported")}</Badge>
                    {t("bench.result.confidence", { n: Math.round(s.confidence * 100) })}
                  </p>
                  {s.signals.length ? <p className="mt-1 text-caption text-muted-foreground">{t("bench.signalsFor")}: {s.signals.map((x) => x.detail).join("; ")}</p> : null}
                  {s.contrary.length ? <p className="text-caption text-muted-foreground">{t("bench.signalsAgainst")}: {s.contrary.map((x) => x.detail).join("; ")}</p> : null}
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}
