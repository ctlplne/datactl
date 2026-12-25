import { useQuery } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { Banner } from "@/components/feedback";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, ScrollRegion, Select, Textarea, cn } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { DocError, emptyDoc, newRule, parseDoc, stringifyDoc, type PolicyDoc, type Rule } from "@/lib/policyDoc";
import { t } from "@/i18n";
import type { FactIndex } from "./CondEditor";
import { RuleEditor } from "./RuleEditor";

export interface EditorState {
  text: string;
  doc: PolicyDoc | null;
  textError: string;
}

/** Holds the policy as text, the one thing that is saved, and as a document the builder edits. */
export function useEditorState(initialText: string) {
  const [state, setState] = useState<EditorState>(() => {
    try {
      const doc = parseDoc(initialText);
      return { text: stringifyDoc(doc), doc, textError: "" };
    } catch (e) {
      return { text: initialText, doc: null, textError: e instanceof DocError ? e.message : "" };
    }
  });
  const setDoc = (doc: PolicyDoc) => setState({ text: stringifyDoc(doc), doc, textError: "" });
  const setText = (text: string) => {
    try {
      setState({ text, doc: parseDoc(text), textError: "" });
    } catch (e) {
      setState((s) => ({ text, doc: s.doc, textError: e instanceof DocError ? e.message : "" }));
    }
  };
  return { ...state, setDoc, setText };
}

export function useFacts(): FactIndex & { loading: boolean } {
  const facts = useQuery({ queryKey: ["policy-facts"], queryFn: () => api.get<Page<Schemas["PolicyFact"]>>("/api/v1/policy-facts"), staleTime: 30 * 60_000 });
  const classes = useQuery({ queryKey: ["classes"], queryFn: () => api.get<Page<Schemas["Class"]>>("/api/v1/classes"), staleTime: 10 * 60_000 });
  return useMemo(() => {
    const list = facts.data?.items ?? [];
    return { list, byName: new Map(list.map((f) => [f.name, f])), classIds: (classes.data?.items ?? []).map((c) => c.id), setNames: { destinations: [], classes: [], groups: [] }, loading: facts.isPending };
  }, [facts.data, classes.data, facts.isPending]);
}

/** Live analysis by the server. It never stores the text. */
export function useLiveCheck(text: string) {
  const deferred = useDeferredValue(text);
  const [debounced, setDebounced] = useState(deferred);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(deferred), 400);
    return () => clearTimeout(id);
  }, [deferred]);
  const q = useQuery({
    queryKey: ["policy-check", debounced],
    queryFn: () => api.post<Schemas["PolicyCheck"]>("/api/v1/policy-check", { source: debounced }, { idempotent: false }),
    enabled: debounced.trim().length > 0,
    staleTime: 60_000,
    retry: false,
    placeholderData: (prev) => prev,
  });
  return { result: q.data, error: q.error, pending: q.isFetching || debounced !== text };
}

export function CheckPanel({ result, error, pending }: ReturnType<typeof useLiveCheck>) {
  const errors = result?.errors ?? [];
  const findings = result?.findings ?? [];
  const bad = findings.filter((f) => f.severity === "error");
  const rest = findings.filter((f) => f.severity !== "error");
  const total = errors.length + bad.length;
  return (
    <Card>
      <CardHeader level={3} title={t("check.live")} actions={pending ? <span className="text-caption text-muted-foreground" role="status">{t("check.live.running")}</span> : null} />
      <CardBody className="grid gap-3">
        {error ? <p className="text-data text-destructive">{t("check.live.offline", { message: error instanceof ApiError ? error.detail : String(error) })}</p> : null}
        {result ? (
          total === 0 ? (
            <Banner tone="good">{t("check.live.valid")}</Banner>
          ) : (
            <Banner tone="bad" title={t("check.live.invalid", { n: total })} />
          )
        ) : null}
        {errors.length || bad.length ? (
          <div>
            <h4 className="text-data font-semibold">{t("check.live.problems")}</h4>
            <ul className="mt-1 grid gap-1 text-data">
              {errors.map((e, i) => (
                <li key={`p${i}`} className="text-destructive">
                  {e.Line ? <span className="mr-1 font-mono text-caption">{t("check.live.line", { n: e.Line })}</span> : null}
                  {e.Msg}
                </li>
              ))}
              {bad.map((f, i) => (
                <li key={`b${i}`} className="text-destructive">
                  {f.line ? <span className="mr-1 font-mono text-caption">{t("check.live.line", { n: f.line })}</span> : null}
                  {f.message}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {rest.length ? (
          <div>
            <h4 className="text-data font-semibold">{t("check.live.findings")}</h4>
            <ul className="mt-1 grid gap-1.5 text-data">
              {rest.map((f, i) => (
                <li key={i} className="flex gap-2">
                  <Badge tone={f.severity === "warning" ? "caution" : "neutral"}>{t(`check.severity.${f.severity as "warning"}`)}</Badge>
                  <span>
                    {f.message}
                    {f.rule_ids?.length ? <span className="ml-1 font-mono text-caption text-muted-foreground">({f.rule_ids.join(", ")})</span> : null}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {result?.digest ? (
          <p className="text-caption text-muted-foreground">
            {t("check.live.digest")}: <span className="font-mono break-all">{result.digest}</span>
          </p>
        ) : null}
      </CardBody>
    </Card>
  );
}

function SetsEditor({ doc, onChange }: { doc: PolicyDoc; onChange: (d: PolicyDoc) => void }) {
  const kinds = ["destinations", "classes", "groups"] as const;
  const sets = doc.sets ?? {};
  const update = (kind: (typeof kinds)[number], m: Record<string, string[]>) => onChange({ ...doc, sets: { ...sets, [kind]: m } });
  return (
    <div className="grid gap-4">
      <p className="text-data text-muted-foreground">{t("editor.sets.help")}</p>
      {kinds.map((k) => {
        const entries = Object.entries(sets[k] ?? {});
        return (
          <fieldset key={k} className="grid gap-2">
            <legend className="text-data font-semibold">{t(`editor.sets.${k}`)}</legend>
            {entries.map(([name, values], i) => (
              <div key={i} className="grid gap-2 rounded-control border border-border p-3 sm:grid-cols-[minmax(0,12rem)_1fr_auto]">
                <Field label={t("editor.sets.name")}>
                  {(p) => (
                    <Input
                      {...p}
                      className="ui-input font-mono"
                      value={name}
                      onChange={(e) => update(k, Object.fromEntries(entries.map(([n, v], j) => [j === i ? e.target.value : n, v])))}
                    />
                  )}
                </Field>
                <Field label={t("editor.sets.values")}>
                  {(p) => <Textarea {...p} className="font-mono" rows={2} value={values.join("\n")} onChange={(e) => update(k, Object.fromEntries(entries.map(([n, v], j) => [n, j === i ? e.target.value.split("\n").map((x) => x.trim()).filter(Boolean) : v])))} spellCheck={false} />}
                </Field>
                <div className="sm:pt-7">
                  <Button size="sm" variant="ghost" aria-label={t("editor.sets.remove", { name })} onClick={() => update(k, Object.fromEntries(entries.filter((_, j) => j !== i)))}>
                    <Trash2 className="size-4" aria-hidden />
                  </Button>
                </div>
              </div>
            ))}
            <div>
              <Button size="sm" onClick={() => update(k, { ...(sets[k] ?? {}), [`list_${entries.length + 1}`]: [] })}>
                <Plus className="size-4" aria-hidden />
                {t("editor.sets.add")}
              </Button>
            </div>
          </fieldset>
        );
      })}
    </div>
  );
}

export function PolicyEditor({ editor, facts, check }: { editor: ReturnType<typeof useEditorState>; facts: FactIndex; check: ReturnType<typeof useLiveCheck> }) {
  const [view, setView] = useState<"builder" | "text">("builder");
  const doc = editor.doc ?? emptyDoc();
  const sentences = useMemo(() => new Map((check.result?.rules ?? []).map((r) => [r.id, r.sentence])), [check.result]);
  const setRule = (i: number, r: Rule) => editor.setDoc({ ...doc, rules: doc.rules.map((x, j) => (j === i ? r : x)) });
  const move = (i: number, dir: -1 | 1) => {
    const rules = [...doc.rules];
    [rules[i], rules[i + dir]] = [rules[i + dir], rules[i]];
    editor.setDoc({ ...doc, rules });
  };
  const failMode = (v?: string) => v ?? "";
  return (
    <div className="grid gap-4">
      <div role="group" aria-label={t("editor.view")} className="flex gap-1 border-b border-border">
        {(["builder", "text"] as const).map((v) => (
          <button
            key={v}
            type="button"
            aria-pressed={view === v}
            onClick={() => setView(v)}
            className={cn("-mb-px h-10 border-b-2 px-3 text-body font-medium", view === v ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground")}
          >
            {t(`editor.view.${v}`)}
          </button>
        ))}
      </div>
      {editor.textError ? <Banner tone="caution">{t("editor.textError", { message: editor.textError })}</Banner> : null}
      {view === "text" ? (
        <Card>
          <CardHeader level={3} title={t("editor.text")} description={t("editor.textHelp")} />
          <CardBody>
            <Field label={t("editor.equivalent")}>
              {(p) => <Textarea {...p} className="font-mono text-data" rows={28} spellCheck={false} value={editor.text} onChange={(e) => editor.setText(e.target.value)} />}
            </Field>
          </CardBody>
        </Card>
      ) : (
        <div className="grid items-start gap-5 2xl:grid-cols-[minmax(0,1fr)_minmax(0,28rem)]">
          <div className="grid min-w-0 gap-5">
            {!editor.doc ? (
              <Banner tone="caution">{t("editor.textError", { message: editor.textError })}</Banner>
            ) : (
              <>
                <Card>
                  <CardHeader level={3} title={t("editor.settings")} />
                  <CardBody className="grid gap-4 md:grid-cols-2">
                    <Field label={t("editor.field.title")}>{(p) => <Input {...p} value={doc.title ?? ""} onChange={(e) => editor.setDoc({ ...doc, title: e.target.value })} />}</Field>
                    <Field label={t("editor.field.id")} hint={t("editor.field.idHint")}>{(p) => <Input {...p} className="ui-input font-mono" value={doc.id} onChange={(e) => editor.setDoc({ ...doc, id: e.target.value })} />}</Field>
                    <Field label={t("editor.field.mode")}>
                      {(p) => (
                        <Select {...p} value={doc.mode ?? ""} onChange={(e) => editor.setDoc({ ...doc, mode: e.target.value || undefined })}>
                          <option value="">{t("editor.field.modeNone")}</option>
                          {(["enforce", "coach", "observe"] as const).map((m) => (
                            <option key={m} value={m}>
                              {t(`mode.${m}`)}
                            </option>
                          ))}
                        </Select>
                      )}
                    </Field>
                    <Field label={t("editor.field.ttl")} hint={t("editor.field.ttlHint")}>{(p) => <Input {...p} value={doc.decision_ttl ?? ""} onChange={(e) => editor.setDoc({ ...doc, decision_ttl: e.target.value })} />}</Field>
                    <Field label={t("editor.field.timezone")}>{(p) => <Input {...p} value={doc.timezone ?? ""} onChange={(e) => editor.setDoc({ ...doc, timezone: e.target.value })} />}</Field>
                    <Field label={t("editor.field.maxAge")} hint={t("editor.field.maxAgeHint")}>
                      {(p) => <Input {...p} value={doc.bundle?.max_age ?? ""} onChange={(e) => editor.setDoc({ ...doc, bundle: { ...doc.bundle, max_age: e.target.value } })} />}
                    </Field>
                    {(["on_stale", "on_expired"] as const).map((k) => (
                      <Field key={k} label={t(k === "on_stale" ? "editor.field.onStale" : "editor.field.onExpired")}>
                        {(p) => (
                          <Select {...p} value={failMode(doc.bundle?.[k])} onChange={(e) => editor.setDoc({ ...doc, bundle: { ...doc.bundle, [k]: e.target.value } })}>
                            <option value="">{t("editor.failMode.none")}</option>
                            <option value="deny_all">{t("editor.failMode.deny_all")}</option>
                            <option value="public_only">{t("editor.failMode.public_only")}</option>
                          </Select>
                        )}
                      </Field>
                    ))}
                  </CardBody>
                </Card>
                <Card>
                  <CardHeader level={3} title={t("editor.sets")} />
                  <CardBody>
                    <SetsEditor doc={doc} onChange={editor.setDoc} />
                  </CardBody>
                </Card>
                <section aria-labelledby="rules-h" className="grid gap-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 id="rules-h" className="text-title font-semibold">
                      {t("editor.rules")} <span className="text-data font-normal text-muted-foreground">({doc.rules.length})</span>
                    </h3>
                    <Button onClick={() => editor.setDoc({ ...doc, rules: [...doc.rules, newRule(doc.rules)] })}>
                      <Plus className="size-4" aria-hidden />
                      {t("editor.rules.add")}
                    </Button>
                  </div>
                  {doc.rules.length === 0 ? <Banner tone="info">{t("editor.rules.empty")}</Banner> : null}
                  <ol className="grid gap-3">
                    {doc.rules.map((r, i) => (
                      <RuleEditor
                        key={i}
                        rule={r}
                        index={i}
                        count={doc.rules.length}
                        sentence={sentences.get(r.id)}
                        facts={{ ...facts, setNames: { destinations: Object.keys(doc.sets?.destinations ?? {}), classes: Object.keys(doc.sets?.classes ?? {}), groups: Object.keys(doc.sets?.groups ?? {}) } }}
                        onChange={(n) => setRule(i, n)}
                        onRemove={() => editor.setDoc({ ...doc, rules: doc.rules.filter((_, j) => j !== i) })}
                        onMove={(d) => move(i, d)}
                        defaultOpen={doc.rules.length === 1}
                      />
                    ))}
                  </ol>
                </section>
              </>
            )}
          </div>
          <div className="grid min-w-0 gap-5 2xl:sticky 2xl:top-20">
            <CheckPanel {...check} />
            <Card>
              <CardHeader level={3} title={t("editor.equivalent")} description={t("editor.equivalentHelp")} />
              <CardBody>
                <ScrollRegion as="pre" label={t("editor.equivalent")} className="max-h-[32rem] overflow-auto rounded-control border border-border bg-muted p-3 font-mono text-caption whitespace-pre">{editor.text}</ScrollRegion>
              </CardBody>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
