import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Denied, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { PolicyEditor, useEditorState, useFacts, useLiveCheck } from "@/components/policy/PolicyEditor";
import { useToast } from "@/components/toast";
import { Button, Card, CardBody, Field, Input } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { emptyDoc, stringifyDoc } from "@/lib/policyDoc";
import { useGet } from "@/lib/query";
import { t, tn } from "@/i18n";

export function PolicyNew() {
  const { can } = useSession();
  const templates = useGet<Page<Schemas["TemplateInfo"]>>(can("policies.author") ? "/api/v1/policy-templates" : null);
  const [choice, setChoice] = useState<{ key: string; text: string; title: string } | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  if (!can("policies.author")) return <Denied permission="policies.author" />;
  if (choice) return <Create key={choice.key} initial={choice.text} title={choice.title} onBack={() => setChoice(null)} />;
  return (
    <div>
      <PageHeader title={t("pnew.title")} intro={t("pnew.intro")} crumbs={[{ to: "/policies", label: t("nav.policies") }]} />
      {templates.isPending ? <PageSkeleton /> : null}
      {templates.error ? <ErrorState error={templates.error} onRetry={() => templates.refetch()} /> : null}
      <h2 className="mb-3 text-title font-semibold">{t("pnew.templates")}</h2>
      <ul className="grid gap-4 md:grid-cols-2">
        {(templates.data?.items ?? []).map((tp) => (
          <li key={tp.name} className="flex flex-col rounded-panel border border-border bg-card p-5">
            <h3 className="text-title font-semibold">{tp.title}</h3>
            <p className="mt-1 text-data text-muted-foreground">{tn("pnew.rules", tp.rules.length)}</p>
            <button
              type="button"
              className="mt-2 w-fit text-data font-medium text-primary underline underline-offset-2"
              aria-expanded={open === tp.name}
              onClick={() => setOpen(open === tp.name ? null : tp.name)}
            >
              {open === tp.name ? t("pnew.hideRules") : t("pnew.showRules")}
            </button>
            {open === tp.name ? (
              <ul className="mt-3 grid gap-2">
                {tp.rules.map((r) => (
                  <li key={r.id} className="rounded-control bg-muted/60 p-2.5 text-data">
                    <span className="font-medium">{r.title}</span>
                    <span className="block text-muted-foreground">{r.sentence}</span>
                  </li>
                ))}
              </ul>
            ) : null}
            <div className="mt-auto pt-4">
              <Button variant="primary" onClick={() => setChoice({ key: tp.name, text: tp.source, title: tp.title })}>
                {t("pnew.use")}
              </Button>
            </div>
          </li>
        ))}
        <li className="flex flex-col rounded-panel border border-dashed border-border bg-card p-5">
          <h3 className="text-title font-semibold">{t("pnew.blank")}</h3>
          <p className="mt-1 text-data text-muted-foreground">{t("pnew.blankBody")}</p>
          <div className="mt-auto pt-4">
            <Button onClick={() => setChoice({ key: "blank", text: stringifyDoc(emptyDoc("my-policy", "")), title: "" })}>{t("pnew.blank")}</Button>
          </div>
        </li>
      </ul>
    </div>
  );
}

function Create({ initial, title, onBack }: { initial: string; title: string; onBack: () => void }) {
  const editor = useEditorState(initial);
  const facts = useFacts();
  const check = useLiveCheck(editor.text);
  const nav = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState(title);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const invalid = (check.result?.errors.length ?? 0) > 0 || (check.result?.findings.some((f) => f.severity === "error") ?? false) || !!editor.textError;
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const out = await api.post<Schemas["PolicyCreated"]>("/api/v1/policies", { name: name.trim(), note: note.trim(), source: editor.text });
      void qc.invalidateQueries({ queryKey: ["/api/v1/policies"] });
      toast(t("pnew.saved"));
      nav(`/policies/${out.policy.id}/revisions/${out.revision.revision}`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid gap-5">
      <PageHeader title={t("pnew.editorTitle")} crumbs={[{ to: "/policies", label: t("nav.policies") }]} actions={<Button onClick={onBack}>{t("pnew.back")}</Button>} />
      <Card>
        <CardBody className="grid gap-4 md:grid-cols-2">
          <Field label={t("pnew.name")} hint={t("pnew.nameHint")}>
            {(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}
          </Field>
          <Field label={t("pnew.note")} hint={t("pnew.noteHint")} optional>
            {(p) => <Input {...p} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}
          </Field>
        </CardBody>
      </Card>
      <PolicyEditor editor={editor} facts={facts} check={check} />
      <InlineError error={error} />
      <div className="flex justify-end">
        <Button variant="primary" onClick={save} loading={busy} disabled={!name.trim() || invalid}>
          {t("pnew.save")}
        </Button>
      </div>
    </div>
  );
}
