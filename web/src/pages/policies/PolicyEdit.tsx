import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Banner, Denied, ErrorState, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { PolicyEditor, useEditorState, useFacts, useLiveCheck } from "@/components/policy/PolicyEditor";
import { useToast } from "@/components/toast";
import { Button, Card, CardBody, Field, Input } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";
import { ErrorWithFields } from "@/pages/sources/SourceWizard";

export function PolicyEdit() {
  const { id = "" } = useParams();
  const { can } = useSession();
  const revs = useGet<Page<Schemas["PolicyRevision"]>>(can("policies.author") ? `/api/v1/policies/${id}/revisions` : null);
  if (!can("policies.author")) return <Denied permission="policies.author" />;
  if (revs.isPending) return <PageSkeleton />;
  if (revs.error) return <ErrorState error={revs.error} onRetry={() => revs.refetch()} />;
  const latest = [...revs.data.items].sort((a, b) => b.revision - a.revision)[0];
  return <Edit id={id} latest={latest} reload={() => revs.refetch()} />;
}

function Edit({ id, latest, reload }: { id: string; latest: Schemas["PolicyRevision"]; reload: () => void }) {
  const editor = useEditorState(latest.source);
  const facts = useFacts();
  const check = useLiveCheck(editor.text);
  const nav = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const [base, setBase] = useState(latest.revision);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [conflict, setConflict] = useState(false);
  useEffect(() => setBase((b) => Math.min(b, latest.revision) || latest.revision), [latest.revision]);
  const invalid = (check.result?.errors.length ?? 0) > 0 || (check.result?.findings.some((f) => f.severity === "error") ?? false) || !!editor.textError;
  const save = async () => {
    setBusy(true);
    setError(null);
    setConflict(false);
    try {
      const out = await api.post<Schemas["PolicyRevision"]>(`/api/v1/policies/${id}/revisions`, { source: editor.text, note: note.trim(), based_on: base });
      void qc.invalidateQueries({ queryKey: ["/api/v1/policies"] });
      void qc.invalidateQueries({ queryKey: [`/api/v1/policies/${id}/revisions`] });
      toast(t("pedit.saved", { n: out.revision }));
      nav(`/policies/${id}/revisions/${out.revision}`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setConflict(true);
      else setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid gap-5">
      <PageHeader title={t("pedit.title", { name: latest.title || id })} intro={t("pedit.intro", { n: latest.revision })} crumbs={[{ to: "/policies", label: t("nav.policies") }, { to: `/policies/${id}`, label: latest.title || id }]} />
      <Card>
        <CardBody>
          <Field label={t("pedit.note")}>{(p) => <Input {...p} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
        </CardBody>
      </Card>
      <PolicyEditor editor={editor} facts={facts} check={check} />
      {conflict ? (
        <Banner
          tone="caution"
          title={t("state.conflict")}
          actions={
            <Button
              onClick={async () => {
                const fresh = await api.get<Page<Schemas["PolicyRevision"]>>(`/api/v1/policies/${id}/revisions`);
                const top = Math.max(...fresh.items.map((r) => r.revision));
                setBase(top);
                setConflict(false);
                reload();
              }}
            >
              {t("pedit.conflictLoad")}
            </Button>
          }
        >
          <p>{t("pedit.conflict")}</p>
        </Banner>
      ) : null}
      {error ? <ErrorWithFields error={error} /> : null}
      <div className="flex justify-end">
        <Button variant="primary" onClick={save} loading={busy} disabled={invalid || conflict}>
          {t("pedit.save")}
        </Button>
      </div>
    </div>
  );
}
