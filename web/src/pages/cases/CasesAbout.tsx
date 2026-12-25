import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Banner, ErrorState } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Button, Card, CardBody, CardHeader, Field, Select, Skeleton } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { type Case } from "@/lib/cases";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";
import { CaseStateBadge, SeverityBadge } from "./parts";
import { useSession } from "@/auth/session";

/** The cases that are about a thing (an object) or linked to it (a change). */
export function CasesAbout({ refId, kind }: { refId: string; kind: "object" | "change" }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const q = useGet<{ items: Case[] }>("/api/v1/cases", { link: refId, state: kind === "object" ? "unfinished" : "", limit: 20 });
  const [linking, setLinking] = useState(false);
  return (
    <Card>
      <CardHeader
        title={t("cs.cross.title")}
        description={t("cs.cross.intro")}
        actions={kind === "change" && (can("cases.work") || can("cases.read")) ? <Button size="sm" onClick={() => setLinking(true)}>{t("cs.cross.link")}</Button> : undefined}
      />
      <CardBody className="p-0">
        {q.isPending ? (
          <div className="p-5"><Skeleton className="h-10" /></div>
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} compact />
        ) : q.data.items.length ? (
          <ul>
            {q.data.items.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center gap-2 border-b border-border px-5 py-3 text-body last:border-0">
                <Link to={`/cases/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">{c.name} {c.title}</Link>
                <SeverityBadge severity={c.severity} />
                <CaseStateBadge state={c.state} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="p-5 text-data text-muted-foreground">{kind === "object" ? t("cs.cross.none2") : t("cs.cross.none")}</p>
        )}
      </CardBody>
      {linking ? <LinkToCase change={refId} onClose={() => setLinking(false)} onDone={() => { void qc.invalidateQueries({ queryKey: ["/api/v1/cases"] }); void q.refetch(); }} /> : null}
    </Card>
  );
}

function LinkToCase({ change, onClose, onDone }: { change: string; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const open = useGet<{ items: Schemas["Case"][] }>("/api/v1/cases", { state: "unfinished", limit: 100 });
  const [pick, setPick] = useState("");
  return (
    <FormDialog
      title={t("cs.cross.linkTitle")}
      submitLabel={t("cs.cross.link")}
      onClose={onClose}
      disabled={!pick}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${pick}/links`, { type: "change", ref: change, note: "" });
        toast(t("cs.cross.done"));
        onDone();
        onClose();
      }}
    >
      <p className="text-body">{t("cs.link.body")}</p>
      {open.data && !open.data.items.length ? <Banner tone="info">{t("cs.emptyFirstBody")}</Banner> : null}
      <Field label={t("cs.cross.pick")} hint={t("cs.cross.pickHint")}>
        {(p) => (
          <Select {...p} value={pick} onChange={(e) => setPick(e.target.value)}>
            <option value="" />
            {(open.data?.items ?? []).map((c) => <option key={c.id} value={c.id}>{c.name} {c.title}</option>)}
          </Select>
        )}
      </Field>
    </FormDialog>
  );
}
