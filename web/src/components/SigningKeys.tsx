import { useEffect, useState } from "react";
import { useSession } from "@/auth/session";
import { CopyButton, DataTable, Time, type Column } from "@/components/data";
import { Banner, EmptyState, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Mono, ScrollRegion } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { keyFile, keyLine } from "@/lib/evidence";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

/** The first 16 hex digits of the SHA-256 of the key line, which two people can read to each other over the telephone. */
export async function fingerprint(line: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(line));
  return [...new Uint8Array(d)].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("").replace(/(.{4})/g, "$1 ").trim();
}

function Print({ line }: { line: string }) {
  const [p, setP] = useState("");
  useEffect(() => {
    let alive = true;
    void fingerprint(line).then((x) => alive && setP(x));
    return () => {
      alive = false;
    };
  }, [line]);
  return <Mono>{p}</Mono>;
}

const purposes = ["evidence-manifest", "audit-checkpoint", "policy-bundle", "task-grant"] as const;
type Purpose = (typeof purposes)[number];
const known = (p: string): p is Purpose => (purposes as readonly string[]).includes(p);
const purposeWord = (p: string) => (known(p) ? t(`ev.k.purpose.${p}`) : p);

function After({ purpose }: { purpose: string }) {
  if (!known(purpose)) return null;
  return (
    <dl className="grid gap-2 text-data">
      <div><dt className="font-semibold">{t("ev.k.auto")}</dt><dd>{t(`ev.k.after.${purpose}.auto`)}</dd></div>
      <div><dt className="font-semibold">{t("ev.k.you")}</dt><dd>{t(`ev.k.after.${purpose}.you`)}</dd></div>
    </dl>
  );
}

function Replace({ purpose, onClose, onDone }: { purpose: string; onClose: () => void; onDone: () => void }) {
  const [hours, setHours] = useState("24");
  const [reason, setReason] = useState("");
  const minimum = purpose === "policy-bundle" || purpose === "task-grant" ? 1 : 0;
  const validHours = hours !== "" && Number.isInteger(Number(hours)) && Number(hours) >= minimum && Number(hours) <= 720;
  return (
    <FormDialog wide title={t("ev.k.replace.title", { purpose: purposeWord(purpose) })} submitLabel={t("ev.k.replace")} onClose={onClose} disabled={reason.trim().length < 3 || !validHours} onSubmit={async () => {
      await api.post("/api/v1/audit/keys/rotate", { purpose, starts_in_hours: Number(hours), reason: reason.trim() });
      onDone();
    }}>
      <p className="text-body">{t("ev.k.replace.body")}</p>
      <After purpose={purpose} />
      <Field label={t("ev.k.replace.starts")} hint={t("ev.k.replace.range", { minimum })} className="max-w-xs">{(p) => <Input {...p} type="number" min={minimum} max={720} value={hours} onChange={(e) => setHours(e.target.value)} />}</Field>
      <Field label={t("ev.k.reason")}>{(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}</Field>
    </FormDialog>
  );
}

function Revoke({ k, onClose, onDone }: { k: Schemas["PublicKey"]; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  return (
    <FormDialog wide title={t("ev.k.revoke.title")} submitLabel={t("ev.k.revoke")} destructive onClose={onClose} disabled={reason.trim().length < 3} onSubmit={async () => {
      await api.post(`/api/v1/audit/keys/${k.id}/revoke`, { reason: reason.trim() });
      onDone();
    }}>
      <p className="text-body">{purposeWord(k.purpose)} <Mono>{k.id}</Mono></p>
      <p className="text-body">{t(k.state === "active" ? "ev.k.revoke.body" : "ev.k.revoke.inactive")}</p>
      <After purpose={k.purpose} />
      <Field label={t("ev.k.reason")}>{(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}</Field>
    </FormDialog>
  );
}

/** The public keys that an auditor needs, with a fingerprint to compare over another path. The one place for the evidence area and Settings. */
export function SigningKeys() {
  const { can } = useSession();
  const [replacing, setReplacing] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Schemas["PublicKey"] | null>(null);
  const toast = useToast();
  const q = useGet<Page<Schemas["PublicKey"]>>(can("audit.read") ? "/api/v1/audit/keys" : null);
  if (!can("audit.read")) return <div className="grid gap-3"><p className="max-w-3xl text-body text-muted-foreground">{t("ev.k.intro")}</p><Banner tone="caution">{t("ev.k.needs")}</Banner><NeedsRole permission="audit.read" /></div>;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const keys = q.data.items;
  const cols: Column<Schemas["PublicKey"]>[] = [
    { key: "purpose", header: t("ev.k.purpose"), sticky: true, cell: (k) => purposeWord(k.purpose) },
    { key: "print", header: t("ev.k.print"), cell: (k) => <Print line={keyLine(k)} /> },
    { key: "key", header: t("ev.k.key"), hideBelow: "lg", cell: (k) => <Mono className="break-all">{keyLine(k)}</Mono> },
    { key: "created", header: t("ev.k.created"), hideBelow: "md", cell: (k) => <Time value={k.created_at} /> },
    { key: "state", header: t("ev.k.state"), cell: (k) => (k.state === "revoked" ? <Badge tone="bad">{t("ev.k.revoked")}</Badge> : k.state === "retired" ? <Badge>{t("ev.k.retired")}</Badge> : k.state === "next" ? <Badge tone="info">{t("ev.k.next", { when: formatTime(k.starts_at) })}</Badge> : <Badge tone="good" className="whitespace-nowrap">{t("ev.k.active")}</Badge>) },
    { key: "act", header: <span className="sr-only">{t("ev.k.revoke")}</span>, cell: (k) => (can("settings.manage") && k.state !== "revoked" ? <span className="flex flex-wrap gap-2">{k.state === "active" ? <Button size="sm" aria-label={`${t("ev.k.replace")}: ${purposeWord(k.purpose)}`} disabled={keys.some((n) => n.purpose === k.purpose && n.state === "next")} onClick={() => setReplacing(k.purpose)}>{t("ev.k.replace")}</Button> : null}<Button size="sm" variant="destructive-outline" aria-label={`${t("ev.k.revoke")}: ${purposeWord(k.purpose)} ${k.id}`} onClick={() => setRevoking(k)}>{t("ev.k.revoke")}</Button></span> : null) },
  ];
  const file = keyFile(keys);
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ev.k.intro")}</p>
      <Banner tone="info">{t("ev.k.compare")}</Banner>
      <p className="max-w-3xl text-data text-muted-foreground">{t("ev.k.firstUse")}</p>
      <Card>
        <DataTable rows={keys} columns={cols} rowKey={(k) => k.id} caption={t("ev.k.table")} empty={<EmptyState title={t("ev.k.empty")}>{t("ev.k.emptyBody")}</EmptyState>} />
      </Card>
      <Banner tone="info">{t("ev.k.keepAll")}</Banner>
      {replacing ? <Replace purpose={replacing} onClose={() => setReplacing(null)} onDone={() => { setReplacing(null); toast(t("ev.k.replace.done")); void q.refetch(); }} /> : null}
      {revoking ? <Revoke k={revoking} onClose={() => setRevoking(null)} onDone={() => { setRevoking(null); toast(t("ev.k.revoke.done")); void q.refetch(); }} /> : null}
      {!can("settings.manage") ? <div className="text-data text-muted-foreground">{t("ev.k.needsManage")} <NeedsRole permission="settings.manage" /></div> : null}
      {keys.length ? (
        <Card>
          <CardHeader title={t("ev.k.file")} description={t("ev.k.fileHelp")} />
          <CardBody className="grid gap-3">
            <ScrollRegion as="pre" label={t("ev.k.file")} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data whitespace-pre-wrap break-all">{file}</ScrollRegion>
            <div><CopyButton value={file} label={t("ev.k.copy")} /></div>
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}

