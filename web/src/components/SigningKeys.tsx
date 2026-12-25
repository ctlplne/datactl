import { useEffect, useState } from "react";
import { useSession } from "@/auth/session";
import { CopyButton, DataTable, Time, type Column } from "@/components/data";
import { Banner, EmptyState, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { Badge, Card, CardBody, CardHeader, Mono, ScrollRegion } from "@/components/ui";
import { type Page, type Schemas } from "@/lib/api";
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

/** The public keys that an auditor needs, with a fingerprint to compare over another path. The one place for the evidence area and Settings. */
export function SigningKeys() {
  const { can } = useSession();
  const q = useGet<Page<Schemas["PublicKey"]>>(can("audit.read") ? "/api/v1/audit/keys" : null);
  if (!can("audit.read")) return <div className="grid gap-3"><p className="max-w-3xl text-body text-muted-foreground">{t("ev.k.intro")}</p><Banner tone="caution">{t("ev.k.needs")}</Banner><NeedsRole permission="audit.read" /></div>;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const keys = q.data.items;
  const cols: Column<Schemas["PublicKey"]>[] = [
    { key: "purpose", header: t("ev.k.purpose"), sticky: true, cell: (k) => (k.purpose === "evidence-manifest" || k.purpose === "audit-checkpoint" || k.purpose === "policy-bundle" || k.purpose === "task-grant" ? t(`ev.k.purpose.${k.purpose}`) : k.purpose) },
    { key: "print", header: t("ev.k.print"), cell: (k) => <Print line={keyLine(k)} /> },
    { key: "key", header: t("ev.k.key"), hideBelow: "lg", cell: (k) => <Mono className="break-all">{keyLine(k)}</Mono> },
    { key: "created", header: t("ev.k.created"), hideBelow: "md", cell: (k) => <Time value={k.created_at} /> },
    { key: "state", header: t("ev.k.state"), cell: (k) => (k.revoked_at ? <Badge tone="bad">{t("ev.k.revoked")}</Badge> : k.retired_at ? <Badge>{t("ev.k.retired")}</Badge> : <Badge tone="good" className="whitespace-nowrap">{t("ev.k.active")}</Badge>) },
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

