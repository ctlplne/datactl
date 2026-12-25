import { useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { DataTable, Time, type Column } from "@/components/data";
import { Banner, EmptyState, ErrorState, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { problemWords } from "@/lib/cases";
import { emptyForm, needsAttention, problems, statusTone, statusWords, toRequest, type ChannelForm } from "@/lib/notify";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";
import { ChannelFields } from "./ChannelFields";

type Channel = Schemas["NotifyChannel"];

export function StatusBadge({ c }: { c: Pick<Channel, "status"> }) {
  return <Badge tone={statusTone(c.status)}>{statusWords(c.status)}</Badge>;
}

export function Channels() {
  const list = useGet<Channel[]>("/api/v1/notify/channels", undefined, { refetchInterval: 15_000 });
  const overview = useGet<Schemas["NotifyOverview"]>("/api/v1/notify/overview", undefined, { refetchInterval: 15_000 });
  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<{ name: string; value: string } | null>(null);
  if (list.isPending) return <PageSkeleton />;
  if (list.error && !list.data) return <ErrorState error={list.error} onRetry={() => list.refetch()} />;
  const rows = list.data ?? [];
  const cols: Column<Channel>[] = [
    {
      key: "name",
      header: t("nc.col.name"),
      sticky: true,
      cell: (c) => (
        <div className="min-w-40">
          <Link to={`/settings/notifications/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">{c.name}</Link>
          <p className="text-caption text-muted-foreground">{t(`nc.kind.${c.kind}`)}</p>
        </div>
      ),
    },
    { key: "scope", header: t("nc.col.scope"), hideBelow: "md", cell: (c) => t(`nc.scope.${c.scope}`) },
    {
      key: "status",
      header: t("nc.col.status"),
      cell: (c) => (
        <div>
          <StatusBadge c={c} />
          {c.last_error_code && needsAttention(c) ? <p className="mt-1 max-w-xs text-caption text-muted-foreground">{problemWords(c.last_error_code)}</p> : null}
        </div>
      ),
    },
    { key: "last", header: t("nc.col.last"), hideBelow: "sm", cell: (c) => <Time value={c.last_success_at} relativeToo /> },
    { key: "target", header: t("nc.col.target"), hideBelow: "lg", cell: (c) => <span className="font-mono text-data break-all">{c.target}</span> },
  ];
  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("nc.intro")}</p>
        <Button variant="primary" onClick={() => setCreating(true)}>
          <Plus className="size-4" aria-hidden />
          {t("nc.new")}
        </Button>
      </div>
      <Overview o={overview.data} />
      <Card>
        <DataTable rows={rows} columns={cols} rowKey={(c) => c.id} caption={t("nc.table")} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("nc.empty")} action={<Button variant="primary" onClick={() => setCreating(true)}>{t("nc.new")}</Button>}>{t("nc.emptyBody")}</EmptyState>} />
      </Card>
      {creating ? <CreateDialog onClose={() => setCreating(false)} onSecret={setSecret} /> : null}
      <OneTimeSecret open={!!secret} title={t("nc.secret.once.title")} body={t("nc.secret.once.body")} label={t("nc.secret.once.label", { name: secret?.name ?? "" })} value={secret?.value ?? ""} onDone={() => setSecret(null)} />
    </div>
  );
}

function Overview({ o }: { o?: Schemas["NotifyOverview"] }) {
  if (!o) return null;
  const bad = o.channels.filter((c) => c.status === "failing" || c.status === "degraded" || c.failed_last_hour > 0);
  const quiet = !bad.length && !o.problems.length && !o.uncovered.length;
  return (
    <Card>
      <CardHeader title={t("nc.ov.title")} />
      <CardBody className="grid gap-3">
        {quiet ? <p className="text-body">{t("nc.ov.none")}</p> : null}
        {o.problems.length && !bad.length ? (
          <Banner tone="bad" title={t("nc.ov.problems")}>
            <ul className="list-disc pl-5">{o.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          </Banner>
        ) : null}
        {bad.map((c) => (
          <Banner key={c.channel_id} tone={c.status === "failing" ? "bad" : "caution"} actions={<Link to={`/settings/notifications/${c.channel_id}`} className="text-data font-medium text-primary underline underline-offset-2">{t("action.open")}</Link>}>
            <p className="font-medium">{c.summary || c.name}</p>
            <p className="text-data text-muted-foreground">{[c.failed_last_hour ? t("nc.ov.failedHour", { n: c.failed_last_hour }) : "", c.retrying ? t("nc.ov.retrying", { n: c.retrying }) : "", c.waiting ? t("nc.ov.waiting", { n: c.waiting }) : ""].filter(Boolean).join(" · ")}</p>
          </Banner>
        ))}
        {o.uncovered.length ? (
          <Banner tone="caution" title={t("nc.ov.uncovered")}>
            <p>{t("nc.ov.uncoveredBody")}</p>
            <ul className="list-disc pl-5">{o.uncovered.map((u) => <li key={u.user_id}>{u.unverified_addresses ? t("nc.ov.uncoveredLine", { name: u.name, email: u.email, n: u.unverified_addresses }) : `${u.name} (${u.email})`}</li>)}</ul>
          </Banner>
        ) : null}
      </CardBody>
    </Card>
  );
}

function CreateDialog({ onClose, onSecret }: { onClose: () => void; onSecret: (s: { name: string; value: string }) => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [f, setF] = useState<ChannelForm>(emptyForm());
  const [tried, setTried] = useState(false);
  const errors = problems(f, true);
  const bad = Object.keys(errors).length > 0;
  return (
    <FormDialog
      wide
      dismissable={false}
      title={t("nc.form.createTitle")}
      submitLabel={t("nc.form.submit")}
      onClose={onClose}
      onSubmit={async () => {
        if (bad) {
          setTried(true);
          return;
        }
        const out = await api.post<Schemas["NotifyChannelCreated"]>("/api/v1/notify/channels", toRequest(f));
        await qc.invalidateQueries({ queryKey: ["/api/v1/notify/channels"] });
        await qc.invalidateQueries({ queryKey: ["/api/v1/notify/overview"] });
        toast(t("nc.form.done"));
        onClose();
        if (out.generated_secret) onSecret({ name: out.channel.name, value: out.generated_secret });
      }}
    >
      <ChannelFields f={f} set={(p) => setF({ ...f, ...p })} creating errors={errors} tried={tried} />
      <p className="text-caption text-muted-foreground">{t("nc.form.stepUp")}</p>
    </FormDialog>
  );
}
