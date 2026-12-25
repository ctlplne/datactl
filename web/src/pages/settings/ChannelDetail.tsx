import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { DataTable, DefinitionList, LoadMore, Time, type Column } from "@/components/data";
import { DeliveryBadge, DeliveryLegend } from "@/components/delivery";
import { ConfirmDialog } from "@/components/Dialog";
import { Banner, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { problemWords } from "@/lib/cases";
import { formOf, needsAttention, problems, toRequest, type ChannelForm } from "@/lib/notify";
import { useGet, useList } from "@/lib/query";
import { t, type MessageKey } from "@/i18n";
import { ChannelFields } from "./ChannelFields";
import { StatusBadge } from "./Channels";

type Channel = Schemas["NotifyChannel"];
type Delivery = Schemas["NotifyDelivery"];

export function ChannelDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const q = useGet<Channel>(`/api/v1/notify/channels/${id}`, undefined, { refetchInterval: 8000 });
  const deliveries = useList<Delivery>(`/api/v1/notify/channels/${id}/deliveries`, {}, { refetchInterval: 5000 });
  const [dlg, setDlg] = useState<null | "rename" | "retarget" | "rotate" | "delete">(null);
  const [secret, setSecret] = useState<{ title: string; body: string; value: string } | null>(null);
  const [testing, setTesting] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const c = q.data as Channel;
  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ["/api/v1/notify/channels"] });
    await qc.invalidateQueries({ queryKey: [`/api/v1/notify/channels/${id}`] });
    await qc.invalidateQueries({ queryKey: ["/api/v1/notify/overview"] });
    await deliveries.refetch();
  };
  const test = async () => {
    setTesting(true);
    setErr(null);
    try {
      await api.post(`/api/v1/notify/channels/${id}/test`);
      toast(t("nc.test.queued"));
      await refresh();
    } catch (e) {
      setErr(e);
    } finally {
      setTesting(false);
    }
  };
  const toggle = async () => {
    setErr(null);
    try {
      await api.patch(`/api/v1/notify/channels/${id}`, { enabled: !c.enabled });
      toast(t("nc.toggle.done"));
      await refresh();
    } catch (e) {
      setErr(e);
    }
  };
  const code = c.last_error_code;
  // What happened comes first, so that it stays in view when the table scrolls on a narrow screen.
  const unsorted: Column<Delivery>[] = [
    { key: "to", header: t("dv.col.to"), hideBelow: "sm", cell: (d) => (d.audience === "room" ? t("dv.toRoom") : t("dv.toPerson")) },
    {
      key: "about",
      header: t("dv.col.about"),
      hideBelow: "md",
      cell: (d) => (
        <span className="block max-w-xs">
          {d.subject}
          {d.purpose === "verification" ? <span className="block text-caption text-muted-foreground">{t("dv.purpose.verification")}</span> : null}
        </span>
      ),
    },
    {
      key: "state",
      header: t("dv.col.state"),
      sticky: true,
      cell: (d) => (
        <div className="max-w-xs">
          <DeliveryBadge state={d.state} />
          {d.confirmed_by ? <p className="mt-1 text-caption text-muted-foreground">{t(`dv.confirmedBy.${d.confirmed_by}`)}</p> : null}
          {d.error_code ? <p className="mt-1 text-caption text-muted-foreground">{problemWords(d.error_code)}</p> : d.error ? <p className="mt-1 text-caption text-muted-foreground">{d.error}</p> : null}
          {d.state === "queued" && d.next_attempt_at ? <p className="mt-1 text-caption text-muted-foreground">{t("dv.nextTry", { when: new Date(d.next_attempt_at).toLocaleTimeString() })}</p> : null}
          {d.recipients_refused ? <p className="mt-1 text-caption text-muted-foreground">{t("dv.refused", { n: d.recipients_refused, taken: d.recipients_taken ?? 0 })}</p> : null}
        </div>
      ),
    },
    { key: "when", header: t("dv.col.when"), cell: (d) => <Time value={d.created_at} /> },
    { key: "tries", header: t("dv.col.tries"), hideBelow: "lg", cell: (d) => t("dv.tries", { n: d.attempts, max: d.max_attempts }) },
  ];

  const cols = [...unsorted.filter((c) => c.key === "state"), ...unsorted.filter((c) => c.key !== "state")];  return (
    <div className="grid gap-5">
      <PageHeader
        title={c.name}
        intro={t(`nc.kindHelp.${c.kind}`)}
        crumbs={[{ to: "/settings/notifications", label: t("nc.back") }]}
        actions={
          <>
            <Badge>{t(`nc.kind.${c.kind}`)}</Badge>
            <StatusBadge c={c} />
          </>
        }
      />
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" loading={testing} onClick={() => void test()} disabled={!c.enabled}>{t("nc.act.test")}</Button>
        <Button onClick={() => void toggle()}>{c.enabled ? t("nc.act.disable") : t("nc.act.enable")}</Button>
        <Button onClick={() => setDlg("rename")}>{t("nc.act.rename")}</Button>
        <Button onClick={() => setDlg("retarget")}>{t("nc.act.retarget")}</Button>
        {c.kind === "webhook" ? <Button onClick={() => setDlg("rotate")}>{t("nc.act.rotate")}</Button> : null}
        <Button variant="destructive-outline" onClick={() => setDlg("delete")}>{t("nc.act.delete")}</Button>
      </div>
      <InlineError error={err} />
      <p className="max-w-3xl text-data text-muted-foreground">{t("nc.test.note")}</p>

      <Card>
        <CardHeader title={t("nc.detail.health")} description={t(`nc.status.help.${c.status}`)} />
        <CardBody className="grid gap-4">
          <DefinitionList
            items={[
              { term: t("nc.detail.statusSince"), detail: <Time value={c.last_success_at} relativeToo /> },
              { term: t("nc.detail.lastFailure"), detail: <Time value={c.last_failure_at} relativeToo /> },
              { term: t("nc.detail.failures"), detail: c.consecutive_failures },
              { term: t("nc.detail.settings"), detail: <span className="font-mono break-all">{c.target}</span> },
            ]}
          />
          {code && needsAttention(c) ? (
            <Banner tone="bad" title={t("nc.detail.why")}>
              <p>{problemWords(code)}</p>
              {t(`dl.fix.${code}` as MessageKey) !== `dl.fix.${code}` ? <p><span className="font-medium">{t("nc.detail.todo")}: </span>{t(`dl.fix.${code}` as MessageKey)}</p> : null}
              {t(`dl.err.${code}` as MessageKey) === `dl.err.${code}` ? <p>{t("nc.detail.whyUnknown", { code })}</p> : null}
            </Banner>
          ) : null}
          <div>
            <h3 className="text-data font-semibold">{t("nc.detail.secrets")}</h3>
            {c.secrets.length ? (
              <ul className="mt-1 grid gap-1 text-data">
                {c.secrets.map((s) => (
                  <li key={s.key}>
                    <span className="font-mono">{s.key}</span>: {s.set ? (s.reference ? t("nc.detail.secretRef", { ref: s.reference }) : t("nc.detail.secretSet")) : t("nc.detail.secretNotSet")}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-data text-muted-foreground">{t("nc.detail.noSecrets")}</p>
            )}
            {c.previous_secret_until && new Date(c.previous_secret_until) > new Date() ? <p className="mt-1 text-data text-caution">{t("nc.detail.secretPrev", { when: new Date(c.previous_secret_until).toLocaleString() })}</p> : null}
          </div>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("nc.detail.deliveries")} description={t("nc.detail.deliveriesIntro")} />
        <CardBody className="grid gap-3 p-0">
          <DataTable
            rows={deliveries.items}
            columns={cols}
            rowKey={(d) => d.id}
            caption={t("nc.detail.deliveriesTable")}
            loading={deliveries.isPending}
            error={deliveries.error}
            onRetry={() => deliveries.refetch()}
            empty={<p className="p-5 text-data text-muted-foreground">{t("nc.detail.deliveriesNone")}</p>}
            footer={deliveries.items.length ? <LoadMore count={deliveries.items.length} hasNext={deliveries.hasNextPage} loading={deliveries.isFetchingNextPage} onMore={() => deliveries.fetchNextPage()} /> : null}
          />
          <div className="px-5 pb-5">
            <DeliveryLegend />
          </div>
        </CardBody>
      </Card>

      {dlg === "rename" ? <RenameDialog c={c} onClose={() => setDlg(null)} onDone={async () => { setDlg(null); await refresh(); }} /> : null}
      {dlg === "retarget" ? <RetargetDialog c={c} onClose={() => setDlg(null)} onDone={async () => { setDlg(null); await refresh(); }} /> : null}
      {dlg === "rotate" ? <RotateDialog c={c} onClose={() => setDlg(null)} onSecret={(s) => setSecret(s)} onDone={async () => { setDlg(null); await refresh(); }} /> : null}
      {dlg === "delete" ? (
        <DeleteDialog c={c} onClose={() => setDlg(null)} onDone={async () => {
          toast(t("nc.delete.done"));
          await qc.invalidateQueries({ queryKey: ["/api/v1/notify/channels"] });
          nav("/settings/notifications", { replace: true });
        }} />
      ) : null}
      <OneTimeSecret open={!!secret} title={secret?.title ?? ""} body={secret?.body ?? ""} label={t("nc.secret.once.label", { name: c.name })} value={secret?.value ?? ""} onDone={() => setSecret(null)} />
    </div>
  );
}

function RenameDialog({ c, onClose, onDone }: { c: Channel; onClose: () => void; onDone: () => Promise<void> }) {
  const [name, setName] = useState(c.name);
  const toast = useToast();
  return (
    <FormDialog title={t("nc.rename.title")} submitLabel={t("nc.act.rename")} onClose={onClose} disabled={!name.trim()} onSubmit={async () => { await api.patch(`/api/v1/notify/channels/${c.id}`, { name: name.trim() }); toast(t("nc.rename.done")); await onDone(); }}>
      <Field label={t("nc.form.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />}</Field>
    </FormDialog>
  );
}

function RetargetDialog({ c, onClose, onDone }: { c: Channel; onClose: () => void; onDone: () => Promise<void> }) {
  const [f, setF] = useState<ChannelForm>(() => formOf(c));
  const [tried, setTried] = useState(false);
  const toast = useToast();
  const original = formOf(c);
  const errors = problems(f, false, original, c.secrets.some((x) => x.set));
  const bad = Object.keys(errors).length > 0;
  return (
    <FormDialog
      wide
      dismissable={false}
      title={t("nc.retarget.title", { name: c.name })}
      submitLabel={t("action.save")}
      onClose={onClose}
      onSubmit={async () => {
        if (bad) {
          setTried(true);
          return;
        }
        const r = toRequest(f);
        await api.post(`/api/v1/notify/channels/${c.id}/target`, { settings: r.settings, ...(r.secrets ? { secrets: r.secrets } : {}) });
        toast(t("nc.retarget.done"));
        await onDone();
      }}
    >
      <p className="text-body text-muted-foreground">{t("nc.retarget.body")}</p>
      <ChannelFields f={f} set={(p) => setF({ ...f, ...p })} creating={false} errors={errors} tried={tried} />
    </FormDialog>
  );
}

function RotateDialog({ c, onClose, onSecret, onDone }: { c: Channel; onClose: () => void; onSecret: (s: { title: string; body: string; value: string }) => void; onDone: () => Promise<void> }) {
  const [own, setOwn] = useState("");
  const toast = useToast();
  return (
    <FormDialog
      title={t("nc.rotate.title")}
      submitLabel={t("nc.act.rotate")}
      onClose={onClose}
      onSubmit={async () => {
        const out = await api.post<Schemas["NotifySecretRotated"]>(`/api/v1/notify/channels/${c.id}/rotate`, own.trim() ? { secret: own.trim() } : {});
        toast(t("nc.rotate.done"));
        if (out.secret) onSecret({ title: t("nc.rotate.once.title"), body: t("nc.rotate.once.body", { when: new Date(out.previous_secret_until).toLocaleString() }), value: out.secret });
        await onDone();
      }}
    >
      <p className="text-body">{t("nc.rotate.body")}</p>
      <Field label={t("nc.rotate.own")} hint={t("nc.rotate.ownHint")} optional>{(p) => <Input {...p} type="password" autoComplete="new-password" value={own} onChange={(e) => setOwn(e.target.value)} />}</Field>
    </FormDialog>
  );
}

function DeleteDialog({ c, onClose, onDone }: { c: Channel; onClose: () => void; onDone: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  return (
    <ConfirmDialog
      open
      onClose={onClose}
      title={t("nc.delete.title", { name: c.name })}
      body={t("nc.delete.body")}
      confirmLabel={t("nc.act.delete")}
      destructive
      loading={busy}
      error={err ? <InlineError error={err} /> : undefined}
      onConfirm={async () => {
        setBusy(true);
        setErr(null);
        try {
          await api.del(`/api/v1/notify/channels/${c.id}`);
          await onDone();
        } catch (e) {
          setErr(e);
          setBusy(false);
        }
      }}
    />
  );
}
