import { useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { DataTable, Time, type Column } from "@/components/data";
import { ConfirmDialog } from "@/components/Dialog";
import { Banner, EmptyState, InlineError } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardHeader, Field, Input, Select } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { cleanCode, codeOk } from "@/lib/notify";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

type Contact = Schemas["NotifyContact"];

/** The addresses where datactl can reach the person besides the inbox. Nothing but the code goes to an address until it is confirmed. */
export function Contacts() {
  const qc = useQueryClient();
  const toast = useToast();
  const list = useGet<Contact[]>("/api/v1/notify/contacts", undefined, { refetchInterval: 20_000 });
  const channels = useGet<Schemas["PersonalChannel"][]>("/api/v1/notify/personal-channels");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Contact | null>(null);
  const [removeErr, setRemoveErr] = useState<unknown>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["/api/v1/notify/contacts"] });
  const cols: Column<Contact>[] = [
    { key: "address", header: t("ct.col.address"), sticky: true, cell: (c) => <span className="font-mono text-data break-all">{c.address}</span> },
    { key: "channel", header: t("ct.col.channel"), hideBelow: "sm", cell: (c) => c.channel_name },
    { key: "state", header: t("ct.col.state"), cell: (c) => (c.verified ? <Badge tone="good">{t("ct.verified")}</Badge> : <Badge tone="caution">{t("ct.unverified")}</Badge>) },
    { key: "act", header: t("ct.col.action"), cell: (c) => <Row c={c} onChange={refresh} onRemove={() => setRemoving(c)} /> },
  ];
  return (
    <Card>
      <CardHeader title={t("ct.title")} description={t("ct.intro")} actions={<Button variant="primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden />{t("ct.add")}</Button>} />
      <DataTable
        rows={list.data ?? []}
        columns={cols}
        rowKey={(c) => c.id}
        caption={t("ct.table")}
        loading={list.isPending}
        error={list.error}
        onRetry={() => list.refetch()}
        empty={<EmptyState title={t("ct.empty")}>{t("ct.emptyBody")}</EmptyState>}
      />
      {adding ? <AddDialog channels={channels.data ?? []} onClose={() => setAdding(false)} onDone={async (c) => { toast(t("ct.add.done", { address: c.address })); setAdding(false); await refresh(); }} /> : null}
      {removing ? (
        <ConfirmDialog
          open
          onClose={() => { setRemoving(null); setRemoveErr(null); }}
          title={t("ct.remove.title", { address: removing.address })}
          body={t("ct.remove.body")}
          confirmLabel={t("ct.remove")}
          destructive
          error={removeErr ? <InlineError error={removeErr} /> : undefined}
          onConfirm={async () => {
            try {
              await api.del(`/api/v1/notify/contacts/${removing.id}`);
              toast(t("ct.remove.done"));
              setRemoving(null);
              await refresh();
            } catch (e) {
              setRemoveErr(e);
            }
          }}
        />
      ) : null}
    </Card>
  );
}

function Row({ c, onChange, onRemove }: { c: Contact; onChange: () => void; onRemove: () => void }) {
  const toast = useToast();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState<"" | "verify" | "resend">("");
  const [err, setErr] = useState<unknown>(null);
  const expired = !!c.code_expires_at && new Date(c.code_expires_at) <= new Date();
  const waitUntil = c.next_code_from && new Date(c.next_code_from) > new Date() ? c.next_code_from : null;
  const verify = async () => {
    setBusy("verify");
    setErr(null);
    try {
      await api.post(`/api/v1/notify/contacts/${c.id}/verify`, { code: cleanCode(code) });
      toast(t("ct.verify.done", { address: c.address }));
      onChange();
    } catch (e) {
      setErr(e);
      onChange();
    } finally {
      setBusy("");
    }
  };
  const resend = async () => {
    setBusy("resend");
    setErr(null);
    try {
      await api.post(`/api/v1/notify/contacts/${c.id}/code`);
      toast(t("ct.resend.done"));
      setCode("");
      onChange();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const bad = err instanceof ApiError && err.code === "code_invalid";
  const rate = err instanceof ApiError && err.code === "rate_limited";
  return (
    <div className="grid min-w-56 gap-2">
      {!c.verified ? (
        <form className="grid gap-2" onSubmit={(e) => { e.preventDefault(); if (codeOk(code)) void verify(); }}>
          <Field label={t("ct.code")} hint={expired ? t("ct.verify.expired") : c.code_expires_at ? t("ct.verify.expires", { when: new Date(c.code_expires_at).toLocaleTimeString() }) : t("ct.code.hint")} error={bad ? t("ct.verify.bad") : undefined}>
            {(p) => <Input {...p} inputMode="numeric" autoComplete="one-time-code" maxLength={9} value={code} onChange={(e) => setCode(e.target.value)} />}
          </Field>
          {c.tries_left !== undefined && c.tries_left < 5 ? <p className="text-caption text-muted-foreground">{t("ct.verify.triesLeft", { n: c.tries_left })}</p> : null}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" variant="primary" loading={busy === "verify"} disabled={!codeOk(code) || expired}>{t("ct.verify")}</Button>
            <Button size="sm" loading={busy === "resend"} disabled={!!waitUntil} onClick={() => void resend()}>{t("ct.resend")}</Button>
            <Button size="sm" variant="destructive-outline" onClick={onRemove}>{t("ct.remove")}</Button>
          </div>
          {waitUntil ? <p className="text-caption text-muted-foreground">{t("ct.resend.wait", { when: new Date(waitUntil).toLocaleTimeString() })}</p> : null}
        </form>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Time value={c.verified_at} relativeToo />
          <Button size="sm" variant="destructive-outline" onClick={onRemove}>{t("ct.remove")}</Button>
        </div>
      )}
      {rate ? <Banner tone="caution">{t("ct.resend.rate")}</Banner> : !bad ? <InlineError error={err} /> : null}
    </div>
  );
}

function AddDialog({ channels, onClose, onDone }: { channels: Schemas["PersonalChannel"][]; onClose: () => void; onDone: (c: Contact) => Promise<void> }) {
  const [channel, setChannel] = useState(channels[0]?.id ?? "");
  const [address, setAddress] = useState("");
  const kind = channels.find((c) => c.id === channel)?.kind;
  return (
    <FormDialog
      title={t("ct.add")}
      submitLabel={t("ct.add.submit")}
      onClose={onClose}
      disabled={!channel || !address.trim()}
      onSubmit={async () => {
        const out = await api.post<Contact>("/api/v1/notify/contacts", { channel_id: channel, address: address.trim() });
        await onDone(out);
      }}
    >
      {channels.length ? (
        <>
          <Field label={t("ct.add.channel")}>
            {(p) => (
              <Select {...p} value={channel} onChange={(e) => setChannel(e.target.value)}>
                {channels.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("ct.add.address")} hint={kind === "smtp" ? t("ct.add.addressMail") : t("ct.add.addressWebhook")}>{(p) => <Input {...p} value={address} onChange={(e) => setAddress(e.target.value)} autoComplete="off" maxLength={300} />}</Field>
        </>
      ) : (
        <Banner tone="caution">{t("ct.add.noChannels")}</Banner>
      )}
    </FormDialog>
  );
}
