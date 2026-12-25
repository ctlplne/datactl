import { Checkbox, Field, Input, RadioOption, Select, Textarea } from "@/components/ui";
import { canBePersonal, channelKinds, secretOf, type ChannelForm, type ChannelKind } from "@/lib/notify";
import { t, type MessageKey } from "@/i18n";

/** The fields of one channel. A secret is typed here and goes to the server once; the form never receives it back. */
function SecretChoice({ f, set, id }: { f: ChannelForm; set: (patch: Partial<ChannelForm>) => void; id: string }) {
  return (
    <div className="flex flex-wrap gap-x-5 gap-y-1.5" role="radiogroup" aria-label={t("nc.secretHow")}>
      <RadioOption className="border-0 p-0 has-[:checked]:bg-transparent" name={`secret-how-${id}`} title={t("nc.secretHow.value")} checked={!f.secretRef} onChange={() => set({ secretRef: false, secret: "" })} />
      <RadioOption className="border-0 p-0 has-[:checked]:bg-transparent" name={`secret-how-${id}`} title={t("nc.secretHow.ref")} help={t("nc.secretHow.refHelp")} checked={f.secretRef} onChange={() => set({ secretRef: true, secret: "" })} />
    </div>
  );
}

export function ChannelFields({ f, set, creating, errors, tried }: { f: ChannelForm; set: (patch: Partial<ChannelForm>) => void; creating: boolean; errors: Record<string, MessageKey>; tried: boolean }) {
  const err = (k: string) => (tried || errors[k] === "nc.err.binds") && errors[k] ? t(errors[k]) : undefined;
  const secret = secretOf[f.kind];
  const secretLabel: Record<ChannelKind, MessageKey> = { smtp: "nc.form.password", webhook: "nc.form.signing", slack: "nc.form.slackUrl", teams: "nc.form.teamsUrl", pagerduty: "nc.form.routingKey" };
  const secretHint: MessageKey = f.kind === "webhook" ? "nc.form.signingHint" : f.kind === "smtp" ? "nc.form.passwordHint" : "nc.form.secretHint";
  return (
    <div className="grid gap-4">
      {creating ? (
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("nc.form.kind")}</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {channelKinds.map((k) => (
              <RadioOption key={k} name="kind" title={t(`nc.kind.${k}`)} help={t(`nc.kindHelp.${k}`)} checked={f.kind === k} onChange={() => set({ kind: k, scope: canBePersonal(k) ? f.scope : "shared", secret: "" })} />
            ))}
          </div>
        </fieldset>
      ) : null}
      {creating ? <Field label={t("nc.form.name")} hint={t("nc.form.nameHint")} error={err("name")}>{(p) => <Input {...p} value={f.name} onChange={(e) => set({ name: e.target.value })} maxLength={100} />}</Field> : null}
      {creating && canBePersonal(f.kind) ? (
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("nc.form.scope")}</legend>
          {(["personal", "shared"] as const).map((sc) => (
            <RadioOption key={sc} name="scope" title={t(`nc.scope.${sc}`)} help={t(`nc.scopeHelp.${sc}`)} checked={f.scope === sc} onChange={() => set({ scope: sc })} />
          ))}
        </fieldset>
      ) : null}
      {f.kind === "smtp" ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("nc.form.host")} error={err("host")}>{(p) => <Input {...p} value={f.host} onChange={(e) => set({ host: e.target.value })} autoComplete="off" />}</Field>
            <Field label={t("nc.form.port")} hint={t("nc.form.portHint")} error={err("port")}>{(p) => <Input {...p} type="number" min={1} max={65535} value={f.port} onChange={(e) => set({ port: e.target.value })} />}</Field>
          </div>
          <Field label={t("nc.form.security")} error={err("security")}>
            {(p) => (
              <Select {...p} value={f.security} onChange={(e) => set({ security: e.target.value as ChannelForm["security"] })}>
                {(["starttls", "tls", "none"] as const).map((s) => <option key={s} value={s}>{t(`nc.form.security.${s}`)}</option>)}
              </Select>
            )}
          </Field>
          <SecretChoice f={f} set={set} id="mail" />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("nc.form.username")} hint={t("nc.form.usernameHint")} optional>{(p) => <Input {...p} value={f.username} onChange={(e) => set({ username: e.target.value })} autoComplete="off" />}</Field>
            <Field label={t("nc.form.password")} hint={f.secretRef ? t("nc.form.refHint") : t("nc.form.passwordHint")} error={err("secret")} optional={errors.secret !== "nc.err.binds"}>{(p) => <Input {...p} type={f.secretRef ? "text" : "password"} placeholder={f.secretRef ? "file:/etc/datactl/secrets/mail-password" : undefined} autoComplete="new-password" value={f.secret} onChange={(e) => set({ secret: e.target.value })} />}</Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("nc.form.from")} hint={t("nc.form.fromHint")} error={err("from")}>{(p) => <Input {...p} type="email" value={f.from} onChange={(e) => set({ from: e.target.value })} />}</Field>
            <Field label={t("nc.form.fromName")} optional>{(p) => <Input {...p} value={f.fromName} onChange={(e) => set({ fromName: e.target.value })} />}</Field>
          </div>
          {f.scope === "shared" ? <Field label={t("nc.form.to")} hint={t("nc.form.toHint")} error={err("to")}>{(p) => <Textarea {...p} rows={2} value={f.to} onChange={(e) => set({ to: e.target.value })} />}</Field> : null}
        </>
      ) : null}
      {f.kind === "webhook" || f.kind === "pagerduty" ? (
        <Field label={f.kind === "webhook" ? t("nc.form.urlWebhook") : t("nc.form.urlPagerduty")} hint={f.kind === "pagerduty" ? t("nc.form.urlPagerdutyHint") : undefined} error={err("url")} optional={f.kind === "pagerduty"}>
          {(p) => <Input {...p} type="url" value={f.url} onChange={(e) => set({ url: e.target.value })} autoComplete="off" />}
        </Field>
      ) : null}
      {f.kind !== "smtp" ? <SecretChoice f={f} set={set} id="other" /> : null}
      {f.kind !== "smtp" ? (
        <Field label={t(secretLabel[f.kind])} hint={f.secretRef ? t("nc.form.refHint") : t(secretHint)} error={err("secret")} optional={!secret.required || !creating}>
          {(p) => <Input {...p} type={f.secretRef ? "text" : "password"} placeholder={f.secretRef ? "env:DATACTL_SECRET_NAME" : undefined} autoComplete="new-password" value={f.secret} onChange={(e) => set({ secret: e.target.value })} />}
        </Field>
      ) : null}
      <details className="rounded-control border border-border px-3 py-2">
        <summary className="cursor-pointer text-data font-medium">{t("nc.form.advanced")}</summary>
        <div className="mt-3 grid gap-4">
          <Field label={t("nc.form.ca")} hint={t("nc.form.caHint")} optional>{(p) => <Textarea {...p} rows={3} className="font-mono" value={f.caPem} onChange={(e) => set({ caPem: e.target.value })} />}</Field>
          <Checkbox label={t("nc.form.cleartext")} hint={t("nc.form.cleartextHint")} checked={f.allowCleartext} onChange={(e) => set({ allowCleartext: e.target.checked })} />
          <Checkbox label={t("nc.form.private")} hint={t("nc.form.privateHint")} checked={f.allowPrivate} onChange={(e) => set({ allowPrivate: e.target.checked })} />
        </div>
      </details>
    </div>
  );
}
