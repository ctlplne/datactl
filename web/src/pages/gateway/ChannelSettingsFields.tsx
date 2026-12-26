import { Banner } from "@/components/feedback";
import { Field, Input, Textarea } from "@/components/ui";
import type { Schemas } from "@/lib/api";
import { wideNetwork, type ChannelDraft } from "@/lib/channelRoute";
import { t, type MessageKey } from "@/i18n";

export function ChannelSettingsFields({ kind, draft, set, destinations }: { kind: "app" | "icap" | "mail"; draft: ChannelDraft; set: (p: Partial<ChannelDraft>) => void; destinations: Schemas["Destination"][] }) {
  const area = (k: keyof ChannelDraft, label: MessageKey, hint: MessageKey) => (
    <Field label={t(label)} hint={t(hint)} optional>
      {(p) => <Textarea {...p} rows={2} className="font-mono" spellCheck={false} value={draft[k]} onChange={(e) => set({ [k]: e.target.value })} />}
    </Field>
  );
  const input = (k: keyof ChannelDraft, label: MessageKey, hint?: MessageKey, type = "text") => (
    <Field label={t(label)} hint={hint ? t(hint) : undefined} optional>
      {(p) => <Input {...p} type={type} min={type === "number" ? 0 : undefined} value={draft[k]} onChange={(e) => set({ [k]: e.target.value })} />}
    </Field>
  );
  return (
    <fieldset className="grid gap-3 rounded-panel border border-border p-4">
      <legend className="px-1 text-data font-semibold">{t("rc.title")}</legend>
      <p className="text-data text-muted-foreground">{t("rc.listener")}</p>
      {kind === "app" ? input("maxInline", "rc.maxInline", "rc.maxInlineHint", "number") : null}
      {kind === "icap" ? (
        <>
          {area("proxies", "rc.proxies", "rc.proxiesHint")}
          <div className="grid gap-3 sm:grid-cols-2">
            {input("userHeader", "rc.userHeader", "rc.userHeaderHint")}
            {input("addressHeader", "rc.addressHeader", "rc.addressHeaderHint")}
          </div>
          {area("groups", "rc.groups", "rc.groupsHint")}
        </>
      ) : null}
      {kind === "mail" ? (
        <>
          {area("networks", "rc.networks", "rc.networksHint")}
          {wideNetwork(draft.networks) ? <Banner tone="caution">{t("rc.sharedWarning")}</Banner> : null}
          {area("clientNames", "rc.clientNames", "rc.clientNamesHint")}
          {area("ownDomains", "rc.ownDomains", "rc.ownDomainsHint")}
          {area("recipients", "rc.recipients", "rc.recipientsHint")}
          <p className="text-caption text-muted-foreground">{destinations.map((d) => `${d.name}: ${d.id}`).join(" · ")}</p>
          {area("groups", "rc.groups", "rc.groupsHint")}
          <div className="grid gap-3 sm:grid-cols-2">
            {input("holdHours", "rc.holdHours", "rc.holdHoursHint", "number")}
            {input("maxRecipients", "rc.maxRecipients", undefined, "number")}
            {input("maxMessage", "rc.maxMessage", undefined, "number")}
            {input("rate", "rc.rate", undefined, "number")}
          </div>
        </>
      ) : null}
    </fieldset>
  );
}
