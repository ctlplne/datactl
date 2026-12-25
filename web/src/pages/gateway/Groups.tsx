import { useState } from "react";
import { Banner } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Field, Input, RadioOption, Select, Textarea } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { groupName, staleConsequence, staleMinutes } from "@/lib/groups";
import { t } from "@/i18n";

type Group = Schemas["GatewayGroup"];

/** Creates a group, or changes how its gateways behave when they are cut off. Says what that means before saving. */
export function GroupDialog({ group, onClose, onDone }: { group?: Group; onClose: () => void; onDone: () => Promise<unknown> }) {
  const toast = useToast();
  const [name, setName] = useState(group?.name ?? "");
  const [onStale, setOnStale] = useState<"deny" | "continue">(group?.on_stale ?? "deny");
  const [minutes, setMinutes] = useState(String(group ? Math.round(group.stale_after_seconds / 60) : 1440));
  const m = staleMinutes(minutes);
  const nameOk = groupName.test(name);
  return (
    <FormDialog
      wide
      title={group ? t("gg.change.title", { name: group.name }) : t("gg.new.title")}
      submitLabel={group ? t("action.save") : t("gg.new.submit")}
      onClose={onClose}
      disabled={!nameOk || m === null}
      onSubmit={async () => {
        await api.put(`/api/v1/gateway-groups/${encodeURIComponent(name)}`, { on_stale: onStale, stale_after_seconds: (m as number) * 60 });
        toast(t("gg.saved"));
        await onDone();
        onClose();
      }}
    >
      {!group ? (
        <Field label={t("gg.name")} hint={t("gg.nameHint")} error={name && !nameOk ? t("gg.nameBad") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={63} />}</Field>
      ) : null}
      <fieldset className="grid gap-2">
        <legend className="text-data font-medium">{t("gw.group.onStale")}</legend>
        <RadioOption name="on-stale" title={t("gw.group.onStale.deny")} help={t("gg.deny.help")} checked={onStale === "deny"} onChange={() => setOnStale("deny")} />
        <RadioOption name="on-stale" title={t("gw.group.onStale.continue")} help={t("gg.continue.help")} checked={onStale === "continue"} onChange={() => setOnStale("continue")} />
      </fieldset>
      <Field label={t("gg.minutes")} hint={t("gg.minutesHint")} error={m === null ? t("gg.minutesBad") : undefined} className="max-w-xs">{(p) => <Input {...p} type="number" min={5} max={43200} value={minutes} onChange={(e) => setMinutes(e.target.value)} />}</Field>
      {m !== null ? (
        <Banner tone={onStale === "continue" ? "caution" : "info"} title={t("gg.means")}>
          <p>{staleConsequence(onStale, m)}</p>
          {!group ? <p>{t("gg.new.noPolicy")}</p> : null}
        </Banner>
      ) : null}
    </FormDialog>
  );
}

export function MoveDialog({ gateway, groups, onClose, onDone }: { gateway: Schemas["Gateway"]; groups: Group[]; onClose: () => void; onDone: () => Promise<unknown> }) {
  const toast = useToast();
  const [to, setTo] = useState("");
  const [reason, setReason] = useState("");
  const target = groups.find((g) => g.name === to);
  const from = groups.find((g) => g.name === gateway.group);
  return (
    <FormDialog
      wide
      title={t("gg.move.title", { name: gateway.name })}
      submitLabel={t("gg.move.submit")}
      onClose={onClose}
      disabled={!target || reason.trim().length < 3}
      onSubmit={async () => {
        await api.put(`/api/v1/gateways/${gateway.id}/group`, { group: to, reason: reason.trim() });
        toast(t("gg.moved", { name: gateway.name, group: to }));
        await onDone();
        onClose();
      }}
    >
      <Field label={t("gg.move.to")}>
        {(p) => (
          <Select {...p} value={to} onChange={(e) => setTo(e.target.value)}>
            <option value="" />
            {groups.filter((g) => g.name !== gateway.group).map((g) => <option key={g.name} value={g.name}>{g.name}</option>)}
          </Select>
        )}
      </Field>
      {target ? (
        <Banner tone={target.policy_id ? "info" : "bad"} title={t("gg.means")}>
          {target.policy_id ? (
            <>
              <p>{t("gg.move.means", { from: gateway.group, to: target.name, policy: target.policy_name ?? "", mode: t(`mode.${target.mode}`) })}</p>
              <p>{staleConsequence(target.on_stale, Math.round(target.stale_after_seconds / 60))}</p>
              {from && from.on_stale === "deny" && target.on_stale === "continue" ? <p>{t("gg.move.opens")}</p> : null}
              {from && from.on_stale === "continue" && target.on_stale === "deny" ? <p>{t("gg.move.closes")}</p> : null}
            </>
          ) : (
            <p>{t("gg.move.noPolicy")}</p>
          )}
        </Banner>
      ) : null}
      <Field label={t("gg.move.reason")} hint={t("gg.move.reasonHint")}>{(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}
