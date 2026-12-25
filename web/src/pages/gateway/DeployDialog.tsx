import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { Banner, InlineError } from "@/components/feedback";
import { useToast } from "@/components/toast";
import { Button, Checkbox, Field, Input, RadioOption, Select, Textarea } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

type Group = Schemas["GatewayGroup"];
const NEW = "__new__";

/** Puts an approved revision on a gateway group, changes its mode, or rolls back. Explains the effect before it happens. */
export function DeployDialog({
  open,
  onClose,
  policyId,
  policyName,
  revision,
  initialGroup,
  initialMode,
  rollback,
}: {
  open: boolean;
  onClose: () => void;
  policyId: string;
  policyName: string;
  revision: number;
  initialGroup?: string;
  initialMode?: Group["mode"];
  rollback?: boolean;
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const groups = useGet<Page<Group>>(open ? "/api/v1/gateway-groups" : null);
  const [group, setGroup] = useState(initialGroup ?? "default");
  const [fresh, setFresh] = useState("");
  const [mode, setMode] = useState<Group["mode"]>(initialMode ?? "observe");
  const [reason, setReason] = useState("");
  const [back, setBack] = useState(!!rollback);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) {
      setGroup(initialGroup ?? "default");
      setMode(initialMode ?? "observe");
      setBack(!!rollback);
      setReason("");
      setErr(null);
    }
  }, [open, initialGroup, initialMode, rollback]);
  const name = group === NEW ? fresh.trim() : group;
  const current = (groups.data?.items ?? []).find((g) => g.name === name);
  const nameBad = group === NEW && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(name);
  const same = !!current && current.policy_id === policyId && current.revision === revision && current.mode === mode;
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/v1/gateway-groups/${encodeURIComponent(name)}/deploy`, { policy_id: policyId, revision, mode, reason: reason.trim(), rollback: back });
      for (const k of ["/api/v1/gateway-groups", "/api/v1/policy-rollouts", "/api/v1/policies"]) void qc.invalidateQueries({ queryKey: [k] });
      toast(t("deploy.done"));
      onClose();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("deploy.title")}
      wide
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button variant="primary" onClick={submit} loading={busy} disabled={!name || nameBad || reason.trim().length < 3 || same}>
            {t("deploy.submit")}
          </Button>
        </>
      }
    >
      <div className="grid gap-4">
        <Field label={t("deploy.group")}>
          {(p) => (
            <Select {...p} value={group} onChange={(e) => setGroup(e.target.value)}>
              {(groups.data?.items ?? [{ name: "default" } as Group]).map((g) => (
                <option key={g.name} value={g.name}>
                  {g.name}
                </option>
              ))}
              <option value={NEW}>{t("deploy.groupNew")}</option>
            </Select>
          )}
        </Field>
        {group === NEW ? (
          <Field label={t("deploy.groupNewName")} hint={t("deploy.groupNewHint")} error={fresh && nameBad ? t("deploy.groupInvalid") : undefined}>
            {(p) => <Input {...p} value={fresh} onChange={(e) => setFresh(e.target.value)} />}
          </Field>
        ) : null}
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-data font-medium">{t("deploy.mode")}</legend>
          {(["observe", "coach", "enforce"] as const).map((m) => (
            <RadioOption key={m} name="mode" checked={mode === m} onChange={() => setMode(m)} title={t(`mode.${m}`)} help={t(`mode.help.${m}`)} />
          ))}
        </fieldset>
        <Checkbox label={t("deploy.rollback")} checked={back} onChange={(e) => setBack(e.target.checked)} />
        <Field label={t("deploy.reason")} hint={t("deploy.reasonHint")}>
          {(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}
        </Field>
        <div className="rounded-control border border-border bg-muted/60 p-3 text-data">
          <p className="font-semibold">{t("deploy.effect")}</p>
          <p className="mt-1">
            {current?.policy_name
              ? t("deploy.effect.replaces", { group: name, current: `${current.policy_name} ${t("policies.revision", { n: current.revision ?? 0 })}, ${t(`mode.${current.mode}`)}`, n: revision, name: policyName, mode: t(`mode.${mode}`) })
              : t("deploy.effect.first", { group: name || "…", n: revision, name: policyName, mode: t(`mode.${mode}`) })}
          </p>
          <p className="mt-1">{current?.gateways.length ? t("deploy.effect.gateways", { n: current.gateways.length }) : t("deploy.effect.gatewaysNone")}</p>
          <p className="mt-1 text-muted-foreground">{t("deploy.effect.undo")}</p>
        </div>
        {same ? <Banner tone="caution">{t("deploy.sameMode")}</Banner> : null}
        <InlineError error={err} />
      </div>
    </Dialog>
  );
}
