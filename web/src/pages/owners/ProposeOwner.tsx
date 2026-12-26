import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useSession } from "@/auth/session";
import { Banner, NeedsRole } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Badge, Button, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { invalidatePrefix, useGet } from "@/lib/query";
import { t } from "@/i18n";

const roles = ["owner", "deputy", "custodian", "responder"] as const;
export type TargetType = "source" | "object" | "agent" | "destination" | "ai";

/** Asks a person to answer for a target. Suggestions come from evidence at the source, each with its reason. */
export function ProposeOwnerDialog({ target, onClose, role: first = "owner" }: { target: { type: TargetType; id: string; name: string }; onClose: () => void; role?: (typeof roles)[number] }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const sug = useGet<Page<Schemas["OwnerSuggestion"]>>(can("inventory.read") ? "/api/v1/stewardships/suggestions" : null, { target_type: target.type, target_id: target.id });
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const [role, setRole] = useState<(typeof roles)[number]>(first);
  const [user, setUser] = useState("");
  const [evidence, setEvidence] = useState("");
  const [days, setDays] = useState("7");
  const suggestions = sug.data?.items ?? [];
  const picked = suggestions.find((s) => s.user_id === user);
  const names = new Map<string, string>([...(users.data?.items ?? []).map((u) => [u.id, u.name] as const), ...suggestions.map((s) => [s.user_id, s.name] as const)]);
  return (
    <FormDialog
      wide
      title={t("ow.prop.titleFor", { what: target.name })}
      submitLabel={t("ow.prop.submit")}
      onClose={onClose}
      disabled={!user || !(Number(days) >= 1 && Number(days) <= 30)}
      explain={(e) => (e instanceof ApiError && e.code === "forbidden" ? <Banner tone="bad"><p>{t("ow.prop.err.forbidden")}</p></Banner> : null)}
      onSubmit={async () => {
        await api.post("/api/v1/stewardships", { target_type: target.type, target_id: target.id, role, user_id: user, evidence: (evidence.trim() || picked?.evidence) ?? "", answer_in_days: Number(days) });
        await invalidatePrefix(qc, "/api/v1/stewardships");
        toast(t("ow.prop.done", { name: names.get(user) ?? "" }));
        onClose();
      }}
    >
      <p className="text-body text-muted-foreground">{t("ow.prop.intro")}</p>
      <div>
        <h3 className="text-data font-semibold">{t("ow.sug.title")}</h3>
        <p className="mb-2 text-caption text-muted-foreground">{t("ow.sug.intro")}</p>
        {sug.isPending && can("inventory.read") ? null : suggestions.length ? (
          <ul className="grid gap-2">
            {suggestions.map((s) => (
              <li key={s.user_id} className="flex flex-wrap items-start justify-between gap-2 rounded-control border border-border p-3">
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-body font-medium">
                    {s.name} <Badge tone={s.strength === "strong" ? "good" : "neutral"}>{t(s.strength === "strong" ? "ow.sug.strong" : "ow.sug.weak")}</Badge>
                  </p>
                  <p className="text-data text-muted-foreground">{t("ow.sug.why", { why: s.evidence })}</p>
                </div>
                <Button size="sm" variant={user === s.user_id ? "primary" : "secondary"} aria-pressed={user === s.user_id} onClick={() => setUser(s.user_id)}>{t("ow.sug.pick")}</Button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-data text-muted-foreground">{t("ow.sug.none")}</p>
        )}
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("ow.prop.role")} hint={t(`ow.roleHelp.${role}`)}>
          {(p) => (
            <Select {...p} value={role} onChange={(e) => setRole(e.target.value as typeof role)}>
              {roles.map((r) => <option key={r} value={r}>{t(`ow.role.${r}`)}</option>)}
            </Select>
          )}
        </Field>
        {can("users.read") ? (
          <Field label={t("ow.prop.person")}>
            {(p) => (
              <Select {...p} value={user} onChange={(e) => setUser(e.target.value)}>
                <option value="" />
                {(users.data?.items ?? []).filter((u) => u.status === "active").map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
              </Select>
            )}
          </Field>
        ) : (
          <div className="self-end"><NeedsRole permission="users.read" /><p className="text-caption text-muted-foreground">{t("ow.prop.personNeeds")}</p></div>
        )}
      </div>
      <Field label={t("ow.prop.evidence")} hint={t("ow.prop.evidenceHint")} optional>{(p) => <Textarea {...p} rows={2} value={evidence} onChange={(e) => setEvidence(e.target.value)} maxLength={500} />}</Field>
      <Field label={t("ow.prop.days")} className="max-w-xs">{(p) => <Input {...p} type="number" min={1} max={30} value={days} onChange={(e) => setDays(e.target.value)} />}</Field>
      {role === "owner" && !can("ownership.manage") ? <Banner tone="caution"><p>{t("ow.prop.ownerNeeds")}</p></Banner> : null}
    </FormDialog>
  );
}
