import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { t } from "@/i18n";
import { effects, modes, obligationTypes, reasonCodes, strategies, tiers, type Cond, type Obligation, type Rule } from "@/lib/policyDoc";
import { CondEditor, type FactIndex } from "./CondEditor";
import { newTest } from "@/lib/policyDoc";

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

function ObligationEditor({ value, onChange, onRemove }: { value: Obligation; onChange: (o: Obligation) => void; onRemove: () => void }) {
  const type = value.type;
  const params = Object.entries(value.params ?? {});
  return (
    <div className="grid gap-3 rounded-control border border-border bg-card p-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <Field label={t("editor.rule.obligation.type")} className="min-w-64">
          {(p) => (
            <Select {...p} value={type} onChange={(e) => onChange({ type: e.target.value })}>
              {obligationTypes.map((o) => (
                <option key={o} value={o}>
                  {t(`editor.obligation.${o}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Button size="sm" variant="ghost" onClick={onRemove}>
          <Trash2 className="size-4" aria-hidden />
          {t("editor.rule.obligation.remove")}
        </Button>
      </div>
      {type === "minimize" ? (
        <Field label={t("editor.rule.obligation.fields")} hint={t("editor.rule.obligation.fieldsHint")}>
          {(p) => <Textarea {...p} className="font-mono" rows={3} value={(value.allow_fields ?? []).join("\n")} onChange={(e) => onChange({ ...value, allow_fields: lines(e.target.value) })} spellCheck={false} />}
        </Field>
      ) : null}
      {type === "redact" || type === "tokenize" ? (
        <>
          <Field label={t("editor.rule.obligation.classes")} hint={t("editor.rule.obligation.classesHint")}>
            {(p) => <Textarea {...p} className="font-mono" rows={3} value={(value.classes ?? []).join("\n")} onChange={(e) => onChange({ ...value, classes: lines(e.target.value) })} spellCheck={false} />}
          </Field>
          {type === "redact" ? (
            <Field label={t("editor.rule.obligation.strategy")}>
              {(p) => (
                <Select {...p} value={value.strategy ?? ""} onChange={(e) => onChange({ ...value, strategy: e.target.value || undefined })} className="max-w-xs">
                  <option value="">{t("editor.rule.unknown.default")}</option>
                  {strategies.map((s) => (
                    <option key={s} value={s}>
                      {t(`editor.strategy.${s}`)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          ) : null}
        </>
      ) : null}
      {type !== "minimize" && type !== "redact" && type !== "tokenize" && type !== "local_only" ? (
        <div className="grid gap-2">
          <p className="text-data font-medium">{t("editor.rule.obligation.params")}</p>
          {params.map(([k, v], i) => (
            <div key={i} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
              <Input aria-label={t("editor.rule.obligation.paramKey")} value={k} onChange={(e) => onChange({ ...value, params: Object.fromEntries(params.map(([kk, vv], j) => (j === i ? [e.target.value, vv] : [kk, vv]))) })} />
              <Input aria-label={t("editor.rule.obligation.paramValue")} value={v} onChange={(e) => onChange({ ...value, params: Object.fromEntries(params.map(([kk, vv], j) => (j === i ? [kk, e.target.value] : [kk, vv]))) })} />
              <Button size="sm" variant="ghost" aria-label={t("action.remove")} onClick={() => onChange({ ...value, params: Object.fromEntries(params.filter((_, j) => j !== i)) })}>
                <Trash2 className="size-4" aria-hidden />
              </Button>
            </div>
          ))}
          <div>
            <Button size="sm" onClick={() => onChange({ ...value, params: { ...(value.params ?? {}), "": "" } })}>
              <Plus className="size-4" aria-hidden />
              {t("editor.rule.obligation.addParam")}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function RuleEditor({
  rule,
  index,
  count,
  sentence,
  facts,
  onChange,
  onRemove,
  onMove,
  defaultOpen,
}: {
  rule: Rule;
  index: number;
  count: number;
  sentence?: string;
  facts: FactIndex;
  onChange: (r: Rule) => void;
  onRemove: () => void;
  onMove: (dir: -1 | 1) => void;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen ?? false);
  const set = (patch: Partial<Rule>) => {
    const next = { ...rule, ...patch };
    for (const k of Object.keys(patch) as (keyof Rule)[]) if (patch[k] === undefined || patch[k] === "") delete next[k];
    onChange(next);
  };
  const tier = rule.tier ?? "standard";
  const restricting = rule.effect !== "allow";
  const toggleId = `rule-${index}-toggle`;
  return (
    <li className="rounded-panel border border-border bg-card">
      <div className="flex flex-wrap items-start gap-2 px-4 py-3">
        <Button variant="ghost" size="sm" id={toggleId} aria-expanded={open} aria-controls={`rule-${index}-body`} onClick={() => setOpen(!open)} aria-label={`${open ? t("editor.rules.collapse") : t("editor.rules.expand")}: ${rule.id}`}>
          {open ? <ChevronDown className="size-4" aria-hidden /> : <ChevronRight className="size-4" aria-hidden />}
        </Button>
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 text-body font-semibold">
            <span className="break-all">{rule.title || rule.id}</span>
            <Badge tone={rule.effect === "allow" ? "good" : rule.effect === "deny" ? "bad" : "caution"}>{t(`editor.rule.effect.${rule.effect as "allow"}`)}</Badge>
            <Badge>{tier}</Badge>
          </p>
          {rule.title ? <p className="font-mono text-caption text-muted-foreground">{rule.id}</p> : null}
          <p className="mt-1 text-data text-muted-foreground" aria-label={t("editor.rule.sentence")}>
            {sentence ?? t("editor.rule.sentenceWaiting")}
          </p>
        </div>
        <div className="flex items-center gap-1">
          <Button size="sm" variant="ghost" disabled={index === 0} onClick={() => onMove(-1)} aria-label={`${t("editor.rules.moveUp")}: ${rule.id}`}>
            <ArrowUp className="size-4" aria-hidden />
          </Button>
          <Button size="sm" variant="ghost" disabled={index === count - 1} onClick={() => onMove(1)} aria-label={`${t("editor.rules.moveDown")}: ${rule.id}`}>
            <ArrowDown className="size-4" aria-hidden />
          </Button>
          <Button size="sm" variant="ghost" onClick={onRemove} aria-label={t("editor.rules.remove", { id: rule.id })}>
            <Trash2 className="size-4" aria-hidden />
          </Button>
        </div>
      </div>
      {open ? (
        <div id={`rule-${index}-body`} role="group" aria-labelledby={toggleId} className="grid gap-5 border-t border-border p-4">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("editor.rule.id")} hint={t("editor.rule.idHint")}>
              {(p) => <Input {...p} className="ui-input font-mono" value={rule.id} onChange={(e) => set({ id: e.target.value })} />}
            </Field>
            <Field label={t("editor.rule.title")}>{(p) => <Input {...p} value={rule.title ?? ""} onChange={(e) => set({ title: e.target.value })} />}</Field>
            <Field label={t("editor.rule.effect")}>
              {(p) => (
                <Select {...p} value={rule.effect} onChange={(e) => set({ effect: e.target.value })}>
                  {effects.map((x) => (
                    <option key={x} value={x}>
                      {t(`editor.rule.effect.${x}`)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label={t("editor.rule.tier")}>
              {(p) => (
                <Select {...p} value={tier} onChange={(e) => set({ tier: e.target.value })}>
                  {tiers.map((x) => (
                    <option key={x} value={x}>
                      {t(`editor.rule.tier.${x}`)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          <div className="grid gap-2">
            <h4 className="text-data font-semibold">{t("editor.rule.when")}</h4>
            <p className="text-caption text-muted-foreground">{t("editor.rule.whenHelp")}</p>
            {rule.match ? (
              <CondEditor
                value={rule.match}
                facts={facts}
                onChange={(c: Cond) => set({ match: c })}
                removable
                onRemove={() => set({ match: undefined })}
              />
            ) : (
              <div>
                <Button size="sm" onClick={() => set({ match: { all: [newTest()] } })}>
                  <Plus className="size-4" aria-hidden />
                  {t("cond.addTest")}
                </Button>
              </div>
            )}
          </div>
          <div className="grid gap-2">
            <h4 className="text-data font-semibold">{t("editor.rule.obligations")}</h4>
            {(rule.obligations ?? []).map((o, i) => (
              <ObligationEditor key={i} value={o} onChange={(n) => set({ obligations: (rule.obligations ?? []).map((x, j) => (j === i ? n : x)) })} onRemove={() => set({ obligations: (rule.obligations ?? []).filter((_, j) => j !== i) })} />
            ))}
            <div>
              <Button size="sm" onClick={() => set({ obligations: [...(rule.obligations ?? []), { type: "minimize", allow_fields: [] }] })}>
                <Plus className="size-4" aria-hidden />
                {t("editor.rule.obligations.add")}
              </Button>
            </div>
          </div>
          {restricting ? (
            <fieldset className="grid gap-4 md:grid-cols-2">
              <legend className="mb-2 text-data font-semibold">{t("editor.rule.reasonSection")}</legend>
              <Field label={t("editor.rule.code")} hint={t("editor.rule.codeHint")}>
                {(p) => (
                  <Select {...p} value={rule.code ?? ""} onChange={(e) => set({ code: e.target.value })}>
                    <option value="">{t("editor.rule.unknown.default")}</option>
                    {rule.code && !(reasonCodes as readonly string[]).includes(rule.code) ? <option value={rule.code}>{rule.code}</option> : null}
                    {reasonCodes.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label={t("editor.rule.owner")} hint={t("editor.rule.ownerHint")}>{(p) => <Input {...p} value={rule.owner ?? ""} onChange={(e) => set({ owner: e.target.value })} />}</Field>
              <Field label={t("editor.rule.reason")}>{(p) => <Textarea {...p} rows={2} value={rule.reason ?? ""} onChange={(e) => set({ reason: e.target.value })} />}</Field>
              <Field label={t("editor.rule.alternative")}>{(p) => <Textarea {...p} rows={2} value={rule.alternative ?? ""} onChange={(e) => set({ alternative: e.target.value })} />}</Field>
            </fieldset>
          ) : (
            <Field label={t("editor.rule.owner")} hint={t("editor.rule.ownerHint")} className="md:max-w-sm">
              {(p) => <Input {...p} value={rule.owner ?? ""} onChange={(e) => set({ owner: e.target.value })} />}
            </Field>
          )}
          <div className="grid gap-4 md:grid-cols-3">
            <Field label={t("editor.rule.mode")}>
              {(p) => (
                <Select {...p} value={rule.mode ?? ""} onChange={(e) => set({ mode: e.target.value })}>
                  <option value="">{t("editor.rule.modeInherit")}</option>
                  {modes.map((m) => (
                    <option key={m} value={m}>
                      {t(`mode.${m}`)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label={t("editor.rule.unknown")} hint={t("editor.rule.unknownHelp")}>
              {(p) => (
                <Select {...p} value={rule.on_unknown ?? ""} onChange={(e) => set({ on_unknown: e.target.value })}>
                  <option value="">{t("editor.rule.unknown.default")}</option>
                  <option value="apply">{t("editor.rule.unknown.apply")}</option>
                  <option value="skip">{t("editor.rule.unknown.skip")}</option>
                </Select>
              )}
            </Field>
            <div className="grid content-start gap-3">
              {tier === "guardrail" && restricting ? <Checkbox label={t("editor.rule.exceptable")} checked={!!rule.exceptable} onChange={(e) => set({ exceptable: e.target.checked || undefined })} /> : null}
            </div>
          </div>
          <fieldset className="grid gap-4 md:grid-cols-2">
            <legend className="mb-2 text-data font-semibold">{t("editor.rule.window")}</legend>
            <Field label={t("editor.rule.validFrom")} hint={t("editor.rule.validHint")}>{(p) => <Input {...p} value={rule.valid_from ?? ""} onChange={(e) => set({ valid_from: e.target.value })} />}</Field>
            <Field label={t("editor.rule.validUntil")}>{(p) => <Input {...p} value={rule.valid_until ?? ""} onChange={(e) => set({ valid_until: e.target.value })} />}</Field>
          </fieldset>
          {tier === "exception" ? (
            <fieldset className="grid gap-4 md:grid-cols-2">
              <legend className="mb-2 text-data font-semibold">{t("editor.rule.exception")}</legend>
              <Field label={t("editor.rule.exception.approvalRef")}>{(p) => <Input {...p} value={rule.exception?.approval_ref ?? ""} onChange={(e) => set({ exception: { ...rule.exception, approval_ref: e.target.value } })} />}</Field>
              <Field label={t("editor.rule.exception.endsAt")} hint={t("editor.rule.validHint")}>{(p) => <Input {...p} value={rule.exception?.ends_at ?? ""} onChange={(e) => set({ exception: { ...rule.exception, ends_at: e.target.value } })} />}</Field>
              <Field label={t("editor.rule.exception.overrides")} hint={t("editor.rule.exception.overridesHint")}>
                {(p) => <Textarea {...p} className="font-mono" rows={2} value={(rule.exception?.overrides ?? []).join("\n")} onChange={(e) => set({ exception: { ...rule.exception, overrides: lines(e.target.value) } })} />}
              </Field>
              <Field label={t("editor.rule.exception.approvedBy")}>{(p) => <Input {...p} value={rule.exception?.approved_by ?? ""} onChange={(e) => set({ exception: { ...rule.exception, approved_by: e.target.value } })} />}</Field>
              <Field label={t("editor.rule.exception.note")} className="md:col-span-2">{(p) => <Input {...p} value={rule.exception?.note ?? ""} onChange={(e) => set({ exception: { ...rule.exception, note: e.target.value } })} />}</Field>
            </fieldset>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}
