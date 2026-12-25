import { Plus, Trash2 } from "lucide-react";
import { useId } from "react";
import { Button, Field, Input, Select } from "@/components/ui";
import { t } from "@/i18n";
import { listOps, newTest, opsFor, valuelessOps, type Cond, type Scalar, type Value } from "@/lib/policyDoc";
import type { Schemas } from "@/lib/api";

type Fact = Schemas["PolicyFact"];
export interface FactIndex {
  list: Fact[];
  byName: Map<string, Fact>;
  classIds: string[];
  setNames: { destinations: string[]; classes: string[]; groups: string[] };
}

const tierValues = ["public", "internal", "confidential", "restricted"];

function toTokens(text: string, type: string): Scalar[] {
  const parts = text.split(",").map((x) => x.trim()).filter(Boolean);
  return type === "number" ? parts.map((x) => (Number.isNaN(Number(x)) ? x : Number(x))) : parts;
}
const listText = (v: Value | undefined) => (Array.isArray(v) ? v.join(", ") : v === undefined ? "" : String(v));

function defaultValue(fact: Fact | undefined, op: string): Value | undefined {
  if (valuelessOps.includes(op)) return undefined;
  if (listOps.includes(op) || op === "between") return op === "between" ? [0, 0] : [];
  if (fact?.type === "boolean") return true;
  if (fact?.type === "number") return 0;
  if (fact?.type === "tier") return "restricted";
  if (fact?.values?.length) return fact.values[0];
  return "";
}

export function CondEditor({ value, onChange, onRemove, facts, depth = 0, removable }: { value: Cond; onChange: (c: Cond) => void; onRemove?: () => void; facts: FactIndex; depth?: number; removable?: boolean }) {
  if ("all" in value || "any" in value) {
    const kind = "all" in value ? "all" : "any";
    const kids = "all" in value ? value.all : value.any;
    const set = (next: Cond[], k = kind) => onChange(k === "all" ? { all: next } : { any: next });
    return (
      <div className={`grid gap-3 rounded-panel border border-border p-3 ${depth % 2 ? "bg-card" : "bg-muted/40"}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="flex items-center gap-2 text-data font-medium">
            <span className="sr-only">{t("cond.kind")}</span>
            <Select value={kind} onChange={(e) => set(kids, e.target.value as "all" | "any")} className="h-9 w-auto">
              <option value="all">{t("cond.all")}</option>
              <option value="any">{t("cond.any")}</option>
            </Select>
          </label>
          {removable && onRemove ? (
            <Button size="sm" variant="ghost" onClick={onRemove}>
              <Trash2 className="size-4" aria-hidden />
              {t("cond.remove")}
            </Button>
          ) : null}
        </div>
        {kids.length === 0 ? <p className="text-data text-muted-foreground">{t("cond.empty")}</p> : null}
        <ul className="grid gap-2">
          {kids.map((k, i) => (
            <li key={i}>
              <CondEditor value={k} facts={facts} depth={depth + 1} removable onChange={(c) => set(kids.map((x, j) => (j === i ? c : x)))} onRemove={() => set(kids.filter((_, j) => j !== i))} />
            </li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => set([...kids, newTest()])}>
            <Plus className="size-4" aria-hidden />
            {t("cond.addTest")}
          </Button>
          <Button size="sm" onClick={() => set([...kids, { all: [newTest()] }])}>{t("cond.addAll")}</Button>
          <Button size="sm" onClick={() => set([...kids, { any: [newTest()] }])}>{t("cond.addAny")}</Button>
          <Button size="sm" onClick={() => set([...kids, { not: newTest() }])}>{t("cond.addNot")}</Button>
        </div>
      </div>
    );
  }
  if ("not" in value) {
    return (
      <div className="grid gap-2 rounded-panel border border-dashed border-border p-3">
        <div className="flex items-center justify-between gap-2">
          <p className="text-data font-medium">{t("cond.not")}</p>
          {onRemove ? (
            <Button size="sm" variant="ghost" onClick={onRemove}>
              <Trash2 className="size-4" aria-hidden />
              {t("cond.remove")}
            </Button>
          ) : null}
        </div>
        <CondEditor value={value.not} facts={facts} depth={depth + 1} onChange={(c) => onChange({ not: c })} />
      </div>
    );
  }
  return <TestEditor value={value} onChange={onChange} onRemove={onRemove} facts={facts} />;
}

function TestEditor({ value, onChange, onRemove, facts }: { value: Extract<Cond, { fact: string }>; onChange: (c: Cond) => void; onRemove?: () => void; facts: FactIndex }) {
  const fact = facts.byName.get(value.fact);
  const type = fact?.type ?? "string";
  const ops = fact ? opsFor(type) : opsFor("any");
  const listId = useId();
  const grouped = new Map<string, Fact[]>();
  for (const f of facts.list) {
    const g = f.name.includes(".") ? f.name.split(".")[0] : "request";
    grouped.set(g, [...(grouped.get(g) ?? []), f]);
  }
  const setFact = (name: string) => {
    const nf = facts.byName.get(name);
    const nops = nf ? opsFor(nf.type) : ops;
    const op = nops.includes(value.op) ? value.op : nops[0];
    onChange({ fact: name, op, value: nops.includes(value.op) && nf?.type === type ? value.value : defaultValue(nf, op) });
  };
  const kindOf = (o: string) => (valuelessOps.includes(o) ? "none" : o === "between" ? "range" : listOps.includes(o) ? "list" : "one");
  const setOp = (op: string) => onChange({ fact: value.fact, op, value: kindOf(op) === kindOf(value.op) ? value.value : defaultValue(fact, op) });
  const isList = listOps.includes(value.op);
  const needsValue = !valuelessOps.includes(value.op);
  const known = fact?.values;
  const arr = Array.isArray(value.value) ? value.value : value.value === undefined || value.value === "" ? [] : [value.value];
  const classish = fact?.class_set || value.fact.endsWith("classes");
  return (
    <div className="grid gap-3 rounded-control border border-border bg-card p-3 md:grid-cols-[minmax(0,1.3fr)_minmax(0,0.9fr)_minmax(0,1.6fr)_auto] md:items-start">
      <Field label={t("cond.fact")}>
        {(p) => (
          <Select {...p} value={value.fact} onChange={(e) => setFact(e.target.value)}>
            {!fact ? <option value={value.fact}>{t("cond.unknownFact", { fact: value.fact })}</option> : null}
            {[...grouped.entries()].map(([g, fs]) => (
              <optgroup key={g} label={g}>
                {fs.map((f) => (
                  <option key={f.name} value={f.name}>
                    {f.label} ({f.name})
                  </option>
                ))}
              </optgroup>
            ))}
          </Select>
        )}
      </Field>
      <Field label={t("cond.op")}>
        {(p) => (
          <Select {...p} value={value.op} onChange={(e) => setOp(e.target.value)}>
            {!ops.includes(value.op) ? <option value={value.op}>{value.op}</option> : null}
            {ops.map((o) => (
              <option key={o} value={o}>
                {t(`op.${o}` as "op.eq")}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <div>
        {needsValue ? (
          <Field label={t("cond.value")} hint={fact?.can_be_unknown ? t("cond.canBeUnknown") : undefined}>
            {(p) => {
              if (value.op === "between") {
                const [a, b] = Array.isArray(value.value) ? value.value : [0, 0];
                return (
                  <div className="flex items-center gap-2">
                    <Input {...p} type={type === "number" ? "number" : "text"} value={String(a ?? "")} onChange={(e) => onChange({ ...value, value: [type === "number" ? Number(e.target.value) : e.target.value, b ?? 0] })} />
                    <span className="text-data text-muted-foreground">{t("cond.valueTo")}</span>
                    <Input aria-label={t("cond.valueTo")} type={type === "number" ? "number" : "text"} value={String(b ?? "")} onChange={(e) => onChange({ ...value, value: [a ?? 0, type === "number" ? Number(e.target.value) : e.target.value] })} />
                  </div>
                );
              }
              if (isList && (known?.length || type === "tier")) {
                const options = type === "tier" ? tierValues : (known ?? []);
                return (
                  <div {...{ id: p.id }} role="group" aria-label={t("cond.value")} className="flex max-h-40 flex-wrap gap-x-4 gap-y-1 overflow-y-auto rounded-control border border-border p-2">
                    {options.map((o) => (
                      <label key={o} className="flex items-center gap-1.5 text-data">
                        <input type="checkbox" checked={arr.includes(o)} onChange={(e) => onChange({ ...value, value: e.target.checked ? [...arr, o] : arr.filter((x) => x !== o) })} />
                        {o}
                      </label>
                    ))}
                  </div>
                );
              }
              if (isList) {
                return (
                  <>
                    <Input {...p} list={classish ? listId : undefined} value={listText(value.value)} onChange={(e) => onChange({ ...value, value: toTokens(e.target.value, type) })} placeholder={classish ? "personal.*, payment.pan" : undefined} />
                    {classish ? (
                      <datalist id={listId}>
                        {facts.classIds.map((c) => (
                          <option key={c} value={c} />
                        ))}
                      </datalist>
                    ) : null}
                  </>
                );
              }
              if (type === "boolean") {
                return (
                  <Select {...p} value={String(value.value ?? true)} onChange={(e) => onChange({ ...value, value: e.target.value === "true" })}>
                    <option value="true">{t("cond.true")}</option>
                    <option value="false">{t("cond.false")}</option>
                  </Select>
                );
              }
              if (type === "tier") {
                return (
                  <Select {...p} value={String(value.value ?? "")} onChange={(e) => onChange({ ...value, value: e.target.value })}>
                    {tierValues.map((o) => (
                      <option key={o}>{o}</option>
                    ))}
                  </Select>
                );
              }
              if (known?.length && type !== "set") {
                return (
                  <Select {...p} value={String(value.value ?? "")} onChange={(e) => onChange({ ...value, value: e.target.value })}>
                    {!known.includes(String(value.value ?? "")) ? <option value={String(value.value ?? "")}>{String(value.value ?? "")}</option> : null}
                    {known.map((o) => (
                      <option key={o}>{o}</option>
                    ))}
                  </Select>
                );
              }
              if (type === "number") return <Input {...p} type="number" value={String(value.value ?? "")} onChange={(e) => onChange({ ...value, value: e.target.value === "" ? "" : Number(e.target.value) })} />;
              return <Input {...p} value={String(value.value ?? "")} onChange={(e) => onChange({ ...value, value: e.target.value })} />;
            }}
          </Field>
        ) : (
          <p className="pt-7 text-data text-muted-foreground">{fact?.can_be_unknown ? t("cond.canBeUnknown") : ""}</p>
        )}
      </div>
      {onRemove ? (
        <div className="md:pt-7">
          <Button size="sm" variant="ghost" onClick={onRemove} aria-label={t("cond.remove")}>
            <Trash2 className="size-4" aria-hidden />
          </Button>
        </div>
      ) : null}
    </div>
  );
}
