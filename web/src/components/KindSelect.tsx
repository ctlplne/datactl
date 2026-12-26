import { Field, Select } from "@/components/ui";
import { principalKinds } from "@/lib/principalKinds";
import { t } from "@/i18n";

export function KindSelect({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) {
  return (
    <Field label={label}>
      {(p) => (
        <Select {...p} value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">{t("filter.any")}</option>
          {principalKinds.map((k) => <option key={k} value={k}>{t(`oa.kind.${k}`)}</option>)}
        </Select>
      )}
    </Field>
  );
}
