import { Badge } from "@/components/ui";
import { planSentences, type CasePlan } from "@/lib/cases";
import { t } from "@/i18n";

/** A plan in plain sentences, one per step. The step that is asking now is marked. */
export function PlanSteps({ plan, current, names }: { plan: CasePlan; current?: number; names?: Record<string, string> }) {
  const lines = planSentences(plan, names);
  return (
    <ol className="grid gap-2 text-body">
      {lines.map((l, i) => (
        <li key={i} className="flex flex-wrap items-start gap-2">
          {current !== undefined && i === current - 1 && i < plan.steps.length ? <Badge tone="info">{t("cs.plan.current")}</Badge> : null}
          <span className="min-w-0 flex-1">{l}</span>
        </li>
      ))}
    </ol>
  );
}
