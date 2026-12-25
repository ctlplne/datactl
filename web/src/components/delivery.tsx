import { t } from "@/i18n";
import { deliveryMeaning, deliveryStates, deliveryTone, deliveryWords } from "@/lib/cases";
import { Badge } from "./ui";

/** What became of one message. "Accepted" is caution, never the colour of success: the person may not have it. */
export function DeliveryBadge({ state }: { state: string }) {
  return <Badge tone={deliveryTone(state)}>{deliveryWords(state)}</Badge>;
}

/** The exact words for each state, with what each one does not mean. */
export function DeliveryLegend() {
  return (
    <details className="rounded-control border border-border px-3 py-2 text-data">
      <summary className="cursor-pointer font-medium">{t("dl.legend")}</summary>
      <dl className="mt-2 grid gap-2">
        {deliveryStates.map((s) => (
          <div key={s} className="grid gap-1 sm:grid-cols-[8rem_1fr]">
            <dt>
              <DeliveryBadge state={s} />
            </dt>
            <dd className="text-muted-foreground">{deliveryMeaning(s)}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}
