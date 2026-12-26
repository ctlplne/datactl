import { Banner } from "@/components/feedback";
import { formatTime } from "@/lib/format";
import { t } from "@/i18n";

/** The source did not let datactl read these permissions again: what is shown is what was last known. */
export function Unconfirmed({ since }: { since?: string }) {
  if (!since) return null;
  return (
    <Banner tone="caution" title={t("uc.title")}>
      <p>{t("uc.body", { since: formatTime(since) })}</p>
    </Banner>
  );
}
