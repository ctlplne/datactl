import { Route, Routes } from "react-router-dom";
import { PageHeader, Tabs } from "@/components/page";
import { t } from "@/i18n";
import { CampaignDetail, CampaignList } from "./Campaigns";
import { Queue } from "./Queue";

export function Reviews() {
  return (
    <Routes>
      <Route index element={<Area><Queue /></Area>} />
      <Route path="campaigns" element={<Area><CampaignList /></Area>} />
      <Route path="campaigns/:campaign" element={<CampaignDetail />} />
    </Routes>
  );
}

function Area({ children }: { children: React.ReactNode }) {
  return (
    <div>
      <PageHeader title={t("rv.title")} intro={t("rv.intro")} />
      <Tabs label={t("rv.nav")} items={[{ to: "/reviews", label: t("rv.tab.queue"), end: true }, { to: "/reviews/campaigns", label: t("rv.tab.campaigns") }]} />
      {children}
    </div>
  );
}
