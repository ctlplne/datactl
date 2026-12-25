import { Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Denied } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { t } from "@/i18n";
import { Agents } from "./Agents";
import { Decisions } from "./Decisions";
import { Destinations } from "./Destinations";
import { Grants } from "./Grants";
import { Overview } from "./Overview";
import { RoutesPage } from "./RoutesPage";

export function Gateway() {
  const { can } = useSession();
  if (!(can("policies.read") || can("agents.read") || can("decisions.read"))) return <Denied permission="policies.read" />;
  return (
    <div>
      <PageHeader title={t("gateway.title")} intro={t("gateway.intro")} />
      <Tabs
        label={t("gateway.nav")}
        items={[
          { to: "/gateway", label: t("gateway.tab.overview"), end: true },
          { to: "/gateway/agents", label: t("gateway.tab.agents") },
          { to: "/gateway/grants", label: t("gateway.tab.grants") },
          { to: "/gateway/destinations", label: t("gateway.tab.destinations") },
          { to: "/gateway/routes", label: t("gateway.tab.routes") },
          { to: "/gateway/decisions", label: t("gateway.tab.decisions") },
        ]}
      />
      <Routes>
        <Route index element={<Overview />} />
        <Route path="agents" element={<Agents />} />
        <Route path="grants" element={<Grants />} />
        <Route path="destinations" element={<Destinations />} />
        <Route path="routes" element={<RoutesPage />} />
        <Route path="decisions" element={<Decisions />} />
      </Routes>
    </div>
  );
}
