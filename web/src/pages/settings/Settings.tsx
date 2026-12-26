import { Navigate, Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Denied } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { t } from "@/i18n";
import { SigningKeys } from "@/components/SigningKeys";
import { Backups } from "./Backups";
import { Leave } from "./Leave";
import { ChannelDetail } from "./ChannelDetail";
import { Channels } from "./Channels";
import { Restore } from "./Restore";
import { SiemExport } from "./SiemExport";
import { SignInSettings } from "./SignInSettings";

function Area({ title, children }: { title: string; children: React.ReactNode }) {
  const { can } = useSession();
  return (
    <div>
      <PageHeader title={title} intro={t("nc.settingsIntro")} />
      <Tabs
        label={t("nc.settingsTitle")}
        items={[
          { to: "/settings/notifications", label: t("nav.settingsNotifications"), hidden: !can("settings.manage") },
          { to: "/settings/sign-in", label: t("sso.title"), hidden: !can("settings.manage") },
          { to: "/settings/export", label: t("nav.settingsSiem"), hidden: !can("export.manage") && !can("audit.read") },
          { to: "/settings/backups", label: t("nav.settingsBackups"), hidden: !can("platform.health") },
          { to: "/settings/restore", label: t("nav.settingsRestore"), hidden: !can("platform.settings") },
          { to: "/settings/keys", label: t("nav.settingsKeys"), hidden: !can("audit.read") },
          { to: "/settings/leave", label: t("nav.settingsLeave"), hidden: !can("tenant.export") },
        ]}
      />
      {children}
    </div>
  );
}

export function Settings() {
  const { can } = useSession();
  const first = can("settings.manage") ? "notifications" : can("export.manage") ? "export" : can("platform.health") ? "backups" : can("platform.settings") ? "restore" : can("audit.read") ? "keys" : can("tenant.export") ? "leave" : "";
  if (!first) return <Denied permission="settings.manage" />;
  const guard = (perm: string, el: React.ReactNode) => (can(perm) ? el : <Denied permission={perm} />);
  return (
    <Routes>
      <Route index element={<Navigate to={`/settings/${first}`} replace />} />
      <Route path="notifications" element={<Area title={t("nc.settingsTitle")}>{guard("settings.manage", <Channels />)}</Area>} />
      <Route path="notifications/:id" element={guard("settings.manage", <ChannelDetail />)} />
      <Route path="sign-in" element={<Area title={t("nc.settingsTitle")}>{guard("settings.manage", <SignInSettings />)}</Area>} />
      <Route path="export" element={<Area title={t("nc.settingsTitle")}>{can("export.manage") || can("audit.read") ? <SiemExport /> : <Denied permission="export.manage" />}</Area>} />
      <Route path="backups" element={<Area title={t("nc.settingsTitle")}>{guard("platform.health", <Backups />)}</Area>} />
      <Route path="keys" element={<Area title={t("nc.settingsTitle")}>{guard("audit.read", <SigningKeys />)}</Area>} />
      <Route path="leave" element={<Area title={t("nc.settingsTitle")}>{guard("tenant.export", <Leave />)}</Area>} />
      <Route path="restore" element={<Area title={t("nc.settingsTitle")}>{guard("platform.settings", <Restore />)}</Area>} />
    </Routes>
  );
}
