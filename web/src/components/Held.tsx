import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { api, type Schemas } from "@/lib/api";
import { clearHeld } from "@/lib/held";
import { t } from "@/i18n";
import { Wordmark } from "./Brand";
import { Banner } from "./feedback";
import { Button, linkButtonClass } from "./ui";

/** One calm page for everybody but platform administrators while a restored installation is held, instead of many failed panels. */
export function HeldPage() {
  const { end } = useSession();
  const q = useQuery({ queryKey: ["installation"], queryFn: () => api.get<Schemas["Installation"]>("/api/v1/installation", undefined) });
  return (
    <main id="main" className="mx-auto grid min-h-screen max-w-xl content-center gap-5 px-6 py-12">
      <Wordmark />
      <h1 className="text-display font-semibold">{t("held.title")}</h1>
      <p className="text-body text-muted-foreground">{t("held.body")}</p>
      {q.data?.restored_from ? <p className="text-body">{t("held.since", { when: new Date(q.data.restored_from).toLocaleString() })}</p> : null}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" onClick={() => { clearHeld(); window.location.reload(); }}>{t("held.again")}</Button>
        <Button onClick={async () => { try { await api.del("/api/v1/session"); } catch { /* the session may already be gone */ } end(); clearHeld(); window.location.assign("/signin"); }}>{t("held.signOut")}</Button>
      </div>
    </main>
  );
}

/** Platform administrators see this on every page until they release the installation. */
export function HeldBanner() {
  const { can } = useSession();
  const q = useQuery({ queryKey: ["installation"], queryFn: () => api.get<Schemas["Installation"]>("/api/v1/installation"), enabled: can("platform.settings"), refetchInterval: 30_000 });
  if (!q.data?.held || !can("platform.settings")) return null;
  return (
    <div className="mb-4">
      <Banner tone="caution" actions={<Link to="/settings/restore" className={linkButtonClass("primary", "sm")}>{t("held.bannerLink")}</Link>}>{t("held.banner")}</Banner>
    </div>
  );
}
