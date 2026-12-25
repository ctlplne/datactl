import { useQuery } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { Link } from "react-router-dom";
import { api, type Schemas } from "@/lib/api";
import { t } from "@/i18n";
import { cn, linkButtonClass } from "./ui";

type Inbox = Schemas["Inbox"];

/** The bell in the header: how many messages the person has not read. */
export function InboxBell() {
  const q = useQuery({ queryKey: ["inbox-unread"], queryFn: () => api.get<Inbox>("/api/v1/notify/inbox", { limit: 1, unread: true }), refetchInterval: 30_000, staleTime: 10_000 });
  const n = q.data?.unread ?? 0;
  return (
    <Link to="/inbox" aria-label={n ? t("nav.inboxUnread", { n }) : t("nav.inboxNone")} className={cn(linkButtonClass("ghost", "sm"), "relative h-10 px-2.5")}>
      <Bell className="size-5" aria-hidden />
      {n ? <span aria-hidden className="absolute -top-0.5 -right-0.5 min-w-5 rounded-full bg-primary px-1 text-center text-caption font-semibold text-primary-foreground">{n > 99 ? "99+" : n}</span> : null}
    </Link>
  );
}
