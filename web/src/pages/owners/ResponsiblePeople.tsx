import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Time } from "@/components/data";
import { ErrorState } from "@/components/feedback";
import { Button, Card, CardBody, CardHeader, Skeleton } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";
import { ProposeOwnerDialog, type TargetType } from "./ProposeOwner";

const order = ["owner", "deputy", "custodian", "responder"] as const;

/** Who answers for a source or an object, in the order they are asked, with where each responsibility comes from. */
export function ResponsiblePeople({ type, id, name }: { type: TargetType; id: string; name: string }) {
  const { can } = useSession();
  const q = useGet<Schemas["ResponsiblePeople"]>(can("inventory.read") ? "/api/v1/stewardships/route" : null, { target_type: type, target_id: id });
  const [open, setOpen] = useState(false);
  if (!can("inventory.read")) return null;
  const none = q.data && order.every((r) => !q.data?.[r]);
  return (
    <Card>
      <CardHeader title={t("ow.route.title")} description={t("ow.route.intro")} actions={<Button size="sm" onClick={() => setOpen(true)}>{t("ow.route.propose")}</Button>} />
      <CardBody>
        {q.isPending ? (
          <Skeleton className="h-16" />
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} compact />
        ) : none ? (
          <div>
            <p className="text-body font-medium">{t("ow.route.noOne")}</p>
            <p className="text-data text-muted-foreground">{t("ow.route.noOneBody")}</p>
          </div>
        ) : (
          <dl className="grid gap-3 sm:grid-cols-2">
            {order.map((r) => {
              const p = q.data?.[r];
              return (
                <div key={r}>
                  <dt className="text-data font-medium text-muted-foreground">{t(`ow.role.${r}`)}</dt>
                  <dd className="text-body">
                    {p ? (
                      <>
                        {p.name}
                        {p.via ? <span className="block text-caption text-muted-foreground">{t("ow.route.via", { via: p.via })}</span> : null}
                        {p.away_until ? <span className="block text-caption text-caution">{t("ow.route.away", { when: "" })}<Time value={p.away_until} /></span> : null}
                      </>
                    ) : (
                      <span className="text-muted-foreground">{t("ow.route.none")}</span>
                    )}
                  </dd>
                </div>
              );
            })}
          </dl>
        )}
        {none ? <p className="mt-3 text-caption"><Link to="/ownership/unowned" className="text-primary underline underline-offset-2">{t("ow.route.queue")}</Link></p> : null}
      </CardBody>
      {open ? <ProposeOwnerDialog target={{ type, id, name }} onClose={() => { setOpen(false); void q.refetch(); }} /> : null}
    </Card>
  );
}
