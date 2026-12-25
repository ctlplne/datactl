import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, Time, type Column } from "@/components/data";
import { Denied, EmptyState, ErrorState, ListSkeleton, NeedsRole } from "@/components/feedback";
import { Badge, Button, Card, CardBody, CardHeader, linkButtonClass } from "@/components/ui";
import { type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t, tn } from "@/i18n";
import { copiesOf } from "@/lib/backup";
import { DeployDialog } from "./DeployDialog";
import { GroupDialog, MoveDialog } from "./Groups";

type Group = Schemas["GatewayGroup"];
type Rollout = Schemas["Rollout"];

function protectionTone(p: string): "good" | "caution" | "bad" | "neutral" {
  return p === "protected" ? "good" : p === "degraded" ? "caution" : p === "offline" ? "bad" : "neutral";
}

export function Overview() {
  const { can } = useSession();
  const groups = useGet<Page<Group>>(can("policies.read") ? "/api/v1/gateway-groups" : null, undefined, { refetchInterval: 15000 });
  const rollouts = useGet<Page<Rollout>>(can("policies.read") ? "/api/v1/policy-rollouts" : null);
  const [editing, setEditing] = useState<"new" | Schemas["GatewayGroup"] | null>(null);
  const [moving, setMoving] = useState<Schemas["Gateway"] | null>(null);
  const [deploy, setDeploy] = useState<{ group: Group; rollback?: Rollout } | null>(null);
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  const rcols: Column<Rollout>[] = [
    { key: "when", header: t("gw.rollouts.col.when"), sticky: true, cell: (r) => <Time value={r.started_at} /> },
    { key: "group", header: t("gw.rollouts.col.group"), cell: (r) => r.group },
    { key: "kind", header: t("gw.rollouts.col.kind"), cell: (r) => t(`gw.rollouts.kind.${r.kind as "deploy"}`) },
    { key: "rev", header: t("gw.rollouts.col.revision"), cell: (r) => <Link to={`/policies/${r.policy_id}/revisions/${r.revision}`} className="text-primary underline underline-offset-2">{t("policies.revision", { n: r.revision })}</Link> },
    { key: "mode", header: t("gw.rollouts.col.mode"), hideBelow: "sm", cell: (r) => t(`mode.${r.mode as "enforce"}`) },
    { key: "reason", header: t("gw.rollouts.col.reason"), hideBelow: "md", cell: (r) => r.reason },
    {
      key: "act",
      header: <span className="sr-only">{t("action.open")}</span>,
      cell: (r) => {
        const g = groups.data?.items.find((x) => x.name === r.group);
        const isCurrent = g && g.policy_id === r.policy_id && g.revision === r.revision && g.mode === r.mode;
        return can("policies.deploy") && g && !isCurrent ? (
          <Button size="sm" onClick={() => setDeploy({ group: g, rollback: r })}>
            {t("gw.rollouts.rollbackTo")}
          </Button>
        ) : null;
      },
    },
  ];
  return (
    <div className="grid gap-6">
      <section aria-labelledby="groups-h" className="grid gap-3">
        <div>
          <h2 id="groups-h" className="text-title font-semibold">{t("gw.groups")}</h2>
          <p className="text-data text-muted-foreground">{t("gw.groups.intro")}</p>
        </div>
        {can("policies.deploy") ? <div><Button onClick={() => setEditing("new")}>{t("gg.new.button")}</Button></div> : null}
        {groups.isPending ? <Card><ListSkeleton rows={3} cols={3} /></Card> : null}
        {groups.error ? <Card><ErrorState error={groups.error} onRetry={() => groups.refetch()} compact /></Card> : null}
        {(groups.data?.items ?? []).map((g) => (
          <Card key={g.name}>
            <CardHeader
              title={g.name}
              actions={
                <>
                  <Badge tone={g.mode === "enforce" ? "good" : g.mode === "coach" ? "info" : "caution"}>{t(`mode.${g.mode}`)}</Badge>
                  {can("policies.deploy") ? <Button size="sm" aria-label={t("gg.change.label", { name: g.name })} onClick={() => setEditing(g)}>{t("gg.change.button")}</Button> : null}
                  {can("policies.deploy") && g.policy_id && g.revision ? (
                    <Button size="sm" onClick={() => setDeploy({ group: g })}>
                      {t("gw.group.deploy")}
                    </Button>
                  ) : null}
                </>
              }
            />
            <CardBody className="grid gap-4">
              {g.policy_id ? (
                <DefinitionList
                  items={[
                    { term: t("gw.group.policy"), detail: <Link to={`/policies/${g.policy_id}/revisions/${g.revision}`} className="text-primary underline underline-offset-2">{g.policy_name} · {t("policies.revision", { n: g.revision ?? 0 })}</Link> },
                    { term: t("gw.group.mode"), detail: <>{t(`mode.${g.mode}`)} <span className="text-data text-muted-foreground">{t(`mode.help.${g.mode}`)}</span></> },
                    { term: t("gw.group.onStale"), detail: t(`gw.group.onStale.${g.on_stale}`) },
                    { term: t("gw.group.updated"), detail: <><Time value={g.updated_at} /> · {t("gw.group.sequence", { n: g.sequence })}</> },
                  ]}
                />
              ) : (
                <div>
                  <p className="text-body">{t("gw.group.none")}</p>
                  <p className="mt-1 text-data text-muted-foreground">{t("gw.group.noApproved")}</p>
                  <Link to="/policies" className={`${linkButtonClass("secondary", "sm")} mt-2`}>{t("nav.policies")}</Link>
                </div>
              )}
              {!can("policies.deploy") ? <NeedsRole permission="policies.deploy" /> : null}
              <div>
                <h3 className="mb-2 text-data font-semibold">{t("gw.group.gateways")}</h3>
                {g.gateways.length === 0 ? (
                  <p className="text-data text-muted-foreground">{t("gw.group.gatewaysNone")}</p>
                ) : (
                  <ul className="grid gap-2">
                    {g.gateways.map((gw) => (
                      <li key={gw.id} className="rounded-control border border-border p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="font-medium">{gw.name}</p>
                          <span className="flex flex-wrap items-center gap-2">
                            {can("policies.deploy") && (groups.data?.items.length ?? 0) > 1 ? <Button size="sm" variant="ghost" aria-label={t("gg.move.label", { name: gw.name })} onClick={() => setMoving(gw)}>{t("gg.move.button")}</Button> : null}
                            <Badge tone={protectionTone(gw.protection)}>{t(`gw.protection.${gw.protection as "protected"}`)}</Badge>
                            <Badge tone={gw.current ? "good" : "caution"}>{gw.current ? t("gw.gateway.current") : t("gw.gateway.behind")}</Badge>
                            {gw.record_gap ? <Badge tone="bad">{t("gw.gateway.gap")}</Badge> : null}
                          </span>
                        </div>
                        <p className="mt-1 text-data text-muted-foreground">{gw.why}</p>
                        <p className="mt-1 text-caption text-muted-foreground">
                          {t("gw.gateway.contact")}: {gw.heartbeat_at ? <Time value={gw.heartbeat_at} relativeToo /> : t("gw.gateway.noContact")} · {t("gw.gateway.sequence", { n: gw.sequence })} · {t("gw.gateway.version", { v: gw.version })}
                          {gw.address ? ` · ${gw.address}` : ""}
                        </p>
                        {gw.record_gap ? <p className="mt-1 text-caption text-destructive">{t("gw.gateway.gapHelp")}</p> : null}
                        {gw.copies.length > 1 || gw.copies.some((c) => c.gone) ? <Copies copies={gw.copies} /> : null}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </CardBody>
          </Card>
        ))}
        <p className="text-data text-muted-foreground">
          {t("gw.enrolBody")} <Link to="/people/services" className="text-primary underline underline-offset-2">{t("gw.enrol")}</Link>
        </p>
      </section>
      {editing ? <GroupDialog group={editing === "new" ? undefined : editing} onClose={() => setEditing(null)} onDone={() => groups.refetch()} /> : null}
      {moving ? <MoveDialog gateway={moving} groups={groups.data?.items ?? []} onClose={() => setMoving(null)} onDone={() => groups.refetch()} /> : null}
      <Card>
        <CardHeader title={t("gw.rollouts")} />
        <DataTable rows={rollouts.data?.items ?? []} columns={rcols} rowKey={(r) => r.id} caption={t("gw.rollouts")} loading={rollouts.isPending} error={rollouts.error} onRetry={() => rollouts.refetch()} empty={<EmptyState title={t("gw.rollouts.empty")} />} />
      </Card>
      {deploy && deploy.group.policy_id ? (
        <DeployDialog
          open
          onClose={() => setDeploy(null)}
          policyId={deploy.rollback?.policy_id ?? deploy.group.policy_id}
          policyName={deploy.group.policy_name ?? ""}
          revision={deploy.rollback?.revision ?? deploy.group.revision ?? 1}
          initialGroup={deploy.group.name}
          initialMode={deploy.rollback?.mode as Group["mode"] | undefined ?? deploy.group.mode}
          rollback={!!deploy.rollback}
        />
      ) : null}
    </div>
  );
}

function Copies({ copies }: { copies: Schemas["Copy"][] }) {
  const c = copiesOf(copies);
  return (
    <div className="mt-2 grid gap-2">
      <p className="text-data font-medium">
        {tn("gw.copies", c.total)}
        {c.behind ? `, ${tn("gw.copies.behind", c.behind)}` : ""}
        {c.silent ? `, ${tn("gw.copies.silent", c.silent)}` : ""}
      </p>
      <ul className="grid gap-1.5">
        {copies.map((x) => (
          <li key={x.id} className="rounded-control bg-muted/50 px-3 py-2 text-caption">
            <span className="flex flex-wrap items-center gap-2">
              <Badge>{x.id}</Badge>
              {x.gone ? <Badge tone={x.waiting ? "bad" : "caution"}>{t("gw.copy.gone")}</Badge> : <Badge tone={x.current ? "good" : "caution"}>{x.current ? t("gw.gateway.current") : t("gw.gateway.behind")}</Badge>}
              <span>{t("gw.gateway.version", { v: x.version })} · {t("gw.gateway.sequence", { n: x.sequence })} · {x.waiting ? t("gw.copy.waiting", { n: x.waiting }) : t("gw.copy.nothingWaiting")} · {t("gw.gateway.contact")}: <Time value={x.heartbeat_at} relativeToo /></span>
            </span>
            {x.gone && x.waiting ? <span className="mt-1 block text-destructive">{t("gw.copy.lostHelp", { n: x.waiting })}</span> : x.gone ? <span className="mt-1 block text-muted-foreground">{t("gw.copy.goneHelp")}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
