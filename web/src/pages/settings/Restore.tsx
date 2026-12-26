import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Banner, ErrorState, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Mono, Textarea, linkButtonClass } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { endedTotal, newerGateways } from "@/lib/backup";
import { formatNumber, formatTime } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t, tn, type MessageKey } from "@/i18n";

type Review = Schemas["Review"];
const endedKeys = ["api_tokens", "invitations", "link_offers", "provisioning_credentials", "task_grants", "messages", "mail_decisions", "privacy_packages", "evidence_bundles", "approved_changes", "paused_changes"] as const;

export function Restore() {
  const qc = useQueryClient();
  const q = useGet<Review>("/api/v1/installation/restore");
  const [note, setNote] = useState("");
  const [older, setOlder] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [released, setReleased] = useState(false);
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const r = q.data as Review;
  if (released) {
    return (
      <div className="grid gap-4">
        <Banner tone="good" title={t("rs.done")}><p>{t("rs.doneBody")}</p></Banner>
        <div><Link to="/" className={linkButtonClass("primary")}>{t("rs.doneNext")}</Link></div>
      </div>
    );
  }
  if (!r.held) {
    return <Banner tone="info" title={t("rs.notHeld")}><p>{t("rs.notHeldBody")}</p></Banner>;
  }
  const tenants = r.tenants;
  const newer = r.newer_policy;
  return (
    <div className="grid gap-5">
      <p className="max-w-3xl text-body text-muted-foreground">{t("rs.intro")}</p>
      <Banner tone="caution">
        <p className="font-medium">{t("rs.held", { when: formatTime(r.restored_at, { seconds: true }) })}</p>
        <p>{t("rs.heldBody")}</p>
      </Banner>
      {r.restored_from ? (
        <Card>
          <CardHeader title={t("rs.moment", { when: formatTime(r.restored_from, { seconds: true }) })} description={t("rs.momentBody")} />
        </Card>
      ) : null}
      <Card>
        <CardHeader title={t("rs.ended")} description={t("rs.endedBody")} />
        <CardBody>
          {endedTotal(r.ended) ? (
            <dl className="grid gap-2 sm:grid-cols-2">
              {endedKeys.map((k) => (
                <div key={k} className="flex justify-between gap-3 border-b border-border py-1.5">
                  <dt className="text-data">{t(`rs.ended.${k}`)}</dt>
                  <dd className="text-data font-medium tabular-nums">{formatNumber(r.ended[k] ?? 0)}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="text-data text-muted-foreground">{t("rs.ended.none")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("rs.list")} description={t("rs.listIntro")} />
        <CardBody className="grid gap-6">
          {tenants.map((x) => (
            <section key={x.slug} className="grid gap-3" aria-label={t("rs.tenant", { slug: x.slug })}>
              <h3 className="text-title font-semibold">{t("rs.tenant", { slug: x.slug })}</h3>
              <ol className="grid gap-3 text-body">
                {([
                  ["rs.q1", tn("rs.q1do", x.active_people, { admins: tn("rs.admins", x.administrators) })],
                  ["rs.q2", tn("rs.q2do", x.active_agents)],
                  ["rs.q3", t("rs.q3do")],
                  ["rs.q4", tn("rs.q4do", x.paused_changes)],
                  ["rs.q5", tn("rs.q5do", x.sources, { scanned: formatNumber(x.scanned_since) })],
                ] satisfies [MessageKey, string][]).map(([q1, detail]) => (
                  <li key={q1} className="rounded-control border border-border p-3">
                    <p className="font-medium">{t(q1)}</p>
                    <p className="text-data text-muted-foreground">{detail}</p>
                    {q1 === "rs.q3" ? (
                      <div className="mt-2 grid gap-1 text-data">
                        <p className="font-medium">{t("rs.gateways")}</p>
                        {x.gateways.length ? (
                          <ul className="grid gap-1">
                            {x.gateways.map((g) => (
                              <li key={g.id} className="flex flex-wrap items-center gap-2">
                                <Mono>{g.id}</Mono>
                                {g.seen_at ? t("rs.gw", { seq: g.sequence, known: g.known_sequence }) : (
                                  <Badge tone="caution">{t("rs.gwUnknown")}</Badge>
                                )}
                                {g.newer ? <Badge tone="caution">{t("rs.gwNewer")}</Badge> : null}
                              </li>
                            ))}
                          </ul>
                        ) : <p>{t("rs.noGateways")}</p>}
                        {x.gateways.length > 0 && x.gateways.every((g) => g.seen_at) && !newerGateways(x).length ? <p className="text-muted-foreground">{t("rs.q3none")}</p> : null}
                      </div>
                    ) : null}
                  </li>
                ))}
              </ol>
              <p className="text-caption text-muted-foreground">
                {t("rs.audit", { n: formatNumber(x.last_audit_record) })} {x.known_audit_record ? t("rs.auditKnown", { n: formatNumber(x.known_audit_record) }) : ""}
              </p>
            </section>
          ))}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("rs.release")} description={t("rs.releaseIntro")} />
        <CardBody className="grid max-w-2xl gap-4">
          <Field label={t("rs.note")} hint={t("rs.noteHint")}>{(p) => <Textarea {...p} rows={4} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />}</Field>
          {newer ? (
            <Banner tone="caution" title={t("rs.older")}>
              <p>{t("rs.olderBody")}</p>
              <Checkbox label={t("rs.olderCheck")} checked={older} onChange={(e) => setOlder(e.target.checked)} />
            </Banner>
          ) : null}
          <div>
            <Button variant="primary" disabled={note.trim().length < 3 || (newer && !older)} onClick={() => setConfirming(true)}>{t("rs.release")}</Button>
          </div>
        </CardBody>
      </Card>
      {confirming ? (
        <FormDialog
          title={t("rs.releaseConfirm")}
          submitLabel={t("rs.release")}
          onClose={() => setConfirming(false)}
          onSubmit={async () => {
            await api.post("/api/v1/installation/release", { note: note.trim(), ...(newer ? { accept_older_policy: older } : {}) });
            await qc.invalidateQueries();
            setConfirming(false);
            setReleased(true);
          }}
        >
          <p className="text-body">{t("rs.releaseConfirmBody")}</p>
          {newer ? <p className="text-data text-muted-foreground">{t("rs.olderBody")}</p> : null}
        </FormDialog>
      ) : null}
    </div>
  );
}
