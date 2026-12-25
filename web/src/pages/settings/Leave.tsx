import { Download } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { CopyButton, Time } from "@/components/data";
import { Banner, Denied, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { Badge, Button, Card, CardBody, CardHeader, Mono, ScrollRegion } from "@/components/ui";
import { ApiError, askStepUp, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t, tn } from "@/i18n";

type Report = Schemas["LeavingReport"];

function Statement({ label, text }: { label: string; text: string }) {
  return (
    <div className="grid gap-1.5">
      <p className="text-data font-medium">{label}</p>
      <ScrollRegion as="pre" label={label} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data whitespace-pre-wrap break-all">{text}</ScrollRegion>
      <div><CopyButton value={text} /></div>
    </div>
  );
}

export function Leave() {
  const { can } = useSession();
  const q = useGet<Report>(can("tenant.export") ? "/api/v1/leaving" : null);
  if (!can("tenant.export")) return <Denied permission="tenant.export" />;
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const r = q.data as Report;
  return (
    <div className="grid gap-5">
      <p className="max-w-3xl text-body text-muted-foreground">{t("lv.intro")}</p>
      <Banner tone="info" title={t("lv.never")}><p>{t("lv.neverBody")}</p></Banner>
      <p className="text-data text-muted-foreground">{t("lv.madeAt")} <Time value={r.made_at} relativeToo /></p>

      <Card>
        <CardHeader title={t("lv.s1")} description={t("lv.s1Help")} />
        <CardBody>
          {r.unfinished.length ? (
            <ul className="grid gap-2">
              {r.unfinished.map((u) => (
                <li key={u.type + u.id} className="flex flex-wrap items-center gap-2 text-body"><Badge>{t(`lv.type.${u.type}`)}</Badge>{u.title}<span className="text-data text-muted-foreground">{u.state}</span>{u.until ? <Time value={u.until} /> : null}</li>
              ))}
            </ul>
          ) : <p className="text-data text-muted-foreground">{t("lv.none")}</p>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("lv.s2")} description={t("lv.s2Help")} />
        <CardBody className="grid gap-3">
          {r.routes.length ? r.routes.map((x) => (
            <div key={x.id} className="rounded-control border border-border p-3 text-data">
              <p className="flex flex-wrap items-center gap-2 text-body font-medium">{x.name} <Badge>{x.kind}</Badge>{x.enforced ? <Badge tone="caution">{t("lv.enforced")}</Badge> : null}</p>
              <p>{t("lv.route.now", { path: x.path })} <Mono>{x.path}</Mono></p>
              <p>{t("lv.route.to")} <Mono className="break-all">{x.upstream}</Mono></p>
              {x.agents?.length ? <p>{t("lv.route.agents")} {x.agents.join(", ")}</p> : null}
              {x.credential ? <p className="text-muted-foreground">{t("lv.route.credential", { from: x.credential })}</p> : null}
            </div>
          )) : <p className="text-data text-muted-foreground">{t("lv.none")}</p>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("lv.s3")} description={t("lv.s3Help")} />
        <CardBody className="grid gap-4">
          {r.changes_in_force.length ? r.changes_in_force.map((c) => (
            <div key={c.change} className="grid gap-2 rounded-control border border-border p-3">
              <p className="text-body font-medium"><Link to={`/changes/${c.change}`} className="text-primary underline underline-offset-2">{c.title}</Link> <span className="font-normal text-muted-foreground">{c.source}</span></p>
              <p className="text-data">{c.what}</p>
              {c.expired ? <Badge tone="good">{t("lv.expired")}</Badge> : c.undo ? <Statement label={t("lv.undo")} text={c.undo} /> : null}
            </div>
          )) : <p className="text-data text-muted-foreground">{t("lv.none")}</p>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("lv.s4")} description={t("lv.s4Help")} />
        <CardBody className="grid gap-5">
          {r.sources.map((s) => (
            <section key={s.id} className="grid gap-3" aria-label={s.name}>
              <h3 className="text-title font-semibold">{s.name} <Badge>{s.kind}</Badge></h3>
              {s.steps.length ? s.steps.map((x, i) => (
                <div key={i} className="grid gap-1.5">
                  <p className="text-body font-medium">{x.title}</p>
                  {x.where ? <p className="text-data text-muted-foreground">{x.where}</p> : null}
                  {x.note ? <p className="text-data">{x.note}</p> : null}
                  {x.script ? <Statement label={x.title} text={x.script} /> : null}
                </div>
              )) : <p className="text-data text-muted-foreground">{t("lv.none")}</p>}
            </section>
          ))}
          {!r.sources.length ? <p className="text-data text-muted-foreground">{t("lv.none")}</p> : null}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("lv.s5")} description={t("lv.s5Help")} />
        <CardBody>
          {r.connected.length ? (
            <ul className="grid gap-2">
              {r.connected.map((c) => (
                <li key={c.type + c.id} className="text-body"><Badge>{t(`lv.conn.${c.type}`)}</Badge> <span className="font-medium">{c.name}</span> <span className="text-data text-muted-foreground">{c.what}{c.where ? `, ${c.where}` : ""}</span></li>
              ))}
            </ul>
          ) : <p className="text-data text-muted-foreground">{t("lv.none")}</p>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("lv.s6")} />
        <CardBody>
          <ul className="list-disc pl-5 text-body">{r.keep.map((k) => <li key={k}>{k}</li>)}</ul>
          <p className="mt-2 text-data text-muted-foreground">{tn("lv.keepKeys", 1)} <Link to="/settings/keys" className="text-primary underline underline-offset-2">{t("lv.keysLink")}</Link></p>
        </CardBody>
      </Card>

      <Export />
    </div>
  );
}

const url = "/api/v1/leaving/export";

function Export() {
  const { session } = useSession();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [started, setStarted] = useState(false);
  const start = async () => {
    setBusy(true);
    setErr(null);
    try {
      if (!session?.step_up_fresh) await askStepUp();
      // Ask once, and let go at once, so that a refusal is shown here and not as a page of JSON in the browser.
      const ctl = new AbortController();
      const res = await fetch(url, { signal: ctl.signal, credentials: "same-origin" });
      if (!res.ok) {
        let body: Record<string, unknown> = {};
        try {
          body = (await res.json()) as Record<string, unknown>;
        } catch {
          /* no body */
        }
        throw new ApiError(res.status, body, res.headers.get("X-Request-Id") ?? "");
      }
      ctl.abort();
      const a = document.createElement("a");
      a.href = url;
      a.download = "";
      document.body.append(a);
      a.click();
      a.remove();
      setStarted(true);
    } catch (e) {
      if (!(e instanceof DOMException && e.name === "AbortError")) setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const busyCode = err instanceof ApiError && err.code === "too_many_exports";
  return (
    <Card>
      <CardHeader title={t("lv.export")} description={t("lv.exportIntro")} />
      <CardBody className="grid gap-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <h3 className="text-data font-semibold">{t("lv.in")}</h3>
            <ul className="list-disc pl-5 text-data"><li>{t("lv.in1")}</li><li>{t("lv.in2")}</li><li>{t("lv.in3")}</li></ul>
          </div>
          <div>
            <h3 className="text-data font-semibold">{t("lv.out")}</h3>
            <ul className="list-disc pl-5 text-data"><li>{t("lv.out1")}</li><li>{t("lv.out2")}</li></ul>
            <p className="mt-1 text-caption text-muted-foreground">{t("lv.outWhy")}</p>
          </div>
        </div>
        <p className="text-data text-muted-foreground">{t("lv.exportTime")}</p>
        <div><Button variant="primary" loading={busy} onClick={() => void start()}><Download className="size-4" aria-hidden />{t("lv.download")}</Button></div>
        {busyCode ? <Banner tone="caution"><p>{t("lv.tooMany")}</p></Banner> : <InlineError error={err} />}
        {started ? <Banner tone="info" title={t("lv.started")}><p>{t("lv.startedBody")}</p><p>{t("lv.broken")}</p><Statement label={t("lv.verify")} text="datactl-verify datactl-export-….zip --key datactl.pub" /></Banner> : null}
      </CardBody>
    </Card>
  );
}
