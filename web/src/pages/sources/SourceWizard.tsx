import { useQueryClient } from "@tanstack/react-query";
import { Check } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Banner, Denied, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Button, Card, CardBody, RadioOption, cn, linkButtonClass } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";
import { emptyDraft, toInput, validateDraft, type Draft } from "./draft";
import { ConnectionSection, LoadSection, ScopeSection } from "./sections";
import { CheckPanel, type Source } from "./shared";
import { DefinitionList } from "@/components/data";

const steps = ["type", "connect", "scope", "load", "review"] as const;
type Step = (typeof steps)[number];

export function SourceWizard() {
  const { can } = useSession();
  const nav = useNavigate();
  const qc = useQueryClient();
  const connectors = useGet<Page<Schemas["Descriptor"]>>(can("sources.manage") ? "/api/v1/connectors" : null);
  const sites = useGet<Page<Schemas["Site"]>>(can("sources.manage") ? "/api/v1/sites" : null);
  const [step, setStep] = useState<Step>("type");
  const [draft, setDraft] = useState<Draft>(() => emptyDraft());
  const [tried, setTried] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<Source | null>(null);
  const [check, setCheck] = useState<Schemas["CheckResult"] | null>(null);
  const [scanning, setScanning] = useState(false);

  const desc = useMemo(() => connectors.data?.items.find((c) => c.kind === draft.kind), [connectors.data, draft.kind]);
  if (!can("sources.manage")) return <Denied permission="sources.manage" />;
  if (connectors.isPending) return <PageSkeleton />;
  if (connectors.error) return <ErrorState error={connectors.error} onRetry={() => connectors.refetch()} />;
  const problems = validateDraft(draft, desc, false);
  const idx = steps.indexOf(step);

  const pick = (d: Schemas["Descriptor"]) => setDraft(() => emptyDraft(d));
  const go = (s: Step) => {
    setTried(false);
    setStep(s);
  };
  const next = () => {
    if (step === "connect" && Object.keys(problems.connect).length) return setTried(true);
    if (step === "load" && Object.keys(problems.load).length) return setTried(true);
    go(steps[idx + 1]);
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      let src = saved;
      if (!src) {
        src = await api.post<Source>("/api/v1/sources", toInput(draft));
        setSaved(src);
        setDraft((d) => ({ ...d, version: src!.version }));
        void qc.invalidateQueries({ queryKey: ["/api/v1/sources"] });
      }
      setCheck(await api.post<Schemas["CheckResult"]>(`/api/v1/sources/${src.id}/check`));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const scan = async () => {
    if (!saved) return;
    setScanning(true);
    setError(null);
    try {
      await api.post(`/api/v1/sources/${saved.id}/scans`, { kind: "full" });
      void qc.invalidateQueries({ queryKey: ["/api/v1/sources"] });
      nav(`/sources/${saved.id}`);
    } catch (e) {
      setError(e);
      setScanning(false);
    }
  };

  return (
    <div>
      <PageHeader title={t("wizard.title")} intro={t("wizard.intro")} crumbs={[{ to: "/sources", label: t("nav.sources") }]} />
      <ol aria-label={t("wizard.steps")} className="mb-5 flex flex-wrap gap-x-4 gap-y-2">
        {steps.map((s, i) => (
          <li key={s} aria-current={s === step ? "step" : undefined} className={cn("flex items-center gap-2 text-data", s === step ? "font-semibold text-foreground" : "text-muted-foreground")}>
            <span className={cn("grid size-6 place-items-center rounded-full border text-caption", i < idx ? "border-primary bg-primary text-primary-foreground" : s === step ? "border-primary text-primary" : "border-border")}>
              {i < idx ? <Check className="size-3.5" aria-hidden /> : i + 1}
            </span>
            {t(`wizard.step.${s}`)}
          </li>
        ))}
      </ol>
      <p className="sr-only" aria-live="polite">
        {t("wizard.stepOf", { n: idx + 1, total: steps.length, name: t(`wizard.step.${step}`) })}
      </p>
      <Card>
        <CardBody className="grid gap-6">
          {step === "type" ? (
            <fieldset className="grid gap-3">
              <legend className="mb-1 text-title font-semibold">{t("wizard.type.heading")}</legend>
              {connectors.data.items.length === 0 ? <p>{t("wizard.type.noConnectors")}</p> : null}
              {connectors.data.items.map((c) => (
                <RadioOption
                  key={c.kind}
                  name="kind"
                  checked={draft.kind === c.kind}
                  onChange={() => pick(c)}
                  title={c.title}
                  help={
                    <>
                      {c.summary}
                      <span className="mt-2 block text-caption">
                        {t("wizard.type.operations")}: {c.operations.filter((o) => o.support !== "no").map((o) => o.name).join(", ")}
                      </span>
                    </>
                  }
                />
              ))}
            </fieldset>
          ) : null}
          {step === "connect" && desc ? <ConnectionSection desc={desc} draft={draft} set={(fn) => setDraft(fn)} problems={tried ? problems.connect : {}} sites={sites.data?.items ?? []} /> : null}
          {step === "scope" && desc ? <ScopeSection desc={desc} draft={draft} set={(fn) => setDraft(fn)} /> : null}
          {step === "load" ? <LoadSection draft={draft} set={(fn) => setDraft(fn)} problems={tried ? problems.load : {}} /> : null}
          {step === "review" && desc ? (
            <div className="grid gap-5">
              <div>
                <h2 className="mb-2 text-title font-semibold">{t("wizard.review.summary")}</h2>
                <DefinitionList
                  items={[
                    { term: t("wizard.connect.name"), detail: draft.name },
                    { term: desc.title, detail: draft.settings.hosts ?? "" },
                    { term: t("wizard.scope.mode"), detail: t(`wizard.scope.mode.${draft.read_mode as "sample"}`) },
                    { term: t("wizard.load.schedule"), detail: t(`wizard.load.schedule.${draft.schedule as "manual"}`) },
                  ]}
                />
              </div>
              {!saved ? (
                <Banner tone="info" title={t("wizard.review.saveFirst")}>
                  <p>{t("wizard.review.saveFirstBody")}</p>
                </Banner>
              ) : (
                <Banner tone="good">{t("wizard.review.saved")}</Banner>
              )}
              {check ? <CheckPanel result={check} /> : null}
            </div>
          ) : null}
          {error ? <ErrorWithFields error={error} /> : null}
          <div className="flex flex-wrap justify-between gap-2 border-t border-border pt-4">
            <div>
              {idx > 0 && !saved ? (
                <Button onClick={() => go(steps[idx - 1])}>{t("action.back")}</Button>
              ) : idx > 0 && saved && step !== "review" ? (
                <Button onClick={() => go(steps[idx - 1])}>{t("action.back")}</Button>
              ) : null}
              {step === "review" && saved ? (
                <Link to={`/sources/${saved.id}/edit`} className={linkButtonClass("ghost")}>
                  {t("wizard.review.edit")}
                </Link>
              ) : null}
            </div>
            <div className="flex flex-wrap gap-2">
              {step === "review" ? (
                check ? (
                  <>
                    <Link to={saved ? `/sources/${saved.id}` : "/sources"} className={linkButtonClass("secondary")}>
                      {t("wizard.review.later")}
                    </Link>
                    {can("sources.scan") ? (
                      <Button variant="primary" onClick={scan} loading={scanning}>
                        {t("wizard.review.startScan")}
                      </Button>
                    ) : null}
                  </>
                ) : (
                  <Button variant="primary" onClick={save} loading={busy}>
                    {t("wizard.review.save")}
                  </Button>
                )
              ) : (
                <Button variant="primary" onClick={next} disabled={step === "type" && !draft.kind}>
                  {t("action.next")}
                </Button>
              )}
            </div>
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

/** A failed save keeps the form. Field messages from the server are listed with the general one. */
export function ErrorWithFields({ error }: { error: unknown }) {
  const e = error instanceof ApiError ? error : undefined;
  return (
    <div className="grid gap-2">
      <InlineError error={error} />
      {e && e.errors.length ? (
        <ul className="list-disc pl-5 text-data text-destructive">
          {e.errors.map((x, i) => (
            <li key={i}>
              {x.location ? `${x.location.replace(/^body\./, "")}: ` : ""}
              {x.message}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
