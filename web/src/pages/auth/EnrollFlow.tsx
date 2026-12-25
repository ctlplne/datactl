import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { CopyButton, SecretBlock } from "@/components/data";
import { InlineError } from "@/components/feedback";
import { QrCode } from "@/components/QrCode";
import { Button, Checkbox, Field, Input } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { t } from "@/i18n";
import { sessionKey } from "@/auth/session";

type Enrollment = { secret: string; uri: string };

/**
 * Creates an authenticator secret, shows it as a QR code and as text, checks the
 * first code, and then shows the recovery codes once. Used by first run setup,
 * forced setup and the account page.
 */
export function EnrollFlow({ onDone, onStage }: { onDone: () => void; onStage?: (s: "scan" | "recovery") => void }) {
  const qc = useQueryClient();
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      setEnrollment(await api.post<Enrollment>("/api/v1/session/factor/enroll"));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    onStage?.(codes ? "recovery" : "scan");
  }, [codes, onStage]);

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const out = await api.post<{ codes: string[] }>("/api/v1/session/factor/confirm", { code: code.trim() });
      setCodes(out.codes);
    } catch (err) {
      setError(err instanceof ApiError && (err.code === "wrong_credentials" || err.status === 401) ? new Error(t("enroll.wrong")) : err);
    } finally {
      setBusy(false);
    }
  };

  if (codes) {
    return (
      <div className="grid gap-4">
        <h2 className="text-title font-semibold">{t("enroll.recoveryTitle")}</h2>
        <p className="text-body">{t("enroll.recoveryIntro")}</p>
        <ul aria-label={t("enroll.recoveryList")} className="grid grid-cols-2 gap-2 rounded-control border border-border bg-muted p-3 font-mono text-data select-all">
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <div>
          <CopyButton value={codes.join("\n")} label={t("enroll.recoveryCopy")} />
        </div>
        <Checkbox label={t("enroll.recoverySaved")} checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <div>
          <Button
            variant="primary"
            disabled={!saved}
            onClick={async () => {
              await qc.invalidateQueries({ queryKey: sessionKey });
              onDone();
            }}
          >
            {t("enroll.recoveryDone")}
          </Button>
        </div>
      </div>
    );
  }

  if (!enrollment) {
    return (
      <div className="grid gap-4">
        {error ? <InlineError error={error} /> : null}
        <div>
          <Button variant="primary" onClick={create} loading={busy}>
            {t("enroll.start")}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <form onSubmit={confirm} className="grid gap-5">
      <div className="grid gap-3">
        <h2 className="text-title font-semibold">{t("enroll.step1")}</h2>
        <div className="flex flex-wrap items-start gap-5">
          <QrCode text={enrollment.uri} label={t("enroll.qrLabel")} />
          <div className="min-w-0 flex-1">
            <SecretBlock value={enrollment.secret} label={t("enroll.orType")} />
            <p className="mt-2 text-caption text-muted-foreground">{t("enroll.secretHelp")}</p>
          </div>
        </div>
      </div>
      <div className="grid gap-3">
        <h2 className="text-title font-semibold">{t("enroll.step2")}</h2>
        <Field label={t("enroll.code")}>{(p) => <Input {...p} name="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required minLength={6} maxLength={8} />}</Field>
        {error ? <InlineError error={error} /> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" loading={busy} disabled={code.trim().length < 6}>
            {t("enroll.confirm")}
          </Button>
          <Button variant="ghost" onClick={create}>
            {t("enroll.restart")}
          </Button>
        </div>
      </div>
    </form>
  );
}
