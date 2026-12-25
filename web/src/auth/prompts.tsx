import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Dialog } from "@/components/Dialog";
import { InlineError } from "@/components/feedback";
import { Button, Field, Input } from "@/components/ui";
import { ApiError, request, setApiHooks } from "@/lib/api";
import { t } from "@/i18n";
import { sessionKey, type SessionBody } from "./session";

interface Pending {
  resolve: () => void;
  reject: (e: Error) => void;
}

/**
 * Registers the two recoveries the client can ask for in the middle of a request:
 * confirming the second factor, and signing in again after the session ended.
 * Both keep the page that asked mounted, so a half-filled form survives.
 */
export function PromptHost({ children }: { children: ReactNode }) {
  const [step, setStep] = useState<Pending | null>(null);
  const [reauth, setReauth] = useState<Pending | null>(null);
  const stepRef = useRef<Promise<void> | null>(null);
  const reauthRef = useRef<Promise<void> | null>(null);

  const askStepUp = useCallback(() => {
    if (!stepRef.current) {
      stepRef.current = new Promise<void>((resolve, reject) => setStep({ resolve, reject })).finally(() => {
        stepRef.current = null;
        setStep(null);
      });
    }
    return stepRef.current;
  }, []);
  const askReauth = useCallback(() => {
    if (!reauthRef.current) {
      reauthRef.current = new Promise<void>((resolve, reject) => setReauth({ resolve, reject })).finally(() => {
        reauthRef.current = null;
        setReauth(null);
      });
    }
    return reauthRef.current;
  }, []);

  useEffect(() => {
    setApiHooks({ stepUp: askStepUp, reauthenticate: askReauth });
  }, [askStepUp, askReauth]);

  return (
    <>
      {children}
      <StepUpDialog pending={step} />
      <ReauthDialog pending={reauth} />
    </>
  );
}

function StepUpDialog({ pending }: { pending: Pending | null }) {
  const qc = useQueryClient();
  const [code, setCode] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (pending) {
      setCode("");
      setError(null);
    }
  }, [pending]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // This call must not itself trigger another step-up prompt.
      const body = await request<SessionBody>("POST", "/api/v1/session/factor", { body: { code: code.trim() }, idempotent: false, recover: false });
      qc.setQueryData(sessionKey, body);
      pending?.resolve();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const cancel = () => pending?.reject(new ApiError(403, { code: "step_up_cancelled", title: "Not confirmed", detail: t("stepup.cancelled") }));
  return (
    <Dialog open={!!pending} onClose={cancel} title={t("stepup.title")}>
      <form onSubmit={submit} className="grid gap-4">
        <p className="text-body">{t("stepup.body")}</p>
        <Field label={t("stepup.code")}>
          {(p) => <Input {...p} value={code} onChange={(e) => setCode(e.target.value)} inputMode="text" autoComplete="one-time-code" required minLength={6} maxLength={20} />}
        </Field>
        {error ? <InlineError error={error instanceof ApiError && error.code === "wrong_credentials" ? new Error(t("stepup.wrong")) : error} /> : null}
        <div className="flex justify-end gap-2">
          <Button onClick={cancel}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={code.trim().length < 6}>
            {t("stepup.submit")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function ReauthDialog({ pending }: { pending: Pending | null }) {
  const qc = useQueryClient();
  const previous = qc.getQueryData<SessionBody | null>(sessionKey);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (pending) {
      setEmail(qc.getQueryData<SessionBody | null>(sessionKey)?.user.email ?? previous?.user.email ?? "");
      setPassword("");
      setCode("");
      setNeedCode(false);
      setError(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pending]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      let body: SessionBody;
      if (!needCode) {
        body = await request<SessionBody>("POST", "/api/v1/session", { body: { email, password, tenant: qc.getQueryData<SessionBody | null>(sessionKey)?.tenant.slug }, idempotent: false, recover: false });
      } else {
        body = await request<SessionBody>("POST", "/api/v1/session/factor", { body: { code: code.trim() }, idempotent: false, recover: false });
      }
      if (body.second_factor === "required" && !needCode) {
        setNeedCode(true);
        return;
      }
      const before = qc.getQueryData<SessionBody | null>(sessionKey);
      if (before && before.user.id !== body.user.id) throw new Error(t("reauth.mismatch"));
      qc.setQueryData(sessionKey, { ...(body.permissions.length ? body : (before ?? body)), csrf: undefined });
      pending?.resolve();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={!!pending} onClose={() => undefined} dismissable={false} title={t("reauth.title")}>
      <form onSubmit={submit} className="grid gap-4">
        <p className="text-body">{t("reauth.body")}</p>
        {!needCode ? (
          <>
            <Field label={t("auth.email")}>{(p) => <Input {...p} type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />}</Field>
            <Field label={t("auth.password")}>{(p) => <Input {...p} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />}</Field>
          </>
        ) : (
          <Field label={t("stepup.code")}>{(p) => <Input {...p} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required />}</Field>
        )}
        {error ? <InlineError error={error} /> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => window.location.assign("/signin")}>{t("reauth.cancel")}</Button>
          <Button type="submit" variant="primary" loading={busy}>
            {t("reauth.submit")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
