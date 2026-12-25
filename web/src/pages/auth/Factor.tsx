import { useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { InlineError } from "@/components/feedback";
import { Button, Field, Input } from "@/components/ui";
import { ApiError, api, request } from "@/lib/api";
import { t } from "@/i18n";
import { useSession, type SessionBody } from "@/auth/session";
import { AuthLayout } from "./layout";
import { safeNext } from "./SignIn";

export function Factor() {
  const { status, session, start, end } = useSession();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const next = safeNext(params.get("next"));
  const [code, setCode] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (status === "anonymous") return <Navigate to="/signin" replace />;
  if (status === "ready") return <Navigate to={next} replace />;
  if (session?.second_factor === "enrollment_required") return <Navigate to="/enroll" replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = await request<SessionBody>("POST", "/api/v1/session/factor", { body: { code: code.trim() }, idempotent: false, recover: false });
      start(body);
      nav(next, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError && err.code === "wrong_credentials" ? new Error(t("factor.wrong")) : err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthLayout title={t("factor.title")} intro={t("factor.intro")}>
      <form onSubmit={submit} className="grid gap-4">
        <Field label={t("factor.code")} hint={t("factor.lost")}>
          {(p) => <Input {...p} name="code" autoComplete="one-time-code" inputMode="text" value={code} onChange={(e) => setCode(e.target.value)} required />}
        </Field>
        {error ? <InlineError error={error} /> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" loading={busy} disabled={code.trim().length < 6}>
            {t("factor.submit")}
          </Button>
          <Button
            variant="ghost"
            onClick={async () => {
              try {
                await api.del("/api/v1/session");
              } finally {
                end();
                nav("/signin", { replace: true });
              }
            }}
          >
            {t("factor.signOut")}
          </Button>
        </div>
      </form>
    </AuthLayout>
  );
}
