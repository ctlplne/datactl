import { SsoError } from "@/components/SsoError";
import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { InlineError } from "@/components/feedback";
import { Button, Field, Input, Select } from "@/components/ui";
import { ApiError, api, request, type Schemas } from "@/lib/api";
import { t } from "@/i18n";
import { useSession, type SessionBody } from "@/auth/session";
import { AuthLayout } from "./layout";

interface Choice {
  slug: string;
  name: string;
}

export function safeNext(raw: string | null): string {
  // Only paths inside this console: never a full address or a protocol-relative one.
  return raw && raw.startsWith("/") && !raw.startsWith("//") && !raw.startsWith("/\\") ? raw : "/";
}

export function SignIn() {
  const { status, start } = useSession();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const next = safeNext(params.get("next"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [tenant, setTenant] = useState("");
  const [choices, setChoices] = useState<Choice[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const ssoError = params.get("sso_error");
  const offers = useQuery({
    queryKey: ["sso-offers", email.trim().toLowerCase()],
    queryFn: () => api.get<{ providers: { id: string; name: string }[] }>("/api/v1/sso/offers", { email: email.trim() }),
    enabled: /^\S+@\S+\.\S+$/.test(email.trim()),
    retry: false,
  });
  const startSso = async (provider: string) => {
    setBusy(true);
    setError(null);
    try {
      const r = await request<{ redirect_url: string }>("POST", "/api/v1/sso/start", { body: { provider, next }, idempotent: false, recover: false });
      window.location.assign(r.redirect_url);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  const inst = useQuery({ queryKey: ["installation"], queryFn: () => api.get<Schemas["Installation"]>("/api/v1/installation"), retry: false });

  if (status === "ready") return <Navigate to={next} replace />;
  if (status === "pending") return <Navigate to="/factor" replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = await request<SessionBody>("POST", "/api/v1/session", { body: { email: email.trim(), password, tenant: tenant || undefined }, idempotent: false, recover: false });
      start(body);
      nav(body.second_factor === "required" ? `/factor?next=${encodeURIComponent(next)}` : body.second_factor === "enrollment_required" ? "/enroll" : next, { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.code === "choose_tenant") {
        setChoices((err.extra.tenants as Choice[]) ?? []);
        setTenant(((err.extra.tenants as Choice[]) ?? [])[0]?.slug ?? "");
      } else setError(err);
    } finally {
      setBusy(false);
    }
  };
  const err = error instanceof ApiError ? (error.code === "wrong_credentials" ? new Error(t("signin.wrong")) : error.code === "locked" ? new Error(t("signin.locked")) : error.code === "single_sign_on_required" ? new Error(t("sso.err.single_sign_on_required")) : error) : error;

  return (
    <AuthLayout title={t("signin.title")} intro={t("signin.intro")}>
      <form onSubmit={submit} className="grid gap-4" noValidate>
        <Field label={t("auth.email")}>{(p) => <Input {...p} type="email" name="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />}</Field>
        <Field label={t("auth.password")}>{(p) => <Input {...p} type="password" name="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />}</Field>
        {choices.length ? (
          <Field label={t("signin.chooseTenant")}>
            {(p) => (
              <Select {...p} value={tenant} onChange={(e) => setTenant(e.target.value)}>
                {choices.map((c) => (
                  <option key={c.slug} value={c.slug}>
                    {c.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ) : null}
        {ssoError ? <SsoError code={ssoError} /> : null}
        {offers.data?.providers.length ? (
          <div className="grid gap-2">
            {offers.data.providers.map((o) => (
              <Button key={o.id} type="button" variant="primary" disabled={busy} onClick={() => void startSso(o.id)}>
                {t("signin.sso.continue", { name: o.name })}
              </Button>
            ))}
            <p className="text-caption text-muted-foreground">{t("signin.sso.or")}</p>
          </div>
        ) : null}
        {err ? <InlineError error={err} /> : null}
        <Button type="submit" variant="primary" loading={busy} disabled={!email || !password}>
          {t("signin.submit")}
        </Button>
      </form>
      {inst.data && !inst.data.claimed ? (
        <p className="text-data text-muted-foreground">
          {t("signin.firstRun")}{" "}
          <Link to="/setup" className="font-medium text-primary underline underline-offset-2">
            {t("signin.firstRunLink")}
          </Link>
        </p>
      ) : null}
      <p className="text-caption text-muted-foreground">{t("signin.invited")}</p>
    </AuthLayout>
  );
}
