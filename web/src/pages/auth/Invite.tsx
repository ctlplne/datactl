import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router-dom";
import { z } from "zod";
import { Banner, InlineError } from "@/components/feedback";
import { Button, Field, Input } from "@/components/ui";
import { ApiError, request } from "@/lib/api";
import { t } from "@/i18n";
import { useSession, type SessionBody } from "@/auth/session";
import { AuthLayout } from "./layout";

const schema = z
  .object({ password: z.string().min(12, "auth.passwordShort"), confirm: z.string() })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "auth.passwordMismatch" });
type Values = z.infer<typeof schema>;

/** The invitation token comes in the address fragment, which browsers never send to a server. */
export function tokenFromHash(hash: string): string {
  const h = hash.replace(/^#/, "");
  return h.startsWith("token=") ? decodeURIComponent(h.slice(6)) : h;
}

export function Invite() {
  const nav = useNavigate();
  const { start } = useSession();
  const [token, setToken] = useState(() => tokenFromHash(window.location.hash));
  const [error, setError] = useState<unknown>(null);
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<Values>({ resolver: zodResolver(schema) });
  useEffect(() => {
    // The token is kept in memory and the address is cleaned so that it is not left in history or copied by accident.
    const tk = tokenFromHash(window.location.hash);
    if (tk) {
      setToken(tk);
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);
  if (!token) {
    return (
      <AuthLayout title={t("accept.missing")}>
        <Banner tone="caution">{t("accept.missingBody")}</Banner>
      </AuthLayout>
    );
  }
  const submit = handleSubmit(async (v) => {
    setError(null);
    try {
      const body = await request<SessionBody>("POST", "/api/v1/invites/accept", { body: { token, password: v.password }, idempotent: false, recover: false });
      start(body);
      nav(body.second_factor === "enrollment_required" ? "/enroll" : body.second_factor === "required" ? "/factor" : "/", { replace: true });
    } catch (e) {
      setError(e instanceof ApiError && e.code === "invite_invalid" ? new Error(t("accept.invalid")) : e);
    }
  });
  const m = (x?: string) => (x ? t(x as Parameters<typeof t>[0]) : undefined);
  return (
    <AuthLayout title={t("accept.title")} intro={t("accept.intro")}>
      <form onSubmit={submit} className="grid gap-4" noValidate>
        <Field label={t("auth.password")} hint={t("auth.passwordHint")} error={m(errors.password?.message)}>
          {(p) => <Input {...p} {...register("password")} type="password" autoComplete="new-password" />}
        </Field>
        <Field label={t("auth.passwordConfirm")} error={m(errors.confirm?.message)}>
          {(p) => <Input {...p} {...register("confirm")} type="password" autoComplete="new-password" />}
        </Field>
        {error ? <InlineError error={error} /> : null}
        <Button type="submit" variant="primary" loading={isSubmitting}>
          {t("accept.submit")}
        </Button>
      </form>
    </AuthLayout>
  );
}
