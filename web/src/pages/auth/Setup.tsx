import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate } from "react-router-dom";
import { z } from "zod";
import { Banner, InlineError, PageSkeleton } from "@/components/feedback";
import { Button, Field, Input } from "@/components/ui";
import { ApiError, api, request, type Schemas } from "@/lib/api";
import { t } from "@/i18n";
import { useSession, type SessionBody } from "@/auth/session";
import { AuthLayout } from "./layout";
import { EnrollFlow } from "./EnrollFlow";

const schema = z
  .object({
    code: z.string().trim().min(1, "setup.codeInvalid"),
    company: z.string().trim().min(1, "required").max(200),
    slug: z.string().trim().regex(/^([a-z0-9][a-z0-9-]{1,62})?$/, "auth.slugInvalid"),
    name: z.string().trim().min(1, "required").max(200),
    email: z.email("required"),
    password: z.string().min(12, "auth.passwordShort"),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "auth.passwordMismatch" });
type Values = z.infer<typeof schema>;

/** Form errors from zod carry catalogue keys; this turns them into words. */
function msg(m?: string): string | undefined {
  if (!m) return undefined;
  if (m === "required") return t("field.required");
  return t(m as Parameters<typeof t>[0]);
}

export function Setup() {
  const { session, start } = useSession();
  const nav = useNavigate();
  const inst = useQuery({ queryKey: ["installation"], queryFn: () => api.get<Schemas["Installation"]>("/api/v1/installation"), retry: false });
  const [stage, setStage] = useState<"account" | "factor" | "recovery">(() => (session && session.second_factor === "enrollment_required" ? "factor" : "account"));
  const [error, setError] = useState<unknown>(null);
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { slug: "" } });

  if (inst.isPending && stage === "account") return <AuthLayout title={t("setup.title")}><PageSkeleton /></AuthLayout>;
  if (inst.data?.claimed && stage === "account") {
    return (
      <AuthLayout title={t("setup.claimed")}>
        <p className="text-body">{t("setup.claimedBody")}</p>
        <div>
          <Link to="/signin" className="font-medium text-primary underline underline-offset-2">
            {t("signin.title")}
          </Link>
        </div>
      </AuthLayout>
    );
  }
  if (inst.data && !inst.data.claim_open && stage === "account") {
    return (
      <AuthLayout title={t("setup.claimClosed")}>
        <Banner tone="caution">{t("setup.claimClosedBody")}</Banner>
      </AuthLayout>
    );
  }

  const submit = handleSubmit(async (v) => {
    setError(null);
    try {
      const body = await request<SessionBody>("POST", "/api/v1/installation/claim", {
        body: { code: v.code, company: v.company, slug: v.slug || undefined, name: v.name, email: v.email, password: v.password },
        idempotent: false,
        recover: false,
      });
      start(body);
      setStage("factor");
    } catch (e) {
      setError(e instanceof ApiError && (e.code === "claim_invalid" || e.status === 403) ? new Error(t("setup.codeInvalid")) : e);
    }
  });

  const stepNo = stage === "account" ? 1 : stage === "factor" ? 2 : 3;
  const stepName = t(stage === "account" ? "setup.step.account" : stage === "factor" ? "setup.step.factor" : "setup.step.recovery");
  return (
    <AuthLayout title={t("setup.title")} intro={stage === "account" ? t("setup.intro") : undefined} wide>
      <p className="text-data font-medium text-primary" aria-live="polite">
        {t("setup.stepOf", { n: stepNo, name: stepName })}
      </p>
      {stage === "account" ? (
        <form onSubmit={submit} className="grid gap-4" noValidate>
          <Field label={t("setup.code")} hint={t("setup.codeHint")} error={msg(errors.code?.message)}>
            {(p) => <Input {...p} {...register("code")} type="password" autoComplete="off" spellCheck={false} className="ui-input font-mono" />}
          </Field>
          <Field label={t("auth.company")} hint={t("auth.companyHint")} error={msg(errors.company?.message)}>
            {(p) => <Input {...p} {...register("company")} autoComplete="organization" />}
          </Field>
          <Field label={t("auth.slug")} hint={t("auth.slugHint")} optional error={msg(errors.slug?.message)}>
            {(p) => <Input {...p} {...register("slug")} autoComplete="off" />}
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("auth.name")} error={msg(errors.name?.message)}>
              {(p) => <Input {...p} {...register("name")} autoComplete="name" />}
            </Field>
            <Field label={t("auth.email")} error={msg(errors.email?.message)}>
              {(p) => <Input {...p} {...register("email")} type="email" autoComplete="username" />}
            </Field>
          </div>
          <Field label={t("auth.password")} hint={t("auth.passwordHint")} error={msg(errors.password?.message)}>
            {(p) => <Input {...p} {...register("password")} type="password" autoComplete="new-password" />}
          </Field>
          <Field label={t("auth.passwordConfirm")} error={msg(errors.confirm?.message)}>
            {(p) => <Input {...p} {...register("confirm")} type="password" autoComplete="new-password" />}
          </Field>
          {error ? <InlineError error={error} /> : null}
          <Button type="submit" variant="primary" loading={isSubmitting}>
            {t("setup.submit")}
          </Button>
        </form>
      ) : (
        <EnrollFlow onStage={(s) => setStage(s === "recovery" ? "recovery" : "factor")} onDone={() => nav("/", { replace: true })} />
      )}
    </AuthLayout>
  );
}
