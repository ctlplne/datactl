import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { t } from "@/i18n";
import { useSession } from "@/auth/session";
import { AuthLayout } from "./layout";
import { EnrollFlow } from "./EnrollFlow";

/** Forced setup: the person's role needs a second factor before anything else works. */
export function Enroll() {
  const { status, session } = useSession();
  const nav = useNavigate();
  const [stage, setStage] = useState<"scan" | "recovery">("scan");
  if (status === "anonymous") return <Navigate to="/signin" replace />;
  // While the recovery codes are on screen the page stays, even if a refresh says the factor is active.
  if (stage === "scan" && status === "ready" && session?.second_factor !== "enrollment_required") return <Navigate to="/" replace />;
  return (
    <AuthLayout title={t("enroll.title")} intro={t("enroll.intro")} wide>
      <EnrollFlow onStage={setStage} onDone={() => nav("/", { replace: true })} />
    </AuthLayout>
  );
}
