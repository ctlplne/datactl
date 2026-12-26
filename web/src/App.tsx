import { lazy, Suspense, type ComponentType } from "react";
import { Navigate, Route, Routes, useLocation, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { PageSkeleton, ErrorState } from "@/components/feedback";
import { Shell } from "@/components/Shell";
import { HeldPage } from "@/components/Held";
import { useHeld } from "@/lib/held";
import { PageHeader } from "@/components/page";
import { linkButtonClass } from "@/components/ui";
import { Link } from "react-router-dom";
import { t } from "@/i18n";
import { Enroll } from "@/pages/auth/Enroll";
import { Factor } from "@/pages/auth/Factor";
import { Invite } from "@/pages/auth/Invite";
import { Setup } from "@/pages/auth/Setup";
import { SignIn } from "@/pages/auth/SignIn";

// Every area is its own chunk: the sign in screens stay small.
const page = <T extends object>(load: () => Promise<T>, name: keyof T) => lazy(async () => ({ default: (await load())[name] as unknown as ComponentType }));

const Home = page(() => import("@/pages/home/Home"), "Home");
const Explore = page(() => import("@/pages/explorer/Explore"), "Explore");
const FindingDetail = page(() => import("@/pages/explorer/FindingDetail"), "FindingDetail");
const ObjectDetail = page(() => import("@/pages/explorer/ObjectDetail"), "ObjectDetail");
const AccessExplanation = page(() => import("@/pages/access/ObjectAccess"), "AccessExplanation");
const Principals = page(() => import("@/pages/access/Principals"), "Principals");
const Changes = page(() => import("@/pages/changes/Changes"), "Changes");
const ChangeDetail = page(() => import("@/pages/changes/ChangeDetail"), "ChangeDetail");
const Sources = page(() => import("@/pages/sources/Sources"), "Sources");
const SourceWizard = page(() => import("@/pages/sources/SourceWizard"), "SourceWizard");
const SourceDetail = page(() => import("@/pages/sources/SourceDetail"), "SourceDetail");
const Policies = page(() => import("@/pages/policies/Policies"), "Policies");
const PolicyNew = page(() => import("@/pages/policies/PolicyNew"), "PolicyNew");
const PolicyDetail = page(() => import("@/pages/policies/PolicyDetail"), "PolicyDetail");
const RevisionDetail = page(() => import("@/pages/policies/RevisionDetail"), "RevisionDetail");
const PolicyEdit = page(() => import("@/pages/policies/PolicyEdit"), "PolicyEdit");
const Gateway = page(() => import("@/pages/gateway/Gateway"), "Gateway");
const DecisionDetail = page(() => import("@/pages/gateway/DecisionDetail"), "DecisionDetail");
const Classification = page(() => import("@/pages/classification/Classification"), "Classification");
const People = page(() => import("@/pages/people/People"), "People");
const Audit = page(() => import("@/pages/audit/Audit"), "Audit");
const Cases = page(() => import("@/pages/cases/Cases"), "Cases");
const Owners = page(() => import("@/pages/owners/Owners"), "Owners");
const InboxPage = page(() => import("@/pages/inbox/Inbox"), "InboxPage");
const Settings = page(() => import("@/pages/settings/Settings"), "Settings");
const Evidence = page(() => import("@/pages/evidence/Evidence"), "Evidence");
const Approvals = page(() => import("@/pages/access/Approvals"), "Approvals");
const Mail = page(() => import("@/pages/mail/Mail"), "Mail");
const Ai = page(() => import("@/pages/ai/Ai"), "Ai");
const Activity = page(() => import("@/pages/activity/Activity"), "Activity");
const Exposure = page(() => import("@/pages/exposure/Exposure"), "Exposure");
const Reviews = page(() => import("@/pages/reviews/Reviews"), "Reviews");
const Sites = page(() => import("@/pages/sources/Sites"), "Sites");
const Account = page(() => import("@/pages/account/Account"), "Account");

function Gate() {
  const { status, session } = useSession();
  const loc = useLocation();
  const held = useHeld();
  if (held) return <HeldPage />;
  if (status === "loading") {
    return (
      <div className="p-8">
        <PageSkeleton />
      </div>
    );
  }
  if (status === "offline") {
    return (
      <div className="p-8">
        <ErrorState error={{ code: "offline" }} onRetry={() => window.location.reload()} />
      </div>
    );
  }
  if (status === "anonymous") {
    const next = loc.pathname + loc.search;
    return <Navigate to={next === "/" ? "/signin" : `/signin?next=${encodeURIComponent(next)}`} replace />;
  }
  if (status === "pending") return <Navigate to={session?.second_factor === "enrollment_required" ? "/enroll" : "/factor"} replace />;
  return <Shell />;
}

/** Messages from the server name an object by /objects/<id>; the console keeps objects under the explorer. */
function ToExplore() {
  const { id = "" } = useParams();
  return <Navigate to={`/explore/objects/${id}`} replace />;
}

function NotFound() {
  return (
    <div>
      <PageHeader title={t("page.notFound.title")} intro={t("page.notFound.body")} />
      <Link to="/" className={linkButtonClass("primary")}>
        {t("page.notFound.home")}
      </Link>
    </div>
  );
}

export function App() {
  return (
    <Suspense fallback={<div className="p-8"><PageSkeleton /></div>}>
      <Routes>
        <Route path="/setup" element={<Setup />} />
        <Route path="/signin" element={<SignIn />} />
        <Route path="/factor" element={<Factor />} />
        <Route path="/enroll" element={<Enroll />} />
        <Route path="/invite" element={<Invite />} />
        <Route element={<Gate />}>
          <Route index element={<Home />} />
          <Route path="explore" element={<Explore />} />
          <Route path="explore/findings/:id" element={<FindingDetail />} />
          <Route path="explore/objects/:id" element={<ObjectDetail />} />
          <Route path="explore/objects/:id/access/:principal" element={<AccessExplanation />} />
          <Route path="principals/*" element={<Principals />} />
          <Route path="approvals" element={<Approvals />} />
          <Route path="cases/*" element={<Cases />} />
          <Route path="ownership/*" element={<Owners />} />
          <Route path="inbox" element={<InboxPage />} />
          <Route path="settings/*" element={<Settings />} />
          <Route path="mail/*" element={<Mail />} />
          <Route path="ai/*" element={<Ai />} />
          <Route path="activity/*" element={<Activity />} />
          <Route path="exposure/*" element={<Exposure />} />
          <Route path="reviews/*" element={<Reviews />} />
          <Route path="evidence/*" element={<Evidence />} />
          <Route path="objects/:id" element={<ToExplore />} />
          <Route path="agents/:id" element={<Navigate to="/gateway/agents" replace />} />
          <Route path="destinations/:id" element={<Navigate to="/gateway/destinations" replace />} />
          <Route path="changes" element={<Changes />} />
          <Route path="changes/:id" element={<ChangeDetail />} />
          <Route path="sources" element={<Sources />} />
          <Route path="sources/new" element={<SourceWizard />} />
          <Route path="sources/sites" element={<Sites />} />
          <Route path="sources/:id/*" element={<SourceDetail />} />
          <Route path="policies" element={<Policies />} />
          <Route path="policies/new" element={<PolicyNew />} />
          <Route path="policies/:id" element={<PolicyDetail />} />
          <Route path="policies/:id/edit" element={<PolicyEdit />} />
          <Route path="policies/:id/revisions/:revision" element={<RevisionDetail />} />
          <Route path="gateway/decisions/:id" element={<DecisionDetail />} />
          <Route path="gateway/*" element={<Gateway />} />
          <Route path="classification/*" element={<Classification />} />
          <Route path="people/*" element={<People />} />
          <Route path="audit/*" element={<Audit />} />
          <Route path="account/*" element={<Account />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
