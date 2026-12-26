import type { Page } from "@playwright/test";
import { api } from "./helpers";
import { readState } from "./state";

export interface Screen {
  name: string;
  path: string;
  who: "admin" | "analyst" | "viewer";
  /** Text that shows the real content has loaded, so that a screenshot is never taken of a skeleton. */
  ready: RegExp;
}

/** Every screen of the console with real data, found through the real API. Run after the other specs have created their data. */
export async function resolveScreens(admin: Page, analyst: Page): Promise<Screen[]> {
  const first = async (page: Page, url: string) => (await api(page, "GET", url)).json.items?.[0];
  const finding = await first(analyst, "/api/v1/findings?limit=1");
  const object = await first(analyst, "/api/v1/objects?limit=1&kind=table");
  const source = await first(admin, "/api/v1/sources");
  const policy = await first(analyst, "/api/v1/policies");
  const payroll = (await api(analyst, "GET", "/api/v1/objects?q=payroll&kind=table")).json.items?.[0];
  const agent = (await api(analyst, "GET", "/api/v1/principals?q=app_ai_support_agent")).json.items?.[0];
  const change = (await api(analyst, "GET", "/api/v1/changes?limit=1")).json.items?.[0];
  const decision = await first(analyst, "/api/v1/decisions?limit=1");
  const s: Screen[] = [
    { name: "home", path: "/", who: "admin", ready: /Needs attention/ },
    { name: "explore-findings", path: "/explore", who: "analyst", ready: /What was found/ },
    { name: "explore-objects", path: "/explore?view=objects", who: "analyst", ready: /Read state/ },
    { name: "finding", path: `/explore/findings/${finding?.id}`, who: "analyst", ready: /Why it was classified/ },
    { name: "object", path: `/explore/objects/${object?.id}`, who: "analyst", ready: /Columns and fields|Summary/ },
    { name: "sources", path: "/sources", who: "admin", ready: /Coverage/ },
    { name: "source", path: `/sources/${source?.id}`, who: "admin", ready: /Details/ },
    { name: "source-scans", path: `/sources/${source?.id}/scans`, who: "admin", ready: /Result/ },
    { name: "source-edit", path: `/sources/${source?.id}/edit`, who: "admin", ready: /Load limits/ },
    { name: "source-new", path: "/sources/new", who: "admin", ready: /What do you want to connect/ },
    { name: "policies", path: "/policies", who: "analyst", ready: /Running in/ },
    { name: "policy-new", path: "/policies/new", who: "analyst", ready: /Ready policies/ },
    { name: "policy", path: `/policies/${policy?.id}`, who: "analyst", ready: /Revisions/ },
    { name: "revision", path: `/policies/${policy?.id}/revisions/1`, who: "analyst", ready: /Rules in plain language/ },
    { name: "policy-edit", path: `/policies/${policy?.id}/edit`, who: "analyst", ready: /Rule builder|Builder/ },
    { name: "gateway", path: "/gateway", who: "analyst", ready: /Gateway groups/ },
    { name: "gateway-agents", path: "/gateway/agents", who: "analyst", ready: /Approved purpose/ },
    { name: "gateway-grants", path: "/gateway/grants", who: "analyst", ready: /Resource/ },
    { name: "gateway-destinations", path: "/gateway/destinations", who: "admin", ready: /Trust/ },
    { name: "gateway-routes", path: "/gateway/routes", who: "admin", ready: /Goes to/ },
    { name: "gateway-decisions", path: "/gateway/decisions", who: "analyst", ready: /Who asked/ },
    { name: "classification-classes", path: "/classification", who: "analyst", ready: /Relates to|Tier/ },
    { name: "classification-rules", path: "/classification/rules", who: "analyst", ready: /State/ },
    { name: "classification-bench", path: "/classification/bench", who: "analyst", ready: /Passages to test/ },
    { name: "people", path: "/people", who: "admin", ready: /Person/ },
    { name: "people-roles", path: "/people/roles", who: "admin", ready: /What it is for/ },
    { name: "people-services", path: "/people/services", who: "admin", ready: /Service identities|Token ends|No service identities/ },
    { name: "audit", path: "/audit", who: "analyst", ready: /Audit events|What/ },
    { name: "audit-verify", path: "/audit/verify", who: "analyst", ready: /Verify now/ },
    { name: "audit-keys", path: "/audit/keys", who: "analyst", ready: /Signing keys|Used for/ },
    { name: "account", path: "/account", who: "admin", ready: /Time zone/ },
    { name: "account-password", path: "/account/password", who: "admin", ready: /Current password/ },
    { name: "account-factor", path: "/account/factor", who: "admin", ready: /Second factor/ },
    { name: "account-sessions", path: "/account/sessions", who: "admin", ready: /Last active/ },
    { name: "account-tokens", path: "/account/tokens", who: "admin", ready: /API tokens/ },
    { name: "account-appearance", path: "/account/appearance", who: "admin", ready: /Theme/ },
    { name: "denied", path: "/audit", who: "viewer", ready: /You do not have access/ },
  ];
  if (payroll && agent) {
    s.push(
      { name: "object-access", path: `/explore/objects/${payroll.id}?tab=access`, who: "analyst", ready: /In one line/ },
      { name: "access-explanation", path: `/explore/objects/${payroll.id}/access/${encodeURIComponent(agent.id)}`, who: "analyst", ready: /How to end it/ },
      { name: "principal", path: `/principals/${encodeURIComponent(agent.id)}`, who: "analyst", ready: /Member of/ },
      { name: "principal-reach", path: `/principals/${encodeURIComponent(agent.id)}/objects`, who: "analyst", ready: /Sensitivity/ },
    );
  }
  s.push({ name: "principals", path: "/principals", who: "analyst", ready: /Linked to/ }, { name: "principal-identities", path: "/principals/identities", who: "analyst", ready: /Accounts/ }, { name: "changes", path: "/changes?state=all", who: "analyst", ready: /State/ });
  if (change) s.push({ name: "change", path: `/changes/${change.id}`, who: "analyst", ready: /The plan/ });
  if (decision) s.push({ name: "decision", path: `/gateway/decisions/${decision.id}`, who: "analyst", ready: /How it was decided/ });
  // Cases, owners, notifications, approvals and evidence, with the data that specs 11 to 14 created.
  const kase = (await api(analyst, "GET", "/api/v1/cases?limit=1")).json.items?.[0];
  const channels = (await api(admin, "GET", "/api/v1/notify/channels")).json as unknown as { id: string }[];
  const bundle = (await api(analyst, "GET", "/api/v1/evidence/exports?limit=1")).json.items?.[0];
  s.push(
    { name: "cases", path: "/cases", who: "analyst", ready: /Waiting for me/ },
    { name: "cases-all", path: "/cases?state=any", who: "analyst", ready: /Past the deadline/ },
    { name: "case-settings-plans", path: "/cases/settings", who: "admin", ready: /One plan for each severity/ },
    { name: "case-settings-rules", path: "/cases/settings/rules", who: "admin", ready: /Switching a rule off/ },
    { name: "case-settings-rooms", path: "/cases/settings/rooms", who: "admin", ready: /A paging service sees the incident/ },
    { name: "ownership", path: "/ownership", who: "analyst", ready: /What you answer for/ },
    { name: "ownership-others", path: "/ownership/others", who: "analyst", ready: /Requests that wait for an answer|Nothing waits for others/ },
    { name: "ownership-unowned", path: "/ownership/unowned", who: "analyst", ready: /Sources with sensitive data that nobody has accepted/ },
    { name: "inbox", path: "/inbox", who: "analyst", ready: /Reading is personal/ },
    { name: "settings-notifications", path: "/settings/notifications", who: "admin", ready: /What needs attention/ },
    { name: "account-contacts", path: "/account/contacts", who: "admin", ready: /Addresses where datactl can reach you/ },
    { name: "approvals", path: "/approvals", who: "analyst", ready: /Approved accesses/ },
  );
  if (kase) s.push({ name: "case", path: `/cases/${kase.id}`, who: "analyst", ready: /What datactl saw at the last look/ });
  if (channels?.[0]) s.push({ name: "notification-channel", path: `/settings/notifications/${channels?.[0].id}`, who: "admin", ready: /What was sent through it/ });
  if (bundle) {
    s.push(
      { name: "evidence", path: "/evidence", who: "analyst", ready: /Ask for a bundle/ },
      { name: "evidence-bundle", path: `/evidence/${bundle.id}`, who: "analyst", ready: /What is inside/ },
      { name: "evidence-keys", path: "/evidence/keys", who: "analyst", ready: /Keep every key/ },
      { name: "evidence-check", path: "/evidence/check", who: "analyst", ready: /What the verdicts mean/ },
    );
  }
  // Only an administrator of the platform can see the backups.
  if ((await api(admin, "GET", "/api/v1/backups")).status === 200) {
    s.push({ name: "settings-backups", path: "/settings/backups", who: "admin", ready: /How to make, check and rehearse backups/ });
  }
  if ((await api(admin, "GET", "/api/v1/installation/restore")).status === 200) {
    s.push({ name: "settings-restore", path: "/settings/restore", who: "admin", ready: /This installation is not held|Held since/ });
  }
  s.push({ name: "settings-keys", path: "/settings/keys", who: "admin", ready: /read the fingerprint of each key/ }, { name: "settings-leave", path: "/settings/leave", who: "admin", ready: /datactl never runs these statements/ });
  s.push(
    { name: "mail", path: "/mail", who: "analyst", ready: /No mail is waiting|Decide before/ },
    { name: "ai", path: "/ai", who: "analyst", ready: /AI systems of your organisation/ },
    { name: "ai-reviews", path: "/ai/reviews", who: "analyst", ready: /No change to review|Changes to review/ },
    { name: "ai-gaps", path: "/ai/gaps", who: "analyst", ready: /Possible duplicates/ },
    { name: "ai-discovery", path: "/ai/discovery", who: "admin", ready: /Places datactl reads/ },
    { name: "activity", path: "/activity", who: "analyst", ready: /What this can and cannot see/ },
    { name: "activity-alerts", path: "/activity/alerts", who: "analyst", ready: /No unusual use|The numbers|What is normal/ },
    { name: "activity-settings", path: "/activity/settings", who: "admin", ready: /Days of history compared with/ },
  );
  const asset = (await api(analyst, "GET", "/api/v1/ai/assets?limit=1")).json.items?.[0];
  if (asset) s.push({ name: "ai-system", path: `/ai/${asset.id}`, who: "analyst", ready: /What is known, and from where/ });
  if (source) s.push({ name: "activity-feeds", path: `/activity/feeds?source_id=${source?.id}`, who: "admin", ready: /Maintenance windows/ });
  void readState;
  s.push(
    { name: "exposure", path: "/exposure", who: "analyst", ready: /Every data object datactl knows/ },
    { name: "exposure-challenges", path: "/exposure/challenges", who: "analyst", ready: /No challenge|asked by/ },
    { name: "exposure-weights", path: "/exposure/weights", who: "admin", ready: /How much each factor counts/ },
    { name: "reviews", path: "/reviews", who: "analyst", ready: /Nothing waits for your decision|What removing it takes away/ },
    { name: "review-campaigns", path: "/reviews/campaigns", who: "admin", ready: /Start a campaign/ },
    { name: "sites", path: "/sources/sites", who: "admin", ready: /A site is a place where sources are/ },
    { name: "settings-export", path: "/settings/export", who: "admin", ready: /Never sent: matched values/ },
  );
  const ranked = (await api(analyst, "GET", "/api/v1/exposure?limit=1")).json.items?.[0] as { object_id?: string } | undefined;
  if (ranked?.object_id) s.push({ name: "exposure-object", path: `/exposure/${ranked.object_id}`, who: "analyst", ready: /What the rank is made of/ });
  const campaign = (await api(admin, "GET", "/api/v1/reviews?limit=1")).json.items?.[0];
  if (campaign) s.push({ name: "review-campaign", path: `/reviews/campaigns/${campaign.id}`, who: "admin", ready: /decided/ });
  // E2E_SCREENS narrows the run to screens whose name matches, for a look at the screens just worked on.
  const only = process.env.E2E_SCREENS;
  return only ? s.filter((x) => new RegExp(only).test(x.name)) : s;
}
