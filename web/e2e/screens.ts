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
  const first = async (page: Page, url: string) => (await api(page, "GET", url)).json.items[0];
  const finding = await first(analyst, "/api/v1/findings?limit=1");
  const object = await first(analyst, "/api/v1/objects?limit=1&kind=table");
  const source = await first(admin, "/api/v1/sources");
  const policy = await first(analyst, "/api/v1/policies");
  const payroll = (await api(analyst, "GET", "/api/v1/objects?q=payroll&kind=table")).json.items[0];
  const agent = (await api(analyst, "GET", "/api/v1/principals?q=app_ai_support_agent")).json.items[0];
  const change = (await api(analyst, "GET", "/api/v1/changes?limit=1")).json.items[0];
  const decision = await first(analyst, "/api/v1/decisions?limit=1");
  const s: Screen[] = [
    { name: "home", path: "/", who: "admin", ready: /Needs attention/ },
    { name: "explore-findings", path: "/explore", who: "analyst", ready: /What was found/ },
    { name: "explore-objects", path: "/explore?view=objects", who: "analyst", ready: /Read state/ },
    { name: "finding", path: `/explore/findings/${finding.id}`, who: "analyst", ready: /Why it was classified/ },
    { name: "object", path: `/explore/objects/${object.id}`, who: "analyst", ready: /Columns and fields|Summary/ },
    { name: "sources", path: "/sources", who: "admin", ready: /Coverage/ },
    { name: "source", path: `/sources/${source.id}`, who: "admin", ready: /Details/ },
    { name: "source-scans", path: `/sources/${source.id}/scans`, who: "admin", ready: /Result/ },
    { name: "source-edit", path: `/sources/${source.id}/edit`, who: "admin", ready: /Load limits/ },
    { name: "source-new", path: "/sources/new", who: "admin", ready: /What do you want to connect/ },
    { name: "policies", path: "/policies", who: "analyst", ready: /Running in/ },
    { name: "policy-new", path: "/policies/new", who: "analyst", ready: /Ready policies/ },
    { name: "policy", path: `/policies/${policy.id}`, who: "analyst", ready: /Revisions/ },
    { name: "revision", path: `/policies/${policy.id}/revisions/1`, who: "analyst", ready: /Rules in plain language/ },
    { name: "policy-edit", path: `/policies/${policy.id}/edit`, who: "analyst", ready: /Rule builder|Builder/ },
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
  void readState;
  return s;
}
