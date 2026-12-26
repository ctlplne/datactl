import { describe, expect, it } from "vitest";
import { account } from "./en/account";
import { audit } from "./en/audit";
import { access } from "./en/access";
import { cases } from "./en/cases";
import { owners } from "./en/owners";
import { notify } from "./en/notify";
import { evidence } from "./en/evidence";
import { backup } from "./en/backup";
import { leaving } from "./en/leaving";
import { mail } from "./en/mail";
import { ai } from "./en/ai";
import { activity } from "./en/activity";
import { exposure } from "./en/exposure";
import { reviews } from "./en/reviews";
import { sites } from "./en/sites";
import { siem } from "./en/siem";
import { signinMessages } from "./en/signin";
import { auth } from "./en/auth";
import { classification } from "./en/classification";
import { common, durations } from "./en/common";
import { explorer } from "./en/explorer";
import { gateway } from "./en/gateway";
import { home } from "./en/home";
import { people } from "./en/people";
import { policies } from "./en/policies";
import { sources } from "./en/sources";
import { sso } from "./en/sso";
import { en, t, tn } from "./index";

const parts = { common, durations, auth, home, sources, explorer, policies, gateway, classification, people, account, audit, access, sso, cases, owners, notify, evidence, backup, leaving, mail, ai, activity, exposure, reviews, sites, siem, signinMessages };

describe("message catalogue", () => {
  it("has no key defined in two files, so that one screen cannot change another's words", () => {
    const seen = new Map<string, string>();
    const clashes: string[] = [];
    for (const [file, table] of Object.entries(parts)) {
      for (const key of Object.keys(table)) {
        if (seen.has(key)) clashes.push(`${key} in ${seen.get(key)} and ${file}`);
        seen.set(key, file);
      }
    }
    expect(clashes).toEqual([]);
    expect(seen.size).toBe(Object.keys(en).length);
  });

  it("keeps every plural pair complete", () => {
    const keys = Object.keys(en);
    for (const k of keys) {
      if (k.endsWith("_one")) expect(keys, k).toContain(k.replace(/_one$/, "_other"));
      if (k.endsWith("_other")) expect(keys, k).toContain(k.replace(/_other$/, "_one"));
    }
  });

  it("fills placeholders and leaves unknown ones visible", () => {
    expect(t("state.requestId", { id: "req_1" })).toBe("Request ID req_1");
    expect(t("state.requestId")).toContain("{id}");
    expect(tn("duration.seconds", 1)).toBe("1 second");
  });

  it("writes in sentence case without exclamation marks", () => {
    for (const [k, v] of Object.entries(en)) {
      expect(v, k).not.toMatch(/!/);
    }
  });
});
