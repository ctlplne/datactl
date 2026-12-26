import { describe, expect, it } from "vitest";
import { ssoMessage } from "./ssoMessage";

describe("why a sign-in through a provider did not complete", () => {
  it("does not echo arbitrary redirect text or a template in an error", () => {
    for (const value of ["unrelated input", "test@example.invalid", "z".repeat(100), "other"]) {
      expect(ssoMessage(value)).not.toContain(value);
      expect(ssoMessage(value)).not.toContain("{code}");
    }
  });
  it("has a sentence with a next step for every reason, and names an unknown one", () => {
    for (const code of ["single_sign_on_required", "account_exists", "not_provisioned", "installation_held", "provider_error", "provider_busy", "provider_changed", "state_invalid", "browser_mismatch", "domain_not_covered", "account_inactive", "not_fresh", "second_factor_not_proven", "identity_mismatch"]) {
      expect(ssoMessage(code), code).not.toContain(code);
    }
    expect(ssoMessage("something_new")).toContain("something_new");
  });
});
