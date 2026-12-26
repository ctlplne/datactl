import { hasMessage, t, type MessageKey } from "@/i18n";

export function knownReason(code: string): boolean {
  return code !== "other" && hasMessage(`sso.err.${code}`);
}

/** A sentence and a next step for every reason why a sign-in through a provider did not complete. */
export function ssoMessage(code: string): string {
  if (code === "other" || !/^[a-z][a-z0-9_]{0,79}$/.test(code)) return t("signin.failed");
  const key = `sso.err.${code}` as MessageKey;
  const words = t(key);
  return words === key ? t("sso.err.other", { code }) : words;
}
