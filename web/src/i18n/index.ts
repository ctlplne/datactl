// The message catalogue. English is the only language today; every user-facing
// string is a typed key here so that a translation can replace the table without
// touching a screen. Placeholders are written {name}. Counts use a pair of keys
// ending in _one and _other and are read through tn().
import { common, durations } from "./en/common";
import { auth } from "./en/auth";
import { home } from "./en/home";
import { sources } from "./en/sources";
import { explorer } from "./en/explorer";
import { policies } from "./en/policies";
import { gateway } from "./en/gateway";
import { classification } from "./en/classification";
import { people } from "./en/people";
import { account } from "./en/account";
import { audit } from "./en/audit";
import { access } from "./en/access";
import { sso } from "./en/sso";

export const en = { ...common, ...durations, ...auth, ...home, ...sources, ...explorer, ...policies, ...gateway, ...classification, ...people, ...account, ...audit, ...access, ...sso } as const;

export type MessageKey = keyof typeof en;
type PluralBase<K> = K extends `${infer B}_one` ? B : never;
export type PluralKey = PluralBase<MessageKey>;
export type Vars = Record<string, string | number>;

function fill(text: string, vars?: Vars): string {
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}

export function hasMessage(key: string): key is MessageKey {
  return key in en;
}

export function t(key: MessageKey, vars?: Vars): string {
  // A key that is missing at run time shows itself instead of breaking the screen.
  return fill((en as Record<string, string>)[key] ?? String(key), vars);
}

export function tn(key: PluralKey, n: number, vars?: Vars): string {
  const k = (n === 1 ? `${key}_one` : `${key}_other`) as MessageKey;
  return fill(en[k], { n: n.toLocaleString(), ...vars });
}
