import { readFileSync, writeFileSync } from "node:fs";

export interface Person {
  name: string;
  email: string;
  password: string;
  secret?: string;
}
export interface State {
  work: string;
  url: string;
  gatewayUrl: string;
  setupCode: string;
  pids: { server: number };
  estate: { out: string; state: string; basePort: number; pgPort: number; dbUser: string; dbPassword: string; dbName: string; bin: string; adminDsn: string; psql: string };
  people: Record<string, Person>;
  [k: string]: unknown;
}

export function statePath(): string {
  const p = process.env.E2E_STATE;
  if (!p) throw new Error("E2E_STATE is not set; the global setup did not run");
  return p;
}
export function readState(): State {
  return JSON.parse(readFileSync(statePath(), "utf8")) as State;
}
export function writeState(patch: Partial<State>): State {
  const s = { ...readState(), ...patch };
  writeFileSync(statePath(), JSON.stringify(s, null, 2));
  return s;
}
export function setPerson(key: string, p: Person): void {
  const s = readState();
  writeState({ people: { ...s.people, [key]: p } });
}
