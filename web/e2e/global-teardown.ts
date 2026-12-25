import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import path from "node:path";
import type { State } from "./state";

/** Stops exactly the processes this run started, by pid, and removes the temporary directory. */
export default async function globalTeardown(): Promise<void> {
  const file = process.env.E2E_STATE;
  if (!file) return;
  let s: State;
  try {
    s = JSON.parse(readFileSync(file, "utf8")) as State;
  } catch {
    return;
  }
  if (s.pids.server) {
    try {
      process.kill(s.pids.server, "SIGINT");
    } catch {
      /* already gone */
    }
    for (let i = 0; i < 100; i++) {
      try {
        process.kill(s.pids.server, 0);
      } catch {
        break;
      }
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  try {
    execFileSync(path.join(s.estate.bin, "datactl-lab"), ["estate", "down", "--out", s.estate.out, "--state", s.estate.state, "--base-port", String(s.estate.basePort), "--purge"], { stdio: "inherit", timeout: 120_000 });
  } catch (e) {
    console.error("e2e: the estate did not stop cleanly", e);
  }
  if (!process.env.E2E_KEEP) rmSync(s.work, { recursive: true, force: true });
  else console.log(`e2e: kept ${s.work}`);
}
