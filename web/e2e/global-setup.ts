// Builds the real binaries, loads the lab estate and starts a real datactl. Nothing is mocked.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync, openSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { State } from "./state";

const web = path.resolve(import.meta.dirname, "..");
const root = path.resolve(web, "..");

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
    s.on("error", reject);
  });
}
function canListen(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.listen(port, "127.0.0.1", () => s.close(() => resolve(true)));
  });
}
async function freeBlock(size: number): Promise<number> {
  for (let i = 0; i < 200; i++) {
    const base = 20000 + Math.floor(Math.random() * 30000);
    const all = await Promise.all(Array.from({ length: size }, (_, k) => canListen(base + k)));
    if (all.every(Boolean)) return base;
  }
  throw new Error("no free block of ports");
}

function postgresBin(): string {
  if (process.env.E2E_POSTGRES_BIN) return process.env.E2E_POSTGRES_BIN;
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) if (dir && existsSync(path.join(dir, "initdb"))) return dir;
  for (const dir of ["/opt/homebrew/bin", "/usr/local/bin"]) if (existsSync(path.join(dir, "initdb"))) return dir;
  const lib = "/usr/lib/postgresql";
  if (existsSync(lib)) for (const v of readdirSync(lib).sort().reverse()) if (existsSync(path.join(lib, v, "bin", "initdb"))) return path.join(lib, v, "bin");
  throw new Error("initdb was not found. Put it on PATH or set E2E_POSTGRES_BIN to the directory that holds it.");
}

async function waitFor(url: string, ms: number): Promise<void> {
  const end = Date.now() + ms;
  let last = "";
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
      last = String(r.status);
    } catch (e) {
      last = String(e);
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`${url} did not answer: ${last}`);
}

export default async function globalSetup(): Promise<void> {
  // The binary embeds the console, so the console is built fresh unless the caller says it is current.
  if (!process.env.E2E_SKIP_BUILD || !existsSync(path.join(root, "internal/webui/dist/index.html"))) {
    console.log("e2e: building the console");
    execFileSync("npm", ["run", "build"], { cwd: web, stdio: "inherit" });
  }
  const work = mkdtempSync(path.join(os.tmpdir(), "datactl-e2e-"));
  const bin = path.join(work, "bin");
  mkdirSync(bin);
  console.log("e2e: building datactl, datactl-lab and datactl-verify");
  execFileSync("go", ["build", "-o", bin, "./cmd/datactl", "./cmd/datactl-lab", "./cmd/datactl-verify"], { cwd: root, stdio: "inherit" });
  const pg = postgresBin();
  const env = { ...process.env, PATH: `${pg}${path.delimiter}${process.env.PATH ?? ""}` };

  const out = path.join(work, "dataset");
  const oracle = path.join(work, "oracle");
  execFileSync(path.join(bin, "datactl-lab"), ["dataset", "generate", "--out", out, "--oracle", oracle, "--seed", "7"], { env, stdio: "inherit" });
  const estateState = path.join(work, "estate");
  const basePort = await freeBlock(32);
  console.log(`e2e: starting the lab estate on ports ${basePort}..${basePort + 31}`);
  execFileSync(path.join(bin, "datactl-lab"), ["estate", "up", "--no-minio", "--base-port", String(basePort), "--out", out, "--state", estateState], { env, stdio: "inherit", timeout: 240_000 });

  const connections = JSON.parse(readFileSync(path.join(out, "connections.json"), "utf8"));
  const a = connections["tenant-a"].postgres;
  const endpoints = JSON.parse(readFileSync(path.join(estateState, "endpoints.json"), "utf8"));

  const port = await freePort();
  const gw = await freePort();
  const data = path.join(work, "data");
  const log = openSync(path.join(work, "server.log"), "a");
  const server = spawn(path.join(bin, "datactl"), ["start", "--data", data, "--listen", `127.0.0.1:${port}`, "--gateway-listen", `127.0.0.1:${gw}`, "--postgres-bin", pg], { env, stdio: ["ignore", log, log], detached: true });
  server.unref();
  const url = `http://127.0.0.1:${port}`;
  const state: State = {
    work,
    url,
    gatewayUrl: `http://127.0.0.1:${gw}`,
    setupCode: "",
    pids: { server: server.pid ?? 0 },
    estate: { out, state: estateState, basePort, pgPort: basePort + 20, dbUser: a.role, dbPassword: a.password, dbName: a.database, bin, adminDsn: endpoints.tenants["tenant-a"].postgres.admin_dsn, psql: path.join(pg, "psql") },
    people: {},
  };
  const statePath = path.join(work, "state.json");
  writeFileSync(statePath, JSON.stringify(state, null, 2));
  process.env.E2E_STATE = statePath;
  console.log(`e2e: waiting for datactl at ${url}`);
  await waitFor(`${url}/api/v1/installation`, 120_000);
  const codeFile = path.join(data, "setup-code");
  for (let i = 0; i < 50 && !existsSync(codeFile); i++) await new Promise((r) => setTimeout(r, 200));
  state.setupCode = readFileSync(codeFile, "utf8").trim();
  writeFileSync(statePath, JSON.stringify(state, null, 2));
  console.log(`e2e: ready, work directory ${work}`);
}
