import test from "node:test";
import assert from "node:assert/strict";
import { Client, NotAllowedError, digest } from "../src/index.ts";

function gateway(allow: boolean, valid = true) {
  const calls: string[] = [];
  const fetchFn = (async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname;
    calls.push(path);
    const h = init.headers as Record<string, string>;
    if (h.Authorization !== "Bearer dctl_svc_x") return new Response(JSON.stringify({ code: "agent_unknown", detail: "no" }), { status: 401 });
    const json = (o: unknown) => new Response(JSON.stringify(o), { status: 200 });
    if (path === "/v1/decisions/stream") return json(allow ? { decision_id: "dcn_1", outcome: "allow", verdict: "v", digest: "sha256:x", reason: { code: "allowed_by_rule" }, classes: [] } : { decision_id: "dcn_1", outcome: "deny", reason: { code: "restricted_class" }, classes: [] });
    if (path === "/v1/verdicts/check") return json({ valid, code: "verdict_other_content" });
    return json({});
  }) as unknown as typeof fetch;
  return { calls, client: new Client({ baseUrl: "http://gw", token: "dctl_svc_x", fetch: fetchFn }) };
}

test("digest matches the API form", async () => {
  assert.equal(await digest("abc"), "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("transfer sends the exact bytes and reports", async () => {
  const { client, calls } = gateway(true);
  let sent = "";
  await client.transfer({ action: "file.transfer", destination: { id: "dst_1" } }, new TextEncoder().encode("hello"), async (b) => { sent = new TextDecoder().decode(b); return 200; });
  assert.equal(sent, "hello");
  assert.deepEqual(calls, ["/v1/decisions/stream", "/v1/verdicts/check", "/v1/receipts"]);
});

test("a refusal sends nothing", async () => {
  const { client } = gateway(false);
  let called = false;
  await assert.rejects(client.transfer({ action: "file.transfer", destination: { id: "dst_1" } }, new Uint8Array([1]), async () => { called = true; return 200; }), NotAllowedError);
  assert.equal(called, false);
});

test("a verdict that does not hold sends nothing", async () => {
  const { client } = gateway(true, false);
  let called = false;
  await assert.rejects(client.transfer({ action: "file.transfer", destination: { id: "dst_1" } }, new Uint8Array([1]), async () => { called = true; return 200; }));
  assert.equal(called, false);
});

test("errors carry the code", async () => {
  const { client } = gateway(true);
  const bad = new Client({ baseUrl: "http://gw", token: "wrong", fetch: (client as any).opt.fetch });
  await assert.rejects(bad.decide({ action: "x", destination: {} }), (e: any) => e.status === 401 && e.code === "agent_unknown");
});

test("text outside Latin-1 travels in the request header and the file name", async () => {
  let meta = "";
  let name = "";
  const fetchFn = (async (_url: string, init: RequestInit) => {
    const h = init.headers as Record<string, string>;
    new Headers(h); // what a real fetch would accept
    meta = Buffer.from(h["Datactl-Request"], "base64url").toString("utf8");
    name = decodeURIComponent(h["Datactl-Filename"]);
    return new Response(JSON.stringify({ decision_id: "dcn_1", outcome: "allow", verdict: "v", reason: {}, classes: [] }));
  }) as unknown as typeof fetch;
  const c = new Client({ baseUrl: "http://gw", token: "t", fetch: fetchFn });
  const why = "Prüfung für Łódź — 東京";
  await c.decideStream({ action: "file.transfer", destination: { id: "d" }, justification: why }, "Łódź.csv", new Uint8Array([1]));
  assert.equal(JSON.parse(meta).justification, why);
  assert.equal(name, "Łódź.csv");
});

test("observe mode does not block", async () => {
  const calls: string[] = [];
  const fetchFn = (async (url: string) => {
    calls.push(new URL(url).pathname);
    return new Response(JSON.stringify({ decision_id: "dcn_1", outcome: "deny", enforced: false, reason: { code: "x" }, classes: [] }));
  }) as unknown as typeof fetch;
  const c = new Client({ baseUrl: "http://gw", token: "t", fetch: fetchFn });
  let sent = false;
  await c.transfer({ action: "file.transfer", destination: { id: "d" } }, new Uint8Array([1]), async () => { sent = true; return 200; });
  assert.ok(sent);
  assert.deepEqual(calls, ["/v1/decisions/stream", "/v1/receipts"]);
});
