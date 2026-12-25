// Client of the datactl decision API, version 1. It uses fetch and the Web
// Crypto API, which every current runtime has, and nothing else.

export interface Destination { id?: string; host?: string }
export interface Resource { type: string; id: string }
export interface Content {
  text?: string;
  record?: unknown;
  file?: { name: string; data: string };
  records?: number;
  unique_subjects?: number;
}
export interface DecisionRequest {
  action: string;
  destination: Destination;
  purpose?: string;
  resource?: Resource;
  acting_for?: string;
  justification?: string;
  content?: Content;
}
export interface Decision {
  schema: string;
  /** false when the deployment only observes; absent means enforced */
  enforced?: boolean;
  decision_id: string;
  outcome: string;
  mode: string;
  reason: { code: string; rule?: string; message: string };
  alternative?: string;
  inspection: string;
  classes: { class: string; tier: string; count: number; max_confidence: number }[];
  content?: { text: string };
  digest: string;
  verdict?: string;
  expires_at?: string;
}
export interface VerdictCheck { verdict: string; digest: string; destination: string; action: string; purpose?: string }
export interface VerdictResult { valid: boolean; code?: string; message?: string }
export interface Receipt { decision_id: string; status: "sent" | "refused_by_receiver" | "failed"; digest?: string; receiver_status?: number }

export class DatactlError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, detail: string) {
    super(`datactl: ${status} ${code}: ${detail}`);
    this.status = status;
    this.code = code;
  }
}

export class NotAllowedError extends Error {
  readonly decision: Decision;
  constructor(decision: Decision) {
    super(`datactl: the policy does not allow this transfer (${decision.reason.code})`);
    this.decision = decision;
  }
}

/** The digest form of the API: sha256:<hex>. */
export async function digest(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
  return "sha256:" + Array.from(sum, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function allowed(d: Decision): boolean {
  if (d.enforced === false) return true; // the deployment only observes
  return !!d.verdict && (d.outcome === "allow" || d.outcome === "allow_with_obligations");
}

export class Client {
  private opt: { baseUrl: string; token: string; grant?: string; fetch?: typeof fetch };
  constructor(opt: { baseUrl: string; token: string; grant?: string; fetch?: typeof fetch }) {
    this.opt = opt;
  }

  private async call<T>(method: string, path: string, body?: BodyInit, headers: Record<string, string> = {}): Promise<T> {
    const h: Record<string, string> = { Authorization: `Bearer ${this.opt.token}`, ...headers };
    if (this.opt.grant) h["Datactl-Grant"] = this.opt.grant;
    const res = await (this.opt.fetch ?? fetch)(this.opt.baseUrl.replace(/\/$/, "") + path, { method, body, headers: h });
    const text = await res.text();
    if (!res.ok) {
      let p: { code?: string; detail?: string } = {};
      try { p = JSON.parse(text); } catch { /* not JSON */ }
      throw new DatactlError(res.status, p.code ?? "unknown", p.detail ?? "");
    }
    return (text ? JSON.parse(text) : {}) as T;
  }

  decide(r: DecisionRequest, idempotencyKey?: string): Promise<Decision> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (idempotencyKey) h["Idempotency-Key"] = idempotencyKey;
    return this.call("POST", "/v1/decisions", JSON.stringify(r), h);
  }

  decideStream(r: DecisionRequest, name: string, body: Uint8Array, idempotencyKey?: string): Promise<Decision> {
    // btoa takes only Latin-1: encode the JSON as UTF-8 first.
    let binary = "";
    for (const b of new TextEncoder().encode(JSON.stringify({ ...r, content: undefined }))) binary += String.fromCharCode(b);
    const meta = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const h: Record<string, string> = { "Datactl-Request": meta, "Datactl-Filename": encodeURIComponent(name), "Content-Type": "application/octet-stream" };
    if (idempotencyKey) h["Idempotency-Key"] = idempotencyKey;
    return this.call("POST", "/v1/decisions/stream", body as BodyInit, h);
  }

  checkVerdict(q: VerdictCheck): Promise<VerdictResult> {
    return this.call("POST", "/v1/verdicts/check", JSON.stringify(q), { "Content-Type": "application/json" });
  }

  sendReceipt(r: Receipt): Promise<unknown> {
    return this.call("POST", "/v1/receipts", JSON.stringify(r), { "Content-Type": "application/json" });
  }

  /**
   * Wraps an upload: decide, check the verdict for the bytes about to go, send
   * only then, and report what happened. `send` gets the exact bytes and
   * returns the status the receiver answered with.
   */
  async transfer(r: DecisionRequest, data: Uint8Array, send: (bytes: Uint8Array) => Promise<number>): Promise<Decision> {
    const d = await this.decideStream(r, "transfer", data);
    if (!allowed(d)) throw new NotAllowedError(d);
    const out = d.content ? new TextEncoder().encode(d.content.text) : data;
    if (d.enforced !== false) {
      const where = r.destination.id ?? r.destination.host ?? "";
      const v = await this.checkVerdict({ verdict: d.verdict!, digest: await digest(out), destination: where, action: r.action, purpose: r.purpose });
      if (!v.valid) throw new Error(`datactl: the verdict does not hold (${v.code})`);
    }
    let status = 0;
    let failure: unknown;
    try { status = await send(out); } catch (e) { failure = e; }
    await this.sendReceipt({ decision_id: d.decision_id, digest: await digest(out), receiver_status: status || undefined, status: failure ? "failed" : status >= 300 ? "refused_by_receiver" : "sent" });
    if (failure) throw failure;
    return d;
  }
}
