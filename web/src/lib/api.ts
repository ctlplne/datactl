// The one place that talks to the server. It sends the session cookie and the
// CSRF header, adds an Idempotency-Key to creating requests, decodes
// application/problem+json, and repeats a request once after the person has
// confirmed their second factor or signed in again, so that a form is never lost.
import type { components } from "./api.gen";
import { arrayKeys } from "./arrays.gen";
import { markHeld } from "./held";

export type Schemas = components["schemas"];

export interface ProblemDetail {
  location?: string;
  message?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly requestId: string;
  readonly errors: ProblemDetail[];
  readonly extra: Record<string, unknown>;
  constructor(status: number, body: Partial<Schemas["Problem"]> & Record<string, unknown>, requestId = "") {
    const detail = typeof body.detail === "string" ? body.detail : "";
    super(detail || (typeof body.title === "string" ? body.title : "") || `Request failed with status ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.code = typeof body.code === "string" ? body.code : status === 0 ? "offline" : "unknown";
    this.title = typeof body.title === "string" ? body.title : "";
    this.detail = detail;
    this.requestId = (typeof body.request_id === "string" && body.request_id) || requestId;
    this.errors = Array.isArray(body.errors) ? (body.errors as ProblemDetail[]) : [];
    this.extra = body;
  }
  /** Field messages keyed by the last part of their location, for form errors. */
  fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const e of this.errors) {
      const loc = (e.location ?? "").replace(/^body\.?/, "");
      if (e.message) out[loc || "_"] = out[loc || "_"] ?? e.message;
    }
    return out;
  }
}

export interface Hooks {
  /** Asks the person for an authenticator code. Resolves when the session is fresh; rejects when they give up. */
  stepUp?: () => Promise<void>;
  /** Asks the person to sign in again. Resolves with the new CSRF token. */
  reauthenticate?: () => Promise<void>;
  /** Called when the server says the session is gone and nobody can recover it. */
  signedOut?: () => void;
}

const hooks: Hooks = {};
/** Asks the person for their authenticator before a sensitive action that the client cannot repeat by itself, such as a download. */
export const askStepUp = (): Promise<void> => (hooks.stepUp ? hooks.stepUp() : Promise.resolve());

export function setApiHooks(h: Hooks): void {
  Object.assign(hooks, h);
}

/**
 * The token that unsafe requests carry, and whose session it belongs to. It
 * lives in memory only: the server gives it to a page that asks for its session.
 */
let held = { token: "", user: "" };
export const csrf = {
  get: (): string => held.token,
  learn: (body: unknown): void => {
    const s = body as { csrf?: unknown; user?: { id?: unknown } } | null | undefined;
    if (s && typeof s === "object" && typeof s.csrf === "string" && s.csrf) held = { token: s.csrf, user: typeof s.user?.id === "string" ? s.user.id : "" };
  },
  clear: (): void => {
    held = { token: "", user: "" };
  },
};

export type Query = Record<string, string | number | boolean | undefined | null>;

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  /** Send an Idempotency-Key. Defaults to true for POST and PUT. */
  idempotent?: boolean;
  signal?: AbortSignal;
  /** Set to false for the calls that are themselves the recovery, so they cannot wait on themselves. */
  recover?: boolean;
}

export function buildPath(path: string, query?: Query): string {
  if (!query) return path;
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `${path}?${s}` : path;
}

export function newKey(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

async function once(method: string, url: string, opt: RequestOptions, key: string | undefined): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opt.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    if (held.token) headers["X-CSRF-Token"] = held.token;
  }
  if (key) headers["Idempotency-Key"] = key;
  try {
    return await fetch(url, {
      method,
      headers,
      credentials: "same-origin",
      body: opt.body === undefined ? undefined : JSON.stringify(opt.body),
      signal: opt.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, { code: "offline", title: "Offline", detail: "The server could not be reached." });
  }
}

/** A list that the server left null is an empty list for every screen. */
export function fixNulls(v: unknown, key?: string): unknown {
  if (v === null) return key && arrayKeys.has(key) ? [] : null;
  if (Array.isArray(v)) return v.map((x) => fixNulls(x));
  if (typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as object)) o[k] = fixNulls(x, k);
    return o;
  }
  return v;
}

async function decode<T>(res: Response): Promise<T> {
  const requestId = res.headers.get("X-Request-Id") ?? "";
  if (res.ok) {
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    return (text ? fixNulls(JSON.parse(text)) : undefined) as T;
  }
  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    body = { title: res.statusText };
  }
  throw new ApiError(res.status, body, requestId);
}

/** Paths whose own 401 or 403 answers are part of signing in, not a lost session. */
const authPaths = ["/api/v1/session", "/api/v1/installation", "/api/v1/invites/accept"];

/** Asks for the token of the present session. Says no when another tab has signed in as somebody else. */
async function sameSession(): Promise<boolean> {
  const before = held.user;
  try {
    await request("GET", "/api/v1/session", { recover: false });
  } catch {
    return false;
  }
  return held.token !== "" && (before === "" || held.user === before);
}

export async function request<T>(method: string, path: string, opt: RequestOptions = {}): Promise<T> {
  const url = buildPath(path, opt.query);
  const idem = opt.idempotent ?? (method === "POST" || method === "PUT");
  const key = idem ? newKey() : undefined; // one key per logical request, kept across a retry
  let stepped = false;
  let reauthed = false;
  let asked = false;
  for (;;) {
    const res = await once(method, url, opt, key);
    if (res.ok) {
      const body = await decode<T>(res);
      csrf.learn(body);
      return body;
    }
    let err: ApiError | undefined;
    try {
      await decode<T>(res);
    } catch (e) {
      err = e as ApiError;
    }
    if (!err) throw new ApiError(res.status, {});
    const isAuth = authPaths.includes(path) && method !== "DELETE";
    if (err.code === "held") markHeld();
    if (opt.recover === false) throw err;
    if (err.code === "step_up_required" && !stepped && hooks.stepUp) {
      stepped = true;
      await hooks.stepUp();
      continue;
    }
    if (err.code === "csrf" && !asked) {
      asked = true;
      if (await sameSession()) continue;
    }
    if ((err.code === "sign_in_required" || err.code === "csrf") && !reauthed && !isAuth && hooks.reauthenticate) {
      reauthed = true;
      await hooks.reauthenticate();
      continue;
    }
    if (err.code === "sign_in_required" && !isAuth) hooks.signedOut?.();
    throw err;
  }
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>("GET", path, { query, signal }),
  post: <T>(path: string, body?: unknown, opt: Omit<RequestOptions, "body"> = {}) => request<T>("POST", path, { ...opt, body }),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, { body }),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, { body, idempotent: false }),
  del: <T = void>(path: string) => request<T>("DELETE", path, {}),
};

/** Path segment encoding for identifiers that came from the server. */
export const seg = encodeURIComponent;

export interface Page<T> {
  items: T[];
  next?: string;
}
