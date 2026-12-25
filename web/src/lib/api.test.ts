import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, buildPath, csrf, fixNulls, request, setApiHooks } from "./api";

type Call = { url: string; init: RequestInit };
let calls: Call[];
let answers: Response[];

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": status >= 400 ? "application/problem+json" : "application/json", ...headers } });
const problem = (status: number, code: string, extra: Record<string, unknown> = {}) => json(status, { type: "about:blank", title: "x", status, code, detail: `detail ${code}`, request_id: "req_body", ...extra }, { "X-Request-Id": "req_header" });
const header = (c: Call, name: string) => (c.init.headers as Record<string, string>)[name];

beforeEach(() => {
  calls = [];
  answers = [];
  csrf.clear();
  setApiHooks({ stepUp: undefined, reauthenticate: undefined, signedOut: undefined });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      const next = answers.shift();
      if (!next) throw new Error("no answer prepared");
      return next;
    }),
  );
});
afterEach(() => vi.unstubAllGlobals());

describe("request", () => {
  it("sends the session cookie, the CSRF header on writes and an idempotency key on creates", async () => {
    csrf.learn({ csrf: "dctl_csrf_abc", user: { id: "usr_1" } });
    answers.push(json(200, { ok: true }), json(201, { id: "x" }), json(200, { ok: true }), json(204, null));
    await api.get("/api/v1/sources");
    await api.post("/api/v1/sources", { name: "a" });
    await api.put("/api/v1/sources/src_1", { name: "b" });
    await api.patch("/api/v1/me", { name: "c" });
    expect(calls.map((c) => c.init.credentials)).toEqual(["same-origin", "same-origin", "same-origin", "same-origin"]);
    expect(header(calls[0], "X-CSRF-Token")).toBeUndefined();
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    expect(header(calls[1], "X-CSRF-Token")).toBe("dctl_csrf_abc");
    expect(header(calls[1], "Idempotency-Key")).toMatch(/\S{8,}/);
    expect(header(calls[2], "Idempotency-Key")).toBeTruthy();
    expect(header(calls[3], "Idempotency-Key")).toBeUndefined();
    expect(header(calls[1], "Idempotency-Key")).not.toBe(header(calls[2], "Idempotency-Key"));
  });

  it("builds query strings without empty values", () => {
    expect(buildPath("/a", { q: "x y", limit: 5, status: "", tier: undefined, unowned: false, stale: true })).toBe("/a?q=x+y&limit=5&stale=true");
    expect(buildPath("/a")).toBe("/a");
  });

  it("decodes problem+json into an error with code, detail, field errors and the request ID", async () => {
    answers.push(problem(422, "invalid_request", { errors: [{ location: "body.name", message: "expected length >= 1" }] }));
    const err = (await api.post("/api/v1/sources", {}).catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.code).toBe("invalid_request");
    expect(err.detail).toBe("detail invalid_request");
    expect(err.requestId).toBe("req_body");
    expect(err.fieldErrors()).toEqual({ name: "expected length >= 1" });
  });

  it("takes the request ID from the header when the body has none", async () => {
    answers.push(json(500, { title: "Internal", status: 500, code: "internal" }, { "X-Request-Id": "req_h" }));
    const err = (await api.get("/api/v1/overview").catch((e) => e)) as ApiError;
    expect(err.requestId).toBe("req_h");
  });

  it("says offline when the network fails", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new TypeError("failed"));
    const err = (await api.get("/api/v1/overview").catch((e) => e)) as ApiError;
    expect(err.code).toBe("offline");
  });

  it("turns a null list into an empty one, only where the contract says a list is", () => {
    expect(fixNulls({ items: null, next: null, classes: null, detail: { signals: null } })).toEqual({ items: [], next: null, classes: [], detail: { signals: [] } });
  });
});

describe("the token of the session", () => {
  const session = (token: string, user: string) => json(200, { user: { id: user }, csrf: token });

  it("comes with the session and is kept in memory only", async () => {
    answers.push(session("t1", "usr_1"), json(204, null));
    await api.get("/api/v1/session");
    await api.del("/api/v1/tokens/tok_1");
    expect(header(calls[1], "X-CSRF-Token")).toBe("t1");
    expect(localStorage).toHaveLength(0);
  });

  it("is asked for again when the same person signed in in another tab", async () => {
    csrf.learn({ csrf: "old", user: { id: "usr_1" } });
    answers.push(problem(403, "csrf"), session("new", "usr_1"), json(201, { id: "x" }));
    await api.post("/api/v1/sources", { name: "a" });
    expect(calls.map((c) => c.init.method)).toEqual(["POST", "GET", "POST"]);
    expect(header(calls[2], "X-CSRF-Token")).toBe("new");
    expect(header(calls[2], "Idempotency-Key")).toBe(header(calls[0], "Idempotency-Key"));
  });

  it("is not used for somebody else who signed in in another tab", async () => {
    csrf.learn({ csrf: "old", user: { id: "usr_1" } });
    answers.push(problem(403, "csrf"), session("theirs", "usr_2"));
    const err = (await api.post("/api/v1/sources", { name: "a" }).catch((e) => e)) as ApiError;
    expect(err.code).toBe("csrf");
    expect(calls).toHaveLength(2);
  });
});

describe("step up", () => {
  it("asks the person, then repeats the same request with the same idempotency key", async () => {
    csrf.learn({ csrf: "c", user: { id: "usr_1" } });
    const ask = vi.fn(async () => undefined);
    setApiHooks({ stepUp: ask });
    answers.push(problem(403, "step_up_required"), json(201, { id: "usr_1" }));
    const out = await api.post<{ id: string }>("/api/v1/users", { email: "a@b.example" });
    expect(out.id).toBe("usr_1");
    expect(ask).toHaveBeenCalledTimes(1);
    expect(calls).toHaveLength(2);
    expect(calls[1].init.body).toBe(calls[0].init.body);
    expect(header(calls[1], "Idempotency-Key")).toBe(header(calls[0], "Idempotency-Key"));
  });

  it("gives up when the person cancels, and does not ask twice for one request", async () => {
    setApiHooks({ stepUp: async () => Promise.reject(new ApiError(403, { code: "step_up_cancelled" })) });
    answers.push(problem(403, "step_up_required"));
    const err = (await api.post("/api/v1/users", {}).catch((e) => e)) as ApiError;
    expect(err.code).toBe("step_up_cancelled");
    expect(calls).toHaveLength(1);
  });

  it("does not loop when the server still wants a code after the person gave one", async () => {
    const ask = vi.fn(async () => undefined);
    setApiHooks({ stepUp: ask });
    answers.push(problem(403, "step_up_required"), problem(403, "step_up_required"));
    const err = (await api.post("/api/v1/users", {}).catch((e) => e)) as ApiError;
    expect(err.code).toBe("step_up_required");
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it("is not triggered by the confirmation call itself", async () => {
    const ask = vi.fn();
    setApiHooks({ stepUp: ask });
    answers.push(problem(403, "step_up_required"));
    await request("POST", "/api/v1/session/factor", { body: { code: "1" }, recover: false }).catch(() => undefined);
    expect(ask).not.toHaveBeenCalled();
  });
});

describe("a session that ended", () => {
  it("asks to sign in again and repeats the request", async () => {
    const again = vi.fn(async () => undefined);
    setApiHooks({ reauthenticate: again });
    answers.push(problem(401, "sign_in_required"), json(200, { ok: 1 }));
    await expect(api.post("/api/v1/grants", { a: 1 })).resolves.toEqual({ ok: 1 });
    expect(again).toHaveBeenCalledTimes(1);
  });

  it("signs out when nobody can recover the session, but never for the sign in calls themselves", async () => {
    const out = vi.fn();
    setApiHooks({ signedOut: out });
    answers.push(problem(401, "sign_in_required"), problem(401, "wrong_credentials"));
    await api.get("/api/v1/overview").catch(() => undefined);
    expect(out).toHaveBeenCalledTimes(1);
    await api.post("/api/v1/session", { email: "a", password: "b" }).catch(() => undefined);
    expect(out).toHaveBeenCalledTimes(1);
  });
});
