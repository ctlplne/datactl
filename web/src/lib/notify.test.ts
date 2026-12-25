import { describe, expect, it } from "vitest";
import { cleanCode, codeOk, emptyForm, needsAttention, problems, toRequest, type ChannelForm } from "./notify";
import { evidenceScope, keyFile, keyLine, verifyCommand } from "./evidence";

const mail = (over: Partial<ChannelForm> = {}): ChannelForm => ({ ...emptyForm("smtp"), name: "Ops mail", host: "smtp.example", from: "datactl@example.com", scope: "shared", to: "a@example.com, b@example.com", ...over });

describe("a channel form becomes the request the server describes", () => {
  it("sends mail settings with the default port of the chosen security, and the team's addresses", () => {
    const r = toRequest(mail({ security: "tls", secret: "pw", username: "sender" }));
    expect(r).toEqual({ kind: "smtp", name: "Ops mail", scope: "shared", settings: { host: "smtp.example", port: 465, security: "tls", username: "sender", from: "datactl@example.com", to: ["a@example.com", "b@example.com"] }, secrets: { password: "pw" } });
  });
  it("leaves out a secret that was not typed, so that changing the target keeps the old one", () => {
    expect(toRequest(mail()).secrets).toBeUndefined();
    expect(toRequest({ ...emptyForm("webhook"), name: "Hook", url: "https://x.example/h" }).secrets).toBeUndefined();
  });
  it("puts each secret under the name the server expects", () => {
    expect(toRequest({ ...emptyForm("slack"), name: "S", secret: "https://hooks.example/x" }).secrets).toEqual({ url: "https://hooks.example/x" });
    expect(toRequest({ ...emptyForm("teams"), name: "T", secret: "https://flow.example/x" }).secrets).toEqual({ url: "https://flow.example/x" });
    expect(toRequest({ ...emptyForm("pagerduty"), name: "P", secret: "key" }).secrets).toEqual({ routing_key: "key" });
    expect(toRequest({ ...emptyForm("webhook"), name: "W", url: "https://x.example", secret: "s" }).secrets).toEqual({ signing: "s" });
  });
  it("keeps Slack, Teams and PagerDuty shared, whatever the form said", () => {
    expect(toRequest({ ...emptyForm("slack"), name: "S", scope: "personal", secret: "u" }).scope).toBe("shared");
  });
});

describe("what is wrong before anything is sent", () => {
  it("accepts a good mail channel", () => {
    expect(problems(mail(), true)).toEqual({});
  });
  it("names the field of each mistake", () => {
    const p = problems(mail({ name: "", host: "", from: "ünï@example.com", to: "" }), true);
    expect(Object.keys(p).sort()).toEqual(["from", "host", "name", "to"]);
  });
  it("never allows a password in clear text, and asks for the switch before clear text at all", () => {
    expect(problems(mail({ security: "none" }), true).security).toBe("nc.err.cleartext");
    expect(problems(mail({ security: "none", allowCleartext: true, username: "u" }), true).security).toBe("nc.err.cleartextLogin");
    expect(problems(mail({ security: "none", allowCleartext: true }), true).security).toBeUndefined();
  });
  it("needs the secret of Slack at creation, but not when the target is changed", () => {
    expect(problems({ ...emptyForm("slack"), name: "S" }, true).secret).toBe("nc.err.secret");
    expect(problems({ ...emptyForm("slack"), name: "S" }, false).secret).toBeUndefined();
  });
  it("asks for the switch before http", () => {
    expect(problems({ ...emptyForm("webhook"), name: "W", url: "http://x.example" }, true).url).toBe("nc.err.http");
  });
});

describe("a stored secret belongs to the address it was given for", () => {
  const stored = mail();
  it("asks for the secret again when where the channel connects changes", () => {
    expect(problems({ ...stored, host: "other.example" }, false, stored, true).secret).toBe("nc.err.binds");
    expect(problems({ ...stored, host: "other.example", secret: "pw" }, false, stored, true).secret).toBeUndefined();
    expect(problems({ ...stored, port: "2525" }, false, stored, true).secret).toBe("nc.err.binds");
  });
  it("keeps the stored one when the address is the same, or when there is none", () => {
    expect(problems({ ...stored, name: "Renamed", from: "other@example.com" }, false, stored, true).secret).toBeUndefined();
    expect(problems({ ...stored, host: "other.example" }, false, stored, false).secret).toBeUndefined();
  });
  it("accepts a reference only when it names a file or a variable", () => {
    expect(problems({ ...stored, secretRef: true, secret: "hunter2" }, true).secret).toBe("nc.err.ref");
    expect(problems({ ...stored, secretRef: true, secret: "file:/etc/datactl/secrets/mail" }, true).secret).toBeUndefined();
    expect(problems({ ...stored, secretRef: true, secret: "env:DATACTL_SECRET_MAIL" }, true).secret).toBeUndefined();
  });
});

describe("the health of a channel", () => {
  it("needs a person when it fails, or has failed since it last worked", () => {
    expect(needsAttention({ status: "failing" })).toBe(true);
    expect(needsAttention({ status: "ok", last_success_at: "2026-12-25T10:00:00Z" })).toBe(false);
    expect(needsAttention({ status: "ok", last_failure_at: "2026-12-25T11:00:00Z", last_success_at: "2026-12-25T10:00:00Z" })).toBe(true);
    expect(needsAttention({ status: "disabled", last_failure_at: "2026-12-25T11:00:00Z" })).toBe(false);
  });
});

describe("confirmation codes", () => {
  it("accepts six digits typed with spaces or a dash", () => {
    expect(cleanCode("123 456")).toBe("123456");
    expect(codeOk("123-456")).toBe(true);
    expect(codeOk("12345")).toBe(false);
    expect(codeOk("12345a")).toBe(false);
  });
});

describe("what the auditor is told to run", () => {
  it("names the bundle and the key file", () => {
    expect(verifyCommand("evd_01")).toBe("datactl-verify evd_01.zip --key keys.txt");
  });
  it("writes one key per line in the form datactl-verify reads, and keeps a revoked key visible as a comment", () => {
    expect(keyLine({ purpose: "evidence-manifest", public_key: "AAAA" })).toBe("ed25519:evidence-manifest:AAAA");
    expect(keyLine({ purpose: "evidence-manifest", public_key: "ed25519:evidence-manifest:AAAA" })).toBe("ed25519:evidence-manifest:AAAA");
    expect(keyFile([{ purpose: "evidence-manifest", public_key: "AAAA" }, { purpose: "audit-checkpoint", public_key: "BBBB", revoked_at: "2026-12-01T00:00:00Z" }])).toBe("ed25519:evidence-manifest:AAAA\n# revoked\n# ed25519:audit-checkpoint:BBBB");
  });
  it("counts the changes of a scope", () => {
    expect(evidenceScope({ kind: "changes", changes: ["chg_1", "chg_2"] }).n).toBe(2);
    expect(evidenceScope({ kind: "range", from: "2026-01-01T00:00:00Z" }).n).toBe(0);
  });
});
