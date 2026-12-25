import { describe, expect, it } from "vitest";
import { approvalEnd } from "./approvals";
import { countdown, deliveryTone, deliveryWords, fromDraft, inZone, lessTime, nextStep, planSentences, problemWords, refusalOf, safeLink, spanWords, toDraft, type Case, type CasePlan } from "./cases";

const min = 60_000;
const hour = 60 * min;
const day = 24 * hour;

describe("deadlines in words", () => {
  it("says the two units that matter, and no more", () => {
    expect(spanWords(20_000)).toBe("less than a minute");
    expect(spanWords(45 * min)).toBe("45 minutes");
    expect(spanWords(2 * hour + 10 * min)).toBe("2 hours and 10 minutes");
    expect(spanWords(20 * hour + 40 * min)).toBe("20 hours");
    expect(spanWords(2 * day + 3 * hour)).toBe("2 days and 3 hours");
    expect(spanWords(12 * day + 5 * hour)).toBe("12 days");
    expect(spanWords(day)).toBe("24 hours");
  });
  it("counts down to a deadline and counts up from one that passed", () => {
    const now = Date.parse("2026-12-25T10:00:00Z");
    expect(countdown("2026-12-25T12:00:00Z", now)).toEqual({ text: "in 2 hours", late: false });
    expect(countdown("2026-12-24T10:00:00Z", now)).toEqual({ text: "24 hours ago", late: true });
    expect(countdown(undefined, now)).toBeNull();
  });
  it("shows a moment in the zone it is asked for, not in the zone of the test machine", () => {
    expect(inZone("2026-12-25T23:30:00Z", "Asia/Tokyo")).toContain("26 Dec");
    expect(inZone("2026-12-25T23:30:00Z", "America/Los_Angeles")).toContain("25 Dec");
    expect(inZone("2026-12-25T23:30:00Z", "Asia/Tokyo")).toContain("08:30");
  });
});

const plan: CasePlan = {
  fix_hours: 72,
  steps: [
    { who: ["owner", "responder"], minutes: 240, channels: "all" },
    { who: ["deputy"], minutes: 240, channels: "other" },
    { who: ["managers"], minutes: 480, channels: "all" },
  ],
  calendar: { time_zone: "Europe/Berlin", days: [1, 2, 3, 4, 5], from: "09:00", to: "17:00", holidays: ["2026-12-25"] },
};

describe("plans in sentences", () => {
  it("writes one sentence per step, then the deadline and the working time", () => {
    const s = planSentences(plan);
    expect(s[0]).toBe("Step 1: ask the owner and the responder on every confirmed channel. They have 4 hours; then step 2 starts.");
    expect(s[1]).toContain("on a channel that no earlier step used");
    expect(s[2]).toContain("then datactl asks again and keeps reminding");
    expect(s[3]).toBe("The problem has to be gone within 3 days.");
    expect(s[4]).toBe("Time counts only on Monday to Friday, 09:00 to 17:00, in Europe/Berlin. One day off does not count.");
  });
  it("says that every hour counts when there is no calendar, and names a person by name", () => {
    const s = planSentences({ fix_hours: 10, steps: [{ who: ["usr_1"], minutes: 90, channels: "inbox" }] }, { usr_1: "Dana Weiss" });
    expect(s[0]).toContain("Dana Weiss");
    expect(s[0]).toContain("in the inbox only");
    expect(s[0]).toContain("90 minutes");
    expect(s[1]).toBe("The problem has to be gone within 10 hours.");
    expect(s[2]).toBe("Every hour counts, also at night.");
  });
  it("finds what gives people less time, as the server does", () => {
    const tighter: CasePlan = { ...plan, fix_hours: 24, steps: [{ ...plan.steps[0], minutes: 60 }, plan.steps[1], plan.steps[2]], calendar: undefined };
    expect(lessTime(tighter, plan)).toEqual(["24 instead of 72 hours to fix a problem", "1 hour instead of 4 hours to answer in step 1", "nights and days off count too"]);
    expect(lessTime(plan, plan)).toEqual([]);
    expect(lessTime({ ...plan, fix_hours: 100 }, plan)).toEqual([]);
  });
});

describe("the plan form", () => {
  it("round trips a plan", () => {
    const r = fromDraft(toDraft(plan));
    expect(r.errors).toEqual([]);
    expect(r.plan).toEqual(plan);
  });
  it("names each mistake before anything is sent", () => {
    const d = toDraft(plan);
    d.steps[0].who = [];
    d.steps[1].minutes = "0";
    d.fix = "9000";
    d.zone = "Mars/Olympus";
    d.from = "9am";
    d.days = [];
    d.holidays = "25 December";
    expect(fromDraft(d).errors).toEqual(["csr.plan.needWho", "csr.plan.badMinutes", "csr.plan.badFix", "csr.plan.invalidZone", "csr.plan.invalidTime", "csr.plan.needDay", "csr.plan.invalidHoliday"]);
  });
  it("leaves the calendar out when the person does not want working hours", () => {
    const d = toDraft(plan);
    d.calendar = false;
    expect(fromDraft(d).plan?.calendar).toBeUndefined();
  });
});

const base: Case = {
  id: "cas_1", name: "C-1", title: "Everybody can read it", kind: "exposure", severity: "high", state: "open", present: true, checkable: true, can_take: true, mine: true, overdue: false, reopened: 0,
  facts: {}, first_seen_at: "2026-12-25T10:00:00Z", last_seen_at: "2026-12-25T10:00:00Z", opened_at: "2026-12-25T10:00:00Z",
};
const me = { name: "Dana Weiss" };
const any = () => true;

describe("the one thing to do next", () => {
  it("is to take an open case that the person may take", () => {
    expect(nextStep(base, me, any).kind).toBe("take");
    expect(nextStep({ ...base, can_take: false, mine: false }, me, any).kind).toBe("wait");
  });
  it("is to repair a taken case whose problem is still there and which has a goal, otherwise to say it is fixed", () => {
    const taken = { ...base, state: "taken" as const, taken_by: "Dana Weiss" };
    expect(nextStep(taken, me, any).kind).toBe("fixed");
    const goal = { ...taken, goal: { object_id: "obj_1", principal_id: "prn_1", action: "read" as const } };
    expect(nextStep(goal, me, any)).toEqual({ kind: "propose_repair", to: "/explore/objects/obj_1/access/prn_1?action=read" });
    expect(nextStep({ ...goal, present: false }, me, any).kind).toBe("fixed");
    const found = { ...taken, facts: { examples: [{ id: "obj_9", type: "object", text: "public/payroll" }] } };
    expect(nextStep(found, me, any)).toEqual({ kind: "propose_repair", to: "/explore/objects/obj_9?tab=access" });
    expect(nextStep({ ...found, kind: "coverage" as const }, me, any).kind).toBe("fixed");
    const named = { ...found, facts: { ...found.facts, principal_id: "prn_7" } };
    expect(nextStep(named, me, any)).toEqual({ kind: "propose_repair", to: "/explore/objects/obj_9/access/prn_7?action=read" });
  });
  it("is a fresh look for a fixed case that datactl can check, and a person's judgement for one it cannot", () => {
    const fixed = { ...base, state: "fixed" as const, taken_by: "Dana Weiss", fixed_by: "Dana Weiss" };
    expect(nextStep(fixed, me, any).kind).toBe("look_again");
    expect(nextStep({ ...fixed, checkable: false }, me, any).kind).toBe("second_person");
    expect(nextStep({ ...fixed, checkable: false, severity: "low" }, me, any).kind).toBe("close");
    expect(nextStep({ ...fixed, checkable: false }, { name: "Omar Haddad" }, any).kind).toBe("close");
  });
  it("is the second person's decision about an exception, never the asker's own", () => {
    const x = { ...base, state: "taken" as const, exception: { until: "2027-01-01T00:00:00Z", reason: "r", asked_by: "Omar Haddad" } };
    expect(nextStep(x, me, any).kind).toBe("decide_exception");
    expect(nextStep(x, { name: "Omar Haddad" }, any).kind).toBe("wait_exception");
    expect(nextStep(x, me, (p) => p !== "changes.approve").kind).toBe("wait_exception");
  });
  it("is nothing for a case that is finished", () => {
    expect(nextStep({ ...base, state: "verified" }, me, any).kind).toBe("none");
    expect(nextStep({ ...base, state: "closed" }, me, any).kind).toBe("none");
    expect(nextStep({ ...base, state: "accepted" }, me, any).kind).toBe("wait");
  });
});

describe("refusals of the server", () => {
  it("knows exactly the ones that have words", () => {
    for (const c of ["already_taken", "still_there", "own_work", "personal_answer", "wrong_state", "forbidden"]) expect(refusalOf(c)).toBe(c);
    expect(refusalOf("invalid_request")).toBeNull();
  });
});

describe("what became of a message", () => {
  it("never shows accepted in the colour of success", () => {
    expect(deliveryTone("accepted")).not.toBe("good");
    expect(deliveryTone("delivered")).toBe("good");
    expect(deliveryTone("read")).toBe("good");
    expect(deliveryTone("failed")).toBe("bad");
  });
  it("uses the exact words for each state", () => {
    expect(["queued", "accepted", "delivered", "read", "failed", "expired"].map(deliveryWords)).toEqual(["Queued", "Accepted by the receiver", "Delivered", "Read", "Failed", "Expired"]);
  });
  it("explains a stored reason, and shows an unknown one as it is", () => {
    expect(problemWords("tls_verification_failed")).toContain("certificate");
    expect(problemWords("something_new")).toBe("something_new");
    expect(problemWords(undefined)).toBe("");
  });
});

describe("addresses from the server", () => {
  it("follows only paths inside the console", () => {
    expect(safeLink("/cases/cas_1")).toBe("/cases/cas_1");
    expect(safeLink("//evil.example/x")).toBeNull();
    expect(safeLink("https://evil.example")).toBeNull();
    expect(safeLink("/\\evil")).toBeNull();
    expect(safeLink(undefined)).toBeNull();
  });
});

describe("the end date of an exception or an approval", () => {
  const now = Date.parse("2026-12-25T10:00:00Z");
  it("must be in the future and within a year", () => {
    expect(approvalEnd("", now)).toBeNull();
    expect(approvalEnd("2026-12-24", now)?.problem).toBe("past");
    expect(approvalEnd("2027-03-01", now)?.problem).toBeUndefined();
    expect(approvalEnd("2028-03-01", now)?.problem).toBe("far");
  });
});
