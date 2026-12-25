import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { normalise, parseDoc, sameDoc, stringifyDoc } from "./policyDoc";

const dir = path.resolve(__dirname, "../../../internal/policy/templates");
const templates = readdirSync(dir).filter((f) => f.endsWith(".yaml"));

describe("policy document round trip", () => {
  it("finds the server's templates", () => {
    expect(templates.length).toBeGreaterThanOrEqual(6);
  });
  for (const f of templates) {
    it(`keeps ${f} unchanged from document to builder and back`, () => {
      const text = readFileSync(path.join(dir, f), "utf8");
      const original = parseDoc(text); // the document
      const builder = structuredClone(original); // what the builder edits
      const out = stringifyDoc(builder); // the text it shows
      const again = parseDoc(out);
      expect(normalise(again)).toEqual(normalise(original));
      // A second round gives byte-identical text: the text view is stable.
      expect(stringifyDoc(again)).toBe(out);
      expect(sameDoc(original, again)).toBe(true);
    });
  }
  it("drops empty optional fields and keeps booleans that matter", () => {
    const d = parseDoc("schema: datactl.policy/v1\nid: x\nrules:\n  - id: a\n    effect: deny\n    exceptable: true\n    title: ''\n    match: {fact: action, op: eq, value: tool.call}\n");
    const text = stringifyDoc(d);
    expect(text).not.toContain("title");
    expect(text).toContain("exceptable: true");
  });
  it("keeps unknown keys so that the server can report them", () => {
    const d = parseDoc("schema: datactl.policy/v1\nid: x\nbogus: 1\nrules: []\n");
    expect(stringifyDoc(d)).toContain("bogus: 1");
  });
  it("rejects text that is not a mapping", () => {
    expect(() => parseDoc("- a\n- b")).toThrow();
    expect(() => parseDoc("id: [")).toThrow();
  });
  it("keeps numbers, lists and nested conditions", () => {
    const text = "schema: datactl.policy/v1\nid: x\nrules:\n  - id: a\n    effect: hold\n    match:\n      any:\n        - {fact: content.records, op: gt, value: 1000}\n        - not: {fact: content.classes, op: has_any, value: [personal.*, payment.*]}\n";
    const d = parseDoc(text);
    expect(normalise(parseDoc(stringifyDoc(d)))).toEqual(normalise(d));
  });
});
