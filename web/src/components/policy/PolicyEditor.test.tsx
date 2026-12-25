import { readFileSync } from "node:fs";
import path from "node:path";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { normalise, parseDoc } from "@/lib/policyDoc";
import { mockServer, ok, renderApp } from "@/test/render";
import { PolicyEditor, useEditorState, useFacts, useLiveCheck } from "./PolicyEditor";

afterEach(() => vi.unstubAllGlobals());

const template = readFileSync(path.resolve(__dirname, "../../../../internal/policy/templates/no-restricted-to-external-models.yaml"), "utf8");
const facts = [
  { name: "action", label: "the action", type: "enum", values: ["model.submit", "tool.call", "tool.result"], can_be_unknown: true, from: ["action"], description: "" },
  { name: "destination.kind", label: "the kind of destination", type: "enum", values: ["model", "tool"], can_be_unknown: true, from: [], description: "" },
  { name: "destination.locality", label: "the destination locality", type: "enum", values: ["local", "external"], can_be_unknown: true, from: [], description: "" },
  { name: "destination.trust", label: "the trust level of the destination", type: "enum", values: ["approved", "approved_external", "unapproved"], can_be_unknown: true, from: [], description: "" },
  { name: "content.max_tier", label: "the highest sensitivity tier in the content", type: "tier", can_be_unknown: true, from: [], description: "" },
  { name: "content.inspection", label: "the inspection state", type: "enum", values: ["complete", "partial"], can_be_unknown: true, from: [], description: "" },
  { name: "content.classes", label: "the classes found", type: "set", class_set: true, can_be_unknown: true, from: [], description: "" },
];

function Harness() {
  const editor = useEditorState(template);
  const f = useFacts();
  const check = useLiveCheck(editor.text);
  return (
    <>
      <PolicyEditor editor={editor} facts={f} check={check} />
      <output data-testid="text">{editor.text}</output>
    </>
  );
}

describe("rule builder", () => {
  it("shows the document it was given as the same document, and changes only what was edited", async () => {
    const server = mockServer([
      { path: "/api/v1/policy-facts", respond: () => ok({ items: facts }) },
      { path: "/api/v1/classes", respond: () => ok({ items: [{ id: "personal.email", name: "Email" }] }) },
      {
        method: "POST",
        path: "/api/v1/policy-check",
        respond: () => ok({ valid: true, digest: "sha256:abc", errors: [], findings: [], title: "t", rules: [{ id: "restricted-not-to-external-model", sentence: "Deny the operation when restricted data goes to an external model.", title: "", tier: "guardrail", mode: "enforce", effect: "deny" }] }),
      },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Harness />);
    const user = userEvent.setup();

    // Untouched: the text is the same document as the template, key for key.
    const first = screen.getByTestId("text").textContent as string;
    expect(normalise(parseDoc(first))).toEqual(normalise(parseDoc(template)));

    // The server's plain-language sentence appears under the rule.
    expect(await screen.findByText("Deny the operation when restricted data goes to an external model.")).toBeInTheDocument();
    expect(await screen.findByText("No errors. The server accepts this policy.")).toBeInTheDocument();

    // Edit one rule's title in the builder.
    await user.click(screen.getByRole("button", { name: /Show the details: restricted-not-to-external-model/ }));
    const title = screen.getAllByLabelText("What it does, in a few words")[0];
    await user.clear(title);
    await user.type(title, "Edited title");
    const after = parseDoc(screen.getByTestId("text").textContent as string);
    const before = parseDoc(template);
    expect(after.rules[0].title).toBe("Edited title");
    after.rules[0].title = before.rules[0].title;
    expect(normalise(after)).toEqual(normalise(before));
  });

  it("builds a rule from facts without writing any text", async () => {
    const server = mockServer([
      { path: "/api/v1/policy-facts", respond: () => ok({ items: facts }) },
      { path: "/api/v1/classes", respond: () => ok({ items: [] }) },
      { method: "POST", path: "/api/v1/policy-check", respond: () => ok({ valid: true, digest: "d", errors: [], findings: [], title: "", rules: [] }) },
    ]);
    vi.stubGlobal("fetch", vi.fn(server.fn));
    renderApp(<Harness />);
    const user = userEvent.setup();
    await screen.findByText("Rules");
    await user.click(await screen.findByRole("button", { name: "Add a rule" }));
    const n = parseDoc(template).rules.length; // the new rule comes after these
    await user.click(screen.getByRole("button", { name: new RegExp(`Show the details: rule-${n + 1}`) }));
    const rule = within(document.getElementById(`rule-${n}-body`) as HTMLElement);
    await user.selectOptions(rule.getByLabelText("What happens"), "hold");
    await waitFor(() => expect(screen.getByTestId("text").textContent).toMatch(new RegExp(`id: rule-${n + 1}[\\s\\S]*effect: hold`)));
    // The first test the builder offers uses a known fact and a valid operator for it.
    const doc = parseDoc(screen.getByTestId("text").textContent as string);
    const added = doc.rules.find((r) => r.id === `rule-${n + 1}`);
    expect(added?.match).toEqual({ all: [{ fact: "action", op: "eq", value: "model.submit" }] });
  });
});
