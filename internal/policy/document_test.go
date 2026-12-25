package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const yamlPolicy = `
schema: datactl.policy/v1
id: sample
title: Sample
revision: 3
timezone: Europe/Berlin
decision_ttl: 10m
sets:
  destinations:
    partners: [dst_b, dst_a, dst_a]
  classes:
    secrets: ["credential.*", payment.pan]
rules:
  - id: z-last
    effect: allow
    obligations:
      - {type: redact, classes: [personal.phone, personal.email], strategy: mask}
    match:
      all:
        - {fact: destination.id, op: in, value: ["$partners"]}
        - {fact: content.records, op: lte, value: 1000}
  - id: a-first
    tier: guardrail
    effect: deny
    code: restricted_class
    match:
      any:
        - {fact: content.classes, op: has_any, value: ["$secrets"]}
        - all:
            - {fact: context.time_of_day, op: between, value: ["22:00", "06:00"]}
            - {not: {fact: subject.kind, op: eq, value: human}}
`

const jsonPolicy = `{
  "rules": [
    {"match": {"any": [
        {"all": [{"not": {"op": "eq", "value": "human", "fact": "subject.kind"}},
                 {"value": ["22:00", "06:00"], "op": "between", "fact": "context.time_of_day"}]},
        {"value": ["$secrets"], "op": "has_any", "fact": "content.classes"}
      ]}, "code": "restricted_class", "effect": "deny", "tier": "guardrail", "id": "a-first", "mode": "enforce"},
    {"obligations": [{"strategy": "mask", "classes": ["personal.email", "personal.phone"], "type": "redact"}],
     "effect": "allow", "id": "z-last",
     "match": {"all": [{"fact": "content.records", "op": "lte", "value": 1000},
                       {"fact": "destination.id", "op": "in", "value": ["$partners"]}]}}
  ],
  "sets": {"classes": {"secrets": ["payment.pan", "credential.*"]}, "destinations": {"partners": ["dst_a", "dst_b"]}},
  "decision_ttl": "10m0s", "timezone": "Europe/Berlin", "revision": 3, "title": "Sample", "id": "sample",
  "schema": "datactl.policy/v1"
}`

func canon(t testing.TB, src string) string {
	t.Helper()
	b, err := mustParse(t, src).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCanonicalYAMLAndJSONAgree(t *testing.T) {
	y, j := canon(t, yamlPolicy), canon(t, jsonPolicy)
	if y != j {
		t.Fatalf("canonical bytes differ:\n%s\n%s", y, j)
	}
	// Canonical output is itself a valid document with the same canonical form.
	if again := canon(t, y); again != y {
		t.Fatalf("canonical form is not stable:\n%s\n%s", y, again)
	}
	d1, _ := mustParse(t, yamlPolicy).Digest(testSum)
	d2, _ := mustParse(t, jsonPolicy).Digest(testSum)
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatalf("digests %q %q", d1, d2)
	}
	if _, err := mustParse(t, yamlPolicy).Digest(nil); err == nil {
		t.Fatal("digest without a hash function must fail: the package performs no cryptography")
	}
	if strings.Contains(y, "\n") {
		t.Fatal("canonical form has newlines")
	}
}

func TestCanonicalChangesWithMeaning(t *testing.T) {
	base := canon(t, yamlPolicy)
	for name, mut := range map[string]string{
		"value":  strings.Replace(yamlPolicy, "value: 1000", "value: 1001", 1),
		"effect": strings.Replace(yamlPolicy, "effect: deny", "effect: hold", 1),
		"set":    strings.Replace(yamlPolicy, "[dst_b, dst_a, dst_a]", "[dst_b, dst_c]", 1),
		"mode":   strings.Replace(yamlPolicy, "tier: guardrail", "tier: guardrail\n    mode: coach", 1),
	} {
		if canon(t, mut) == base {
			t.Errorf("a change of %s did not change the canonical bytes", name)
		}
	}
}

func TestStrictDecoding(t *testing.T) {
	const head = "schema: datactl.policy/v1\nid: t\n"
	cases := []struct {
		name, src, want string
	}{
		{"unknown top-level key", head + "colour: red\n", "line 3: unknown key \"colour\""},
		{"unknown rule key", head + "rules:\n  - id: a\n    effect: deny\n    sevrity: high\n", "line 6: unknown key \"sevrity\""},
		{"unknown condition key", head + "rules:\n  - id: a\n    effect: deny\n    match:\n      fact: action\n      op: eq\n      valeu: x\n", "line 9: unknown key \"valeu\""},
		{"duplicate key", head + "rules:\n  - id: a\n    effect: deny\n    effect: allow\n", "line 6: key \"effect\" appears twice"},
		{"wrong schema", "schema: datactl.policy/v2\nid: t\n", "line 1: schema must be"},
		{"missing id", "schema: datactl.policy/v1\n", "id is required"},
		{"bad effect", head + "rules:\n  - id: a\n    effect: maybe\n", "line 5: effect must be"},
		{"bad tier", head + "rules:\n  - id: a\n    effect: deny\n    tier: top\n", "line 6: tier must be"},
		{"alias", head + "rules:\n  - &r {id: a, effect: deny}\n  - *r\n", "anchors and aliases are not allowed"},
		{"condition with two forms", head + "rules:\n  - id: a\n    effect: deny\n    match: {all: [{fact: action, op: eq, value: x}], not: {fact: action, op: eq, value: y}}\n", "exactly one of"},
		{"empty all", head + "rules:\n  - id: a\n    effect: deny\n    match: {all: []}\n", "needs a non-empty list"},
		{"rules is not a list", head + "rules: {a: 1}\n", "rules must be a list"},
		{"bad duration", head + "decision_ttl: soon\n", "must be a duration"},
		{"bad time", head + "rules:\n  - id: a\n    effect: deny\n    valid_until: tomorrow\n", "RFC 3339"},
		{"null value", head + "rules:\n  - id: a\n    effect: deny\n    match: {fact: action, op: eq, value: null}\n", "cannot be empty"},
		{"nested value", head + "rules:\n  - id: a\n    effect: deny\n    match: {fact: action, op: in, value: [[a]]}\n", "plain values only"},
		{"empty document", "", "document is empty"},
		{"two documents", head + "---\nschema: x\n", "more than one document"},
		{"json trailing comma", "{\"schema\": \"datactl.policy/v1\",}", "syntax error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.src))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to contain %q", err, c.want)
			}
			var pe *ParseError
			if !asParseError(err, &pe) || len(pe.Errors) == 0 {
				t.Fatalf("error %T is not a ParseError", err)
			}
		})
	}
	if _, err := Parse(bytes.Repeat([]byte("#"), MaxDocumentBytes+1)); err == nil {
		t.Fatal("oversized document accepted")
	}
	if _, err := Parse([]byte(head + "rules:\n  - id: a\n    effect: deny\n    match: " + strings.Repeat("{not: ", 40) + "{fact: action, op: eq, value: x}" + strings.Repeat("}", 40) + "\n")); err == nil || !strings.Contains(err.Error(), "nested more than") {
		t.Fatalf("deep nesting: %v", err)
	}
}

func asParseError(err error, target **ParseError) bool { return errors.As(err, target) }

func TestParseReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte("schema: datactl.policy/v1\nid: t\nrules:\n  - {id: a, effect: nope}\n  - {id: b, effect: yep}\n"))
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("%T", err)
	}
	if len(pe.Errors) != 2 || pe.Errors[0].Line != 4 || pe.Errors[1].Line != 5 {
		t.Fatalf("%+v", pe.Errors)
	}
}

func TestJSONSourceWithTabsAndUnicode(t *testing.T) {
	src := "{\n\t\"schema\": \"datactl.policy/v1\",\n\t\"id\": \"t\",\n\t\"rules\": [{\"id\": \"a\", \"effect\": \"deny\", \"reason\": \"Verbot \\u00fcber alles\"}]\n}"
	d := mustParse(t, src)
	if d.Rules[0].Reason != "Verbot über alles" {
		t.Fatalf("%q", d.Rules[0].Reason)
	}
}

// shuffled copies a generic tree, permuting every list whose order carries no
// meaning: rules, all, any and value lists of the set-like operators.
func shuffled(rng *rand.Rand, v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = shuffled(rng, x, k)
		}
		if op, _ := t["op"].(string); op == "between" {
			out["value"] = t["value"] // order matters here
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = shuffled(rng, x, key)
		}
		switch key {
		case "rules", "all", "any", "value", "obligations", "overrides", "classes", "allow_fields":
			rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		}
		return out
	}
	return v
}

func TestCanonicalStableUnderReordering(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 200; i++ {
		d := randomDocument(rng, 8)
		want, err := d.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		var generic any
		if err := json.Unmarshal(want, &generic); err != nil {
			t.Fatal(err)
		}
		for round := 0; round < 3; round++ {
			s := shuffled(rng, generic, "")
			var src []byte
			if round%2 == 0 {
				src, _ = yaml.Marshal(s)
			} else {
				src, _ = json.MarshalIndent(s, "", "\t")
			}
			d2, err := Parse(src)
			if err != nil {
				t.Fatalf("reparse: %v\n%s", err, src)
			}
			got, err := d2.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("canonical bytes changed under reordering:\n%s\n%s\nsource:\n%s", want, got, src)
			}
		}
	}
}
