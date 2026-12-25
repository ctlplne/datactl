package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValidBundles(t *testing.T) {
	for _, c := range []struct {
		name string
		opt  fxOptions
		exit int
		verd string
	}{
		{"complete", fxOptions{complete: true, names: true}, 0, "valid"},
		{"with gaps", fxOptions{withheld: true}, 2, "valid_with_gaps"},
		{"names", fxOptions{names: true}, 2, "valid_with_gaps"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBundle(t, c.opt)
			r := check(t, b.seal(), b.keys())
			if r.Exit != c.exit || r.Verdict != c.verd {
				t.Fatalf("verdict %s (%d): %v", r.Verdict, r.Exit, codes(r))
			}
			for _, f := range r.Findings {
				if f.Severity == sevError {
					t.Errorf("unexpected %+v", f)
				}
			}
		})
	}
}

func TestNoKeyMeansCouldNotCheck(t *testing.T) {
	b := newBundle(t, fxOptions{complete: true})
	r := check(t, b.seal(), nil)
	if r.Exit != 3 || !has(r, "signature.no_key") {
		t.Fatalf("%d %v", r.Exit, codes(r))
	}
	if !strings.Contains(r.Signer, "unknown") {
		t.Errorf("the signer is not said to be unknown: %q", r.Signer)
	}
}

type mutation struct {
	name  string
	want  string // finding code
	exit  int
	build func(b *bundle) []entry
}

func resealed(fn func(b *bundle)) func(b *bundle) []entry {
	return func(b *bundle) []entry { fn(b); return b.seal() }
}

func raw(name string, fn func([]byte) []byte) func(b *bundle) []entry {
	return func(b *bundle) []entry { return edit(b.seal(), name, fn) }
}

func lineOf(data []byte, i int) []byte {
	return bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})[i]
}

func joinLines(lines [][]byte) []byte { return append(bytes.Join(lines, []byte{'\n'}), '\n') }

func splitLines(data []byte) [][]byte {
	return bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
}

func flip(data []byte, at int) []byte { data[at] ^= 0x01; return data }

func TestEveryDamageIsNamed(t *testing.T) {
	other := newKey(purposeManifest)
	table := []mutation{
		// Content changed after signing.
		{"a flipped byte in the chain", "file.digest", 1, raw("audit.jsonl", func(d []byte) []byte { return flip(d, 50) })},
		{"a flipped byte in checkpoints", "file.digest", 1, raw("checkpoints.jsonl", func(d []byte) []byte { return flip(d, 50) })},
		{"a flipped byte in changes", "file.digest", 1, raw("changes.jsonl", func(d []byte) []byte { return flip(d, 20) })},
		{"a flipped byte in decisions", "file.digest", 1, raw("decisions.jsonl", func(d []byte) []byte { return flip(d, 20) })},
		{"a flipped byte in a policy", "file.digest", 1, raw("policies/default-r3.json", func(d []byte) []byte { return flip(d, 20) })},
		{"a flipped byte in keys", "file.digest", 1, raw("keys.json", func(d []byte) []byte { return flip(d, 30) })},
		{"a flipped byte in the readme", "file.digest", 1, raw("README.txt", func(d []byte) []byte { return flip(d, 3) })},
		{"a flipped byte in the manifest", "signature.bad", 1, raw("manifest.json", func(d []byte) []byte { return flip(d, len(d)/2) })},
		{"a removed line", "file.digest", 1, raw("audit.jsonl", func(d []byte) []byte {
			l := splitLines(d)
			return joinLines(slices.Delete(l, 2, 3))
		})},

		// The same damage, with the manifest repaired and signed again by the real key.
		{"a changed event, resealed", "chain.link", 1, resealed(func(b *bundle) {
			b.files["audit.jsonl"] = bytes.Replace(b.files["audit.jsonl"], []byte(`"outcome":"success"`), []byte(`"outcome":"denied" `), 1)
			b.files["audit.jsonl"] = bytes.Replace(b.files["audit.jsonl"], []byte(`"denied" `), []byte(`"failed"`), 1)
		})},
		{"a removed line, resealed", "chain.seq", 1, resealed(func(b *bundle) {
			b.files["audit.jsonl"] = joinLines(slices.Delete(splitLines(b.files["audit.jsonl"]), 2, 3))
		})},
		{"a duplicated line, resealed", "chain.seq", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["audit.jsonl"])
			b.files["audit.jsonl"] = joinLines(slices.Insert(l, 3, l[2]))
		})},
		{"two swapped lines, resealed", "chain.seq", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["audit.jsonl"])
			l[1], l[2] = l[2], l[1]
			b.files["audit.jsonl"] = joinLines(l)
		})},
		{"a truncated end, resealed with the manifest adjusted", "checkpoint.range", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["audit.jsonl"])
			b.files["audit.jsonl"] = joinLines(l[:5])
			b.man["audit"] = map[string]any{"events": 5, "first_seq": 1, "last_seq": 5, "first_prev": zeroHash}
		})},
		{"a truncated end, resealed with the old manifest", "chain.bounds", 1, resealed(func(b *bundle) {
			b.files["audit.jsonl"] = joinLines(splitLines(b.files["audit.jsonl"])[:5])
		})},
		{"an event of another tenant", "chain.tenant", 1, resealed(func(b *bundle) {
			b.files["audit.jsonl"] = bytes.Replace(b.files["audit.jsonl"], []byte(fxTenant), []byte("ten_0000000000000000000000000b"), 1)
		})},
		{"a checkpoint that says something else", "checkpoint.mismatch", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["checkpoints.jsonl"])
			stmt := canonOf(t, map[string]any{"schema": schemaCheckStmt, "tenant": fxTenant, "seq": 4, "hash": strings.Repeat("ab", 32), "at": "2026-02-01T11:00:00.000000Z", "key_id": b.au.id(), "instance": "ins_x"})
			l[0] = canonOf(t, map[string]any{"schema": schemaCheckRec, "seq": 4, "statement": string(stmt), "signature": b.au.sign(stmt)})
			b.files["checkpoints.jsonl"] = joinLines(l)
		})},
		{"a checkpoint with a broken signature", "checkpoint.signature", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["checkpoints.jsonl"])
			stmt := canonOf(t, map[string]any{"schema": schemaCheckStmt, "tenant": fxTenant, "seq": 4, "hash": strings.Repeat("ab", 32), "at": "2026-02-01T11:00:00.000000Z", "key_id": b.au.id(), "instance": "ins_x"})
			l[0] = canonOf(t, map[string]any{"schema": schemaCheckRec, "seq": 4, "statement": string(stmt), "signature": newKey(purposeCheckpoint).sign(stmt)})
			b.files["checkpoints.jsonl"] = joinLines(l)
		})},
		{"a checkpoint signed outside its key's validity", "checkpoint.key_validity", 1, resealed(func(b *bundle) {
			b.files["keys.json"] = canonOf(t, map[string]any{"schema": schemaKeys, "keys": []any{
				map[string]any{"id": b.au.id(), "purpose": b.au.purpose, "public_key": b.au.text(), "created_at": "2026-01-01T00:00:00.000000Z", "retired_at": "2026-01-02T00:00:00.000000Z"},
				map[string]any{"id": b.ev.id(), "purpose": b.ev.purpose, "public_key": b.ev.text(), "created_at": "2026-01-01T00:00:00.000000Z"}}})
		})},
		{"a manifest signed by a key used outside its validity", "signature.key_validity", 1, resealed(func(b *bundle) {
			b.files["keys.json"] = canonOf(t, map[string]any{"schema": schemaKeys, "keys": []any{
				map[string]any{"id": b.au.id(), "purpose": b.au.purpose, "public_key": b.au.text(), "created_at": "2026-01-01T00:00:00.000000Z"},
				map[string]any{"id": b.ev.id(), "purpose": b.ev.purpose, "public_key": b.ev.text(), "created_at": "2026-01-01T00:00:00.000000Z", "revoked_at": "2026-02-01T00:00:00.000000Z"}}})
		})},
		{"a signing key that is not in the key history", "signature.key_unlisted", 1, resealed(func(b *bundle) {
			b.files["keys.json"] = canonOf(t, map[string]any{"schema": schemaKeys, "keys": []any{
				map[string]any{"id": b.au.id(), "purpose": b.au.purpose, "public_key": b.au.text(), "created_at": "2026-01-01T00:00:00.000000Z"}}})
		})},
		{"a changed record count", "file.records", 1, resealed(func(b *bundle) { b.counts["changes.jsonl"] = 5 })},
		{"a removed change, resealed", "change.missing", 1, resealed(func(b *bundle) {
			b.files["changes.jsonl"] = joinLines(splitLines(b.files["changes.jsonl"])[1:])
		})},
		{"a changed plan", "change.digest", 1, resealed(func(b *bundle) {
			b.files["changes.jsonl"] = bytes.ReplaceAll(b.files["changes.jsonl"], []byte(`"kind":"remove_access","schema":1`), []byte(`"kind":"remove_access","schema":2`))
		})},
		{"step counts that do not add up", "change.items", 1, resealed(func(b *bundle) {
			b.files["changes.jsonl"] = bytes.Replace(b.files["changes.jsonl"], []byte(`"steps":2`), []byte(`"steps":3`), 1)
		})},
		{"a policy whose text changed", "policy.digest", 1, resealed(func(b *bundle) {
			b.files["policies/default-r3.json"] = bytes.Replace(b.files["policies/default-r3.json"], []byte(`{\"rules\":[]}`), []byte(`{\"rules\":[1]}`), 1)
		})},
		{"decisions under another policy digest", "decision.policy_digest", 1, resealed(func(b *bundle) {
			b.files["decisions.jsonl"] = bytes.Replace(b.files["decisions.jsonl"], []byte(`"policy_digest":"sha256:`), []byte(`"policy_digest":"sha256:0`), 1)
		})},
		{"decisions out of order", "decision.order", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["decisions.jsonl"])
			l[0], l[1] = l[1], l[0]
			b.files["decisions.jsonl"] = joinLines(l)
		})},
		{"people although the manifest says none", "people.undeclared", 1, resealed(func(b *bundle) {
			b.files["people.json"] = canonOf(t, map[string]any{"schema": schemaPeople, "people": []any{}})
		})},

		// Archive structure.
		{"an extra file", "archive.unexpected_file", 1, func(b *bundle) []entry { return append(b.seal(), entry{"extra.txt", []byte("hi")}) }},
		{"a missing file", "archive.missing_file", 1, func(b *bundle) []entry {
			return slices.DeleteFunc(b.seal(), func(e entry) bool { return e.name == "changes.jsonl" })
		}},
		{"a duplicate name", "archive.name_duplicate", 1, func(b *bundle) []entry {
			e := b.seal()
			return append(e, entry{"audit.jsonl", []byte("x\n")})
		}},
		{"a name that differs only in case", "archive.name_duplicate", 1, func(b *bundle) []entry {
			return append(b.seal(), entry{"README.TXT", []byte("x")})
		}},
		{"a parent directory name", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{"../evil", []byte("x")}) }},
		{"a nested parent directory name", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{"policies/../../evil", []byte("x")}) }},
		{"an absolute name", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{"/etc/passwd", []byte("x")}) }},
		{"a backslash name", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{`a\b`, []byte("x")}) }},
		{"a directory entry", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{"policies/", nil}) }},
		{"a control character in a name", "archive.name_invalid", 1, func(b *bundle) []entry { return append(b.seal(), entry{"a\nb", []byte("x")}) }},

		// Signatures and keys.
		{"a manifest re-signed with another key", "signature.unknown_signer", 1, func(b *bundle) []entry { return b.sealed(other, nil) }},
		{"a manifest from a newer format", "manifest.schema", 3, resealed(func(b *bundle) { b.man["schema"] = "datactl.evidence/v2" })},

		// Cases, approvals and ownership.
		{"a case that was removed", "case.missing", 1, resealed(func(b *bundle) { b.files["cases.jsonl"] = joinLines(splitLines(b.files["cases.jsonl"])[1:]) })},
		{"an approval that was removed", "approval.missing", 1, resealed(func(b *bundle) { b.files["approvals.jsonl"] = nil })},
		{"a case that appears twice", "case.duplicate", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["cases.jsonl"])
			b.files["cases.jsonl"] = joinLines(slices.Insert(l, 1, l[0]))
		})},
		{"cases out of order", "case.invalid", 1, resealed(func(b *bundle) {
			l := splitLines(b.files["cases.jsonl"])
			l[0], l[1] = l[1], l[0]
			b.files["cases.jsonl"] = joinLines(l)
		})},
		{"a verified case that no look has checked", "case.unproven", 1, resealed(func(b *bundle) {
			b.files["cases.jsonl"] = bytes.Replace(b.files["cases.jsonl"], []byte(`"event":"verified"`), []byte(`"event":"fixed"`), 1)
		})},
		{"a closed case that is shown as open", "case.invalid", 1, resealed(func(b *bundle) {
			b.files["cases.jsonl"] = bytes.Replace(b.files["cases.jsonl"], []byte(`"state":"verified"`), []byte(`"state":"taken"`), 1)
		})},
		{"an exception by one person", "case.exception", 1, resealed(func(b *bundle) {
			b.files["cases.jsonl"] = bytes.Replace(b.files["cases.jsonl"], []byte(`"approved_by":"usr_00000000000000000000000002"`), []byte(`"approved_by":"usr_00000000000000000000000001"`), 1)
		})},
		{"an exception that nobody approved", "case.exception", 1, resealed(func(b *bundle) {
			b.files["cases.jsonl"] = bytes.Replace(b.files["cases.jsonl"], []byte(`"approved_by":"usr_00000000000000000000000002",`), nil, 1)
		})},
		{"an approval by one person", "approval.same_person", 1, resealed(func(b *bundle) {
			b.files["approvals.jsonl"] = bytes.Replace(b.files["approvals.jsonl"], []byte(`"decided_by":"usr_00000000000000000000000002"`), []byte(`"decided_by":"usr_00000000000000000000000001"`), 1)
		})},
		{"an approval without a name", "approval.invalid", 1, resealed(func(b *bundle) {
			b.files["approvals.jsonl"] = bytes.Replace(b.files["approvals.jsonl"], []byte(`"decided_by":"usr_00000000000000000000000002",`), nil, 1)
		})},
		{"a responsibility nobody accepted", "ownership.invalid", 1, resealed(func(b *bundle) {
			b.files["ownership.jsonl"] = bytes.Replace(b.files["ownership.jsonl"], []byte(`"answered_at":"2026-02-01T10:00:01.000000Z",`), nil, 1)
		})},

		// Gaps.
		{"a gap that was removed", "gap.undeclared", 1, resealed(func(b *bundle) { b.gaps = nil })},
		{"a gap with a wrong count", "gap.mismatch", 1, resealed(func(b *bundle) { b.gaps[0]["count"] = 7 })},
		{"a chain that starts late without saying so", "gap.undeclared", 1, resealed(func(b *bundle) {
			b.files["audit.jsonl"] = joinLines(splitLines(b.files["audit.jsonl"])[1:])
			var first map[string]any
			_ = jsonUnmarshal(lineOf(b.files["audit.jsonl"], 0), &first)
			b.man["audit"] = map[string]any{"events": 5, "first_seq": 2, "last_seq": 6, "first_prev": first["prev"]}
		})},
	}
	for _, m := range table {
		t.Run(m.name, func(t *testing.T) {
			opt := fxOptions{names: true}
			if strings.Contains(m.name, "people although") {
				opt = fxOptions{}
			}
			if strings.Contains(m.name, "wrong count") {
				opt = fxOptions{withheld: true}
			}
			b := newBundle(t, opt)
			entries := m.build(b)
			keys := b.keys()
			r := check(t, entries, keys)
			if r.Exit != m.exit || !has(r, m.want) {
				t.Fatalf("want exit %d with %s, got %s (%d): %v", m.exit, m.want, r.Verdict, r.Exit, codes(r))
			}
		})
	}
}

func TestWrongKeyAndMixedPurposes(t *testing.T) {
	b := newBundle(t, fxOptions{complete: true})
	wrong := newKey(purposeManifest)
	k, _ := parseKey(wrong.text())
	if r := check(t, b.seal(), []publicKey{k}); r.Exit != 1 || !has(r, "signature.unknown_signer") {
		t.Errorf("a wrong key: %d %v", r.Exit, codes(r))
	}
	// The audit key does not verify a manifest, even with the right bytes.
	a, _ := parseKey(b.au.text())
	if r := check(t, b.seal(), []publicKey{a}); r.Exit != 1 {
		t.Errorf("a key of another purpose: %d %v", r.Exit, codes(r))
	}
	// A key inside the bundle is never trusted: sign with a fresh key that the
	// bundle itself lists.
	rogue := newKey(purposeManifest)
	b.files["keys.json"] = canonOf(t, map[string]any{"schema": schemaKeys, "keys": []any{
		map[string]any{"id": rogue.id(), "purpose": rogue.purpose, "public_key": rogue.text(), "created_at": "2026-01-01T00:00:00.000000Z"},
		map[string]any{"id": b.au.id(), "purpose": b.au.purpose, "public_key": b.au.text(), "created_at": "2026-01-01T00:00:00.000000Z"}}})
	r := check(t, b.sealed(rogue, nil), b.keys())
	if r.Exit != 1 || !has(r, "signature.unknown_signer") || !strings.Contains(r.Signer, "unknown") {
		t.Errorf("a key found in the bundle: %d %v signer %q", r.Exit, codes(r), r.Signer)
	}
	if r := check(t, b.sealed(rogue, nil), nil); r.Exit != 3 {
		t.Errorf("a key found in the bundle and none supplied: %d", r.Exit)
	}
}

func TestExternalCheckpoint(t *testing.T) {
	b := newBundle(t, fxOptions{complete: true, names: true})
	l := splitLines(b.files["audit.jsonl"])
	hashAt := func(i int) string { s := sha256.Sum256(l[i]); return hex.EncodeToString(s[:]) }
	cp := func(seq int, hash string) external {
		stmt := canonOf(t, map[string]any{"schema": schemaCheckStmt, "tenant": fxTenant, "seq": seq, "hash": hash, "at": "2026-02-01T12:00:00.000000Z", "key_id": b.au.id(), "instance": "ins_x"})
		sig, _ := decodeSig(b.au.sign(stmt))
		return external{name: "kept", statement: stmt, signature: sig}
	}
	audit, _ := parseKey(b.au.text())
	keys := append(b.keys(), audit)
	if r := check(t, b.seal(), keys, cp(5, hashAt(4))); r.Exit != 0 {
		t.Errorf("a matching checkpoint: %d %v", r.Exit, codes(r))
	}
	if r := check(t, b.seal(), keys, cp(5, strings.Repeat("0", 64))); r.Exit != 1 || !has(r, "checkpoint.mismatch") {
		t.Errorf("a checkpoint that does not match: %d %v", r.Exit, codes(r))
	}
	if r := check(t, b.seal(), keys, cp(9, hashAt(4))); r.Exit != 1 || !has(r, "checkpoint.not_reached") {
		t.Errorf("a checkpoint beyond the end: %d %v", r.Exit, codes(r))
	}
}

func TestCompressionBomb(t *testing.T) {
	b := newBundle(t, fxOptions{complete: true})
	e := b.seal()
	zeros := make([]byte, 64<<20)
	e = append(e, entry{"bomb.bin", zeros})
	r := check(t, e, b.keys())
	if r.Exit != 1 || !has(r, "archive.ratio") {
		t.Fatalf("%d %v", r.Exit, codes(r))
	}
}

func TestNotAZip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.zip")
	if err := os.WriteFile(p, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := verify(p, nil, nil); r.Exit != 3 || !has(r, "archive.unreadable") {
		t.Fatalf("%d %v", r.Exit, codes(r))
	}
}

// Any byte that changes anywhere inside the bundle files must make the result
// something other than valid.
func TestRandomDamageIsAlwaysCaught(t *testing.T) {
	b := newBundle(t, fxOptions{names: true, withheld: true})
	good := b.seal()
	keys := b.keys()
	if r := check(t, good, keys); r.Exit != 2 {
		t.Fatalf("the starting point is not valid: %v", codes(r))
	}
	rng := rand.New(rand.NewPCG(7, 11))
	for i := 0; i < 400; i++ {
		e := slices.Clone(good)
		f := rng.IntN(len(e))
		data := slices.Clone(e[f].data)
		if len(data) == 0 {
			continue
		}
		at := rng.IntN(len(data))
		data[at] ^= byte(1 + rng.IntN(255))
		e[f].data = data
		r := check(t, e, keys)
		if r.Exit == 0 || r.Exit == 2 {
			t.Fatalf("byte %d of %s was changed and the result is %s (%d)", at, e[f].name, r.Verdict, r.Exit)
		}
	}
}

func TestCanonicalForm(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":1,"a":[true,null,"x"]}`:                     `{"a":[true,null,"x"],"b":1}`,
		`{ "a" : 1.0 , "b":1e3, "c": 9007199254740993 }`:  `{"a":1,"b":1000,"c":9007199254740992}`,
		`"é\u0007/\u007f"`:                                "\"é\\u0007/\u007f\"",
		`[0.000001,1e21,1.5e-7,-0,123456789012345680000]`: `[0.000001,1e+21,1.5e-7,0,123456789012345680000]`,
		`{"😀":1,"￿":2}`:                                   "{\"\U0001F600\":1,\"￿\":2}",
	} {
		got, err := canonicalize([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %s, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{`{"a":1,"a":2}`, `{"a":1} x`, `[1,`, `1e999`} {
		if _, err := canonicalize([]byte(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestCommandLine(t *testing.T) {
	b := newBundle(t, fxOptions{complete: true, names: true})
	dir := t.TempDir()
	path := filepath.Join(dir, "b.zip")
	writeZip(t, path, b.seal())
	keyFile := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(keyFile, []byte("# the auditor's copy\n\n"+b.ev.text()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := run([]string{path, "--key", keyFile}, &out, &errs); code != 0 || !strings.Contains(out.String(), "VALID") || !strings.Contains(out.String(), "does not prove") {
		t.Fatalf("%d\n%s\n%s", code, out.String(), errs.String())
	}
	out.Reset()
	if code := run([]string{"--json", "--key=" + b.ev.text(), path}, &out, &errs); code != 0 || !strings.Contains(out.String(), `"verdict": "valid"`) {
		t.Fatalf("%d\n%s", code, out.String())
	}
	if code := run([]string{path}, &out, &errs); code != 3 {
		t.Errorf("no key: %d", code)
	}
	if code := run([]string{}, &out, &errs); code != 3 {
		t.Errorf("no arguments: %d", code)
	}
	if code := run([]string{path, "--key", "ed25519:x:@@@"}, &out, &errs); code != 3 {
		t.Errorf("a bad key: %d", code)
	}
}

// outside makes a checkpoint that was kept outside datactl.
func (b *bundle) outside(seq int64, hash, at string) external {
	stmt := canonOf(b.t, map[string]any{"schema": schemaCheckStmt, "tenant": fxTenant, "seq": seq, "hash": hash, "at": at, "key_id": b.au.id(), "instance": "ins_x"})
	sig, err := decodeSig(b.au.sign(stmt))
	if err != nil {
		b.t.Fatal(err)
	}
	return external{name: "kept.checkpoint", statement: stmt, signature: sig}
}

func hashOfLine(data []byte, i int) string {
	sum := sha256.Sum256(lineOf(data, i))
	return hex.EncodeToString(sum[:])
}

// After a restore the trail goes on from an older record. Checkpoints of the
// lost part are not a sign of tampering, but only when they are what they say.
func TestATrailThatWasRestored(t *testing.T) {
	const before, after = "2026-02-01T10:00:04.500000Z", "2026-02-01T10:00:05.500000Z"
	lost := strings.Repeat("ab", 32)
	for _, c := range []struct {
		name  string
		edit  func(b *bundle)
		ext   func(b *bundle) external
		exit  int
		codes []string
	}{
		{"a restore is declared", nil, nil, 2, nil},
		{"a checkpoint of the lost part, at a number that was used again", nil, func(b *bundle) external { return b.outside(6, lost, before) }, 2, []string{"checkpoint.lost_in_restore"}},
		{"a checkpoint of the lost part, beyond the new end", nil, func(b *bundle) external { return b.outside(90, lost, before) }, 2, []string{"checkpoint.lost_in_restore"}},
		{"a checkpoint from before the backup still counts", nil, func(b *bundle) external { return b.outside(3, hashOfLine(b.files["audit.jsonl"], 2), before) }, 2, []string{"checkpoint.external_ok"}},
		{"a changed record from before the backup", nil, func(b *bundle) external { return b.outside(3, lost, before) }, 1, []string{"checkpoint.mismatch"}},
		{"a different record after the restore", nil, func(b *bundle) external { return b.outside(6, lost, after) }, 1, []string{"checkpoint.mismatch"}},
		{"a missing end after the restore", nil, func(b *bundle) external { return b.outside(90, lost, after) }, 1, []string{"checkpoint.not_reached"}},
		{"a restore that nobody declares", func(b *bundle) {
			b.gaps = slices.DeleteFunc(b.gaps, func(g map[string]any) bool { return g["code"] == "audit.restored" })
		}, nil, 1, []string{"gap.undeclared"}},
		{"a declared restore that never happened", func(b *bundle) {
			b.gaps = append(b.gaps, map[string]any{"code": "audit.restored", "detail": "x", "seq": 3, "snapshot_at": fxSnapshot, "restored_at": fxRestored})
		}, nil, 1, []string{"gap.mismatch"}},
		{"a declared restore with another time", func(b *bundle) {
			for _, g := range b.gaps {
				if g["code"] == "audit.restored" {
					g["snapshot_at"] = fxRestored
				}
			}
		}, nil, 1, []string{"gap.mismatch"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBundle(t, fxOptions{names: true, restored: true})
			if c.edit != nil {
				c.edit(b)
			}
			var ext []external
			if c.ext != nil {
				ext = append(ext, c.ext(b))
			}
			r := check(t, b.seal(), b.keys(), ext...)
			if r.Exit != c.exit {
				t.Fatalf("exit %d, want %d: %v", r.Exit, c.exit, codes(r))
			}
			for _, code := range c.codes {
				if !has(r, code) {
					t.Errorf("no finding %s: %v", code, codes(r))
				}
			}
		})
	}
}

// Without a restore, the same checkpoint is a missing end.
func TestAnEarlierTimeIsNoExcuseWithoutARestore(t *testing.T) {
	b := newBundle(t, fxOptions{names: true})
	r := check(t, b.seal(), b.keys(), b.outside(90, strings.Repeat("ab", 32), "2026-02-01T10:00:04.500000Z"))
	if r.Exit != 1 || !has(r, "checkpoint.not_reached") {
		t.Fatalf("%d %v", r.Exit, codes(r))
	}
}
