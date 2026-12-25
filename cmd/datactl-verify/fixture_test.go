package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The fixture writes bundles from the format document, independently of the
// server, so that the verifier is tested against the text and not against
// itself.

const (
	fxTenant = "ten_0000000000000000000000000a"
	fxCreate = "2026-03-01T10:00:00.000000Z"
	// The backup of the "restored" fixture, and when it was brought back.
	fxSnapshot = "2026-02-01T09:30:00.000000Z"
	fxRestored = "2026-02-01T10:00:05.000000Z"
)

type fxKey struct {
	priv    ed25519.PrivateKey
	purpose string
}

func newKey(purpose string) fxKey {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return fxKey{priv, purpose}
}

func (k fxKey) pub() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }

func (k fxKey) text() string {
	return "ed25519:" + k.purpose + ":" + base64.StdEncoding.EncodeToString(k.pub())
}

func (k fxKey) id() string {
	sum := sha256.Sum256(append(append([]byte(k.purpose), 0), k.pub()...))
	return hex.EncodeToString(sum[:8])
}

func (k fxKey) sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, append([]byte("datactl/"+k.purpose+"/v1\x00"), msg...)))
}

func canonOf(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type bundle struct {
	t      testing.TB
	files  map[string][]byte
	man    map[string]any
	ev, au fxKey
	gaps   []map[string]any
	// counts overrides the record counts in the manifest, for tests that lie.
	counts map[string]int
}

// jsonl joins canonical records.
func jsonl(t testing.TB, recs ...any) []byte {
	var b bytes.Buffer
	for _, r := range recs {
		b.Write(canonOf(t, r))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

type fxOptions struct {
	names    bool // names included: full plans and people.json
	withheld bool // a withheld record in the chain
	complete bool // no gaps at all
	restored bool // the installation came back from a backup that ended at record 4
}

func newBundle(t testing.TB, o fxOptions) *bundle {
	b := &bundle{t: t, files: map[string][]byte{}, ev: newKey(purposeManifest), au: newKey(purposeCheckpoint), counts: map[string]int{}}
	var lines [][]byte
	prev := zeroHash
	var hashes []string
	withheldN := 0
	for seq := int64(1); seq <= 6; seq++ {
		about := map[string]any{"type": "change", "id": "chg_00000000000000000000000001"}
		switch seq {
		case 5:
			about = map[string]any{"type": "case", "id": "cas_00000000000000000000000001"}
		case 6:
			about = map[string]any{"type": "access_approval", "id": "apa_00000000000000000000000001"}
		}
		ev := map[string]any{"schema": schemaEvent, "tenant": fxTenant, "seq": seq, "id": fmt.Sprintf("aud_%026d", seq), "at": fmt.Sprintf("2026-02-01T10:00:0%d.000000Z", seq),
			"actor": map[string]any{"type": "user", "id": "usr_00000000000000000000000001"}, "action": "change.propose", "target": about,
			"outcome": "success", "detail": map[string]any{"digest": "sha256:aa"}, "prev": prev}
		if o.restored && seq == 5 {
			ev["action"], ev["target"], ev["actor"] = "installation.restore", map[string]any{"type": "installation", "id": "ins_x"}, map[string]any{"type": "system"}
			ev["detail"] = map[string]any{"backup": "bkp_00000000000000000000000001", "snapshot_at": fxSnapshot, "last_seq": seq - 1}
		}
		line := canonOf(t, ev)
		sum := sha256.Sum256(line)
		h := hex.EncodeToString(sum[:])
		if o.withheld && seq == 3 {
			line = canonOf(t, map[string]any{"schema": schemaWithheld, "seq": seq, "prev": prev, "hash": h, "reason": "scope"})
			withheldN++
		}
		lines = append(lines, line)
		hashes = append(hashes, h)
		prev = h
	}
	b.files["audit.jsonl"] = append(bytes.Join(lines, []byte{'\n'}), '\n')
	var cps []any
	for _, seq := range []int{4, 6} {
		stmt := canonOf(t, map[string]any{"schema": schemaCheckStmt, "tenant": fxTenant, "seq": seq, "hash": hashes[seq-1], "at": "2026-02-01T11:00:00.000000Z", "key_id": b.au.id(), "instance": "ins_x"})
		cps = append(cps, map[string]any{"schema": schemaCheckRec, "seq": seq, "statement": string(stmt), "signature": b.au.sign(stmt)})
	}
	b.files["checkpoints.jsonl"] = jsonl(t, cps...)
	plan := map[string]any{"schema": 1, "items": []any{map[string]any{"id": "mem_1"}}, "kind": "remove_access"}
	planDigest := digestOf(canonOf(t, plan))
	mk := func(id string, executed bool, observed bool) map[string]any {
		c := map[string]any{"schema": schemaChange, "id": id, "source": "src_1", "source_kind": "estate", "kind": "remove_access", "state": "verified",
			"title_digest": digestOf([]byte("t")), "reason_digest": digestOf([]byte("r")), "proposed_by": "usr_00000000000000000000000001", "proposed_at": "2026-02-01T10:00:01.000000Z",
			"plan_digest": planDigest, "plan_form": "summary", "plan": map[string]any{"items": 1}, "steps": 2, "steps_done": 1,
			"items":       []any{map[string]any{"seq": 1, "type": "membership", "id": "mem_1", "state": "done"}, map[string]any{"seq": 2, "type": "grant", "id": "agr_1", "state": "failed"}},
			"observation": nil, "events": []any{}, "decision": nil}
		if o.names {
			c["plan_form"], c["plan"] = "full", plan
		}
		if executed {
			c["executed_at"] = "2026-02-01T10:00:05.000000Z"
		}
		if observed {
			c["observation"] = map[string]any{"at": "2026-02-01T10:00:06.000000Z", "ended": 1}
		}
		return c
	}
	b.files["changes.jsonl"] = jsonl(t, mk("chg_00000000000000000000000001", true, true), mk("chg_00000000000000000000000002", true, o.complete))
	canonical := `{"rules":[]}`
	pol := map[string]any{"schema": schemaPolicy, "set": "default", "revision": 3, "canonical": canonical, "digest": digestOf([]byte(canonical)), "status": "approved"}
	b.files["policies/default-r3.json"] = canonOf(t, pol)
	dec := func(id, at string) map[string]any {
		return map[string]any{"schema": schemaDecision, "id": id, "at": at, "policy_set": "default", "policy_revision": 3, "policy_digest": digestOf([]byte(canonical)), "outcome": "allow"}
	}
	b.files["decisions.jsonl"] = jsonl(t, dec("dec_1", "2026-02-01T10:00:01.000000Z"), dec("dec_2", "2026-02-01T10:00:02.000000Z"))
	cas := func(id, state string) map[string]any {
		c := map[string]any{"schema": schemaCase, "id": id, "name": "C-1", "kind": "exposure", "severity": "high", "state": state, "present": state != "verified", "opened_at": "2026-02-01T10:00:01.000000Z",
			"events": []any{map[string]any{"at": "2026-02-01T10:00:01.000000Z", "event": "opened"}}}
		if state == "verified" {
			c["closed_at"] = "2026-02-01T10:00:06.000000Z"
			c["events"] = append(c["events"].([]any), map[string]any{"at": "2026-02-01T10:00:06.000000Z", "event": "verified"})
		}
		if state == "accepted" {
			c["exception"] = map[string]any{"asked_by": "usr_00000000000000000000000001", "approved_by": "usr_00000000000000000000000002", "until": fxCreate}
		}
		return c
	}
	b.files["cases.jsonl"] = jsonl(t, cas("cas_00000000000000000000000001", "verified"), cas("cas_00000000000000000000000002", "accepted"), cas("cas_00000000000000000000000003", "open"))
	b.files["approvals.jsonl"] = jsonl(t, map[string]any{"schema": schemaApproval, "id": "apa_00000000000000000000000001", "state": "approved", "asked_by": "usr_00000000000000000000000001", "decided_by": "usr_00000000000000000000000002"})
	b.files["ownership.jsonl"] = jsonl(t, map[string]any{"schema": schemaOwnership, "id": "stw_00000000000000000000000001", "status": "accepted", "answered_at": "2026-02-01T10:00:01.000000Z"},
		map[string]any{"schema": schemaOwnership, "id": "stw_00000000000000000000000002", "status": "proposed"})
	keyRec := func(k fxKey, created string) map[string]any {
		return map[string]any{"id": k.id(), "purpose": k.purpose, "public_key": k.text(), "created_at": created}
	}
	b.files["keys.json"] = canonOf(t, map[string]any{"schema": schemaKeys, "keys": []any{keyRec(b.au, "2026-01-01T00:00:00.000000Z"), keyRec(b.ev, "2026-01-01T00:00:00.000000Z")}})
	b.files["README.txt"] = []byte("This bundle holds evidence.\n")
	if o.names {
		b.files["people.json"] = canonOf(t, map[string]any{"schema": schemaPeople, "people": []any{map[string]any{"ref": "usr_00000000000000000000000001", "name": "Mira"}}})
	}
	if withheldN > 0 {
		b.gaps = append(b.gaps, map[string]any{"code": "audit.withheld", "detail": "one withheld", "reason": "scope", "count": withheldN})
	}
	if o.restored {
		b.gaps = append(b.gaps, map[string]any{"code": "audit.restored", "detail": "came back from a backup", "seq": 5, "snapshot_at": fxSnapshot, "restored_at": fxRestored})
	}
	if !o.names {
		b.gaps = append(b.gaps, map[string]any{"code": "changes.plan_summarised", "detail": "plans summarised", "count": 2})
	}
	if !o.complete {
		b.gaps = append(b.gaps, map[string]any{"code": "changes.unobserved", "detail": "one was never observed", "changes": []any{"chg_00000000000000000000000002"}})
	}
	b.man = map[string]any{"schema": schemaEvidence, "export_id": "evd_1", "product": map[string]any{"name": "datactl", "version": "test"}, "instance": "ins_x", "tenant": fxTenant,
		"created_at": fxCreate, "requested_by": "usr_00000000000000000000000001", "scope": map[string]any{"kind": "range", "from": nil, "to": fxCreate}, "restricted": false,
		"people": map[string]any{"names_included": o.names}, "signing_key": b.ev.id(),
		"audit": map[string]any{"events": 6, "first_seq": 1, "last_seq": 6, "first_prev": zeroHash}, "limits": map[string]any{}}
	return b
}

func recordsOf(name string, data []byte) int {
	switch {
	case strings.HasSuffix(name, ".jsonl"):
		return bytes.Count(data, []byte{'\n'})
	case name == "README.txt":
		return 0
	case name == "keys.json":
		var k struct {
			Keys []any `json:"keys"`
		}
		_ = json.Unmarshal(data, &k)
		return len(k.Keys)
	case name == "people.json":
		var k struct {
			People []any `json:"people"`
		}
		_ = json.Unmarshal(data, &k)
		return len(k.People)
	}
	return 1
}

type entry struct {
	name string
	data []byte
}

// sealed returns the entries of a signed bundle. The hook may change the
// manifest before it is signed.
func (b *bundle) sealed(signer fxKey, hook func(m map[string]any)) []entry {
	var list []map[string]any
	names := make([]string, 0, len(b.files))
	for n := range b.files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		rec := recordsOf(n, b.files[n])
		if c, ok := b.counts[n]; ok {
			rec = c
		}
		schema := "x"
		switch n {
		case "README.txt":
			schema = "text/plain"
		case "cases.jsonl":
			schema = schemaCase
		case "approvals.jsonl":
			schema = schemaApproval
		case "ownership.jsonl":
			schema = schemaOwnership
		}
		list = append(list, map[string]any{"name": n, "digest": digestOf(b.files[n]), "size": len(b.files[n]), "records": rec, "schema": schema})
	}
	m := map[string]any{}
	for k, v := range b.man {
		m[k] = v
	}
	m["files"] = list
	gaps := make([]any, 0, len(b.gaps))
	for _, g := range b.gaps {
		gaps = append(gaps, g)
	}
	m["gaps"] = gaps
	m["signing_key"] = signer.id()
	if hook != nil {
		hook(m)
	}
	manifest := canonOf(b.t, m)
	sig := canonOf(b.t, map[string]any{"schema": schemaSig, "algorithm": "ed25519", "purpose": purposeManifest, "key_id": signer.id(), "signature": signer.sign(manifest)})
	out := []entry{{"manifest.json", manifest}, {"manifest.sig", sig}}
	for _, n := range names {
		out = append(out, entry{n, b.files[n]})
	}
	return out
}

func (b *bundle) seal() []entry { return b.sealed(b.ev, nil) }

func writeZip(t testing.TB, path string, entries []entry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	w.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) { return flate.NewWriter(out, flate.BestSpeed) })
	for _, e := range entries {
		fw, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// check runs the verifier on entries with the given keys.
func check(t testing.TB, entries []entry, keys []publicKey, ext ...external) *report {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.zip")
	writeZip(t, path, entries)
	return verify(path, keys, ext)
}

func (b *bundle) keys() []publicKey {
	k, err := parseKey(b.ev.text())
	if err != nil {
		b.t.Fatal(err)
	}
	return []publicKey{k}
}

func has(r *report, code string) bool {
	return slices.ContainsFunc(r.Findings, func(f finding) bool { return f.Code == code })
}

func codes(r *report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Severity+":"+f.Code)
	}
	return out
}

func edit(entries []entry, name string, fn func([]byte) []byte) []entry {
	out := slices.Clone(entries)
	for i := range out {
		if out[i].name == name {
			out[i].data = fn(slices.Clone(out[i].data))
		}
	}
	return out
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func decodeSig(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
