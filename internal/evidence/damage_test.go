package evidence_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// sample is a bundle of real data: several changes, checkpoints, decisions
// under a stored policy, and names, with the keys that an auditor holds.
type sample struct {
	w        *world
	bundle   []byte
	keys     []string
	auditKey []string
}

// seedDecisions stores a policy revision and two gateway decisions under it.
func (w *world) seedDecisions() {
	w.t.Helper()
	canonical := `{"rules":[]}`
	w.tx(func(ctx context.Context, tx db.Tx) error {
		set, user := ids.New(), ids.New()
		var by string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM users LIMIT 1").Scan(&by); err != nil {
			return err
		}
		_ = user
		if _, err := tx.Exec(ctx, "INSERT INTO policy_sets (tenant_id, id, slug, name) VALUES ($1,$2,'default','Default')", w.tenant.String(), set.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO policy_revisions (tenant_id, set_id, revision, source, canonical, digest, status, created_by) VALUES ($1,$2,3,'src',$3,$4,'approved',$5)",
			w.tenant.String(), set.String(), canonical, crypto.Digest([]byte(canonical)), by); err != nil {
			return err
		}
		for i := 0; i < 2; i++ {
			record, _ := json.Marshal(map[string]any{"decision": map[string]any{"policy": map[string]any{"set": "default", "revision": 3, "digest": crypto.Digest([]byte(canonical))}}})
			if _, err := tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, purpose, policy_set, policy_revision, record)
				VALUES ($1,$2,now(),'model','send','deny','enforce','agt_1','triage for Mira Voss','default',3,$3)`, w.tenant.String(), ids.New().String(), record); err != nil {
				return err
			}
		}
		return nil
	})
}

// checkpoint signs the head now, so that a bundle holds several.
func (w *world) checkpoint() {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := audit.SignCheckpoint(ctx, tx, w.Keys, w.tenant, "ins_test")
		return err
	})
}

func newSample(t *testing.T) *sample {
	t.Helper()
	w := newWorld(t, nil)
	w.change("support in finance", true)
	w.checkpoint()
	w.seedDecisions()
	w.change("agent in support", true)
	w.checkpoint()
	// One change was carried out and its effect never looked at.
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE changes SET observed = NULL WHERE id = (SELECT id FROM changes ORDER BY id DESC LIMIT 1)")
		return err
	})
	e := w.export(w.auditor, map[string]any{"scope": rangeAll, "include_names": true})
	return &sample{w: w, bundle: w.fetch(w.principal("aud@halden.example"), e.ID), keys: w.publicKeys("evidence-manifest"), auditKey: w.publicKeys("audit-checkpoint")}
}

// zipBundle is an unpacked bundle that can be changed and written again.
type zipBundle struct {
	order []string
	files map[string][]byte
}

func parseZip(t *testing.T, b []byte) *zipBundle {
	t.Helper()
	z := &zipBundle{files: map[string][]byte{}}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		z.order = append(z.order, f.Name)
	}
	for n, d := range unzip(t, b) {
		z.files[n] = d
	}
	return z
}

func (z *zipBundle) clone() *zipBundle {
	c := &zipBundle{order: slices.Clone(z.order), files: map[string][]byte{}}
	for n, d := range z.files {
		c.files[n] = slices.Clone(d)
	}
	return c
}

func (z *zipBundle) bytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range z.order {
		fw, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(z.files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (z *zipBundle) lines(name string) [][]byte {
	return bytes.Split(bytes.TrimSuffix(z.files[name], []byte{'\n'}), []byte{'\n'})
}

func (z *zipBundle) setLines(name string, l [][]byte) {
	if len(l) == 0 {
		z.files[name] = nil
		return
	}
	z.files[name] = append(bytes.Join(l, []byte{'\n'}), '\n')
}

// reseal repairs the manifest after a change and signs it with the real key,
// as somebody who holds the signing key could. recount also updates the record
// counts; edit may change the manifest further.
func (s *sample) reseal(t *testing.T, z *zipBundle, recount bool, edit func(m map[string]any)) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(z.files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	files, _ := m["files"].([]any)
	for _, f := range files {
		fm := f.(map[string]any)
		name := fm["name"].(string)
		data, ok := z.files[name]
		if !ok {
			continue
		}
		fm["digest"], fm["size"] = crypto.Digest(data), len(data)
		if recount && strings.HasSuffix(name, ".jsonl") {
			fm["records"] = bytes.Count(data, []byte{'\n'})
		}
	}
	if edit != nil {
		edit(m)
	}
	body, err := canon.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var signer crypto.SigningKey
	if err := s.w.DB.InTenant(context.Background(), s.w.tenant, func(ctx context.Context, tx db.Tx) (err error) {
		signer, err = s.w.Keys.Signer(ctx, tx, s.w.tenant, crypto.PurposeEvidence)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sig, err := canon.Marshal(map[string]any{"schema": "datactl.signature/v1", "algorithm": "ed25519", "purpose": "evidence-manifest", "key_id": signer.Public().ID(),
		"signature": base64.StdEncoding.EncodeToString(signer.Sign(body))})
	if err != nil {
		t.Fatal(err)
	}
	z.files["manifest.json"], z.files["manifest.sig"] = body, sig
}

func (s *sample) verify(t *testing.T, z *zipBundle, extra ...string) verdict {
	t.Helper()
	return runVerifier(t, z.bytes(t), s.keys, extra...)
}

func flipByte(d []byte, at int) []byte { d[at] ^= 0x01; return d }

func TestTheSampleIsValid(t *testing.T) {
	s := newSample(t)
	v := runVerifier(t, s.bundle, s.keys)
	if v.Exit != 2 {
		t.Fatalf("%s: %v", v.Verdict, v.codes())
	}
	got := map[string]bool{}
	for _, g := range v.Gaps {
		got[g.Code] = true
	}
	if !got["changes.unobserved"] {
		t.Errorf("the change that was never observed is not declared: %v", v.Gaps)
	}
	for _, f := range []string{"audit.jsonl", "checkpoints.jsonl", "changes.jsonl", "decisions.jsonl", "policies/default-r3.json", "people.json", "keys.json"} {
		if v.Contents[f] == 0 {
			t.Errorf("%s is empty or missing in %v", f, v.Contents)
		}
	}
	if v.Contents["changes.jsonl"] != 2 || v.Contents["decisions.jsonl"] != 2 || v.Contents["checkpoints.jsonl"] < 3 {
		t.Errorf("contents %v", v.Contents)
	}
	// The bundle is the same however often it is read, and the purpose is only a digest.
	files := unzip(t, s.bundle)
	if bytes.Contains(files["decisions.jsonl"], []byte("Mira")) {
		t.Error("the text of a purpose is in the decisions")
	}
}

type damage struct {
	name string
	want string // a finding code, or a prefix ending in "."
	make func(s *sample, z *zipBundle) []string
}

func TestEveryDamageIsReportedAsWhatItIs(t *testing.T) {
	s := newSample(t)
	orig := parseZip(t, s.bundle)
	kinds := []struct{ file, prefix string }{
		{"audit.jsonl", "chain."}, {"checkpoints.jsonl", "checkpoint."}, {"changes.jsonl", "change."}, {"decisions.jsonl", "decision."},
	}
	var table []damage
	for _, k := range kinds {
		k := k
		mid := func(z *zipBundle) int { return len(z.lines(k.file)) / 2 }
		table = append(table,
			damage{k.file + ": a flipped byte", "file.digest", func(s *sample, z *zipBundle) []string {
				flipByte(z.files[k.file], len(z.files[k.file])/3)
				return nil
			}},
			damage{k.file + ": a removed line", "file.digest", func(s *sample, z *zipBundle) []string {
				z.setLines(k.file, slices.Delete(z.lines(k.file), mid(z), mid(z)+1))
				return nil
			}},
			damage{k.file + ": a duplicated line", "file.digest", func(s *sample, z *zipBundle) []string {
				l := z.lines(k.file)
				z.setLines(k.file, slices.Insert(l, mid(z), l[mid(z)]))
				return nil
			}},
			damage{k.file + ": two swapped lines", "file.digest", func(s *sample, z *zipBundle) []string {
				l := z.lines(k.file)
				l[0], l[1] = l[1], l[0]
				z.setLines(k.file, l)
				return nil
			}},
			damage{k.file + ": a truncated end", "file.digest", func(s *sample, z *zipBundle) []string {
				l := z.lines(k.file)
				z.setLines(k.file, l[:len(l)-1])
				return nil
			}},
			// The digest repaired, the counts not.
			damage{k.file + ": a removed line, digest repaired", "file.records", func(s *sample, z *zipBundle) []string {
				z.setLines(k.file, slices.Delete(z.lines(k.file), mid(z), mid(z)+1))
				s.reseal(t, z, false, nil)
				return nil
			}},
			damage{k.file + ": a truncated end, digest repaired", "file.records", func(s *sample, z *zipBundle) []string {
				l := z.lines(k.file)
				z.setLines(k.file, l[:len(l)-1])
				s.reseal(t, z, false, nil)
				return nil
			}},
			damage{k.file + ": a flipped byte, digest repaired", k.prefix, func(s *sample, z *zipBundle) []string {
				l := z.lines(k.file)
				i := 1
				flipByte(l[i], len(l[i])/2)
				z.setLines(k.file, l)
				s.reseal(t, z, false, nil)
				return nil
			}},
		)
	}
	table = append(table,
		// Repaired in every way except what only the chain or a cross-check can see.
		damage{"audit: a removed line, manifest repaired", "chain.seq", func(s *sample, z *zipBundle) []string {
			z.setLines("audit.jsonl", slices.Delete(z.lines("audit.jsonl"), 3, 4))
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"audit: a duplicated line, manifest repaired", "chain.seq", func(s *sample, z *zipBundle) []string {
			l := z.lines("audit.jsonl")
			z.setLines("audit.jsonl", slices.Insert(l, 4, l[3]))
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"audit: two swapped lines, manifest repaired", "chain.seq", func(s *sample, z *zipBundle) []string {
			l := z.lines("audit.jsonl")
			l[2], l[3] = l[3], l[2]
			z.setLines("audit.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"audit: an event that says something else", "chain.link", func(s *sample, z *zipBundle) []string {
			l := z.lines("audit.jsonl")
			l[2] = bytes.Replace(l[2], []byte(`"outcome":"success"`), []byte(`"outcome":"failed" `), 1)
			l[2] = bytes.Replace(l[2], []byte(`"failed" `), []byte(`"denied"`), 1)
			z.setLines("audit.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"audit: a truncated end, manifest and checkpoint repaired too", "checkpoint.not_reached", func(s *sample, z *zipBundle) []string {
			// Somebody cuts the last events and the last checkpoint and fixes the counts. A checkpoint
			// kept outside datactl still shows that the chain was cut.
			cps := z.lines("checkpoints.jsonl")
			var last struct {
				Statement, Signature string
			}
			if err := json.Unmarshal(cps[len(cps)-1], &last); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			ext := filepath.Join(dir, "kept.checkpoint")
			if err := os.WriteFile(ext, []byte(last.Statement+"\n"+last.Signature+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			l := z.lines("audit.jsonl")
			z.setLines("audit.jsonl", l[:len(l)-3])
			z.setLines("checkpoints.jsonl", cps[:len(cps)-1])
			s.reseal(t, z, true, func(m map[string]any) {
				a := m["audit"].(map[string]any)
				a["events"] = a["events"].(float64) - 3
				a["last_seq"] = a["last_seq"].(float64) - 3
			})
			return []string{"--key", s.auditKey[0], "--checkpoint", ext}
		}},
		damage{"audit: events of another tenant", "chain.tenant", func(s *sample, z *zipBundle) []string {
			l := z.lines("audit.jsonl")
			var m struct{ Tenant string }
			_ = json.Unmarshal(l[1], &m)
			l[1] = bytes.Replace(l[1], []byte(m.Tenant), []byte(strings.Replace(m.Tenant, "ten_", "ten_0", 1)[:len(m.Tenant)]), 1)
			z.setLines("audit.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"audit: a different start of the chain", "chain.first_prev", func(s *sample, z *zipBundle) []string {
			s.reseal(t, z, true, func(m map[string]any) { m["audit"].(map[string]any)["first_prev"] = strings.Repeat("ab", 32) })
			return nil
		}},
		damage{"checkpoints: the last one removed", "gap.undeclared", func(s *sample, z *zipBundle) []string {
			l := z.lines("checkpoints.jsonl")
			z.setLines("checkpoints.jsonl", l[:len(l)-1])
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"checkpoints: one that says something else, signed by the real key", "checkpoint.mismatch", func(s *sample, z *zipBundle) []string {
			var signer crypto.SigningKey
			s.w.tx(func(ctx context.Context, tx db.Tx) (err error) {
				signer, err = s.w.Keys.Signer(ctx, tx, s.w.tenant, crypto.PurposeAudit)
				return err
			})
			l := z.lines("checkpoints.jsonl")
			var rec struct {
				Seq       int64
				Statement string
			}
			_ = json.Unmarshal(l[0], &rec)
			var st map[string]any
			_ = json.Unmarshal([]byte(rec.Statement), &st)
			st["hash"] = strings.Repeat("cd", 32)
			stmt, _ := canon.Marshal(st)
			l[0], _ = canon.Marshal(map[string]any{"schema": "datactl.checkpoint-record/v1", "seq": rec.Seq, "statement": string(stmt), "signature": base64.StdEncoding.EncodeToString(signer.Sign(stmt))})
			z.setLines("checkpoints.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"checkpoints: a signature of another key", "checkpoint.signature", func(s *sample, z *zipBundle) []string {
			other := crypto.NewSigningKey(crypto.PurposeAudit)
			l := z.lines("checkpoints.jsonl")
			var rec struct {
				Seq       int64
				Statement string
			}
			_ = json.Unmarshal(l[0], &rec)
			l[0], _ = canon.Marshal(map[string]any{"schema": "datactl.checkpoint-record/v1", "seq": rec.Seq, "statement": rec.Statement, "signature": base64.StdEncoding.EncodeToString(other.Sign([]byte(rec.Statement)))})
			z.setLines("checkpoints.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"changes: a change removed", "change.missing", func(s *sample, z *zipBundle) []string {
			z.setLines("changes.jsonl", z.lines("changes.jsonl")[1:])
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"changes: a plan that is not the one approved", "change.digest", func(s *sample, z *zipBundle) []string {
			z.files["changes.jsonl"] = bytes.Replace(z.files["changes.jsonl"], []byte(`"canary":0`), []byte(`"canary":9`), 1)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"changes: a step counted that is not there", "change.items", func(s *sample, z *zipBundle) []string {
			z.files["changes.jsonl"] = bytes.Replace(z.files["changes.jsonl"], []byte(`"steps":1`), []byte(`"steps":2`), 1)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"decisions: two swapped lines, manifest repaired", "decision.order", func(s *sample, z *zipBundle) []string {
			l := z.lines("decisions.jsonl")
			l[0], l[1] = l[1], l[0]
			z.setLines("decisions.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"decisions: a duplicated line, manifest repaired", "decision.duplicate", func(s *sample, z *zipBundle) []string {
			l := z.lines("decisions.jsonl")
			l[1] = l[0]
			z.setLines("decisions.jsonl", l)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"decisions: another policy than the one stored", "decision.policy_digest", func(s *sample, z *zipBundle) []string {
			z.files["decisions.jsonl"] = bytes.Replace(z.files["decisions.jsonl"], []byte(`"policy_digest":"sha256:`), []byte(`"policy_digest":"sha256:0`), 1)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"policy: a text that does not match its digest", "policy.digest", func(s *sample, z *zipBundle) []string {
			z.files["policies/default-r3.json"] = bytes.Replace(z.files["policies/default-r3.json"], []byte(`rules`), []byte(`rulez`), 1)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"keys: a flipped byte", "file.digest", func(s *sample, z *zipBundle) []string {
			flipByte(z.files["keys.json"], 40)
			return nil
		}},
		damage{"keys: the key of the manifest was valid only before", "signature.key_validity", func(s *sample, z *zipBundle) []string {
			var doc map[string]any
			_ = json.Unmarshal(z.files["keys.json"], &doc)
			for _, k := range doc["keys"].([]any) {
				if k.(map[string]any)["purpose"] == "evidence-manifest" {
					k.(map[string]any)["retired_at"] = "2020-01-01T00:00:00.000000Z"
				}
			}
			z.files["keys.json"], _ = canon.Marshal(doc)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"keys: the key of the checkpoints was revoked before they were signed", "checkpoint.key_validity", func(s *sample, z *zipBundle) []string {
			var doc map[string]any
			_ = json.Unmarshal(z.files["keys.json"], &doc)
			for _, k := range doc["keys"].([]any) {
				if k.(map[string]any)["purpose"] == "audit-checkpoint" {
					k.(map[string]any)["revoked_at"] = "2020-01-01T00:00:00.000000Z"
				}
			}
			z.files["keys.json"], _ = canon.Marshal(doc)
			s.reseal(t, z, true, nil)
			return nil
		}},
		damage{"people: a file the manifest does not mention", "archive.unexpected_file", func(s *sample, z *zipBundle) []string {
			z.files["extra.json"] = []byte("{}")
			z.order = append(z.order, "extra.json")
			return nil
		}},
		damage{"a file removed from the archive", "archive.missing_file", func(s *sample, z *zipBundle) []string {
			delete(z.files, "decisions.jsonl")
			z.order = slices.DeleteFunc(z.order, func(n string) bool { return n == "decisions.jsonl" })
			return nil
		}},
		damage{"a name that climbs out", "archive.name_invalid", func(s *sample, z *zipBundle) []string {
			z.files["../../etc/passwd"] = []byte("x")
			z.order = append(z.order, "../../etc/passwd")
			return nil
		}},
		damage{"an absolute name", "archive.name_invalid", func(s *sample, z *zipBundle) []string {
			z.files["/tmp/x"] = []byte("x")
			z.order = append(z.order, "/tmp/x")
			return nil
		}},
		damage{"a duplicate name", "archive.name_duplicate", func(s *sample, z *zipBundle) []string {
			z.order = append(z.order, "audit.jsonl") // written twice, with the same content
			return nil
		}},
		damage{"a manifest signed by another key", "signature.unknown_signer", func(s *sample, z *zipBundle) []string {
			other := crypto.NewSigningKey(crypto.PurposeEvidence)
			var m map[string]any
			_ = json.Unmarshal(z.files["manifest.json"], &m)
			m["signing_key"] = other.Public().ID()
			body, _ := canon.Marshal(m)
			z.files["manifest.json"] = body
			z.files["manifest.sig"], _ = canon.Marshal(map[string]any{"schema": "datactl.signature/v1", "algorithm": "ed25519", "purpose": "evidence-manifest", "key_id": other.Public().ID(),
				"signature": base64.StdEncoding.EncodeToString(other.Sign(body))})
			return nil
		}},
		damage{"a count in the manifest changed and signed again", "file.records", func(s *sample, z *zipBundle) []string {
			s.reseal(t, z, false, func(m map[string]any) {
				for _, f := range m["files"].([]any) {
					if f.(map[string]any)["name"] == "changes.jsonl" {
						f.(map[string]any)["records"] = 7
					}
				}
			})
			return nil
		}},
		damage{"a gap removed from the manifest", "gap.undeclared", func(s *sample, z *zipBundle) []string {
			s.reseal(t, z, true, func(m map[string]any) { m["gaps"] = []any{} })
			return nil
		}},
	)
	for _, d := range table {
		t.Run(d.name, func(t *testing.T) {
			z := orig.clone()
			extra := d.make(s, z)
			var v verdict
			if len(extra) > 0 {
				// A special key list: the checkpoint key is supplied too.
				v = runVerifier(t, z.bytes(t), s.keys, extra...)
			} else {
				v = s.verify(t, z)
			}
			if v.Exit != 1 {
				t.Fatalf("the verdict is %s (%d) instead of invalid; findings %v", v.Verdict, v.Exit, v.codes())
			}
			ok := v.has(d.want)
			if strings.HasSuffix(d.want, ".") {
				ok = v.hasPrefix(d.want)
			}
			if !ok {
				t.Fatalf("expected %s, got %v", d.want, v.codes())
			}
		})
	}
}

// Any byte that changes anywhere in any file must make the result invalid.
func TestRandomDamageIsAlwaysCaught(t *testing.T) {
	s := newSample(t)
	z := parseZip(t, s.bundle)
	rng := rand.New(rand.NewPCG(3, 5))
	names := make([]string, 0, len(z.files))
	for n := range z.files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names { // every file at least once
		c := z.clone()
		c.files[n] = slices.Clone(c.files[n])
		at := rng.IntN(len(c.files[n]))
		c.files[n][at] ^= byte(1 + rng.IntN(255))
		if v := s.verify(t, c); v.Exit != 1 && v.Exit != 3 {
			t.Fatalf("a change in %s at %d gives %s (%v)", n, at, v.Verdict, v.codes())
		}
	}
	for i := 0; i < 120; i++ {
		n := names[rng.IntN(len(names))]
		c := z.clone()
		at := rng.IntN(len(c.files[n]))
		c.files[n][at] ^= byte(1 + rng.IntN(255))
		if v := s.verify(t, c); v.Exit != 1 && v.Exit != 3 {
			t.Fatalf("change %d: byte %d of %s gives %s (%v)", i, at, n, v.Verdict, v.codes())
		}
	}
}

func TestCompressionBombIsRefused(t *testing.T) {
	s := newSample(t)
	z := parseZip(t, s.bundle)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range z.order {
		fw, _ := w.Create(n)
		_, _ = fw.Write(z.files[n])
	}
	fw, _ := w.Create("bomb.bin")
	chunk := make([]byte, 1<<20)
	for range 80 {
		_, _ = fw.Write(chunk)
	}
	_ = w.Close()
	v := runVerifier(t, buf.Bytes(), s.keys)
	if v.Exit != 1 || !v.has("archive.ratio") {
		t.Fatalf("%s %v", v.Verdict, v.codes())
	}
}

var _ = fmt.Sprint
