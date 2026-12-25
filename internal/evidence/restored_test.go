package evidence_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
)

// The host is lost after a backup, with audit records and a signed checkpoint
// that somebody kept elsewhere. A bundle of the restored installation declares
// the hole, and the kept checkpoint counts as proof of the loss, not as a sign
// that records were changed.
func TestABundleAfterARestore(t *testing.T) {
	w := newWorld(t, nil)
	first := w.change("support in finance", true)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := audit.SignCheckpoint(ctx, tx, w.Keys, w.tenant, "ins_test")
		return err
	})
	restoredTo := time.Now().UTC().Format(time.RFC3339Nano)

	// What the old host still did. It never reaches the backup, so it is
	// rolled back here.
	kept := filepath.Join(t.TempDir(), "kept.checkpoint")
	gone := errors.New("the host is gone")
	var lost int64
	err := w.DB.InTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		for range 3 {
			if err := audit.Append(ctx, tx, w.tenant, audit.Event{Actor: audit.System, Action: "source.check", Outcome: audit.Success, Target: audit.Target{Type: "source"}}); err != nil {
				return err
			}
		}
		cp, err := audit.SignCheckpoint(ctx, tx, w.Keys, w.tenant, "ins_test")
		if err != nil {
			return err
		}
		lost = cp.Seq
		var statement, sig string
		if err := tx.QueryRow(ctx, "SELECT statement, translate(encode(signature, 'base64'), E'\n', '') FROM audit_checkpoints WHERE seq = $1", cp.Seq).Scan(&statement, &sig); err != nil {
			return err
		}
		if err := os.WriteFile(kept, []byte(statement+"\n"+sig+"\n"), 0o600); err != nil {
			return err
		}
		return gone
	})
	if !errors.Is(err, gone) {
		t.Fatal(err)
	}

	// The restore writes this record on top of the last one of the backup.
	var last int64
	w.tx(func(ctx context.Context, tx db.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT max(seq) FROM audit_events").Scan(&last); err != nil {
			return err
		}
		return audit.Append(ctx, tx, w.tenant, audit.Event{Actor: audit.System, Action: "installation.restore", Outcome: audit.Success, Target: audit.Target{Type: "installation", ID: "ins_test"},
			Detail: map[string]any{"backup": "bkp_00000000000000000000000001", "snapshot_at": restoredTo, "last_seq": last, "known_seq": lost}})
	})
	if lost != last+3 {
		t.Fatalf("the lost part ends at %d, the backup at %d", lost, last)
	}
	second := w.change("agent in support", true)

	for name, body := range map[string]map[string]any{
		"a period":    {"scope": rangeAll},
		"two changes": {"scope": map[string]any{"kind": "changes", "changes": []string{first, second}}},
	} {
		t.Run(name, func(t *testing.T) {
			e := w.export(w.auditor, body)
			bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
			i := slices.IndexFunc(e.Gaps, func(g map[string]any) bool { return g["code"] == "audit.restored" })
			if i < 0 {
				t.Fatalf("the bundle does not say that the installation was restored: %v", e.Gaps)
			}
			if g := e.Gaps[i]; g["seq"] != float64(last+1) || g["snapshot_at"] != restoredTo || g["known_seq"] != float64(lost) || !strings.Contains(g["detail"].(string), restoredTo) {
				t.Errorf("the gap does not say what is missing: %v", g)
			}
			if !bytes.Contains(unzip(t, bundle)["audit.jsonl"], []byte(`"action":"installation.restore"`)) {
				t.Error("the record of the restore is withheld")
			}
			v := runVerifier(t, bundle, w.publicKeys("evidence-manifest", "audit-checkpoint"), "--checkpoint", kept)
			if v.Exit != 2 || !v.has("checkpoint.lost_in_restore") {
				t.Fatalf("the verifier says %s: %v", v.Verdict, v.codes())
			}
		})
	}

	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	if readme := unzip(t, w.fetch(w.principal("aud@halden.example"), e.ID))["README.txt"]; !strings.Contains(string(readme), "restored from a backup") {
		t.Error("README.txt does not mention the restore")
	}
}
