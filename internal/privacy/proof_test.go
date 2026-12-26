package privacy_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/privacy"
)

// leaks searches everything stored and logged for the invented people.
func (w *world) leaks() {
	w.t.Helper()
	// Whole values: a short run of digits also occurs in identifiers and hashes.
	secrets := []string{"okereke", "tamsin", "5550 0141", "55500141", "5550 0188", "55500188", "cu-77001", "cu-88002", "1981-04-17", "1975-11-20", "lindqvist", "haddad"}
	var tables []string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND NOT c.relispartition
			AND has_table_privilege(c.oid, 'SELECT') AND c.relname NOT IN ('installation','auth_throttle','backup_runs','schema_migrations')`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			tables = append(tables, s)
		}
		return rows.Err()
	})
	if len(tables) < 50 {
		w.t.Fatalf("only %d tables are searched", len(tables))
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		for _, table := range tables {
			var all string
			if err := tx.QueryRow(ctx, "SELECT COALESCE(string_agg(x::text, E'\\n'), '') FROM datactl."+table+" x").Scan(&all); err != nil {
				return err
			}
			all = strings.ToLower(all)
			for _, s := range secrets {
				// Bytes are shown as hexadecimal; a value stored there in clear
				// text would show as that.
				if strings.Contains(all, s) || strings.Contains(all, hexOf(s)) {
					w.t.Errorf("table %s holds %q", table, s)
				}
			}
		}
		return nil
	})
	logged := strings.ToLower(w.Log.String())
	for _, s := range secrets {
		if strings.Contains(logged, s) {
			w.t.Errorf("the log holds %q", s)
		}
	}
}

func hexOf(s string) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

func count(records []privacy.Record, source, state string) int {
	n := 0
	for _, r := range records {
		if (source == "" || r.SourceName == source) && r.State == state {
			n++
		}
	}
	return n
}

// TestDeletionOverThreeSources is the proof case: two people share a name, one
// source is under a legal hold, one is unavailable at first, and a derived copy
// exists.
func TestDeletionOverThreeSources(t *testing.T) {
	w := newWorld(t)
	w.officer.Must("PUT", base+"/settings", map[string]any{"time_zone": "Europe/Berlin", "holidays": []string{}, "keep_days": 30, "watch_days": 365, "download_hours": 72,
		"require_identity": true, "intake_enabled": false, "intake_notice": ""}, nil)
	w.officer.Must("PUT", base+"/rules", map[string]any{"kind": "deletion", "amount": 30, "unit": "days", "extension_amount": 60}, nil)

	// The billing system is under a hold that a second person approved.
	var hold privacy.Hold
	w.reviewer.Must("POST", base+"/holds", map[string]any{"title": "Open tax audit", "reason": "The tax office asked for the invoices.",
		"scopes": []any{map[string]any{"kind": "source", "target_id": w.sources["Billing"]}}}, &hold)
	w.refuse(w.reviewer, "POST", base+"/holds/"+hold.ID+"/approve", nil, 403, "forbidden")
	w.approver.Must("POST", base+"/holds/"+hold.ID+"/approve", nil, &hold)
	if !hold.InForce || hold.ApprovedBy == hold.CreatedBy {
		t.Fatalf("hold %+v", hold)
	}

	support.Set(func(m *connectortest.Memory) { m.Broken = errRefused })
	r := w.create("deletion", "name", name, "email", email, "customer_number", cust, "birth_date", born)
	if got := r.get(); got.DueAt == nil || got.NoRule || got.TimeZone != "Europe/Berlin" {
		t.Fatalf("deadline %+v", got)
	}
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()

	got := r.get()
	states := map[string]string{}
	for _, s := range got.Sources {
		states[s.Name] = s.State
	}
	if states["CRM"] != "searched" || states["Billing"] != "searched" || states["Support desk"] != "unavailable" {
		t.Fatalf("searches %v", states)
	}
	if task := r.tasks()["Support desk search"]; task.State != "open" || task.Reason != "unavailable" {
		t.Fatalf("no task for the source that did not answer: %+v", r.tasks())
	}

	// The right person is matched, everything with only the name waits.
	records := r.records()
	if count(records, "CRM", "matched") != 2 || count(records, "CRM", "undecided") != 3 || count(records, "Billing", "matched") != 1 || count(records, "Billing", "undecided") != 1 {
		t.Fatalf("records %+v", records)
	}
	for _, x := range records {
		if x.State == "matched" && (len(x.Against) != 0 || x.Strength != "strong") {
			t.Errorf("a matched record has evidence against it: %+v", x)
		}
	}
	other := r.find("CRM", "…@example.net")
	if !slices.Contains(other.Against, "different_birth_date") || !slices.Contains(other.Against, "different_email") || !slices.Contains(other.For, "same_name") {
		t.Errorf("evidence of the namesake %+v", other)
	}
	// Who reviews sees enough of the namesake to tell them apart and no more.
	view := r.view(w.reviewer, other.ID)
	for _, f := range view.Fields {
		if strings.Contains(f.Value, otherEmail) || strings.Contains(f.Value, "0188") && f.Value != "…188" {
			t.Errorf("an undecided record shows %q", f.Value)
		}
	}
	// Who only fulfils sees nothing of a record before it is approved.
	w.refuse(w.fulfiller, "GET", r.path("/records/"+other.ID), nil, 403, "forbidden")

	w.refuse(w.reviewer, "POST", r.path("/submit"), map[string]any{"accept_incomplete": true}, 409, "identity_not_checked")
	matched := r.find("CRM", cust)
	r.identify(matched.ID)
	w.refuse(w.reviewer, "POST", r.path("/submit"), map[string]any{"accept_incomplete": true}, 409, "undecided_records")
	// A code cannot go to the address of a record that is not surely theirs.
	w.refuse(w.reviewer, "POST", r.path("/checks"), map[string]any{"method": "contact_code", "delivery": "by_hand", "record_id": other.ID}, 409, "undecided_records")
	for _, x := range r.records() {
		if x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	w.refuse(w.reviewer, "POST", r.path("/submit"), map[string]any{}, 409, "search_incomplete")
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{"accept_incomplete": true}, nil)

	// Somebody who worked on it cannot approve it, and only what was seen can
	// be approved.
	review := r.review()
	w.refuse(w.reviewer, "POST", r.path("/approve"), map[string]any{"digest": review.Digest}, 403, "forbidden")
	w.refuse(w.approver, "POST", r.path("/approve"), map[string]any{"digest": "sha256:0000000000000000"}, 409, "content_changed")
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": review.Digest}, nil)

	tasks := r.tasks()
	if tasks["CRM delete"].State != "open" || tasks["CRM delete"].Records != 2 || tasks["Billing delete"].State != "blocked" || tasks["Billing delete"].Reason != "legal_hold" ||
		tasks["Support desk search"].State != "open" {
		t.Fatalf("tasks %+v", tasks)
	}
	w.refuse(w.fulfiller, "POST", base+"/tasks/"+tasks["Billing delete"].ID+"/complete", map[string]any{"result": "deleted", "proof": "ticket 1"}, 409, "on_hold")

	// A claim of deletion is looked at. The first one was wrong.
	w.fulfiller.Must("POST", base+"/tasks/"+tasks["CRM delete"].ID+"/complete", map[string]any{"result": "deleted", "proof": "ticket 2"}, nil)
	w.work()
	if task := r.tasks()["CRM delete"]; task.State != "open" || task.Reason != "still_present" || task.Reopened != 1 {
		t.Fatalf("the data is still there and the task is %+v", task)
	}
	crm.Set(func(m *connectortest.Memory) {
		m.Tables["customers"] = [][]string{rowB, rowBare}
		m.Files["export/newsletter.csv"] = "name,email\n" + exportB + "\n"
	})
	w.fulfiller.Must("POST", base+"/tasks/"+tasks["CRM delete"].ID+"/complete", map[string]any{"result": "deleted", "proof": "ticket 3"}, nil)
	w.work()
	for _, x := range r.records() {
		if x.SourceName == "CRM" && x.State == "matched" && (x.Disposition != "deleted" || x.VerifiedAt == nil) {
			t.Errorf("not confirmed by a look: %+v", x)
		}
	}
	// The request cannot finish while a source was never looked into.
	if got := r.get(); got.State != "fulfilling" {
		t.Fatalf("state %s", got.State)
	}

	// The source comes back and the missing task resumes by itself.
	support.Set(func(m *connectortest.Memory) { m.Broken = nil })
	w.later(20 * time.Minute)
	if task := r.tasks()["Support desk search"]; task.State != "done" {
		t.Fatalf("search task %+v", task)
	}
	if count(r.records(), "Support desk", "matched") != 1 || count(r.records(), "Support desk", "undecided") != 1 {
		t.Fatalf("support records %+v", r.records())
	}
	for _, x := range r.records() {
		if x.SourceName == "Support desk" && x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": r.review().Digest}, nil)
	tasks = r.tasks()
	support.Set(func(m *connectortest.Memory) { m.Files["tickets.txt"] = ticketHead + ticketB + "\n" })
	w.fulfiller.Must("POST", base+"/tasks/"+tasks["Support desk delete"].ID+"/complete", map[string]any{"result": "deleted", "proof": "ticket 4"}, nil)
	w.work()

	// Done, and the hold is still there to see.
	got = r.get()
	if got.State != "completed" || got.Records.Held != 1 || got.WatchUntil == nil {
		t.Fatalf("after fulfilment %+v", got)
	}
	billing.Set(func(m *connectortest.Memory) {
		if len(m.Tables["invoices"]) != 2 {
			t.Error("the held invoice is gone")
		}
	})
	w.leaks()

	// The CRM is restored from a backup of its own, and the next scan notices.
	crm.Set(func(m *connectortest.Memory) { m.Tables["customers"] = [][]string{rowA, rowB, rowBare} })
	w.scan("CRM")
	got = r.get()
	task := r.tasks()["CRM delete"]
	if got.State != "fulfilling" || got.Reopened != 1 || task.State != "open" || task.Reason != "data_came_back" {
		t.Fatalf("a restore was not noticed: %s reopened %d, task %+v", got.State, got.Reopened, task)
	}
	back := 0
	for _, x := range r.records() {
		if x.Disposition == "reappeared" {
			back++
		}
	}
	if back != 1 {
		t.Errorf("%d records came back", back)
	}

	// When the hold ends, the held deletion is owed again.
	w.approver.Must("POST", base+"/holds/"+hold.ID+"/end", nil, nil)
	if task := r.tasks()["Billing delete"]; task.State != "open" || task.Reason != "hold_released" {
		t.Errorf("after the hold ended: %+v", task)
	}
	w.leaks()
}
