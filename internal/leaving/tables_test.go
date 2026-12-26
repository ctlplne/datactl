package leaving

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
)

// doubtful are column names that often hold something that must not leave.
var doubtful = regexp.MustCompile(`secret|token|password|sealed|hash|private|credential|cursor|code_|fingerprint|cookie`)

// harmless are doubtful names that somebody looked at.
var harmless = map[string]string{
	"users.password_changed_at":       "a time",
	"privacy_checks.code_expires_at":  "a time",
	"privacy_checks.code_attempts":    "a count",
	"notify_contacts.code_expires_at": "a time",
	"notify_contacts.code_attempts":   "a count",
	"notify_contacts.last_code_at":    "a time",
	"gateway_routes.credential":       "env:NAME or file:/path, never the credential itself",
	"ai_discovery.credential":         "env:NAME or file:/path, never the credential itself",
	"source_secrets.reference":        "env:NAME or file:/path, never the credential itself",
	"export_streams.secret_ref":       "env:NAME or file:/path, never the credential itself",
}

// TestEveryColumnIsDecided compares the catalogue with the real database, so
// that a new table cannot be forgotten and a new secret cannot slip out.
func TestEveryColumnIsDecided(t *testing.T) {
	e := dbtest.New(t)
	var have map[string][]dbColumn
	if err := e.DB.ReadTenant(context.Background(), e.NewTenant(t, "acme"), func(ctx context.Context, tx db.Tx) (err error) {
		have, err = schema(ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(have) < 50 {
		t.Fatalf("only %d tables are visible", len(have))
	}
	listed := map[string]bool{}
	for _, tb := range tables {
		cols := have[tb.name]
		if cols == nil {
			t.Errorf("%s is in the catalogue and not in the database", tb.name)
			continue
		}
		if _, both := absent[tb.name]; both || listed[tb.name] {
			t.Errorf("%s is listed twice", tb.name)
		}
		listed[tb.name] = true
		named := func(n string) bool { return slices.ContainsFunc(cols, func(c dbColumn) bool { return c.name == n }) }
		for _, k := range strings.Split(tb.key, ",") {
			if _, out := tb.without[k]; out || !named(k) {
				t.Errorf("%s: the key column %s is not in the export", tb.name, k)
			}
		}
		for n := range tb.without {
			if !named(n) {
				t.Errorf("%s has no column %s", tb.name, n)
			}
		}
		for n := range tb.ids {
			if !named(n) {
				t.Errorf("%s has no column %s", tb.name, n)
			}
		}
		if len(tb.about) < 15 {
			t.Errorf("%s: nobody says what a row is", tb.name)
		}
		for _, c := range cols {
			_, out := tb.without[c.name]
			if out || c.name == "tenant_id" {
				continue
			}
			full := tb.name + "." + c.name
			if c.typ == "bytea" && full != "object_fingerprints.value" {
				t.Errorf("%s holds bytes; decide whether they may leave", full)
			}
			if doubtful.MatchString(c.name) && harmless[full] == "" && tb.name != "object_fingerprints" {
				t.Errorf("%s: decide whether it may leave", full)
			}
			if c.typ == "uuid" || c.typ == "uuid[]" {
				_, own := tb.ids[c.name]
				_, by := tb.by[c.name]
				if !own && !by && usual[c.name] == "" {
					t.Errorf("%s: nobody says what this identifier names", full)
				}
			}
			for n, ch := range tb.by {
				if !named(n) || !named(ch.column) {
					t.Errorf("%s: the identifier %s cannot depend on %s", tb.name, n, ch.column)
				}
			}
		}
	}
	for name := range have {
		if _, out := absent[name]; !out && !listed[name] {
			t.Errorf("the table %s is neither exported nor left out for a reason", name)
		}
	}
	for name := range absent {
		if have[name] == nil {
			t.Errorf("%s is left out and does not exist", name)
		}
	}
}
