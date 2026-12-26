package privacy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/privacy"
)

func (r req) searches() map[string]string {
	r.w.t.Helper()
	out := map[string]string{}
	for _, s := range r.get().Sources {
		out[s.Name] = strings.TrimSpace(s.State + " " + s.Reason)
	}
	return out
}

// A file that grew beyond what one look reads may still hold the record further
// down. Nobody may call it gone, and no package may leave it out in silence.
func TestWhatWasNotSeenIsNotGone(t *testing.T) {
	w := newWorld(t)
	r := approved(t, w)
	ticket := r.find("Support desk", "asked about an invoice")
	digest := r.review().Digest

	support.Set(func(m *connectortest.Memory) {
		m.Files["tickets.txt"] = ticketHead + strings.Repeat("ok\n", 210_000) + ticketA + "\n"
	})
	if v := r.view(w.reviewer, ticket.ID); v.Gone || !v.Unread {
		t.Errorf("a record that was not reached: gone %v, unreachable %v", v.Gone, v.Unread)
	}
	w.refuse(w.approver, "POST", r.path("/approve"), map[string]any{"digest": digest}, 409, "search_incomplete")

	// Read to its end without the record, the file does say that it is gone.
	support.Set(func(m *connectortest.Memory) { m.Files["tickets.txt"] = ticketHead + ticketB + "\n" })
	if v := r.view(w.reviewer, ticket.ID); !v.Gone || v.Unread {
		t.Errorf("a record that was deleted: gone %v, unreachable %v", v.Gone, v.Unread)
	}
}

// Workers of another site never send content. The search says that nobody looked
// there, and what was found before is not called gone.
func TestContentThatStaysAtASiteIsNotCalledSearched(t *testing.T) {
	w := newWorld(t)
	r := approved(t, w)
	ticket := r.find("Support desk", "asked about an invoice")
	src, err := ids.Parse("src", w.sources["Support desk"])
	if err != nil {
		t.Fatal(err)
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, `WITH s AS (INSERT INTO sites (tenant_id, id, name, read_by) SELECT tenant_id, gen_random_uuid(), 'Lindau', 'workers' FROM sources WHERE id = $1 RETURNING id)
			UPDATE sources SET site_id = (SELECT id FROM s) WHERE id = $1`, src.String())
		return err
	})
	if v := r.view(w.reviewer, ticket.ID); v.Gone || !v.Unread {
		t.Errorf("a record at a site of workers: gone %v, unreachable %v", v.Gone, v.Unread)
	}
	again := w.create("deletion", "name", name, "email", email, "customer_number", cust)
	w.reviewer.Must("POST", again.path("/search"), nil, nil)
	w.work()
	if got := again.searches()["Support desk"]; got != "not_searched content_stays_at_site" {
		t.Errorf("the search says %q", got)
	}
	var out privacy.Request
	w.reviewer.Must("GET", again.path(""), nil, &out)
	if out.State == "completed" {
		t.Error("a request is done although nobody looked at a source")
	}
}
