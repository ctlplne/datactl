package privacy_test

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/privacy"
)

// approved takes an access request up to the approval.
func approved(t *testing.T, w *world) req {
	t.Helper()
	r := w.create("access", "name", name, "email", email, "customer_number", cust)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	r.identify(r.find("CRM", cust).ID)
	for _, x := range r.records() {
		if x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	return r
}

func unzip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = string(body)
	}
	return out
}

func TestAccessPackageHoldsOnlyThisPerson(t *testing.T) {
	w := newWorld(t)
	r := approved(t, w)
	review := r.review()
	if review.Content == nil || len(review.Content.Items) != 4 {
		t.Fatalf("content %+v", review.Content)
	}
	w.refuse(w.fulfiller, "POST", r.path("/package"), nil, 409, "wrong_state")

	// What is approved is what was shown: a source that changed in between
	// needs a new look.
	billing.Set(func(m *connectortest.Memory) { m.Tables["invoices"][0] = []string{cust, name, "41.00", thirdName} })
	w.refuse(w.approver, "POST", r.path("/approve"), map[string]any{"digest": review.Digest}, 409, "content_changed")
	billing.Set(func(m *connectortest.Memory) { m.Tables["invoices"][0] = invoiceA })
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": review.Digest}, nil)

	var h privacy.Handover
	w.fulfiller.Must("POST", r.path("/package"), nil, &h)
	link, err := url.Parse(h.Link)
	if err != nil || link.Path != "/public/privacy/download" || len(h.Code) != 10 {
		t.Fatalf("handover %+v", h)
	}
	token := link.Query().Get("t")
	w.leaks()

	resp, page := w.browse("GET", link.Path+"?"+link.RawQuery, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="code"`) || strings.Contains(page, name) {
		t.Fatalf("download page %d %s", resp.StatusCode, page)
	}
	if resp, _ := w.browse("POST", link.Path, url.Values{"t": {token}, "code": {"AAAAAAAAAA"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a wrong code: %d", resp.StatusCode)
	}
	resp, body := w.browse("POST", link.Path, url.Values{"t": {token}, "code": {h.Code}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("download %d %s", resp.StatusCode, body)
	}
	files := unzip(t, []byte(body))
	for _, f := range []string{"data.json", "index.html"} {
		got := files[f]
		for _, mine := range []string{email, cust, born, "40.00", "asked about an invoice"} {
			if !strings.Contains(got, mine) {
				t.Errorf("%s lacks %q", f, mine)
			}
		}
		for _, theirs := range []string{otherEmail, otherCust, otherBorn, "0188", "99.00", "delivery", thirdEmail, "haddad", "Lindqvist"} {
			if strings.Contains(got, theirs) {
				t.Errorf("%s holds %q, which is about somebody else", f, theirs)
			}
		}
		if !strings.Contains(got, "about someone else") {
			t.Errorf("%s does not show that something was blacked out", f)
		}
	}
	// One download, then it is gone, and the request is done.
	if resp, _ := w.browse("POST", link.Path, url.Values{"t": {token}, "code": {h.Code}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a second download: %d", resp.StatusCode)
	}
	if got := r.get(); got.State != "completed" || r.tasks()["CRM disclose"].State != "done" {
		t.Errorf("after the download the request is %s", got.State)
	}
	w.stored("SELECT count(*) FROM privacy_packages WHERE content IS NOT NULL", 0)
}

func TestAPackageExpiresAndAGuesserIsStopped(t *testing.T) {
	w := newWorld(t)
	r := approved(t, w)
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": r.review().Digest}, nil)

	var h privacy.Handover
	w.fulfiller.Must("POST", r.path("/package"), nil, &h)
	link, _ := url.Parse(h.Link)
	for i := range 6 {
		// The limiter allows five tries of an address in an hour.
		if i == 5 {
			w.skew += 2 * time.Hour
		}
		if resp, _ := w.browse("POST", link.Path, url.Values{"t": {link.Query().Get("t")}, "code": {"AAAAAAAAAA"}}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("try %d: %d", i, resp.StatusCode)
		}
	}
	if resp, _ := w.browse("POST", link.Path, url.Values{"t": {link.Query().Get("t")}, "code": {h.Code}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the right code works after five wrong ones: %d", resp.StatusCode)
	}

	w.fulfiller.Must("POST", r.path("/package"), nil, &h)
	link, _ = url.Parse(h.Link)
	w.later(73 * time.Hour)
	w.stored("SELECT count(*) FROM privacy_packages WHERE content IS NOT NULL", 0)
	if resp, _ := w.browse("POST", link.Path, url.Values{"t": {link.Query().Get("t")}, "code": {h.Code}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an expired link works: %d", resp.StatusCode)
	}
}

func TestReviewerDecidesWhatIsBlackedOut(t *testing.T) {
	w := newWorld(t)
	r := w.create("access", "email", email, "customer_number", cust, "name", name)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	invoice := r.find("Billing", "40.00")
	view := r.view(w.reviewer, invoice.ID)
	if len(view.Marks) != 1 || view.Fields[view.Marks[0].Field].Value != thirdName {
		t.Fatalf("marks %+v of %+v", view.Marks, view.Fields)
	}
	proposed := view.Marks[0]
	var out privacy.RecordView
	w.reviewer.Must("PUT", r.path("/records/"+invoice.ID+"/redactions"), map[string]any{"marks": []any{
		map[string]any{"field": proposed.Field, "from": proposed.From, "to": proposed.To, "hide": false},
		map[string]any{"field": 2, "from": 0, "to": 5, "hide": true},
	}}, &out)
	r.identify(r.find("CRM", cust).ID)
	for _, x := range r.records() {
		if x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	for _, item := range r.review().Content.Items {
		if item.Source != "Billing" {
			continue
		}
		if item.Fields[3].Value != thirdName || item.Fields[2].Value == "40.00" {
			t.Errorf("the reviewer's choice is not what will be handed over: %+v", item.Fields)
		}
	}
}

func (w *world) stored(query string, want int) {
	w.t.Helper()
	var n int
	w.tx(queryInt(query, &n))
	if n != want {
		w.t.Errorf("%s: %d, want %d", query, n, want)
	}
}
