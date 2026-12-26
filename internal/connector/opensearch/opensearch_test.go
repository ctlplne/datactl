package opensearch

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// card is put together at run time so that no scanner takes it for a real one.
var card = "45391488" + "03436467"

// shop is a small cluster with something of every kind.
func shop(t testing.TB, elastic bool) *fakeCluster {
	f := newFake(t, elastic)
	f.indices = []*fakeIndex{
		{name: "customers", mapping: m{"properties": m{
			"name":    m{"type": "text", "fields": m{"raw": m{"type": "keyword"}}},
			"email":   m{"type": "keyword"},
			"address": m{"properties": m{"city": m{"type": "keyword"}}},
			"scan":    m{"type": "binary"},
			"extra":   m{"type": "object", "enabled": false},
		}}, docs: []fakeDoc{
			{"c1", m{"name": "Ada Invented", "email": "ada@example.org", "address": m{"city": "Lyon"}, "extra": m{"note": "card " + card}, "scan": base64.StdEncoding.EncodeToString([]byte("iban of nobody"))}},
			{"c2", m{"name": "Bo Invented", "email": []any{"bo@example.org", "b@example.org"}}},
		}},
		{name: "orders-2026", mapping: m{"properties": m{"total": m{"type": "double"}}}, docs: []fakeDoc{{"o1", m{"total": 3}}}},
		{name: ".ds-logs-000001", mapping: m{"properties": m{"message": m{"type": "text"}}}, docs: []fakeDoc{{"l1", m{"message": "hello"}}}},
		{name: ".kibana", mapping: m{}},
		{name: "old", closed: true},
	}
	f.streams["logs"] = []string{".ds-logs-000001"}
	f.aliases["orders-2026"] = map[string]m{"orders": {}}
	f.repos = m{"nightly": m{"type": "s3", "settings": m{"bucket": "shop-backups", "base_path": "search"}}}
	return f
}

func open(t testing.TB, f *fakeCluster, extra map[string]string) *session {
	t.Helper()
	s, err := New().Open(context.Background(), f.config(extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func discover(t testing.TB, s *session) map[string]connector.Object {
	t.Helper()
	out := map[string]connector.Object{}
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		out[o.Ref.Path] = o
		return nil
	}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func columns(o connector.Object) string {
	var out []string
	for _, c := range o.Columns {
		out = append(out, c.Name+":"+c.Type)
	}
	return strings.Join(out, " ")
}

func TestBothProductsAreListedAndRead(t *testing.T) {
	for _, elastic := range []bool{false, true} {
		f := shop(t, elastic)
		s := open(t, f, nil)
		if want := map[bool]string{false: "OpenSearch", true: "Elasticsearch"}[elastic]; s.product() != want {
			t.Fatalf("product %s", s.product())
		}
		objs := discover(t, s)
		var paths []string
		for p := range objs {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		want := []string{"", "alias/orders", "index/customers", "index/customers/c1/scan", "index/logs", "index/old", "index/orders-2026", "repository/nightly"}
		if !slices.Equal(paths, want) {
			t.Fatalf("%v: %q", elastic, paths)
		}
		c := objs["index/customers"]
		if got := columns(c); got != "_id:keyword address.city:keyword email:keyword name:text scan:binary _unmapped:json" {
			t.Errorf("columns %q", got)
		}
		if c.Rows != 2 || c.Ref.ID != "search:Uu1/index/customers" || c.Attributes["multi_fields"] != "1" {
			t.Errorf("%+v", c)
		}
		if objs["index/old"].State != connector.StateUnreadable || objs["index/logs"].Kind != kindStream || objs["index/orders-2026"].Attributes["aliases"] != "orders" {
			t.Errorf("old %v, logs %v", objs["index/old"].State, objs["index/logs"].Kind)
		}
		if a := objs["repository/nightly"].Attributes; a["bucket"] != "shop-backups" || a["base_path"] != "search" {
			t.Errorf("repository %v", a)
		}

		// Documents: a sample that is the same every time, and a full read.
		read := func(plan connector.ReadPlan, path string) ([]string, connector.ReadStats) {
			var rows []string
			stats, err := s.ReadTable(context.Background(), objs[path].Ref, plan, func(r connector.Row) error {
				var v []string
				for _, x := range r.Values {
					if x == nil {
						v = append(v, "-")
					} else {
						v = append(v, *x)
					}
				}
				rows = append(rows, strings.Join(v, "|"))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return rows, stats
		}
		full, stats := read(connector.ReadPlan{Mode: "full"}, "index/customers")
		wantRows := []string{
			`c1|Lyon|ada@example.org|Ada Invented|-|{"extra.note":"card ` + card + `"}`,
			`c2|-|["bo@example.org","b@example.org"]|Bo Invented|-|-`,
		}
		if !slices.Equal(full, wantRows) || !stats.Complete || len(f.pits) != 0 {
			t.Errorf("full %q %+v, points in time left %d", full, stats, len(f.pits))
		}
		one, _ := read(connector.ReadPlan{Mode: "sample", MaxRows: 1, Seed: 7}, "index/customers")
		again, _ := read(connector.ReadPlan{Mode: "sample", MaxRows: 1, Seed: 7}, "index/customers")
		if len(one) != 1 || !slices.Equal(one, again) {
			t.Errorf("sample %q then %q", one, again)
		}
		if logs, _ := read(connector.ReadPlan{Mode: "full"}, "index/logs"); !slices.Equal(logs, []string{"l1|hello"}) {
			t.Errorf("stream %q", logs)
		}

		// The binary value goes to the parser as a file.
		body, version, err := s.OpenObject(context.Background(), objs["index/customers/c1/scan"].Ref, connector.ReadPlan{MaxBytes: 4})
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(body)
		if string(data) != "iban" || version.Size != 14 || version.Revision != objs["index/customers/c1/scan"].Ref.Revision {
			t.Errorf("%q %+v", data, version)
		}
	}
}

func TestOnlyReadsAreSentAndTheClusterIsNotQuoted(t *testing.T) {
	f := shop(t, false)
	f.denied["GET /customers/_mapping"] = true
	f.denied["GET /_snapshot"] = true
	s := open(t, f, nil)
	objs := discover(t, s)
	o := objs["index/customers"]
	if o.State != connector.StateDenied || strings.Contains(o.StateNote, "canary") || objs["repository/nightly"].Name != "" {
		t.Errorf("%+v", o)
	}
	if !slices.ContainsFunc(s.Notes(), func(n string) bool { return strings.Contains(n, "snapshot repositories") }) {
		t.Errorf("notes %q", s.Notes())
	}
	err := s.c.do(context.Background(), "DELETE", "/customers", nil, nil, nil)
	if err == nil || strings.Contains(err.Error(), "customers") {
		t.Errorf("a delete: %v", err)
	}
	if slices.Contains(f.requests, "DELETE /customers") {
		t.Error("the delete was sent")
	}
}

func TestSignInWays(t *testing.T) {
	for auth, extra := range map[string]map[string]string{
		"api_key":   {"auth": "api_key"},
		"aws_sigv4": {"auth": "aws_sigv4", "aws_region": "eu-west-1", "access_key_id": "AKIDTEST"},
	} {
		s := open(t, shop(t, false), extra)
		if len(discover(t, s)) == 0 {
			t.Errorf("%s: nothing", auth)
		}
	}
	f := shop(t, false)
	cfg := f.config(nil)
	cfg.Secrets = func(context.Context, string) (string, error) { return "wrong", nil }
	if _, err := New().Open(context.Background(), cfg); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("a wrong password: %v", err)
	}
	cfg = f.config(nil)
	delete(cfg.Settings, "tls_ca")
	if _, err := New().Open(context.Background(), cfg); err == nil {
		t.Error("a certificate of an unknown authority was accepted")
	}
}

func TestActivityFromTheAuditIndex(t *testing.T) {
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, elastic := range []bool{false, true} {
		f := shop(t, elastic)
		at := now.Format(time.RFC3339Nano)
		if elastic {
			f.audit = []m{
				{"@timestamp": at, "user.name": "ann", "event.action": "access_granted", "action": "indices:data/read/search", "indices": []any{"customers"}},
				{"@timestamp": at, "user.name": "eve", "event.action": "access_denied", "action": "indices:data/write/index", "indices": []any{".ds-logs-000001"}},
				{"@timestamp": at, "user.name": "ann", "event.action": "authentication_success"},
			}
		} else {
			f.audit = []m{
				{"@timestamp": at, "audit_category": "GRANTED_PRIVILEGES", "audit_request_effective_user": "ann", "audit_request_privilege": "indices:data/read/search", "audit_trace_indices": []any{"customers"}},
				{"@timestamp": at, "audit_category": "MISSING_PRIVILEGES", "audit_request_effective_user": "eve", "audit_request_privilege": "indices:data/write/index", "audit_trace_indices": []any{".ds-logs-000001"}},
				{"@timestamp": at, "audit_category": "AUTHENTICATED", "audit_request_effective_user": "ann"},
			}
		}
		s := open(t, f, map[string]string{"audit_index": "security-auditlog-*"})
		var got []string
		through, err := s.ReadActivity(context.Background(), now.Add(-time.Minute), func(a connector.Activity) error {
			got = append(got, a.Principal+" "+a.Action+" "+a.Outcome+" "+a.Resource)
			return nil
		})
		if err != nil || !through.After(now) {
			t.Fatalf("%v %v", through, err)
		}
		want := []string{"search:user:ann read success search:Uu1/index/customers", "search:user:eve write denied search:Uu1/stream/logs"}
		if !slices.Equal(got, want) {
			t.Errorf("%v: %q", elastic, got)
		}
	}
}
