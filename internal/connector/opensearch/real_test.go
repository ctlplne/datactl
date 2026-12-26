//go:build connectors

package opensearch

// These tests run against a real OpenSearch node in a container. They need the
// image that the servers package names; without it they fail and say so.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/netx"
)

type node struct {
	t    *testing.T
	srv  *servers.Server
	ca   []byte
	http *http.Client
}

func startNode(t *testing.T) *node {
	// The fixture replaces mappings on a throwaway node.
	t.Setenv("DATACTL_TEST_OPENSEARCH_DSN", "")
	s := servers.Start(t, servers.Spec{Kind: "opensearch"})
	ca, err := s.Exec(context.Background(), "cat", "/usr/share/opensearch/config/root-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("the authority of the node is not a certificate")
	}
	return &node{t: t, srv: s, ca: ca, http: &http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}}}}
}

// call sends a request as a user and returns the status.
func (n *node) call(user, password, method, path string, body any) int {
	n.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			n.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, "https://"+n.srv.Addr()+path, rd)
	if err != nil {
		n.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.SetBasicAuth(user, password)
	resp, err := n.http.Do(r)
	if err != nil {
		n.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (n *node) admin(method, path string, body any) {
	n.t.Helper()
	if code := n.call(n.srv.User, n.srv.Password, method, path, body); code > 299 {
		n.t.Fatalf("%s %s: %d", method, path, code)
	}
}

func TestAgainstARealNode(t *testing.T) {
	ctx := context.Background()
	n := startNode(t)
	pw := n.srv.Password // any strong password; the node is thrown away
	n.admin("PUT", "/ann", m{})
	n.admin("PUT", "/customers", m{"mappings": m{"properties": m{"email": m{"type": "keyword"}, "name": m{"type": "text"}}}})
	n.admin("PUT", "/orders-2026", m{"aliases": m{"orders": m{}}, "mappings": m{"properties": m{"total": m{"type": "double"}}}})
	n.admin("PUT", "/customers/_doc/c1?refresh=true", m{"email": "ada@example.org", "name": "Ada Invented"})
	n.admin("PUT", "/orders-2026/_doc/o1?refresh=true", m{"total": 3})
	role := func(name string, patterns ...string) {
		n.admin("PUT", "/_plugins/_security/api/roles/"+name, m{"index_permissions": []m{{"index_patterns": patterns, "allowed_actions": []string{"read"}}}})
	}
	role("r_customers", "cust*")
	role("r_orders", "orders")
	role("r_regex", "/ord.*/")
	n.admin("PUT", "/_plugins/_security/api/roles/r_scan", json.RawMessage(scanRole))
	n.admin("PUT", "/_plugins/_security/api/roles/r_change", m{"cluster_permissions": []string{"cluster:monitor/main"}})
	for _, u := range []string{"ann", "bo", "cy", "datactl_scan", "datactl_change"} {
		// The security plugin expects an array even for an ungrouped user.
		roles := []string{}
		if u == "bo" {
			roles = append(roles, "sales")
		}
		n.admin("PUT", "/_plugins/_security/api/internalusers/"+u, m{"password": pw, "backend_roles": roles})
	}
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/r_customers", m{"users": []string{"ann"}})
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/r_orders", m{"backend_roles": []string{"sales"}})
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/r_regex", m{"users": []string{"c*"}})
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/r_scan", m{"users": []string{"datactl_scan"}})
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/r_change", m{"users": []string{"datactl_change"}})
	// This role has no initial mapping in the pinned single-node image.
	n.admin("PUT", "/_plugins/_security/api/rolesmapping/security_rest_api_access", m{"users": []string{"datactl_scan", "datactl_change"}})

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, n.ca, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := connector.Config{
		Settings: map[string]string{"hosts": n.srv.Addr(), "tls_ca": ca, "user": "datactl_scan", "change_user": "datactl_change"},
		Secrets:  func(context.Context, string) (string, error) { return pw, nil },
		ReadFile: func(_ context.Context, p string) ([]byte, error) { return os.ReadFile(p) },
		Net:      netx.NewPolicy(netx.Rule{Host: n.srv.Host, Port: n.srv.Port, Purpose: "test node"}),
	}
	opened, err := New().Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	s := opened.(*session)
	rep, err := s.Check(ctx)
	if err != nil || len(rep.Missing) != 0 {
		t.Fatalf("check: %+v %v", rep, err)
	}
	objs := discover(t, s)
	rows := 0
	if _, err := s.ReadTable(ctx, objs["index/customers"].Ref, connector.ReadPlan{Mode: "full"}, func(connector.Row) error { rows++; return nil }); err != nil || rows != 1 {
		t.Fatalf("full read: %d %v", rows, err)
	}
	if _, err := s.ReadTable(ctx, objs["index/customers"].Ref, connector.ReadPlan{Mode: "sample", MaxRows: 10}, func(connector.Row) error { return nil }); err != nil {
		t.Fatalf("sample: %v", err)
	}

	// The node itself is the judge: who can search what.
	got := readFacts(t, s)
	indices := map[string]string{"ann": objs["index/ann"].Ref.ID, "customers": objs["index/customers"].Ref.ID, "orders-2026": objs["index/orders-2026"].Ref.ID}
	compare := func() {
		t.Helper()
		for _, u := range []string{"ann", "bo", "cy"} {
			for name, id := range indices {
				code := n.call(u, pw, "POST", "/"+name+"/_search", m{"size": 1})
				if code != 200 && code != 403 {
					t.Fatalf("%s %s: %d", u, name, code)
				}
				via := code == 403 && name == "orders-2026" && n.call(u, pw, "POST", "/orders/_search", m{"size": 1}) == 200
				allowed := code == 200 || via
				if yes, _ := got.can(userID(u), id, aRead); yes != allowed {
					t.Errorf("%s %s: datactl %v, the node %v", u, name, yes, allowed)
				}
			}
		}
	}
	compare()

	changer, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = changer.Close() }()
	ref := mappingRef("r_customers", "users", "ann")
	was, err := changer.Inspect(ctx, ref)
	if err != nil || was.Applied {
		t.Fatalf("%+v %v", was, err)
	}
	if err := changer.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if code := n.call("ann", pw, "POST", "/customers/_search", nil); code != 403 {
		t.Errorf("after the change ann gets %d", code)
	}
	if err := changer.Revert(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if code := n.call("ann", pw, "POST", "/customers/_search", nil); code != 200 {
		t.Errorf("after the way back ann gets %d", code)
	}
	if got.principals[userID("cy")] == nil {
		t.Error("cy is not listed")
	}
}
