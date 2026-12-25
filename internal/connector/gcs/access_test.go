package gcs

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func readAccess(t *testing.T, s *session, scope connector.Scope) ([]connector.AccessFact, error) {
	t.Helper()
	var facts []connector.AccessFact
	err := s.ReadAccess(context.Background(), scope, func(a connector.AccessFact) error { facts = append(facts, a); return nil })
	return facts, err
}

func grantsOf(facts []connector.AccessFact, source string) []connector.Grant {
	var out []connector.Grant
	for _, f := range facts {
		if f.Grant != nil && f.Grant.Attributes["source"] == source {
			out = append(out, *f.Grant)
		}
	}
	return out
}

func principal(facts []connector.AccessFact, id string) *connector.Principal {
	for _, f := range facts {
		if f.Principal != nil && f.Principal.Ref.ID == id {
			return f.Principal
		}
	}
	return nil
}

func binding(role string, members ...string) map[string]any {
	return map[string]any{"role": role, "members": members}
}

func setPolicy(f *fakeGCS, key string, bindings ...map[string]any) {
	var p policyJSON
	b, _ := jsonMarshal(map[string]any{"version": 3, "bindings": bindings})
	_ = jsonUnmarshal(b, &p)
	f.mu.Lock()
	f.policies[key] = p
	f.mu.Unlock()
}

func TestBucketIAMWithConditionsPublicAccessAndLegacyRoles(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil) // public access prevention: inherited
	f.addBucket("locked", map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": true}, "publicAccessPrevention": "enforced"}})
	cond := map[string]any{"role": "roles/storage.objectViewer", "members": []string{"user:pat@example.test"},
		"condition": map[string]any{"title": "business hours", "expression": "request.time.getHours('UTC') < 18"}}
	setPolicy(f, "data",
		binding("roles/storage.objectViewer", "allUsers", "group:analysts@example.test", "domain:example.test"),
		binding("roles/storage.legacyBucketOwner", "projectOwner:proj-one-12345"),
		binding("roles/storage.objectAdmin", "serviceAccount:etl@proj-one-12345.iam.gserviceaccount.com", "deleted:user:gone@example.test?uid=123"),
		binding("roles/storage.objectCreator", "allAuthenticatedUsers"),
		binding("projects/proj-one-12345/roles/custom", "user:lee@example.test"),
		cond)
	setPolicy(f, "locked", binding("roles/storage.objectViewer", "allUsers", "user:pat@example.test"))
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]connector.Grant{}
	for _, g := range grantsOf(facts, "bucket_iam") {
		by[g.Resource+"|"+g.Attributes["member"]+"|"+g.Attributes["role"]] = g
	}
	g := by["gs://data|allUsers|roles/storage.objectViewer"]
	if !slices.Equal(g.Actions, []string{"list", "read"}) || !strings.Contains(g.Condition, "publicAccessPrevention") {
		t.Fatalf("public: %+v", g)
	}
	if _, ok := by["gs://locked|allUsers|roles/storage.objectViewer"]; ok {
		t.Fatal("public access prevention enforced, but allUsers was reported")
	}
	if g := by["gs://locked|user:pat@example.test|roles/storage.objectViewer"]; g.Condition != "" {
		t.Fatalf("%+v", g)
	}
	if g := by["gs://data|projectOwner:proj-one-12345|roles/storage.legacyBucketOwner"]; !slices.Equal(g.Actions, []string{"admin", "delete", "list", "write"}) {
		t.Fatalf("legacy: %+v", g)
	}
	if g := by["gs://data|allAuthenticatedUsers|roles/storage.objectCreator"]; !slices.Equal(g.Actions, []string{"write"}) {
		t.Fatalf("creator: %+v", g)
	}
	// Unknown roles are reported with every action and an open condition.
	if g := by["gs://data|user:lee@example.test|projects/proj-one-12345/roles/custom"]; len(g.Actions) != 5 || !strings.HasPrefix(g.Condition, "unknown: role") {
		t.Fatalf("custom: %+v", g)
	}
	// IAM conditions are kept as text and keep the answer open.
	g = by["gs://data|user:pat@example.test|roles/storage.objectViewer"]
	if !strings.HasPrefix(g.Condition, "unknown: IAM condition not evaluated: business hours") || !strings.Contains(g.Condition, "getHours") {
		t.Fatalf("condition: %+v", g)
	}
	if p := principal(facts, "gcs:deleted:user:gone@example.test"); p == nil || p.Enabled == nil || *p.Enabled {
		t.Fatalf("deleted principal: %+v", p)
	}
	if p := principal(facts, "gcs:allUsers"); p == nil || p.Kind != "anonymous" {
		t.Fatalf("%+v", p)
	}
	if p := principal(facts, "gcs:serviceAccount:etl@proj-one-12345.iam.gserviceaccount.com"); p == nil || p.Kind != "service" {
		t.Fatalf("%+v", p)
	}
}

func TestManagedFolderIAMBecomesAPrefixGrant(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil)
	f.managed["data"] = []string{"finance/", "star*/"}
	setPolicy(f, "data")
	setPolicy(f, "data/managed/finance/", binding("roles/storage.objectViewer", "group:cfo@example.test"))
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil || !slices.Equal(gaps(facts), []string{"gs://data"}) {
		t.Fatalf("a folder name that cannot be matched must be reported: %v %q", err, gaps(facts))
	}
	gs := grantsOf(facts, "managed_folder_iam")
	if len(gs) != 1 || gs[0].Resource != "gs://data" || gs[0].Attributes["resource_scope"] != "objects" || gs[0].Attributes["key_pattern"] != "finance/*" || gs[0].Attributes["managed_folder"] != "finance/" {
		t.Fatalf("%+v", gs)
	}
}

func TestProjectIAMAndHMACKeys(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil)
	setPolicy(f, "data")
	var p policyJSON
	b, _ := jsonMarshal(map[string]any{"bindings": []map[string]any{binding("roles/owner", "user:boss@example.test"), binding("roles/storage.objectViewer", "serviceAccount:etl@proj-one-12345.iam.gserviceaccount.com")}})
	_ = jsonUnmarshal(b, &p)
	f.crm["proj-one-12345"] = p
	f.hmac = []map[string]string{{"accessId": "GOOGACC1", "serviceAccountEmail": "etl@proj-one-12345.iam.gserviceaccount.com", "state": "ACTIVE"},
		{"accessId": "GOOGACC2", "serviceAccountEmail": "etl@proj-one-12345.iam.gserviceaccount.com", "state": "INACTIVE"}}
	s, _ := newTestSession(t, f, map[string]string{"project_iam": "true", "hmac_keys": "true"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	pg := grantsOf(facts, "project_iam")
	if len(pg) != 2 || pg[0].Resource != "gs://data" {
		t.Fatalf("%+v", pg)
	}
	var members []connector.Membership
	for _, fa := range facts {
		if fa.Membership != nil {
			members = append(members, *fa.Membership)
		}
	}
	var sawOwner, sawHMAC, sawInactive bool
	for _, m := range members {
		sawOwner = sawOwner || m.Member == "gcs:user:boss@example.test" && m.Group == "gcs:projectOwner:proj-one-12345"
		sawHMAC = sawHMAC || m.Member == "gcs:hmac:GOOGACC1" && m.Group == "gcs:serviceAccount:etl@proj-one-12345.iam.gserviceaccount.com" && m.Inherits
		sawInactive = sawInactive || m.Member == "gcs:hmac:GOOGACC2"
	}
	if !sawOwner || !sawHMAC || !sawInactive {
		t.Fatalf("memberships: %+v", members)
	}
	if p := principal(facts, "gcs:hmac:GOOGACC2"); p == nil || p.Enabled == nil || *p.Enabled {
		t.Fatalf("inactive HMAC key must be disabled: %+v", p)
	}
	// Project IAM that cannot be read is an error, not an empty policy.
	f.mu.Lock()
	delete(f.crm, "proj-one-12345")
	f.mu.Unlock()
	if _, err := readAccess(t, s, connector.Scope{}); !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestACLsApplyOnlyWhileUniformAccessIsOff(t *testing.T) {
	f := newFake(t)
	f.addBucket("legacy", map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": false}, "publicAccessPrevention": "inherited"}})
	f.addBucket("uniform", nil)
	setPolicy(f, "legacy")
	setPolicy(f, "uniform")
	f.bucketACL["legacy"] = []aclJSON{{Entity: "allAuthenticatedUsers", Role: "READER"}, {Entity: "user-up@example.test", Role: "OWNER"}}
	f.defACL["legacy"] = []aclJSON{{Entity: "allUsers", Role: "READER"}}
	f.put("legacy", fobj{name: "x.txt", data: []byte("x"), acl: []aclJSON{{Entity: "allUsers", Role: "READER"}, {Entity: "project-owners-123", Role: "OWNER"}}}, fobj{name: "y.txt", data: []byte("y")})
	f.put("uniform", fobj{name: "z.txt", data: []byte("x"), acl: []aclJSON{{Entity: "allUsers", Role: "READER"}}})
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range slices.Concat(grantsOf(facts, "bucket_acl"), grantsOf(facts, "object_acl"), grantsOf(facts, "default_object_acl")) {
		if strings.Contains(g.Resource, "uniform") {
			t.Fatalf("an ACL of a uniform bucket was reported: %+v", g)
		}
	}
	ba := grantsOf(facts, "bucket_acl")
	if len(ba) != 2 || !slices.Equal(ba[0].Actions, []string{"list"}) || !slices.Equal(ba[1].Actions, []string{"admin", "delete", "list", "write"}) {
		t.Fatalf("bucket acl: %+v", ba)
	}
	oa := grantsOf(facts, "object_acl")
	if len(oa) != 2 || oa[0].Resource != "gs://legacy/x.txt" || !slices.Equal(oa[0].Actions, []string{"read"}) || oa[0].Attributes["resource_scope"] != "object" || !strings.Contains(oa[0].Condition, "publicAccessPrevention") {
		t.Fatalf("object acl: %+v", oa)
	}
	if d := grantsOf(facts, "default_object_acl"); len(d) != 1 || !strings.Contains(d[0].Condition, "only to objects created from now on") {
		t.Fatalf("default acl: %+v", d)
	}
	// The ACL budget names the gap.
	s2, _ := newTestSession(t, f, map[string]string{"max_acl_objects": "1"}, nil)
	if facts, err := readAccess(t, s2, connector.Scope{}); err != nil || len(gaps(facts)) == 0 {
		t.Fatalf("err = %v, gaps %q", err, gaps(facts))
	}
}

func TestPermissionLossInAccessReadsIsReported(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil) // no policy: the fake answers 403
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil || !slices.Equal(gaps(facts), []string{"gs://data"}) {
		t.Fatalf("err = %v facts=%d gaps %q", err, len(facts), gaps(facts))
	}
}

func TestCheckReportsMissingAndExcessFromTestIamPermissions(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil)
	f.put("data", fobj{name: "x.txt", data: []byte("hello")})
	f.perms["data"] = []string{"storage.buckets.get", "storage.objects.list", "storage.objects.get", "storage.objects.create", "storage.objects.delete", "storage.buckets.setIamPolicy"}
	s, _ := newTestSession(t, f, nil, nil)
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable {
		t.Fatalf("%+v %v", rep, err)
	}
	if !strings.HasPrefix(rep.Identity, "service account scan@proj-one-12345.iam.gserviceaccount.com") {
		t.Fatalf("identity %q", rep.Identity)
	}
	j := strings.Join(rep.Excess, "|")
	for _, w := range []string{"storage.objects.create on bucket data", "storage.objects.delete on bucket data", "storage.buckets.setIamPolicy on bucket data"} {
		if !strings.Contains(j, w) {
			t.Errorf("excess lacks %q: %v", w, rep.Excess)
		}
	}
	if strings.Contains(j, "storage.buckets.update") {
		t.Errorf("excess names a permission that is not held: %v", rep.Excess)
	}
	if m := strings.Join(rep.Missing, "|"); !strings.Contains(m, "permissions: storage.buckets.getIamPolicy on bucket data (optional)") || strings.Contains(m, "discover") || strings.Contains(m, "sample") {
		t.Fatalf("missing = %v", rep.Missing)
	}
	if !strings.Contains(rep.ReadProof, "1 byte read from data") {
		t.Fatalf("proof %q", rep.ReadProof)
	}
}

func TestCheckMissingByOperation(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil)
	f.put("data", fobj{name: "x.txt", data: []byte("hello")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case r.URL.Path == "/storage/v1/b" || strings.HasSuffix(r.URL.Path, "/iam/testPermissions"):
			jsonErr(w, 403, "forbidden", "x")
			return true
		case strings.Contains(r.URL.Path, "/o/x.txt"):
			jsonErr(w, 403, "forbidden", "x")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, map[string]string{"buckets": "data"}, nil)
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Missing, "|"), "sample: cannot read objects in bucket data") {
		t.Fatalf("%+v %v", rep, err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "unknown: access denied") {
		t.Fatalf("a refused testIamPermissions must leave the excess unknown: %v", rep.Warnings)
	}
	s2, _ := newTestSession(t, f, nil, nil)
	rep2, err := s2.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep2.Missing, "|"), "discover: the credential cannot list the buckets of the project") {
		t.Fatalf("%+v %v", rep2, err)
	}
	// A credential that is refused is reported as such.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return true
		}
		return false
	})
	s3, _ := newTestSession(t, f, nil, nil)
	if _, err := s3.Check(context.Background()); !errors.Is(err, ErrCredential) || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("err = %v", err)
	}
}

// What Google cannot name is shown as somebody who reads, with members unknown.
func TestReadersThatCannotBeNamed(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", nil)
	setPolicy(f, "data", binding("roles/storage.objectViewer", "allUsers", "allAuthenticatedUsers", "group:g@example.test", "domain:example.test",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*", "projectViewer:proj-one-12345", "user:u@example.test"))
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]string{ // kind, members, outside
		"gcs:allUsers":              {"anonymous", "", "true"},
		"gcs:allAuthenticatedUsers": {"everyone", "unknown", "true"},
		"gcs:group:g@example.test":  {"group", "unknown", ""},
		"gcs:domain:example.test":   {"group", "unknown", ""},
		"gcs:principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*": {"group", "unknown", "true"},
		"gcs:projectViewer:proj-one-12345": {"group", "unknown", ""},
		"gcs:user:u@example.test":          {"user", "", ""},
	}
	for id, w := range want {
		p := principal(facts, id)
		if p == nil {
			t.Errorf("%s: missing", id)
			continue
		}
		if got := [3]string{p.Kind, p.Attributes["members"], p.Attributes["outside"]}; got != w {
			t.Errorf("%s: %v, want %v", id, got, w)
		}
	}
	// With the project policy read, the members of the convenience group are known.
	var pol policyJSON
	b, _ := jsonMarshal(map[string]any{"bindings": []map[string]any{binding("roles/viewer", "user:u@example.test")}})
	_ = jsonUnmarshal(b, &pol)
	f.crm["proj-one-12345"] = pol
	s2, _ := newTestSession(t, f, map[string]string{"project_iam": "true"}, nil)
	facts, err = readAccess(t, s2, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if p := principal(facts, "gcs:projectViewer:proj-one-12345"); p == nil || p.Attributes["members"] != "" {
		t.Fatalf("%+v", p)
	}
}
