package gcpproject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

const p = "shop-prod"

func m(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func bind(role string, members ...string) map[string]any {
	return m("role", role, "members", members)
}

func policy(b ...any) map[string]any { return m("version", 3, "bindings", b) }

const (
	rm   = "cloudresourcemanager.googleapis.com/v3/"
	gcsB = "storage.googleapis.com/storage/v1/b"
	bq   = "bigquery.googleapis.com/bigquery/v2/projects/shop-prod/datasets"
	comp = "compute.googleapis.com/compute/v1/projects/shop-prod/"
	ps   = "pubsub.googleapis.com/v1/projects/shop-prod/"
)

func list(field string, items ...any) fakeList { return fakeList{field, items} }

func world(t *testing.T) *fakeGoogle {
	t.Helper()
	f := newFake(t)
	f.docs[rm+"projects/shop-prod"] = m("name", "projects/123456", "parent", "folders/222222", "projectId", p, "displayName", "Shop")
	f.docs[rm+"folders/222222"] = m("name", "folders/222222", "parent", "organizations/333333")
	f.lists[gcsB] = list("items",
		m("name", "shop-public", "location", "EU", "iamConfiguration", m("uniformBucketLevelAccess", m("enabled", true), "publicAccessPrevention", "inherited")),
		m("name", "shop-private", "location", "EU", "iamConfiguration", m("publicAccessPrevention", "enforced"), "versioning", m("enabled", true), "labels", m("team", "shop")),
		m("name", "shop-acl", "location", "US", "iamConfiguration", m()))
	f.docs[gcsB+"/shop-public/iam"] = policy(bind("roles/storage.objectViewer", "allUsers"))
	f.docs[gcsB+"/shop-private/iam"] = policy(bind("roles/storage.objectViewer", "allUsers", "user:ana@example.com"))
	f.docs[gcsB+"/shop-acl/iam"] = policy()
	f.lists["sqladmin.googleapis.com/v1/projects/shop-prod/instances"] = list("items",
		m("name", "orders", "region", "europe-west1", "databaseVersion", "POSTGRES_16", "ipAddresses", []any{m("type", "PRIMARY", "ipAddress", "203.0.113.9")},
			"settings", m("ipConfiguration", m("ipv4Enabled", true, "authorizedNetworks", []any{m("value", "0.0.0.0/0")}), "backupConfiguration", m("enabled", true), "dataDiskSizeGb", "10")),
		m("name", "inner", "region", "europe-west1", "databaseVersion", "MYSQL_8_0", "settings", m("ipConfiguration", m("ipv4Enabled", false, "authorizedNetworks", []any{m("value", "0.0.0.0/0")}))))
	f.lists[bq] = list("datasets", m("datasetReference", m("datasetId", "sales"), "location", "EU"))
	f.docs[bq+"/sales"] = m("access", []any{m("role", "READER", "groupByEmail", "analysts@example.com"), m("role", "OWNER", "specialGroup", "projectOwners"),
		m("view", m("datasetId", "x"))}, "labels", m("class", "personal"))
	f.lists["spanner.googleapis.com/v1/projects/shop-prod/instances"] = list("instances", m("name", "projects/shop-prod/instances/main"))
	f.lists["spanner.googleapis.com/v1/projects/shop-prod/instances/main/databases"] = list("databases", m("name", "projects/shop-prod/instances/main/databases/ledger"))
	f.lists["firestore.googleapis.com/v1/projects/shop-prod/databases"] = list("databases", m("name", "projects/shop-prod/databases/(default)", "locationId", "eur3",
		"pointInTimeRecoveryEnablement", "POINT_IN_TIME_RECOVERY_ENABLED"))
	f.lists["bigtableadmin.googleapis.com/v2/projects/shop-prod/instances"] = list("instances", m("name", "projects/shop-prod/instances/wide"))
	f.lists[ps+"topics"] = list("topics", m("name", "projects/shop-prod/topics/events"))
	f.docs[ps+"topics/events:getIamPolicy"] = policy(bind("roles/pubsub.publisher", "allAuthenticatedUsers"))
	f.lists[ps+"subscriptions"] = list("subscriptions", m("name", "projects/shop-prod/subscriptions/worker", "topic", "projects/shop-prod/topics/events"))
	f.lists["file.googleapis.com/v1/projects/shop-prod/locations/-/instances"] = list("instances", m("name", "projects/shop-prod/locations/europe-west1-b/instances/share"))
	f.lists[comp+"aggregated/disks"] = list("items",
		m("scope", "zones/europe-west1-b", "name", "vm-disk", "sizeGb", "20", "users", []any{"vm"}),
		m("scope", "zones/europe-west1-c", "name", "old-disk", "sizeGb", "20"))
	f.lists[comp+"global/snapshots"] = list("items", m("name", "vm-copy", "sourceDisk", "https://www.googleapis.com/compute/v1/projects/shop-prod/zones/europe-west1-b/disks/vm-disk"))
	f.docs[comp+"global/snapshots/vm-copy/getIamPolicy"] = policy(bind("roles/compute.storageAdmin", "allAuthenticatedUsers"))
	f.docs["spanner.googleapis.com/v1/projects/shop-prod/instances/main:getIamPolicy"] = policy(bind("roles/spanner.databaseReader", "user:cy@example.com"))
	f.docs["spanner.googleapis.com/v1/projects/shop-prod/instances/main/databases/ledger:getIamPolicy"] = policy(bind("roles/spanner.databaseReader", "user:di@example.com"))
	f.docs["bigtableadmin.googleapis.com/v2/projects/shop-prod/instances/wide:getIamPolicy"] = policy(bind("roles/bigtable.reader", "allUsers"))
	f.docs["iam.googleapis.com/v1/roles/spanner.databaseReader"] = m("includedPermissions", []string{"spanner.databases.select"})
	f.docs["iam.googleapis.com/v1/roles/bigtable.reader"] = m("includedPermissions", []string{"bigtable.tables.readRows"})
	f.lists["redis.googleapis.com/v1/projects/shop-prod/locations/-/instances"] = list("instances", m("name", "projects/shop-prod/locations/europe-west1/instances/sessions",
		"host", "10.0.0.3", "port", 6379, "redisVersion", "REDIS_7_2", "persistenceConfig", m("persistenceMode", "RDB")))
	f.lists["redis.googleapis.com/v1/projects/shop-prod/locations/-/clusters"] = list("clusters", m("name", "projects/shop-prod/locations/europe-west1/clusters/carts"))
	f.lists["memorystore.googleapis.com/v1/projects/shop-prod/locations/-/instances"] = list("instances", m("name", "projects/shop-prod/locations/europe-west1/instances/vk", "engineVersion", "VALKEY_8_0"))
	f.lists["alloydb.googleapis.com/v1/projects/shop-prod/locations/-/clusters"] = list("clusters", m("name", "projects/shop-prod/locations/europe-west1/clusters/core",
		"databaseVersion", "POSTGRES_16", "continuousBackupConfig", m("enabled", true)))
	f.lists["alloydb.googleapis.com/v1/projects/shop-prod/locations/-/clusters/-/instances"] = list("instances", m("name", "projects/shop-prod/locations/europe-west1/clusters/core/instances/primary",
		"ipAddress", "10.1.0.2", "publicIpAddress", "203.0.113.20", "networkConfig", m("enablePublicIp", true, "authorizedExternalNetworks", []any{m("cidrRange", "0.0.0.0/0")})))
	f.lists["europe-west4-aiplatform.googleapis.com/v1/projects/shop-prod/locations/europe-west4/datasets"] = list("datasets", m("name", "projects/1/locations/europe-west4/datasets/7", "displayName", "labels"))

	f.docs[rm+"projects/shop-prod:getIamPolicy"] = policy(bind("roles/cloudsql.client", "serviceAccount:app@shop-prod.iam.gserviceaccount.com"),
		m("role", "projects/shop-prod/roles/reader", "members", []any{"user:bo@example.com"}, "condition", m("title", "t", "expression", "request.time < timestamp('2027-01-01T00:00:00Z')")))
	f.docs[rm+"folders/222222:getIamPolicy"] = policy(bind("roles/storage.objectViewer", "group:ops@example.com"))
	f.docs[rm+"organizations/333333:getIamPolicy"] = policy(bind("roles/owner", "user:root@example.com", "deleted:user:gone@example.com"))
	role := func(name string, perms ...string) {
		f.docs["iam.googleapis.com/v1/"+name] = m("name", name, "includedPermissions", perms)
	}
	role("roles/storage.objectViewer", "storage.objects.get", "storage.objects.list")
	role("roles/cloudsql.client", "cloudsql.instances.connect", "cloudsql.instances.get")
	role("roles/bigquery.dataViewer", "bigquery.tables.getData", "bigquery.tables.list")
	role("roles/bigquery.dataOwner", "bigquery.tables.getData", "bigquery.datasets.setIamPolicy")
	role("roles/pubsub.publisher", "pubsub.topics.publish")
	role("roles/compute.storageAdmin", "compute.snapshots.useReadOnly", "compute.snapshots.delete")
	role("projects/shop-prod/roles/reader", "datastore.entities.get", "spanner.databases.select")
	role("roles/owner", "storage.objects.get", "storage.objects.delete", "spanner.databases.drop")
	return f
}

type listing struct {
	objects     map[string]connector.Object
	checkpoints []string
}

func discover(t *testing.T, s *session, cursor string) listing {
	t.Helper()
	l := listing{objects: map[string]connector.Object{}}
	if err := s.Discover(context.Background(), connector.Scope{}, cursor, func(o connector.Object) error {
		l.objects[o.Ref.ID] = o
		return nil
	}, func(c string) error { l.checkpoints = append(l.checkpoints, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return l
}

const (
	bkt  = "//storage.googleapis.com/"
	sql  = "//sqladmin.googleapis.com/projects/shop-prod/instances/"
	dsk  = "//compute.googleapis.com/projects/shop-prod/zones/europe-west1-"
	snap = "//compute.googleapis.com/projects/shop-prod/global/snapshots/vm-copy"
)

func TestDiscoverFindsTheStoresOfAProject(t *testing.T) {
	f := world(t)
	f.throttle[gcsB], f.throttle[ps+"topics"] = 2, 2
	s := openFake(t, f, map[string]string{"vertex_regions": "europe-west4"})
	l := discover(t, s, "")
	for id, o := range l.objects {
		if o.State != connector.StatePresent || o.Attributes["unread"] != "" {
			t.Errorf("%s: %s %s %s", id, o.State, o.StateNote, o.Attributes["unread"])
		}
	}
	// public, backup
	for id, want := range map[string]string{
		bkt + "shop-public": "yes unknown", bkt + "shop-private": "no unknown", bkt + "shop-acl": "unknown unknown",
		sql + "orders": "yes yes", sql + "inner": "no no",
		dsk + "b/disks/vm-disk": "no yes", dsk + "c/disks/old-disk": "no no", snap: "yes yes",
		"//pubsub.googleapis.com/projects/shop-prod/topics/events":          "yes unknown",
		"//firestore.googleapis.com/projects/shop-prod/databases/(default)": "no yes",
		"//bigquery.googleapis.com/projects/shop-prod/datasets/sales":       "no unknown",
	} {
		o, ok := l.objects[id]
		if !ok {
			t.Errorf("missing %s", id)
			continue
		}
		if got := o.Attributes["public"] + " " + o.Attributes["backup"]; got != want || o.Attributes["encrypted"] != "yes" {
			t.Errorf("%s: %q %s, want %q", id, got, o.Attributes["encrypted"], want)
		}
	}
	stores := 0
	for _, o := range l.objects {
		if o.Kind == "data_store" {
			stores++
		}
	}
	if stores != 20 {
		t.Errorf("%d stores, want 20", stores)
	}
	if got := l.objects[sql+"orders"].Attributes; got["endpoints"] != "203.0.113.9:5432" || got["engine"] != "postgres" || got["engine_version"] != "16" {
		t.Errorf("instance: %v", got)
	}
	rest := discover(t, s, l.checkpoints[3])
	if !slices.Equal(rest.checkpoints, l.checkpoints[4:]) {
		t.Errorf("resume: %v", rest.checkpoints)
	}
}

func TestARefusedDisabledOrThrottledAPIIsNeverEmpty(t *testing.T) {
	f := world(t)
	f.deny["sqladmin.googleapis.com/v1/projects/shop-prod/instances"] = "SERVICE_DISABLED"
	f.deny[bq+"/sales"] = "IAM_PERMISSION_DENIED"
	f.throttle["spanner.googleapis.com/v1/projects/shop-prod/instances"] = 100
	s := openFake(t, f, nil)
	l := discover(t, s, "")
	for node, want := range map[string]connector.ObjectState{"gcp:shop-prod:cloudsql": connector.StateDenied, "gcp:shop-prod:spanner": connector.StateThrottled,
		"gcp:shop-prod:vertex": connector.StateUnreadable, "gcp:shop-prod:storage": connector.StatePresent} {
		o := l.objects[node]
		if o.State != want || strings.Contains(o.StateNote, marker) {
			t.Errorf("%s: %q %q, want %s", node, o.State, o.StateNote, want)
		}
	}
	a := l.objects["//bigquery.googleapis.com/projects/shop-prod/datasets/sales"].Attributes
	if a["public"] != "unknown" || a["unread"] != "denied: bigquery.datasets.get" {
		t.Errorf("dataset: %v", a)
	}
	// A disabled API and a region that nobody named: the first is a refusal and
	// a gap, the second a matter of the settings.
	want := []string{"//bigquery.googleapis.com/projects/shop-prod/datasets/sales", "gcp:shop-prod:cloudsql", "gcp:shop-prod:spanner"}
	if got := gapsOf(t, s); !slices.Equal(got, want) {
		t.Errorf("gaps %v, want %v", got, want)
	}
}

func TestARefusedSignInFailsTheScanWithoutShowingTheToken(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	if err := os.WriteFile(s.cfg.Settings["subject_token_file"], []byte("wrong-"+subject), 0o600); err != nil {
		t.Fatal(err)
	}
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { t.Errorf("emitted %s", o.Ref.ID); return nil }, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("error = %v", err)
	}
	rep, cerr := s.Check(context.Background())
	for _, text := range []string{err.Error(), fmt.Sprint(cerr), fmt.Sprintf("%+v", rep)} {
		if strings.Contains(text, subject) || strings.Contains(text, marker) {
			t.Errorf("leak: %s", text)
		}
	}
}

func ask(t *testing.T, l listing, facts []connector.AccessFact, who, object, action string) access.Access {
	t.Helper()
	objects, principals := map[string]*access.Object{}, map[string]*access.Principal{}
	for id, o := range l.objects {
		objects[id] = &access.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Attributes: o.Attributes}
	}
	for id, o := range l.objects {
		for x := o.Parent; x != ""; x = l.objects[x].Parent {
			objects[id].Within = append(objects[id].Within, objects[x])
		}
	}
	var all []*access.Principal
	var grants []*access.Grant
	for _, f := range facts {
		if p := f.Principal; p != nil {
			principals[p.Ref.ID] = &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes}
			all = append(all, principals[p.Ref.ID])
		}
		if g := f.Grant; g != nil {
			p, o := principals[g.Principal], objects[g.Resource]
			if p == nil || o == nil {
				t.Fatalf("dangling grant %+v", g)
			}
			grants = append(grants, &access.Grant{ID: ids.New(), Object: o.ID, Principal: p.ID, Actions: g.Actions, Native: g.Native, Condition: g.Condition, Attributes: g.Attributes})
		}
	}
	x := principals["gcp:"+who]
	if x == nil || objects[object] == nil {
		t.Fatalf("unknown %s or %s", who, object)
	}
	return access.NewEvaluator(access.NewGraph(ids.New(), Kind, time.Now(), all, nil), objects[object], action, grants).For(x)
}

func TestAccessThroughInheritedAndResourcePolicies(t *testing.T) {
	f := world(t)
	f.lists["iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%2Ffolders%2F222222/denypolicies"] = list("policies")
	s := openFake(t, f, nil)
	l := discover(t, s, "")
	collect := func() []connector.AccessFact {
		var facts []connector.AccessFact
		if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error { facts = append(facts, x); return nil }); err != nil {
			t.Fatal(err)
		}
		return facts
	}
	facts := collect()
	app, spanner := "serviceAccount:app@shop-prod.iam.gserviceaccount.com", "//spanner.googleapis.com/projects/shop-prod/instances/main/databases/ledger"
	for _, c := range []struct {
		who, object, action string
		want                access.State
	}{
		{app, sql + "orders", "write", access.Allowed},
		{app, bkt + "shop-acl", "read", access.None},
		{"group:ops@example.com", bkt + "shop-acl", "read", access.Allowed},    // from the folder
		{"group:ops@example.com", bkt + "shop-acl", "delete", access.None},     //
		{"user:root@example.com", spanner, "delete", access.Allowed},           // from the organisation
		{"user:bo@example.com", spanner, "read", access.Possible},              // custom role under a condition
		{"user:ana@example.com", bkt + "shop-private", "read", access.Allowed}, // the bucket's own policy
		{"user:ana@example.com", bkt + "shop-acl", "read", access.None},
		{"group:analysts@example.com", "//bigquery.googleapis.com/projects/shop-prod/datasets/sales", "read", access.Allowed},
		{"user:cy@example.com", spanner, "read", access.Allowed}, // granted on the instance
		{"user:di@example.com", spanner, "read", access.Allowed}, // on the database
		{"allAuthenticatedUsers", "//pubsub.googleapis.com/projects/shop-prod/topics/events", "write", access.Allowed},
	} {
		if got := ask(t, l, facts, c.who, c.object, c.action); got.State != c.want {
			t.Errorf("%s %s %s: %s, want %s", c.who, c.action, c.object, got.State, c.want)
		}
	}
	// A deny policy above a project keeps every permission open.
	f.docs["iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%2Forganizations%2F333333/denypolicies"] = m("policies", []any{m("name", "x")})
	if got := ask(t, l, collect(), "group:ops@example.com", bkt+"shop-acl", "read"); got.State != access.Possible {
		t.Errorf("with a deny policy: %s", got.State)
	}
}

func TestCheckNamesMissingAndExcess(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) != 0 || len(rep.Excess) != 0 {
		t.Errorf("with the documented role: missing %v excess %v", rep.Missing, rep.Excess)
	}
	f.held = slices.DeleteFunc(append(allPermissions(), "storage.objects.get"), func(x string) bool { return x == "compute.disks.list" })
	rep, err = s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Missing, []string{"compute.disks.list: not held on shop-prod"}) || !slices.Equal(rep.Excess, []string{"storage.objects.get on project shop-prod"}) {
		t.Errorf("missing %v excess %v", rep.Missing, rep.Excess)
	}
}

func TestAFolderIsReadProjectByProject(t *testing.T) {
	f := world(t)
	projects, folders := rm+"projects", rm+"folders"
	f.lists[projects+"?folders/222222"] = list("projects", m("projectId", "shop-prod", "state", "ACTIVE"), m("projectId", "old-project", "state", "DELETE_REQUESTED"))
	f.lists[folders+"?folders/222222"] = list("folders", m("name", "folders/444444"))
	f.lists[projects+"?folders/444444"] = list("projects", m("projectId", "nested-project", "state", "ACTIVE"))
	s := openFake(t, f, map[string]string{"scope": ScopeFolder, "folder_id": "222222", "project_id": ""})
	l := discover(t, s, "")
	if _, ok := l.objects[accountNode("nested-project")]; !ok || l.objects[accountNode("old-project")].Name != "" || l.objects[accountNode(p)].Name == "" {
		t.Errorf("projects: %v", l.objects[accountNode("nested-project")])
	}
	// A folder that cannot be listed fails the scan: a part must not look
	// like the whole.
	f.deny[rm+"folders"] = "IAM_PERMISSION_DENIED"
	s = openFake(t, f, map[string]string{"scope": ScopeFolder, "folder_id": "222222", "project_id": ""})
	err := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Errorf("error = %v", err)
	}
}

func TestSettingsLeavingAndThePublishedRole(t *testing.T) {
	for name, settings := range map[string]map[string]string{
		"a path as project": {"project_id": "../x", "credential_mode": "service_account_key"},
		"a name as folder":  {"scope": ScopeFolder, "folder_id": "abc", "credential_mode": "service_account_key"},
		"a host as region":  {"project_id": p, "vertex_regions": "evil.example.com/", "credential_mode": "service_account_key"},
		"no credential":     {"project_id": p},
	} {
		if _, err := New().Endpoints(connector.Config{Settings: settings}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	steps := (&conn{}).Leaving(connector.Config{Settings: map[string]string{"project_id": p, "credential_mode": "service_account_key", "service_account_email": "x; rm -rf /"}}, "")
	text := fmt.Sprint(steps)
	if len(steps) != 3 || !strings.Contains(text, "remove-iam-policy-binding shop-prod") || strings.Contains(text, "rm -rf") {
		t.Errorf("steps: %s", text)
	}
	page, err := os.ReadFile("../../../docs/operators/sources/gcp.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(page), "```yaml\n")
	block, _, _ := strings.Cut(rest, "```")
	var published []string
	for line := range strings.Lines(block) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok {
			published = append(published, v)
		}
	}
	if !slices.Equal(published, allPermissions()) {
		t.Errorf("published %v\nmanifest %v", published, allPermissions())
	}
	for _, x := range allPermissions() {
		verb := x[strings.LastIndexByte(x, '.')+1:]
		if verb != "get" && verb != "list" && verb != "getIamPolicy" {
			t.Errorf("%s is not a read", x)
		}
	}
}

func FuzzProviderAnswers(f *testing.F) {
	for _, seed := range []string{"", "{}", `{"bindings":[{"role":"roles/x","members":["user:","::",""]}]}`, `{"name":"a","sizeGb":"-1"}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4096 {
			return
		}
		var pol iamPolicy
		_ = json.Unmarshal([]byte(body), &pol)
		var d disk
		_ = json.Unmarshal([]byte(body), &d)
		_ = computeStore("p", "k", "c", "t", "z", d)
		c := &collector{seen: map[string]bool{}, emit: func(connector.AccessFact) error { return nil }}
		for _, b := range pol.Bindings {
			_ = condition(b)
			for _, m := range b.Members {
				if _, err := c.member(m); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = roleName.MatchString(body)
	})
}

// gapsOf reads the permissions, which has to succeed, and lists the objects
// that were reported as unread.
func gapsOf(t *testing.T, s *session) []string {
	t.Helper()
	var out []string
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		if g := f.Gap; g != nil {
			if g.Reason == "" || strings.Contains(g.Reason, marker) {
				t.Errorf("reason %q", g.Reason)
			}
			out = append(out, g.Object)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("the read broke off: %v", err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestUnreadPoliciesAndRolesAreGaps(t *testing.T) {
	for name, c := range map[string]struct {
		refused string
		want    []string
	}{
		"the project's policy":      {rm + "projects/shop-prod:getIamPolicy", []string{accountNode(p)}},
		"the organisation's policy": {rm + "organizations/333333:getIamPolicy", []string{accountNode(p)}},
		"the folders above":         {rm + "folders/222222", []string{accountNode(p)}},
		"a role of a bucket":        {"iam.googleapis.com/v1/roles/pubsub.publisher", []string{"//pubsub.googleapis.com/projects/shop-prod/topics/events"}},
	} {
		f := world(t)
		f.deny[c.refused] = "IAM_PERMISSION_DENIED"
		s := openFake(t, f, map[string]string{"vertex_regions": "europe-west4"})
		if got := gapsOf(t, s); !slices.Equal(got, c.want) {
			t.Errorf("%s refused: gaps %v, want %v", name, got, c.want)
		}
	}
}
