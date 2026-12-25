package azureblob

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

func principalByID(facts []connector.AccessFact, id string) *connector.Principal {
	for _, f := range facts {
		if f.Principal != nil && f.Principal.Ref.ID == id {
			return f.Principal
		}
	}
	return nil
}

func TestCheckSASReportsExcessMissingAndExpiry(t *testing.T) {
	f := newFake(t)
	f.put("a", fblob{name: "x.txt", etag: "e", data: []byte("hello")})
	exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	sas := "sv=2022-11-02&ss=b&srt=sco&sp=rwdlac&se=" + exp + "&spr=https,http&sig=" + strings.Repeat("a1", 8)
	s, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeSAS}, map[string]string{"sas_token": sas})
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable {
		t.Fatalf("%+v %v", rep, err)
	}
	joined := strings.Join(rep.Excess, "|")
	for _, want := range []string{"write (w)", "delete (d)", "add (a)", "create (c)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("excess lacks %q: %v", want, rep.Excess)
		}
	}
	if !strings.Contains(rep.Identity, "account SAS") || !strings.Contains(strings.Join(rep.Warnings, "|"), "less than seven days") {
		t.Fatalf("identity/warnings: %q %v", rep.Identity, rep.Warnings)
	}
	if !strings.Contains(rep.ReadProof, "1 byte read from a") {
		t.Fatalf("read proof %q", rep.ReadProof)
	}
	// A SAS without list and read is missing both.
	s2, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeSAS}, map[string]string{"sas_token": "sv=2022-11-02&sp=t&se=" + exp + "&sig=" + strings.Repeat("b2", 8)})
	rep2, _ := s2.Check(context.Background())
	if m := strings.Join(rep2.Missing, "|"); !strings.Contains(m, "lacks list") || !strings.Contains(m, "lacks read") {
		t.Fatalf("missing = %v", rep2.Missing)
	}
	// An expired SAS is missing everything.
	s3, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeSAS}, map[string]string{"sas_token": "sv=2022-11-02&sp=rl&se=2001-01-01T00:00:00Z&sig=" + strings.Repeat("c3", 8)})
	rep3, _ := s3.Check(context.Background())
	if !strings.Contains(strings.Join(rep3.Missing, "|"), "expired") {
		t.Fatalf("missing = %v", rep3.Missing)
	}
}

func TestCheckAccountKeyIsAlwaysExcess(t *testing.T) {
	f := newFake(t)
	f.put("a", fblob{name: "x.txt", etag: "e", data: []byte("hello")})
	s, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeAccountKey}, map[string]string{"account_key": testAccountKey})
	rep, err := s.Check(context.Background())
	if err != nil || len(rep.Excess) == 0 || !strings.Contains(rep.Excess[0], "full control") {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCheckListsMissingPrivilegesByOperation(t *testing.T) {
	f := newFake(t)
	f.put("a", fblob{name: "x.txt", etag: "e", data: []byte("hello")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/a/x.txt" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		if r.URL.Path == "/" && r.URL.Query().Get("comp") == "list" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, map[string]string{"containers": "a"}, nil)
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Missing, "|"), "sample: cannot read blobs in container a") {
		t.Fatalf("%+v %v", rep, err)
	}
	s2, _ := newTestSession(t, f, nil, nil)
	rep2, err := s2.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep2.Missing, "|"), "discover: the credential cannot list containers") {
		t.Fatalf("%+v %v", rep2, err)
	}
	// A rejected credential is not a missing privilege.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "oauth2") {
			xmlErr(w, 401, "AuthenticationFailed")
			return true
		}
		return false
	})
	s3, _ := newTestSession(t, f, nil, nil)
	if _, err := s3.Check(context.Background()); !errors.Is(err, ErrCredential) {
		t.Fatalf("err = %v", err)
	}
}

func armDoc(f *fakeAzure, suffix string, doc any) {
	f.mu.Lock()
	f.arm[suffix] = doc
	f.mu.Unlock()
}

func managedFake(t *testing.T) *fakeAzure {
	f := newFake(t)
	f.put("data", fblob{name: "x.txt", etag: "e", data: []byte("hello")})
	f.put("other", fblob{name: "y.txt", etag: "e", data: []byte("hello")})
	armDoc(f, "/storageAccounts/acct1", map[string]any{"properties": map[string]any{"allowBlobPublicAccess": true, "allowSharedKeyAccess": false, "publicNetworkAccess": "Enabled",
		"minimumTlsVersion": "TLS1_2", "networkAcls": map[string]any{"defaultAction": "Allow"}, "encryption": map[string]any{"keySource": "Microsoft.Keyvault", "requireInfrastructureEncryption": true,
			"keyvaultproperties": map[string]any{"keyname": "k1", "keyvaulturi": "https://vault.example.test/"}}}})
	armDoc(f, "/blobServices/default", map[string]any{"properties": map[string]any{"isVersioningEnabled": true, "deleteRetentionPolicy": map[string]any{"enabled": true, "days": 14},
		"containerDeleteRetentionPolicy": map[string]any{"enabled": false}, "changeFeed": map[string]any{"enabled": true}}})
	armDoc(f, "/managementPolicies/default", map[string]any{"properties": map[string]any{"policy": map[string]any{"rules": []any{map[string]any{"enabled": true}, map[string]any{"enabled": false}}}}})
	armDoc(f, "/objectReplicationPolicies", map[string]any{"value": []any{map[string]any{"properties": map[string]any{"sourceAccount": "acct1", "destinationAccount": "acct2"}}}})
	return f
}

func TestDiscoverReadsAccountProtectionFromTheManagementPlane(t *testing.T) {
	f := managedFake(t)
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	objs, _ := collect(t, s, connector.Scope{})
	p := objs[0].Protection
	want := map[string]string{"encryption": "customer-managed key https://vault.example.test/keys/k1", "infrastructure_encryption": "true", "versioning": "true",
		"soft_delete": "enabled, 14 days", "container_soft_delete": "disabled", "change_feed": "true", "lifecycle_policy": "2 rules, 1 enabled",
		"replication": "to acct2", "allow_shared_key_access": "false", "allow_blob_public_access": "true", "public_network_access": "Enabled", "minimum_tls_version": "TLS1_2"}
	for k, v := range want {
		if p[k] != v {
			t.Errorf("%s = %q, want %q", k, p[k], v)
		}
	}
}

func TestAccountSettingsThatCannotBeReadAreUnknownNotOff(t *testing.T) {
	f := managedFake(t)
	armDoc(f, "/storageAccounts/acct1", 403)
	armDoc(f, "/managementPolicies/default", 403)
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	objs, _ := collect(t, s, connector.Scope{})
	for _, k := range []string{"encryption", "allow_shared_key_access", "lifecycle_policy"} {
		if v := objs[0].Protection[k]; !strings.HasPrefix(v, "unknown: access denied") {
			t.Errorf("%s = %q", k, v)
		}
	}
	// Without the management plane the same facts say why they are unknown.
	s2, _ := newTestSession(t, f, nil, nil)
	objs2, _ := collect(t, s2, connector.Scope{})
	if !strings.HasPrefix(objs2[0].Protection["versioning"], "unknown: management plane not configured") {
		t.Fatalf("%v", objs2[0].Protection)
	}
}

func TestReadAccessRoleAssignmentsDenyAssignmentsAndTheKeyBypass(t *testing.T) {
	f := managedFake(t)
	f.public["data"] = "container"
	f.policies["data"] = [][3]string{{"readonly", "2099-01-01T00:00:00Z", "rl"}}
	const acct = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1"
	reader := map[string]any{"properties": map[string]any{"roleName": "Storage Blob Data Reader", "permissions": []any{map[string]any{
		"actions":     []string{"Microsoft.Storage/storageAccounts/blobServices/containers/read"},
		"dataActions": []string{prefixData + "read", prefixData + "blobs/read"}}}}}
	contributor := map[string]any{"properties": map[string]any{"roleName": "Contributor", "permissions": []any{map[string]any{
		"actions": []string{"*"}, "notActions": []string{"Microsoft.Authorization/*/Delete"}}}}}
	owner := map[string]any{"properties": map[string]any{"roleName": "Storage Blob Data Owner", "permissions": []any{map[string]any{
		"dataActions": []string{"Microsoft.Storage/storageAccounts/blobServices/containers/*"}, "notDataActions": []string{prefixData + "blobs/delete", prefixData + "delete", prefixData + "blobs/deleteBlobVersion/action"}}}}}
	armDoc(f, "/roleDefinitions/reader", reader)
	armDoc(f, "/roleDefinitions/contrib", contributor)
	armDoc(f, "/roleDefinitions/owner", owner)
	armDoc(f, acct+"/providers/Microsoft.Authorization/roleAssignments", map[string]any{"value": []any{
		map[string]any{"id": acct + "/ra1", "properties": map[string]any{"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/reader", "principalId": "AAAA-1", "principalType": "User", "scope": acct}},
		map[string]any{"id": acct + "/ra2", "properties": map[string]any{"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/contrib", "principalId": "BBBB-2", "principalType": "Group", "scope": "/subscriptions/sub1"}},
		map[string]any{"id": acct + "/ra3", "properties": map[string]any{"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/owner", "principalId": "CCCC-3", "principalType": "ServicePrincipal",
			"scope": acct + "/blobServices/default/containers/other", "condition": "@Resource[x] StringEquals 'y'"}},
	}})
	armDoc(f, acct+"/providers/Microsoft.Authorization/denyAssignments", map[string]any{"value": []any{map[string]any{"id": "d1", "properties": map[string]any{
		"denyAssignmentName": "protect", "scope": acct, "isSystemProtected": true,
		"permissions": []any{map[string]any{"dataActions": []string{prefixData + "blobs/delete"}}},
		"principals":  []any{map[string]any{"id": "00000000-0000-0000-0000-000000000000", "type": "SystemDefined"}}, "excludePrincipals": []any{map[string]any{"id": "AAAA-1"}}}}}})
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	// Public access.
	pub := grantsOf(facts, "public_access")
	if len(pub) != 1 || !slices.Equal(pub[0].Actions, []string{"list", "read"}) || pub[0].Resource != "azblob://acct1/data" {
		t.Fatalf("public: %+v", pub)
	}
	if principalByID(facts, "azure:anonymous").Kind != "anonymous" {
		t.Fatal("anonymous principal missing")
	}
	// Stored access policy.
	sp := grantsOf(facts, "stored_access_policy")
	if len(sp) != 1 || !slices.Equal(sp[0].Actions, []string{"list", "read"}) || sp[0].ExpiresAt.Year() != 2099 {
		t.Fatalf("policy: %+v", sp)
	}
	// Role assignments: the reader covers both containers, the container-scoped owner only one, with its condition kept open.
	ra := grantsOf(facts, "role_assignment")
	byKey := map[string]connector.Grant{}
	for _, g := range ra {
		byKey[g.Principal+"@"+g.Attributes["container"]] = g
	}
	if g, ok := byKey["azure:principal:aaaa-1@data"]; !ok || !slices.Equal(g.Actions, []string{"list", "read"}) {
		t.Fatalf("reader: %+v", ra)
	}
	if _, ok := byKey["azure:principal:aaaa-1@other"]; !ok {
		t.Fatal("account scoped role must reach every container")
	}
	if g, ok := byKey["azure:principal:cccc-3@other"]; !ok || g.Condition == "" || !strings.HasPrefix(g.Condition, "unknown: ABAC") || slices.Contains(g.Actions, "delete") || !slices.Contains(g.Actions, "write") {
		t.Fatalf("owner: %+v", g)
	}
	if _, ok := byKey["azure:principal:cccc-3@data"]; ok {
		t.Fatal("container scoped role leaked to another container")
	}
	// Contributor has no data actions but can read the account key; shared key is forbidden on this account, so no bypass is reported.
	for _, g := range grantsOf(facts, "role_assignment_listkeys") {
		t.Fatalf("shared key access is off on the account, but a key bypass was reported: %+v", g)
	}
	if len(grantsOf(facts, "shared_key")) != 0 {
		t.Fatal("shared key grant reported although the account forbids shared key access")
	}
	// Deny assignment with an exclusion.
	den := grantsOf(facts, "deny_assignment")
	if len(den) != 2 || den[0].Effect != "deny" || !slices.Equal(den[0].Actions, []string{"delete"}) {
		t.Fatalf("deny: %+v", den)
	}
	p := principalByID(facts, den[0].Principal)
	if p == nil || !strings.Contains(p.Attributes["excluded"], "azure:principal:aaaa-1") {
		t.Fatalf("exclusion not recorded: %+v", p)
	}
	// The SAS bypass is always reported with its open condition.
	if sas := grantsOf(facts, "sas"); len(sas) != 2 || sas[0].Condition == "" {
		t.Fatalf("sas: %+v", sas)
	}
}

func TestSharedKeyAndKeyListingRolesAreReportedWhenAllowed(t *testing.T) {
	f := managedFake(t)
	armDoc(f, "/storageAccounts/acct1", map[string]any{"properties": map[string]any{"allowSharedKeyAccess": true, "allowBlobPublicAccess": false}})
	const acct = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1"
	armDoc(f, "/roleDefinitions/contrib", map[string]any{"properties": map[string]any{"roleName": "Contributor", "permissions": []any{map[string]any{"actions": []string{"*"}}}}})
	armDoc(f, acct+"/providers/Microsoft.Authorization/roleAssignments", map[string]any{"value": []any{
		map[string]any{"id": "ra", "properties": map[string]any{"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/contrib", "principalId": "BBBB-2", "principalType": "Group", "scope": acct}}}})
	armDoc(f, acct+"/providers/Microsoft.Authorization/denyAssignments", map[string]any{"value": []any{}})
	f.public["data"] = "blob"
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	facts, err := readAccess(t, s, connector.Scope{Include: []string{"data"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(grantsOf(facts, "shared_key")) != 1 || len(grantsOf(facts, "role_assignment_listkeys")) != 1 {
		t.Fatalf("key bypasses missing: %+v", facts)
	}
	if len(grantsOf(facts, "public_access")) != 0 {
		t.Fatal("public access reported although the account forbids it")
	}
	if g := grantsOf(facts, "role_assignment_listkeys")[0]; !strings.Contains(g.Condition, "account key") || g.Resource != "azblob://acct1/data" {
		t.Fatalf("%+v", g)
	}
}

func TestReadAccessWithoutManagementSaysItIsUnknown(t *testing.T) {
	f := newFake(t)
	f.put("data", fblob{name: "x", etag: "e", data: []byte("x")})
	f.public["data"] = "blob"
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	pub := grantsOf(facts, "public_access")
	if len(pub) != 1 || !strings.HasPrefix(pub[0].Condition, "unknown:") || !slices.Equal(pub[0].Actions, []string{"read"}) {
		t.Fatalf("%+v", pub)
	}
	if k := grantsOf(facts, "shared_key"); len(k) != 1 || !strings.HasPrefix(k[0].Condition, "unknown:") {
		t.Fatalf("%+v", k)
	}
}

func TestReadAccessPermissionLossIsAnErrorNotSilence(t *testing.T) {
	f := managedFake(t)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "acl" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	// The role assignments concern the whole account: nothing may be ended. The
	// refused stored policies concern their containers, which say so.
	if !errors.Is(err, connector.ErrIncomplete) || len(gaps(facts)) == 0 {
		t.Fatalf("err = %v, gaps %q", err, gaps(facts))
	}
	if !strings.Contains(err.Error(), "role assignments") {
		t.Fatalf("the unreadable role assignments (404 in this fake) must be named: %v", err)
	}
}

func TestDataLakeACLsWithMaskDefaultsAndTraversal(t *testing.T) {
	f := newFake(t)
	f.hns = true
	f.put("fs", fblob{name: "pub", etag: "1", folder: true}, fblob{name: "pub/open.txt", etag: "2", data: []byte("x")},
		fblob{name: "closed", etag: "3", folder: true}, fblob{name: "closed/file.txt", etag: "4", data: []byte("x")})
	const owner, grp, named = "11111111-aaaa", "22222222-bbbb", "33333333-cccc"
	set := func(name, dir, acl string) {
		f.mu.Lock()
		f.dfs["fs/"+name] = map[string]string{"owner": owner, "group": grp, "perms": "rwxr-x---", "acl": acl, "dir": dir}
		if name != "" {
			f.dfsOrder["fs"] = append(f.dfsOrder["fs"], name)
		}
		f.mu.Unlock()
	}
	set("", "", "user::rwx,group::r-x,other::---")
	set("pub", "true", "user::rwx,user:"+named+":r-x,group::r-x,mask::r-x,other::r-x,default:user::rwx,default:other::---")
	set("pub/open.txt", "", "user::rw-,user:"+named+":rw-,group::r--,mask::r--,other::r--")
	set("closed", "true", "user::rwx,group::---,mask::---,other::---")
	set("closed/file.txt", "", "user::rw-,group::r--,other::r--")
	u := f.srv.URL
	s, _ := newTestSession(t, f, map[string]string{"dfs_endpoint": u + "/dfs"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]connector.Grant{}
	for _, g := range grantsOf(facts, "acl") {
		by[g.Resource+"|"+g.Attributes["acl_entry"]] = g
	}
	// Mask limits the named user: rw- & r-- = r--; the mask never limits the owner.
	if g := by["azblob://acct1/fs/pub/open.txt|user:"+named+":rw-"]; !slices.Equal(g.Actions, []string{"read"}) || g.Attributes["effective"] != "user:"+named+":r--" || g.Attributes["traverse"] != "unknown" {
		t.Fatalf("named user: %+v", g)
	}
	if g := by["azblob://acct1/fs/pub/open.txt|user::rw-"]; !slices.Equal(g.Actions, []string{"admin", "read", "write"}) {
		t.Fatalf("owner: %+v", g)
	}
	if g := by["azblob://acct1/fs/pub/open.txt|other::r--"]; g.Attributes["traverse"] != "missing" || g.Attributes["acl_class"] != "other" { // the container root gives other no execute
		t.Fatalf("other: %+v", g)
	}
	if g, ok := by["azblob://acct1/fs/pub|user:"+named+":r-x"]; !ok || !slices.Equal(g.Actions, []string{"list"}) || !strings.Contains(g.Attributes["default_acl"], "default:other::---") {
		t.Fatalf("folder: %+v", g)
	}
	// "other" read on a file under a folder that gives other no execute: traversal fails.
	if g := by["azblob://acct1/fs/closed/file.txt|other::r--"]; g.Attributes["traverse"] != "missing" {
		t.Fatalf("closed other: %+v", g)
	}
	// The owner of the file in a folder that the owner may enter keeps the way open.
	if g := by["azblob://acct1/fs/closed/file.txt|user::rw-"]; g.Attributes["traverse"] != "ok" {
		t.Fatalf("closed owner: %+v", g)
	}
	// The owning group of the file has no execute on "closed".
	if g := by["azblob://acct1/fs/closed/file.txt|group::r--"]; g.Attributes["traverse"] != "missing" {
		t.Fatalf("closed group: %+v", g)
	}
	if p := principalByID(facts, "azure:principal:"+owner); p == nil {
		t.Fatal("owner principal missing")
	}
}

func TestDataLakeACLBudgetAndDenialAreReported(t *testing.T) {
	f := newFake(t)
	f.hns = true
	f.put("fs", fblob{name: "a", etag: "1", data: []byte("x")}, fblob{name: "b", etag: "2", data: []byte("x")}, fblob{name: "c", etag: "3", data: []byte("x")})
	f.mu.Lock()
	f.dfs["fs/"] = map[string]string{"owner": "o", "group": "g", "perms": "rwx------", "acl": "user::rwx,group::---,other::---"}
	for _, n := range []string{"a", "b", "c"} {
		f.dfs["fs/"+n] = map[string]string{"owner": "o", "group": "g", "perms": "rw-------", "acl": "user::rw-,group::---,other::---"}
		f.dfsOrder["fs"] = append(f.dfsOrder["fs"], n)
	}
	f.dfs["fs/b"]["deny"] = "1"
	f.mu.Unlock()
	s, _ := newTestSession(t, f, map[string]string{"dfs_endpoint": f.srv.URL + "/dfs", "max_acl_reads": "2"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil || len(gaps(facts)) != 2 {
		t.Fatalf("err = %v, gaps %q", err, gaps(facts))
	}
	// Without a data lake endpoint on a hierarchical account, the gap is named.
	s2, _ := newTestSession(t, f, map[string]string{"endpoint": f.srv.URL, "account": "acct1"}, nil)
	_, err = readAccess(t, s2, connector.Scope{})
	if err == nil || !strings.Contains(err.Error(), "dfs_endpoint") {
		t.Fatalf("err = %v", err)
	}
}

func TestACLRuleFunctions(t *testing.T) {
	acl := &dirACL{owner: "o", group: "g"}
	acl.entries, _ = parseACL("user::rwx,user:n:rwx,group::r-x,mask::r--,other::--x")
	if e, _ := acl.find("user", "n"); e.W || e.X || !e.R {
		t.Fatalf("mask not applied: %+v", e)
	}
	if got := acl.traverse("other", ""); got != "ok" {
		t.Fatalf("other traverse = %s", got)
	}
	if got := acl.traverse("named_user", "stranger"); got != "unknown" {
		t.Fatalf("a user who may be in a group = %s", got)
	}
	if got := acl.traverse("named_group", "n2"); got != "ok" {
		t.Fatalf("group falls to other: %s", got)
	}
	if got := acl.traverse("owning_group", "g"); got != "missing" {
		t.Fatalf("owning group with masked execute = %s", got)
	}
}

func TestServicePrincipalFormsAndCertificateAssertion(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	// Secret.
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	form := f.tokenReqs[0]
	if form.Get("grant_type") != "client_credentials" || form.Get("client_secret") != "unit-secret" || form.Get("scope") != "https://storage.azure.com/.default" {
		t.Fatalf("form = %v", form)
	}
	// Certificate: the assertion must verify against the certificate's key.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "datactl-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f2 := newFake(t)
	f2.put("a", simpleBlobs(1)...)
	s2, _ := newTestSession(t, f2, map[string]string{"credential_mode": ModeSPCertficate}, map[string]string{"client_certificate": bundle})
	if _, err := s2.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	form = f2.tokenReqs[0]
	if form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || form.Get("client_secret") != "" {
		t.Fatalf("form = %v", form)
	}
	parts := strings.Split(form.Get("client_assertion"), ".")
	if len(parts) != 3 {
		t.Fatal("assertion is not a JWT")
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, 5 /* crypto.SHA256 */, sum[:], sig); err != nil {
		t.Fatalf("assertion signature does not verify: %v", err)
	}
	var hdr, claims map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[0])
	_ = json.Unmarshal(b, &hdr)
	b, _ = base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(b, &claims)
	certSum := sha256.Sum256(der)
	if hdr["alg"] != "RS256" || hdr["x5t#S256"] != base64.RawURLEncoding.EncodeToString(certSum[:]) || claims["iss"] != "client1" || claims["sub"] != "client1" ||
		!strings.HasSuffix(claims["aud"].(string), "/tenant/oauth2/v2.0/token") {
		t.Fatalf("hdr=%v claims=%v", hdr, claims)
	}
	// A key that cannot be read is an error that shows no key material.
	s3, _ := newTestSession(t, f2, map[string]string{"credential_mode": ModeSPCertficate}, map[string]string{"client_certificate": "-----BEGIN " + "PRIVATE KEY-----\nQUJD\n-----END " + "PRIVATE KEY-----"})
	rep, err := s3.Check(context.Background())
	if len(rep.Missing) == 0 || err != nil && strings.Contains(err.Error(), "QUJD") {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestWorkloadAndManagedIdentity(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	if err := os.WriteFile(file, []byte("projected-"+strings.Repeat("x", 6)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeWorkloadID, "federated_token_file": file}, nil)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.tokenReqs[0].Get("client_assertion"); got != "projected-xxxxxx" {
		t.Fatalf("assertion %q", got)
	}
	// The file is read again at each refresh.
	if err := os.WriteFile(file, []byte("projected-yyyyyy"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.tokens(audStorage).Invalidate()
	collect(t, s, connector.Scope{})
	if got := f.tokenReqs[len(f.tokenReqs)-1].Get("client_assertion"); got != "projected-yyyyyy" {
		t.Fatalf("assertion %q", got)
	}
	// Managed identity talks to the metadata endpoint with the required header and no secret.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/metadata/") && (r.Header.Get("Metadata") != "true" || r.URL.Query().Get("client_id") != "uami-1" || r.URL.Query().Get("resource") != "https://storage.azure.com") {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		return false
	})
	s2, sec := newTestSession(t, f, map[string]string{"credential_mode": ModeManagedID, "client_id": "uami-1"}, nil)
	rep, err := s2.Check(context.Background())
	if err != nil || !strings.HasPrefix(rep.Identity, "managed identity") || f.count("imds") != 1 {
		t.Fatalf("%+v %v imds=%d", rep, err, f.count("imds"))
	}
	if len(sec.reads) != 0 {
		t.Fatalf("managed identity read secrets: %v", sec.reads)
	}
	// A token file that is gone does not echo the path or content.
	_ = os.Remove(file)
	s3, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeWorkloadID, "federated_token_file": file}, nil)
	rep3, err := s3.Check(context.Background())
	if err != nil && strings.Contains(err.Error(), dir) {
		t.Fatalf("path in error: %v", err)
	}
	if len(rep3.Missing) == 0 {
		t.Fatalf("%+v", rep3)
	}
}

func TestCheckReportsExcessFromEffectivePermissions(t *testing.T) {
	f := managedFake(t)
	const acct = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1"
	armDoc(f, acct+"/providers/Microsoft.Authorization/permissions", map[string]any{"value": []any{map[string]any{
		"actions":     []string{"Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts/listKeys/action"},
		"dataActions": []string{prefixData + "blobs/*"}, "notDataActions": []string{prefixData + "blobs/delete"}}}})
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(rep.Excess, "|")
	if !strings.Contains(j, "write blobs") || !strings.Contains(j, "list the account keys") || strings.Contains(j, "delete blobs") {
		t.Fatalf("excess = %v", rep.Excess)
	}
	s2, _ := newTestSession(t, f, nil, nil)
	rep2, _ := s2.Check(context.Background())
	if !strings.Contains(strings.Join(rep2.Warnings, "|"), "excess privileges of the identity are unknown") {
		t.Fatalf("warnings = %v", rep2.Warnings)
	}
}
