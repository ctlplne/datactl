package azuresubscription

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

func rid(sub, group, provider, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/" + provider + "/" + name
}

func res(id, location string, properties map[string]any) map[string]any {
	return map[string]any{"id": id, "name": id[strings.LastIndexByte(id, '/')+1:], "location": location, "properties": properties, "tags": map[string]string{"team": "shop"}}
}

var (
	lake     = rid(sub1, "data", "Microsoft.Storage/storageAccounts", "shoplake")
	private  = rid(sub1, "data", "Microsoft.Storage/storageAccounts", "private1")
	sqlsrv   = rid(sub1, "data", "Microsoft.Sql/servers", "shop-sql")
	pg       = rid(sub1, "apps", "Microsoft.DBforPostgreSQL/flexibleServers", "orders")
	mysqlsrv = rid(sub1, "apps", "Microsoft.DBforMySQL/flexibleServers", "legacy")
	vault    = rid(sub1, "apps", "Microsoft.KeyVault/vaults", "apps-kv")
	diskID   = rid(sub1, "apps", "Microsoft.Compute/disks", "vm-disk")
	snapID   = rid(sub1, "apps", "Microsoft.Compute/snapshots", "vm-disk-copy")
)

func provider(sub, p string) string {
	return "/subscriptions/" + sub + "/providers/" + strings.ToLower(p)
}

const (
	ana                             = "a0000000-0000-0000-0000-000000000001"
	bo                              = "b0000000-0000-0000-0000-000000000002"
	team                            = "c0000000-0000-0000-0000-000000000003"
	legacy                          = "d0000000-0000-0000-0000-000000000004"
	ownRole, reader, owner, secrets = "role0000-datactl", "role0000-blobreader", "role0000-owner", "role0000-secrets"
)

func role(id, name string, p map[string]any) map[string]any {
	return map[string]any{"id": "/subscriptions/" + sub1 + "/providers/Microsoft.Authorization/roleDefinitions/" + id,
		"properties": map[string]any{"roleName": name, "permissions": []any{p}}}
}

func assign(n, who, kind, roleID, scope, condition string) map[string]any {
	return map[string]any{"id": "/ra/" + n, "properties": map[string]any{"principalId": who, "principalType": kind,
		"roleDefinitionId": "/subscriptions/" + sub1 + "/providers/Microsoft.Authorization/roleDefinitions/" + roleID, "scope": scope, "condition": condition}}
}

func manifestActions() []string {
	var out []string
	for _, n := range needs {
		out = append(out, n.actions...)
	}
	return out
}

func world(t *testing.T) *fakeARM {
	t.Helper()
	f := newFake(t)
	f.lists[provider(sub1, "Microsoft.Storage/storageAccounts")] = []any{
		res(lake, "westeurope", map[string]any{"isHnsEnabled": true, "allowBlobPublicAccess": true, "publicNetworkAccess": "Enabled",
			"encryption":       map[string]any{"keySource": "Microsoft.Storage", "services": map[string]any{"blob": map[string]any{"enabled": true}}},
			"primaryEndpoints": map[string]any{"blob": "https://shoplake.blob.core.windows.net/", "dfs": "https://shoplake.dfs.core.windows.net/"}}),
		res(private, "westeurope", map[string]any{"allowBlobPublicAccess": true, "allowSharedKeyAccess": false, "networkAcls": map[string]any{"defaultAction": "Deny"}}),
	}
	f.lists[strings.ToLower(lake)+"/blobservices/default/containers"] = []any{
		res(lake+"/blobServices/default/containers/raw", "", map[string]any{"publicAccess": "None"}),
		res(lake+"/blobServices/default/containers/site", "", map[string]any{"publicAccess": "Blob"}),
	}
	f.lists[provider(sub1, "Microsoft.Sql/servers")] = []any{res(sqlsrv, "westeurope", map[string]any{"version": "12.0", "publicNetworkAccess": "Enabled",
		"fullyQualifiedDomainName": "shop-sql.database.windows.net"})}
	f.lists[strings.ToLower(sqlsrv)+"/firewallrules"] = []any{
		res(sqlsrv+"/firewallRules/office", "", map[string]any{"startIpAddress": "203.0.113.4", "endIpAddress": "203.0.113.4"}),
		res(sqlsrv+"/firewallRules/AllowAllAzure", "", map[string]any{"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}),
	}
	f.lists[strings.ToLower(sqlsrv)+"/databases"] = []any{res(sqlsrv+"/databases/master", "", nil), res(sqlsrv+"/databases/shop", "", nil)}
	f.lists[provider(sub1, "Microsoft.DBforPostgreSQL/flexibleServers")] = []any{res(pg, "northeurope", map[string]any{"version": "16",
		"fullyQualifiedDomainName": "orders.postgres.database.azure.com", "network": map[string]any{"publicNetworkAccess": "Enabled"},
		"backup": map[string]any{"backupRetentionDays": 7}, "storage": map[string]any{"storageSizeGB": 32}, "dataEncryption": map[string]any{"type": "SystemManaged"}})}
	f.lists[strings.ToLower(pg)+"/firewallrules"] = []any{res(pg+"/firewallRules/all", "", map[string]any{"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"})}
	f.lists[provider(sub1, "Microsoft.DBforMySQL/flexibleServers")] = []any{res(mysqlsrv, "northeurope", map[string]any{"version": "8.0.21",
		"network": map[string]any{"publicNetworkAccess": "Disabled"}, "backup": map[string]any{"backupRetentionDays": 0}})}
	f.lists[provider(sub1, "Microsoft.Sql/managedInstances")] = []any{res(rid(sub1, "data", "Microsoft.Sql/managedInstances", "mi"), "westeurope",
		map[string]any{"publicDataEndpointEnabled": false, "fullyQualifiedDomainName": "mi.x.database.windows.net", "storageSizeInGB": 32})}
	f.lists[provider(sub1, "Microsoft.DocumentDB/databaseAccounts")] = []any{res(rid(sub1, "data", "Microsoft.DocumentDB/databaseAccounts", "carts"), "westeurope",
		map[string]any{"documentEndpoint": "https://carts.documents.azure.com:443/", "backupPolicy": map[string]any{"type": "Continuous"}, "publicNetworkAccess": "Enabled"})}
	for p, name := range map[string]string{"Microsoft.Synapse/workspaces": "syn", "Microsoft.Databricks/workspaces": "brick", "Microsoft.Search/searchServices": "find"} {
		f.lists[provider(sub1, p)] = []any{res(rid(sub1, "ai", p, name), "westeurope", map[string]any{"publicNetworkAccess": "Enabled"})}
	}
	f.lists[provider(sub1, "Microsoft.KeyVault/vaults")] = []any{res(vault, "westeurope", map[string]any{"vaultUri": "https://apps-kv.vault.azure.net/",
		"enableRbacAuthorization": false, "accessPolicies": []any{map[string]any{"objectId": legacy, "permissions": map[string]any{"secrets": []string{"get", "list"}}}}})}
	f.lists[provider(sub1, "Microsoft.Compute/disks")] = []any{res(diskID, "westeurope", map[string]any{"diskSizeGB": 64, "diskState": "Attached",
		"encryption": map[string]any{"type": "EncryptionAtRestWithPlatformKey"}, "networkAccessPolicy": "AllowAll", "publicNetworkAccess": "Enabled"})}
	cacheID := rid(sub1, "apps", "Microsoft.Cache/redis", "sessions")
	f.lists[provider(sub1, "Microsoft.Cache/redis")] = []any{res(cacheID, "westeurope", map[string]any{"hostName": "sessions.redis.cache.windows.net", "sslPort": 6380,
		"redisVersion": "6.0", "redisConfiguration": map[string]any{"rdb-backup-enabled": "true"}})}
	f.lists[strings.ToLower(cacheID)+"/firewallrules"] = []any{res(cacheID+"/firewallRules/all", "", map[string]any{"startIP": "0.0.0.0", "endIP": "255.255.255.255"})}
	f.lists[provider(sub1, "Microsoft.Cache/redisEnterprise")] = []any{res(rid(sub1, "apps", "Microsoft.Cache/redisEnterprise", "queue"), "westeurope",
		map[string]any{"hostName": "queue.westeurope.redis.azure.net", "publicNetworkAccess": "Disabled"})}
	f.lists[provider(sub1, "Microsoft.Compute/snapshots")] = []any{res(snapID, "westeurope", map[string]any{"networkAccessPolicy": "DenyAll",
		"creationData": map[string]any{"sourceResourceId": strings.ToUpper(diskID)}})}

	f.lists[provider(sub1, "Microsoft.Authorization/roleDefinitions")] = []any{
		role(ownRole, "datactl inventory reader", map[string]any{"actions": manifestActions()}),
		role(reader, "Storage Blob Data Reader", map[string]any{"actions": []string{"Microsoft.Storage/storageAccounts/blobServices/containers/read"},
			"dataActions": []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}}),
		role(owner, "Owner", map[string]any{"actions": []string{"*"}}),
		role(secrets, "Key Vault Secrets User", map[string]any{"dataActions": []string{"Microsoft.KeyVault/vaults/secrets/getSecret/action"}}),
	}
	f.lists[provider(sub1, "Microsoft.Authorization/roleAssignments")] = []any{
		assign("1", selfID, "ServicePrincipal", ownRole, "/subscriptions/"+sub1, ""),
		assign("2", ana, "User", reader, "/subscriptions/"+sub1+"/resourceGroups/Data", ""),
		assign("3", bo, "User", reader, lake+"/blobServices/default/containers/raw", "@Resource[x] StringEquals 'y'"),
	}
	// Inherited from a management group: only the filtered list has it here.
	f.lists[provider(sub1, "Microsoft.Authorization/roleAssignments")+"?atscope"] = []any{
		assign("4", team, "Group", owner, "/providers/Microsoft.Management/managementGroups/root", ""),
	}
	f.lists[provider(sub1, "Microsoft.Authorization/denyAssignments")] = []any{map[string]any{"id": "/deny/1", "properties": map[string]any{
		"denyAssignmentName": "keep the disks", "scope": "/subscriptions/" + sub1, "principals": []any{map[string]any{"id": everyoneID, "type": "SystemDefined"}},
		"excludePrincipals": []any{map[string]any{"id": ana}},
		"permissions":       []any{map[string]any{"actions": []string{"Microsoft.Compute/disks/delete", "Microsoft.Storage/storageAccounts/delete"}}},
	}}}
	return f
}

type listing struct {
	objects     map[string]connector.Object
	checkpoints []string
}

func discover(t *testing.T, s *session, scope connector.Scope, cursor string) listing {
	t.Helper()
	l := listing{objects: map[string]connector.Object{}}
	if err := s.Discover(context.Background(), scope, cursor, func(o connector.Object) error {
		l.objects[o.Ref.ID] = o
		return nil
	}, func(c string) error { l.checkpoints = append(l.checkpoints, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestDiscoverFindsTheStoresOfASubscription(t *testing.T) {
	f := world(t)
	f.throttle["/disks"], f.throttle["/servers"] = 2, 2
	s := openFake(t, f, nil)
	l := discover(t, s, connector.Scope{}, "")
	for id, o := range l.objects {
		if o.State != connector.StatePresent || o.Attributes["unread"] != "" {
			t.Errorf("%s: %s %s %s", id, o.State, o.StateNote, o.Attributes["unread"])
		}
	}
	// public, encrypted, backup
	for id, want := range map[string]string{
		lake: "yes yes unknown", private: "no unknown unknown", sqlsrv: "unknown unknown unknown", pg: "yes yes yes", mysqlsrv: "no unknown no",
		vault: "no yes unknown", diskID: "no yes yes", snapID: "no unknown yes",
	} {
		a := l.objects[id].Attributes
		if got := a["public"] + " " + a["encrypted"] + " " + a["backup"]; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	for id, attrs := range map[string]map[string]string{
		lake:    {"public_reasons": "containers that anyone can read: site", "data_lake": "yes", "tag.team": "shop"},
		private: {"public_network": "no", "shared_key_access": "no"},
		sqlsrv:  {"databases": "shop", "endpoints": "shop-sql.database.windows.net:1433"},
		snapID:  {"copy_of": diskID},
		rid(sub1, "apps", "Microsoft.Cache/redis", "sessions"): {"public": "yes", "backup": "yes", "endpoints": "sessions.redis.cache.windows.net:6380", "engine": "redis"},
	} {
		for k, v := range attrs {
			if got := l.objects[id].Attributes[k]; got != v {
				t.Errorf("%s: %s = %q, want %q", id, k, got, v)
			}
		}
	}
	stores := 0
	for _, o := range l.objects {
		if o.Kind == "data_store" {
			stores++
		}
	}
	if stores != 15 {
		t.Errorf("%d stores, want 15", stores)
	}
	// Only documented reads: GET of the Resource Manager (the stand-in
	// refuses anything else) and no data plane host.
	for _, p := range f.paths() {
		if !strings.HasPrefix(p, managementHost) && !strings.HasPrefix(p, loginHost) || strings.Contains(p, "listkeys") {
			t.Errorf("request to %s", p)
		}
	}
	rest := discover(t, s, connector.Scope{}, l.checkpoints[4])
	if !slices.Equal(rest.checkpoints, l.checkpoints[5:]) {
		t.Errorf("resume: %v, want %v", rest.checkpoints, l.checkpoints[5:])
	}
}

func TestARefusedOrBrokenListIsNeverEmpty(t *testing.T) {
	f := world(t)
	f.deny["/providers/microsoft.sql/servers"] = true
	f.deny["/containers"] = true
	f.throttle["/vaults"] = 100
	s := openFake(t, f, nil)
	l := discover(t, s, connector.Scope{}, "")
	for node, want := range map[string]connector.ObjectState{"azure:" + sub1 + ":sql": connector.StateDenied, "azure:" + sub1 + ":keyvault": connector.StateThrottled,
		"azure:" + sub1 + ":cosmos": connector.StatePresent} {
		o := l.objects[node]
		if o.State != want || strings.Contains(o.StateNote, marker) {
			t.Errorf("%s: %q %q, want %s", node, o.State, o.StateNote, want)
		}
	}
	if a := l.objects[lake].Attributes; a["public"] != "unknown" || !strings.Contains(a["unread"], "containers") {
		t.Errorf("a storage account whose containers are refused: %v", a)
	}
	want := []string{"azure:" + sub1 + ":keyvault", "azure:" + sub1 + ":sql"}
	if got := gapsOf(t, s); !slices.Equal(got, want) {
		t.Errorf("gaps %v, want %v", got, want)
	}
}

func TestANextPageElsewhereIsNotFollowed(t *testing.T) {
	f := world(t)
	f.nextHost = "management.azure.com.example.net"
	s := openFake(t, f, nil)
	l := discover(t, s, connector.Scope{}, "")
	if o := l.objects["azure:"+sub1+":storage"]; o.State != connector.StateUnreadable {
		t.Errorf("state %q %q", o.State, o.StateNote)
	}
	// The stand-in was never asked under the other name, and the transport
	// never dialled it: newFake fails the test if it had.
	for _, p := range f.paths() {
		if strings.Contains(p, "example.net") {
			t.Errorf("the token went to %s", p)
		}
	}
}

func TestARefusedSecretFailsTheScanWithoutShowingIt(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	s.cfg.Secrets = func(context.Context, string) (string, error) { return "wrong-" + clientSecret, nil }
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		t.Errorf("emitted %s", o.Ref.ID)
		return nil
	}, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("error = %v", err)
	}
	rep, cerr := s.Check(context.Background())
	for _, text := range []string{err.Error(), fmt.Sprint(cerr), fmt.Sprintf("%+v", rep)} {
		if strings.Contains(text, clientSecret) || strings.Contains(text, marker) {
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
		for p := o.Parent; p != ""; p = l.objects[p].Parent {
			objects[id].Within = append(objects[id].Within, objects[p])
		}
	}
	var ps []*access.Principal
	var grants []*access.Grant
	for _, f := range facts {
		if p := f.Principal; p != nil {
			principals[p.Ref.ID] = &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes}
			ps = append(ps, principals[p.Ref.ID])
		}
		if g := f.Grant; g != nil {
			p, o := principals[g.Principal], objects[g.Resource]
			if p == nil || o == nil {
				t.Fatalf("dangling grant %+v", g)
			}
			grants = append(grants, &access.Grant{ID: ids.New(), Object: o.ID, Principal: p.ID, Actions: g.Actions, Native: g.Native, Deny: g.Effect == "deny",
				Condition: g.Condition, Attributes: g.Attributes})
		}
	}
	p := principals["azure:principal:"+who]
	if p == nil || objects[object] == nil {
		t.Fatalf("unknown %s or %s", who, object)
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), ps, nil)
	return access.NewEvaluator(graph, objects[object], action, grants).For(p)
}

func TestAccessThroughRoleAssignmentsDenialsAndVaultPolicies(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	l := discover(t, s, connector.Scope{}, "")
	var facts []connector.AccessFact
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error { facts = append(facts, x); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		who, object, action string
		want                access.State
	}{
		{ana, lake, "read", access.Allowed},      // a resource group in another letter case
		{ana, lake, "write", access.None},        //
		{ana, pg, "read", access.None},           // another resource group
		{bo, lake, "read", access.Possible},      // one container, under a condition
		{bo, private, "read", access.None},       //
		{team, pg, "admin", access.Allowed},      // inherited from the management group
		{team, lake, "read", access.Allowed},     // the account keys
		{team, diskID, "delete", access.Blocked}, // the deny assignment
		{team, diskID, "read", access.Allowed},   //
		{team, lake, "delete", access.Possible},  // only one way of deleting is denied
		{team, vault, "read", access.None},       // Owner has no data action for secrets
		{legacy, vault, "read", access.Allowed},  // the vault's own policy
		{legacy, vault, "write", access.None},
	} {
		if got := ask(t, l, facts, c.who, c.object, c.action); got.State != c.want {
			t.Errorf("%s %s %s: %s, want %s", c.who[:4], c.action, c.object[strings.LastIndexByte(c.object, '/')+1:], got.State, c.want)
		}
	}
}

func TestCheckNamesMissingAndExcess(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) != 0 || len(rep.Excess) != 0 || !strings.Contains(rep.Identity, selfID) {
		t.Errorf("with the documented role: %+v", rep)
	}
	defs := f.lists[provider(sub1, "Microsoft.Authorization/roleDefinitions")]
	defs[0] = role(ownRole, "datactl inventory reader", map[string]any{"actions": []string{"Microsoft.Storage/*", "Microsoft.Resources/deployments/write"}})
	f.deny["/snapshots"] = true
	rep, err = s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	missing := strings.Join(rep.Missing, "\n")
	for _, want := range []string{"Microsoft.Compute/snapshots/read: not allowed", "Microsoft.Sql/servers/read: not allowed", "Microsoft.Authorization/roleAssignments/read"} {
		if !strings.Contains(missing, want) {
			t.Errorf("missing does not name %s:\n%s", want, missing)
		}
	}
	if strings.Contains(missing, "Microsoft.Storage/storageAccounts/read") || len(rep.Excess) != 2 {
		t.Errorf("missing %s\nexcess %v", missing, rep.Excess)
	}
}

func TestAManagementGroupIsReadSubscriptionBySubscription(t *testing.T) {
	f := world(t)
	f.lists["/providers/microsoft.management/managementgroups/root/descendants"] = []any{
		map[string]any{"name": sub2, "type": "Microsoft.Management/managementGroups/subscriptions", "properties": map[string]any{"displayName": "Second"}},
		map[string]any{"name": "child", "type": "Microsoft.Management/managementGroups"},
		map[string]any{"name": sub1, "type": "/subscriptions", "properties": map[string]any{"displayName": "First"}},
	}
	s := openFake(t, f, map[string]string{"scope": ScopeManagementGroup, "management_group_id": "root", "subscription_id": ""})
	l := discover(t, s, connector.Scope{}, "")
	if l.objects[accountNode(sub1)].Name != "First" || l.objects[accountNode(sub2)].Name != "Second" || l.objects[lake].Ref.Account != sub1 {
		t.Errorf("accounts: %+v", l.objects[accountNode(sub2)])
	}
}

func FuzzProviderAnswers(f *testing.F) {
	for _, seed := range []string{"", "{}", `{"value":[{"id":"/subscriptions/x/a"}]}`, `{"value":[1],"nextLink":"http://169.254.169.254/"}`,
		`{"value":[{"id":"/subscriptions/x/../y","properties":[]}]}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4096 {
			return
		}
		var r resource
		_ = item("a", []byte(body), func(x resource) error {
			r = x
			if !strings.HasPrefix(x.ID, "/subscriptions/") || strings.ContainsAny(x.ID, "?#%") || strings.Contains(x.ID, "..") {
				t.Errorf("an ID that is not safe in an address: %q", x.ID)
			}
			return nil
		})
		_, _ = props[flexible](r)
		_, _ = diskStore(r, "managed_disk", "block")
		_ = resourceGroup(r.ID)
		_ = placeOf(body, sub1, found{id: r.ID})
	})
}

func TestLeavingAndSettings(t *testing.T) {
	steps := (&conn{}).Leaving(connector.Config{Settings: map[string]string{"subscription_id": sub1, "tenant_id": tenantID, "client_id": clientID}}, "")
	if len(steps) != 3 || !strings.Contains(steps[0].Script, "az role assignment delete --assignee "+clientID) {
		t.Errorf("steps: %+v", steps)
	}
	for name, settings := range map[string]map[string]string{
		"no subscription":        {"tenant_id": tenantID, "client_id": clientID},
		"a path as subscription": {"subscription_id": "../../x", "tenant_id": tenantID, "client_id": clientID},
		"a path as group":        {"scope": ScopeManagementGroup, "management_group_id": "..", "tenant_id": tenantID, "client_id": clientID},
		"a path as tenant":       {"subscription_id": sub1, "tenant_id": "x/y", "client_id": clientID},
	} {
		if _, err := New().Endpoints(connector.Config{Settings: settings}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestThePublishedRoleIsTheManifest keeps the role on the operator page equal
// to what the connector asks for, and read only.
func TestThePublishedRoleIsTheManifest(t *testing.T) {
	page, err := os.ReadFile("../../../docs/operators/sources/azure.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(page), "```json\n")
	block, _, _ := strings.Cut(rest, "```")
	var published struct {
		Actions, NotActions, DataActions []string
	}
	if err := json.Unmarshal([]byte(block), &published); err != nil {
		t.Fatal(err)
	}
	want := manifestActions()
	if !slices.Equal(published.Actions, want) || len(published.DataActions) != 0 {
		t.Errorf("published %v\nmanifest %v", published.Actions, want)
	}
	for _, a := range want {
		if !strings.HasSuffix(a, "/read") {
			t.Errorf("%s is not a read", a)
		}
	}
}

func TestOnlyPlainResourceIDsBecomePartOfAnAddress(t *testing.T) {
	for id, want := range map[string]bool{
		lake: true,
		"/subscriptions/x/resourceGroups/y/providers/a/b/name": true,
		"/subscriptions/x/../../tenants":                       false,
		"/subscriptions/x//y":                                  false,
		"/subscriptions/x/y?api-version=1":                     false,
		"/subscriptions/x/%2e%2e":                              false,
		"/tenants/x":                                           false,
		"https://example.net/subscriptions/x":                  false,
	} {
		if resourceID(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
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

func TestUnreadAuthorizationsAreAGapOfTheSubscription(t *testing.T) {
	for _, list := range []string{"/roleassignments", "/roledefinitions", "/denyassignments"} {
		f := world(t)
		f.deny["/providers/microsoft.authorization"+list] = true
		if got := gapsOf(t, openFake(t, f, nil)); !slices.Equal(got, []string{accountNode(sub1)}) {
			t.Errorf("%s refused: gaps %v", list, got)
		}
	}
}

// Two grants that differ only in their kinds of store would be one row in the
// inventory, so there is one grant per set of actions.
func TestGrantsOnTheSubscriptionDifferInWhatTheInventoryCompares(t *testing.T) {
	f := world(t)
	s := openFake(t, f, nil)
	discover(t, s, connector.Scope{}, "")
	seen := map[string]bool{}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error {
		if g := x.Grant; g != nil {
			key := fmt.Sprint(g.Resource, g.Principal, g.Actions, g.Native, g.Effect, g.Condition, g.ChangeRef)
			if seen[key] {
				t.Errorf("two grants that the inventory cannot tell apart: %s", key)
			}
			seen[key] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAResourceProviderThatIsNotRegisteredIsOffAndARefusalIsNot(t *testing.T) {
	f := world(t)
	f.unregistered = []string{"/providers/microsoft.databricks/workspaces"}
	f.deny["/providers/microsoft.sql/servers"] = true
	s := openFake(t, f, nil)
	l := discover(t, s, connector.Scope{}, "")
	if o := l.objects["azure:"+sub1+":databricks"]; o.State != connector.StateOff {
		t.Errorf("databricks: %q %q", o.State, o.StateNote)
	}
	off := map[string]bool{}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error {
		if g := x.Gap; g != nil {
			off[g.Object] = g.Off
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(off, map[string]bool{"azure:" + sub1 + ":databricks": true, "azure:" + sub1 + ":sql": false}) {
		t.Errorf("gaps and whether they are off: %v", off)
	}
}
