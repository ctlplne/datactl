package azureblob

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

// A token of the machine's own identity never goes anywhere but the hosts of
// the chosen cloud. The source is refused before any token is asked for.
func TestIdentityModesRefuseCustomEndpoints(t *testing.T) {
	f := newFake(t)
	was := imdsURL
	imdsURL = f.srv.URL
	t.Cleanup(func() { imdsURL = was })
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]string{
		"custom endpoint":        {"endpoint": f.srv.URL},
		"other https host":       {"endpoint": "https://files.example.test"},
		"look-alike host":        {"endpoint": "https://acct1.blob.core.windows.net.example.test"},
		"another account":        {"endpoint": "https://other.blob.core.windows.net"},
		"plain azure":            {"endpoint": "http://acct1.blob.core.windows.net"},
		"other port":             {"endpoint": "https://acct1.blob.core.windows.net:8443"},
		"another cloud":          {"endpoint": "https://acct1.blob.core.chinacloudapi.cn"},
		"custom data lake":       {"dfs_endpoint": f.srv.URL},
		"custom management":      {"subscription_id": "s", "resource_group": "r", "management_endpoint": f.srv.URL},
		"own certificate bundle": {"ca_file": "/etc/datactl/secrets/ca.pem"},
	}
	for _, mode := range []string{ModeManagedID, ModeWorkloadID} {
		for name, extra := range cases {
			set := map[string]string{"account": "acct1", "credential_mode": mode, "tenant_id": "t", "client_id": "c", "federated_token_file": token, "allow_plaintext_endpoint": "true"}
			for k, v := range extra {
				set[k] = v
			}
			cfg := connector.Config{Settings: set, ReadFile: connectortest.ReadFile, Net: netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Purpose: "test"})}
			if _, err := New().Endpoints(cfg); err == nil {
				t.Errorf("%s, %s: endpoints listed", mode, name)
			}
			if _, err := New().Open(context.Background(), cfg); err == nil {
				t.Errorf("%s, %s: opened", mode, name)
			}
		}
	}
	// The token service is the cloud's own for workload identity.
	if _, err := New().Endpoints(connector.Config{Settings: map[string]string{"account": "acct1", "credential_mode": ModeWorkloadID, "tenant_id": "t", "client_id": "c",
		"federated_token_file": token, "authority_host": f.srv.URL, "allow_plaintext_endpoint": "true"}}); err == nil {
		t.Error("a custom authority was accepted")
	}
	if f.count("imds") != 0 || f.count("token") != 0 {
		t.Fatalf("a token was asked for: imds=%d token=%d", f.count("imds"), f.count("token"))
	}
	// Each cloud accepts its own hosts.
	for _, cloud := range []string{"public", "usgov", "china"} {
		if _, err := New().Endpoints(connector.Config{Settings: map[string]string{"account": "acct1", "cloud": cloud, "credential_mode": ModeManagedID}}); err != nil {
			t.Errorf("%s: %v", cloud, err)
		}
	}
}

func TestTheSettingsSayWhatTheyUseOfTheHost(t *testing.T) {
	got := map[string]string{}
	for _, u := range descriptor.HostUses(map[string]string{"credential_mode": ModeWorkloadID, "federated_token_file": "/x", "ca_file": "/y"}) {
		got[u.Key] = u.Kind
	}
	want := map[string]string{"credential_mode": connector.HostIdentity, "federated_token_file": connector.HostCredential, "ca_file": connector.HostFile}
	if !maps.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if u := descriptor.HostUses(map[string]string{"credential_mode": ModeSPSecret}); len(u) != 0 {
		t.Fatalf("%+v", u)
	}
}

func TestFilesAreReadThroughTheConfiguration(t *testing.T) {
	f := newFake(t)
	standInForAzure(t, f)
	read := []string{}
	set := map[string]string{"account": "acct1", "endpoint": f.srv.URL, "allow_plaintext_endpoint": "true", "credential_mode": ModeWorkloadID,
		"tenant_id": "tenant", "client_id": "c", "federated_token_file": "/somewhere/token", "authority_host": f.srv.URL}
	s, err := New().Open(context.Background(), connector.Config{Settings: set, Net: netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Purpose: "test"}),
		ReadFile: func(_ context.Context, p string) ([]byte, error) {
			read = append(read, p)
			return []byte("projected"), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(read) == 0 || read[0] != "/somewhere/token" {
		t.Fatalf("%v", read)
	}
}

// What Azure cannot name is shown as somebody who reads, with members unknown.
func TestReadersThatCannotBeNamed(t *testing.T) {
	f := managedFake(t)
	armDoc(f, "/storageAccounts/acct1", map[string]any{"properties": map[string]any{}}) // switches never set: both are on
	const acct = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1"
	armDoc(f, "/roleDefinitions/reader", map[string]any{"properties": map[string]any{"roleName": "r", "permissions": []any{map[string]any{"dataActions": []string{prefixData + "blobs/read"}}}}})
	ra := func(id, typ string) map[string]any {
		return map[string]any{"id": id, "properties": map[string]any{"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/reader", "principalId": id, "principalType": typ, "scope": acct}}
	}
	armDoc(f, acct+"/providers/Microsoft.Authorization/roleAssignments", map[string]any{"value": []any{ra("GRP-1", "Group"), ra("FGN-2", "ForeignGroup"), ra("USR-3", "User")}})
	armDoc(f, acct+"/providers/Microsoft.Authorization/denyAssignments", map[string]any{"value": []any{}})
	f.policies["data"] = [][3]string{{"p", "2099-01-01T00:00:00Z", "r"}}
	s, _ := newTestSession(t, f, map[string]string{"management_endpoint": f.srv.URL, "subscription_id": "sub1", "resource_group": "rg1"}, nil)
	facts, err := readAccess(t, s, connector.Scope{Include: []string{"data"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]string{ // kind, members, outside
		"azure:shared-key":        {"group", "unknown", "true"},
		"azure:sas":               {"group", "unknown", "true"},
		"azure:sas-policy:data:p": {"group", "unknown", "true"},
		"azure:principal:grp-1":   {"group", "unknown", ""},
		"azure:principal:fgn-2":   {"group", "unknown", "true"},
		"azure:principal:usr-3":   {"user", "", ""},
	}
	for id, w := range want {
		p := principalByID(facts, id)
		if p == nil {
			t.Errorf("%s: missing", id)
			continue
		}
		if got := [3]string{p.Kind, p.Attributes["members"], p.Attributes["outside"]}; got != w {
			t.Errorf("%s: %v, want %v", id, got, w)
		}
	}
	for _, g := range grantsOf(facts, "shared_key") {
		if g.Condition != "" {
			t.Errorf("shared key is enabled: anyone with the key reads, without condition: %q", g.Condition)
		}
	}
	if len(grantsOf(facts, "shared_key")) != 1 {
		t.Fatal("shared key missing")
	}
}
