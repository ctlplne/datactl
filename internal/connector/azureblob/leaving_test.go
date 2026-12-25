package azureblob

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestLeavingNamesTheExactThingsPerMode(t *testing.T) {
	base := map[string]string{"account": "contosodata", "subscription_id": "sub-1", "resource_group": "rg-data", "client_id": "app-client-1", "tenant_id": "t"}
	cases := map[string][]string{
		ModeAccountKey:   {"az storage account keys renew --account-name contosodata --resource-group rg-data --key primary"},
		ModeSAS:          {"az storage container policy delete", "az storage account revoke-delegation-keys --name contosodata"},
		ModeSPSecret:     {"az role assignment delete --assignee app-client-1", "az ad app credential delete --id app-client-1", "/subscriptions/sub-1/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/contosodata"},
		ModeSPCertficate: {"az ad app credential delete --id app-client-1"},
		ModeWorkloadID:   {"az ad app federated-credential delete --id app-client-1"},
		ModeManagedID:    {"az role assignment delete --assignee app-client-1", "az identity delete"},
	}
	for mode, want := range cases {
		set := map[string]string{"credential_mode": mode}
		for k, v := range base {
			set[k] = v
		}
		steps := New().(connector.Leaver).Leaving(connector.Config{Settings: set}, "service principal app-client-1 (object 0000-aaaa)")
		if len(steps) == 0 {
			t.Fatalf("%s: no steps", mode)
		}
		var all strings.Builder
		for _, s := range steps {
			if s.Title == "" || s.Where == "" {
				t.Errorf("%s: step without title or place: %+v", mode, s)
			}
			all.WriteString(s.Script + "\n" + s.Note + "\n")
		}
		for _, w := range want {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: no step with %q in\n%s", mode, w, all.String())
			}
		}
	}
	// Without settings the steps still say what to look for and never invent a name.
	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"credential_mode": ModeManagedID, "endpoint": "https://files.example.test"}}, "managed identity x (object 1234-bbbb)")
	if len(steps) == 0 || !strings.Contains(steps[0].Script, "1234-bbbb") || !strings.Contains(steps[0].Script, "<subscription id>") {
		t.Fatalf("%+v", steps)
	}
	if got := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"credential_mode": "magic"}}, ""); len(got) != 0 {
		t.Fatalf("an unknown mode must not invent steps: %+v", got)
	}
}

func TestLeavingNeverReachesTheNetworkOrASecret(t *testing.T) {
	cfg := connector.Config{Settings: map[string]string{"account": "contosodata", "credential_mode": ModeAccountKey},
		Secrets: func(_ context.Context, k string) (string, error) { t.Fatalf("secret %s was read", k); return "", nil }}
	if len(New().(connector.Leaver).Leaving(cfg, "")) == 0 {
		t.Fatal("no steps")
	}
}
