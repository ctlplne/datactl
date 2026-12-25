package azuresubscription

import (
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/cloud"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/azureblob"
	"github.com/ctlplne/datactl/internal/connector/cloudstore/cloudtest"
	"github.com/ctlplne/datactl/internal/connector/postgres"
)

func init() {
	connector.Register(New())
	azureblob.Register()
	postgres.Register()
}

func TestFromASubscriptionToCoverageProposalsChangesAndAccess(t *testing.T) {
	f := world(t)
	p := cloudtest.Start(t)
	src := p.Source(t, Kind, "Azure production", map[string]string{"subscription_id": sub1, "tenant_id": tenantID, "client_id": clientID, "credential_mode": ModeSecret},
		map[string]string{"client_secret": clientSecret})
	p.Activate(t, src.ID)
	p.Source(t, "azureblob", "Lake", map[string]string{"account": "shoplake", "credential_mode": "account_key"}, map[string]string{"account_key": "a2V5"})
	if sc := p.Scan(t, src.ID); sc.Status != "succeeded" {
		t.Fatalf("first scan: %+v", sc)
	}
	if got := p.Store(t, lake); got.Coverage != cloud.Partly || got.CoveredBy[0].Name != "Lake" {
		t.Errorf("the storage account that a draft source reads: %+v", got)
	}
	if got := p.Store(t, pg); got.Coverage != cloud.NotCovered || got.Proposal == nil || got.Proposal.Kind != "postgres" ||
		got.Proposal.Settings["hosts"] != "orders.postgres.database.azure.com" {
		t.Errorf("proposal: %+v", got.Proposal)
	}
	// The group is owner above the subscription: of the servers too.
	if got := p.Access(t, pg, "admin"); !strings.Contains(got, team) {
		t.Errorf("who can change the server: %s", got)
	}
	if !strings.Contains(p.Access(t, lake, "read"), ana) {
		t.Errorf("who can read the lake: %s", p.Access(t, lake, "read"))
	}

	// The second look: ana's role is taken away, and the SQL servers cannot be
	// listed.
	list := provider(sub1, "Microsoft.Authorization/roleAssignments")
	f.mu.Lock()
	f.lists[list] = slices.DeleteFunc(f.lists[list], func(v any) bool {
		return v.(map[string]any)["properties"].(map[string]any)["principalId"] == ana
	})
	f.deny["/providers/microsoft.sql/servers"] = true
	f.mu.Unlock()
	if sc := p.Scan(t, src.ID); sc.Status != "partial" {
		t.Fatalf("second scan: %+v", sc)
	}
	if got := p.Access(t, lake, "read"); strings.Contains(got, ana) || strings.Contains(got, "unconfirmed_since") {
		t.Errorf("a role that was removed is still shown: %s", got)
	}
	if got := p.Access(t, sqlsrv, "admin"); !strings.Contains(got, team) || !strings.Contains(got, "unconfirmed_since") {
		t.Errorf("what was known about the servers that could not be listed: %s", got)
	}
	var changes cloud.Changes
	p.Admin.Must("GET", "/api/v1/cloud/changes", nil, &changes)
	if len(changes.Vanished) != 0 {
		t.Errorf("a list that was refused looks like stores that are gone: %+v", changes.Vanished)
	}
	if strings.Contains(p.Log.String(), clientSecret) || strings.Contains(p.Log.String(), marker) {
		t.Error("the log holds a value that it must not")
	}
}
