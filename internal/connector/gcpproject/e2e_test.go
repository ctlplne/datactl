package gcpproject

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/cloud"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore/cloudtest"
	"github.com/ctlplne/datactl/internal/connector/gcs"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() {
	connector.Register(New())
	gcs.Register()
	postgres.Register()
}

func TestFromAProjectToCoverageProposalsChangesAndAccess(t *testing.T) {
	f := world(t)
	// The subject token is a file of the host, from a folder that its operator
	// set aside for such files.
	dir := t.TempDir()
	file := dir + "/subject"
	if err := os.WriteFile(file, []byte(subject), 0o600); err != nil {
		t.Fatal(err)
	}
	p := cloudtest.Start(t, dir)
	src := p.Source(t, Kind, "Google production", map[string]string{"project_id": "shop-prod", "credential_mode": "workload_identity_federation",
		"audience": "//iam.googleapis.com/projects/1234567/locations/global/workloadIdentityPools/p/providers/q", "subject_token_file": file, "vertex_regions": "europe-west4"}, map[string]string{})
	p.Activate(t, src.ID)
	p.Source(t, "gcs", "Private bucket", map[string]string{"buckets": "shop-private", "credential_mode": "service_account_key"}, map[string]string{"service_account_key": "{}"})
	// Valkey is turned off in this project and nothing of it was ever seen.
	const valkey = "memorystore.googleapis.com/v1/projects/shop-prod/locations/-/instances"
	f.mu.Lock()
	f.deny[valkey] = "SERVICE_DISABLED"
	f.mu.Unlock()
	if sc := p.Scan(t, src.ID); sc.Status != "succeeded" || counts(t, sc).AccessOff != 1 || counts(t, sc).AccessGaps != 0 {
		t.Fatalf("first scan: %+v", sc)
	}
	var gaps api.Page[access.GapInfo]
	p.Admin.Must("GET", "/api/v1/sources/"+src.ID+"/access-gaps", nil, &gaps)
	if len(gaps.Items) != 1 || gaps.Items[0].State != "off" {
		t.Errorf("gaps: %+v", gaps.Items)
	}
	var sum cloud.Summary
	p.Admin.Must("GET", "/api/v1/cloud/summary", nil, &sum)
	if len(sum.TurnedOff) != 1 || len(sum.BlindSpots) != 0 || !strings.Contains(sum.OffNote, "cannot be seen") {
		t.Errorf("summary: %+v %+v %q", sum.TurnedOff, sum.BlindSpots, sum.OffNote)
	}
	if got := p.Store(t, bkt+"shop-private"); got.Coverage != cloud.Partly || got.CoveredBy[0].Name != "Private bucket" {
		t.Errorf("the bucket that a draft source reads: %+v", got.CoveredBy)
	}
	if got := p.Store(t, sql+"orders"); got.Coverage != cloud.NotCovered || got.Proposal == nil || got.Proposal.Kind != "postgres" || got.Proposal.Settings["hosts"] != "203.0.113.9" {
		t.Errorf("proposal: %+v", got.Proposal)
	}
	const ops, ana = "group ops@example.com", "ana@example.com"
	if got := p.Access(t, bkt+"shop-private", "read"); !strings.Contains(got, ops) || !strings.Contains(got, ana) {
		t.Errorf("who can read the bucket: %s", got)
	}

	// The second look: the bucket no longer names ana, and Cloud SQL cannot be
	// listed.
	f.mu.Lock()
	f.docs[gcsB+"/shop-private/iam"] = policy()
	// Cloud SQL, where instances were seen, is turned off as well.
	f.deny["sqladmin.googleapis.com/v1/projects/shop-prod/instances"] = "SERVICE_DISABLED"
	f.mu.Unlock()
	if sc := p.Scan(t, src.ID); sc.Status != "partial" || counts(t, sc).AccessOff != 1 || counts(t, sc).AccessGaps != 1 {
		t.Fatalf("second scan: %+v", sc)
	}
	p.Admin.Must("GET", "/api/v1/sources/"+src.ID+"/access-gaps", nil, &gaps)
	states := map[string]string{}
	for _, g := range gaps.Items {
		states[g.Name[strings.LastIndexByte(g.Name, '/')+1:]] = g.State
	}
	if states["cloudsql"] != "unread" || states["valkey"] != "off" || len(states) != 2 {
		t.Errorf("gaps: %v", states)
	}
	p.Admin.Must("GET", "/api/v1/cloud/summary", nil, &sum)
	if len(sum.TurnedOff) != 1 || len(sum.BlindSpots) != 1 || sum.BlindSpots[0].State != "off" {
		t.Errorf("summary: off %+v, blind %+v", sum.TurnedOff, sum.BlindSpots)
	}
	if got := p.Access(t, bkt+"shop-private", "read"); strings.Contains(got, ana) || strings.Contains(got, "unconfirmed_since") {
		t.Errorf("a permission that was removed is still shown: %s", got)
	}
	if got := p.Access(t, sql+"orders", "write"); !strings.Contains(got, "app@shop-prod") || !strings.Contains(got, "unconfirmed_since") {
		t.Errorf("what was known about the instances that could not be listed: %s", got)
	}
	var changes cloud.Changes
	p.Admin.Must("GET", "/api/v1/cloud/changes", nil, &changes)
	if len(changes.Vanished) != 0 || slices.ContainsFunc(changes.New, func(s cloud.Store) bool { return true }) {
		t.Errorf("changes: %+v", changes)
	}
	if strings.Contains(p.Log.String(), subject) || strings.Contains(p.Log.String(), marker) {
		t.Error("the log holds a value that it must not")
	}
}

func counts(t *testing.T, sc sources.Scan) scan.Counts {
	t.Helper()
	var c scan.Counts
	if err := json.Unmarshal(sc.Counts, &c); err != nil {
		t.Fatal(err)
	}
	return c
}
