package awsaccount

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/cloud"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/mysql"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() {
	connector.Register(New())
	connector.Register(s3.New())
	postgres.Register()
	mysql.Register()
}

type product struct {
	*apitest.Env
	admin *apitest.Client
}

func startProduct(t *testing.T) *product {
	t.Helper()
	p := &product{}
	var runner *jobs.Runner
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		eng := classify.NewEngine(classify.Options{})
		x := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: quiet, Parse: parse.Parse, Limits: parse.DefaultLimits(), Worker: "test", AfterScan: cloud.AfterScan,
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		runner = jobs.NewRunner(e.DB, quiet, jobs.Options{Owner: "test", Queues: []string{"scan"}, Poll: 20 * time.Millisecond})
		runner.Handle(scan.JobKind, x.Handle)
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: x}, &cloud.Service{DB: e.DB},
			&access.Service{DB: e.DB, Changed: func(context.Context, db.Tx, ids.UUID, ids.UUID) error { return nil }}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runner.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	p.admin = p.Admin(t)
	return p
}

func (p *product) source(t *testing.T, kind, name string, settings, secrets map[string]string) sources.Source {
	t.Helper()
	var src sources.Source
	p.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": kind, "name": name, "description": "", "site_id": "", "environment": "production",
		"settings": settings, "secrets": secrets, "scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	return src
}

func (p *product) scan(t *testing.T, source string) sources.Scan {
	t.Helper()
	var sc sources.Scan
	p.admin.Must("POST", "/api/v1/sources/"+source+"/scans", map[string]any{"kind": "full"}, &sc)
	deadline := time.Now().Add(2 * time.Minute)
	for sc.FinishedAt == nil {
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", sc)
		}
		time.Sleep(30 * time.Millisecond)
		p.admin.Must("GET", "/api/v1/scans/"+sc.ID, nil, &sc)
	}
	return sc
}

func (p *product) stores(t *testing.T, query string) []cloud.Store {
	t.Helper()
	var page api.Page[cloud.Store]
	p.admin.Must("GET", "/api/v1/cloud/stores?limit=500&"+query, nil, &page)
	return page.Items
}

func byProvider(t *testing.T, list []cloud.Store, id string) cloud.Store {
	t.Helper()
	i := slices.IndexFunc(list, func(s cloud.Store) bool { return s.ProviderID == id })
	if i < 0 {
		t.Fatalf("no store %s in the list", id)
	}
	return list[i]
}

func TestFromAnAccountToCoverageProposalsChangesAndAccess(t *testing.T) {
	f := world(t)
	identitiesPage(f)
	f.mu.Lock()
	f.keys[testKeyID] = acct
	f.mu.Unlock()
	p := startProduct(t)
	src := p.source(t, Kind, "AWS production", map[string]string{"credential_mode": "static", "access_key_id": testKeyID, "regions": eu, "home_region": eu},
		map[string]string{"secret_access_key": testSecret})
	var chk sources.CheckResult
	p.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &chk)
	if !chk.OK {
		t.Fatalf("check: %+v", chk.Report)
	}
	p.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, &src)
	// Sources that read some of what the account holds.
	private := p.source(t, "s3", "Private bucket", map[string]string{"flavor": "aws", "region": eu, "buckets": "private-data", "credential_mode": "static", "access_key_id": testKeyID},
		map[string]string{"secret_access_key": testSecret})
	p.source(t, "postgres", "Orders database", map[string]string{"hosts": "warehouse.abc.eu-west-1.redshift.amazonaws.com", "port": "5439", "database": "dev", "user": "reader"},
		map[string]string{"password": "not-a-real-one"})
	if sc := p.scan(t, src.ID); sc.Status != "succeeded" {
		t.Fatalf("first scan: %+v", sc)
	}

	list := p.stores(t, "")
	if len(list) != 34 {
		t.Fatalf("%d stores", len(list))
	}
	if list[0].Priority < list[len(list)-1].Priority || !slices.ContainsFunc(list[0].Matters, func(r cloud.Reason) bool { return r.Code == "public" }) {
		t.Errorf("the most urgent store is not first: %+v", list[0])
	}
	covered := byProvider(t, list, "arn:aws:s3:::private-data")
	if covered.Coverage != cloud.Partly || len(covered.CoveredBy) != 1 || covered.CoveredBy[0].Name != "Private bucket" || covered.Proposal != nil {
		t.Errorf("a bucket that a draft source names: %+v", covered)
	}
	warehouse := byProvider(t, list, arn("redshift", "cluster:warehouse"))
	if warehouse.Coverage != cloud.Partly || !strings.Contains(strings.Join(warehouse.CoveredBy[0].Limits, ";"), "database dev") {
		t.Errorf("a server that a source reads one database of: %+v", warehouse)
	}
	open := byProvider(t, list, "arn:aws:s3:::public-site")
	if open.Coverage != cloud.NotCovered || open.Proposal == nil || open.Proposal.Kind != "s3" || open.Proposal.Settings["buckets"] != "public-site" || open.Proposal.Settings["region"] != eu {
		t.Errorf("proposal for a bucket: %+v", open)
	}
	mysql := byProvider(t, list, arn("rds", "db:shop-db"))
	if mysql.Proposal == nil || mysql.Proposal.Kind != "mysql" || mysql.Proposal.Settings["hosts"] != "shop-db.abc.eu-west-1.rds.amazonaws.com" || mysql.Proposal.Settings["port"] != "3306" {
		t.Errorf("proposal for a database: %+v", mysql.Proposal)
	}
	if d := byProvider(t, list, arn("dynamodb", "table/customers")); d.Proposal != nil || d.NoProposal == "" {
		t.Errorf("a kind without a connector: %+v", d)
	}
	// Every proposal can be sent back as a source once a person adds what is
	// still needed.
	for _, s := range list {
		if s.Proposal == nil || s.Proposal.Kind != "s3" {
			continue
		}
		settings := map[string]string{"credential_mode": "static", "access_key_id": testKeyID}
		for k, v := range s.Proposal.Settings {
			settings[k] = v
		}
		p.source(t, s.Proposal.Kind, s.Proposal.Name, settings, map[string]string{"secret_access_key": testSecret})
	}
	if got := byProvider(t, p.stores(t, ""), "arn:aws:s3:::public-site"); got.Coverage != cloud.Partly {
		t.Errorf("after the proposal was created as a draft: %s", got.Coverage)
	}
	for _, s := range p.stores(t, "fact=unencrypted&coverage=not_covered") {
		if s.Attributes["encrypted"] != "no" || s.Coverage != cloud.NotCovered {
			t.Errorf("filter: %s %s", s.ProviderID, s.Coverage)
		}
	}
	// Pages do not overlap and miss nothing.
	var seen []string
	for after := ""; ; {
		var page api.Page[cloud.Store]
		p.admin.Must("GET", "/api/v1/cloud/stores?limit=7&after="+url.QueryEscape(after), nil, &page)
		for _, s := range page.Items {
			seen = append(seen, s.ID)
		}
		if after = page.Next; after == "" {
			break
		}
	}
	slices.Sort(seen)
	if len(slices.Compact(seen)) != 34 {
		t.Errorf("paging returned %d stores", len(seen))
	}

	// The access that was collected answers through the access API.
	secret := byProvider(t, list, arn("secretsmanager", "secret:db-password-AbCdEf"))
	var answers json.RawMessage
	p.admin.Must("GET", "/api/v1/objects/"+secret.ID+"/access?action=read", nil, &answers)
	if !strings.Contains(string(answers), `"name":"ana"`) || strings.Contains(string(answers), `"name":"bo"`) {
		t.Errorf("who can read the secret: %s", answers)
	}

	var changes cloud.Changes
	p.admin.Must("GET", "/api/v1/cloud/changes", nil, &changes)
	if changes.Since != nil || len(changes.New) != 0 {
		t.Errorf("after one look there is nothing to compare with: %+v", changes)
	}

	// The second look: a queue is gone, one is new, a table became public, and
	// a region refuses its databases.
	queue := "https://sqs.eu-west-1.amazonaws.com/" + acct + "/fresh"
	f.ops["sqs:ListQueues"] = jsonList("QueueUrls", "NextToken", "NextToken", []any{queue})
	f.ops["sqs:GetQueueAttributes"] = func(call) reply { return js(map[string]any{"Attributes": map[string]string{}}) }
	f.ops["dynamodb:GetResourcePolicy"] = func(c call) reply {
		return js(map[string]any{"Policy": publicPolicy("*", "dynamodb:GetItem")})
	}
	f.ops["secretsmanager:ListSecrets"] = func(call) reply { return reply{status: 500, code: "InternalServiceError"} }
	// The policy that let the group read secrets is taken away.
	f.ops["iam:GetAccountAuthorizationDetails"] = func(c call) reply {
		if c.form.Get("Marker") == "" {
			return queryOK("GetAccountAuthorizationDetails", x("UserDetailList", x("member", text("UserName", "ana"), text("Arn", userARN("ana"))))+text("IsTruncated", "true")+text("Marker", "m1"))
		}
		trust := doc(`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`)
		return queryOK("GetAccountAuthorizationDetails", x("RoleDetailList", x("member", text("RoleName", "etl"), text("Arn", roleARN("etl")),
			text("AssumeRolePolicyDocument", enc(trust)),
			inline("RolePolicyList", "p", doc(allow(`["rds-db:connect"]`, `"*"`)))))+text("IsTruncated", "false"))
	}
	f.mu.Lock()
	f.deny["*/*/rds:DescribeDBInstances"] = true
	f.mu.Unlock()
	if sc := p.scan(t, src.ID); sc.Status != "partial" {
		t.Fatalf("second scan: %+v", sc)
	}
	p.admin.Must("GET", "/api/v1/cloud/changes", nil, &changes)
	names := func(list []cloud.Store) []string {
		var out []string
		for _, s := range list {
			out = append(out, s.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(changes.New); !slices.Equal(got, []string{"fresh"}) {
		t.Errorf("new: %v", got)
	}
	// The stores of the refused list are not gone; only the queue is.
	if got := names(changes.Vanished); !slices.Equal(got, []string{"jobs"}) {
		t.Errorf("vanished: %v", got)
	}
	if got := names(changes.NewlyPublic); !slices.Equal(got, []string{"customers", "sessions"}) {
		t.Errorf("newly public: %v", got)
	}
	var sum cloud.Summary
	p.admin.Must("GET", "/api/v1/cloud/summary", nil, &sum)
	i := slices.IndexFunc(sum.BlindSpots, func(b cloud.BlindSpot) bool { return b.Part == acct+"/"+eu+"/rds" })
	if i < 0 || sum.BlindSpots[i].State != "denied" || sum.Coverage[cloud.NotCovered] == 0 || sum.Matters["public"] == 0 {
		t.Errorf("summary: %+v", sum)
	}
	byProvider(t, p.stores(t, ""), arn("rds", "db:shop-db")) // still there

	// The second look could not list the databases and the secrets.
	// Permissions that were taken away elsewhere have ended all the same: bo
	// is gone, and with bo the policy on every table. What is on the databases
	// and secrets that could not be listed stays, and says since when.
	table := byProvider(t, p.stores(t, ""), arn("dynamodb", "table/sessions"))
	p.admin.Must("GET", "/api/v1/objects/"+table.ID+"/access?action=write", nil, &answers)
	if strings.Contains(string(answers), `"name":"bo"`) || strings.Contains(string(answers), "unconfirmed_since") {
		t.Errorf("a permission that was removed is still shown: %s", answers)
	}
	database := byProvider(t, p.stores(t, ""), arn("rds", "db:shop-db"))
	p.admin.Must("GET", "/api/v1/objects/"+database.ID+"/access?action=write", nil, &answers)
	if !strings.Contains(string(answers), `"name":"lambda.amazonaws.com"`) || !strings.Contains(string(answers), "unconfirmed_since") {
		t.Errorf("what was known about the databases that could not be listed: %s", answers)
	}
	p.admin.Must("GET", "/api/v1/objects/"+secret.ID+"/access?action=read", nil, &answers)
	if !strings.Contains(string(answers), `"name":"ana"`) || !strings.Contains(string(answers), "unconfirmed_since") {
		t.Errorf("what was known about the secrets that could not be listed: %s", answers)
	}

	// Somebody who may see the cloud account only learns that a store is read,
	// but not by which source.
	limited := p.admin.Join("limited@example.com", apitest.RoleOn("data_engineer", src.ID))
	var page api.Page[cloud.Store]
	limited.Must("GET", "/api/v1/cloud/stores?limit=500", nil, &page)
	hidden := byProvider(t, page.Items, "arn:aws:s3:::private-data")
	if hidden.Coverage == cloud.NotCovered || len(hidden.CoveredBy) == 0 || !hidden.CoveredBy[0].Hidden || hidden.CoveredBy[0].Name != "" || hidden.CoveredBy[0].SourceID != "" {
		t.Errorf("a source that the person may not see: %+v", hidden.CoveredBy)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "Private bucket") || strings.Contains(string(raw), "Orders database") {
		t.Errorf("the name of a source that the person may not see is in the answer")
	}
	// Somebody who may see only another source sees no store of the account.
	elsewhere := p.admin.Join("elsewhere@example.com", apitest.RoleOn("data_engineer", private.ID))
	var none api.Page[cloud.Store]
	elsewhere.Must("GET", "/api/v1/cloud/stores", nil, &none)
	if len(none.Items) != 0 {
		t.Errorf("%d stores of a source that the person may not see", len(none.Items))
	}
	if status, _ := elsewhere.Do("GET", "/api/v1/cloud/summary?source="+src.ID, nil, nil); status != 404 {
		t.Errorf("summary of a source that the person may not see: %d", status)
	}
	stranger := p.admin.Join("stranger@example.com")
	if status, _ := stranger.Do("GET", "/api/v1/cloud/stores", nil, nil); status != 403 {
		t.Errorf("somebody without a role: %d", status)
	}

	// Another organisation sees nothing of it.
	other := p.NewTenant(t, "other-organisation")
	err := p.DB.ReadTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM objects) + (SELECT count(*) FROM cloud_exposure)").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("another tenant sees %d rows", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secretValue := range []string{testSecret, fsxPassword, leakMarker, secretDescription} {
		if strings.Contains(p.Log.String(), secretValue) {
			t.Errorf("the log holds a value that it must not")
		}
	}
}
