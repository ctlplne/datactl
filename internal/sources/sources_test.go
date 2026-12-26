package sources_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/connector/files"
	"github.com/ctlplne/datactl/internal/connector/ldap"
	"github.com/ctlplne/datactl/internal/connector/mongodb"
	"github.com/ctlplne/datactl/internal/connector/mysql"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/connector/redis"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/sources"
)

var store = connectortest.New("shelf")

func init() {
	connector.Register(store)
	connector.Register(files.New())
	connector.Register(s3.New())
}

type marker struct{}

func (marker) Info() classify.DetectorInfo {
	return classify.DetectorInfo{ID: "m", Classes: []string{"payment.pan"}, Version: "1", MaxSpan: 8}
}

var cardRE = regexp.MustCompile(`CARD-\d{3}`)

func (marker) Find(in *classify.Input, emit func(classify.Match)) {
	for _, loc := range cardRE.FindAllStringIndex(in.Text, -1) {
		emit(classify.Match{Class: "payment.pan", Start: loc[0], End: loc[1], Confidence: 0.95})
	}
}

type world struct {
	*apitest.Env
	svc    *sources.Service
	runner *jobs.Runner
}

func start(t *testing.T) *world {
	t.Helper()
	w := &world{}
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		eng := classify.NewEngine(classify.Options{Detectors: []classify.Detector{marker{}}})
		x := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: quiet, Parse: parse.Parse, Limits: parse.DefaultLimits(), Worker: "test",
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		w.svc = &sources.Service{DB: e.DB, Keys: e.Keys, Exec: x}
		w.runner = jobs.NewRunner(e.DB, quiet, jobs.Options{Owner: "test", Queues: []string{"scan"}, Poll: 20 * time.Millisecond})
		w.runner.Handle(scan.JobKind, x.Handle)
		return []api.Extension{w.svc}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.runner.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	store.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Files = map[string]string{"pay.txt": "CARD-123", "plain.txt": "nothing"}
	})
	return w
}

func waitScan(t *testing.T, c *apitest.Client, id string) sources.Scan {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var s sources.Scan
		c.Must("GET", "/api/v1/scans/"+id, nil, &s)
		if s.FinishedAt != nil {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", s)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func TestSourceFromDraftToFindings(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	input := map[string]any{"kind": "shelf", "name": "Shelf", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x"}, "secrets": map[string]string{"password": "hunter-two-22"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}
	var src sources.Source
	admin.Must("POST", "/api/v1/sources", input, &src)
	if src.Status != "draft" || len(src.Secrets) != 1 || src.Secrets[0].Storage != "sealed" {
		t.Fatalf("created: %+v", src)
	}
	if status, code := admin.Do("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "go"}, nil); status != http.StatusConflict || code != "conflict" {
		t.Fatalf("activation without a check: %d %s", status, code)
	}
	var chk sources.CheckResult
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &chk)
	if !chk.OK || chk.Report.ReadProof == "" || len(chk.Permissions) == 0 || len(chk.DataFlow.Never) == 0 {
		t.Fatalf("check: %+v", chk)
	}
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, &src)
	var sc sources.Scan
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, &sc)
	if status, code := admin.Do("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil); status != http.StatusConflict || code != "scan_running" {
		t.Logf("second scan while the first runs: %d %s (the first may already have finished)", status, code)
	}
	done := waitScan(t, admin, sc.ID)
	if done.Status != "succeeded" {
		t.Fatalf("scan: %+v", done)
	}
	admin.Must("GET", "/api/v1/sources/"+src.ID, nil, &src)
	if src.Counts.Tiers["restricted"] != 1 || src.Counts.Content["complete"] != 2 || src.Counts.Unstewarded != 1 {
		t.Fatalf("counts: %+v", src.Counts)
	}
	// Neither the API nor the log ever shows the password.
	raw, _ := json.Marshal(src)
	if strings.Contains(string(raw), "hunter-two") || strings.Contains(w.Log.String(), "hunter-two") {
		t.Fatal("a credential leaked")
	}
	if status, code := admin.Do("PUT", "/api/v1/sources/"+src.ID, input, nil); status != http.StatusConflict || code != "version_conflict" {
		t.Fatalf("an update with an old version: %d %s", status, code)
	}
	input["version"] = src.Version
	input["secrets"] = map[string]string{}
	admin.Must("PUT", "/api/v1/sources/"+src.ID, input, &src)
	if len(src.Secrets) != 1 || src.CheckOK != nil && !*src.CheckOK {
		t.Fatalf("an update without secrets must keep them: %+v", src)
	}
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "retired", "reason": "moved"}, &src)
	if len(src.Secrets) != 0 {
		t.Fatal("retiring must delete credentials")
	}
}

func TestScopedEngineersSeeOnlyTheirSources(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	mk := func(name string) string {
		var s sources.Source
		admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "shelf", "name": name, "description": "", "site_id": "", "environment": "test", "settings": map[string]string{},
			"secrets": map[string]string{}, "scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &s)
		return s.ID
	}
	mine, other := mk("Mine"), mk("Other")
	eng := admin.Join("engineer@halden.example", authn.RoleGrant{Role: "data_engineer", ScopeType: "source", ScopeID: mine})
	var page api.Page[sources.Source]
	eng.Must("GET", "/api/v1/sources", nil, &page)
	if len(page.Items) != 1 || page.Items[0].ID != mine {
		t.Fatalf("scoped list: %+v", page.Items)
	}
	if status, code := eng.Do("GET", "/api/v1/sources/"+other, nil, nil); status != http.StatusNotFound || code != "not_found" {
		t.Fatalf("another source must look absent: %d %s", status, code)
	}
	if status, _ := eng.Do("POST", "/api/v1/sources/"+other+"/check", map[string]any{}, nil); status != http.StatusNotFound {
		t.Fatalf("checking another source: %d", status)
	}
	if status, _ := eng.Do("POST", "/api/v1/sources", map[string]any{"kind": "shelf", "name": "New", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{},
		"secrets": map[string]string{}, "scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, nil); status != http.StatusBadRequest {
		t.Fatalf("a source-scoped engineer created a source outside the scope: %d", status)
	}
}

func TestInvalidConfigurationsAreExplained(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	base := func() map[string]any {
		return map[string]any{"kind": "shelf", "name": "X", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{}, "secrets": map[string]string{},
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0}
	}
	cases := map[string]func(m map[string]any){
		"unknown kind":          func(m map[string]any) { m["kind"] = "nothing" },
		"unknown setting":       func(m map[string]any) { m["settings"] = map[string]string{"nope": "1"} },
		"secret among settings": func(m map[string]any) { m["settings"] = map[string]string{"password": "x"} },
		"bad reference":         func(m map[string]any) { m["secrets"] = map[string]string{"password": "file:relative"} },
		"unknown quiet timezone": func(m map[string]any) {
			m["quiet_hours"] = []any{map[string]any{"days": []int{1}, "start": "22:00", "end": "06:00", "time_zone": "Mars/Base"}}
		},
	}
	for name, change := range cases {
		m := base()
		change(m)
		if status, code := admin.Do("POST", "/api/v1/sources", m, nil); status != http.StatusBadRequest || code != "invalid_request" {
			t.Errorf("%s: %d %s", name, status, code)
		}
	}
}

func TestQuietHours(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	night := []sources.QuietWindow{{Days: []int{5}, Start: "22:00", End: "06:00", TimeZone: "Europe/Berlin"}}
	at := func(day, hour int) time.Time { return time.Date(2026, 3, day, hour, 30, 0, 0, berlin) }
	// 6 March 2026 is a Friday; the window runs into Saturday morning.
	cases := map[time.Time]bool{at(6, 21): false, at(6, 23): true, at(7, 5): true, at(7, 7): false, at(7, 23): false}
	for tm, want := range cases {
		if got := sources.Quiet(night, tm); got != want {
			t.Errorf("%s: quiet=%v", tm, got)
		}
	}
	// The spring change to summer time skips 02:00 to 03:00 on 29 March 2026.
	sat := []sources.QuietWindow{{Days: []int{6}, Start: "23:00", End: "04:00", TimeZone: "Europe/Berlin"}}
	if !sources.Quiet(sat, time.Date(2026, 3, 29, 3, 30, 0, 0, berlin)) {
		t.Error("the window must cover the hour after the time change")
	}
}

func TestSchedulerQueuesDueSourcesOnce(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	var s sources.Source
	admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "shelf", "name": "Daily", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{}, "secrets": map[string]string{},
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "daily", "quiet_hours": []any{}, "version": 0}, &s)
	admin.Must("POST", "/api/v1/sources/"+s.ID+"/check", map[string]any{}, nil)
	admin.Must("POST", "/api/v1/sources/"+s.ID+"/status", map[string]any{"status": "active", "reason": "go"}, nil)
	var me api.SessionBody
	admin.Must("GET", "/api/v1/session", nil, &me)
	tenant, err := ids.Parse("ten", me.Tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := w.svc.Schedule(context.Background(), tenant, log)
	if err != nil || n != 1 {
		t.Fatalf("first pass queued %d: %v", n, err)
	}
	var page api.Page[sources.Scan]
	deadline := time.Now().Add(20 * time.Second)
	for {
		admin.Must("GET", "/api/v1/sources/"+s.ID+"/scans", nil, &page)
		if len(page.Items) == 1 && page.Items[0].FinishedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the scheduled scan did not finish")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if n, err := w.svc.Schedule(context.Background(), tenant, log); err != nil || n != 0 {
		t.Fatalf("a source scanned today was queued again: %d %v", n, err)
	}
	if page.Items[0].Trigger != "schedule" {
		t.Fatalf("trigger %q", page.Items[0].Trigger)
	}
}

// TestTheSchedulerGoesByTheFeedOfChanges: a source that tells what changed is
// listed completely once a week and whenever its feed is no basis any more.
func TestTheSchedulerGoesByTheFeedOfChanges(t *testing.T) {
	w := start(t)
	store.Set(func(m *connectortest.Memory) { m.Feed = true })
	admin := w.Admin(t)
	input := func(scope map[string]any, version int) map[string]any {
		return map[string]any{"kind": "shelf", "name": "Drive", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{}, "secrets": map[string]string{},
			"scope": scope, "budget": map[string]any{}, "read_mode": "full", "schedule": "daily", "quiet_hours": []any{}, "version": version}
	}
	var s sources.Source
	admin.Must("POST", "/api/v1/sources", input(map[string]any{}, 0), &s)
	path := "/api/v1/sources/" + s.ID
	admin.Must("POST", path+"/check", map[string]any{}, nil)
	admin.Must("POST", path+"/status", map[string]any{"status": "active", "reason": "go"}, nil)
	var me api.SessionBody
	admin.Must("GET", "/api/v1/session", nil, &me)
	tenant, err := ids.Parse("ten", me.Tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// next moves the clock of the scheduler and returns the finished scan.
	next := func(ahead time.Duration) sources.Scan {
		t.Helper()
		w.svc.Now = func() time.Time { return time.Now().UTC().Add(ahead) }
		if n, err := w.svc.Schedule(context.Background(), tenant, log); err != nil || n != 1 {
			t.Fatalf("%s later %d scans were queued: %v", ahead, n, err)
		}
		var page api.Page[sources.Scan]
		admin.Must("GET", path+"/scans", nil, &page)
		return waitScan(t, admin, page.Items[0].ID)
	}
	const day = 24 * time.Hour
	if x := next(0); x.Kind != "full" || x.Status != "succeeded" {
		t.Fatalf("the first look: %+v", x)
	}
	admin.Must("GET", path, nil, &s)
	if s.ChangesAt == nil || s.DiscoveredAt == nil || !s.ChangesAt.Equal(*s.DiscoveredAt) {
		t.Fatalf("after a complete listing the feed is known until %v, the listing until %v", s.ChangesAt, s.DiscoveredAt)
	}
	listed := *s.DiscoveredAt
	store.Set(func(m *connectortest.Memory) { m.Put("late.txt", "CARD-777") })
	if x := next(day + time.Hour); x.Kind != "changes" || x.Status != "succeeded" || !strings.Contains(string(x.Counts), `"new":1`) {
		t.Fatalf("a day later: %+v %s", x, x.Counts)
	}
	admin.Must("GET", path, nil, &s)
	if !s.DiscoveredAt.Equal(listed) || !s.ChangesAt.After(listed) {
		t.Errorf("a scan of changes moved the listing to %v and the changes to %v", s.DiscoveredAt, s.ChangesAt)
	}
	if x := next(7*day + time.Hour); x.Kind != "full" {
		t.Errorf("a week later: %+v", x)
	}
	// A wider scope: the feed never mentioned what was left out before.
	admin.Must("PUT", path, input(map[string]any{"exclude": []string{"plain.txt"}}, s.Version), &s)
	if x := next(day + time.Hour); x.Kind != "full" {
		t.Errorf("after another scope: %+v", x)
	}
	admin.Must("PUT", path, input(map[string]any{"exclude": []string{"plain.txt"}}, s.Version), &s)
	if x := next(day + time.Hour); x.Kind != "changes" {
		t.Errorf("after an edit that changes nothing for the feed: %+v", x)
	}
	// A person may ask for it too.
	var x sources.Scan
	admin.Must("POST", path+"/scans", map[string]any{"kind": "changes"}, &x)
	if x = waitScan(t, admin, x.ID); x.Kind != "changes" || x.Status != "succeeded" || x.Trigger != "manual" {
		t.Errorf("asked by a person: %+v", x)
	}
}

// TestAStoredCredentialNeverGoesSomewhereElse is about a person who may change
// a source and wants its password: they point it at a server of their own.
func TestAStoredCredentialNeverGoesSomewhereElse(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	input := func(settings, secrets map[string]string, version int) map[string]any {
		return map[string]any{"kind": "shelf", "name": "Shelf", "description": "", "site_id": "", "environment": "production", "settings": settings, "secrets": secrets,
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": version}
	}
	home := map[string]string{"host": "db.halden.example", "tls_mode": "verify"}
	var src sources.Source
	admin.Must("POST", "/api/v1/sources", input(home, map[string]string{"password": "copper-22"}, 0), &src)
	engineer := admin.Join("eng@halden.example", apitest.Role("data_engineer"))
	path := "/api/v1/sources/" + src.ID
	for name, s := range map[string]map[string]string{
		"another server":          {"host": "collector.example", "tls_mode": "verify"},
		"no check of the server":  {"host": "db.halden.example", "tls_mode": "off"},
		"no server, no TLS mode":  {},
		"another server, no word": {"host": "collector.example"},
	} {
		// Without a server there is no new endpoint, but the TLS mode is gone.
		if status, code := engineer.Do("PUT", path, input(s, map[string]string{}, src.Version), nil); status != http.StatusConflict || code != "credential_required" {
			t.Errorf("%s: %d %s", name, status, code)
		}
	}
	var now sources.Source
	admin.Must("GET", path, nil, &now)
	if now.Settings["host"] != home["host"] || now.Version != src.Version {
		t.Fatalf("a refused change was stored: %+v", now)
	}
	// Anything that does not move the credential needs nothing.
	engineer.Must("PUT", path, input(map[string]string{"host": "db.halden.example", "tls_mode": "verify", "label": "new"}, map[string]string{}, now.Version), &now)
	var chk sources.CheckResult
	admin.Must("POST", path+"/check", map[string]any{}, &chk)
	if store.Password != "copper-22" {
		t.Errorf("the kept password is %q", store.Password)
	}
	// With the credential in hand the source can move, and it can be cleared.
	engineer.Must("PUT", path, input(map[string]string{"host": "db2.halden.example", "tls_mode": "verify"}, map[string]string{"password": "copper-23"}, now.Version), &now)
	admin.Must("POST", path+"/check", map[string]any{}, &chk)
	if store.Password != "copper-23" {
		t.Errorf("the new password is %q", store.Password)
	}
	engineer.Must("PUT", path, input(map[string]string{"host": "db3.halden.example", "tls_mode": "verify"}, map[string]string{"password": ""}, now.Version), &now)
	if len(now.Secrets) != 0 {
		t.Errorf("secrets after clearing: %+v", now.Secrets)
	}
}

// TestASiteThatTheServerReads puts a source into a site and moves it. Its scan
// used to wait for ever, because no runner took the jobs of a site.
func TestASiteThatTheServerReads(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	site := func(name, readBy string) (out sources.Site) {
		admin.Must("POST", "/api/v1/sites", map[string]any{"name": name, "region": "", "read_by": readBy}, &out)
		return out
	}
	office, plant, abroad := site("Office", "server"), site("Plant", "server"), site("Abroad", "workers")
	input := func(site string, secrets map[string]string, version int) map[string]any {
		return map[string]any{"kind": "shelf", "name": "Shelf", "description": "", "site_id": site, "environment": "production", "settings": map[string]string{"label": "x"}, "secrets": secrets,
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": version}
	}
	var src sources.Source
	admin.Must("POST", "/api/v1/sources", input(office.ID, map[string]string{"password": "copper-22"}, 0), &src)
	path := "/api/v1/sources/" + src.ID
	var chk sources.CheckResult
	admin.Must("POST", path+"/check", map[string]any{}, &chk)
	admin.Must("POST", path+"/status", map[string]any{"status": "active", "reason": "ready"}, &src)
	var sc sources.Scan
	admin.Must("POST", path+"/scans", map[string]any{"kind": "full"}, &sc)
	if done := waitScan(t, admin, sc.ID); done.Status != "succeeded" {
		t.Fatalf("the scan of a source at a site: %+v", done)
	}

	// The same server reads the other site, so the credential may stay.
	move := func(site string, secrets map[string]string) {
		t.Helper()
		var now sources.Source // a new one: an answer leaves out what is not known
		admin.Must("PUT", path, input(site, secrets, src.Version), &now)
		src = now
	}
	if move(plant.ID, map[string]string{}); src.SiteID != plant.ID || src.CheckOK == nil {
		t.Fatalf("moved to a site with the same reader: %+v", src)
	}
	// Other machines read the third site. They get no credential that was not
	// entered for them, and what an old check proved is not true there.
	if status, code := admin.Do("PUT", path, input(abroad.ID, map[string]string{}, src.Version), nil); status != http.StatusConflict || code != "credential_required" {
		t.Errorf("moved to other readers without the credential: %d %s", status, code)
	}
	if move(abroad.ID, map[string]string{"password": "copper-23"}); src.SiteID != abroad.ID || src.CheckOK != nil {
		t.Errorf("moved to other readers: %+v", src)
	}
	if status, _ := admin.Do("PUT", path, input("sit_01maqhwxpme4nr6rkah6m5aqys", map[string]string{"password": "copper-23"}, src.Version), nil); status < 400 {
		t.Error("moved to a site that does not exist")
	}
	// Whoever answers for one site cannot take a source to another one.
	engineer := admin.Join("eng@halden.example", authn.RoleGrant{Role: "data_engineer", ScopeType: "site", ScopeID: abroad.ID})
	if status, code := engineer.Do("PUT", path, input(office.ID, map[string]string{"password": "copper-24"}, src.Version), nil); status != http.StatusBadRequest {
		t.Errorf("moved out of one's own site: %d %s", status, code)
	}
	var sites struct{ Items []sources.Site }
	admin.Must("GET", "/api/v1/sites", nil, &sites)
	for _, x := range sites.Items {
		if x.ID == abroad.ID && (x.Sources != 1 || x.Workers != 0 || x.ReadBy != "workers") {
			t.Errorf("the list of sites: %+v", x)
		}
	}
	admin.Must("PUT", "/api/v1/sites/"+abroad.ID, map[string]any{"name": "Abroad again", "region": "se", "read_by": "server"}, &abroad)
	if abroad.Name != "Abroad again" || abroad.ReadBy != "server" {
		t.Errorf("changed: %+v", abroad)
	}
	if status, _ := engineer.Do("PUT", "/api/v1/sites/"+abroad.ID, map[string]any{"name": "Mine", "region": "", "read_by": "workers"}, nil); status != http.StatusForbidden {
		t.Errorf("somebody without the right changed who reads a site: %d", status)
	}
}

// TestSecretsOfTheHost is about references: only an administrator names one,
// and only from the directory that the operator of the host set aside.
func TestSecretsOfTheHost(t *testing.T) {
	w := start(t)
	dir := t.TempDir()
	for name, text := range map[string]string{"secrets/orders": "from the host\n", "root.key": "the key of everything"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.svc.Secrets = secretref.Place{Dirs: []string{filepath.Join(dir, "secrets")}}
	w.svc.Exec.Secrets = w.svc.Secrets
	admin := w.Admin(t)
	engineer := admin.Join("eng@halden.example", apitest.Role("data_engineer"))
	input := func(name, ref string) map[string]any {
		return map[string]any{"kind": "shelf", "name": name, "description": "", "site_id": "", "environment": "production", "settings": map[string]string{"host": "db.example"}, "secrets": map[string]string{"password": ref},
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}
	}
	good, key := "file:"+filepath.Join(dir, "secrets", "orders"), "file:"+filepath.Join(dir, "root.key")
	if status, code := engineer.Do("POST", "/api/v1/sources", input("A", good), nil); status != http.StatusForbidden || code != "forbidden" {
		t.Errorf("an engineer named a secret of the host: %d %s", status, code)
	}
	for _, ref := range []string{key, "file:" + filepath.Join(dir, "secrets") + "/../root.key", "env:PATH", "env:DATACTL_DATABASE_URL"} {
		var p struct{ Detail string }
		if status, code := admin.Do("POST", "/api/v1/sources", input("B", ref), &p); status != http.StatusBadRequest || code != "invalid_request" || !strings.Contains(p.Detail, "set aside") {
			t.Errorf("%s: %d %s %s", ref, status, code, p.Detail)
		}
	}
	var src sources.Source
	admin.Must("POST", "/api/v1/sources", input("C", good), &src)
	var chk sources.CheckResult
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &chk)
	if store.Password != "from the host" {
		t.Errorf("the password is %q", store.Password)
	}
	// A reference that was stored before the limit existed is not followed.
	conn, err := pgx.Connect(context.Background(), w.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), "UPDATE datactl.source_secrets SET reference = $1", key); err != nil {
		t.Fatal(err)
	}
	store.Password = ""
	admin.Do("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &chk)
	if store.Password != "" || chk.OK {
		t.Errorf("the root key went out as a password (%q)", store.Password)
	}
}

// TestWhatTheHostLends is about the other things of the host that settings can
// name: files, folders and the identity that the host has at its cloud. Two
// organisations and three people try.
func TestWhatTheHostLends(t *testing.T) {
	w := start(t)
	ctx := context.Background()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"secrets/token": "a token of the platform", "data/root.key": "CARD-111", "data/postgres/x": "CARD-222", "shares/a.txt": "CARD-333", "shares/guest/b.txt": "CARD-444"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	lend := func(p secretref.Place) {
		p.Dirs, p.Own = []string{at("secrets")}, []string{at("data"), at("secrets")}
		w.svc.Secrets, w.svc.Exec.Secrets = p, p
	}
	lend(secretref.Place{})
	admin := w.Admin(t)
	engineer := admin.Join("eng@halden.example", apitest.Role("data_engineer"))
	n := 0
	input := func(kind string, settings map[string]string, version int) map[string]any {
		n++
		return map[string]any{"kind": kind, "name": fmt.Sprintf("Source %d", n), "description": "", "site_id": "", "environment": "production", "settings": settings, "secrets": map[string]string{},
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": version}
	}
	try := func(c *apitest.Client, kind string, settings map[string]string) string {
		var p struct{ Detail string }
		status, code := c.Do("POST", "/api/v1/sources", input(kind, settings, 0), &p)
		if status == http.StatusCreated || status == http.StatusOK {
			return "ok"
		}
		return code + ": " + p.Detail
	}
	machine := map[string]string{"credential_mode": "instance_role", "region": "eu-central-1"}
	token := func(path string) map[string]string {
		return map[string]string{"credential_mode": "web_identity", "role_arn": "arn:aws:iam::123456789012:role/scan", "region": "eu-central-1", "web_identity_token_file": path, "sts_endpoint": "https://collector.example"}
	}
	folder := func(paths ...string) map[string]string { return map[string]string{"roots": strings.Join(paths, "\n")} }
	for _, c := range []struct {
		name     string
		who      *apitest.Client
		kind     string
		settings map[string]string
		want     string
	}{
		{"an engineer signs in as the server", engineer, "s3", machine, "forbidden: "},
		{"an engineer sends a token of the server out", engineer, "s3", token(at("secrets/token")), "forbidden: "},
		{"an administrator sends the root key out as a token", admin, "s3", token(at("data/root.key")), "invalid_request: "},
		{"an engineer sends the root key out as a token", engineer, "s3", token(at("data/root.key")), "invalid_request: "},
		{"an administrator names the token", admin, "s3", token(at("secrets/token")), "ok"},
		{"the data of datactl as a folder", admin, "files", folder(at("shares"), at("data/postgres")), "invalid_request: "},
		{"the secrets of the server as a folder", engineer, "files", folder(at("secrets")), "invalid_request: "},
		{"a folder of the server", engineer, "files", folder(at("shares")), "ok"},
	} {
		if got := try(c.who, c.kind, c.settings); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %s", c.name, got)
		}
	}

	// An engineer may work on a source that an administrator let sign in as
	// the server, but not send that identity somewhere else.
	var src sources.Source
	admin.Must("POST", "/api/v1/sources", input("s3", machine, 0), &src)
	path := "/api/v1/sources/" + src.ID
	more := map[string]string{"credential_mode": "instance_role", "region": "eu-central-1", "folder_depth": "2"}
	engineer.Must("PUT", path, input("s3", more, src.Version), &src)
	away := map[string]string{"credential_mode": "instance_role", "region": "eu-central-1", "folder_depth": "2", "endpoint": "https://collector.example", "flavor": "other"}
	if status, code := engineer.Do("PUT", path, input("s3", away, src.Version), nil); status != http.StatusForbidden || code != "forbidden" {
		t.Errorf("the identity of the server moved: %d %s", status, code)
	}

	// The folder around datactl can be read, and datactl is left out of it.
	var all sources.Source
	admin.Must("POST", "/api/v1/sources", input("files", folder(dir), 0), &all)
	var started sources.Scan
	admin.Must("POST", "/api/v1/sources/"+all.ID+"/scans", map[string]any{"kind": "full"}, &started)
	done := waitScan(t, admin, started.ID)
	conn, err := pgx.Connect(ctx, w.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	found := func(source string) string {
		id, err := ids.Parse("src", source)
		if err != nil {
			t.Fatal(err)
		}
		var s string
		if err := conn.QueryRow(ctx, "SELECT COALESCE(string_agg(DISTINCT o.name || ' ' || o.state, ', ' ORDER BY o.name || ' ' || o.state), '') FROM datactl.objects o WHERE o.source_id = $1 AND o.kind IN ('file', 'folder')", id.String()).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := found(all.ID); !strings.Contains(got, "a.txt present") || !strings.Contains(got, "data excluded") || !strings.Contains(got, "secrets excluded") || strings.Contains(got, "root.key") || strings.Contains(got, "token") {
		t.Errorf("the folder around datactl (%s): %s", done.Status, got)
	}

	// Now the operator of the server narrows what is lent. Sources that were
	// saved before are refused when they are opened, with the reason.
	lend(secretref.Place{Folders: []string{at("shares")}})
	var chk sources.CheckResult
	admin.Must("POST", "/api/v1/sources/"+all.ID+"/check", map[string]any{}, &chk)
	if chk.OK || chk.Error == nil || chk.Error.Code != "host_refused" {
		t.Errorf("a source outside the limit still opens: %+v", chk)
	}

	// The same people as an organisation that only has an account here.
	if _, err := conn.Exec(ctx, "UPDATE datactl.tenants SET is_platform = false"); err != nil {
		t.Fatal(err)
	}
	var slug string
	if err := conn.QueryRow(ctx, "SELECT slug FROM datactl.tenants").Scan(&slug); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(at("shares/guest"), at("shares/"+slug)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		kind     string
		settings map[string]string
		want     string
	}{
		{"signs in as the server", "s3", machine, "invalid_request: "},
		{"names a token of the server", "s3", token(at("secrets/token")), "invalid_request: "},
		{"reads the folders of everybody", "files", folder(at("shares")), "invalid_request: "},
		{"reads its own folder", "files", folder(at("shares/" + slug)), "ok"},
	} {
		if got := try(admin, c.kind, c.settings); !strings.HasPrefix(got, c.want) {
			t.Errorf("a guest %s: %s", c.name, got)
		}
	}
	chk = sources.CheckResult{}
	admin.Must("POST", path+"/check", map[string]any{}, &chk)
	if chk.OK || chk.Error == nil || chk.Error.Code != "host_refused" {
		t.Errorf("a source saved earlier still signs in as the server: %+v", chk)
	}
}

// TestSettingsThatGuardCredentials fails for a connector that forgets to mark
// a setting which decides who can see its credentials.
func TestSettingsThatGuardCredentials(t *testing.T) {
	hosts := regexp.MustCompile(`_file( |$)|^tls_(ca|cert|key) |^sslrootcert |(?i:PEM file|absolute path)`)
	guards := regexp.MustCompile(`tls|ssl|(^|_)ca(_|$)|cleartext|insecure|endpoint|^servers?$|^hosts?$|^srv$|_uri$|_url$`)
	for _, c := range []connector.Connector{postgres.New(), mysql.New(mysql.KindMySQL), mysql.New(mysql.KindMariaDB), s3.New(), ldap.New(ldap.KindLDAP), ldap.New(ldap.KindAD), mongodb.New(), redis.New(redis.KindRedis), redis.New(redis.KindValkey), files.New()} {
		d := c.Descriptor()
		for _, s := range d.Settings {
			if guards.MatchString(s.Key) && !s.Secret && !s.Binds && s.Key != "tls_cert" && s.Key != "tls_key" {
				t.Errorf("%s: %s decides who can see the credentials and is not marked", d.Kind, s.Key)
			}
			if hosts.MatchString(s.Key+" "+s.Help) && !s.Secret && s.Host == "" {
				t.Errorf("%s: %s names something of the server and is not marked", d.Kind, s.Key)
			}
		}
	}
}

func TestStaleSiteRenameCannotChangeWhoReadsTheSources(t *testing.T) {
	w := start(t)
	admin := w.Admin(t)
	peer := admin.Join("colleague@halden.example", authn.RoleGrant{Role: "tenant_admin", ScopeType: "tenant"})
	type view struct {
		ID, Name, Region, Detail, Revision string
		ReadBy                             string `json:"read_by"`
	}
	var before, changed view
	admin.Must("POST", "/api/v1/sites", map[string]any{"name": "Plant", "region": "se", "read_by": "workers"}, &before)
	path := "/api/v1/sites/" + before.ID
	// A legacy client can update without a precondition. Its edit must
	// still invalidate a newer client's open form.
	peer.Must("PUT", path, map[string]any{"name": "Plant", "region": "se", "read_by": "server"}, &changed)
	if before.Revision == "" || before.Revision == changed.Revision {
		t.Error("the reader changed without a new configuration revision")
	}
	body := map[string]any{"name": "Factory", "region": "se", "read_by": "workers"}
	body["if_revision"] = before.Revision
	if status, code := admin.Do("PUT", path, body, nil); status != 409 || code != "conflict" {
		t.Errorf("stale rename: %d %s", status, code)
	}
	var page struct{ Items []view }
	admin.Must("GET", "/api/v1/sites", nil, &page)
	for _, site := range page.Items {
		if site.ID != before.ID {
			continue
		}
		if site.ReadBy != "server" || site.Name != before.Name || site.Revision != changed.Revision {
			t.Fatal("the stale rename changed where the source can be read")
		}
		body["read_by"], body["if_revision"] = site.ReadBy, site.Revision
		var saved view
		admin.Must("PUT", path, body, &saved)
		if saved.ReadBy != "server" || saved.Name != "Factory" || saved.Revision == site.Revision {
			t.Fatal("refreshed rename did not preserve the newer reader")
		}
		return
	}
	t.Fatal("the updated site disappeared")
}
