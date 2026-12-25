package explorer_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

var shelf = connectortest.New("explorer-shelf")

func init() { connector.Register(shelf) }

// phone finds eight-digit numbers, which makes a reference column look like
// telephone numbers: a realistic false positive to correct.
type phone struct{}

func (phone) Info() classify.DetectorInfo {
	return classify.DetectorInfo{ID: "phone", Classes: []string{"personal.phone"}, Version: "1", MaxSpan: 8}
}

var phoneRE = regexp.MustCompile(`\b\d{8}\b`)

func (phone) Find(in *classify.Input, emit func(classify.Match)) {
	for _, loc := range phoneRE.FindAllStringIndex(in.Text, -1) {
		emit(classify.Match{Class: "personal.phone", Start: loc[0], End: loc[1], Confidence: 0.8, Signals: []classify.Signal{{Kind: "format", Detail: "Eight digits", Weight: 1}}})
	}
}

type world struct {
	*apitest.Env
	admin *apitest.Client
	src   string
}

func start(t *testing.T) *world {
	t.Helper()
	w := &world{}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	var runner *jobs.Runner
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: []classify.Detector{phone{}}}
		x := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: quiet, Parse: parse.Parse, Limits: parse.DefaultLimits(), Worker: "test", Engine: loader.Engine}
		cls := &classifiers.Service{DB: e.DB, Keys: e.Keys, Loader: loader}
		runner = jobs.NewRunner(e.DB, quiet, jobs.Options{Owner: "test", Queues: []string{"scan"}, Poll: 20 * time.Millisecond})
		runner.Handle(scan.JobKind, x.Handle)
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: x}, cls, &explorer.Service{DB: e.DB, Classifiers: cls}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runner.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	fish := "The bluefin tuna is among the fastest fish in the ocean and migrates across the Atlantic every summer in large schools."
	deal := "Board memo. Bluefin valuation is final; the merger team sends the term sheet to the target on Friday. Keep this confidential. " +
		"Finance prepared three scenarios for the purchase price and recommends the middle one, because it leaves room for the integration budget next year. " +
		"Legal asks every director to route questions through the general counsel and to avoid email. Operations will present a plan for the shared warehouses, " +
		"the carrier contracts and the support team before the final vote. Human resources keeps a list of everyone who knows about the plan."
	shelf.Set(func(m *connectortest.Memory) {
		m.Files = map[string]string{"notes/fish.txt": fish, "board/memo.txt": deal, "board/memo-copy.txt": deal,
			"board/memo-edit.txt": deal + " Counsel added one sentence at the end of the memo for the archive copy only, nothing else changed."}
		m.Denied = map[string]bool{"notes/fish.txt": false}
		m.Tables = map[string][][]string{"orders": {{"Order A", "20260101"}, {"Order B", "20260102"}, {"Order C", "20260103"}}}
		m.Broken = nil
	})
	w.admin = w.Admin(t)
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "explorer-shelf", "name": "Shelf", "description": "", "site_id": "", "environment": "production", "settings": map[string]string{}, "secrets": map[string]string{},
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.src = src.ID
	return w
}

func (w *world) scan(t *testing.T) {
	t.Helper()
	var s sources.Scan
	w.admin.Must("POST", "/api/v1/sources/"+w.src+"/scans", map[string]any{"kind": "full"}, &s)
	deadline := time.Now().Add(30 * time.Second)
	for s.FinishedAt == nil {
		if time.Now().After(deadline) {
			t.Fatal("scan did not finish")
		}
		time.Sleep(30 * time.Millisecond)
		w.admin.Must("GET", "/api/v1/scans/"+s.ID, nil, &s)
	}
	if s.Status != "succeeded" {
		t.Fatalf("scan: %+v", s)
	}
}

func list[T any](t *testing.T, c *apitest.Client, path string) []T {
	t.Helper()
	var p api.Page[T]
	c.Must("GET", path, nil, &p)
	return p.Items
}

func TestCustomTermCorrectionAndRollback(t *testing.T) {
	w := start(t)
	steward := w.admin.Join("steward@halden.example", apitest.Role("data_steward"))
	w.scan(t)
	if got := list[explorer.Finding](t, steward, "/api/v1/findings"); len(got) != 1 || got[0].Class != "personal.phone" {
		t.Fatalf("before the rule: %+v", got)
	}

	// The steward teaches datactl the code name with examples.
	rule := map[string]any{"kind": "term", "name": "Bluefin deal", "class": "", "term": map[string]any{"terms": []string{"Bluefin"}, "bias": 0},
		"positive_examples": []string{"Bluefin valuation and merger timing for the board.", "The Bluefin target signed the term sheet; keep the merger confidential."},
		"negative_examples": []string{"The bluefin tuna is a fast fish.", "Bluefin tuna fishing season in the Atlantic ocean."},
		"new_class":         map[string]any{"name": "Project Bluefin", "tier": "restricted", "description": "Unannounced acquisition"}}
	var r classifiers.Rule
	steward.Must("POST", "/api/v1/classifier-rules", rule, &r)
	if r.Status != "draft" || r.Class != "custom.project_bluefin" || r.Impact == nil || r.Impact.ObjectsRescan == 0 {
		t.Fatalf("draft: %+v", r)
	}
	steward.Must("POST", "/api/v1/classifier-rules/"+r.ID+"/activate", map[string]any{}, &r)
	w.scan(t)
	hits := map[string]bool{}
	for _, o := range list[explorer.Object](t, steward, "/api/v1/objects?class=custom.project_bluefin") {
		hits[o.Path] = true
		if o.Tier != "restricted" {
			t.Errorf("%s has tier %q", o.Path, o.Tier)
		}
	}
	if len(hits) != 3 || hits["notes/fish.txt"] {
		t.Fatalf("the code name was found in %v; the nature article must not match", hits)
	}

	// Copies and near-copies of the memo are linked.
	var memo explorer.ObjectDetail
	for _, o := range list[explorer.Object](t, steward, "/api/v1/objects?q=board/memo.txt") {
		steward.Must("GET", "/api/v1/objects/"+o.ID, nil, &memo)
	}
	if len(memo.Copies) != 1 || memo.Copies[0].Path != "board/memo-copy.txt" {
		t.Fatalf("identical copies: %+v", memo.Copies)
	}
	if len(memo.SimilarTo) != 1 || memo.SimilarTo[0].Path != "board/memo-edit.txt" || memo.SimilarTo[0].Similarity < 0.5 {
		t.Fatalf("similar objects: %+v", memo.SimilarTo)
	}
	if !strings.Contains(memo.Findings[0].Explanation, "evidence") || strings.Contains(memo.Findings[0].Explanation, "valuation is final") {
		t.Fatalf("explanation: %q", memo.Findings[0].Explanation)
	}

	// The order dates are not phone numbers. One review drafts a rule for
	// every field with that name; activation closes the finding; retiring the
	// rule brings it back.
	phoneFinding := list[explorer.Finding](t, steward, "/api/v1/findings?class=personal.phone")[0]
	var out struct {
		Finding explorer.Finding  `json:"finding"`
		Rule    *classifiers.Rule `json:"rule"`
	}
	steward.Must("POST", "/api/v1/findings/"+phoneFinding.ID+"/review", map[string]any{"action": "dismiss", "apply_to": "field_name", "reason": "These are order dates"}, &out)
	if out.Finding.Status != "dismissed" || out.Rule == nil || out.Rule.Kind != "suppress" {
		t.Fatalf("review: %+v", out)
	}
	steward.Must("POST", "/api/v1/findings/"+phoneFinding.ID+"/review", map[string]any{"action": "reopen", "apply_to": "finding", "reason": "Check the rule instead"}, nil)
	steward.Must("POST", "/api/v1/classifier-rules/"+out.Rule.ID+"/activate", map[string]any{}, nil)
	if got := list[explorer.Finding](t, steward, "/api/v1/findings?class=personal.phone"); len(got) != 0 {
		t.Fatalf("the rule did not close the finding: %+v", got)
	}
	w.scan(t)
	if got := list[explorer.Finding](t, steward, "/api/v1/findings?class=personal.phone"); len(got) != 0 {
		t.Fatalf("the next scan ignored the rule: %+v", got)
	}
	steward.Must("POST", "/api/v1/classifier-rules/"+out.Rule.ID+"/retire", map[string]any{}, nil)
	if got := list[explorer.Finding](t, steward, "/api/v1/findings?class=personal.phone"); len(got) != 1 {
		t.Fatalf("retiring the rule must reopen the finding: %+v", got)
	}
	f := list[explorer.Finding](t, steward, "/api/v1/findings?class=personal.phone")[0]
	steward.Must("GET", "/api/v1/findings/"+f.ID, nil, &f)
	if len(f.Reviews) != 2 || f.Reviews[0].ByName == "" {
		t.Fatalf("review history: %+v", f.Reviews)
	}
}

func TestReclassifyAndPermissions(t *testing.T) {
	w := start(t)
	viewer := w.admin.Join("viewer@halden.example", apitest.Role("viewer"))
	owner := w.admin.Join("owner@halden.example", apitest.Role("data_owner"))
	w.scan(t)
	f := list[explorer.Finding](t, viewer, "/api/v1/findings")[0]
	if status, code := viewer.Do("POST", "/api/v1/findings/"+f.ID+"/review", map[string]any{"action": "confirm", "apply_to": "finding", "reason": "yes"}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("a viewer reviewed a finding: %d %s", status, code)
	}
	owner.Must("POST", "/api/v1/findings/"+f.ID+"/review", map[string]any{"action": "correct", "to_class": "employment.employee_id", "apply_to": "finding", "reason": "Staff numbers"}, nil)
	got := list[explorer.Finding](t, owner, "/api/v1/findings")
	if len(got) != 1 || got[0].Class != "employment.employee_id" || got[0].Status != "confirmed" {
		t.Fatalf("after the correction: %+v", got)
	}
	// A correction outlives the next scan, which still sees the old pattern.
	w.scan(t)
	if got := list[explorer.Finding](t, owner, "/api/v1/findings?status=corrected"); len(got) != 1 {
		t.Fatalf("the corrected finding reopened: %+v", got)
	}
	if status, code := owner.Do("POST", "/api/v1/classifier-rules", map[string]any{"kind": "suppress", "class": "personal.phone", "name": "x"}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("a data owner drafted a rule: %d %s", status, code)
	}
}

func TestOverviewSeparatesUnknownFromClean(t *testing.T) {
	w := start(t)
	shelf.Set(func(m *connectortest.Memory) { m.Denied["board/memo.txt"] = true })
	w.scan2(t)
	var o explorer.Overview
	w.admin.Must("GET", "/api/v1/overview", nil, &o)
	if o.Coverage.Objects != 5 || o.Coverage.NotSeen != 1 || len(o.Unknown) != 1 || o.Unknown[0].Reason != "denied" {
		raw, _ := json.Marshal(o)
		t.Fatalf("overview: %s", raw)
	}
}

// scan2 accepts a partial result, because one object is denied on purpose.
func (w *world) scan2(t *testing.T) {
	t.Helper()
	var s sources.Scan
	w.admin.Must("POST", "/api/v1/sources/"+w.src+"/scans", map[string]any{"kind": "full"}, &s)
	deadline := time.Now().Add(30 * time.Second)
	for s.FinishedAt == nil {
		if time.Now().After(deadline) {
			t.Fatal("scan did not finish")
		}
		time.Sleep(30 * time.Millisecond)
		w.admin.Must("GET", "/api/v1/scans/"+s.ID, nil, &s)
	}
	if s.Status != "partial" {
		t.Fatalf("a scan with a denied object must be partial: %+v", s)
	}
}
