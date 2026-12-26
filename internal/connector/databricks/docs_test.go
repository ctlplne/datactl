package databricks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsModesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/databricks.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{ModeOAuth, ModeToken, defaultScopes, "ErrCredential", "cloudhttp.ErrThrottled", "connector.ErrDenied", "connector.ErrImpossible",
		"GRANT READ METADATA ON METASTORE", "system.access.table_lineage", "system.access.audit"} {
		if !strings.Contains(page, m) {
			t.Errorf("the page does not describe %s", m)
		}
	}
	for _, h := range []string{"## What has been tested", "## Least-privilege setup", "## Load and cost", "## Limits", "## Removing access", "## Reviewed changes"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Databricks workspace") {
		t.Error("the page must say that nothing ran against a real workspace")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	cfg := connector.Config{Settings: map[string]string{"client_id": "scan`app", "change_client_id": "change-app"}}
	var all string
	for _, s := range New().(connector.Leaver).Leaving(cfg, "") {
		all += s.Title + "\n" + s.Script + "\n"
	}
	for _, want := range []string{"FROM `change-app`", "FROM `scan``app`", "REVOKE READ METADATA"} {
		if !strings.Contains(all, want) {
			t.Errorf("leaving lacks %s", want)
		}
	}
	if strings.Index(all, "`change-app`") > strings.Index(all, "`scan``app`") {
		t.Error("the principal for changes goes first")
	}
}

// FuzzAnswers gives the connector arbitrary answers of the workspace. It must
// end, not panic, and keep them out of errors.
func FuzzAnswers(f *testing.F) {
	for _, s := range []string{`{}`, `{"catalogs":[{"name":"a"}],"next_page_token":"x"}`, `{"metastore_id":"m","privilege_assignments":[{"principal":"p","privileges":["SELECT"]}]}`,
		`{"statement_id":"s","status":{"state":"SUCCEEDED"},"result":{"data_array":[[null,"a"]],"next_chunk_index":1}}`,
		`{"Resources":[{"id":"1","displayName":"g","members":[{"value":"1"}]}],"totalResults":9}`, `{"tables":[{"name":"t","columns":[null]}],"schemas":[{"name":".."}]}`,
		`{"contents":[{"path":"/Volumes/a/b/c/../x","name":".."}]}`, `[`, `null`} {
		f.Add([]byte(s))
	}
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oidc/v1/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
			return
		}
		_, _ = w.Write(body)
	}))
	f.Cleanup(srv.Close)
	f.Fuzz(func(t *testing.T, b []byte) {
		body = b
		u, _ := url.Parse(srv.URL)
		testAPI = u
		defer func() { testAPI = nil }()
		fk := &fake{srv: srv}
		s, err := New().Open(context.Background(), fk.config(map[string]string{"statement_timeout_seconds": "1"}))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		se := s.(*session)
		_, _ = s.Check(ctx)
		_ = s.Discover(ctx, connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
		_ = se.ReadAccess(ctx, connector.Scope{}, func(connector.AccessFact) error { return nil })
		_, _ = se.ReadActivity(ctx, time.Now().Add(-48*time.Hour), func(connector.Activity) error { return nil })
		_, _ = se.ReadTable(ctx, connector.Ref{ID: base + "/table/a/b/c"}, connector.ReadPlan{}, func(connector.Row) error { return nil })
		_, _ = parseRef(string(b))
	})
}
