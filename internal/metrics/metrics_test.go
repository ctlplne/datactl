package metrics_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/metrics"
)

func service(e dbtest.Env) *metrics.Service {
	return &metrics.Service{DB: e.DB, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test", Cache: -1}
}

func get(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

var sample = regexp.MustCompile(`^datactl_[a-z0-9_]+(\{[a-z_]+="[a-zA-Z0-9_.+-]*"\})? -?[0-9.e+-]+$`)

func TestMetricsCountAcrossOrganisationsAndNameNothing(t *testing.T) {
	e := dbtest.New(t)
	for _, slug := range []string{"halden", "northwind"} {
		tenant := e.NewTenant(t, slug)
		if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{"INSERT INTO sources (tenant_id, id, kind, name, status, schedule) VALUES ($1,$2,'files','Payroll of Hana','active','daily')", []any{tenant.String(), ids.New().String()}},
				{"INSERT INTO jobs (tenant_id, id, kind, run_at) VALUES ($1,$2,'source.scan', now() - interval '10 minutes')", []any{tenant.String(), ids.New().String()}},
				{"INSERT INTO jobs (tenant_id, id, kind) VALUES ($1,$2,'a.kind.from.' || 'elsewhere')", []any{tenant.String(), ids.New().String()}},
			} {
				if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	status, text := get(t, service(e).Handler(), "")
	if status != 200 || !strings.HasSuffix(text, "# EOF\n") {
		t.Fatalf("%d %s", status, text)
	}
	for _, want := range []string{"datactl_database_up 1", `datactl_jobs{state="queued"} 4`, `datactl_sources{status="active"} 2`, "datactl_sources_never_listed 2",
		`datactl_build_info{version="test"} 1`, "datactl_backup_succeeded 0", `datactl_export_streams{state="active"} 0`} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	age := regexp.MustCompile(`datactl_jobs_oldest_queued_seconds\{kind="source.scan"\} (\d+)`).FindStringSubmatch(text)
	if age == nil || len(age[1]) < 3 {
		t.Errorf("age of the oldest job: %v", age)
	}
	for _, leak := range []string{"halden", "northwind", "Hana", "elsewhere", "ten_"} {
		if strings.Contains(text, leak) {
			t.Errorf("the metrics hold %q", leak)
		}
	}
	if strings.Contains(text, "\ndatactl_backup_age_seconds ") {
		t.Error("an age of a backup that does not exist")
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "# EOF\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && !sample.MatchString(line) {
			t.Errorf("not a sample: %q", line)
		}
	}
	// Every metric that the alert rules and the dashboard name exists.
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^# TYPE (\S+) `).FindAllStringSubmatch(text, -1) {
		declared[m[1]] = true
	}
	declared["datactl_build_info"] = true
	// Each expression of the alert rules and the dashboard is read: the metrics
	// that it names exist, and so do the label values that it asks for, except
	// those of a metric that has no sample here.
	series := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if name, _, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") {
			series[name] = true
		}
	}
	for _, x := range expressions(t) {
		for _, m := range regexp.MustCompile(`(datactl_[a-z0-9_]+)(\{[^}]*\})?`).FindAllStringSubmatch(x, -1) {
			switch {
			case !declared[m[1]]:
				t.Errorf("%q names %s, which datactl does not give", x, m[1])
			case m[2] != "" && !series[m[1]+m[2]] && m[1] != "datactl_gateway_added_latency_seconds":
				t.Errorf("%q asks for %s%s, which datactl does not give", x, m[1], m[2])
			}
		}
	}
}

// expressions parses the alert rules and the dashboard.
func expressions(t *testing.T) []string {
	t.Helper()
	var rules struct {
		Groups []struct {
			Rules []struct {
				Alert, Expr string
				Labels      map[string]string
				Annotations map[string]string
			}
		}
	}
	b, err := os.ReadFile("../../deploy/monitoring/alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &rules); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || r.Expr == "" || r.Labels["severity"] == "" || r.Annotations["summary"] == "" {
				t.Errorf("an incomplete rule: %+v", r)
			}
			out = append(out, r.Expr)
		}
	}
	var dashboard struct {
		Panels []struct {
			Targets []struct{ Expr string }
		}
	}
	if b, err = os.ReadFile("../../deploy/monitoring/dashboard.json"); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &dashboard); err != nil {
		t.Fatal(err)
	}
	for _, p := range dashboard.Panels {
		for _, target := range p.Targets {
			out = append(out, target.Expr)
		}
	}
	if len(out) < 20 {
		t.Fatalf("only %d expressions were found", len(out))
	}
	return out
}

func TestATokenIsAskedFor(t *testing.T) {
	e := dbtest.New(t)
	s := service(e)
	s.Token = strings.Repeat("t", 20)
	for _, token := range []string{"", "wrong-token-of-some-length"} {
		if status, text := get(t, s.Handler(), token); status != 401 || strings.Contains(text, "datactl_") {
			t.Fatalf("token %q: %d", token, status)
		}
	}
	if status, _ := get(t, s.Handler(), s.Token); status != 200 {
		t.Fatalf("with the token %d", status)
	}
}

func TestADeadDatabaseIsSaid(t *testing.T) {
	e := dbtest.New(t)
	s := service(e)
	e.DB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	text, err := s.Collect(ctx)
	if err == nil || !strings.Contains(string(text), "datactl_database_up 0\n") || strings.Contains(string(text), "datactl_jobs") {
		t.Fatalf("%v %s", err, text)
	}
}
