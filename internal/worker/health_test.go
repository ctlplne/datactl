package worker_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/worker"
)

// probe asks the way datactl healthcheck does.
func probe(t *testing.T, w *worker.Worker, path string) (int, string) {
	t.Helper()
	srv := httptest.NewServer(w.Health())
	defer srv.Close()
	resp, err := http.Get(srv.URL + path) //nolint:noctx // a server of this test
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A worker is ready while the server answers it, and says why when it is not.
func TestAWorkerIsReadyWhileTheServerAnswersIt(t *testing.T) {
	w := start(t)
	var id string
	k, _ := w.running(&tap{}, func(c *worker.Config) { id, c.Token = w.enrol("worker", w.site) })
	w.eventually("a worker that is ready", func() bool { code, _ := probe(t, k, "/readyz"); return code == http.StatusNoContent })
	if code, _ := probe(t, k, "/healthz"); code != http.StatusNoContent {
		t.Errorf("healthz answers %d", code)
	}
	if code, _ := probe(t, k, "/api/v1/sources"); code != http.StatusNotFound {
		t.Errorf("the probe answers other paths: %d", code)
	}

	// The identity is revoked: the server answers, and gives this worker nothing.
	w.admin.Must("POST", "/api/v1/services/"+id+"/status", map[string]any{"status": "suspended", "reason": "a test"}, nil)
	w.eventually("a worker that is refused", func() bool {
		code, why := probe(t, k, "/readyz")
		return code == http.StatusServiceUnavailable && strings.Contains(why, "gives this worker no work")
	})
	if code, _ := probe(t, k, "/healthz"); code != http.StatusNoContent {
		t.Errorf("a worker that waits for its server should not be restarted: healthz answers %d", code)
	}
}

func TestAWorkerThatWasNeverAnsweredIsNotReady(t *testing.T) {
	line := &tap{}
	line.cut.Store(true)
	k, err := worker.New(worker.Config{ServerURL: "http://127.0.0.1:1", Token: "x", Log: quiet, Client: &http.Client{Transport: line}})
	if err != nil {
		t.Fatal(err)
	}
	if code, why := probe(t, k, "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(why, "no request was answered yet") {
		t.Errorf("%d %q", code, why)
	}
}
