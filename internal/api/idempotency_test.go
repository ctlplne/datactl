package api_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
)

type counter struct{ n atomic.Int32 }

type countIn struct {
	Body struct {
		Label string `json:"label"`
	}
}
type countOut struct {
	Body struct {
		N     int32  `json:"n"`
		Label string `json:"label"`
	}
}

func (c *counter) Register(a *api.API) {
	api.Register(a, api.Op{ID: "count", Method: http.MethodPost, Path: "/api/v1/count", Tag: "Test", SignedIn: true, Summary: "Count"},
		func(_ context.Context, _ *authn.Principal, in *countIn) (*countOut, error) {
			if in.Body.Label == "fail" {
				return nil, api.Fail(http.StatusConflict, "conflict", "no")
			}
			out := &countOut{}
			out.Body.N, out.Body.Label = c.n.Add(1), in.Body.Label
			return out, nil
		})
}

func TestIdempotencyKeys(t *testing.T) {
	c := &counter{}
	e := apitest.New(t, func(*apitest.Env) []api.Extension { return []api.Extension{c} })
	admin := e.Admin(t)
	send := func(key, label string) (int, string, int32) {
		var out struct {
			N int32 `json:"n"`
		}
		admin.Header = http.Header{"Idempotency-Key": {key}}
		status, code := admin.Do("POST", "/api/v1/count", map[string]any{"label": label}, &out)
		admin.Header = nil
		return status, code, out.N
	}
	_, _, first := send("k1", "a")
	status, _, again := send("k1", "a")
	if first != 1 || again != 1 || status != http.StatusOK || c.n.Load() != 1 {
		t.Fatalf("a retry ran the operation again: first %d again %d total %d", first, again, c.n.Load())
	}
	if status, code, _ := send("k1", "b"); status != http.StatusUnprocessableEntity || code != "idempotency_key_reused" {
		t.Fatalf("reuse with other input: %d %s", status, code)
	}
	send("k2", "fail")
	if status, code, _ := send("k2", "fail"); status != http.StatusConflict || code != "conflict" {
		t.Fatalf("a failed request must be repeatable: %d %s", status, code)
	}
	if _, _, n := send("k3", "a"); n != 2 {
		t.Fatalf("another key must run again: %d", n)
	}

	// The invitation token is a one-time secret, so a repeat cannot reveal it.
	invite := map[string]any{"email": "nils@halden.example", "name": "Nils", "roles": []any{}}
	admin.Header = http.Header{"Idempotency-Key": {"k4"}}
	admin.Must("POST", "/api/v1/users", invite, nil)
	if status, code := admin.Do("POST", "/api/v1/users", invite, nil); status != http.StatusConflict || code != "already_done" {
		t.Fatalf("repeat of an invitation: %d %s", status, code)
	}
	admin.Header = nil
	if strings.Contains(e.Log.String(), "dctl_inv_") {
		t.Fatal("a token was logged")
	}
}
