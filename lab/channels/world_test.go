//go:build channels

package channels_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/policies"
)

// channelPolicy is the policy of the container tests: nothing goes to an
// unregistered destination, restricted data never goes outside, what cannot be
// inspected waits, and a registered partner gets the rest.
const channelPolicy = `
schema: datactl.policy/v1
id: channels
title: Channels
revision: 1
rules:
  - id: unregistered-never
    tier: guardrail
    effect: deny
    code: destination_unapproved
    reason: This destination is not registered with the organisation.
    alternative: Ask the security team to register it.
    match:
      all:
        - {fact: destination.trust, op: eq, value: unapproved}
  - id: restricted-stays-inside
    tier: guardrail
    effect: deny
    code: restricted_class
    reason: The content holds restricted data, which may not go outside.
    alternative: Use the approved partner portal for restricted data.
    match:
      all:
        - {fact: destination.locality, op: eq, value: external}
        - {fact: content.max_tier, op: gte, value: restricted}
        - {fact: content.inspection, op: ne, value: uninspectable}
  - id: address-needs-review
    tier: guardrail
    effect: hold
    code: approval_required
    reason: A postal address of a person goes outside; somebody other than the sender has to approve it.
    alternative: Wait for the review, or send the message without the address.
    match:
      all:
        - {fact: action, op: eq, value: mail.send}
        - {fact: destination.locality, op: eq, value: external}
        - {fact: content.classes, op: has_any, value: ["personal.address"]}
  - id: unseen-waits
    tier: guardrail
    effect: hold
    code: content_uninspectable
    reason: Part of the content could not be inspected.
    match:
      all:
        - {fact: destination.locality, op: eq, value: external}
        - {fact: content.inspection, op: ne, value: complete}
  - id: inside
    effect: allow
    match:
      all:
        - {fact: destination.trust, op: eq, value: approved}
        - {fact: destination.locality, op: eq, value: local}
  - id: partner
    effect: allow
    match:
      all:
        - {fact: destination.trust, op: in, value: [approved, approved_external]}
        - {fact: content.max_tier, op: lte, value: confidential}
`

type world struct {
	t     *testing.T
	env   *apitest.Env
	admin *apitest.Client
	g     *gateway.Gateway
	dst   map[string]string
}

// newWorld starts a control plane and a gateway that follows it, with the
// policy deployed. setup registers destinations and routes before the
// gateway starts.
func newWorld(t *testing.T, setup func(w *world)) *world {
	t.Helper()
	w := &world{t: t, dst: map[string]string{}}
	bus := gatewayctl.NewBus()
	var ctl *gatewayctl.Service
	w.env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
		ctl = &gatewayctl.Service{DB: e.DB, Keys: e.Keys, Loader: loader, Bus: bus}
		cls := &classifiers.Service{DB: e.DB, Keys: e.Keys, Loader: loader, OnChange: ctl.RulesChanged}
		e.Authn.OnServiceChange(ctl.ServiceChanged)
		return []api.Extension{ctl, cls, &policies.Service{DB: e.DB}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); bus.Listen(ctx, w.env.AppDSN, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() { cancel(); wg.Wait() })
	w.admin = w.env.Admin(t)
	setup(w)
	author := w.admin.Join("author@halden.example", apitest.Role("policy_author"))
	approver := w.admin.Join("approver@halden.example", apitest.Role("approver"))
	var created struct {
		Policy   policies.Set      `json:"policy"`
		Revision policies.Revision `json:"revision"`
	}
	author.Must("POST", "/api/v1/policies", map[string]any{"name": "Channels", "source": channelPolicy, "note": "first"}, &created)
	author.Must("POST", "/api/v1/policies/"+created.Policy.ID+"/revisions/1/propose", map[string]any{}, nil)
	approver.Must("POST", "/api/v1/policies/"+created.Policy.ID+"/revisions/1/decision", map[string]any{"approve": true, "digest": created.Revision.Digest, "note": "reviewed"}, nil)
	author.Must("POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": created.Policy.ID, "revision": 1, "mode": "enforce", "reason": "go live", "rollback": false}, nil)
	var svc struct{ Token string }
	w.admin.Must("POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "gw"}, &svc)
	g, err := gateway.New(gateway.Config{ServerURL: w.env.Server.URL, Token: svc.Token, StateDir: t.TempDir(), Detectors: detect.Builtin(), BundleRule: detect.BundleEvidence,
		Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))})
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	gctx, gcancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); g.Run(gctx) }()
	t.Cleanup(func() { gcancel(); <-done })
	for deadline := time.Now().Add(30 * time.Second); g.Ready() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the gateway never became ready")
		}
	}
	return w
}

func (w *world) destination(name, kind, trust, locality string, hosts ...map[string]any) string {
	var d gatewayctl.Destination
	hs := []any{}
	for _, h := range hosts {
		hs = append(hs, h)
	}
	w.admin.Must("POST", "/api/v1/destinations", map[string]any{"name": name, "kind": kind, "trust": trust, "locality": locality, "provider": "", "account": "", "account_type": "business", "region": "", "hosts": hs, "notes": ""}, &d)
	w.dst[name] = d.ID
	return d.ID
}

func (w *world) route(name, kind, protocol, upstream, dst string, settings map[string]any) {
	w.admin.Must("POST", "/api/v1/gateway-routes", map[string]any{"name": name, "kind": kind, "protocol": protocol, "upstream": upstream, "destination_id": dst, "credential": "", "settings": settings, "enabled": true}, nil)
}

// waitRoute waits until the gateway's bundle has a route.
func (w *world) waitRoute(name string) {
	w.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for _, r := range w.g.Report().Routes {
			if r.Name == name {
				return
			}
		}
	}
	w.t.Fatalf("the gateway never got the route %s", name)
}

func hostPort(addr string) (string, int) {
	h, p, _ := net.SplitHostPort(addr)
	n := 0
	for _, c := range p {
		n = n*10 + int(c-'0')
	}
	return h, n
}
