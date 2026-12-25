package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// channelPolicy is the policy of the channel tests. It reads like what an
// operator would write: unregistered destinations never, restricted data never
// to the outside, and whatever cannot be inspected waits for a person.
const channelPolicy = `
schema: datactl.policy/v1
id: channels-test
title: Channels test
revision: 1
rules:
  - id: unregistered-never
    title: Unregistered destinations never get data
    tier: guardrail
    effect: deny
    code: destination_unapproved
    reason: This destination is not registered with the organisation.
    alternative: Ask the security team to register the destination first.
    match:
      all:
        - {fact: destination.trust, op: eq, value: unapproved}
  - id: restricted-stays-inside
    title: Restricted data stays inside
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
  - id: personal-address-needs-review
    title: A postal address going outside waits for somebody else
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
    title: What cannot be inspected waits for a person
    tier: guardrail
    effect: hold
    code: content_uninspectable
    reason: Part of the content could not be inspected.
    alternative: Send it in a form that can be read, or ask a reviewer.
    match:
      all:
        - {fact: destination.locality, op: eq, value: external}
        - {fact: content.inspection, op: ne, value: complete}
  - id: inside-is-inside
    title: Anything may go to approved destinations inside
    effect: allow
    match:
      all:
        - {fact: destination.trust, op: eq, value: approved}
        - {fact: destination.locality, op: eq, value: local}
  - id: partner-transfer
    title: Transfers to approved destinations
    effect: allow
    match:
      all:
        - {fact: destination.trust, op: in, value: [approved, approved_external]}
        - {fact: content.max_tier, op: lte, value: confidential}
`

// clock is a clock that the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// rig is a gateway with a signed-bundle state that the test controls. The
// control plane is away: nothing here talks to it, which is the point.
type rig struct {
	t      *testing.T
	g      *Gateway
	clock  *clock
	b      *bundle.Bundle
	token  string
	agent  string
	grantK crypto.SigningKey
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type rigOptions struct {
	cfg    func(*Config)
	bundle func(*bundle.Bundle)
	policy string
}

func newRig(t *testing.T, opts ...func(*rigOptions)) *rig {
	t.Helper()
	o := &rigOptions{policy: channelPolicy}
	for _, f := range opts {
		f(o)
	}
	clk := &clock{t: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)}
	r := &rig{t: t, clock: clk, token: crypto.NewToken("svc"), agent: "svc_0agent", grantK: crypto.NewSigningKey(crypto.PurposeGrant)}
	cfg := Config{ServerURL: "http://127.0.0.1:1", Token: crypto.NewToken("svc"), StateDir: t.TempDir(), Detectors: detect.Builtin(), BundleRule: detect.BundleEvidence, Now: clk.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if o.cfg != nil {
		o.cfg(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.g = g
	r.b = &bundle.Bundle{Schema: bundle.Schema, Tenant: "ten_test", Group: "default", Sequence: 1, IssuedAt: clk.Now(), NotAfter: clk.Now().Add(30 * 24 * time.Hour), OnStale: "continue", Mode: decision.ModeEnforce,
		Policy: json.RawMessage(o.policy), PolicySet: "pol_test", PolicyRevision: 1, PolicyDigest: "sha256:" + strconv.Itoa(1), Rules: classifiers.RuleSet{Revision: "1", Tiers: map[string]string{}},
		GrantKeys: []string{r.grantK.Public().Text()}, Destinations: []bundle.Destination{}, Routes: []bundle.Route{}, RevokedGrants: []string{}}
	r.b.Agents = []bundle.Agent{{ID: r.agent, Name: "Exporter", Kind: "application", TokenHash: hexHash(r.token), Purpose: "partner_exchange", Routes: []string{}}}
	if o.bundle != nil {
		o.bundle(r.b)
	}
	r.install()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.wg.Add(1)
	go func() { defer r.wg.Done(); g.jobs.run(ctx) }()
	t.Cleanup(func() { r.cancel(); r.wg.Wait(); _ = g.spool.close() })
	return r
}

// install compiles the bundle and makes it the active state, as a gateway does
// when a signed bundle arrives.
func (r *rig) install() {
	r.t.Helper()
	st, err := compileWith(r.b, sharedEngine(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	r.g.net.Set(append(st.egress(), r.g.controlRule()))
	r.g.state.Store(st)
	r.g.confirmed.Store(r.clock.Now().UnixNano())
}

// publish installs a changed bundle with the next sequence.
func (r *rig) publish(change func(*bundle.Bundle)) {
	r.t.Helper()
	r.b.Sequence++
	change(r.b)
	r.install()
}

func (r *rig) grant(id string, minutes int, dests ...string) string {
	r.t.Helper()
	now := r.clock.Now()
	tok, err := r.grantK.SignToken(gatewayctl.GrantTokenType, gatewayctl.GrantClaims{Issuer: r.b.Tenant, ID: id, Subject: r.agent, Audience: gatewayctl.GatewayAudience, OnBehalfOf: "usr_person",
		Purpose: "partner_exchange", ResourceType: "export", ResourceID: "q3", Actions: decision.Actions(), Destinations: dests, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Duration(minutes) * time.Minute).Unix()})
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

// partner is an approved external destination that lists one host.
func partner(host string, port int) bundle.Destination {
	return bundle.Destination{ID: "dst_partner", Name: "Partner", Kind: "partner", Trust: "approved_external", Locality: "external", Hosts: []bundle.Host{{Host: host, Port: port}}}
}

// card returns an invented card number with a valid check digit.
func card() string {
	digits := "453201" + "7788990" + "12"
	sum := 0
	for i, d := range digits {
		n := int(d - '0')
		if i%2 == 0 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	full := digits + strconv.Itoa((10-sum%10)%10)
	return full[:4] + " " + full[4:8] + " " + full[8:12] + " " + full[12:]
}

var (
	engineOnce sync.Once
	engine     *classify.Engine
	engineErr  error
)

// sharedEngine builds the classification engine once; it is the slow part of a
// bundle and does not depend on the bundle's routes or destinations.
func sharedEngine(t *testing.T) *classify.Engine {
	t.Helper()
	engineOnce.Do(func() {
		engine, engineErr = classifiers.BuildEngine(&classifiers.RuleSet{Revision: "1", Tiers: map[string]string{}}, detect.Builtin(), detect.BundleEvidence)
	})
	if engineErr != nil {
		t.Fatal(engineErr)
	}
	return engine
}

func contextWithCancel() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

func jsonEncode(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }
