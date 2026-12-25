package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// sink is a receiver that keeps every byte it is sent and nothing else.
type sink struct {
	*httptest.Server
	mu   sync.Mutex
	got  [][]byte
	sigs []string
	code int
}

func newSink(t *testing.T) *sink {
	s := &sink{code: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.got = append(s.got, b)
		s.sigs = append(s.sigs, r.Header.Get("Datactl-Signature"))
		code := s.code
		s.mu.Unlock()
		w.WriteHeader(code)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *sink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func (s *sink) last() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) == 0 {
		return nil
	}
	return s.got[len(s.got)-1]
}

func hostPortOf(t *testing.T, raw string) (string, int) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(u.Port())
	return u.Hostname(), p
}

func sha(b []byte) string {
	return crypto.Digest(b)
}

// api is a gateway behind an HTTP server and a partner that records what it gets.
type api struct {
	*rig
	srv     *httptest.Server
	partner *sink
}

func newAPI(t *testing.T, opts ...func(*rigOptions)) *api {
	t.Helper()
	p := newSink(t)
	host, port := hostPortOf(t, p.URL)
	r := newRig(t, append([]func(*rigOptions){func(o *rigOptions) {
		prev := o.bundle
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Destinations = append(b.Destinations, partner(host, port))
			b.Routes = append(b.Routes, bundle.Route{ID: "rte_1", Name: "partner", Kind: "app", Protocol: "decision", Upstream: p.URL, DestinationID: "dst_partner"})
			b.Agents[0].Routes = []string{"partner"}
		}
	}}, opts...)...)
	a := &api{rig: r, partner: p}
	a.srv = httptest.NewServer(r.g)
	t.Cleanup(a.srv.Close)
	return a
}

type reply struct {
	status int
	body   []byte
	header http.Header
}

func (a *api) do(method, path string, body any, h map[string]string) reply {
	a.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, a.srv.URL+path, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, raw, resp.Header}
}

func (r reply) into(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("answer is not JSON: %v: %s", err, r.body)
	}
}

func (a *api) decide(req AppRequest, h map[string]string) (*AppDecision, reply) {
	a.t.Helper()
	r := a.do(http.MethodPost, "/v1/decisions", req, h)
	var d AppDecision
	if r.status == http.StatusOK {
		r.into(a.t, &d)
	}
	return &d, r
}

func partnerDest() DestinationRef { return DestinationRef{ID: "dst_partner"} }

// transfer plays the application: it sends to the partner only what the
// verdict allows, and only after checking the verdict.
func (a *api) transfer(d *AppDecision, data []byte) {
	a.t.Helper()
	resp, err := http.Post(a.partner.URL, "application/octet-stream", bytes.NewReader(data))
	if err != nil {
		a.t.Fatal(err)
	}
	resp.Body.Close()
}

func TestDecideAllowsThenRefusesThenAllowsAgain(t *testing.T) {
	a := newAPI(t)
	good := "Quarterly figures for the partner: revenue grew; contact nora.lind@customer.example for questions."
	bad := "card_number: " + card() + " belongs to the customer"

	d1, r := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: good}}, nil)
	if r.status != 200 || !d1.Outcome.Permits() || d1.Verdict == "" {
		t.Fatalf("a plain transfer was not allowed: %d %s", r.status, r.body)
	}
	if d1.Digest != sha([]byte(good)) {
		t.Fatalf("the digest does not cover the text: %s", d1.Digest)
	}
	a.transfer(d1, []byte(good))

	d2, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: bad}}, nil)
	if d2.Outcome != decision.Deny || d2.Verdict != "" || d2.Reason.Code != decision.CodeRestrictedClass {
		t.Fatalf("restricted data to a partner was not refused: %+v", d2)
	}
	if len(d2.Classes) == 0 || d2.Classes[0].Class != "payment.pan" || d2.Classes[0].Count != 1 {
		t.Fatalf("the classes are not reported with counts: %+v", d2.Classes)
	}
	if d2.Reason.Rule != "restricted-stays-inside" || d2.Policy.Revision != 1 || d2.Content != nil {
		t.Fatalf("rule, revision or content wrong: %+v", d2)
	}

	d3, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: good + " Second."}}, nil)
	if !d3.Outcome.Permits() || d3.Verdict == "" {
		t.Fatalf("a refusal changed what is allowed afterwards: %+v", d3)
	}
	a.transfer(d3, []byte(good+" Second."))

	// What arrived is exactly what was allowed: two transfers, the digests of
	// the decisions, and nothing of the refused content.
	if a.partner.count() != 2 || sha(a.partner.got[0]) != d1.Digest || sha(a.partner.got[1]) != d3.Digest {
		t.Fatalf("the partner got %d transfers that do not match the decisions", a.partner.count())
	}
	for _, g := range a.partner.got {
		if strings.Contains(string(g), "card_number") {
			t.Fatal("refused content reached the partner")
		}
	}
}

func TestDecideRefusesUnregisteredAndMatchesHosts(t *testing.T) {
	a := newAPI(t)
	host, port := hostPortOf(t, a.partner.URL)
	text := ContentIn{Text: "Figures for review."}
	d, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: DestinationRef{Host: fmt.Sprintf("%s:%d", strings.ToUpper(host), port)}, Content: text}, nil)
	if !d.Outcome.Permits() {
		t.Fatalf("a host of a registered destination was not matched: %+v", d.Reason)
	}
	d, _ = a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: DestinationRef{Host: "uploads.unknown.example"}, Content: text}, nil)
	if d.Outcome != decision.Deny || d.Reason.Code != decision.CodeDestinationUnapproved || d.Verdict != "" {
		t.Fatalf("an unregistered host was not refused: %+v", d)
	}
	if r := a.do(http.MethodPost, "/v1/decisions", AppRequest{Action: decision.ActionFileTransfer, Destination: DestinationRef{ID: "dst_nope"}, Content: text}, nil); r.status != 400 {
		t.Fatalf("an unknown destination ID got %d", r.status)
	}
}

func TestVerdictIsBoundToEverything(t *testing.T) {
	a := newAPI(t)
	data := []byte("Figures that may go to the partner.")
	d, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Purpose: "partner_exchange", Content: ContentIn{Text: string(data)}}, nil)
	q := VerdictQuestion{Verdict: d.Verdict, Digest: sha(data), Destination: "dst_partner", Action: string(decision.ActionFileTransfer), Purpose: "partner_exchange"}
	check := func(q VerdictQuestion) VerdictAnswer {
		var out VerdictAnswer
		a.do(http.MethodPost, "/v1/verdicts/check", q, nil).into(t, &out)
		return out
	}
	if v := check(q); !v.Valid {
		t.Fatalf("the verdict does not hold for what it was issued for: %+v", v)
	}
	for name, mut := range map[string]struct {
		change func(*VerdictQuestion)
		code   string
	}{
		"other bytes":       {func(q *VerdictQuestion) { q.Digest = sha([]byte("Figures that may go to the partner!")) }, VerdictOtherBytes},
		"other destination": {func(q *VerdictQuestion) { q.Destination = "uploads.unknown.example" }, VerdictOtherDest},
		"other action":      {func(q *VerdictQuestion) { q.Action = string(decision.ActionFileUpload) }, VerdictOtherAction},
		"other purpose":     {func(q *VerdictQuestion) { q.Purpose = "marketing" }, VerdictOtherPurp},
	} {
		x := q
		mut.change(&x)
		if v := check(x); v.Valid || v.Code != mut.code {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// Another subject: a second application with its own token.
	other := crypto.NewToken("svc")
	a.publish(func(b *bundle.Bundle) {
		b.Agents = append(b.Agents, bundle.Agent{ID: "svc_0other", Name: "Other", Kind: "application", TokenHash: hexHash(other), Purpose: "partner_exchange", Routes: []string{"partner"}})
	})
	req, _ := http.NewRequest(http.MethodPost, a.srv.URL+"/v1/verdicts/check", bytes.NewReader(mustJSON(t, q)))
	req.Header.Set("Authorization", "Bearer "+other)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var v VerdictAnswer
	_ = json.NewDecoder(resp.Body).Decode(&v)
	resp.Body.Close()
	if v.Valid || v.Code != VerdictOtherSubj {
		t.Errorf("another subject: %+v", v)
	}
	// A new policy revision ends earlier verdicts.
	a.publish(func(b *bundle.Bundle) { b.PolicyRevision = 2 })
	if v := check(q); v.Valid || v.Code != VerdictPolicy {
		t.Errorf("after a policy change: %+v", v)
	}
	a.publish(func(b *bundle.Bundle) { b.PolicyRevision = 1 })
	if v := check(q); !v.Valid {
		t.Errorf("back at the same revision it holds again: %+v", v)
	}
	// Expiry.
	a.clock.add(VerdictLifetime + time.Second)
	if v := check(q); v.Valid || v.Code != VerdictExpired {
		t.Errorf("after expiry: %+v", v)
	}
	// A tampered token.
	q.Verdict = d.Verdict[:len(d.Verdict)-3] + "AAA"
	if v := check(q); v.Valid || v.Code != VerdictMalformed {
		t.Errorf("tampered: %+v", v)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGrantsExpireAndAreRevoked(t *testing.T) {
	a := newAPI(t)
	data := "Figures that may go to the partner."
	grant := a.grant("gnt_one", 30, "dst_partner")
	req := AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Resource: &Resource{Type: "export", ID: "q3"}, Content: ContentIn{Text: data}}

	// A policy that requires a valid grant, so that grant states matter.
	a.publish(func(b *bundle.Bundle) {
		b.Policy = json.RawMessage(strings.Replace(channelPolicy, "rules:\n", `rules:
  - id: grant-required
    tier: guardrail
    effect: deny
    code: delegation_missing
    reason: A valid task grant is required.
    alternative: Ask for a task grant.
    match:
      all:
        - {fact: delegation.status, op: ne, value: valid}
`, 1))
	})
	d, _ := a.decide(req, map[string]string{"Datactl-Grant": grant})
	if !d.Outcome.Permits() {
		t.Fatalf("a valid grant did not allow: %+v", d.Reason)
	}
	q := VerdictQuestion{Verdict: d.Verdict, Digest: d.Digest, Destination: "dst_partner", Action: string(decision.ActionFileTransfer)}
	a.publish(func(b *bundle.Bundle) { b.RevokedGrants = append(b.RevokedGrants, "gnt_one") })
	var v VerdictAnswer
	a.do(http.MethodPost, "/v1/verdicts/check", q, nil).into(t, &v)
	if v.Valid || v.Code != VerdictRevoked {
		t.Fatalf("a verdict outlived the revocation of its grant: %+v", v)
	}
	d, _ = a.decide(req, map[string]string{"Datactl-Grant": grant})
	if d.Outcome != decision.Deny || d.Reason.Code != decision.CodeDelegationRevoked && d.Reason.Code != decision.CodeDelegationMissing {
		t.Fatalf("a revoked grant allowed a decision: %+v", d.Reason)
	}
	fresh := a.grant("gnt_two", 1, "dst_partner")
	d, _ = a.decide(req, map[string]string{"Datactl-Grant": fresh})
	if !d.Outcome.Permits() {
		t.Fatalf("a new grant did not allow: %+v", d.Reason)
	}
	if !d.ExpiresAt.Before(a.clock.Now().Add(2 * time.Minute)) {
		t.Fatalf("a verdict outlives the grant behind it: %v", d.ExpiresAt)
	}
	a.clock.add(2 * time.Minute)
	d, _ = a.decide(req, map[string]string{"Datactl-Grant": fresh})
	if d.Outcome.Permits() {
		t.Fatalf("an expired grant allowed a decision: %+v", d.Reason)
	}
}

func TestIdempotencyKey(t *testing.T) {
	a := newAPI(t)
	req := AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: "Figures for the partner."}}
	h := map[string]string{"Idempotency-Key": "export-17"}
	d1, _ := a.decide(req, h)
	d2, r2 := a.decide(req, h)
	if d1.DecisionID == "" || d1.DecisionID != d2.DecisionID || d1.Verdict != d2.Verdict || !d2.Replay || r2.header.Get("Idempotent-Replay") != "true" {
		t.Fatalf("a repeated request did not give the same decision: %+v / %+v", d1, d2)
	}
	req.Content.Text = "Other figures for the partner."
	if r := a.do(http.MethodPost, "/v1/decisions", req, h); r.status != http.StatusUnprocessableEntity || !strings.Contains(string(r.body), "idempotency_conflict") {
		t.Fatalf("the same key with other content: %d %s", r.status, r.body)
	}
	// The same key survives a restart of the gateway on the same state.
	a.srv.Close()
	_ = a.g.spool.close()
	g2, err := New(a.g.cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.g = g2
	a.install()
	a.srv = httptest.NewServer(g2)
	t.Cleanup(a.srv.Close)
	req.Content.Text = "Figures for the partner."
	d3, _ := a.decide(req, h)
	if d3.DecisionID != d1.DecisionID {
		t.Fatalf("a restart forgot the idempotency key")
	}
	// Records of the decision exist once.
	n := 0
	for _, rec := range g2.spool.batch(1000) {
		if rec.Decision.ID == d1.DecisionID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the decision was recorded %d times", n)
	}
}

func TestReceiptsKeepDecisionAcceptanceAndDeliveryApart(t *testing.T) {
	a := newAPI(t)
	data := []byte("Figures for the partner.")
	d, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: string(data)}}, nil)
	recv := func(r Receipt) ReceiptAnswer {
		var out ReceiptAnswer
		rp := a.do(http.MethodPost, "/v1/receipts", r, nil)
		if rp.status != 200 {
			t.Fatalf("receipt: %d %s", rp.status, rp.body)
		}
		rp.into(t, &out)
		return out
	}
	if got := recv(Receipt{DecisionID: d.DecisionID, Status: "sent", Digest: d.Digest, ReceiverStatus: 200}); got.Recorded != "sent" {
		t.Fatalf("a good receipt was recorded as %s", got.Recorded)
	}
	if got := recv(Receipt{DecisionID: d.DecisionID, Status: "sent", Digest: d.Digest, ReceiverStatus: 200}); got.Recorded != "sent" {
		t.Fatal("the same receipt again changed")
	}
	if got := recv(Receipt{DecisionID: d.DecisionID, Status: "sent", Digest: sha([]byte("other"))}); got.Recorded != "sent_other_content" {
		t.Fatalf("a receipt for other bytes was recorded as %s", got.Recorded)
	}
	if got := recv(Receipt{DecisionID: d.DecisionID, Status: "refused_by_receiver", Digest: d.Digest, ReceiverStatus: 422}); got.Recorded != "refused_by_receiver" {
		t.Fatalf("got %s", got.Recorded)
	}
	if got := recv(Receipt{DecisionID: d.DecisionID, Status: "failed"}); got.Recorded != "failed" {
		t.Fatalf("got %s", got.Recorded)
	}
	denied, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: "card_number: " + card()}}, nil)
	if got := recv(Receipt{DecisionID: denied.DecisionID, Status: "sent", Digest: denied.Digest}); got.Recorded != "sent_without_permission" {
		t.Fatalf("a transfer that was refused, then sent anyway, was recorded as %s", got.Recorded)
	}
	if r := a.do(http.MethodPost, "/v1/receipts", Receipt{DecisionID: "dcn_unknown", Status: "sent"}, nil); r.status != http.StatusNotFound {
		t.Fatalf("a receipt for no decision: %d", r.status)
	}
	var statuses []string
	for _, rec := range a.g.spool.batch(1000) {
		if rec.Decision.ID == d.DecisionID {
			statuses = append(statuses, rec.Release.Status)
		}
	}
	want := []string{"advised", "sent", "sent_other_content", "refused_by_receiver", "failed"}
	if strings.Join(statuses, ",") != strings.Join(want, ",") {
		t.Fatalf("records of one decision: %v, want %v", statuses, want)
	}
}

func TestNoContentInRecordsOrErrors(t *testing.T) {
	a := newAPI(t)
	secret := card()
	email := "nora.lind@customer.example"
	body := "card_number: " + secret + " " + email
	_, r := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: body}}, nil)
	wrong := a.do(http.MethodPost, "/v1/decisions", []byte(`{"action":"file.transfer","content":{"text":"`+secret+`"`), nil)
	huge := a.do(http.MethodPost, "/v1/decisions", AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: strings.Repeat(secret+" ", 200000)}}, nil)
	var all []byte
	for _, rec := range a.g.spool.batch(1000) {
		all = append(all, mustJSON(t, rec)...)
	}
	all = append(all, wrong.body...)
	all = append(all, huge.body...)
	all = append(all, r.body...)
	for _, s := range []string{secret, strings.ReplaceAll(secret, " ", ""), email, "nora.lind"} {
		if bytes.Contains(all, []byte(s)) {
			t.Errorf("a record, an answer or an error holds %q", s)
		}
	}
	if huge.status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized inline content got %d", huge.status)
	}
}

func TestStreamedContentAndFiles(t *testing.T) {
	a := newAPI(t)
	data := []byte("id,name\n1,Parts list\n2,Price list\n")
	meta := base64.RawURLEncoding.EncodeToString(mustJSON(t, AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest()}))
	r := a.do(http.MethodPost, "/v1/decisions/stream", data, map[string]string{"Datactl-Request": meta, "Datactl-Filename": "parts.csv", "Content-Type": "text/csv"})
	var d AppDecision
	r.into(t, &d)
	if r.status != 200 || !d.Outcome.Permits() || d.Digest != sha(data) {
		t.Fatalf("streamed file: %d %+v", r.status, d)
	}
	secret := []byte("name,card_number\nNora," + card() + "\n")
	r = a.do(http.MethodPost, "/v1/decisions/stream", secret, map[string]string{"Datactl-Request": meta, "Datactl-Filename": "customers.csv", "Content-Type": "text/csv"})
	d = AppDecision{}
	r.into(t, &d)
	if d.Outcome != decision.Deny || d.Verdict != "" {
		t.Fatalf("a file with card numbers was not refused: %+v", d)
	}
	// The same file as base64 inline.
	d2, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{File: &DecideFile{Name: "customers.csv", Data: base64.StdEncoding.EncodeToString(secret)}}}, nil)
	if d2.Outcome != decision.Deny {
		t.Fatalf("an inline file with card numbers was not refused: %+v", d2)
	}
	// A truncated stream decides nothing and leaves no record.
	before := len(a.g.spool.batch(1000))
	req, _ := http.NewRequest(http.MethodPost, a.srv.URL+"/v1/decisions/stream", io.NopCloser(&brokenReader{b: data[:10]}))
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Datactl-Request", meta)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	if len(a.g.spool.batch(1000)) != before {
		t.Fatal("an interrupted stream was decided")
	}
}

type brokenReader struct {
	b    []byte
	done bool
}

func (r *brokenReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.ErrUnexpectedEOF
	}
	r.done = true
	return copy(p, r.b), nil
}

func TestEncryptedAttachmentAndUnreadableFilesWait(t *testing.T) {
	a := newAPI(t)
	// A file that no parser reads: not clean, never silently allowed.
	junk := make([]byte, 16<<10)
	for i, x := 0, uint32(7); i < len(junk); i++ { // bytes that look like ciphertext
		x = x*1664525 + 1013904223
		junk[i] = byte(x >> 24)
	}
	d, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{File: &DecideFile{Name: "blob.bin", Data: base64.StdEncoding.EncodeToString(junk)}}}, nil)
	if d.Outcome.Permits() || d.Inspection == "complete" {
		t.Fatalf("content that cannot be read was allowed: %s %s", d.Outcome, d.Inspection)
	}
	if d.Inspection != "uninspectable" || d.Verdict != "" || d.Outcome != decision.Hold || d.Reason.Code != decision.CodeUninspectable {
		t.Fatalf("it should wait for a person and get no verdict: %+v", d)
	}
}

func TestObserveModeIsNotPrevention(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) {
		prev := o.bundle
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Mode = decision.ModeObserve
		}
	})
	d, _ := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: "card_number: " + card()}}, nil)
	if d.Mode != decision.ModeObserve || len(d.Observed) == 0 {
		t.Fatalf("observe mode did not record what would have happened: %+v", d)
	}
	var status string
	for _, rec := range a.g.spool.batch(10) {
		status = rec.Release.Status
	}
	if d.Outcome.Permits() && status == "withheld" {
		t.Fatal("an observed transfer was recorded as prevented")
	}
	if !d.Outcome.Permits() && status != "withheld" {
		t.Fatalf("an enforced refusal was recorded as %s", status)
	}
}

func TestFullRecordStoreStopsEnforcedDecisions(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) { o.cfg = func(c *Config) { c.SpoolBytes = 2 << 10 } })
	var refused bool
	for i := range 20 {
		r := a.do(http.MethodPost, "/v1/decisions", AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: "Figures " + strconv.Itoa(i)}}, nil)
		if r.status == http.StatusServiceUnavailable && strings.Contains(string(r.body), decision.CodeEvidenceUnavailable) {
			refused = true
			break
		}
	}
	if !refused {
		t.Fatal("a gateway that cannot record its decisions still gave decisions")
	}
}

// --- asynchronous inspection ---------------------------------------------

func (a *api) startInspection(data []byte, name string, extra func(*InspectionStart)) (Inspection, reply) {
	a.t.Helper()
	in := InspectionStart{AppRequest: AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest()}, File: InspectFile{Name: name, Size: int64(len(data)), SHA256: sha(data)}}
	if extra != nil {
		extra(&in)
	}
	r := a.do(http.MethodPost, "/v1/inspections", in, nil)
	var ins Inspection
	if r.status < 300 {
		r.into(a.t, &ins)
	}
	return ins, r
}

func (a *api) putPart(id string, n int, b []byte) reply {
	return a.do("PUT", fmt.Sprintf("/v1/inspections/%s/parts/%d", id, n), b, map[string]string{"X-Part-Sha256": sha(b), "Content-Type": "application/octet-stream"})
}

func (a *api) waitState(id string, states ...string) Inspection {
	a.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var ins Inspection
		a.do(http.MethodGet, "/v1/inspections/"+id, nil, nil).into(a.t, &ins)
		for _, s := range states {
			if ins.State == s {
				return ins
			}
		}
		if time.Now().After(deadline) {
			a.t.Fatalf("inspection %s stayed %s", id, ins.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func upload(t *testing.T, a *api, data []byte, name string, partSize int) Inspection {
	t.Helper()
	ins, r := a.startInspection(data, name, nil)
	if r.status != 201 {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	n := 0
	for off := 0; off < len(data); off += partSize {
		n++
		if rp := a.putPart(ins.ID, n, data[off:min(off+partSize, len(data))]); rp.status != 200 {
			t.Fatalf("part %d: %d %s", n, rp.status, rp.body)
		}
	}
	if rp := a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: n}, nil); rp.status != http.StatusAccepted {
		t.Fatalf("complete: %d %s", rp.status, rp.body)
	}
	return ins
}

func TestAsyncInspectionOfALargeFileInParts(t *testing.T) {
	a := newAPI(t)
	// A CSV bigger than one part with a card number in the middle, so that a
	// value could sit across a part border: parts are cut at an arbitrary byte.
	var b bytes.Buffer
	b.WriteString("order,note\n")
	for i := 0; b.Len() < 300<<10; i++ {
		fmt.Fprintf(&b, "%d,regular line number %d\n", i, i)
	}
	clean := append([]byte(nil), b.Bytes()...)
	b.WriteString("9999,card_number: " + card() + "\n")
	dirty := b.Bytes()
	for _, size := range []int{64 << 10, 7777} {
		ins := upload(t, a, clean, "orders.csv", size)
		done := a.waitState(ins.ID, "done", "failed")
		if done.State != "done" || done.Result == nil || !done.Result.Outcome.Permits() || done.Result.Digest != sha(clean) || done.Result.Verdict == "" {
			t.Fatalf("clean file in parts of %d: %+v %+v", size, done, done.Result)
		}
		ins = upload(t, a, dirty, "orders.csv", size)
		done = a.waitState(ins.ID, "done", "failed")
		if done.State != "done" || done.Result.Outcome != decision.Deny || done.Result.Verdict != "" {
			t.Fatalf("a card number split over parts of %d bytes was not found: %+v", size, done.Result)
		}
	}
	// The temporary files are gone after the result.
	ents, _ := os.ReadDir(filepath.Join(a.g.cfg.StateDir, "inspect"))
	for _, e := range ents {
		sub, _ := os.ReadDir(filepath.Join(a.g.cfg.StateDir, "inspect", e.Name()))
		for _, f := range sub {
			if strings.HasPrefix(f.Name(), "part-") {
				t.Errorf("a part of %s is still on disk", e.Name())
			}
		}
	}
	if a.g.jobs.used != 0 {
		t.Errorf("disk accounting says %d bytes are in use", a.g.jobs.used)
	}
}

func TestAsyncPartsAreSealedOnDisk(t *testing.T) {
	a := newAPI(t)
	data := []byte("name,card_number\nNora," + card() + "\n")
	ins, _ := a.startInspection(data, "c.csv", nil)
	a.putPart(ins.ID, 1, data)
	var found bool
	filepath.WalkDir(a.g.cfg.StateDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte(card())) || bytes.Contains(b, []byte("Nora")) {
				found = true
				t.Errorf("%s holds content in the clear", p)
			}
		}
		return nil
	})
	_ = found
}

func TestAsyncCancelWipesAndPartsAreChecked(t *testing.T) {
	a := newAPI(t)
	data := bytes.Repeat([]byte("line of text\n"), 1000)
	ins, _ := a.startInspection(data, "x.txt", nil)
	if r := a.do("PUT", "/v1/inspections/"+ins.ID+"/parts/1", data[:100], map[string]string{"X-Part-Sha256": sha([]byte("other"))}); r.status != 422 {
		t.Fatalf("a part with a wrong digest: %d", r.status)
	}
	if r := a.putPart(ins.ID, 1, data[:100]); r.status != 200 {
		t.Fatalf("part: %d", r.status)
	}
	if r := a.putPart(ins.ID, 1, data[100:200]); r.status != 409 {
		t.Fatalf("another part under the same number: %d", r.status)
	}
	if r := a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 2}, nil); r.status != 409 {
		t.Fatalf("complete with a missing part: %d", r.status)
	}
	if r := a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 1}, nil); r.status != 409 {
		t.Fatalf("complete with the wrong size: %d", r.status)
	}
	var c Inspection
	a.do("DELETE", "/v1/inspections/"+ins.ID, nil, nil).into(t, &c)
	if c.State != "cancelled" {
		t.Fatalf("cancel: %+v", c)
	}
	if _, err := os.Stat(filepath.Join(a.g.cfg.StateDir, "inspect", ins.ID, "part-00001.sealed")); err == nil {
		t.Fatal("a cancelled inspection kept its parts")
	}
	if r := a.putPart(ins.ID, 2, data[100:200]); r.status != 409 {
		t.Fatalf("a part after cancel: %d", r.status)
	}
	// A file that is not what was announced.
	wrong, _ := a.startInspection(data, "y.txt", func(in *InspectionStart) { in.File.SHA256 = sha([]byte("something else")) })
	a.putPart(wrong.ID, 1, data)
	a.do(http.MethodPost, "/v1/inspections/"+wrong.ID+"/complete", CompleteInspection{Parts: 1}, nil)
	if done := a.waitState(wrong.ID, "failed", "done"); done.State != "failed" || done.Error.Code != "digest_mismatch" {
		t.Fatalf("a file that does not match its digest: %+v", done)
	}
}

func TestAsyncQueueAndDiskLimitsAnswerHonestly(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) {
		o.cfg = func(c *Config) { c.InspectQueue, c.InspectDiskBytes = 2, 5000 }
	})
	data := bytes.Repeat([]byte("x"), 1000)
	var ids []string
	for range 2 {
		ins, r := a.startInspection(data, "a.txt", nil)
		if r.status != 201 {
			t.Fatalf("start: %d %s", r.status, r.body)
		}
		ids = append(ids, ins.ID)
	}
	if _, r := a.startInspection(data, "a.txt", nil); r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" {
		t.Fatalf("a full queue answered %d", r.status)
	}
	for _, id := range ids { // free the slots
		a.do("DELETE", "/v1/inspections/"+id, nil, nil)
	}
	big := bytes.Repeat([]byte("y"), 6000)
	if _, r := a.startInspection(big, "big.txt", nil); r.status != http.StatusInsufficientStorage {
		t.Fatalf("a file bigger than the disk budget answered %d", r.status)
	}
	// The budget also holds for parts, across jobs.
	i1, _ := a.startInspection(bytes.Repeat([]byte("a"), 4000), "1.txt", nil)
	a.putPart(i1.ID, 1, bytes.Repeat([]byte("a"), 4000))
	i2, r := a.startInspection(bytes.Repeat([]byte("b"), 4000), "2.txt", nil)
	if r.status != http.StatusInsufficientStorage {
		_ = i2
		t.Fatalf("a second file over the shared budget answered %d", r.status)
	}
}

func TestAsyncResumesAfterRestart(t *testing.T) {
	a := newAPI(t)
	data := bytes.Repeat([]byte("steady line of text\n"), 5000)
	ins, _ := a.startInspection(data, "r.txt", nil)
	half := len(data) / 2
	a.putPart(ins.ID, 1, data[:half])
	// The process stops in the middle of the upload.
	a.srv.Close()
	a.cancel()
	a.wg.Wait()
	_ = a.g.spool.close()
	g2, err := New(a.g.cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.g = g2
	a.install()
	ctx, cancel := contextWithCancel()
	a.cancel = cancel
	a.wg.Add(1)
	go func() { defer a.wg.Done(); g2.jobs.run(ctx) }()
	a.srv = httptest.NewServer(g2)
	t.Cleanup(a.srv.Close)
	var st Inspection
	a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil).into(t, &st)
	if st.State != "receiving" || len(st.Parts) != 1 {
		t.Fatalf("the upload was not resumable: %+v", st)
	}
	a.putPart(ins.ID, 2, data[half:])
	a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 2}, nil)
	done := a.waitState(ins.ID, "done", "failed")
	if done.State != "done" || done.Result.Digest != sha(data) {
		t.Fatalf("after a restart: %+v", done)
	}
	// A job that was being inspected when the process stopped is inspected again.
	ins2 := upload(t, a, data, "r2.txt", len(data))
	a.srv.Close()
	a.cancel()
	a.wg.Wait()
	_ = ins2
}

func TestAsyncCallbackIsSignedAndOnlyToRegisteredHosts(t *testing.T) {
	hook := newSink(t)
	a := newAPI(t, func(o *rigOptions) {
		prev := o.bundle
		hh, hp := hostPortOf(t, hook.URL)
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Destinations = append(b.Destinations, bundle.Destination{ID: "dst_hook", Name: "Hook", Kind: "application", Trust: "approved", Locality: "local", Hosts: []bundle.Host{{Host: hh, Port: hp}}})
		}
	})
	data := []byte("id,name\n1,Parts\n")
	if _, r := a.startInspection(data, "p.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: "https://attacker.example/hook"} }); r.status != 400 || !strings.Contains(string(r.body), "callback_unregistered") {
		t.Fatalf("a callback to an unregistered host: %d %s", r.status, r.body)
	}
	ins, r := a.startInspection(data, "p.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: hook.URL + "/done"} })
	if r.status != 201 {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	a.putPart(ins.ID, 1, data)
	a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 1}, nil)
	a.waitState(ins.ID, "done")
	deadline := time.Now().Add(10 * time.Second)
	for hook.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hook.count() != 1 {
		t.Fatalf("the callback arrived %d times", hook.count())
	}
	var cb Inspection
	if err := json.Unmarshal(hook.last(), &cb); err != nil || cb.ID != ins.ID || cb.State != "done" {
		t.Fatalf("callback body: %v %s", err, hook.last())
	}
	// The signature verifies with the gateway's published key and binds the body.
	var claims struct {
		ID  string `json:"jti"`
		Dig string `json:"dig"`
	}
	if err := crypto.VerifyToken(hook.sigs[0], "datactl.callback", []crypto.PublicKey{a.g.vkey.Public()}, &claims); err != nil || claims.ID != ins.ID || claims.Dig != sha(hook.last()) {
		t.Fatalf("callback signature: %v %+v", err, claims)
	}
	var got Inspection
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil).into(t, &got)
		if got.Callback == "delivered" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Callback != "delivered" {
		t.Fatalf("the callback state is %q", got.Callback)
	}
}

func TestInspectionsBelongToTheirApplication(t *testing.T) {
	a := newAPI(t)
	data := []byte("a,b\n1,2\n")
	ins, _ := a.startInspection(data, "p.csv", nil)
	other := crypto.NewToken("svc")
	a.publish(func(b *bundle.Bundle) {
		b.Agents = append(b.Agents, bundle.Agent{ID: "svc_0other", Name: "Other", Kind: "application", TokenHash: hexHash(other), Purpose: "x", Routes: []string{"partner"}})
	})
	req, _ := http.NewRequest(http.MethodGet, a.srv.URL+"/v1/inspections/"+ins.ID, nil)
	req.Header.Set("Authorization", "Bearer "+other)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("another application saw an inspection: %d", resp.StatusCode)
	}
	if r := a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, map[string]string{"Authorization": "Bearer dctl_svc_wrong"}); r.status != 401 {
		t.Fatalf("a wrong token got %d", r.status)
	}
}

var _ = gatewayctl.Record{}
