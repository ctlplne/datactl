package export_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/export"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// siem is a receiver that keeps what it was sent.
type siem struct {
	*httptest.Server
	mu       sync.Mutex
	requests []request
	answer   func(w http.ResponseWriter, r *http.Request, body []byte) bool
}

type request struct {
	path, authorization string
	body                []byte
}

func newSIEM(t *testing.T) *siem {
	s := &siem{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		answer := s.answer
		s.mu.Unlock()
		if answer != nil && answer(w, r, body) {
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, request{r.URL.RequestURI(), r.Header.Get("Authorization"), body})
		s.mu.Unlock()
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *siem) set(answer func(w http.ResponseWriter, r *http.Request, body []byte) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *siem) all() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]request(nil), s.requests...)
}

// events returns the plain events received, in order.
func (s *siem) events(t *testing.T) []export.Event {
	t.Helper()
	var out []export.Event
	for _, r := range s.all() {
		var b struct{ Events []export.Event }
		if err := json.Unmarshal(r.body, &b); err != nil {
			t.Fatalf("%v: %s", err, r.body)
		}
		out = append(out, b.Events...)
	}
	return out
}

func (s *siem) ca() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

type world struct {
	dbtest.Env
	t      *testing.T
	km     *keys.Manager
	svc    *export.Service
	tenant ids.UUID
	skew   time.Duration
}

func newWorld(t *testing.T) *world {
	w := &world{Env: dbtest.New(t), t: t}
	root, _ := crypto.GenerateKey()
	var err error
	if w.km, err = keys.New(root); err != nil {
		t.Fatal(err)
	}
	w.tenant = w.RunsHost(t, w.NewTenant(t, "halden"))
	w.svc = w.service()
	return w
}

// service is one server process.
func (w *world) service() *export.Service {
	return &export.Service{DB: w.DB, Keys: w.km, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Instance: "i1", Batch: 3,
		Now: func() time.Time { return time.Now().Add(w.skew) }}
}

func (w *world) admin(tenant ids.UUID) *authn.Principal {
	return &authn.Principal{Kind: "user", Tenant: tenant, ID: ids.New(), Access: authz.Resolve([]authz.Binding{{Role: "tenant_admin", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
}

func (w *world) stream(tenant ids.UUID, in export.Input) ids.UUID {
	w.t.Helper()
	if in.Name == "" {
		in.Name = "siem " + ids.New().String()
	}
	if in.Classes == nil {
		in.Classes = []string{"audit"}
	}
	x, err := w.svc.Create(context.Background(), w.admin(tenant), in)
	if err != nil {
		w.t.Fatal(err)
	}
	id, err := ids.Parse("exs", x.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *world) status(id ids.UUID) *export.Stream {
	w.t.Helper()
	x, err := w.svc.Get(context.Background(), w.admin(w.tenant), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return x
}

func record(ctx context.Context, tx db.Tx, tenant ids.UUID, n int) error {
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "test.happened", Outcome: audit.Success, Target: audit.Target{Type: "thing", ID: "n" + strconv.Itoa(n)}})
}

func (w *world) happen(tenant ids.UUID, numbers ...int) {
	w.t.Helper()
	for _, n := range numbers {
		if err := w.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error { return record(ctx, tx, tenant, n) }); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) deliver(s *export.Service) {
	w.t.Helper()
	if err := s.Deliver(context.Background(), w.tenant); err != nil {
		w.t.Fatal(err)
	}
}

// until delivers again and again until the condition holds. An event waits
// while any transaction of the database server that is older than it still
// runs, and other tests use the same server.
func (w *world) until(s *export.Service, done func() bool) {
	w.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		w.deliver(s)
		if done() {
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatal("the events never came through")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (w *world) drain(s *export.Service, id ids.UUID) {
	w.t.Helper()
	w.until(s, func() bool { return w.status(id).Waiting == 0 })
}

func (w *world) kept() (n int) {
	w.t.Helper()
	if err := w.DB.ReadTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&n)
	}); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// targets lists what the events are about, without the administrator's own
// actions on streams.
func targets(events []export.Event) string {
	var out []string
	for _, e := range events {
		if id, _ := e.Data["target_id"].(string); e.Data["action"] == "test.happened" {
			out = append(out, id)
		}
	}
	return strings.Join(out, " ")
}

func TestNothingIsKeptWhileNobodyWantsIt(t *testing.T) {
	w := newWorld(t)
	w.happen(w.tenant, 1, 2, 3)
	if n := w.kept(); n != 0 {
		t.Fatalf("%d events wait for nobody", n)
	}
	s := newSIEM(t)
	w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca(), Classes: []string{"decision"}})
	w.happen(w.tenant, 4)
	if n := w.kept(); n != 0 {
		t.Fatalf("%d events of a class that no stream takes", n)
	}
}

func TestEventsArriveInOrderAndAgainAfterACrash(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	other := w.NewTenant(t, "other")
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca(), Token: "tok-" + strconv.Itoa(1234)})
	w.happen(w.tenant, 1, 2, 3, 4, 5, 6, 7)
	w.happen(other, 99)
	// The server dies after the receiver took the second batch, before it
	// could note that.
	ctx, die := context.WithCancel(context.Background())
	var n int
	var seen []request
	s.set(func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
		if n++; n == 2 {
			seen = append(seen, request{body: body})
			die()
			<-r.Context().Done()
			return true
		}
		return false
	})
	for deadline := time.Now().Add(time.Minute); ctx.Err() == nil; time.Sleep(20 * time.Millisecond) {
		err := w.svc.Deliver(ctx, w.tenant)
		if ctx.Err() != nil && err == nil {
			t.Fatal("the delivery went on after the server stopped")
		}
		if time.Now().After(deadline) {
			t.Fatal("nothing was sent")
		}
	}
	s.set(nil)
	// Another process takes over once the lease of the dead one has run out.
	restarted := w.service()
	w.deliver(restarted)
	first := len(s.events(t))
	w.skew = 3 * time.Minute
	w.drain(restarted, id)
	if first != 3 {
		t.Fatalf("a second server took a stream that another held: %d events", first)
	}
	if got := targets(s.events(t)); got != "n1 n2 n3 n4 n5 n6 n7" {
		t.Fatalf("received %q", got)
	}
	if !strings.Contains(string(seen[0].body), `"n3"`) && !strings.Contains(string(seen[0].body), `"n4"`) {
		t.Fatalf("the lost batch %s", seen[0].body)
	}
	if got := s.all()[0].authorization; got != "Bearer tok-1234" {
		t.Fatalf("authorization %q", got)
	}
	x := w.status(id)
	if x.Waiting != 0 || x.LagSeconds != 0 || !x.HasToken || x.LastSuccess == nil {
		t.Fatalf("status %+v", x)
	}
	seenIDs := map[string]bool{}
	for _, e := range s.events(t) {
		if seenIDs[e.ID] {
			t.Fatalf("event %s twice without a reason", e.ID)
		}
		seenIDs[e.ID] = true
	}
	// Nothing of the other organisation.
	for _, r := range s.all() {
		if strings.Contains(string(r.body), "n99") {
			t.Fatal("another organisation's event arrived")
		}
	}
	// Replay from the start of the kept events.
	before := len(s.events(t))
	if _, err := w.svc.Replay(context.Background(), w.admin(w.tenant), id, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.drain(restarted, id)
	if got := s.events(t)[before:]; !strings.HasPrefix(targets(got), "n1 n2 n3 n4 n5 n6 n7") {
		t.Fatalf("replay sent %q", targets(got))
	}
}

func TestABrokenReceiverHoldsNothingUpAndItsLagShows(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	s.set(func(rw http.ResponseWriter, _ *http.Request, _ []byte) bool {
		http.Error(rw, "secret echo "+strconv.Itoa(42), http.StatusServiceUnavailable)
		return true
	})
	w.happen(w.tenant, 1, 2)
	w.until(w.svc, func() bool { return w.status(id).Attempts > 0 })
	w.skew = 90 * time.Second
	x := w.status(id)
	if x.Waiting < 2 || x.LagSeconds < 80 || x.LastError != "http_503" || x.Attempts != 1 || x.NextAttempt == nil {
		t.Fatalf("status %+v", x)
	}
	// Writers go on while a request hangs.
	release := make(chan struct{})
	arrived := make(chan struct{}, 10)
	s.set(func(http.ResponseWriter, *http.Request, []byte) bool {
		arrived <- struct{}{}
		<-release
		return false
	})
	done := make(chan error)
	go func() {
		var err error
		for deadline := time.Now().Add(time.Minute); err == nil && len(arrived) == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			err = w.svc.Deliver(context.Background(), w.tenant)
		}
		done <- err
	}()
	select {
	case <-arrived:
		arrived <- struct{}{}
	case <-time.After(time.Minute):
		t.Fatal("nothing was sent")
	}
	w.happen(w.tenant, 3)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.set(nil)
	w.skew = 10 * time.Minute
	w.drain(w.svc, id)
	if got := targets(s.events(t)); got != "n1 n2 n3" {
		t.Fatalf("received %q", got)
	}
}

// An event of a transaction that is still running must not be passed over when
// a later one commits first.
func TestAnEventThatCommitsLateIsNotPassed(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca(), Classes: []string{"case", "audit"}})
	w.drain(w.svc, id)
	wrote, commit := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(commit) })
	defer release() // a failure must not leave the transaction open
	done := make(chan error, 1)
	go func() {
		done <- w.DB.InTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
			// Only the event, not the audit chain, whose lock would hold the
			// second writer back.
			if _, err := tx.Exec(ctx, "INSERT INTO outbox (tenant_id, class, payload) VALUES ($1, 'case', '{\"target_id\":\"slow\",\"action\":\"test.happened\"}')", w.tenant.String()); err != nil {
				return err
			}
			close(wrote)
			<-commit
			return nil
		})
	}()
	<-wrote
	w.happen(w.tenant, 2)
	w.deliver(w.svc)
	if got := targets(s.events(t)); got != "" {
		t.Fatalf("sent %q while an older transaction was running", got)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.drain(w.svc, id)
	if got := targets(s.events(t)); got != "slow n2" {
		t.Fatalf("received %q", got)
	}
}

func TestWhatIsKeptIsBounded(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	s.set(func(rw http.ResponseWriter, _ *http.Request, _ []byte) bool {
		rw.WriteHeader(http.StatusInternalServerError)
		return true
	})
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	w.svc.MaxEvents = 10
	for i := range 25 {
		w.happen(w.tenant, i)
	}
	before := w.kept()
	if _, err := w.svc.Prune(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if n := w.kept(); n != 10 {
		t.Fatalf("%d of %d events kept", n, before)
	}
	if x := w.status(id); x.Dropped != int64(before-10) || x.DroppedAt == nil {
		t.Fatalf("the loss is not shown: %+v", x)
	}
	// By age, too.
	w.skew = 31 * 24 * time.Hour
	if _, err := w.svc.Prune(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if n := w.kept(); n != 0 {
		t.Fatalf("%d old events kept", n)
	}
	// Delivered events stay a week for a replay, then go.
	s.set(nil)
	w.skew = 0
	w.happen(w.tenant, 100)
	w.skew = time.Hour
	w.drain(w.svc, id)
	if _, err := w.svc.Prune(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if n := w.kept(); n != 1 {
		t.Fatalf("%d events kept for a replay", n)
	}
	w.skew = 8 * 24 * time.Hour
	if _, err := w.svc.Prune(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if n := w.kept(); n != 0 {
		t.Fatalf("%d delivered events kept beyond the week", n)
	}
}

func TestAGuestCannotSendToTheHost(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	guest := w.NewTenant(t, "guest")
	id := w.stream(guest, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	w.happen(guest, 1)
	var x *export.Stream
	for deadline := time.Now().Add(time.Minute); (x == nil || x.Attempts == 0) && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := w.svc.Deliver(context.Background(), guest); err != nil {
			t.Fatal(err)
		}
		var err error
		if x, err = w.svc.Get(context.Background(), w.admin(guest), id); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.all()) != 0 || x.LastError != "destination_refused" {
		t.Fatalf("a guest reached the host: %d requests, %+v", len(s.all()), x)
	}
}

func TestSplunkAndSentinel(t *testing.T) {
	w := newWorld(t)
	splunk, azure := newSIEM(t), newSIEM(t)
	splunk.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		splunk.mu.Lock()
		splunk.requests = append(splunk.requests, request{r.URL.RequestURI(), r.Header.Get("Authorization"), body})
		splunk.mu.Unlock()
		_, _ = rw.Write([]byte(`{"text":"Success","code":0}`))
		return true
	})
	azure.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path == "/token" {
			if !strings.Contains(string(body), "grant_type=client_credentials") || !strings.Contains(string(body), "scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default") {
				rw.WriteHeader(http.StatusBadRequest)
				return true
			}
			_, _ = rw.Write([]byte(`{"access_token":"granted"}`))
			return true
		}
		azure.mu.Lock()
		azure.requests = append(azure.requests, request{r.URL.RequestURI(), r.Header.Get("Authorization"), body})
		azure.mu.Unlock()
		rw.WriteHeader(http.StatusNoContent)
		return true
	})
	w.stream(w.tenant, export.Input{Format: "splunk_hec", Address: splunk.URL + "/services/collector/event", CAPEM: splunk.ca(), Token: "hec"})
	w.stream(w.tenant, export.Input{Format: "sentinel", Address: azure.URL, CAPEM: azure.ca(), Token: "client-secret", OCSF: true,
		Settings: export.Settings{EntraID: "dir", ClientID: "app", RuleID: "dcr-1", Stream: "Custom-Datactl_CL", TokenURL: azure.URL + "/token"}})
	w.happen(w.tenant, 1)
	w.until(w.svc, func() bool { return len(splunk.all()) > 0 && len(azure.all()) > 0 })
	hec := splunk.all()
	if len(hec) == 0 || hec[0].authorization != "Splunk hec" {
		t.Fatalf("splunk %+v", hec)
	}
	dec := json.NewDecoder(strings.NewReader(string(hec[0].body)))
	var first struct {
		Time       float64
		Sourcetype string
		Event      export.Event
	}
	if err := dec.Decode(&first); err != nil || first.Time == 0 || first.Sourcetype != "datactl:audit" || first.Event.ID == "" {
		t.Fatalf("%v %s", err, hec[0].body)
	}
	got := azure.all()
	if len(got) == 0 || got[0].authorization != "Bearer granted" || got[0].path != "/dataCollectionRules/dcr-1/streams/Custom-Datactl_CL?api-version=2023-01-01" {
		t.Fatalf("sentinel %+v", got)
	}
	var rows []struct {
		TimeGenerated, Class string
		Event                map[string]any
	}
	if err := json.Unmarshal(got[0].body, &rows); err != nil || rows[0].TimeGenerated == "" || rows[0].Event["class_uid"] != float64(6003) {
		t.Fatalf("%v %s", err, got[0].body)
	}
}

func TestSyslogOverTLS(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t) // for its certificate
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: s.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	messages := make(chan string, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					// Octet counting: the length, a space, that many bytes.
					length, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, err := strconv.Atoi(strings.TrimSpace(length))
					if err != nil {
						return
					}
					msg := make([]byte, n)
					if _, err := io.ReadFull(r, msg); err != nil {
						return
					}
					messages <- string(msg)
				}
			}(c)
		}
	}()
	id := w.stream(w.tenant, export.Input{Format: "syslog", Address: l.Addr().String(), CAPEM: s.ca()})
	w.happen(w.tenant, 1)
	w.drain(w.svc, id)
	var got []string
	for len(messages) > 0 {
		got = append(got, <-messages)
	}
	if x := w.status(id); x.Waiting != 0 || len(got) == 0 {
		t.Fatalf("status %+v, %d messages", x, len(got))
	}
	m := got[len(got)-1]
	if !strings.HasPrefix(m, "<110>1 ") || !strings.Contains(m, " datactl datactl i1 audit - \ufeff{") || !strings.Contains(m, `"n1"`) {
		t.Fatalf("message %q", m)
	}
}

func TestOnlyAdministratorsChooseDestinations(t *testing.T) {
	w := newWorld(t)
	analyst := &authn.Principal{Kind: "user", Tenant: w.tenant, ID: ids.New(), Access: authz.Resolve([]authz.Binding{{Role: "security_analyst", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
	if _, err := w.svc.Create(context.Background(), analyst, export.Input{Name: "x", Format: "https", Address: "https://siem.example", Classes: []string{"audit"}}); !errors.Is(err, export.ErrDenied) {
		t.Fatalf("an analyst made a stream: %v", err)
	}
	for _, in := range []export.Input{
		{Format: "https", Address: "http://siem.example"},
		{Format: "https", Address: "https://user:pw@siem.example"},
		{Format: "syslog", Address: "siem.example"},
		{Format: "sentinel", Address: "https://x.ingest.monitor.azure.com"},
		{Format: "https", Address: "https://siem.example", TokenRef: "env:HOME"},
	} {
		in.Name, in.Classes = "bad", []string{"audit"}
		if _, err := w.svc.Create(context.Background(), w.admin(w.tenant), in); err == nil {
			t.Errorf("accepted %+v", in)
		}
	}
	// A token given for one address does not follow to another.
	id := w.stream(w.tenant, export.Input{Name: "moved", Format: "https", Address: "https://one.example", Token: "first"})
	x, err := w.svc.Update(context.Background(), w.admin(w.tenant), id, export.Input{Name: "moved", Format: "https", Address: "https://two.example", Classes: []string{"audit"}})
	if err != nil || x.HasToken {
		t.Fatalf("the token followed to another address: %+v, %v", x, err)
	}
}

func TestStreamCredentialEdits(t *testing.T) {
	w := newWorld(t)
	first, second := newSIEM(t), newSIEM(t)
	admin := w.admin(w.tenant)
	const variable = "DATACTL_SECRET_TEST_EXPORT"
	ref := "env:" + variable
	value := crypto.NewToken("test")
	t.Setenv(variable, value)
	base := export.Input{Name: "audit", Format: "https", Address: first.URL, CAPEM: first.ca(), Classes: []string{"audit"}}
	initial := base
	initial.TokenRef = ref
	id := w.stream(w.tenant, initial)
	edit := func(in export.Input, wantToken bool) {
		t.Helper()
		got, err := w.svc.Update(t.Context(), admin, id, in)
		if err != nil {
			t.Fatal(err)
		}
		if got.HasToken != wantToken || got.Paused != in.Paused {
			t.Errorf("after edit has_token=%t paused=%t, want %t and %t", got.HasToken, got.Paused, wantToken, in.Paused)
		}
	}
	// Check every batch at the receiver, including events queued while paused.
	// A new service must obtain its credential from the persisted stream.
	deliver := func(dst *siem, want string) {
		t.Helper()
		before := len(dst.all())
		w.happen(w.tenant, 1)
		w.drain(w.service(), id)
		got := dst.all()[before:]
		if len(got) == 0 {
			t.Fatal("no delivery to the configured receiver")
		}
		for _, r := range got {
			if r.authorization != want {
				t.Error("receiver observed the wrong authorization after the edit")
				break
			}
		}
	}
	deliver(first, "Bearer "+value)
	paused := base
	paused.Paused = true
	edit(paused, true)
	n := len(first.all())
	w.happen(w.tenant, 2)
	w.deliver(w.svc)
	if len(first.all()) != n || w.status(id).Waiting == 0 {
		t.Fatal("pause failed to hold delivery")
	}
	// A reference must remain a reference, so rotation during a pause works.
	rotated := crypto.NewToken("test")
	t.Setenv(variable, rotated)
	edit(base, true)
	deliver(first, "Bearer "+rotated)
	if targets(first.events(t)) != "n1 n2 n1" {
		t.Error("missing or repeated event across pause and resume")
	}

	// Replace a reference with a sealed value and then switch back.
	sealed := base
	sealed.Token = crypto.NewToken("test")
	edit(sealed, true)
	edit(paused, true)
	edit(base, true)
	deliver(first, "Bearer "+sealed.Token)
	edit(initial, true)
	deliver(first, "Bearer "+rotated)

	// Change one part of the destination at a time. Both credential forms
	// must be cleared unless a replacement accompanies the edit.
	extra, err := crypto.NewSelfSignedTLS([]string{"siem.example"}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []export.Input{sealed, initial} {
		edit(credential, true)
		moved := base
		moved.Address = second.URL
		edit(moved, false)
		deliver(second, "")

		splunk := credential
		splunk.Format = "splunk_hec"
		edit(splunk, true)
		edit(base, false)
		deliver(first, "")

		withSettings := credential
		withSettings.Settings.TokenURL = second.URL
		edit(withSettings, true)
		edit(base, false)
		deliver(first, "")

		edit(credential, true)
		trust := base
		trust.CAPEM += string(extra.CAPEM)
		edit(trust, false)
		deliver(first, "")
	}
	replacement := base
	replacement.Address, replacement.Token = second.URL, crypto.NewToken("test")
	edit(replacement, true)
	deliver(second, "Bearer "+replacement.Token)
}

// Exercise the wire representation. Two editors with the same copy must
// never both save, including when their servers have the same time.
func TestStaleStreamEditCannotUndoAnotherAdministratorsPause(t *testing.T) {
	w := newWorld(t)
	first, second := w.admin(w.tenant), w.admin(w.tenant)
	peer := w.service()
	now := time.Now().UTC().Truncate(time.Microsecond)
	w.svc.Now = func() time.Time { return now }
	peer.Now = w.svc.Now
	dst := newSIEM(t)
	base := export.Input{Name: "original", Format: "https", Address: dst.URL, CAPEM: dst.ca(), Classes: []string{"audit"}}
	id := w.stream(w.tenant, base)
	edit := func(paused bool, name string) export.Input {
		t.Helper()
		in := base
		in.Paused, in.Name = paused, name
		stamp, err := json.Marshal(map[string]any{"if_updated_at": now})
		if err != nil || json.Unmarshal(stamp, &in) != nil {
			t.Fatal("cannot prepare the conditional edit")
		}
		return in
	}
	if _, err := peer.Update(t.Context(), second, id, edit(true, "hold")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Update(t.Context(), first, id, edit(false, "stale")); !errors.Is(err, export.ErrChanged) {
		t.Error("stale edit did not return the stream conflict")
	}
	w.happen(w.tenant, 1)
	w.deliver(w.svc)
	x := w.status(id)
	if len(dst.all()) > 0 || !x.Paused || x.Name != "hold" || x.Waiting == 0 {
		t.Error("a stale save changed the paused destination or released queued events")
	}
	page, err := peer.List(t.Context(), second)
	if err != nil || len(page) != 1 || !page[0].UpdatedAt.Equal(x.UpdatedAt) || !x.UpdatedAt.After(now) {
		t.Fatal("list and detail must report the same advanced revision")
	}
	base.IfUpdatedAt = &x.UpdatedAt
	next, err := w.svc.Update(t.Context(), first, id, base)
	if err != nil || next.Paused || !next.UpdatedAt.After(x.UpdatedAt) {
		t.Fatal("a refreshed editor could not resume delivery")
	}
	w.drain(w.svc, id)
	if len(dst.all()) == 0 || !w.status(id).UpdatedAt.Equal(next.UpdatedAt) {
		t.Error("delivery should advance the cursor without changing the configuration revision")
	}
}
