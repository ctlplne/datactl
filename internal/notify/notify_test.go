package notify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
)

func (w *world) webhook(name string, r *recv, secret string, extra ...func(*notify.Settings)) ids.UUID {
	w.t.Helper()
	s := notify.Settings{URL: r.URL + "/hook", AllowCleartext: true, AllowPrivate: true}
	for _, f := range extra {
		f(&s)
	}
	secrets := map[string]string{}
	if secret != "" {
		secrets["signing"] = secret
	}
	c, _ := w.createChannel(notify.ChannelInput{Kind: "webhook", Name: name, Scope: "shared", Settings: s, Secrets: secrets})
	return chanUUID(w.t, c.ID)
}

func caseMsg(ch ids.UUID, key string) notify.Message {
	return notify.Message{Channel: ch, Key: key, Subject: "Case needs a decision", Text: "Two people can read the payroll export.", Link: "/cases/cas_01", Ref: notify.Ref{Type: "case", ID: "cas_01"}, Severity: "high"}
}

func TestInboxIsPrivateAndTruthful(t *testing.T) {
	w := newWorld(t)
	ana := w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	omar := w.admin.Join("omar@halden.example", apitest.Role("viewer"))
	anaID, omarID := w.userID("ana@halden.example"), w.userID("omar@halden.example")

	var first ids.UUID
	for i := range 5 {
		id := w.enqueue(notify.Message{Recipient: anaID, Key: fmt.Sprintf("k%d", i), Subject: fmt.Sprintf("Message %d", i), Text: "text", Link: "/cases/cas_1", Severity: "medium"})
		if i == 0 {
			first = id
		}
	}
	// the same key stores and sends once
	if again := w.enqueue(notify.Message{Recipient: anaID, Key: "k0", Subject: "Message 0", Text: "text", Severity: "medium"}); again != first {
		t.Fatalf("the same key made a second message: %s and %s", again, first)
	}
	w.enqueue(notify.Message{Recipient: omarID, Key: "k0", Subject: "For Omar", Text: "private", Severity: "low"})

	var page struct {
		Page struct {
			Items []notify.InboxItem
			Next  string
		} `json:"page"`
		Unread int `json:"unread"`
	}
	ana.Must("GET", "/api/v1/notify/inbox?limit=2", nil, &page)
	if page.Unread != 5 || len(page.Page.Items) != 2 || page.Page.Next == "" || page.Page.Items[0].Subject != "Message 4" || page.Page.Items[0].State != "delivered" {
		t.Fatalf("first page: %+v", page)
	}
	ana.Must("GET", "/api/v1/notify/inbox?limit=10&after="+page.Page.Next, nil, &page)
	if len(page.Page.Items) != 3 || page.Page.Items[0].Subject != "Message 2" {
		t.Fatalf("second page: %+v", page.Page.Items)
	}
	for _, it := range page.Page.Items {
		if strings.Contains(it.Subject, "Omar") {
			t.Fatal("Ana sees a message of Omar")
		}
	}
	// somebody else's message looks like none
	var omarPage struct {
		Page struct{ Items []notify.InboxItem }
	}
	omar.Must("GET", "/api/v1/notify/inbox", nil, &omarPage)
	if len(omarPage.Page.Items) != 1 {
		t.Fatalf("Omar has %d messages", len(omarPage.Page.Items))
	}
	if st, code := omar.Do("POST", "/api/v1/notify/inbox/"+ids.Format("ntf", first)+"/read", nil, nil); st != 404 || code != "not_found" {
		t.Fatalf("Omar read Ana's message: %d %s", st, code)
	}
	if d := w.delivery(first); d.State != notify.Delivered {
		t.Fatalf("state %s after another person tried to read it", d.State)
	}

	var item notify.InboxItem
	ana.Must("POST", "/api/v1/notify/inbox/"+ids.Format("ntf", first)+"/read", nil, &item)
	ana.Must("POST", "/api/v1/notify/inbox/"+ids.Format("ntf", first)+"/read", nil, &item) // safe to repeat
	if item.State != "read" || item.ReadAt == nil {
		t.Fatalf("%+v", item)
	}
	ana.Must("GET", "/api/v1/notify/inbox?unread=true", nil, &page)
	if page.Unread != 4 || len(page.Page.Items) != 4 {
		t.Fatalf("unread %d, listed %d", page.Unread, len(page.Page.Items))
	}
	var all struct{ Marked int }
	ana.Must("POST", "/api/v1/notify/inbox/read-all", nil, &all)
	if all.Marked != 4 {
		t.Fatalf("marked %d", all.Marked)
	}
	ana.Must("GET", "/api/v1/notify/inbox", nil, &page)
	if page.Unread != 0 {
		t.Fatal("unread after read-all")
	}
	// Omar's own message is untouched by Ana's read-all.
	omar.Must("GET", "/api/v1/notify/inbox", nil, &page)
	if page.Unread != 1 {
		t.Fatalf("Omar's unread count is %d", page.Unread)
	}
	// OnResult saw delivered for each message and read for each read.
	var delivered, read int
	for _, d := range w.lastResults() {
		if d.State == notify.Delivered {
			delivered++
		}
		if d.State == notify.Read {
			read++
		}
		if !d.ToPerson() {
			t.Fatalf("an inbox message did not count as telling a person: %+v", d)
		}
	}
	if delivered != 6 || read != 5 {
		t.Fatalf("OnResult saw %d delivered and %d read", delivered, read)
	}
}

func TestSilentInboxStaysDeliveredNeverRead(t *testing.T) {
	w := newWorld(t)
	w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	id := w.enqueue(notify.Message{Recipient: w.userID("ana@halden.example"), Key: "k", Subject: "Please look", Text: "x", Severity: "critical"})
	w.work()
	w.advance(48 * time.Hour)
	d := w.delivery(id)
	if d.State != notify.Delivered || d.ReadAt != nil || d.Confirmed != "inbox" {
		t.Fatalf("an unopened message must stay delivered and never read: %+v", d)
	}
}

func TestSignedWebhookWithReceiptInAnswer(t *testing.T) {
	w := newWorld(t)
	secret := token("whk")
	rcv := newRecv(t, func(r *http.Request, h hit, rw http.ResponseWriter, n int) {
		var p notify.WebhookPayload
		if err := json.Unmarshal(h.Body, &p); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := crypto.VerifyWebhookSignature([]byte(secret), h.Header.Get(notify.HeaderSignature), h.Body, time.Now(), 5*time.Minute); err != nil {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		rw.Header().Set(notify.HeaderReceipt, crypto.WebhookSignature([]byte(secret), time.Now(), notify.ReceiptBody(p.ID)))
		rw.WriteHeader(http.StatusOK)
	})
	ch := w.webhook("Ops hook", rcv, secret)
	id := w.enqueue(caseMsg(ch, "case-1"))
	if d := w.delivery(id); d.State != notify.Queued {
		t.Fatalf("a message that was not sent yet is %s", d.State)
	}
	w.work()
	d := w.delivery(id)
	if d.State != notify.Delivered || d.Confirmed != "response" || d.Attempts != 1 || d.Audience != "room" || d.ToPerson() {
		t.Fatalf("%+v", d)
	}
	hits := rcv.got()
	if len(hits) != 1 {
		t.Fatalf("receiver got %d requests", len(hits))
	}
	var p notify.WebhookPayload
	if err := json.Unmarshal(hits[0].Body, &p); err != nil {
		t.Fatal(err)
	}
	if p.ID != ids.Format("ntf", mustParse(t, d.ID)) || p.Subject != "Case needs a decision" || p.Severity != "high" || p.Ref.ID != "cas_01" || p.Link != "/cases/cas_01" ||
		p.URL != "https://console.halden.example/cases/cas_01" || p.Type != "datactl.notification" || p.Time.IsZero() || !strings.Contains(p.ReceiptURL, "/api/v1/notify/receipts/ten_") {
		t.Fatalf("payload %+v", p)
	}
	if hits[0].Header.Get(notify.HeaderMessageID) != p.ID {
		t.Fatal("message id header differs from the body")
	}
	// The result reached the caller in the transaction that recorded it.
	last := w.lastResults()
	if len(last) != 1 || last[0].State != notify.Delivered || last[0].ToPerson() {
		t.Fatalf("OnResult: %+v", last)
	}
	// A shared room never counts as having told a person.
	if last[0].Audience != "room" {
		t.Fatal("audience")
	}
}

func mustParse(t *testing.T, id string) ids.UUID {
	t.Helper()
	u, err := ids.Parse("ntf", id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestWebhookReceiptByCallback(t *testing.T) {
	w := newWorld(t)
	secret := token("whk")
	rcv := newRecv(t, nil) // accepts and says nothing about a receipt
	ch := w.webhook("Ops hook", rcv, secret)
	id := w.enqueue(caseMsg(ch, "case-1"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted || d.Confirmed != "" {
		t.Fatalf("a 200 without a receipt is accepted, not delivered: %+v", d)
	}
	path := fmt.Sprintf("/api/v1/notify/receipts/%s/%s", ids.Format("ten", w.tenant), ids.Format("ntf", id))
	anon := w.Anonymous(t)
	wrong := crypto.WebhookSignature([]byte(token("whk")), time.Now(), notify.ReceiptBody(ids.Format("ntf", id)))
	anon.Header = http.Header{notify.HeaderReceipt: {wrong}}
	if st, code := anon.Do("POST", path, nil, nil); st != 401 || code != "receipt_invalid" {
		t.Fatalf("a receipt made with another secret: %d %s", st, code)
	}
	otherMsg := crypto.WebhookSignature([]byte(secret), time.Now(), notify.ReceiptBody(ids.Format("ntf", ids.New())))
	anon.Header = http.Header{notify.HeaderReceipt: {otherMsg}}
	if st, _ := anon.Do("POST", path, nil, nil); st != 401 {
		t.Fatalf("a receipt for another message was accepted: %d", st)
	}
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("state %s after refused receipts", d.State)
	}
	good := crypto.WebhookSignature([]byte(secret), time.Now(), notify.ReceiptBody(ids.Format("ntf", id)))
	anon.Header = http.Header{notify.HeaderReceipt: {good}}
	if st, code := anon.Do("POST", path, nil, nil); st != 204 {
		t.Fatalf("good receipt: %d %s", st, code)
	}
	if st, _ := anon.Do("POST", path, nil, nil); st != 204 {
		t.Fatal("a receipt can be repeated")
	}
	d := w.delivery(id)
	if d.State != notify.Delivered || d.Confirmed != "callback" || d.DeliveredAt == nil {
		t.Fatalf("%+v", d)
	}
	// Another tenant's path does not find it.
	other := w.NewTenant(t, "other")
	anon.Header = http.Header{notify.HeaderReceipt: {good}}
	if st, _ := anon.Do("POST", fmt.Sprintf("/api/v1/notify/receipts/%s/%s", ids.Format("ten", other), ids.Format("ntf", id)), nil, nil); st != 401 {
		t.Fatalf("a receipt reached across tenants: %d", st)
	}
}

func TestRetryHonoursRetryAfterAndSendsTheSameMessageID(t *testing.T) {
	w := newWorld(t)
	secret := token("whk")
	rcv := newRecv(t, func(r *http.Request, h hit, rw http.ResponseWriter, n int) {
		switch n {
		case 1:
			rw.Header().Set("Retry-After", "600")
			rw.WriteHeader(http.StatusTooManyRequests)
		case 2:
			rw.WriteHeader(http.StatusServiceUnavailable)
		default:
			rw.WriteHeader(http.StatusOK)
		}
	})
	ch := w.webhook("Ops hook", rcv, secret)
	id := w.enqueue(caseMsg(ch, "case-1"))
	start := time.Now()
	if s := w.step(false); !s.ran || s.err != nil {
		t.Fatalf("%+v", s)
	}
	d := w.delivery(id)
	if d.State != notify.Queued || d.Attempts != 1 || d.ErrorCode != "rate_limited" || d.NextAttempt == nil || d.NextAttempt.Sub(start) < 590*time.Second {
		t.Fatalf("Retry-After was not honoured: %+v", d)
	}
	var runAt time.Time
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT run_at FROM jobs WHERE kind = $1 AND state = 'queued'", notify.JobDeliver).Scan(&runAt)
	})
	if runAt.Sub(start) < 590*time.Second {
		t.Fatalf("the next job is scheduled for %s, too early", runAt.Sub(start))
	}
	w.work()
	d = w.delivery(id)
	if d.State != notify.Accepted || d.Attempts != 3 {
		t.Fatalf("%+v", d)
	}
	hits := rcv.got()
	if len(hits) != 3 {
		t.Fatalf("%d requests", len(hits))
	}
	for _, h := range hits {
		if h.Header.Get(notify.HeaderMessageID) != d.ID {
			t.Fatalf("message id changed between attempts: %s", h.Header.Get(notify.HeaderMessageID))
		}
	}
	if len(w.lastResults()) != 1 {
		t.Fatalf("OnResult is for new states only; saw %d calls", len(w.lastResults()))
	}
}

func TestRetriesAreBounded(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { rw.WriteHeader(http.StatusBadGateway) })
	ch := w.webhook("Ops hook", rcv, token("whk"))
	id := w.enqueue(caseMsg(ch, "case-1"))
	w.work()
	d := w.delivery(id)
	if d.State != notify.Failed || d.Attempts != 6 || d.ErrorCode != "receiver_error" || !strings.Contains(d.Error, "gave up after 6 attempts") {
		t.Fatalf("%+v", d)
	}
	if len(rcv.got()) != 6 {
		t.Fatalf("%d requests", len(rcv.got()))
	}
}

func TestPermanentFailureIsReported(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { rw.WriteHeader(http.StatusNotFound) })
	ch := w.webhook("Ops hook", rcv, token("whk"))
	id := w.enqueue(caseMsg(ch, "case-1"))
	w.work()
	d := w.delivery(id)
	if d.State != notify.Failed || d.Attempts != 1 || d.ErrorCode != "receiver_not_found" || d.FailedAt == nil {
		t.Fatalf("%+v", d)
	}
	if len(rcv.got()) != 1 {
		t.Fatal("a permanent failure was retried")
	}
	res := w.lastResults()
	if len(res) != 1 || res[0].State != notify.Failed || res[0].Ref.ID != "cas_01" {
		t.Fatalf("OnResult: %+v", res)
	}
	// and the channel shows it
	var ov struct {
		Problems []string
		Channels []notify.ChannelHealth
	}
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &ov)
	if len(ov.Problems) != 1 || ov.Problems[0] != "1 delivery failed in the last hour on channel Ops hook" {
		t.Fatalf("%v", ov.Problems)
	}
	// a case can escalate: the failure arrives in the same transaction, and its error aborts it
	deliveries := []notify.Delivery{}
	w.tx(func(ctx context.Context, tx db.Tx) (err error) {
		deliveries, err = w.svc.Deliveries(ctx, tx, notify.Ref{Type: "case", ID: "cas_01"})
		return err
	})
	if len(deliveries) != 1 || deliveries[0].State != notify.Failed {
		t.Fatalf("%+v", deliveries)
	}
}

func TestRedirectToPrivateAddressIsNotFollowed(t *testing.T) {
	w := newWorld(t)
	evil := newRecv(t, nil)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) {
		rw.Header().Set("Location", evil.URL+"/steal")
		rw.WriteHeader(http.StatusTemporaryRedirect)
	})
	ch := w.webhook("Ops hook", rcv, token("whk"))
	id := w.enqueue(caseMsg(ch, "case-1"))
	w.work()
	d := w.delivery(id)
	if d.State != notify.Failed || d.ErrorCode != "redirect_refused" {
		t.Fatalf("%+v", d)
	}
	if n := len(evil.got()); n != 0 {
		t.Fatalf("the redirect target received %d requests", n)
	}
}

func TestPrivateTargetsAreRefusedAtConnectTime(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, nil)
	_, port := rcv.hostPort()
	// A public-looking name that resolves to loopback, as after a DNS rebinding.
	w.host("hooks.example.com", "127.0.0.1")
	c, _ := w.createChannel(notify.ChannelInput{Kind: "webhook", Name: "Rebinding", Scope: "shared",
		Settings: notify.Settings{URL: fmt.Sprintf("http://hooks.example.com:%d/hook", port), AllowCleartext: true}, Secrets: map[string]string{"signing": token("whk")}})
	id := w.enqueue(caseMsg(chanUUID(t, c.ID), "k1"))
	w.work()
	if d := w.delivery(id); d.State != notify.Failed || d.ErrorCode != "destination_not_allowed" {
		t.Fatalf("%+v", d)
	}
	for _, ip := range []string{"169.254.169.254", "10.1.2.3", "192.168.0.9", "::1", "fd00::1", "100.64.0.1"} {
		w.host("hooks.example.com", ip)
		id := w.enqueue(caseMsg(chanUUID(t, c.ID), "k-"+ip))
		w.work()
		if d := w.delivery(id); d.State != notify.Failed || d.ErrorCode != "destination_not_allowed" {
			t.Fatalf("%s: %+v", ip, d)
		}
	}
	if n := len(rcv.got()); n != 0 {
		t.Fatalf("receiver got %d requests", n)
	}
	// The operator may allow it for this channel, and then it goes through.
	w.host("hooks.example.com", "127.0.0.1")
	w.admin.Must("POST", "/api/v1/notify/channels/"+c.ID+"/target", map[string]any{"settings": notify.Settings{URL: fmt.Sprintf("http://hooks.example.com:%d/hook", port), AllowCleartext: true, AllowPrivate: true}}, nil)
	id = w.enqueue(caseMsg(chanUUID(t, c.ID), "k-ok"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted || len(rcv.got()) != 1 {
		t.Fatalf("%+v", d)
	}
}

// A crash after the message left and before the result was stored repeats
// the message with the same ID and never loses it.
func TestCrashBetweenSendingAndRecordingRepeatsNeverLoses(t *testing.T) {
	w := newWorld(t)
	secret := token("whk")
	rcv := newRecv(t, nil)
	ch := w.webhook("Ops hook", rcv, secret)
	id := w.enqueue(caseMsg(ch, "case-1"))

	s := w.step(true)
	if !s.ran || s.err == nil {
		t.Fatalf("the lost lease should have stopped the recording: %+v", s)
	}
	if n := len(rcv.got()); n != 1 {
		t.Fatalf("the message should have left once, %d", n)
	}
	if d := w.delivery(id); d.State != notify.Queued || d.Attempts != 0 {
		t.Fatalf("nothing was recorded, so it is still queued: %+v", d)
	}
	w.work() // another worker takes the job over
	d := w.delivery(id)
	if d.State != notify.Accepted || d.Attempts != 1 {
		t.Fatalf("%+v", d)
	}
	hits := rcv.got()
	if len(hits) != 2 {
		t.Fatalf("at least once: %d", len(hits))
	}
	if hits[0].Header.Get(notify.HeaderMessageID) != hits[1].Header.Get(notify.HeaderMessageID) || hits[0].Header.Get(notify.HeaderMessageID) != d.ID {
		t.Fatal("a repeated message needs the same message ID so that the receiver can drop it")
	}
	if string(hits[0].Body) != string(hits[1].Body) {
		t.Fatal("a repeated message should have the same body")
	}
	// Running a finished job again sends nothing.
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return notifyEnqueueAgain(ctx, tx, w, id)
	})
	w.work()
	if len(rcv.got()) != 2 {
		t.Fatal("a recorded delivery was sent again")
	}
}

func notifyEnqueueAgain(ctx context.Context, tx db.Tx, w *world, id ids.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO jobs (tenant_id, id, kind, queue, priority, payload, run_at, max_attempts) VALUES ($1,$2,$3,'default',100,$4,now(),3)`,
		w.tenant.String(), ids.New().String(), notify.JobDeliver, fmt.Sprintf(`{"delivery":%q}`, id.String()))
	return err
}

// The receipt can arrive before the sender recorded anything. The late job
// must then not send again.
func TestReceiptBeforeRecordingStopsTheRetry(t *testing.T) {
	w := newWorld(t)
	secret := token("whk")
	rcv := newRecv(t, nil)
	ch := w.webhook("Ops hook", rcv, secret)
	id := w.enqueue(caseMsg(ch, "case-1"))
	w.step(true) // sent, not recorded
	anon := w.Anonymous(t)
	anon.Header = http.Header{notify.HeaderReceipt: {crypto.WebhookSignature([]byte(secret), time.Now(), notify.ReceiptBody(ids.Format("ntf", id)))}}
	anon.Must("POST", fmt.Sprintf("/api/v1/notify/receipts/%s/%s", ids.Format("ten", w.tenant), ids.Format("ntf", id)), nil, nil)
	w.work()
	if n := len(rcv.got()); n != 1 {
		t.Fatalf("a confirmed message was sent again: %d", n)
	}
	if d := w.delivery(id); d.State != notify.Delivered {
		t.Fatalf("%+v", d)
	}
}

func TestSecretRotationOverlap(t *testing.T) {
	w := newWorld(t)
	oldSecret := token("whk")
	rcv := newRecv(t, nil)
	ch := w.webhook("Ops hook", rcv, oldSecret)
	var rot struct {
		Channel notify.Channel `json:"channel"`
		Secret  string         `json:"secret"`
		Until   time.Time      `json:"previous_secret_until"`
	}
	w.admin.Must("POST", "/api/v1/notify/channels/"+ids.Format("ntc", ch)+"/rotate", map[string]any{}, &rot)
	if rot.Secret == "" || rot.Until.Before(time.Now().Add(23*time.Hour)) || rot.Channel.PreviousSecretUntil == nil {
		t.Fatalf("%+v", rot)
	}
	newSecret := rot.Secret
	id := w.enqueue(caseMsg(ch, "during"))
	w.work()
	h := rcv.got()[0]
	if crypto.VerifyWebhookSignature([]byte(newSecret), h.Header.Get(notify.HeaderSignature), h.Body, time.Now(), time.Minute) != nil {
		t.Fatal("the new secret does not verify the signature")
	}
	if crypto.VerifyWebhookSignature([]byte(oldSecret), h.Header.Get(notify.HeaderSignaturePrevious), h.Body, time.Now(), time.Minute) != nil {
		t.Fatal("the old secret does not verify during the overlap")
	}
	if crypto.VerifyWebhookSignature([]byte(oldSecret), h.Header.Get(notify.HeaderSignature), h.Body, time.Now(), time.Minute) == nil {
		t.Fatal("the main signature still verifies with the old secret")
	}
	// A receiver that is still on the old secret can confirm during the overlap.
	anon := w.Anonymous(t)
	anon.Header = http.Header{notify.HeaderReceipt: {crypto.WebhookSignature([]byte(oldSecret), time.Now(), notify.ReceiptBody(ids.Format("ntf", id)))}}
	anon.Must("POST", fmt.Sprintf("/api/v1/notify/receipts/%s/%s", ids.Format("ten", w.tenant), ids.Format("ntf", id)), nil, nil)

	// After the window the old secret is gone.
	w.advance(25 * time.Hour)
	id2 := w.enqueue(caseMsg(ch, "after"))
	w.work()
	h2 := rcv.got()[1]
	if h2.Header.Get(notify.HeaderSignaturePrevious) != "" {
		t.Fatal("the old secret still signs after the overlap")
	}
	anon.Header = http.Header{notify.HeaderReceipt: {crypto.WebhookSignature([]byte(oldSecret), time.Now().Add(25*time.Hour), notify.ReceiptBody(ids.Format("ntf", id2)))}}
	if st, _ := anon.Do("POST", fmt.Sprintf("/api/v1/notify/receipts/%s/%s", ids.Format("ten", w.tenant), ids.Format("ntf", id2)), nil, nil); st != 401 {
		t.Fatalf("an old-secret receipt after the overlap: %d", st)
	}
	if _, err := w.svc.Tidy(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	var left int
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM notify_channel_secrets WHERE key = 'signing_previous'").Scan(&left)
	})
	if left != 0 {
		t.Fatal("the previous secret was kept after the overlap")
	}
}

func TestExpiryAndDisabledChannelsAreVisible(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, nil)
	ch := w.webhook("Ops hook", rcv, token("whk"))
	m := caseMsg(ch, "short")
	m.ExpiresAt = time.Now().Add(time.Minute)
	id := w.enqueue(m)
	w.advance(2 * time.Hour)
	if _, err := w.svc.Tidy(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	if d := w.delivery(id); d.State != notify.Expired || d.ExpiredAt == nil {
		t.Fatalf("%+v", d)
	}
	if len(rcv.got()) != 0 {
		t.Fatal("an expired message was sent")
	}
	// Disabling makes new messages fail at once, so that nobody believes they went out.
	w.admin.Must("PATCH", "/api/v1/notify/channels/"+ids.Format("ntc", ch), map[string]any{"enabled": false}, nil)
	id2 := w.enqueue(caseMsg(ch, "late"))
	if d := w.delivery(id2); d.State != notify.Failed || d.ErrorCode != "channel_disabled" {
		t.Fatalf("%+v", d)
	}
	var ov struct{ Problems []string }
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &ov)
	if len(ov.Problems) != 1 || !strings.Contains(ov.Problems[0], "disabled") {
		t.Fatalf("%v", ov.Problems)
	}
}

func TestThreeFailuresAreSummarisedForABanner(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { rw.WriteHeader(http.StatusBadRequest) })
	ch := w.webhook("Ops hook", rcv, token("whk"))
	for i := range 3 {
		w.enqueue(caseMsg(ch, fmt.Sprintf("k%d", i)))
	}
	w.work()
	var ov struct {
		Problems []string
		Channels []notify.ChannelHealth
	}
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &ov)
	if len(ov.Problems) != 1 || ov.Problems[0] != "3 deliveries failed in the last hour on channel Ops hook" {
		t.Fatalf("%v", ov.Problems)
	}
	if ov.Channels[0].Status != "failing" || ov.Channels[0].LastError == "" {
		t.Fatalf("%+v", ov.Channels[0])
	}
}

func TestChannelLifecycleThroughTheAPI(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, nil)
	var created struct {
		Channel         notify.Channel `json:"channel"`
		GeneratedSecret string         `json:"generated_secret"`
	}
	w.admin.Must("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "webhook", Name: "Ops hook", Scope: "shared", Settings: notify.Settings{URL: rcv.URL + "/hook", AllowCleartext: true, AllowPrivate: true}}, &created)
	if !strings.HasPrefix(created.GeneratedSecret, "dctl_whk_") || created.Channel.Status != "untested" || created.Channel.Target == "" {
		t.Fatalf("%+v", created)
	}
	if st, code := w.admin.Do("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "webhook", Name: "ops HOOK", Scope: "shared", Settings: notify.Settings{URL: rcv.URL, AllowCleartext: true}}, nil); st != 409 || code != "conflict" {
		t.Fatalf("a second channel with the same name: %d %s", st, code)
	}
	if st, _ := w.admin.Do("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "slack", Name: "Private room", Scope: "personal", Settings: notify.Settings{}, Secrets: map[string]string{"url": "https://hooks.example/x"}}, nil); st != 400 {
		t.Fatalf("a chat room cannot be personal: %d", st)
	}
	if st, _ := w.admin.Do("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "webhook", Name: "Plain", Scope: "shared", Settings: notify.Settings{URL: "http://hooks.example/x"}}, nil); st != 400 {
		t.Fatalf("http without the explicit switch: %d", st)
	}
	id := created.Channel.ID
	var d notify.Delivery
	w.admin.Must("POST", "/api/v1/notify/channels/"+id+"/test", nil, &d)
	if d.State != notify.Queued || d.Subject != "datactl test message" {
		t.Fatalf("%+v", d)
	}
	w.work()
	var page struct{ Items []notify.Delivery }
	w.admin.Must("GET", "/api/v1/notify/channels/"+id+"/deliveries", nil, &page)
	if len(page.Items) != 1 || page.Items[0].State != notify.Accepted {
		t.Fatalf("%+v", page.Items)
	}
	var c notify.Channel
	w.admin.Must("GET", "/api/v1/notify/channels/"+id, nil, &c)
	if c.Status != "ok" || c.LastSuccessAt == nil || c.ConsecutiveFailures != 0 {
		t.Fatalf("%+v", c)
	}
	w.admin.Must("PATCH", "/api/v1/notify/channels/"+id, map[string]any{"name": "Renamed hook"}, &c)
	if c.Name != "Renamed hook" || !c.Enabled {
		t.Fatalf("%+v", c)
	}
	// A signing secret changes through rotation only.
	if st, _ := w.admin.Do("POST", "/api/v1/notify/channels/"+id+"/target", map[string]any{"settings": c.Settings, "secrets": map[string]string{"signing": token("whk")}}, nil); st != 400 {
		t.Fatalf("%d", st)
	}
	// Waiting messages fail clearly when the channel goes away.
	ch := chanUUID(t, id)
	waiting := w.enqueue(caseMsg(ch, "waiting"))
	w.admin.Must("DELETE", "/api/v1/notify/channels/"+id, nil, nil)
	if got := w.delivery(waiting); got.State != notify.Failed || got.ErrorCode != "channel_deleted" {
		t.Fatalf("%+v", got)
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := w.svc.Enqueue(ctx, tx, w.tenant, caseMsg(ch, "after"))
		if err == nil {
			t.Fatal("a message to a deleted channel was stored")
		}
		return nil
	})
	if st, _ := w.admin.Do("GET", "/api/v1/notify/channels/"+id, nil, nil); st != 404 {
		t.Fatalf("%d", st)
	}
	last := w.lastResults()
	if last[len(last)-1].ErrorCode != "channel_deleted" {
		t.Fatalf("OnResult did not hear about it: %+v", last[len(last)-1])
	}
}

func TestFailingOnResultRollsBackSoNothingIsHalfRecorded(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { rw.WriteHeader(http.StatusNotFound) })
	ch := w.webhook("Ops hook", rcv, token("whk"))
	id := w.enqueue(caseMsg(ch, "k"))
	w.mu.Lock()
	w.failOnResult = fmt.Errorf("the case could not escalate")
	w.mu.Unlock()
	s := w.step(false)
	if s.err == nil {
		t.Fatal("the failure of the callback should fail the job, so that it is tried again")
	}
	if d := w.delivery(id); d.State != notify.Queued || d.Attempts != 0 {
		t.Fatalf("%+v", d)
	}
	w.mu.Lock()
	w.failOnResult = nil
	w.mu.Unlock()
	w.work()
	if d := w.delivery(id); d.State != notify.Failed {
		t.Fatalf("%+v", d)
	}
}
