package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
)

func jsonOf(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b)
	}
	return m
}

func TestSlackMessageIsEscapedAndTheURLStaysSecret(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { _, _ = rw.Write([]byte("ok")) })
	hookToken := token("slk")
	c, _ := w.createChannel(notify.ChannelInput{Kind: "slack", Name: "Security room", Scope: "shared", Settings: notify.Settings{AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"url": rcv.URL + "/services/T0/B0/" + hookToken}})
	id := w.enqueue(notify.Message{Channel: chanUUID(t, c.ID), Key: "k", Subject: "Exposure <!channel> & more", Text: "see <@U123> and <https://evil.example|click>", Link: "/cases/cas_01",
		Ref: notify.Ref{Type: "case", ID: "cas_01"}, Severity: "critical"})
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted || d.ToPerson() {
		t.Fatalf("%+v", d)
	}
	h := rcv.got()[0]
	if h.Path != "/services/T0/B0/"+hookToken || h.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("path %s", h.Path)
	}
	m := jsonOf(t, h.Body)
	body := fmt.Sprint(m)
	if strings.Contains(body, "<!channel>") || strings.Contains(body, "<@U123>") || strings.Contains(body, "<https://evil") {
		t.Fatalf("message text can still become a mention or a link: %s", body)
	}
	if m["text"] == "" || m["blocks"] == nil || !strings.Contains(body, "<https://console.halden.example/cases/cas_01|Open in datactl>") {
		t.Fatalf("%s", body)
	}
	// The channel shows the host and port, never the address with its token.
	got := rawGet(t, w.admin, "/api/v1/notify/channels/"+c.ID)
	raw := got
	if bytes.Contains(raw, []byte(hookToken)) {
		t.Fatal("the secret address is returned")
	}
	if !strings.Contains(string(raw), `"key":"url"`) || !strings.Contains(string(raw), `"set":true`) {
		t.Fatalf("the channel should say that a secret is set: %s", raw)
	}
}

func TestTeamsAdaptiveCard(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) { rw.WriteHeader(http.StatusAccepted) })
	c, _ := w.createChannel(notify.ChannelInput{Kind: "teams", Name: "Teams room", Scope: "shared", Settings: notify.Settings{AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"url": rcv.URL + "/workflows/" + token("tms")}})
	id := w.enqueue(notify.Message{Channel: chanUUID(t, c.ID), Key: "k", Subject: "Exposure *bold* [x](http://evil.example)", Text: "details", Link: "/cases/cas_01", Severity: "medium"})
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
	m := jsonOf(t, rcv.got()[0].Body)
	att := m["attachments"].([]any)[0].(map[string]any)
	card := att["content"].(map[string]any)
	if m["type"] != "message" || att["contentType"] != "application/vnd.microsoft.card.adaptive" || card["type"] != "AdaptiveCard" || card["version"] == "" {
		t.Fatalf("%v", m)
	}
	first := card["body"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(first, "[x](") || !strings.Contains(first, `\[x\]`) {
		t.Fatalf("markdown in the subject was not escaped: %s", first)
	}
	if card["actions"].([]any)[0].(map[string]any)["url"] != "https://console.halden.example/cases/cas_01" {
		t.Fatalf("%v", card["actions"])
	}
}

func TestPagerDutyTriggerAcknowledgeResolveShareADedupKey(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) {
		rw.WriteHeader(http.StatusAccepted)
		_, _ = rw.Write([]byte(`{"status":"success","message":"Event processed"}`))
	})
	routing := token("pdk")
	c, _ := w.createChannel(notify.ChannelInput{Kind: "pagerduty", Name: "On call", Scope: "shared", Settings: notify.Settings{URL: rcv.URL + "/v2/enqueue", AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"routing_key": routing}})
	ch := chanUUID(t, c.ID)
	ref := notify.Ref{Type: "case", ID: "cas_77"}
	for i, ev := range []string{"notify", "acknowledge", "resolve"} {
		w.enqueue(notify.Message{Channel: ch, Key: fmt.Sprintf("k%d", i), Event: ev, Subject: "Payroll export is open", Text: "details", Severity: "high", Ref: ref})
	}
	w.work()
	hits := rcv.got()
	if len(hits) != 3 {
		t.Fatalf("%d events", len(hits))
	}
	var keys []string
	for i, want := range []string{"trigger", "acknowledge", "resolve"} {
		m := jsonOf(t, hits[i].Body)
		if m["event_action"] != want || m["routing_key"] != routing {
			t.Fatalf("%s: %v", want, m)
		}
		keys = append(keys, m["dedup_key"].(string))
		if want == "trigger" {
			p := m["payload"].(map[string]any)
			if p["severity"] != "error" || p["source"] != "datactl" || p["summary"] != "Payroll export is open" {
				t.Fatalf("%v", p)
			}
		} else if m["payload"] != nil {
			t.Fatalf("%s carries a payload", want)
		}
	}
	if keys[0] != "datactl-case-cas_77" || keys[0] != keys[1] || keys[1] != keys[2] {
		t.Fatalf("dedup keys %v", keys)
	}
	// 429 from PagerDuty is retried.
	rcv.fn = func(_ *http.Request, _ hit, rw http.ResponseWriter, n int) {
		if n == 4 {
			rw.Header().Set("Retry-After", "30")
			rw.WriteHeader(http.StatusTooManyRequests)
			return
		}
		rw.WriteHeader(http.StatusAccepted)
	}
	id := w.enqueue(notify.Message{Channel: ch, Key: "again", Subject: "x", Severity: "low", Ref: ref})
	w.step(false)
	if d := w.delivery(id); d.State != notify.Queued || d.ErrorCode != "rate_limited" {
		t.Fatalf("%+v", d)
	}
}

func TestResponsesAreReadWithALimit(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, rw http.ResponseWriter, _ int) {
		rw.Header().Set(notify.HeaderReceipt, "t=1,v1=00")
		for range 4000 {
			_, _ = rw.Write(bytes.Repeat([]byte("x"), 1024))
		}
	})
	ch := w.webhook("Ops hook", rcv, token("whk"))
	id := w.enqueue(caseMsg(ch, "k"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
}

func TestTwoTenantsWithTheSameAddressesStayApart(t *testing.T) {
	w := newWorld(t)
	m := w.mailWorld(t, &sink{starttls: true})
	ch := m.channel("Personal mail", "personal", "starttls")
	ana := w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	var c notify.Contact
	ana.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ids.Format("ntc", ch), "address": "ana.work@halden.example"}, &c)
	w.work()
	code := codeRe.FindStringSubmatch(parseMail(t, m.sink.messages()[0]).text)[1]
	ana.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code}, nil)

	// Another tenant has a person with the same address and the same message key.
	other := w.NewTenant(t, "other")
	otherUser := ids.New()
	if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, status) VALUES ($1,$2,'ana@halden.example','Ana Other','active')", other.String(), otherUser.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p2 := &authn.Principal{Kind: "user", Tenant: other, ID: otherUser, Access: authz.Resolve([]authz.Binding{{Role: "tenant_admin", Scope: authz.Scope{Type: "tenant"}}}, false, w.svc.Now())}
	c2, err := w.svc.CreateChannel(context.Background(), p2, notify.ChannelInput{Kind: "smtp", Name: "Personal mail", Scope: "personal",
		Settings: notify.Settings{Host: "mail.example", Security: "starttls", Port: m.sink.port(), From: "datactl@other.example", CAPEM: m.p.caPEM, AllowPrivate: true}})
	if err != nil {
		t.Fatal(err)
	}
	ch2 := chanUUID(t, c2.Channel.ID)
	if _, err := w.svc.AddContact(context.Background(), p2, ch2, "ana.work@halden.example"); err != nil {
		t.Fatal(err)
	}
	// The other tenant's address is unverified, so a message to it fails, while the first tenant's works.
	var id2 ids.UUID
	if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) (err error) {
		id2, err = w.svc.Enqueue(ctx, tx, other, notify.Message{Channel: ch2, Recipient: otherUser, Key: "same-key", Subject: "Hi", Text: "x", Severity: "low"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id1 := w.enqueue(notify.Message{Channel: ch, Recipient: w.userID("ana@halden.example"), Key: "same-key", Subject: "Hi", Text: "x", Severity: "low"})
	if id1 == id2 {
		t.Fatal("two tenants share a delivery")
	}
	var d2 notify.Delivery
	if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) (err error) {
		d2, err = w.svc.Delivery(ctx, tx, id2)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d2.State != notify.Failed || d2.ErrorCode != "no_verified_contact" {
		t.Fatalf("%+v", d2)
	}
	// Neither tenant can read the other's rows, even by ID.
	if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		if _, err := w.svc.Delivery(ctx, tx, id1); err == nil {
			t.Fatal("a tenant read another tenant's delivery")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.GetChannel(context.Background(), p2, chanUUID(t, ids.Format("ntc", ch))); err == nil {
		t.Fatal("a tenant read another tenant's channel")
	}
	// The other tenant's code goes through the other tenant's channel and rows.
	w.work()
	if got := len(m.sink.messages()); got < 2 {
		t.Fatalf("both tenants should have had their own code mail, got %d", got)
	}
}

func TestSecretsNeverLeaveTheDatabaseInTheClear(t *testing.T) {
	w := newWorld(t)
	pass, hookToken, signing, routing := token("pw"), token("slk"), token("whk"), token("pdk")
	m := w.mailWorld(t, &sink{starttls: true, user: "datactl", pass: pass})
	smtpCh := m.channel("Auth mail", "shared", "starttls", func(in *notify.ChannelInput) {
		in.Settings.Username = "datactl"
		in.Secrets = map[string]string{"password": pass}
	})
	rcv := newRecv(t, nil)
	hook := w.webhook("Ops hook", rcv, signing)
	slack, _ := w.createChannel(notify.ChannelInput{Kind: "slack", Name: "Room", Scope: "shared", Settings: notify.Settings{AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"url": rcv.URL + "/services/" + hookToken}})
	pd, _ := w.createChannel(notify.ChannelInput{Kind: "pagerduty", Name: "Pager", Scope: "shared", Settings: notify.Settings{URL: rcv.URL + "/v2", AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"routing_key": routing}})
	for i, ch := range []ids.UUID{smtpCh, hook, chanUUID(t, slack.ID), chanUUID(t, pd.ID)} {
		w.enqueue(caseMsg(ch, fmt.Sprintf("k%d", i)))
	}
	// An invalid reference does not echo what was typed.
	secretLooking := token("bad")
	st, _ := w.admin.Do("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "pagerduty", Name: "Bad", Scope: "shared", Settings: notify.Settings{URL: "ftp://x"}, Secrets: map[string]string{"routing_key": secretLooking}}, nil)
	if st != 400 {
		t.Fatalf("%d", st)
	}
	w.work()
	secrets := []string{pass, hookToken, signing, routing, secretLooking}
	var rawSecrets [][]byte
	w.tx(func(ctx context.Context, tx db.Tx) error {
		for _, table := range []string{"notify_channels", "notify_deliveries", "notify_contacts", "audit_events", "jobs", "outbox"} {
			var dump string
			if err := tx.QueryRow(ctx, "SELECT COALESCE(string_agg(t::text, E'\\n'), '') FROM "+table+" t").Scan(&dump); err != nil {
				return err
			}
			for _, s := range secrets {
				if strings.Contains(dump, s) {
					t.Fatalf("a secret is in %s", table)
				}
			}
		}
		rows, err := tx.Query(ctx, "SELECT sealed FROM notify_channel_secrets WHERE sealed IS NOT NULL")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			rawSecrets = append(rawSecrets, b)
		}
		return rows.Err()
	})
	if len(rawSecrets) != 4 {
		t.Fatalf("%d sealed secrets", len(rawSecrets))
	}
	for _, b := range rawSecrets {
		for _, s := range secrets {
			if bytes.Contains(b, []byte(s)) {
				t.Fatal("a sealed secret holds its plain value")
			}
		}
	}
	for _, s := range secrets {
		if strings.Contains(w.Log.String(), s) {
			t.Fatal("a secret is in the server log")
		}
	}
	list := rawGet(t, w.admin, "/api/v1/notify/channels")
	for _, s := range secrets {
		if bytes.Contains(list, []byte(s)) {
			t.Fatal("a secret is returned by the API")
		}
	}
	// Secrets that live outside datactl are referenced, not stored.
	t.Setenv("DATACTL_SECRET_TEST_HOOK", token("whk"))
	c, _ := w.createChannel(notify.ChannelInput{Kind: "webhook", Name: "Referenced", Scope: "shared", Settings: notify.Settings{URL: rcv.URL + "/h", AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"signing": "env:DATACTL_SECRET_TEST_HOOK"}})
	id := w.enqueue(caseMsg(chanUUID(t, c.ID), "ref"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
}

// TestAGuestDoesNotReachTheServerItself: a channel may be allowed to use
// private addresses. For an organisation that only has an account here, the
// server itself is not one of them.
func TestAGuestDoesNotReachTheServerItself(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, func(_ *http.Request, _ hit, w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusNoContent) })
	ch := w.webhook("Hook", rcv, "")
	first := w.enqueue(caseMsg(ch, "one"))
	w.work()
	if d := w.delivery(first); d.State != notify.Accepted {
		t.Fatalf("the organisation that runs the server: %+v", d)
	}
	conn, err := pgx.Connect(context.Background(), w.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), "UPDATE datactl.tenants SET is_platform = false"); err != nil {
		t.Fatal(err)
	}
	before := len(rcv.got())
	second := w.enqueue(caseMsg(ch, "two"))
	w.work()
	if d := w.delivery(second); d.State != notify.Failed || d.ErrorCode != "destination_not_allowed" {
		t.Errorf("a guest: %+v", d)
	}
	if n := len(rcv.got()) - before; n != 0 {
		t.Errorf("a program of the server received %d messages of a guest", n)
	}
}

func TestPermissionsAndStepUp(t *testing.T) {
	w := newWorld(t)
	viewer := w.admin.Join("vera@halden.example", apitest.Role("viewer"))
	for _, path := range []string{"/api/v1/notify/channels", "/api/v1/notify/overview"} {
		if st, code := viewer.Do("GET", path, nil, nil); st != 403 || code != "forbidden" {
			t.Fatalf("%s: %d %s", path, st, code)
		}
	}
	if st, _ := viewer.Do("POST", "/api/v1/notify/channels", map[string]any{"kind": "webhook", "name": "x", "scope": "shared", "settings": map[string]any{}}, nil); st != 403 {
		t.Fatalf("a viewer made a channel: %d", st)
	}
	// Everybody signed in has an inbox and addresses.
	var page map[string]any
	viewer.Must("GET", "/api/v1/notify/inbox", nil, &page)
	viewer.Must("GET", "/api/v1/notify/contacts", nil, nil)
	// Changing where messages go, or the secret, needs a fresh second factor.
	steps := map[string]bool{}
	for _, r := range w.API.Routes() {
		if strings.HasPrefix(r.Path, "/api/v1/notify/channels") {
			steps[r.ID] = r.StepUp
			if r.Permission != authz.SettingsManage {
				t.Errorf("%s needs %s", r.ID, r.Permission)
			}
		}
	}
	for _, id := range []string{"create-notify-channel", "retarget-notify-channel", "rotate-notify-secret", "delete-notify-channel"} {
		if !steps[id] {
			t.Errorf("%s does not ask for a second factor", id)
		}
	}
}

func rawGet(t *testing.T, c *apitest.Client, path string) []byte {
	t.Helper()
	var rm json.RawMessage
	c.Must("GET", path, nil, &rm)
	return rm
}
