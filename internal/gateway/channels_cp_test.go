package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
)

// gatewayCall calls the control plane as the gateway does.
func (w *world) gatewayCall(path string, in, out any) int {
	w.t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest(http.MethodPost, w.Server.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+w.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestControlPlaneKnowsTheNewChannels(t *testing.T) {
	w := start(t)
	// Route kinds for applications, web proxies and mail, each with the
	// address form of its protocol.
	var hop struct{ ID string }
	w.admin.Must("POST", "/api/v1/destinations", map[string]any{"name": "mail system", "kind": "application", "trust": "approved", "locality": "local", "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{map[string]any{"host": "mail.corp.example", "port": 25}}, "notes": ""}, &hop)
	route := func(name, kind, protocol, upstream string, settings map[string]any) int {
		status, _ := w.admin.Do(http.MethodPost, "/api/v1/gateway-routes", map[string]any{"name": name, "kind": kind, "protocol": protocol, "upstream": upstream, "destination_id": hop.ID, "credential": "", "settings": settings, "enabled": true}, nil)
		return status
	}
	if s := route("out-mail", "mail", "smtp", "smtp://mail.corp.example:25", map[string]any{"channel": map[string]any{"networks": []string{"10.0.0.0/8"}, "hold_hours": 24, "max_recipients": 50}}); s != 201 {
		t.Fatalf("mail route: %d", s)
	}
	if s := route("web", "icap", "icap", "icap://gateway.corp.example:1344", map[string]any{"channel": map[string]any{"trusted_proxies": []string{"10.1.1.1"}}}); s != 201 {
		t.Fatalf("icap route: %d", s)
	}
	if s := route("partner-app", "app", "decision", "http://mail.corp.example:25", map[string]any{"channel": map[string]any{"max_inline_bytes": 2 << 20}}); s != 201 {
		t.Fatalf("app route: %d", s)
	}
	if s := route("bad-mail", "mail", "smtp", "http://mail.corp.example:25", map[string]any{}); s == 201 {
		t.Fatal("a mail route with an http address was accepted")
	}
	if s := route("bad-proto", "mail", "http", "smtp://mail.corp.example", map[string]any{}); s == 201 {
		t.Fatal("a mail route with the wrong protocol was accepted")
	}
	// The gateway sees the new routes in its next bundle and says what they cover.
	w.eventually("the gateway follows the new routes", func() bool {
		n := 0
		for _, r := range w.g.Report().Routes {
			if r.Name == "out-mail" || r.Name == "web" || r.Name == "partner-app" {
				n++
			}
		}
		return n == 3
	})
	rep := map[string]gatewayRoute{}
	for _, r := range w.g.Report().Routes {
		rep[r.Name] = gatewayRoute{r.Kind, r.Direction, r.Listening, len(r.Coverage), len(r.Limits)}
	}
	for _, name := range []string{"out-mail", "web", "partner-app"} {
		x := rep[name]
		if x.direction == "" || x.coverage == 0 || x.limits == 0 {
			t.Errorf("coverage of %s: %+v", name, x)
		}
	}
	if rep["out-mail"].listening || rep["web"].listening {
		t.Error("a route without a listener says that it is listening")
	}
}

type gatewayRoute struct {
	kind, direction  string
	listening        bool
	coverage, limits int
}

func TestHeldMailInTheControlPlane(t *testing.T) {
	w := start(t)
	hold := gatewayctl.MailHoldReport{Round: 1, MessageID: "msg_0123456789abcdef01234567", Route: "out-mail", Sender: "nora@corp.example", Classes: []string{"personal.address"}, MaxTier: "confidential",
		Recipients: []gatewayctl.MailRecipient{{Address: "kim@partner.example", State: "held", Code: "approval_required"}}, Code: "approval_required", RuleID: "personal-address-needs-review", DecisionID: "dcn_x", Bytes: 1234,
		NeedsOther: true, HeldAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}
	var cmds gatewayctl.MailCommands
	if s := w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyA, Holds: []gatewayctl.MailHoldReport{hold}, Applied: []gatewayctl.MailApplied{}}, &cmds); s != 200 || len(cmds.Commands) != 0 {
		t.Fatalf("sync: %d %+v", s, cmds)
	}
	// Telling it again changes nothing.
	w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyA, Holds: []gatewayctl.MailHoldReport{hold}, Applied: []gatewayctl.MailApplied{}}, &cmds)

	var list struct{ Items []gatewayctl.MailHold }
	w.admin.Must("GET", "/api/v1/mail-holds", nil, &list)
	if len(list.Items) != 1 {
		t.Fatalf("the hold is listed %d times", len(list.Items))
	}
	h := list.Items[0]
	if h.State != "held" || h.Sender != "nora@corp.example" || h.Code != "approval_required" || !h.NeedsOther || len(h.Recipients) != 1 {
		t.Fatalf("hold: %+v", h)
	}
	// Metadata only: nothing in the answer can hold content.
	raw, _ := json.Marshal(h)
	for _, leak := range []string{"Lindenstrasse", "body", "subject"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(leak)) {
			t.Errorf("the hold shows %q", leak)
		}
	}
	// Who may see and decide.
	viewer := w.admin.Join("viewer@halden.example", apitest.Role("auditor"))
	if s, _ := viewer.Do("GET", "/api/v1/mail-holds", nil, nil); s != http.StatusForbidden {
		t.Errorf("an auditor read held mail: %d", s)
	}
	approver := w.admin.Join("approver2@halden.example", apitest.Role("approver"))
	sender := w.admin.Join("nora@corp.example", apitest.Role("security_analyst"))
	if s, _ := sender.Do(http.MethodPost, "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "my own mail"}, nil); s != http.StatusForbidden {
		t.Errorf("the sender released their own mail: %d", s)
	}
	if s, _ := w.dev.Do(http.MethodPost, "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "x"}, nil); s != http.StatusForbidden {
		t.Errorf("a developer released mail: %d", s)
	}
	var done gatewayctl.MailHold
	approver.Must("POST", "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "reviewed"}, &done)
	if done.State != "released" || done.DecidedBy == "" {
		t.Fatalf("release: %+v", done)
	}
	if s, _ := approver.Do(http.MethodPost, "/api/v1/mail-holds/"+h.ID+"/refuse", map[string]any{"note": "again"}, nil); s != http.StatusConflict {
		t.Errorf("a decided hold was decided again: %d", s)
	}
	// The gateway gets the decision until it says it carried it out.
	w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyA, Holds: []gatewayctl.MailHoldReport{}, Applied: []gatewayctl.MailApplied{}}, &cmds)
	if len(cmds.Commands) != 1 || cmds.Commands[0].Action != "release" || cmds.Commands[0].MessageID != hold.MessageID || cmds.Commands[0].By != done.DecidedBy {
		t.Fatalf("commands: %+v", cmds)
	}
	w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyA, Holds: []gatewayctl.MailHoldReport{}, Applied: []gatewayctl.MailApplied{{Round: 1, MessageID: hold.MessageID, Outcome: "delivered"}}}, &cmds)
	w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyA, Holds: []gatewayctl.MailHoldReport{}, Applied: []gatewayctl.MailApplied{}}, &cmds)
	if len(cmds.Commands) != 0 {
		t.Fatalf("a carried-out decision was sent again: %+v", cmds)
	}
	w.admin.Must("GET", "/api/v1/mail-holds/"+h.ID, nil, &done)
	if done.Outcome != "delivered" {
		t.Fatalf("outcome: %+v", done)
	}
	// An agent token is not a gateway.
	req, _ := http.NewRequest(http.MethodPost, w.Server.URL+"/api/v1/gateway/mail-holds/sync", strings.NewReader(`{"copy":"`+copyA+`","holds":[],"applied":[]}`))
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Errorf("an agent token synced mail holds: %d", resp.StatusCode)
	}
}

var (
	copyA = ids.Format("cpy", ids.New())
	copyB = ids.Format("cpy", ids.New())
)

func (w *world) mailSync(copyID string, holds []gatewayctl.MailHoldReport, applied []gatewayctl.MailApplied) gatewayctl.MailCommands {
	w.t.Helper()
	if holds == nil {
		holds = []gatewayctl.MailHoldReport{}
	}
	if applied == nil {
		applied = []gatewayctl.MailApplied{}
	}
	var out gatewayctl.MailCommands
	if s := w.gatewayCall("/api/v1/gateway/mail-holds/sync", gatewayctl.MailSync{Copy: copyID, Holds: holds, Applied: applied}, &out); s != 200 {
		w.t.Fatalf("sync: %d", s)
	}
	return out
}

func heldReport(id string, round int, code string) gatewayctl.MailHoldReport {
	return gatewayctl.MailHoldReport{Round: round, MessageID: id, Route: "out-mail", Sender: "nora@corp.example", Code: code,
		Recipients: []gatewayctl.MailRecipient{{Address: "kim@partner.example", State: "held", Code: code}}, Classes: []string{}, HeldAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}
}

func (w *world) holds(state string) []gatewayctl.MailHold {
	var list struct{ Items []gatewayctl.MailHold }
	w.admin.Must("GET", "/api/v1/mail-holds?limit=500&state="+state, nil, &list)
	return list.Items
}

// Item 21: a later round asks again, and a repeated report of an earlier one
// does not.
func TestAHoldIsAskedAgainWhenItsOutcomeIsUnknown(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver3@halden.example", apitest.Role("approver"))
	const id = "msg_aaaaaaaaaaaaaaaaaaaaaaaa"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	h := w.holds("held")[0]
	approver.Must("POST", "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "ok"}, nil)
	// The gateway repeats its report because the answer was lost: decided
	// stays decided.
	cmds := w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	if len(w.holds("held")) != 0 || len(cmds.Commands) != 1 || cmds.Commands[0].Round != 1 {
		t.Fatalf("a repeated report reopened the hold: %+v", cmds)
	}
	// It released, lost the answer and asks again, in one exchange.
	cmds = w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport(id, 2, "delivery_unknown")}, []gatewayctl.MailApplied{{Round: 1, MessageID: id, Outcome: "released"}})
	held := w.holds("held")
	if len(held) != 1 || held[0].Code != "delivery_unknown" || held[0].DecidedBy != "" || len(cmds.Commands) != 0 {
		t.Fatalf("the reviewer is not asked again: %+v %+v", held, cmds)
	}
	approver.Must("POST", "/api/v1/mail-holds/"+held[0].ID+"/refuse", map[string]any{"note": "enough"}, nil)
	cmds = w.mailSync(copyA, nil, nil)
	if len(cmds.Commands) != 1 || cmds.Commands[0].Action != "refuse" || cmds.Commands[0].Round != 2 {
		t.Fatalf("the second decision: %+v", cmds)
	}
}

// Item 27: each copy has its own holds and its own decisions.
func TestDecisionsGoToTheCopyThatHoldsTheMessage(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver4@halden.example", apitest.Role("approver"))
	const same = "msg_bbbbbbbbbbbbbbbbbbbbbbbb"
	var old []gatewayctl.MailHoldReport
	for i := range 205 {
		old = append(old, heldReport(fmt.Sprintf("msg_%024d", i), 1, "approval_required"))
	}
	w.mailSync(copyA, append(old, heldReport(same, 1, "approval_required")), nil)
	for _, h := range w.holds("held") {
		approver.Must("POST", "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "ok"}, nil)
	}
	// Copy A is gone and never takes its decisions. Copy B holds the same
	// message, which was decided with A's, and another one.
	const other = "msg_abcabcabcabcabcabcabcabc"
	w.mailSync(copyB, []gatewayctl.MailHoldReport{heldReport(same, 1, "approval_required"), heldReport(other, 1, "approval_required")}, nil)
	held := w.holds("held")
	if len(held) != 1 || held[0].MessageID != other {
		t.Fatalf("what is still to be decided: %+v", held)
	}
	approver.Must("POST", "/api/v1/mail-holds/"+held[0].ID+"/refuse", map[string]any{"note": "no"}, nil)
	cmds := w.mailSync(copyB, nil, nil)
	got := map[string]string{}
	for _, c := range cmds.Commands {
		got[c.MessageID] = c.Action
	}
	if len(cmds.Commands) != 2 || got[same] != "drop" || got[other] != "refuse" {
		t.Fatalf("copy B got %+v", cmds.Commands)
	}
}

// Item 29: addresses are not kept without an end.
func TestMailHoldsAreForgottenAfterTheirRetention(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver5@halden.example", apitest.Role("approver"))
	w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport("msg_cccccccccccccccccccccccc", 1, "approval_required"), heldReport("msg_dddddddddddddddddddddddd", 1, "approval_required")}, nil)
	first := w.holds("held")[0]
	approver.Must("POST", "/api/v1/mail-holds/"+first.ID+"/release", map[string]any{"note": "ok"}, nil)
	var session api.SessionBody
	w.admin.Must("GET", "/api/v1/session", nil, &session)
	tenant, err := ids.Parse("ten", session.Tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	ago := func(days int) {
		if err := w.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE mail_holds SET decided_at = now() - make_interval(days => $1) WHERE state <> 'held'", days)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	svc := &gatewayctl.Service{DB: w.DB}
	ago(89)
	if _, err := svc.Tidy(context.Background(), tenant); err != nil || len(w.holds("")) != 2 {
		t.Fatalf("forgotten too early: %v %d", err, len(w.holds("")))
	}
	ago(91)
	if _, err := svc.Tidy(context.Background(), tenant); err != nil || len(w.holds("")) != 1 {
		t.Fatalf("still kept after 90 days: %v %d", err, len(w.holds("")))
	}
}

// inbox is what a signed-in person was told about held mail.
func inbox(t *testing.T, c *apitest.Client) []notify.InboxItem {
	t.Helper()
	var out struct{ Page api.Page[notify.InboxItem] }
	c.Must("GET", "/api/v1/notify/inbox?limit=100", nil, &out)
	var mail []notify.InboxItem
	for _, it := range out.Page.Items {
		if it.Ref.Type == "mail_hold" {
			mail = append(mail, it)
		}
	}
	return mail
}

func held(id string, round int, needsOther bool) gatewayctl.MailHoldReport {
	r := heldReport(id, round, "approval_required")
	r.NeedsOther = needsOther
	r.Sender = "Nora@Corp.example"
	r.Classes = []string{"personal.address"}
	return r
}

// Held mail is worth nothing unless somebody who may decide hears of it in
// time, and only they.
func TestReviewersAreAskedAboutHeldMailOnce(t *testing.T) {
	w := start(t)
	analyst := w.admin.Join("analyst@halden.example", apitest.Role("security_analyst"))
	approver := w.admin.Join("approver6@halden.example", apitest.Role("approver"))
	auditor := w.admin.Join("auditor@halden.example", apitest.Role("auditor"))
	sender := w.admin.Join("nora@corp.example", apitest.Role("security_analyst"))
	developer := w.admin.Join("developer2@halden.example", apitest.Role("ai_developer"))

	const id = "msg_eeeeeeeeeeeeeeeeeeeeeeee"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	hold := w.holds("held")[0]
	for name, c := range map[string]*apitest.Client{"the analyst": analyst, "the approver": approver} {
		got := inbox(t, c)
		if len(got) != 1 {
			t.Fatalf("%s got %d messages", name, len(got))
		}
		if got[0].Link != "/mail/"+hold.ID || got[0].Ref.ID != hold.ID || got[0].ExpiresAt == nil {
			t.Errorf("%s: %+v", name, got[0])
		}
		text := got[0].Subject + " " + got[0].Text
		for _, leak := range []string{"nora", "kim@", "partner.example", "corp.example"} {
			if strings.Contains(strings.ToLower(text), leak) {
				t.Errorf("the notification names a person: %q", text)
			}
		}
	}
	// Who may not decide is not asked, and neither is the sender when somebody
	// else has to decide.
	for name, c := range map[string]*apitest.Client{"an auditor": auditor, "a developer": developer, "the administrator, who may only read": w.admin, "the sender": sender} {
		if n := len(inbox(t, c)); n != 0 {
			t.Errorf("%s got %d messages", name, n)
		}
	}
	// A restarted gateway reports again; another copy that holds the same
	// message reports it too. Nobody is asked a second time.
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	w.mailSync(copyB, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	if n := len(inbox(t, approver)); n != 1 {
		t.Fatalf("asked %d times about one hold", n)
	}
	// A new round asks again.
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 2, true)}, nil)
	if n := len(inbox(t, approver)); n != 2 {
		t.Fatalf("a new round: %d", n)
	}
	// When the rule does not ask for somebody else, the sender who may release
	// is asked like anybody.
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held("msg_ffffffffffffffffffffffff", 1, false)}, nil)
	if n := len(inbox(t, sender)); n != 1 {
		t.Errorf("the sender got %d messages", n)
	}
}

// What became of held mail goes into the audit trail, and to nobody's inbox.
func TestTheOutcomeOfHeldMailIsOnlyAudited(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver7@halden.example", apitest.Role("approver"))
	const id = "msg_abababababababababababab"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	h := w.holds("held")[0]
	approver.Must("POST", "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "ok"}, nil)
	before := len(inbox(t, approver))
	w.mailSync(copyA, nil, []gatewayctl.MailApplied{{Round: 1, MessageID: id, Outcome: "released"}})
	w.mailSync(copyA, nil, []gatewayctl.MailApplied{{Round: 1, MessageID: id, Outcome: "delivered"}})
	w.mailSync(copyA, nil, []gatewayctl.MailApplied{{Round: 1, MessageID: id, Outcome: "delivered"}})
	if n := len(inbox(t, approver)); n != before {
		t.Errorf("the outcome went to an inbox: %d messages", n-before)
	}
	if n := w.auditCount("mail.outcome"); n != 2 {
		t.Errorf("%d outcomes in the trail, want released and delivered", n)
	}
}

func (w *world) auditCount(action string) int {
	w.t.Helper()
	var session api.SessionBody
	w.admin.Must("GET", "/api/v1/session", nil, &session)
	tenant, err := ids.Parse("ten", session.Tenant.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	var n int
	if err := w.DB.ReadTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action = $1", action).Scan(&n)
	}); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// A copy of a gateway that stopped reporting still shows its held mail, and
// says that nobody is there to carry out a decision.
func TestHeldMailOfACopyThatIsGoneSaysSo(t *testing.T) {
	w := start(t)
	w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport("msg_cdcdcdcdcdcdcdcdcdcdcdcd", 1, "approval_required")}, nil)
	if h := w.holds("held")[0]; h.CopyGone {
		t.Fatalf("a hold that was just reported: %+v", h)
	}
	var session api.SessionBody
	w.admin.Must("GET", "/api/v1/session", nil, &session)
	tenant, err := ids.Parse("ten", session.Tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	age := func(sql string) {
		if err := w.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, sql)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	age("UPDATE mail_holds SET held_at = now() - interval '2 hours'")
	if h := w.holds("held")[0]; !h.CopyGone {
		t.Fatalf("no copy has reported for two hours: %+v", h)
	}
	// The copy comes back, for example with its queue on another host.
	w.gatewayCall("/api/v1/gateway/heartbeat", gatewayctl.Heartbeat{Copy: copyA, Sequence: 1, Version: "test"}, nil)
	if h := w.holds("held")[0]; h.CopyGone {
		t.Fatalf("the copy reports again: %+v", h)
	}
	age("UPDATE gateway_copies SET heartbeat_at = now() - interval '2 hours'")
	if h := w.holds("held")[0]; !h.CopyGone {
		t.Fatalf("the copy fell silent: %+v", h)
	}
}

// A mail route that anybody outside could use is not saved, and the answer
// says what to do.
func TestAMailRouteOpenToOutsidersIsNotSaved(t *testing.T) {
	w := start(t)
	var hop struct{ ID string }
	w.admin.Must("POST", "/api/v1/destinations", map[string]any{"name": "mail hop", "kind": "application", "trust": "approved", "locality": "local", "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{map[string]any{"host": "mail.corp.example", "port": 25}}, "notes": ""}, &hop)
	save := func(name string, channel map[string]any) (int, string) {
		var out json.RawMessage
		status, _ := w.admin.Do("POST", "/api/v1/gateway-routes", map[string]any{"name": name, "kind": "mail", "protocol": "smtp", "upstream": "smtp://mail.corp.example:25", "destination_id": hop.ID, "credential": "", "settings": map[string]any{"channel": channel}, "enabled": true}, &out)
		return status, string(out)
	}
	open := map[string]any{"networks": []string{"40.92.0.0/15"}, "own_domains": []string{"corp.example"}}
	if status, body := save("cloud", open); status != http.StatusBadRequest || !strings.Contains(body, "sender_header") || !strings.Contains(body, "40.92.0.0/15") {
		t.Fatalf("an open route: %d %s", status, body)
	}
	open["sender_header"], open["sender_secrets"] = "X-Datactl-Relay", []string{"file:/etc/datactl/secrets/relay"}
	if status, body := save("cloud", open); status != http.StatusCreated {
		t.Fatalf("with the proof: %d %s", status, body)
	}
}

// Two copies hold the same message when a sender tried again after a lost
// answer. One decision settles both: the message goes out at most once and
// nobody is told the wrong thing by the other copy.
func TestOneDecisionSettlesEveryCopyOfAHeldMessage(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver8@halden.example", apitest.Role("approver"))
	const id, other = "msg_121212121212121212121212", "msg_343434343434343434343434"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required"), heldReport(other, 1, "approval_required")}, nil)
	w.mailSync(copyB, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	var target gatewayctl.MailHold
	for _, h := range w.holds("held") {
		if h.MessageID == id && h.Copy == copyB {
			target = h
		}
	}
	var done gatewayctl.MailHold
	approver.Must("POST", "/api/v1/mail-holds/"+target.ID+"/release", map[string]any{"note": "ok"}, &done)
	if held := w.holds("held"); len(held) != 1 || held[0].MessageID != other {
		t.Fatalf("still held: %+v", held)
	}
	a, b := w.mailSync(copyA, nil, nil).Commands, w.mailSync(copyB, nil, nil).Commands
	if len(a) != 1 || len(b) != 1 || b[0].Action != "release" || a[0].Action != "drop" {
		t.Fatalf("one copy delivers, the other drops: A %+v B %+v", a, b)
	}
	// The other hold is closed too, and a reviewer cannot release it again.
	for _, h := range w.holds("released") {
		if s, _ := approver.Do("POST", "/api/v1/mail-holds/"+h.ID+"/release", map[string]any{"note": "again"}, nil); s != http.StatusConflict {
			t.Errorf("released twice: %d", s)
		}
	}
	// A copy that reports after the decision is told to drop it.
	copyC := ids.Format("cpy", ids.New())
	w.mailSync(copyC, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	cmds := w.mailSync(copyC, nil, nil)
	if len(cmds.Commands) != 1 || cmds.Commands[0].Action != "drop" {
		t.Fatalf("a late copy: %+v", cmds)
	}
	for _, h := range w.holds("held") {
		if h.MessageID == id {
			t.Fatalf("a decided message is held again: %+v", h)
		}
	}
}

// The decision goes to a copy that is there to carry it out.
func TestADecisionOnAGoneCopyGoesToALivingOne(t *testing.T) {
	w := start(t)
	approver := w.admin.Join("approver9@halden.example", apitest.Role("approver"))
	const id = "msg_565656565656565656565656"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	first := w.holds("held")[0]
	w.exec("UPDATE mail_holds SET held_at = now() - interval '2 hours'")
	w.mailSync(copyB, []gatewayctl.MailHoldReport{heldReport(id, 1, "approval_required")}, nil)
	approver.Must("POST", "/api/v1/mail-holds/"+first.ID+"/release", map[string]any{"note": "ok"}, nil)
	b := w.mailSync(copyB, nil, nil).Commands
	if len(b) != 1 || b[0].Action != "release" {
		t.Fatalf("the living copy: %+v", b)
	}
	if a := w.mailSync(copyA, nil, nil).Commands; len(a) != 1 || a[0].Action != "drop" {
		t.Fatalf("the gone copy: %+v", a)
	}
}

// exec changes rows of the test's tenant directly.
func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	var session api.SessionBody
	w.admin.Must("GET", "/api/v1/session", nil, &session)
	tenant, err := ids.Parse("ten", session.Tenant.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
}

// When only the sender could release it, the mail would end undelivered in
// silence: the people who manage roles are told, once.
func TestNobodyToAskIsSaidToThoseWhoManageRoles(t *testing.T) {
	w := start(t)
	sender := w.admin.Join("nora@corp.example", apitest.Role("security_analyst"))
	// Nobody else holds mail.release.
	w.exec("DELETE FROM role_bindings WHERE role IN ('approver','security_analyst') AND principal_id IN (SELECT id FROM users WHERE email_norm <> 'nora@corp.example')")
	const id = "msg_787878787878787878787878"
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 1, true)}, nil)
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held(id, 2, true)}, nil)
	got := inbox(t, w.admin)
	if len(got) != 1 || !strings.Contains(got[0].Text, "mail.release") || got[0].Link != "/mail/"+w.holds("held")[0].ID {
		t.Fatalf("the administrator was told %d times: %+v", len(got), got)
	}
	if n := len(inbox(t, sender)); n != 0 {
		t.Errorf("the sender got %d messages", n)
	}
	// With somebody to ask, the administrator hears nothing.
	w.admin.Join("approver10@halden.example", apitest.Role("approver"))
	w.mailSync(copyA, []gatewayctl.MailHoldReport{held("msg_909090909090909090909090", 1, true)}, nil)
	if n := len(inbox(t, w.admin)); n != 1 {
		t.Errorf("the administrator got %d messages", n)
	}
}
