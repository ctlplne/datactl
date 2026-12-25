package stewards_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/stewards"
)

type world struct {
	*apitest.Env
	t       *testing.T
	svc     *stewards.Service
	tenant  ids.UUID
	source  ids.UUID
	now     time.Time
	notes   []stewards.Note
	admin   *apitest.Client
	analyst *apitest.Client
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: time.Now().UTC(), source: ids.New()}
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		w.svc = &stewards.Service{DB: e.DB, Now: func() time.Time { return w.now },
			Notify: func(_ context.Context, _ db.Tx, _ ids.UUID, n stewards.Note) error {
				w.notes = append(w.notes, n)
				return nil
			}}
		return []api.Extension{w.svc, &explorer.Service{DB: e.DB}, &access.Service{DB: e.DB}}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'files','Share','active','full')", w.tenant.String(), w.source.String())
		return err
	})
	w.list("hr", "hr/payroll", "hr/payroll/2025.csv", "sales", "sales/leads.csv")
	w.analyst = w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

// list stores a complete listing of folders and files, as a scan does, and
// marks files as restricted.
func (w *world) list(paths ...string) {
	w.t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		var objs []connector.Object
		for _, p := range paths {
			o := connector.Object{Ref: connector.Ref{ID: "p:" + p, Path: p, Revision: "1"}, Kind: "folder", Name: p, State: connector.StatePresent}
			if i := strings.LastIndex(p, "/"); i > 0 {
				o.Parent = "p:" + p[:i]
			}
			if strings.Contains(p, ".") {
				o.Kind = "file"
			}
			objs = append(objs, o)
		}
		if _, err := inventory.UpsertObjects(ctx, tx, w.tenant, w.source, ids.Nil, at, objs); err != nil {
			return err
		}
		if _, err := inventory.FinishListing(ctx, tx, w.source, at); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE objects SET max_tier = 'restricted', content_state = 'complete' WHERE kind = 'file'")
		return err
	})
}

func (w *world) object(path string) string {
	w.t.Helper()
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM objects WHERE path = $1", path).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format("obj", u)
}

func (w *world) user(email string) string {
	w.t.Helper()
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM users WHERE email = $1", email).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format("usr", u)
}

func (w *world) ask(by *apitest.Client, role, email, typ, target string) stewards.Stewardship {
	w.t.Helper()
	var s stewards.Stewardship
	by.Must("POST", "/api/v1/stewardships", map[string]any{"target_type": typ, "target_id": target, "role": role, "user_id": w.user(email), "evidence": "Runs the team that made it.", "answer_in_days": 0}, &s)
	return s
}

func (w *world) route(typ, target string) stewards.Route {
	w.t.Helper()
	var r stewards.Route
	w.analyst.Must("GET", "/api/v1/stewardships/route?target_type="+typ+"&target_id="+target, nil, &r)
	return r
}

func (w *world) unowned() []string {
	w.t.Helper()
	var page api.Page[explorer.Object]
	w.analyst.Must("GET", "/api/v1/objects?unowned=true", nil, &page)
	var out []string
	for _, o := range page.Items {
		out = append(out, o.Path)
	}
	return out
}

func name(p *stewards.Person) string {
	if p == nil {
		return "nobody"
	}
	return strings.TrimPrefix(p.Name, "Person ")
}

func TestAskAcceptAndHandOver(t *testing.T) {
	w := newWorld(t)
	src := ids.Format("src", w.source)
	dana := w.admin.Join("dana@halden.example", apitest.RoleOn("data_owner", src))
	lea := w.admin.Join("lea@halden.example")
	s := w.ask(w.analyst, "owner", "dana@halden.example", "source", src)
	if s.Status != "proposed" || !s.CanAct || s.RespondBy == nil || len(w.notes) != 1 || !strings.Contains(w.notes[0].Text, "Accept or decline") {
		t.Fatalf("asked: %+v %+v", s, w.notes)
	}
	if got := w.route("source", src); got.Owner != nil {
		t.Errorf("somebody owns it without having accepted: %+v", got.Owner)
	}
	// Nobody can accept for somebody else, not even an administrator.
	for _, c := range []*apitest.Client{w.admin, w.analyst} {
		if status, code := c.Do("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil); status != http.StatusForbidden || code != "personal_answer" {
			t.Errorf("an answer for somebody else: %d %s", status, code)
		}
	}
	var token struct {
		Token string `json:"value"`
	}
	dana.Enroll()
	dana.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "robot", "days": 1, "permissions": []string{"inventory.read"}}, &token)
	if token.Token == "" {
		t.Fatal("no token")
	}
	if status, code := w.Bearer(t, token.Token).Do("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil); status != http.StatusForbidden || code != "personal_answer" {
		t.Errorf("an answer through a token: %d %s", status, code)
	}
	dana.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, &s)
	if s.Status != "accepted" || s.ConfirmBy == nil || w.notes[len(w.notes)-1].User.IsNil() {
		t.Errorf("accepted: %+v", s)
	}
	if n := len(w.unowned()); n != 0 {
		t.Errorf("%d objects are unowned under an owned source", n)
	}
	// The owner arranges a deputy. Somebody else without the right cannot.
	if status, code := lea.Do("POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": src, "role": "deputy", "user_id": w.user("lea@halden.example"), "evidence": "", "answer_in_days": 0}, nil); status != http.StatusNotFound {
		t.Errorf("a stranger asks for a deputy: %d %s", status, code)
	}
	if status, code := dana.Do("POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": src, "role": "owner", "user_id": w.user("lea@halden.example"), "evidence": "", "answer_in_days": 0}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Errorf("an owner names the next owner alone: %d %s", status, code)
	}
	d := w.ask(dana, "deputy", "lea@halden.example", "source", src)
	if d.CanAct {
		t.Error("a deputy without any role is shown as able to act")
	}
	if status, code := lea.Do("POST", "/api/v1/stewardships/"+d.ID+"/answer", map[string]any{"accept": false, "note": " "}, nil); status != http.StatusBadRequest {
		t.Errorf("declining without a reason: %d %s", status, code)
	}
	lea.Must("POST", "/api/v1/stewardships/"+d.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	// The next owner is asked. Until the answer comes, Dana stays in charge.
	next := w.ask(w.analyst, "owner", "lea@halden.example", "source", src)
	if got := w.route("source", src); name(got.Owner) != "dana@halden.example" || name(got.Deputy) != "lea@halden.example" {
		t.Errorf("while the next owner thinks: %s, %s", name(got.Owner), name(got.Deputy))
	}
	lea.Must("POST", "/api/v1/stewardships/"+next.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	if got := w.route("source", src); name(got.Owner) != "lea@halden.example" {
		t.Errorf("after the hand-over: %s", name(got.Owner))
	}
	var mine api.Page[stewards.Stewardship]
	dana.Must("GET", "/api/v1/stewardships?user=me", nil, &mine)
	if len(mine.Items) != 1 || mine.Items[0].EndReason != "replaced" {
		t.Errorf("history: %+v", mine.Items)
	}
	// Lea has no role at all and still sees what she answers for.
	lea.Must("GET", "/api/v1/stewardships?user=me&status=open", nil, &mine)
	if len(mine.Items) != 2 {
		t.Errorf("Lea sees %d responsibilities", len(mine.Items))
	}
}

func TestTheNearestOwnerCounts(t *testing.T) {
	w := newWorld(t)
	src := ids.Format("src", w.source)
	dana, lea := w.admin.Join("dana@halden.example"), w.admin.Join("lea@halden.example")
	accept := func(c *apitest.Client, s stewards.Stewardship) stewards.Stewardship {
		t.Helper()
		c.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, &s)
		return s
	}
	if n := len(w.unowned()); n != 2 {
		t.Fatalf("%d unowned files to begin with", n)
	}
	hr := accept(lea, w.ask(w.analyst, "owner", "lea@halden.example", "object", w.object("hr")))
	if got := w.unowned(); len(got) != 1 || got[0] != "sales/leads.csv" {
		t.Errorf("unowned after hr has an owner: %v", got)
	}
	if got := w.route("object", w.object("hr/payroll/2025.csv")); name(got.Owner) != "lea@halden.example" || got.Owner.Via != "object hr" {
		t.Errorf("the owner of the folder answers for the file: %+v", got.Owner)
	}
	accept(dana, w.ask(w.analyst, "owner", "dana@halden.example", "source", src))
	if len(w.unowned()) != 0 {
		t.Errorf("unowned: %v", w.unowned())
	}
	if got := w.route("object", w.object("hr/payroll/2025.csv")); name(got.Owner) != "lea@halden.example" {
		t.Errorf("the nearest owner is %s", name(got.Owner))
	}
	if got := w.route("object", w.object("sales/leads.csv")); name(got.Owner) != "dana@halden.example" {
		t.Errorf("sales belong to %s", name(got.Owner))
	}
	// A new file in the folder is owned from the listing that found it.
	w.list("hr", "hr/payroll", "hr/payroll/2025.csv", "hr/payroll/2026.csv", "sales", "sales/leads.csv")
	var o explorer.ObjectDetail
	w.analyst.Must("GET", "/api/v1/objects/"+w.object("hr/payroll/2026.csv"), nil, &o)
	if o.Owner == nil || o.Owner.Name != "Person lea@halden.example" {
		t.Errorf("the new file belongs to %+v", o.Owner)
	}
	lea.Must("POST", "/api/v1/stewardships/"+hr.ID+"/end", map[string]any{"note": "I change teams."}, nil)
	if got := w.route("object", w.object("hr/payroll/2025.csv")); name(got.Owner) != "dana@halden.example" {
		t.Errorf("after the folder owner resigned: %s", name(got.Owner))
	}
}

// TestNothingIsForgotten follows what happens when people leave, are away or
// simply do not answer.
func TestNothingIsForgotten(t *testing.T) {
	w := newWorld(t)
	src := ids.Format("src", w.source)
	reason := func() string {
		t.Helper()
		var page api.Page[stewards.Unowned]
		w.analyst.Must("GET", "/api/v1/stewardships/unowned", nil, &page)
		if len(page.Items) == 0 {
			return "owned"
		}
		if page.Items[0].Restricted != 2 {
			t.Errorf("counts: %+v", page.Items[0])
		}
		return page.Items[0].Reason
	}
	tidy := func() int {
		t.Helper()
		n, err := w.svc.Tidy(context.Background(), w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := reason(); got != "never_asked" {
		t.Errorf("at first: %s", got)
	}
	dana := w.admin.Join("dana@halden.example")
	s := w.ask(w.analyst, "owner", "dana@halden.example", "source", src)
	if got := reason(); got != "waiting" {
		t.Errorf("after asking: %s", got)
	}
	w.now = w.now.Add(8 * 24 * time.Hour)
	if got := reason(); got != "late" {
		t.Errorf("after eight days: %s", got)
	}
	w.notes = nil
	tidy()
	tidy()
	keys := map[string]int{}
	for _, n := range w.notes {
		keys[n.Key]++
	}
	if len(keys) != 1 || !strings.Contains(w.notes[0].Subject, "late") {
		t.Errorf("reminders: %+v", w.notes)
	}
	dana.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": false, "note": "Ask Lea."}, nil)
	if got := reason(); got != "declined" {
		t.Errorf("after declining: %s", got)
	}
	s = w.ask(w.analyst, "owner", "dana@halden.example", "source", src)
	dana.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	if got := reason(); got != "owned" {
		t.Errorf("after accepting: %s", got)
	}
	// The person can read back their own away date; it is gone once they say they are back.
	var me struct {
		User struct {
			AwayUntil *time.Time `json:"away_until"`
		} `json:"user"`
	}
	dana.Must("PUT", "/api/v1/me/away", map[string]any{"until": time.Now().Add(90 * 24 * time.Hour)}, nil)
	dana.Must("GET", "/api/v1/session", nil, &me)
	if me.User.AwayUntil == nil {
		t.Error("the session does not say until when the person is away")
	}
	dana.Must("PUT", "/api/v1/me/away", map[string]any{"until": nil}, nil)
	me.User.AwayUntil = nil
	dana.Must("GET", "/api/v1/session", nil, &me)
	if me.User.AwayUntil != nil {
		t.Errorf("back again, but the session says %v", me.User.AwayUntil)
	}
	until := w.now.Add(48 * time.Hour)
	dana.Must("PUT", "/api/v1/me/away", map[string]any{"until": until}, nil)
	if got := w.route("source", src); got.Owner == nil || got.Owner.AwayUntil == nil {
		t.Errorf("the route does not say that the owner is away: %+v", got.Owner)
	}
	w.now = w.now.Add(72 * time.Hour)
	if got := w.route("source", src); got.Owner == nil || got.Owner.AwayUntil != nil {
		t.Errorf("back again: %+v", got.Owner)
	}
	// Half a year later nobody has confirmed it.
	w.now = w.now.Add(170 * 24 * time.Hour)
	w.notes = nil
	tidy()
	if len(w.notes) != 1 || !strings.Contains(w.notes[0].Subject, "confirm") {
		t.Errorf("before the confirmation is due: %+v", w.notes)
	}
	w.now = w.now.Add(12 * 24 * time.Hour)
	var late api.Page[stewards.Stewardship]
	w.analyst.Must("GET", "/api/v1/stewardships?status=late", nil, &late)
	if len(late.Items) != 1 || !late.Items[0].Overdue {
		t.Errorf("late confirmations: %+v", late.Items)
	}
	dana.Must("POST", "/api/v1/stewardships/"+s.ID+"/confirm", map[string]any{}, &s)
	if s.Overdue {
		t.Errorf("confirmed: %+v", s)
	}
	w.admin.Must("POST", "/api/v1/users/"+w.user("dana@halden.example")+"/status", map[string]any{"status": "departed", "reason": "left the company"}, nil)
	if got := w.route("source", src); got.Owner != nil {
		t.Errorf("somebody who left is still asked: %+v", got.Owner)
	}
	if n := tidy(); n != 1 {
		t.Errorf("%d responsibilities ended", n)
	}
	if got := reason(); got != "departed" {
		t.Errorf("after leaving: %s", got)
	}
	if tidy() != 0 {
		t.Error("tidying twice did something")
	}
}

func TestSuggestionsNameTheirEvidence(t *testing.T) {
	w := newWorld(t)
	w.admin.Join("dana@halden.example")
	outsider := w.admin.Join("olga@halden.example")
	w.tx(func(ctx context.Context, tx db.Tx) error {
		if _, err := inventory.UpsertAccess(ctx, tx, w.tenant, w.source, time.Now().UTC(), []connector.AccessFact{
			{Principal: &connector.Principal{Ref: connector.Ref{ID: "uid:501"}, Kind: "user", Name: "dana", Email: "Dana@halden.example"}},
			{Principal: &connector.Principal{Ref: connector.Ref{ID: "uid:0"}, Kind: "user", Name: "root"}}}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE objects SET owner_ref = CASE WHEN path LIKE 'hr%' THEN 'dana' ELSE 'root' END")
		return err
	})
	var page api.Page[stewards.Suggestion]
	target := "/api/v1/stewardships/suggestions?target_type=object&target_id=" + w.object("hr/payroll/2025.csv")
	w.analyst.Must("GET", target, nil, &page)
	if len(page.Items) != 1 || page.Items[0].User != w.user("dana@halden.example") || page.Items[0].Strength != "strong" || !strings.Contains(page.Items[0].Evidence, "owns hr/payroll/2025.csv") {
		t.Errorf("suggestions: %+v", page.Items)
	}
	if status, _ := outsider.Do("GET", target, nil, nil); status != http.StatusForbidden {
		t.Errorf("somebody without a role gets suggestions: %d", status)
	}
	var list api.Page[stewards.Stewardship]
	w.ask(w.analyst, "owner", "dana@halden.example", "object", w.object("hr"))
	outsider.Must("GET", "/api/v1/stewardships", nil, &list)
	if len(list.Items) != 0 {
		t.Errorf("somebody without a role sees who answers for what: %+v", list.Items)
	}
}
