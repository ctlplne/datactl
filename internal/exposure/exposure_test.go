package exposure_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
)

var company = []string{
	"hana in payroll-readers", "fred in payroll-readers", "sam in sales", "kim in sales",
	"payroll-readers on payroll.csv", "sales on orders.csv", "everyone on handbook.pdf", "sales on leads.csv", "auditors@partner on leads.csv",
	"hana on notes.txt",
}

func estateWorld(t *testing.T) *world {
	w := newWorld(t, company...)
	w.found("payroll.csv", "restricted", 500)
	w.found("orders.csv", "confidential", 500)
	w.found("handbook.pdf", "internal", 3)
	w.found("leads.csv", "confidential", 500)
	w.rank()
	return w
}

func TestTheListSaysWhoCanReadWhatAndWhatIsNotKnown(t *testing.T) {
	w := estateWorld(t)
	order, by := w.list(w.analyst)
	if len(order) != 5 {
		t.Fatalf("list %v", order)
	}
	// notes.txt was never read: it ranks as if it were full of restricted
	// data, and says so.
	if !by["notes.txt"].Uncertain || by["notes.txt"].Score <= by["orders.csv"].Score || by["notes.txt"].KnownScore >= by["notes.txt"].Score {
		t.Fatalf("an unread file: %+v against %+v", by["notes.txt"], by["orders.csv"])
	}
	// Somebody of another organisation and more reach put leads above orders.
	if by["leads.csv"].Score <= by["orders.csv"].Score || by["leads.csv"].Outside != 1 || !by["leads.csv"].Uncertain {
		t.Fatalf("leads %+v, orders %+v", by["leads.csv"], by["orders.csv"])
	}
	if !by["handbook.pdf"].Everybody || by["payroll.csv"].Readers != 2 || by["payroll.csv"].Uncertain {
		t.Fatalf("handbook %+v, payroll %+v", by["handbook.pdf"], by["payroll.csv"])
	}
	if !slices.IsSortedFunc(order, func(a, b string) int { return by[b].Score - by[a].Score }) {
		t.Fatalf("not in order of rank: %v", order)
	}
	d := w.detail(by["leads.csv"].Object)
	if f := factor(d, exposure.Outside); f.Unknown != true || f.Points <= 0 || d.Facts.Opaque != 1 || d.Facts.Paths["group"] == 0 {
		t.Fatalf("leads in detail: %+v", d)
	}
	// Paging follows the order.
	var page api.Page[exposure.Item]
	var seen []string
	after := ""
	for {
		page = api.Page[exposure.Item]{}
		w.analyst.Must("GET", "/api/v1/exposure?limit=2&after="+after, nil, &page)
		for _, x := range page.Items {
			seen = append(seen, x.Path)
		}
		if after = page.Next; after == "" {
			break
		}
	}
	if !slices.Equal(seen, order) {
		t.Fatalf("paged %v, whole %v", seen, order)
	}
	// Another organisation sees nothing of it.
	other := w.NewTenant(t, "other")
	p := &authn.Principal{Kind: "user", Tenant: other, Access: authz.Resolve([]authz.Binding{{Role: "tenant_admin", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
	items, _, err := w.svc.List(context.Background(), p, exposure.Filter{Limit: 10})
	if err != nil || len(items) != 0 {
		t.Fatalf("another organisation sees %v, %v", items, err)
	}
	// Somebody who may see another source only sees none of these.
	var second struct{ ID string }
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Second", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "y"}, "secrets": map[string]string{}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &second)
	nobody := w.admin.Join("lee@halden.example", apitest.RoleOn("data_owner", second.ID))
	if order, _ := w.list(nobody); len(order) != 0 {
		t.Fatalf("outside the scope %v", order)
	}
	if status, _ := nobody.Do("GET", "/api/v1/exposure/"+by["payroll.csv"].Object, nil, nil); status != 404 {
		t.Fatalf("outside the scope an object was explained: %d", status)
	}
}

func TestARankMovesWhenAccessGoesAndSaysWhy(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	before := by["leads.csv"]
	estate.Edit("no auditors@partner on leads.csv")
	w.collect()
	_, by = w.list(w.analyst)
	after := by["leads.csv"]
	if after.Score >= before.Score || after.Outside != 0 || after.Uncertain {
		t.Fatalf("before %+v, after %+v", before, after)
	}
	d := w.detail(after.Object)
	// Newest first: the access went; before that the content was read; before
	// that the first rank.
	if len(d.History) != 3 || *d.History[0].Previous != before.Score || d.History[0].Score != after.Score || d.History[2].Previous != nil ||
		!slices.ContainsFunc(d.History[0].Causes, func(c exposure.Cause) bool { return c.Factor == exposure.Outside }) {
		t.Fatalf("history %+v", d.History)
	}
	// Looking again without a change adds nothing.
	w.collect()
	if d := w.detail(after.Object); len(d.History) != 3 {
		t.Fatalf("history grew without a movement: %+v", d.History)
	}
}

func TestWeightsCountOnlyAfterAPreview(t *testing.T) {
	w := estateWorld(t)
	_, before := w.list(w.analyst)
	heavy := exposure.DefaultWeights()
	heavy[exposure.Everybody] = 1000
	if status, _ := w.analyst.Do("POST", "/api/v1/exposure-weights", map[string]any{"weights": heavy, "reason": "handbooks matter most"}, nil); status != 403 {
		t.Fatalf("an analyst changed the weights: %d", status)
	}
	var v exposure.Version
	w.admin.Must("POST", "/api/v1/exposure-weights", map[string]any{"weights": heavy, "reason": "handbooks matter most"}, &v)
	if v.Version != 1 || v.Active || v.Preview.Objects != 5 || v.Preview.Higher != 1 || v.Preview.Unchanged != 4 {
		t.Fatalf("draft %+v %+v", v, v.Preview)
	}
	w.rank()
	if _, now := w.list(w.analyst); now["handbook.pdf"].Score != before["handbook.pdf"].Score {
		t.Fatal("a draft already counts")
	}
	var second exposure.Version
	w.admin.Must("POST", "/api/v1/exposure-weights", map[string]any{"weights": heavy, "reason": "the same, saved again"}, &second)
	w.admin.Must("POST", "/api/v1/exposure-weights/1/activate", nil, nil)
	w.work()
	_, now := w.list(w.analyst)
	if now["handbook.pdf"].Score <= before["handbook.pdf"].Score {
		t.Fatalf("handbook still %d", now["handbook.pdf"].Score)
	}
	d := w.detail(now["handbook.pdf"].Object)
	if d.WeightsVersion != 1 || factor(d, exposure.Everybody).Weight != 1000 || d.History[0].Causes[0].Factor != exposure.Everybody {
		t.Fatalf("detail %+v", d)
	}
	// The preview of the second draft compared with version 0.
	if status, code := w.admin.Do("POST", "/api/v1/exposure-weights/2/activate", nil, nil); status != 409 {
		t.Fatalf("an outdated preview was activated: %d %s", status, code)
	}
}

func TestAChallengeNeedsASecondPersonAndEnds(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	handbook := by["handbook.pdf"]
	until := time.Now().Add(30 * 24 * time.Hour)
	ask := map[string]any{"factor": "everybody", "reason": "the handbook is meant for all staff", "until": until}
	both := w.admin.Join("bo@halden.example", apitest.Role("security_analyst"), apitest.Role("approver"))
	var c exposure.Challenge
	both.Must("POST", "/api/v1/exposure/"+handbook.Object+"/challenges", ask, &c)
	decide := map[string]any{"confirm": true, "note": "agreed"}
	if status, code := both.Do("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", decide, nil); status != 403 || code != "own_work" {
		t.Fatalf("confirmed their own challenge: %d %s", status, code)
	}
	if status, _ := w.analyst.Do("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", decide, nil); status != 403 {
		t.Fatalf("an analyst confirmed: %d", status)
	}
	if status, _ := w.admin.Do("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", decide, nil); status != 403 {
		t.Fatalf("whoever sets the weights confirmed a challenge: %d", status)
	}
	w.work()
	if _, now := w.list(w.analyst); now["handbook.pdf"].Score != handbook.Score {
		t.Fatal("a challenge counts before anybody confirmed it")
	}
	w.approver.Must("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", decide, &c)
	w.work()
	_, now := w.list(w.analyst)
	d := w.detail(handbook.Object)
	if c.State != "confirmed" || now["handbook.pdf"].Score >= handbook.Score || factor(d, "everybody").SetAside != c.ID || factor(d, "everybody").Points != 0 {
		t.Fatalf("after the confirmation %+v %+v", c, factor(d, "everybody"))
	}
	// An unknown factor cannot be set aside.
	ask["factor"] = "sensitivity"
	if status, _ := w.analyst.Do("POST", "/api/v1/exposure/"+by["notes.txt"].Object+"/challenges", ask, nil); status != 409 {
		t.Fatalf("set an unknown factor aside: %d", status)
	}
	// It ends on its date, and the factor counts again.
	w.skew = 31 * 24 * time.Hour
	w.rank()
	var list api.Page[exposure.Challenge]
	w.analyst.Must("GET", "/api/v1/exposure-challenges?object="+handbook.Object, nil, &list)
	if d := w.detail(handbook.Object); factor(d, "everybody").SetAside != "" || list.Items[0].State != "expired" {
		t.Fatalf("after the date: %+v %+v", factor(d, "everybody"), list.Items)
	}
}

func TestChallengeDistinguishesPeopleWithTheSameDisplayName(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	w.exec1("UPDATE users SET display_name = 'Lee' WHERE email_norm IN ($1,$2)", w.analyst.Email, w.approver.Email)
	type session struct{ User struct{ ID string } }
	var a, b session
	w.analyst.Must("GET", "/api/v1/session", nil, &a)
	w.approver.Must("GET", "/api/v1/session", nil, &b)
	if a.User.ID == "" || b.User.ID == "" || a.User.ID == b.User.ID {
		t.Fatal("expected two named accounts")
	}
	var c struct {
		ID          string
		AskedBy     string `json:"asked_by"`
		AskedByID   string `json:"asked_by_id"`
		DecidedBy   string `json:"decided_by"`
		DecidedByID string `json:"decided_by_id"`
	}
	ask := map[string]any{"factor": "everybody", "reason": "all staff need this handbook", "until": time.Now().Add(24 * time.Hour)}
	w.analyst.Must("POST", "/api/v1/exposure/"+by["handbook.pdf"].Object+"/challenges", ask, &c)
	if c.AskedBy != "Lee" || c.AskedByID != a.User.ID || c.DecidedByID != "" {
		t.Error("the API could not identify the requester alone")
	}
	w.approver.Must("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", map[string]any{"confirm": true, "note": "agreed"}, &c)
	if c.AskedBy != c.DecidedBy || c.AskedByID != a.User.ID || c.DecidedByID != b.User.ID {
		t.Error("the API could not distinguish the approver from the requester")
	}
}

func TestAChallengeEndsWhenTheFactorGrows(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	orders := by["orders.csv"]
	var c exposure.Challenge
	w.analyst.Must("POST", "/api/v1/exposure/"+orders.Object+"/challenges", map[string]any{"factor": "people", "reason": "the sales team works with orders", "until": time.Now().Add(24 * time.Hour * 30)}, &c)
	w.approver.Must("POST", "/api/v1/exposure-challenges/"+c.ID+"/decision", map[string]any{"confirm": true, "note": ""}, nil)
	w.work()
	_, now := w.list(w.analyst)
	set := now["orders.csv"].Score
	if set >= orders.Score {
		t.Fatalf("not set aside: %d", set)
	}
	estate.Edit("lou on orders.csv")
	w.collect()
	d := w.detail(orders.Object)
	if f := factor(d, "people"); f.SetAside != "" || f.Points <= 0 || d.Score <= orders.Score {
		t.Fatalf("more people, and still set aside: %+v", f)
	}
}

func TestTheTopOfTheListBecomesCasesAndAChange(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	payroll := by["payroll.csv"].Object
	var out struct{ Items []exposure.OpenedCase }
	in := map[string]any{"object_ids": []string{payroll}, "severity": "high"}
	w.analyst.Must("POST", "/api/v1/exposure-cases", in, &out)
	first := out.Items[0]
	w.analyst.Must("POST", "/api/v1/exposure-cases", in, &out)
	if first.Old || !out.Items[0].Old || out.Items[0].Case != first.Case {
		t.Fatalf("cases %+v then %+v", first, out.Items)
	}
	lines := estate.Lines()
	var c changes.Change
	w.analyst.Must("POST", "/api/v1/exposure/"+payroll+"/change", map[string]any{"principal_ids": []string{w.principal("fred")}, "reason": "fred moved to another team"}, &c)
	w.work()
	w.analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "proposed" || len(c.Items) != 1 || !slices.Equal(estate.Lines(), lines) {
		t.Fatalf("change %+v; nothing may change before somebody approves", c)
	}
	// Ending the access of one person that only a shared grant gives would end
	// the access of others too: that has to be said.
	var page api.Page[exposure.Item]
	w.analyst.Must("GET", "/api/v1/exposure", nil, &page)
	status, _ := w.analyst.Do("POST", "/api/v1/exposure/"+by["handbook.pdf"].Object+"/change", map[string]any{"principal_ids": []string{w.principal("sam")}, "reason": "sam should not read it"}, nil)
	if status != 409 {
		t.Fatalf("a removal that hits others went through: %d", status)
	}
}

// A place that the source did not let datactl read may have changed. It raises
// uncertainty and never lowers the rank.
func TestAnAccessGapMakesTheRankUncertain(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	before := by["payroll.csv"]
	w.exec1(`INSERT INTO access_gaps (tenant_id, id, source_id, target_type, target_id, first_seen_at, last_seen_at)
		SELECT tenant_id, $1, source_id, 'object', id, now(), now() FROM objects WHERE path = 'payroll.csv'`, ids.New().String())
	w.exec1("UPDATE exposure_sources SET dirty = dirty + 1")
	w.rank()
	_, by = w.list(w.analyst)
	after := by["payroll.csv"]
	if before.Uncertain || !after.Uncertain || after.Score <= before.Score {
		t.Fatalf("before %+v, under a gap %+v", before, after)
	}
	if f := factor(w.detail(after.Object), exposure.Public); !f.Unknown || !strings.Contains(f.Why, "could not be confirmed") {
		t.Fatalf("%+v", f)
	}
}

// A use that names nobody may have been anybody's.
func TestARecentUseThatCouldBeTheirsKeepsAnAccessFromCountingAsUnused(t *testing.T) {
	object, who, other := ids.New(), ids.New(), ids.New()
	now := time.Now()
	from := now.AddDate(0, 0, -90)
	for name, used := range map[string]map[ids.UUID]map[ids.UUID]time.Time{
		"by nobody named":  {object: {ids.Nil: now}},
		"of nothing named": {ids.Nil: {who: now}},
		"neither":          {ids.Nil: {ids.Nil: now}},
	} {
		if last, unsure := exposure.Recent(used, object, who, from); !last.IsZero() || !unsure {
			t.Errorf("%s: %v %t", name, last, unsure)
		}
	}
	if _, unsure := exposure.Recent(map[ids.UUID]map[ids.UUID]time.Time{ids.Nil: {other: now}, object: {ids.Nil: from.Add(-time.Hour)}}, object, who, from); unsure {
		t.Error("somebody else's use, or an old one, made it unsure")
	}
}
