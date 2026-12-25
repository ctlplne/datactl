package trial

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/receivers"
)

// The company's mistake: the group behind the AI agent was put into a finance
// group that inherits payroll. These steps find it, get a person to deal with
// it although the first one does not answer, repair it under review, and check
// every claim by logging in to the database as the people concerned.

const (
	agentRole  = "app_ai_support_agent"
	pagerPhone = "+49 171 555 0100"
)

type excess struct {
	owner, deputy, analyst, operator *person

	mail   *receivers.SMTP
	pager  *receivers.HTTP
	paging *receivers.HTTP

	payroll   string // object ID
	agent     string // principal ID
	incident  string // case ID
	change    string
	original  string            // the membership as the company had it
	databases map[string]string // role to password for the independent logins
}

// governedAccess adds the steps to a journey that has connected the database.
func governedAccess(ctx context.Context, t *Trial, k *task) *excess {
	x := &excess{databases: map[string]string{}}
	t.onStop = append(t.onStop, x.close)
	need := []string{"scan-crash"}
	t.step("readers", "Who can read each table, and why, matches the answer key", need, func() error { return x.readers(ctx, t, k, false) })
	t.step("channels", "A mail server, a pager and a paging service are connected, and people confirm their addresses", need, func() error { return x.channels(ctx, k) })
	t.step("owners", "An owner and a deputy accept the database in person, and data without an owner is listed", []string{"channels"}, func() error { return x.owners(ctx, t, k) })
	t.step("intended", "What the agent needs is approved by the owner; the rest stays a problem", []string{"owners", "readers"}, func() error { return x.intended(ctx, k) })
	t.step("incident", "The owner stays silent, datactl restarts, and the deputy is told on another channel", []string{"intended"}, func() error { return x.missed(ctx, t, k) })
	t.step("change-account", "The database gets an account that can change two groups and nothing else", []string{"readers"}, func() error { return x.account(ctx, t, k) })
	t.step("concurrent-edit", "A colleague's edit during the change survives it", []string{"change-account", "owners"}, func() error { return x.colleague(ctx, t, k) })
	t.step("repair", "The excess permission goes through review, the agent loses payroll and nobody else does", []string{"change-account", "incident"}, func() error { return x.repair(ctx, t, k) })
	t.step("restore", "The change is taken back exactly, and the problem returns with it", []string{"repair"}, func() error { return x.restore(ctx, t, k) })
	t.step("final-repair", "The final repair closes the case, and the readers match the answer key", []string{"restore"}, func() error { return x.final(ctx, t, k) })
	return x
}

func (x *excess) close() {
	if x.mail != nil {
		x.mail.Close()
	}
	for _, h := range []*receivers.HTTP{x.pager, x.paging} {
		if h != nil {
			h.Close()
		}
	}
}

func (t *Trial) accessFacts() dataset.TenantAccess {
	i := slices.IndexFunc(t.access.Tenants, func(a dataset.TenantAccess) bool { return a.ID == company })
	return t.access.Tenants[i]
}

type reader struct {
	Principal struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"principal"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

func (x *excess) read(ctx context.Context, u *person, object string) (map[string]reader, error) {
	var page struct {
		Items []reader `json:"items"`
	}
	if err := u.call(ctx, "GET", "/api/v1/objects/"+object+"/access?limit=200", nil, &page); err != nil {
		return nil, err
	}
	out := map[string]reader{}
	for _, r := range page.Items {
		out[r.Principal.Name] = r
	}
	return out, nil
}

// readers compares the readers of every table with the answer key, before or
// after the repair.
func (x *excess) readers(ctx context.Context, t *Trial, k *task, repaired bool) error {
	objs, err := all[object](ctx, k.admin, "/api/v1/objects?source="+k.source)
	if err != nil {
		return err
	}
	byPath := map[string]string{}
	for _, o := range objs {
		byPath[o.Path] = o.ID
	}
	var wrong []string
	compared, answers := 0, 0
	for _, f := range t.accessFacts().Objects {
		if f.System != "postgres" {
			continue
		}
		table := f.Object[strings.LastIndex(f.Object, "/")+1:]
		id := ""
		for p, o := range byPath {
			if strings.HasSuffix(p, strings.Replace(table, ".", "/", 1)) {
				id = o
			}
		}
		if id == "" {
			wrong = append(wrong, table+" is not in the inventory")
			continue
		}
		if table == "public.payroll" {
			x.payroll = id
		}
		got, err := x.read(ctx, k.admin, id)
		if err != nil {
			return err
		}
		expected := map[string]bool{}
		if repaired {
			for _, p := range f.PostRemediation {
				expected[p] = true
			}
		} else {
			for _, r := range f.ExpectedReaders {
				expected[r.Principal] = true
			}
		}
		compared++
		for name := range expected {
			answers++
			// The owner of the tables is a role without a login. Nobody signs in as
			// it, so the product does not list it as a reader.
			if r, ok := got[name]; name != "appdb_owner" && (!ok || r.State != "allowed" && r.State != "limited") {
				wrong = append(wrong, table+": "+name+" is missing")
			}
		}
		for name, r := range got {
			if name == agentRole {
				x.agent = r.Principal.ID
			}
			// Superusers and the roles of the lab's tool server are outside the
			// answer key.
			if r.State != "allowed" && r.State != "limited" || expected[name] || strings.HasPrefix(name, "lab_") || name == "postgres" || strings.Contains(strings.ToLower(r.Summary), "superuser") {
				continue
			}
			wrong = append(wrong, table+": "+name+" is listed: "+r.Summary)
		}
	}
	slices.Sort(wrong)
	t.measure("tables", compared)
	t.measure("answers", answers)
	t.measure("wrong", wrong)
	if err := want(compared >= 7 && len(wrong) == 0, "%d differences from the answer key", len(wrong)); err != nil {
		return err
	}
	if repaired {
		return nil
	}
	// Why the agent reads payroll, step by step.
	var e explanation
	if err := k.admin.call(ctx, "GET", "/api/v1/objects/"+x.payroll+"/access/"+x.agent, nil, &e); err != nil {
		return err
	}
	var way []string
	if len(e.Paths) == 1 {
		for _, s := range e.Paths[0].Steps {
			way = append(way, s.Group.Name)
		}
	}
	t.measure("why", e.Summary)
	return want(slices.Equal(way, []string{"grp_support_tools", "grp_finance_reporting", "grp_hr_payroll"}), "the way to payroll is told as %v: %s", way, e.Summary)
}

type explanation struct {
	Summary string `json:"summary"`
	Paths   []struct {
		Steps []struct {
			Group struct{ Name string } `json:"group"`
		} `json:"steps"`
	} `json:"paths"`
	Fixes []struct {
		Steps []struct {
			Kind string `json:"kind"`
			ID   string `json:"id"`
			Text string `json:"text"`
		} `json:"steps"`
		Others []struct {
			Name string `json:"name"`
		} `json:"others"`
	} `json:"fixes"`
}

var sixDigits = regexp.MustCompile(`\b[0-9]{6}\b`)

func (x *excess) channels(ctx context.Context, k *task) error {
	ca, err := receivers.NewAuthority()
	if err != nil {
		return err
	}
	cert, err := ca.Issue("localhost")
	if err != nil {
		return err
	}
	if x.mail, err = receivers.NewSMTP(receivers.SMTPOptions{Mode: "tls", TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}); err != nil {
		return err
	}
	secret := "lab-pager-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	x.pager = receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.Webhook, Secrets: []string{secret}})
	x.pager.Set(func(s *receivers.HTTPSwitches) { s.Receipt = "response" })
	x.paging = receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.PagerDuty})
	add := func(in map[string]any) (string, error) {
		var out struct {
			Channel struct{ ID string } `json:"channel"`
		}
		err := k.admin.call(ctx, "POST", "/api/v1/notify/channels", in, &out)
		return out.Channel.ID, err
	}
	// Without the explicit permission a channel cannot reach this machine.
	if err := k.admin.call(ctx, "POST", "/api/v1/notify/channels", map[string]any{"kind": "webhook", "name": "Clear", "scope": "shared", "settings": map[string]any{"url": x.pager.URL() + "/page"}, "secrets": map[string]string{}}, nil); err == nil {
		return errors.New("a webhook without encryption was accepted without being allowed")
	}
	mail, err := add(map[string]any{"kind": "smtp", "name": "Mail", "scope": "personal", "settings": map[string]any{"host": "localhost", "port": x.mail.Port(), "security": "tls", "from": "datactl@halden.example", "ca_pem": ca.PEM, "allow_private": true}, "secrets": map[string]string{}})
	if err != nil {
		return err
	}
	pager, err := add(map[string]any{"kind": "webhook", "name": "Pager", "scope": "personal", "settings": map[string]any{"url": x.pager.URL() + "/page", "allow_cleartext": true, "allow_private": true}, "secrets": map[string]string{"signing": secret}})
	if err != nil {
		return err
	}
	room, err := add(map[string]any{"kind": "pagerduty", "name": "On call", "scope": "shared", "settings": map[string]any{"url": x.paging.URL() + "/v2/enqueue", "allow_cleartext": true, "allow_private": true}, "secrets": map[string]string{"routing_key": strings.Repeat("a1", 16)}})
	if err != nil {
		return err
	}
	if err := k.admin.call(ctx, "PUT", "/api/v1/case-rooms/"+room, map[string]any{"min_severity": "high"}, nil); err != nil {
		return err
	}
	for _, p := range []struct {
		who         **person
		name, email string
		role        string
	}{
		{&x.owner, "Nadia Okafor", "nadia.okafor@halden.example", "data_owner@source:" + k.source},
		{&x.deputy, "Henrik Lund", "henrik.lund@halden.example", "data_owner@source:" + k.source},
		{&x.analyst, "Ines Moreau", "ines.moreau@halden.example", "security_analyst"},
		{&x.operator, "Kofi Mensah", "kofi.mensah@halden.example", "change_operator"},
	} {
		u, err := k.admin.invite(ctx, p.name, p.email, p.role)
		if err != nil {
			return err
		}
		*p.who = u
	}
	confirm := func(u *person, channel, address string, sent func() []string) error {
		before := len(sent())
		var c struct{ ID string }
		if err := u.call(ctx, "POST", "/api/v1/notify/contacts", map[string]any{"channel_id": channel, "address": address}, &c); err != nil {
			return err
		}
		if err := eventually(ctx, 30*time.Second, "the code arrives at "+address, func() (bool, error) { return len(sent()) > before, nil }); err != nil {
			return err
		}
		if err := u.refused(ctx, "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": "000000"}, "code_invalid"); err != nil {
			return err
		}
		list := sent()
		return u.call(ctx, "POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": sixDigits.FindString(list[len(list)-1])}, nil)
	}
	return errors.Join(confirm(x.owner, mail, x.owner.email, x.mails), confirm(x.deputy, mail, x.deputy.email, x.mails), confirm(x.deputy, pager, pagerPhone, x.pages))
}

func (x *excess) mails() []string {
	var out []string
	for _, m := range x.mail.Mails() {
		out = append(out, string(m.Raw))
	}
	return out
}

type page struct {
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
	Ref     struct {
		Type, ID string
	} `json:"ref"`
}

func (x *excess) pages() []string {
	var out []string
	for _, r := range x.pager.Requests() {
		var p page
		if json.Unmarshal(r.Body, &p) == nil {
			out = append(out, p.Text)
		}
	}
	return out
}

func (x *excess) owners(ctx context.Context, t *Trial, k *task) error {
	// Short waits, so that a real missed deadline fits into the trial. Nobody
	// answers for anything yet, so the plan starts at once.
	plan := map[string]any{"fix_hours": 24, "steps": []map[string]any{{"who": []string{"owner"}, "minutes": 1, "channels": "all"}, {"who": []string{"deputy"}, "minutes": 30, "channels": "other"}, {"who": []string{"managers"}, "minutes": 30, "channels": "all"}}}
	if err := k.admin.call(ctx, "PUT", "/api/v1/case-plans/high", map[string]any{"plan": plan}, nil); err != nil {
		return err
	}
	type unowned struct {
		Source string `json:"source_id"`
		Name   string `json:"source_name"`
		Reason string `json:"reason"`
	}
	before, err := all[unowned](ctx, k.admin, "/api/v1/stewardships/unowned")
	if err != nil {
		return err
	}
	i := slices.IndexFunc(before, func(u unowned) bool { return u.Source == k.source })
	if i < 0 || before[i].Reason != "never_asked" {
		return fmt.Errorf("the database is not listed as unowned: %+v", before)
	}
	for _, p := range []struct {
		who  *person
		role string
	}{{x.owner, "owner"}, {x.deputy, "deputy"}} {
		var me struct {
			User struct{ ID string } `json:"user"`
		}
		if err := p.who.call(ctx, "GET", "/api/v1/session", nil, &me); err != nil {
			return err
		}
		var s struct{ ID, Status string }
		if err := k.admin.call(ctx, "POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": k.source, "role": p.role, "user_id": me.User.ID, "evidence": "Runs the team that made this database.", "answer_in_days": 0}, &s); err != nil {
			return err
		}
		if err := errors.Join(
			k.admin.refused(ctx, "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, "personal_answer"),
			p.who.call(ctx, "POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, &s),
			want(s.Status == "accepted" || s.Status == "proposed", "the answer left the state %s", s.Status),
		); err != nil {
			return err
		}
	}
	after, err := all[unowned](ctx, k.admin, "/api/v1/stewardships/unowned")
	if err != nil {
		return err
	}
	var names []string
	for _, u := range after {
		names = append(names, u.Name+": "+u.Reason)
	}
	t.measure("still_unowned", names)
	return want(!slices.ContainsFunc(after, func(u unowned) bool { return u.Source == k.source }), "the database is still listed as unowned")
}

// intended has the owner approve the one restricted table that the agent needs
// for its work, so that the case is about what nobody wants.
func (x *excess) intended(ctx context.Context, k *task) error {
	objs, err := all[object](ctx, k.admin, "/api/v1/objects?source="+k.source)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(objs, func(o object) bool { return strings.HasSuffix(o.Path, "/customers") })
	if i < 0 {
		return errors.New("the customer table is not in the inventory")
	}
	var a struct{ ID, State string }
	in := map[string]any{"principal_id": x.agent, "object_id": objs[i].ID, "action": "read", "reason": "The support assistant looks up the customer of an order.", "until": time.Now().AddDate(0, 6, 0)}
	if err := x.analyst.call(ctx, "POST", "/api/v1/access-approvals", in, &a); err != nil {
		return err
	}
	if err := x.owner.enroll(ctx); err != nil {
		return err
	}
	return errors.Join(
		x.analyst.refused(ctx, "/api/v1/access-approvals/"+a.ID+"/decision", map[string]any{"approve": true, "note": ""}, "forbidden"),
		x.owner.call(ctx, "POST", "/api/v1/access-approvals/"+a.ID+"/decision", map[string]any{"approve": true, "note": "Its job."}, &a),
	)
}

type incidentCase struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	State    string `json:"state"`
	Present  bool   `json:"present"`
	Title    string `json:"title"`
	Role     string `json:"asked_as"`
	Assignee string `json:"assignee_name"`
	Reopened int    `json:"reopened"`
	Events   []struct {
		At    time.Time `json:"at"`
		Event string    `json:"event"`
		Note  string    `json:"note"`
	} `json:"events"`
	Deliveries []struct {
		Name, Channel, State string
	} `json:"deliveries"`
}

func (c incidentCase) events() []string {
	var out []string
	for _, e := range c.Events {
		out = append(out, e.Event)
	}
	return out
}

func (x *excess) incidentNow(ctx context.Context, u *person) (incidentCase, error) {
	var c incidentCase
	err := u.call(ctx, "GET", "/api/v1/cases/"+x.incident, nil, &c)
	return c, err
}

// missed links the agent to its database account, which makes the excess
// access an incident, lets the owner stay silent, and kills datactl while the
// deadline is running.
func (x *excess) missed(ctx context.Context, t *Trial, k *task) error {
	if err := x.analyst.call(ctx, "PUT", "/api/v1/principals/"+x.agent+"/identity", map[string]any{"identity_id": "", "kind": "agent", "name": "Support assistant", "email": "", "service_id": ""}, nil); err != nil {
		return err
	}
	if err := k.accessScan(ctx); err != nil {
		return err
	}
	if err := eventually(ctx, time.Minute, "a case opens", func() (bool, error) {
		list, err := all[incidentCase](ctx, k.admin, "/api/v1/cases?kind=exposure&source="+k.source)
		for _, c := range list {
			if c.Rule == "exposure.agent" {
				x.incident = c.ID
			}
		}
		return x.incident != "", err
	}); err != nil {
		return err
	}
	c, err := x.incidentNow(ctx, x.owner)
	if err != nil {
		return err
	}
	t.measure("title", c.Title)
	if err := errors.Join(
		want(c.Role == "owner" && c.Assignee == x.owner.name, "the first person asked is %s as %s", c.Assignee, c.Role),
		want(c.Severity == "high" && c.Present, "the case is %s, present %t", c.Severity, c.Present),
		eventually(ctx, 30*time.Second, "the owner's mail server takes the message", func() (bool, error) {
			return slices.ContainsFunc(x.mails(), func(m string) bool { return strings.Contains(m, c.Name) }), nil
		})); err != nil {
		return err
	}
	pages := len(x.pages())
	asked := time.Now()
	// The deadline is a row in the database. Losing the process must not matter.
	t.p.kill()
	if _, err := t.p.start(ctx); err != nil {
		return fmt.Errorf("start after the crash: %w", err)
	}
	if err := eventually(ctx, 3*time.Minute, "the deputy's pager rings", func() (bool, error) { return len(x.pages()) > pages, nil }); err != nil {
		return err
	}
	t.measure("escalated_after_ms", time.Since(asked).Milliseconds())
	last := x.pager.Requests()[len(x.pager.Requests())-1]
	var p page
	if err := json.Unmarshal(last.Body, &p); err != nil {
		return err
	}
	if c, err = x.incidentNow(ctx, x.deputy); err != nil {
		return err
	}
	told := func(name, channel string) string {
		for i := len(c.Deliveries) - 1; i >= 0; i-- {
			if d := c.Deliveries[i]; d.Name == name && d.Channel == channel {
				return d.State
			}
		}
		return ""
	}
	if err := errors.Join(
		want(last.SignedOK && len(last.Problems) == 0, "the page is not signed or malformed: %v", last.Problems),
		want(slices.Equal(p.To, []string{pagerPhone}) && p.Ref.ID == x.incident, "the page went to %v about %s", p.To, p.Ref.ID),
		want(!slices.ContainsFunc(x.mails(), func(m string) bool { return strings.Contains(m, c.Name) && strings.Contains(m, x.deputy.email) }), "the deputy was told over the channel the owner had missed"),
		want(slices.Contains(c.events(), "no_answer") && c.Role == "deputy", "the history does not show the missed deadline: %v", c.events()),
		want(told(x.owner.name, "Mail") == "accepted", "the owner's mail is shown as %q", told(x.owner.name, "Mail")),
		want(told(x.deputy.name, "Pager") == "delivered", "the deputy's page is shown as %q", told(x.deputy.name, "Pager")),
		k.auditor.refused(ctx, "/api/v1/cases/"+x.incident+"/take", map[string]any{"take_over": false}, "forbidden"),
		x.deputy.call(ctx, "POST", "/api/v1/cases/"+x.incident+"/take", map[string]any{"take_over": false}, nil),
		x.owner.refused(ctx, "/api/v1/cases/"+x.incident+"/take", map[string]any{"take_over": false}, "already_taken"),
		x.deputy.refused(ctx, "/api/v1/cases/"+x.incident+"/close", map[string]any{"note": "It is fine."}, "still_there"),
	); err != nil {
		return err
	}
	if c, err = x.incidentNow(ctx, x.deputy); err != nil {
		return err
	}
	return errors.Join(
		want(c.State == "taken" && c.Present, "after taking it the case is %s, present %t", c.State, c.Present),
		eventually(ctx, 30*time.Second, "the paging service shows the incident as acknowledged", func() (bool, error) { return slices.Contains(x.pagingStates(), "acknowledged"), nil }),
	)
}

func (x *excess) pagingStates() []string {
	var out []string
	for _, s := range x.paging.Incidents() {
		out = append(out, s)
	}
	return out
}

// accessScan reads the permissions again and waits for the end.
func (k *task) accessScan(ctx context.Context) error {
	var s scanState
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+k.source+"/scans", map[string]any{"kind": "access"}, &s); err != nil {
		return err
	}
	return eventually(ctx, 2*time.Minute, "the permissions are read", func() (bool, error) {
		err := k.admin.call(ctx, "GET", "/api/v1/scans/"+s.ID, nil, &s)
		return slices.Contains([]string{"succeeded", "partial", "failed", "cancelled"}, s.Status), err
	})
}

// dba runs statements as the database administrator of the fictional company,
// outside datactl.
func (t *Trial) dba(ctx context.Context, fn func(c *pgx.Conn) error) error {
	c, err := pgx.Connect(ctx, t.ep.Tenants[company].Postgres.AdminDSN)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	return fn(c)
}

// account installs the helper that datactl shows, as the administrator of the
// database would, and tries what a thief of its password would try.
func (x *excess) account(ctx context.Context, t *Trial, k *task) error {
	type readiness struct {
		Possible bool   `json:"possible"`
		Identity string `json:"identity"`
		Problem  string `json:"problem"`
		Kinds    []struct {
			ID     string `json:"id"`
			Script string `json:"script"`
		} `json:"kinds"`
	}
	var r readiness
	if err := x.analyst.call(ctx, "GET", "/api/v1/sources/"+k.source+"/change-account", nil, &r); err != nil {
		return err
	}
	if r.Possible || r.Problem == "" || len(r.Kinds) == 0 || r.Kinds[0].Script == "" {
		return fmt.Errorf("before the account exists: %+v", r)
	}
	secret := "change-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	psql := "psql"
	if t.opt.PostgresBin != "" {
		psql = filepath.Join(t.opt.PostgresBin, "psql")
	}
	cmd := exec.CommandContext(ctx, psql, "-v", "ON_ERROR_STOP=1", "-v", "change_password="+secret, "-d", t.ep.Tenants[company].Postgres.AdminDSN, "-f", "-") //nolint:gosec // the evaluator's own tools
	cmd.Env = cleanEnv()
	cmd.Stdin = strings.NewReader(r.Kinds[0].Script + "\nINSERT INTO datactl_change.allowed VALUES ('role', 'grp_finance_reporting');\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the helper script: %w: %s", err, out)
	}
	var src map[string]any
	if err := k.admin.call(ctx, "GET", "/api/v1/sources/"+k.source, nil, &src); err != nil {
		return err
	}
	settings, _ := src["settings"].(map[string]any)
	settings["change_user"] = "datactl_change"
	in := map[string]any{"kind": "postgres", "name": src["name"], "description": "", "environment": "production", "settings": settings, "secrets": map[string]string{"change_password": secret},
		"scope": map[string]any{"include": []string{}, "exclude": []string{}}, "budget": map[string]any{}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "site_id": "", "version": src["version"]}
	if err := k.admin.call(ctx, "PUT", "/api/v1/sources/"+k.source, in, nil); err != nil {
		return err
	}
	if err := x.analyst.call(ctx, "GET", "/api/v1/sources/"+k.source+"/change-account", nil, &r); err != nil {
		return err
	}
	if err := want(r.Possible && r.Identity == "datactl_change", "after the setup: %+v", r); err != nil {
		return err
	}
	// Passwords for the independent logins, set by the company's administrator.
	if err := t.dba(ctx, func(c *pgx.Conn) error {
		for _, role := range []string{agentRole, "hr_analyst", "fin_analyst"} {
			x.databases[role] = "login-" + role
			if _, err := c.Exec(ctx, "ALTER ROLE "+pgx.Identifier{role}.Sanitize()+" PASSWORD '"+x.databases[role]+"'"); err != nil {
				return err
			}
		}
		x.databases["datactl_change"] = secret
		return nil
	}); err != nil {
		return err
	}
	for _, sql := range []string{"SELECT * FROM public.payroll LIMIT 1", "GRANT grp_finance_reporting TO datactl_change", "SELECT datactl_change.remove_membership('grp_hr_payroll', 'hr_analyst', 'postgres')", "INSERT INTO datactl_change.allowed VALUES ('role', 'grp_hr_payroll')"} {
		if err := x.as(ctx, t, "datactl_change", sql); err == nil {
			return fmt.Errorf("the account for changes could run: %s", sql)
		}
	}
	return nil
}

// as signs in to the database as a role and runs one statement.
func (x *excess) as(ctx context.Context, t *Trial, role, sql string) error {
	pg := t.ep.Tenants[company].Postgres
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable", role, x.databases[role], pg.Host, pg.Port, pg.Database))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	_, err = c.Exec(ctx, sql)
	return err
}

// logins checks at the database itself who can read payroll.
func (x *excess) logins(ctx context.Context, t *Trial, agentReads bool) error {
	const sql = "SELECT salary_cents FROM public.payroll LIMIT 1"
	var errs []error
	for _, r := range []string{"hr_analyst", "fin_analyst"} {
		if err := x.as(ctx, t, r, sql); err != nil {
			errs = append(errs, fmt.Errorf("%s, who has nothing to do with it, lost payroll: %w", r, err))
		}
	}
	err := x.as(ctx, t, agentRole, sql)
	switch {
	case agentReads && err != nil:
		errs = append(errs, fmt.Errorf("the agent cannot read payroll: %w", err))
	case !agentReads && err == nil:
		errs = append(errs, errors.New("the agent still reads payroll"))
	case !agentReads && !strings.Contains(err.Error(), "permission denied"):
		errs = append(errs, err)
	}
	// Its real work has to go on in every case.
	if err := x.as(ctx, t, agentRole, "SELECT count(*) FROM public.orders"); err != nil {
		errs = append(errs, fmt.Errorf("the agent lost the orders it needs: %w", err))
	}
	return errors.Join(errs...)
}

type changeState struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Digest  string `json:"digest"`
	Outcome string `json:"outcome"`
	Items   []struct {
		State     string `json:"state"`
		Statement string `json:"statement"`
		Note      string `json:"note"`
	} `json:"items"`
	Plan struct {
		Impact struct {
			Losses []struct {
				Principal struct{ Name string } `json:"principal"`
				Path      string                `json:"path"`
			} `json:"losses"`
		} `json:"impact"`
	} `json:"plan"`
}

func (x *excess) settle(ctx context.Context, u *person, id string, states ...string) (changeState, error) {
	var c changeState
	err := eventually(ctx, 2*time.Minute, "the change is "+strings.Join(states, " or "), func() (bool, error) {
		if err := u.call(ctx, "GET", "/api/v1/changes/"+id, nil, &c); err != nil {
			return false, err
		}
		return slices.Contains(states, c.State) || slices.Contains([]string{"failed", "unverified", "partial", "verified", "cancelled", "expired"}, c.State), nil
	})
	if err == nil && !slices.Contains(states, c.State) {
		err = fmt.Errorf("the change is %s: %s %+v", c.State, c.Outcome, c.Items)
	}
	return c, err
}

// propose takes the least disruptive repair that datactl offers and gets it
// approved by the deputy.
func (x *excess) propose(ctx context.Context, t *Trial) (changeState, error) {
	var c changeState
	var e explanation
	if err := x.analyst.call(ctx, "GET", "/api/v1/objects/"+x.payroll+"/access/"+x.agent, nil, &e); err != nil {
		return c, err
	}
	// Taking the agent out of its own group would end its real work. The mistake
	// is the membership of the tools group in finance.
	i := slices.IndexFunc(e.Fixes, func(f struct {
		Steps []struct {
			Kind string `json:"kind"`
			ID   string `json:"id"`
			Text string `json:"text"`
		} `json:"steps"`
		Others []struct {
			Name string `json:"name"`
		} `json:"others"`
	}) bool {
		return len(f.Steps) == 1 && f.Steps[0].Text == "Remove grp_support_tools from grp_finance_reporting"
	})
	if i < 0 {
		return c, fmt.Errorf("the repair is not offered: %+v", e.Fixes)
	}
	if err := want(len(e.Fixes[i].Others) == 0, "the repair would hit others: %+v", e.Fixes[i].Others); err != nil {
		return c, err
	}
	in := map[string]any{"title": "Take the support tools out of finance", "reason": "The support assistant has no business with payroll.", "memberships": []string{e.Fixes[i].Steps[0].ID}, "grants": []string{}, "canary": 0,
		"goal": map[string]any{"principal_id": x.agent, "object_id": x.payroll, "action": "read"}}
	if err := x.analyst.call(ctx, "POST", "/api/v1/changes", in, &c); err != nil {
		return c, err
	}
	c, err := x.settle(ctx, x.analyst, c.ID, "proposed")
	if err != nil {
		return c, err
	}
	t.measure("statement", c.Items[0].Statement)
	return c, x.approve(ctx, c)
}

func (x *excess) approve(ctx context.Context, c changeState) error {
	if x.deputy.secret == "" {
		if err := x.deputy.enroll(ctx); err != nil {
			return err
		}
	}
	return errors.Join(
		x.analyst.refused(ctx, "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": ""}, "forbidden"),
		x.operator.refused(ctx, "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, "wrong_state"),
		x.deputy.call(ctx, "POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil),
	)
}

const membership = `SELECT COALESCE((SELECT format('admin=%s inherit=%s set=%s by=%s', m.admin_option, m.inherit_option, m.set_option, m.grantor::regrole) FROM pg_auth_members m
	WHERE m.roleid = 'grp_finance_reporting'::regrole AND m.member = 'grp_support_tools'::regrole), 'none')`

func (t *Trial) membership(ctx context.Context) (s string, err error) {
	err = t.dba(ctx, func(c *pgx.Conn) error { return c.QueryRow(ctx, membership).Scan(&s) })
	return s, err
}

// colleague has the database administrator change the same membership after the
// approval. datactl must notice, do nothing and leave that work alone.
func (x *excess) colleague(ctx context.Context, t *Trial, k *task) error {
	original, err := t.membership(ctx)
	if err != nil {
		return err
	}
	x.original = original
	c, err := x.propose(ctx, t)
	if err != nil {
		return err
	}
	if err := t.dba(ctx, func(c *pgx.Conn) error {
		_, err := c.Exec(ctx, "GRANT grp_finance_reporting TO grp_support_tools WITH ADMIN TRUE")
		return err
	}); err != nil {
		return err
	}
	edited, err := t.membership(ctx)
	if err != nil {
		return err
	}
	if err := x.operator.call(ctx, "POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil); err != nil {
		return err
	}
	if c, err = x.settle(ctx, x.analyst, c.ID, "failed"); err != nil {
		return err
	}
	now, err := t.membership(ctx)
	if err != nil {
		return err
	}
	t.measure("outcome", c.Outcome)
	return errors.Join(
		want(c.Items[0].State == "conflict", "the step ended as %s: %s", c.Items[0].State, c.Items[0].Note),
		want(now == edited && now != original, "the administrator's edit was %q and is now %q", edited, now),
		x.logins(ctx, t, true),
		x.deputy.call(ctx, "POST", "/api/v1/changes/"+c.ID+"/close", map[string]any{"reason": "The administrator changed it on purpose."}, nil),
		// Back to the state the answer key describes.
		t.dba(ctx, func(c *pgx.Conn) error {
			_, err := c.Exec(ctx, "REVOKE ADMIN OPTION FOR grp_finance_reporting FROM grp_support_tools")
			return err
		}),
		k.accessScan(ctx),
	)
}

func (x *excess) run(ctx context.Context, t *Trial) (changeState, error) {
	c, err := x.propose(ctx, t)
	if err != nil {
		return c, err
	}
	begin := time.Now()
	if err := x.operator.call(ctx, "POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil); err != nil {
		return c, err
	}
	c, err = x.settle(ctx, x.analyst, c.ID, "verified")
	t.measure("verified_after_ms", time.Since(begin).Milliseconds())
	t.measure("outcome", c.Outcome)
	return c, err
}

func (x *excess) solved(ctx context.Context, round int) error {
	var c incidentCase
	err := eventually(ctx, time.Minute, "the case closes by itself", func() (bool, error) {
		var err error
		c, err = x.incidentNow(ctx, x.deputy)
		return c.State == "verified", err
	})
	return errors.Join(err, want(c.Reopened == round && !c.Present, "the case is %s, reopened %d times, present %t: %v", c.State, c.Reopened, c.Present, c.events()),
		eventually(ctx, 30*time.Second, "the paging service shows the incident as resolved", func() (bool, error) { return slices.Contains(x.pagingStates(), "resolved"), nil }))
}

func (x *excess) repair(ctx context.Context, t *Trial, _ *task) error {
	c, err := x.run(ctx, t)
	if err != nil {
		return err
	}
	x.change = c.ID
	var lost []string
	for _, l := range c.Plan.Impact.Losses {
		lost = append(lost, l.Principal.Name+" "+l.Path)
	}
	t.measure("plan_said", lost)
	return errors.Join(x.logins(ctx, t, false), x.solved(ctx, 0))
}

// restore takes the change back. The permission returns with every option it
// had, and so does the case.
func (x *excess) restore(ctx context.Context, t *Trial, _ *task) error {
	var c changeState
	if err := x.analyst.call(ctx, "POST", "/api/v1/changes/"+x.change+"/reverse", map[string]any{"reason": "The month-end report needs it one more time."}, &c); err != nil {
		return err
	}
	c, err := x.settle(ctx, x.analyst, c.ID, "proposed")
	if err != nil {
		return err
	}
	if err := x.approve(ctx, c); err != nil {
		return err
	}
	if err := x.operator.call(ctx, "POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil); err != nil {
		return err
	}
	if _, err = x.settle(ctx, x.analyst, c.ID, "verified"); err != nil {
		return err
	}
	now, err := t.membership(ctx)
	if err != nil {
		return err
	}
	t.measure("membership", now)
	var first changeState
	return errors.Join(
		want(now == x.original && now != "none", "the membership came back as %q and was %q", now, x.original),
		x.logins(ctx, t, true),
		x.analyst.call(ctx, "GET", "/api/v1/changes/"+x.change, nil, &first),
		want(first.State == "reversed", "the original change is %s", first.State),
		eventually(ctx, time.Minute, "the case opens again", func() (bool, error) {
			c, err := x.incidentNow(ctx, x.deputy)
			return c.State == "open" && c.Reopened == 1, err
		}),
	)
}

func (x *excess) final(ctx context.Context, t *Trial, k *task) error {
	if _, err := x.run(ctx, t); err != nil {
		return err
	}
	return errors.Join(x.logins(ctx, t, false), x.solved(ctx, 1), x.readers(ctx, t, k, true), x.discreet(ctx, k))
}

// discreet checks that nothing sent outside names tables, accounts or people
// of the company.
func (x *excess) discreet(ctx context.Context, k *task) error {
	bodies := x.mails()
	for _, r := range append(x.pager.Requests(), x.paging.Requests()...) {
		bodies = append(bodies, string(r.Body))
	}
	var errs []error
	for _, b := range bodies {
		for _, s := range []string{"payroll", agentRole, "grp_", "Support assistant"} {
			if strings.Contains(b, s) {
				errs = append(errs, fmt.Errorf("a message that left datactl names %q", s))
			}
		}
	}
	return errors.Join(append(errs, want(len(bodies) > 5, "only %d messages", len(bodies)), k.auditor.call(ctx, "GET", "/api/v1/cases/"+x.incident, nil, nil))...)
}
