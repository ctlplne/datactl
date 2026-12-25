package leaving

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
)

// Report says what datactl leaves behind when it is taken away, and what
// stops working.
type Report struct {
	MadeAt     time.Time     `json:"made_at"`
	Unfinished []Unfinished  `json:"unfinished" doc:"Work that ends in the middle when datactl stops. Finish it first."`
	InForce    []InForce     `json:"changes_in_force" doc:"Permissions that datactl took away and that stay away, with the statement that brings each back"`
	Sources    []SourceSteps `json:"sources" doc:"What to take away at each source"`
	Routes     []RouteEnd    `json:"routes" doc:"Applications and agents that reach something through a gateway and have to be pointed at it directly"`
	Connected  []Connected   `json:"connected" doc:"Credentials and connections at other systems that end with datactl"`
	Keep       []string      `json:"keep" doc:"What to keep for later proof"`
}

// Unfinished is one piece of work that is under way.
type Unfinished struct {
	Type  string     `json:"type" enum:"change,case,exception,scan,task,mail,ai review"`
	ID    string     `json:"id"`
	Title string     `json:"title"`
	State string     `json:"state"`
	Until *time.Time `json:"until,omitempty"`
}

// InForce is one permission that a change took away.
type InForce struct {
	Change   string     `json:"change"`
	Title    string     `json:"title"`
	Source   string     `json:"source"`
	SourceID string     `json:"source_id"`
	At       *time.Time `json:"at,omitempty"`
	What     string     `json:"what"`
	Undo     string     `json:"undo,omitempty" doc:"The statement that gives it back"`
	Expired  bool       `json:"expired,omitempty" doc:"The permission would have ended by itself meanwhile. Do not give it back."`
}

// SourceSteps are the things to undo at one source.
type SourceSteps struct {
	ID     string                  `json:"id"`
	Name   string                  `json:"name"`
	Kind   string                  `json:"kind"`
	Status string                  `json:"status"`
	Steps  []connector.LeavingStep `json:"steps"`
}

// RouteEnd is one way through a gateway.
type RouteEnd struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Path       string   `json:"path" doc:"What clients use now, below the address of the gateway"`
	Upstream   string   `json:"upstream" doc:"Where they have to go instead"`
	Credential string   `json:"credential,omitempty" doc:"Where the gateway took the credential from. Clients need one of their own afterwards."`
	Agents     []string `json:"agents"`
	Enforced   bool     `json:"enforced" doc:"A policy stands between the clients and this destination now. Nothing does afterwards."`
}

// Connected is a credential or connection elsewhere.
type Connected struct {
	Type  string `json:"type" enum:"channel,discovery,token,worker,gateway,agent,application,integration,endpoint,identity_provider,provisioning"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Where string `json:"where,omitempty"`
	What  string `json:"what" doc:"What to do about it"`
}

// maxItems bounds every list of the report. The export has all of them.
const maxItems = 1000

// Report builds the leaving report.
func (s *Service) Report(ctx context.Context, p *authn.Principal) (*Report, error) {
	var out *Report
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.report(ctx, tx)
		return err
	})
	return out, err
}

func (s *Service) report(ctx context.Context, tx db.Tx) (*Report, error) {
	r := &Report{MadeAt: s.now(), Unfinished: []Unfinished{}, InForce: []InForce{}, Sources: []SourceSteps{}, Routes: []RouteEnd{}, Connected: []Connected{}}
	for _, part := range []func(context.Context, db.Tx, *Report) error{unfinished, inForce, sourceSteps, routes, connected} {
		if err := part(ctx, tx, r); err != nil {
			return nil, fmt.Errorf("leaving report: %w", err)
		}
	}
	r.Keep = []string{
		"This export, and the public key of datactl that you gave to auditors. Keep the key apart from the export.",
		"Evidence bundles that you downloaded.",
		"Audit checkpoints that the server wrote to another system. They prove that nothing was cut off at the end of the trail.",
		"The last backup with its recovery key, if you may want to come back. A restore needs both.",
	}
	return r, nil
}

func public2(prefix, uuid string) string {
	s, err := public(prefix, uuid)
	if err != nil {
		return uuid
	}
	return s
}

func unfinished(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, `
		SELECT 'change', 'chg', id::text, title, state, CASE WHEN isfinite(execute_by) THEN execute_by END FROM changes WHERE state IN ('planning','proposed','approved','executing','paused')
		UNION ALL SELECT 'case', 'cas', id::text, 'C-' || number || ': ' || title, state, CASE WHEN isfinite(fix_by) THEN fix_by END FROM cases WHERE state IN ('open','taken','fixed')
		UNION ALL SELECT 'exception', 'cas', id::text, 'C-' || number || ': ' || title, state, CASE WHEN isfinite(exception_until) THEN exception_until END FROM cases WHERE state = 'accepted'
		UNION ALL SELECT 'scan', 'scn', c.id::text, s.name, c.status, NULL FROM scans c JOIN sources s ON s.id = c.source_id WHERE c.status IN ('queued','running')
		UNION ALL SELECT 'task', 'gnt', g.id::text, a.name || ': ' || g.purpose, 'active', CASE WHEN isfinite(g.expires_at) THEN g.expires_at END FROM task_grants g JOIN service_identities a ON a.id = g.agent_id WHERE g.revoked_at IS NULL AND g.expires_at > now()
		UNION ALL SELECT 'mail', 'mhd', m.id::text, 'Held mail on route ' || m.route, m.state, CASE WHEN isfinite(m.expires_at) THEN m.expires_at END FROM mail_holds m WHERE m.state = 'held' AND m.expires_at > now()
		UNION ALL SELECT 'ai review', 'air', r.id::text, a.name || ': ' || replace(r.kind, '_', ' '), r.state, NULL FROM ai_reviews r JOIN ai_assets a ON a.id = r.asset_id WHERE r.state = 'open'
		ORDER BY 1, 3 LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var u Unfinished
		var prefix, id string
		if err := rows.Scan(&u.Type, &prefix, &id, &u.Title, &u.State, &u.Until); err != nil {
			return err
		}
		u.ID = public2(prefix, id)
		r.Unfinished = append(r.Unfinished, u)
	}
	return rows.Err()
}

func inForce(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.title, s.name, s.id::text, CASE WHEN isfinite(i.finished_at) THEN i.finished_at END, i.before FROM changes c JOIN change_items i ON i.change_id = c.id JOIN sources s ON s.id = c.source_id
		WHERE c.kind = 'remove_access' AND c.state <> 'reversed' AND i.state = 'done' ORDER BY i.finished_at DESC NULLS LAST, c.id, i.seq LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var f InForce
		var change, source string
		var before []byte
		if err := rows.Scan(&change, &f.Title, &f.Source, &source, &f.At, &before); err != nil {
			return err
		}
		var was connector.Target
		if json.Unmarshal(before, &was) != nil || was.Text == "" {
			was.Text = "a permission whose description cannot be read; see change_items in the export" // no reason to keep anybody here
		}
		f.Change, f.SourceID, f.What, f.Undo = public2("chg", change), public2("src", source), was.Text, was.Undo
		if was.Expires != nil && !was.Expires.After(r.MadeAt) {
			f.Expired, f.Undo = true, ""
		}
		r.InForce = append(r.InForce, f)
	}
	return rows.Err()
}

func sourceSteps(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, "SELECT id::text, name, kind, status, settings, COALESCE(check_report->>'identity', '') FROM sources ORDER BY name, id LIMIT $1", maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s SourceSteps
		var id, identity string
		var raw []byte
		if err := rows.Scan(&id, &s.Name, &s.Kind, &s.Status, &raw, &identity); err != nil {
			return err
		}
		settings := map[string]string{}
		_ = json.Unmarshal(raw, &settings) // a connector copes with missing settings
		s.ID, s.Steps = public2("src", id), steps(s.Kind, connector.Config{SourceID: id, Settings: settings}, identity)
		r.Sources = append(r.Sources, s)
	}
	return rows.Err()
}

// steps asks the connector. A connector without an answer of its own still
// says what its permission manifest tells to revoke.
func steps(kind string, cfg connector.Config, identity string) []connector.LeavingStep {
	c, ok := connector.Lookup(kind)
	if !ok {
		return []connector.LeavingStep{{Title: "Remove the account that datactl used", Note: "This version of datactl does not know sources of this kind any more."}}
	}
	if l, ok := c.(connector.Leaver); ok {
		out := l.Leaving(cfg, identity)
		if out == nil {
			out = []connector.LeavingStep{}
		}
		return out
	}
	out := []connector.LeavingStep{}
	for _, p := range c.Descriptor().Permissions {
		if p.Revoke != "" {
			out = append(out, connector.LeavingStep{Title: "Take back the right for: " + p.Operation, Note: p.Revoke})
		}
	}
	return out
}

func routes(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.name, r.kind, r.upstream, r.credential, r.enabled,
		COALESCE((SELECT array_agg(s.name ORDER BY s.name) FROM agents a JOIN service_identities s ON s.id = a.service_id WHERE r.name = ANY(a.routes) AND s.status = 'active'), '{}'),
		EXISTS (SELECT 1 FROM gateway_groups g WHERE g.mode = 'enforce' AND g.revision IS NOT NULL)
		FROM gateway_routes r ORDER BY r.name LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e RouteEnd
		var id string
		var enabled, enforced bool
		if err := rows.Scan(&id, &e.Name, &e.Kind, &e.Upstream, &e.Credential, &enabled, &e.Agents, &enforced); err != nil {
			return err
		}
		if !enabled {
			continue
		}
		e.ID, e.Path, e.Enforced = public2("rte", id), "/"+e.Kind+"/"+e.Name, enforced
		// The new channels are not paths below the gateway's address. What
		// points at them lives in other systems, which nobody can clean up from
		// here.
		switch e.Kind {
		case "app":
			e.Path = "/v1/decisions on the gateway: applications call it through the SDK or directly; change them to send without asking"
		case "icap":
			e.Path = "ICAP service " + e.Name + " on the gateway: remove icap_service and adaptation_access from the proxy configuration (Squid) or the ICAP setting of the secure web gateway"
			e.Upstream = ""
		case "mail":
			e.Path = "SMTP relay of the gateway: remove the content filter from Postfix, or the outbound connector or routing rule in Microsoft 365 or Google Workspace, so that mail goes to its next hop directly"
		}
		r.Routes = append(r.Routes, e)
	}
	return rows.Err()
}

var channelEnd = map[string]string{
	"smtp":      "Delete the mail account or relay rule, if it exists only for datactl.",
	"webhook":   "Remove the receiver, or its secret for datactl.",
	"slack":     "Delete the incoming webhook in Slack.",
	"teams":     "Delete the workflow or webhook in Teams.",
	"pagerduty": "Delete the integration in PagerDuty.",
}

func connected(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, "SELECT id::text, kind, name, target FROM notify_channels WHERE deleted_at IS NULL ORDER BY name LIMIT $1", maxItems)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, kind, name, target string
		if err := rows.Scan(&id, &kind, &name, &target); err != nil {
			rows.Close()
			return err
		}
		what := channelEnd[kind]
		if what == "" {
			what = "Remove the credential at the receiver."
		}
		r.Connected = append(r.Connected, Connected{Type: "channel", ID: public2("ntc", id), Name: name, Where: target, What: what})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, "SELECT id::text, name, url, credential FROM ai_discovery WHERE url <> '' ORDER BY name LIMIT $1", maxItems)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, name, address, credential string
		if err := rows.Scan(&id, &name, &address, &credential); err != nil {
			rows.Close()
			return err
		}
		what := "datactl stops reading it with the server. Nothing was set up there."
		if credential != "" {
			what = "Withdraw at that server the credential that datactl used (" + credential + ")."
		}
		r.Connected = append(r.Connected, Connected{Type: "discovery", ID: public2("aid", id), Name: name, Where: address, What: what})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := identityEnds(ctx, tx, r); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT kind, id::text, name, '' FROM service_identities WHERE status <> 'revoked'
		UNION ALL SELECT 'token', t.id::text, t.name, u.display_name FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.revoked_at IS NULL AND t.expires_at > now() ORDER BY 1, 3 LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	end := map[string]string{
		"worker":   "Stop the service and remove its token file from the host.",
		"gateway":  "Point its clients at the destinations first, then stop the service and remove its token and state from the host.",
		"agent":    "Remove its token from the place where the agent keeps it.",
		"endpoint": "Remove the program from the device.",
		"token":    "Remove it from the scripts that use it. It ends with the server.",
	}
	for rows.Next() {
		var c Connected
		var id string
		if err := rows.Scan(&c.Type, &id, &c.Name, &c.Where); err != nil {
			return err
		}
		prefix := "svc"
		if c.Type == "token" {
			prefix = "tok"
		}
		if c.What = end[c.Type]; c.What == "" {
			c.What = "Remove its token from the place where it is kept."
		}
		c.ID = public2(prefix, id)
		r.Connected = append(r.Connected, c)
	}
	return rows.Err()
}

// Text is the report for people who work through it at the other systems.
func (r *Report) Text() string {
	var b strings.Builder
	head := func(n int, title string) {
		fmt.Fprintf(&b, "\n%d. %s\n%s\n", n, title, strings.Repeat("-", len(title)+3))
	}
	block := func(script string) {
		for line := range strings.Lines(script) {
			b.WriteString("      " + strings.TrimRight(line, "\n") + "\n")
		}
	}
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }
	b.WriteString("LEAVING DATACTL\n===============\n\nMade " + day(r.MadeAt) + ". Work through the steps in this order. datactl does not run any of these\nstatements itself. Read each one before you do.\n")

	head(1, "Finish what is under way")
	if len(r.Unfinished) == 0 {
		b.WriteString("Nothing is under way.\n")
	}
	for _, u := range r.Unfinished {
		fmt.Fprintf(&b, "  - %s %s (%s): %s\n", u.Type, u.ID, u.State, u.Title)
	}

	head(2, "Point applications and agents at their destinations")
	if len(r.Routes) == 0 {
		b.WriteString("Nothing goes through a gateway.\n")
	}
	for _, e := range r.Routes {
		fmt.Fprintf(&b, "  - %s: clients use %s of the gateway now. Afterwards: %s\n", e.Name, e.Path, e.Upstream)
		if e.Credential != "" {
			fmt.Fprintf(&b, "    The gateway added a credential (%s). Clients need one of their own.\n", e.Credential)
		}
		if len(e.Agents) > 0 {
			fmt.Fprintf(&b, "    Used by: %s\n", strings.Join(e.Agents, ", "))
		}
	}
	if slices.ContainsFunc(r.Routes, func(e RouteEnd) bool { return e.Enforced }) {
		b.WriteString("  Policies stand in these ways today. After this step nothing checks what is sent there.\n")
	}

	head(3, "Decide about permissions that datactl took away")
	if len(r.InForce) == 0 {
		b.WriteString("No permission is missing because of datactl.\n")
	} else {
		b.WriteString("They stay away. If one of them has to come back, the statement below gives back exactly that one.\n")
	}
	for _, f := range r.InForce {
		at := ""
		if f.At != nil {
			at = " on " + day(*f.At)
		}
		fmt.Fprintf(&b, "  - %s: %s, taken away%s (%s)\n", f.Source, f.What, at, f.Change)
		switch {
		case f.Expired:
			b.WriteString("    It would have ended by itself since then. Do not give it back.\n")
		case f.Undo != "":
			block(f.Undo)
		}
	}

	head(4, "Remove the accounts at each source")
	if len(r.Sources) == 0 {
		b.WriteString("No source is connected.\n")
	}
	for _, s := range r.Sources {
		fmt.Fprintf(&b, "  %s (%s)\n", s.Name, s.Kind)
		if len(s.Steps) == 0 {
			b.WriteString("    Nothing was set up there.\n")
		}
		for _, x := range s.Steps {
			fmt.Fprintf(&b, "    - %s\n", x.Title)
			if x.Where != "" {
				fmt.Fprintf(&b, "      Where: %s\n", x.Where)
			}
			block(x.Script)
			if x.Note != "" {
				fmt.Fprintf(&b, "      Note: %s\n", x.Note)
			}
		}
	}

	head(5, "End the connections to other systems")
	if len(r.Connected) == 0 {
		b.WriteString("There are none.\n")
	}
	for _, c := range r.Connected {
		where := ""
		if c.Where != "" {
			where = ", " + c.Where
		}
		fmt.Fprintf(&b, "  - %s %q%s: %s\n", c.Type, c.Name, where, c.What)
	}

	head(6, "Stop datactl and remove it from its hosts")
	b.WriteString("Follow docs/operators/leaving.md for the way you installed it.\n")

	head(7, "Keep for later")
	for _, k := range r.Keep {
		b.WriteString("  - " + k + "\n")
	}
	return b.String()
}

// identityEnds lists what stays at the identity providers after datactl is gone.
// Nothing there can be removed by datactl: the registration, the redirect
// address, the claims mapping and the provisioning connection are the
// provider's, and a person has to remove them there.
func identityEnds(ctx context.Context, tx db.Tx, r *Report) error {
	rows, err := tx.Query(ctx, `SELECT id::text, kind, name, COALESCE(config->'oidc'->>'issuer', config->'saml'->>'idp_entity_id', ''),
		COALESCE(config->'oidc'->>'groups_claim', config->'saml'->>'groups_attribute', '') FROM identity_providers WHERE status <> 'draft' ORDER BY name LIMIT $1`, maxItems)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, kind, name, where, groups string
		if err := rows.Scan(&id, &kind, &name, &where, &groups); err != nil {
			rows.Close()
			return err
		}
		path := "/api/v1/sso/" + kind + "/" + public2("idp", id)
		what := "At the provider, remove the application registration (client ID and secret), the redirect address " + path + "/callback, and the logout address " + path + "/backchannel-logout."
		if kind == "saml" {
			what = "At the provider, remove the relying party or application (our entity ID is " + path + "/metadata), the consumer address " + path + "/acs, and our signing certificate."
		}
		if groups != "" {
			what += " Remove the claim that carries groups (" + groups + ") if it was added for datactl."
		}
		what += " People who signed in only through it need a way to sign in to the system that takes over."
		r.Connected = append(r.Connected, Connected{Type: "identity_provider", ID: public2("idp", id), Name: name, Where: where, What: what})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, "SELECT id::text, name FROM scim_credentials WHERE revoked_at IS NULL AND expires_at > now() ORDER BY name LIMIT $1", maxItems)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		r.Connected = append(r.Connected, Connected{Type: "provisioning", ID: public2("scm", id), Name: name, Where: "/api/v1/scim/v2",
			What: "At the provider, switch off provisioning to datactl and delete its connection and its credential. People it created stay in the provider; closing them here does not close them there."})
	}
	return rows.Err()
}
