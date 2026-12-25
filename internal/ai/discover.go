package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/mcp"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/tooldef"
	"github.com/ctlplne/datactl/internal/version"
)

// Job kinds.
const (
	JobDiscover = "ai.discover"
	JobObserve  = "ai.observe"
)

// Bounds of one discovery run.
const (
	maxPages       = 50
	maxItems       = 1000 // tools, resources, prompts or models of one server
	maxAnswer      = 4 << 20
	maxSources     = 200
	maxShown       = 200
	defaultTimeout = 60 * time.Second
)

// DiscoverySource is a place that an administrator named to be looked at.
type DiscoverySource struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind" enum:"mcp,openai_models,ollama,files"`
	URL         string     `json:"url,omitempty"`
	Credential  string     `json:"credential,omitempty" doc:"A reference, never the secret"`
	SourceID    string     `json:"source_id,omitempty" doc:"The files source that is read"`
	Environment string     `json:"environment" enum:"production,test,development,unknown"`
	Schedule    string     `json:"schedule" enum:"manual,hourly,daily"`
	Enabled     bool       `json:"enabled"`
	Version     int        `json:"version"`
	State       string     `json:"state" enum:"never,ok,partial,failed,refused" doc:"Anything but ok means that there may be AI systems here that the inventory does not have"`
	Problem     string     `json:"problem,omitempty"`
	Found       int        `json:"found" doc:"Entries of the last run"`
	LastRun     *time.Time `json:"last_run_at,omitempty"`
	LastOK      *time.Time `json:"last_complete_at,omitempty"`
}

// SourceInput creates or replaces a discovery source.
type SourceInput struct {
	Name        string `json:"name" minLength:"1" maxLength:"200"`
	Kind        string `json:"kind" enum:"mcp,openai_models,ollama,files"`
	URL         string `json:"url,omitempty" maxLength:"500" doc:"For mcp the Streamable HTTP endpoint; for model services the base address"`
	Credential  string `json:"credential,omitempty" maxLength:"500" doc:"env:DATACTL_SECRET_NAME or file:/path, sent as a bearer token"`
	SourceID    string `json:"source_id,omitempty" maxLength:"40"`
	Environment string `json:"environment,omitempty" enum:"production,test,development,unknown,"`
	Schedule    string `json:"schedule,omitempty" enum:"manual,hourly,daily,"`
	Enabled     bool   `json:"enabled"`
	Version     int    `json:"version,omitempty"`
}

func listSources(ctx context.Context, tx db.Tx, one string, after string, limit int) ([]DiscoverySource, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, kind, url, credential, COALESCE(source_id::text,''), environment, schedule, enabled, version, last_state, last_problem, last_found, last_run_at, last_ok_at
		FROM ai_discovery WHERE ($1 = '' OR id::text = $1) AND ($2 = '' OR id > $2::uuid) ORDER BY id LIMIT $3`, one, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiscoverySource{}
	for rows.Next() {
		var d DiscoverySource
		var id, source string
		if err := rows.Scan(&id, &d.Name, &d.Kind, &d.URL, &d.Credential, &source, &d.Environment, &d.Schedule, &d.Enabled, &d.Version, &d.State, &d.Problem, &d.Found, &d.LastRun, &d.LastOK); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		d.ID = ids.Format("aid", u)
		if source != "" {
			if u, err = ids.ParseUUID(source); err != nil {
				return nil, err
			}
			d.SourceID = ids.Format("src", u)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Sources lists the discovery sources.
func (s *Service) Sources(ctx context.Context, p *authn.Principal, after ids.UUID, limit int) ([]DiscoverySource, error) {
	var out []DiscoverySource
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = listSources(ctx, tx, "", text(after), limit)
		return err
	})
	return out, err
}

// SaveSource creates a discovery source, or replaces it when id is set.
func (s *Service) SaveSource(ctx context.Context, p *authn.Principal, id ids.UUID, in SourceInput) (*DiscoverySource, error) {
	in.Name = clean(in.Name, 200)
	if in.Name == "" {
		return nil, fmt.Errorf("%w: a name is needed", ErrInvalid)
	}
	if in.Environment == "" {
		in.Environment = "unknown"
	}
	if in.Schedule == "" {
		in.Schedule = "manual"
	}
	var source ids.UUID
	var err error
	if in.Kind == "files" {
		if in.URL != "" || in.Credential != "" {
			return nil, fmt.Errorf("%w: a files source has its own settings; give no address and no credential", ErrInvalid)
		}
		if source, err = ids.Parse("src", in.SourceID); err != nil {
			return nil, err
		}
	} else {
		u, perr := url.Parse(in.URL)
		if perr != nil || tooldef.URL(in.URL) == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%w: the address has to be http or https without credentials or query", ErrInvalid)
		}
		if in.SourceID != "" {
			return nil, fmt.Errorf("%w: only a files discovery has a source", ErrInvalid)
		}
	}
	var out *DiscoverySource
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if in.Credential != "" {
			place, err := s.Secrets.ForTenant(ctx, tx)
			if err != nil {
				return err
			}
			if err := place.Check(in.Credential); err != nil {
				return fmt.Errorf("%w: %s", ErrInvalid, err.Error())
			}
		}
		if !source.IsNil() {
			var kind string
			var site *string
			if err := tx.QueryRow(ctx, "SELECT kind, site_id::text FROM sources WHERE id = $1 AND status <> 'retired'", source.String()).Scan(&kind, &site); err != nil {
				if db.IsNoRows(err) {
					return ErrNotFound
				}
				return err
			}
			if kind != "files" {
				return fmt.Errorf("%w: only a source of files can be read", ErrInvalid)
			}
			var at ids.UUID
			if site != nil {
				var err error
				if at, err = ids.ParseUUID(*site); err != nil {
					return err
				}
			}
			if !p.Access.CanOn(authz.SourcesManage, source, at) {
				return fmt.Errorf("%w: reading the files of a source needs the right to manage it", ErrForbidden)
			}
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM ai_discovery").Scan(&n); err != nil {
			return err
		}
		action := "ai.discovery.create"
		if id.IsNil() {
			if n >= maxSources {
				return fmt.Errorf("%w: at most %d discovery sources", ErrInvalid, maxSources)
			}
			id = ids.New()
			_, err = tx.Exec(ctx, `INSERT INTO ai_discovery (tenant_id, id, name, kind, url, credential, source_id, environment, schedule, enabled, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				p.Tenant.String(), id.String(), in.Name, in.Kind, in.URL, in.Credential, nullable(source), in.Environment, in.Schedule, in.Enabled, p.ID.String())
		} else {
			action = "ai.discovery.update"
			tag, e := tx.Exec(ctx, `UPDATE ai_discovery SET name = $1, url = $2, credential = $3, source_id = $4, environment = $5, schedule = $6, enabled = $7, version = version + 1, updated_at = now(), last_state = 'never', last_problem = ''
				WHERE id = $8 AND version = $9 AND kind = $10`, in.Name, in.URL, in.Credential, nullable(source), in.Environment, in.Schedule, in.Enabled, id.String(), in.Version, in.Kind)
			if err = e; e == nil && tag.RowsAffected() == 0 {
				return ErrChanged
			}
		}
		if _, dup := db.IsUnique(err); dup {
			return fmt.Errorf("%w: a discovery source with this name exists", ErrConflict)
		}
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), action, "ai_discovery", ids.Format("aid", id), map[string]any{"kind": in.Kind, "enabled": in.Enabled, "credential": in.Credential != ""}); err != nil {
			return err
		}
		list, err := listSources(ctx, tx, id.String(), "", 1)
		if err == nil && len(list) == 1 {
			out = &list[0]
		}
		return err
	})
	return out, err
}

// DeleteSource stops looking at a place. What was found there stays.
func (s *Service) DeleteSource(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM ai_discovery WHERE id = $1", id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return s.record(ctx, tx, p.Tenant, p.Actor(), "ai.discovery.delete", "ai_discovery", ids.Format("aid", id), map[string]any{})
	})
}

type jobPayload struct {
	Source string `json:"source,omitempty"`
}

// Start asks for a run in the background.
func (s *Service) Start(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT enabled FROM ai_discovery WHERE id = $1", id.String()).Scan(&enabled); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		if !enabled {
			return fmt.Errorf("%w: it is turned off", ErrState)
		}
		if err := enqueue(ctx, tx, p.Tenant, id); err != nil {
			return err
		}
		return s.record(ctx, tx, p.Tenant, p.Actor(), "ai.discovery.start", "ai_discovery", ids.Format("aid", id), map[string]any{})
	})
}

func enqueue(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobDiscover, Payload: jobPayload{ids.Format("aid", source)}, DedupeKey: source.String(), MaxAttempts: 4})
	return err
}

// Handlers returns the job handlers.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobDiscover: func(ctx context.Context, j *jobs.Job) (any, error) {
			var p jobPayload
			if err := json.Unmarshal(j.Payload, &p); err != nil {
				return nil, jobs.Permanent(err)
			}
			id, err := ids.Parse("aid", p.Source)
			if err != nil {
				return nil, jobs.Permanent(err)
			}
			return s.Run(ctx, j.Tenant, id)
		},
		JobObserve: func(ctx context.Context, j *jobs.Job) (any, error) {
			n, err := s.ObserveGateway(ctx, j.Tenant)
			if err != nil {
				return nil, err
			}
			if err := s.RefreshReach(ctx, j.Tenant); err != nil {
				return nil, err
			}
			return map[string]any{"new": n}, nil
		},
	}
}

// Tidy queues what is due: a look at the gateway records every few minutes and
// the discovery sources by their schedule. It is safe to run as often as
// anybody likes.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var recent bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM jobs WHERE kind = $1 AND created_at > $2)", JobObserve, time.Now().Add(-5*time.Minute)).Scan(&recent); err != nil {
			return err
		}
		if !recent {
			if _, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobObserve, DedupeKey: "all", Priority: 150}); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT d.id::text FROM ai_discovery d WHERE d.enabled AND d.schedule <> 'manual'
			AND (d.last_run_at IS NULL OR d.last_run_at < $1::timestamptz - CASE d.schedule WHEN 'hourly' THEN interval '1 hour' ELSE interval '1 day' END) ORDER BY d.id LIMIT 200`, s.now())
		if err != nil {
			return err
		}
		var due []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			due = append(due, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range due {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			if err := enqueue(ctx, tx, tenant, u); err != nil {
				return err
			}
		}
		return nil
	})
}

// outcome is what a run reports besides what it found.
type outcome struct {
	state   string // ok, partial, failed or refused
	problem string // a fixed text
}

func (o *outcome) worse(state, problem string) {
	rank := map[string]int{"ok": 0, "partial": 1, "failed": 2, "refused": 3}
	if rank[state] > rank[o.state] {
		o.state, o.problem = state, problem
	}
}

// Report says what a run did.
type Report struct {
	State   string `json:"state"`
	Problem string `json:"problem,omitempty"`
	Found   int    `json:"found"`
	New     int    `json:"new"`
	Reviews int    `json:"reviews"`
}

// Run looks at one discovery source and stores what it found. It reads
// without holding a transaction and writes everything at once, so a run that
// is interrupted leaves nothing half done and the next one does it again.
func (s *Service) Run(ctx context.Context, tenant, id ids.UUID) (*Report, error) {
	var d DiscoverySource
	var guest bool
	var credential string
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		list, err := listSources(ctx, tx, id.String(), "", 1)
		if err != nil || len(list) == 0 {
			if err == nil {
				err = jobs.Permanent(ErrNotFound)
			}
			return err
		}
		d = list[0]
		place, err := s.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return err
		}
		guest = place.Guest != ""
		if d.Credential != "" {
			if credential, err = place.Resolve(d.Credential); err != nil {
				credential = ""
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !d.Enabled {
		return &Report{State: d.State}, nil
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	o := &outcome{state: "ok"}
	b := batch{Origin: ids.Format("aid", id)}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch {
	case d.Credential != "" && credential == "":
		o.worse("failed", "The credential cannot be read on this host.")
	case d.Kind == "files":
		rctx, cancel = context.WithTimeout(ctx, 10*timeout)
		defer cancel()
		src, perr := ids.Parse("src", d.SourceID)
		if perr != nil {
			return nil, jobs.Permanent(perr)
		}
		s.discoverFiles(rctx, tenant, src, &b, o)
	default:
		client, cerr := s.client(d, guest, timeout)
		if cerr != nil {
			o.worse("refused", "The address cannot be used.")
			break
		}
		switch d.Kind {
		case "mcp":
			discoverMCP(rctx, client, d, credential, &b, o)
		case "openai_models":
			discoverOpenAI(rctx, client, d, credential, &b, o)
		case "ollama":
			discoverOllama(rctx, client, d, credential, &b, o)
		}
		client.CloseIdleConnections()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err() // stopped from outside: try again, record nothing
	}
	if d.Environment != "unknown" {
		for i := range b.Seen {
			if b.Seen[i].Parent == "" {
				b.Seen[i].Facts = append(b.Seen[i].Facts, fact{"environment", d.Environment, Declared})
			}
		}
	}
	s.scrub(ctx, tenant, &b, o)
	report := &Report{State: o.state, Problem: o.problem, Found: len(b.Seen)}
	err = s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var version int
		if err := tx.QueryRow(ctx, "SELECT version FROM ai_discovery WHERE id = $1 FOR UPDATE", id.String()).Scan(&version); err != nil {
			if db.IsNoRows(err) {
				return nil
			}
			return err
		}
		if version != d.Version {
			return nil // it was changed while we looked; the next run counts
		}
		f, err := s.apply(ctx, tx, tenant, b)
		if err != nil {
			return err
		}
		report.New, report.Reviews = f.New, f.Reviews
		// Only servers whose listing was complete lose what they no longer list.
		if err := s.gone(ctx, tx, b); err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE ai_discovery SET last_state = $1, last_problem = $2, last_found = $3, last_run_at = $4, last_ok_at = CASE WHEN $1 = 'ok' THEN $4 ELSE last_ok_at END WHERE id = $5",
			o.state, o.problem, len(b.Seen), now, id.String()); err != nil {
			return err
		}
		return s.record(ctx, tx, tenant, audit.System, "ai.discovery.run", "ai_discovery", d.ID, map[string]any{"state": o.state, "found": len(b.Seen), "new": f.New, "reviews": f.Reviews})
	})
	return report, err
}

// gone marks what a server offered before and no longer lists.
func (s *Service) gone(ctx context.Context, tx db.Tx, b batch) error {
	children := map[string][]string{}
	var servers []string
	for _, x := range b.Seen {
		if x.Listed {
			servers = append(servers, clipKey(x.Key))
		}
		if x.Parent != "" {
			children[clipKey(x.Parent)] = append(children[clipKey(x.Parent)], clipKey(x.Key))
		}
	}
	for _, k := range servers {
		if _, err := tx.Exec(ctx, `UPDATE ai_assets a SET gone_at = $1 FROM ai_identities p WHERE p.key = $2 AND a.parent_id = p.asset_id AND a.gone_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM ai_identities c WHERE c.asset_id = a.id AND c.key = ANY($3::text[]))`, s.now(), k, append([]string{}, children[k]...)); err != nil {
			return err
		}
	}
	return nil
}

// Errors that a discovery run turns into fixed texts. Nothing that the other
// side said is kept.
var errTooLarge = errors.New("ai: the answer is too large")

type bounded struct {
	base http.RoundTripper
	// refused remembers that the server turned the credential away, which the
	// protocol layer above does not always pass on.
	refused *atomic.Bool
}

type limited struct {
	io.ReadCloser
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.ReadCloser.Read(p)
	l.left -= int64(n)
	return n, err
}

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := b.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		b.refused.Store(true)
	}
	resp.Body = &limited{resp.Body, maxAnswer}
	return resp, nil
}

// client reaches only the host and port of the source.
func (s *Service) client(d DiscoverySource, guest bool, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(tooldef.URL(d.URL))
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, err
	}
	policy := netx.NewPolicy(netx.Rule{Host: host, Port: port, Purpose: "discovery " + d.ID})
	policy.Observe(func(a netx.Attempt) {
		if s.Observe != nil {
			s.Observe(a)
		}
	})
	if guest {
		policy.Shield(netx.OfTheHost)
	}
	return &http.Client{Transport: bounded{policy.Transport(), new(atomic.Bool)}, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("ai: redirects are not followed") }}, nil
}

// reason turns an error into a text that is safe to keep.
func reason(ctx context.Context, err error) (string, string) {
	var status *mcp.HTTPError
	var op *net.OpError
	switch {
	case errors.Is(err, netx.ErrNotAllowed):
		return "refused", "The address is not allowed from this server."
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return "failed", "No complete answer within the time allowed."
	case errors.Is(err, errTooLarge):
		return "failed", "An answer is larger than datactl reads."
	case errors.As(err, &status) && (status.Status == http.StatusUnauthorized || status.Status == http.StatusForbidden):
		return "refused", "The server refused the request. Check the credential."
	case errors.As(err, &status):
		return "failed", "The server answered with status " + strconv.Itoa(status.Status) + "."
	case errors.As(err, &op):
		return "failed", "The server cannot be reached."
	}
	return "failed", "The server did not give a usable answer."
}

func discoverMCP(ctx context.Context, client *http.Client, d DiscoverySource, credential string, b *batch, o *outcome) {
	header := http.Header{}
	if credential != "" {
		header.Set("Authorization", "Bearer "+credential)
	}
	transport, err := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: d.URL, RoundTripper: client.Transport, Header: header, DisableStandaloneStream: true, MaxReconnects: 1})
	if err != nil {
		o.worse("refused", "The address cannot be used.")
		return
	}
	cs, err := mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "datactl-discovery", Version: version.Get().Version}, RequestTimeout: client.Timeout}).Connect(ctx, transport)
	if err != nil {
		if client.Transport.(bounded).refused.Load() {
			o.worse("refused", "The server refused the request. Check the credential.")
			return
		}
		o.worse(reason(ctx, err))
		return
	}
	defer func() { _ = cs.Close() }()
	endpoint := tooldef.URL(d.URL)
	info := cs.ServerInfo()
	server := seen{Key: "mcp:" + endpoint, Kind: "mcp_server", Name: info.Name, Facts: []fact{{"url", endpoint, Observed}, {"server_name", info.Name, Observed}, {"version", info.Version, Observed}}}
	if server.Name == "" {
		server.Name = d.Name
	}
	caps := cs.ServerCapabilities()
	var children []seen
	complete := true
	// Never anything but lists: discovery calls no tool, reads no resource and
	// renders no prompt.
	for _, l := range []struct {
		offered                     bool
		method, member, kind, class string
		id                          string
	}{
		{caps.Tools != nil, mcp.MethodToolsList, "tools", "mcp_tool", "tool", "name"},
		{caps.Resources != nil, mcp.MethodResourcesList, "resources", "mcp_resource", "resource", "uri"},
		{caps.Resources != nil, mcp.MethodResourcesTemplates, "resourceTemplates", "mcp_resource", "template", "uriTemplate"},
		{caps.Prompts != nil, mcp.MethodPromptsList, "prompts", "mcp_prompt", "prompt", "name"},
	} {
		if !l.offered {
			continue
		}
		cursor, cursors, keys := "", map[string]bool{}, map[string]bool{}
		for page := 0; ; page++ {
			var raw json.RawMessage
			var answer map[string]json.RawMessage
			var items []json.RawMessage
			var next string
			err := cs.Call(ctx, l.method, mcp.PageParams{Cursor: cursor}, &raw)
			if err == nil {
				err = json.Unmarshal(raw, &answer)
			}
			if err == nil && answer[l.member] != nil {
				err = json.Unmarshal(answer[l.member], &items)
			}
			if err == nil && answer["nextCursor"] != nil {
				err = json.Unmarshal(answer["nextCursor"], &next)
			}
			if err != nil {
				_, why := reason(ctx, err)
				// Templates are optional even for a server with resources.
				if l.class != "template" || ctx.Err() != nil {
					complete = false
					o.worse("partial", "Not all "+l.member+" could be listed. "+why)
				}
				break
			}
			for _, item := range items {
				var m map[string]json.RawMessage
				var name string
				if json.Unmarshal(item, &m) != nil || json.Unmarshal(m[l.id], &name) != nil || name == "" || len(name) > 500 {
					complete = false
					o.worse("partial", "The server listed something without a usable name.")
					continue
				}
				canonical, err := tooldef.Canonical(item)
				if err != nil {
					complete = false
					o.worse("partial", "A definition is too large or not valid.")
					continue
				}
				digest, err := tooldef.Digest(item)
				if err != nil {
					continue
				}
				if keys[name] {
					complete = false
					o.worse("partial", "The server listed the same name twice with possibly different definitions.")
					continue
				}
				keys[name] = true
				if len(keys) > maxItems {
					break
				}
				var description string
				_ = json.Unmarshal(m["description"], &description)
				children = append(children, seen{Key: clipKey(server.Key + "#" + l.class + ":" + name), Kind: l.kind, Name: name, Description: description, Parent: server.Key, Definition: canonical, Digest: digest})
			}
			if len(keys) > maxItems {
				complete = false
				o.worse("partial", "The server lists more than datactl reads.")
				break
			}
			if next == "" {
				break
			}
			if cursors[next] || page >= maxPages {
				complete = false
				o.worse("partial", "The server never stopped paging.")
				break
			}
			cursors[next], cursor = true, next
		}
	}
	server.Listed = complete
	b.add(server)
	for _, c := range children {
		b.add(c)
		b.Edges = append(b.Edges, edge{From: server.Key, To: c.Key, Kind: "offers", Basis: Observed})
	}
}

// ask sends one request to a model service and decodes the answer.
func ask(ctx context.Context, client *http.Client, method, address, credential string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(ctx, method, address, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &mcp.HTTPError{Status: resp.StatusCode}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func base(d DiscoverySource) string {
	return strings.TrimSuffix(tooldef.URL(d.URL), "/v1")
}

func discoverOpenAI(ctx context.Context, client *http.Client, d DiscoverySource, credential string, b *batch, o *outcome) {
	var answer struct {
		Data []struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
			Root    string `json:"root"`
		} `json:"data"`
		HasMore bool `json:"has_more"`
	}
	if err := ask(ctx, client, http.MethodGet, base(d)+"/v1/models", credential, nil, &answer); err != nil {
		o.worse(reason(ctx, err))
		return
	}
	if answer.Data == nil {
		o.worse("failed", "The answer is not a list of models.")
		return
	}
	origin := tooldef.Origin(d.URL)
	server := seen{Key: "runtime:" + origin, Kind: "model_gateway", Name: d.Name, Facts: []fact{{"url", origin, Observed}}}
	for _, m := range answer.Data {
		if m.OwnedBy == "vllm" {
			server.Kind = "model_runtime"
			server.Facts = append(server.Facts, fact{"software", "vllm", Inferred})
			break
		}
	}
	if answer.HasMore || len(answer.Data) > maxItems {
		o.worse("partial", "The service has more models than datactl read.")
		answer.Data = answer.Data[:min(len(answer.Data), maxItems)]
	}
	b.add(server)
	for _, m := range answer.Data {
		if m.ID == "" || len(m.ID) > 500 {
			o.worse("partial", "The service listed a model without a usable name.")
			continue
		}
		x := seen{Key: clipKey("model:" + origin + "/" + m.ID), Kind: "model", Name: m.ID, Facts: []fact{{"owned_by", m.OwnedBy, Observed}, {"url", origin, Observed}}}
		if m.Root != "" && m.Root != m.ID {
			x.Digest = "root:" + clean(m.Root, 300)
			x.Facts = append(x.Facts, fact{"version", m.Root, Observed})
		}
		b.add(x)
		b.Edges = append(b.Edges, edge{From: server.Key, To: x.Key, Kind: "serves", Basis: Observed})
	}
}

func discoverOllama(ctx context.Context, client *http.Client, d DiscoverySource, credential string, b *batch, o *outcome) {
	var tags struct {
		Models []struct {
			Name    string `json:"name"`
			Digest  string `json:"digest"`
			Size    int64  `json:"size"`
			Details struct {
				Format       string `json:"format"`
				Family       string `json:"family"`
				Parameters   string `json:"parameter_size"`
				Quantization string `json:"quantization_level"`
			} `json:"details"`
		} `json:"models"`
	}
	if err := ask(ctx, client, http.MethodGet, base(d)+"/api/tags", credential, nil, &tags); err != nil {
		o.worse(reason(ctx, err))
		return
	}
	if tags.Models == nil {
		o.worse("failed", "The answer is not a list of models.")
		return
	}
	origin := tooldef.Origin(d.URL)
	server := seen{Key: "runtime:" + origin, Kind: "model_runtime", Name: d.Name, Facts: []fact{{"url", origin, Observed}, {"software", "ollama", Inferred}}}
	b.add(server)
	if len(tags.Models) > 200 {
		o.worse("partial", "The service has more models than datactl reads.")
		tags.Models = tags.Models[:200]
	}
	for _, m := range tags.Models {
		if m.Name == "" || len(m.Name) > 500 {
			o.worse("partial", "The service listed a model without a usable name.")
			continue
		}
		x := seen{Key: clipKey("model:" + origin + "/" + m.Name), Kind: "model", Name: m.Name, Digest: clean(m.Digest, 100), Facts: []fact{
			{"url", origin, Observed}, {"version", m.Digest, Observed}, {"format", m.Details.Format, Observed}, {"family", m.Details.Family, Observed},
			{"parameters", m.Details.Parameters, Observed}, {"quantization", m.Details.Quantization, Observed}, {"size_bytes", strconv.FormatInt(m.Size, 10), Observed}}}
		var show struct {
			Capabilities []string `json:"capabilities"`
		}
		if err := ask(ctx, client, http.MethodPost, base(d)+"/api/show", credential, map[string]string{"model": m.Name}, &show); err != nil {
			_, why := reason(ctx, err)
			o.worse("partial", "Not every model could be described. "+why)
		}
		slices.Sort(show.Capabilities)
		for _, c := range show.Capabilities[:min(len(show.Capabilities), 20)] {
			x.Facts = append(x.Facts, fact{"capability", c, Observed})
		}
		b.add(x)
		b.Edges = append(b.Edges, edge{From: server.Key, To: x.Key, Kind: "serves", Basis: Observed})
	}
}
