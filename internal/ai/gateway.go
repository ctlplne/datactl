package ai

import (
	"context"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/tooldef"
)

// maxGroups bounds how many different things one look at the gateway records
// takes in.
const maxGroups = 5000

type routeEnd struct{ name, kind, upstream, destination string }

func routes(ctx context.Context, tx db.Tx) (map[string]routeEnd, error) {
	rows, err := tx.Query(ctx, "SELECT name, kind, upstream, destination_id::text FROM gateway_routes ORDER BY name LIMIT 5000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]routeEnd{}
	for rows.Next() {
		var r routeEnd
		var dst string
		if err := rows.Scan(&r.name, &r.kind, &r.upstream, &dst); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(dst)
		if err != nil {
			return nil, err
		}
		r.destination = ids.Format("dst", u)
		out[r.name] = r
	}
	return out, rows.Err()
}

// server is the entry that a route to an upstream stands for.
func (r routeEnd) server() (seen, bool) {
	switch r.kind {
	case "mcp":
		if u := tooldef.URL(r.upstream); u != "" {
			return seen{Key: "mcp:" + u, Kind: "mcp_server", Name: r.name, Secondhand: true, Facts: []fact{{"url", u, Declared}}}, true
		}
	case "model":
		if u := tooldef.Origin(r.upstream); u != "" {
			return seen{Key: "runtime:" + u, Kind: "model_gateway", Name: r.name, Secondhand: true, Facts: []fact{{"url", u, Declared}}}, true
		}
	}
	return seen{}, false
}

// registry reads the agents and routes that operators registered.
func registry(ctx context.Context, tx db.Tx) (batch, error) {
	b := batch{Origin: "registry"}
	rs, err := routes(ctx, tx)
	if err != nil {
		return b, err
	}
	servers := map[string]string{}
	for name, r := range rs {
		if x, ok := r.server(); ok {
			b.add(x)
			servers[name] = x.Key
		}
	}
	rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, s.kind, a.purpose, a.routes FROM agents a JOIN service_identities s ON s.id = a.service_id WHERE s.status <> 'revoked' ORDER BY s.id LIMIT $1`, maxGroups)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, kind, purpose string
		var allowed []string
		if err := rows.Scan(&id, &name, &kind, &purpose, &allowed); err != nil {
			return b, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return b, err
		}
		x := seen{Key: "svc:" + u.String(), Kind: kind, Name: name, Service: u, Secondhand: true, Facts: []fact{{"purpose", purpose, Declared}}}
		for _, r := range allowed {
			x.Facts = append(x.Facts, fact{"route", r, Declared})
			if k, ok := servers[r]; ok {
				b.Edges = append(b.Edges, edge{From: x.Key, To: k, Kind: "declares", Basis: Declared})
			}
		}
		b.add(x)
	}
	return b, rows.Err()
}

// permitted selects decisions after which something was really done.
const permitted = "(d.outcome IN ('allow','allow_with_obligations') OR d.mode <> 'enforce')"

// traffic reads what gateways decided in the last 30 days: who used which
// model and tool, where data went and which classes passed. It counts again on
// every run, so running it twice changes nothing.
func traffic(ctx context.Context, tx db.Tx, since time.Time) (batch, error) {
	b := batch{Origin: "gateway"}
	rs, err := routes(ctx, tx)
	if err != nil {
		return b, err
	}
	// A model that a destination serves through one address is the same model
	// that discovery finds at that address.
	origins := map[string]map[string]bool{}
	for _, r := range rs {
		if r.kind == "model" {
			if origins[r.destination] == nil {
				origins[r.destination] = map[string]bool{}
			}
			origins[r.destination][tooldef.Origin(r.upstream)] = true
		}
	}

	index := map[string]int{}
	add := func(x seen) string {
		if i, ok := index[x.Key]; ok {
			if x.Used.After(b.Seen[i].Used) {
				b.Seen[i].Used = x.Used
			}
			b.Seen[i].Secondhand = b.Seen[i].Secondhand && x.Secondhand
			b.Seen[i].Facts = append(b.Seen[i].Facts, x.Facts...)
			return x.Key
		}
		index[x.Key] = len(b.Seen)
		b.add(x)
		return x.Key
	}

	// Agents and applications that acted.
	agents := map[string]string{}
	rows, err := tx.Query(ctx, `SELECT x.subject_id, s.id::text, s.name, s.kind, x.last FROM (SELECT d.subject_id, max(d.at) AS last FROM decisions d WHERE d.at > $1 GROUP BY 1 LIMIT $2) x
		JOIN service_identities s ON s.id = datactl.id_from_text(x.subject_id) WHERE s.kind IN ('agent','application')`, since, maxGroups)
	if err != nil {
		return b, err
	}
	for rows.Next() {
		var subject, id, name, kind string
		var last time.Time
		if err := rows.Scan(&subject, &id, &name, &kind, &last); err != nil {
			rows.Close()
			return b, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			rows.Close()
			return b, err
		}
		agents[subject] = add(seen{Key: "svc:" + u.String(), Kind: kind, Name: name, Service: u, Used: last})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return b, err
	}

	// Models and tools that were used.
	rows, err = tx.Query(ctx, `SELECT d.subject_id, d.destination_id, r->>'kind', r->>'ref', count(*), max(d.at) FROM decisions d
		CROSS JOIN LATERAL jsonb_array_elements(COALESCE(d.record->'request'->'resources', '[]'::jsonb)) r
		WHERE d.at > $1 AND d.channel IN ('gateway.model','gateway.mcp') AND d.action IN ('model.submit','tool.call') AND r->>'kind' IN ('model','tool') AND `+permitted+`
		GROUP BY 1,2,3,4 ORDER BY 5 DESC LIMIT $2`, since, maxGroups)
	if err != nil {
		return b, err
	}
	uses := map[[2]string]*edge{}
	for rows.Next() {
		var subject, destination, kind, ref string
		var n int64
		var last time.Time
		if err := rows.Scan(&subject, &destination, &kind, &ref, &n, &last); err != nil {
			rows.Close()
			return b, err
		}
		var key string
		switch kind {
		case "model":
			at := destination
			if o := origins[destination]; len(o) == 1 {
				for k := range o {
					at = k
				}
			}
			if ref == "" || at == "" {
				continue
			}
			key = add(seen{Key: clipKey("model:" + at + "/" + ref), Kind: "model", Name: ref, Used: last, Facts: []fact{{"destination", destination, Observed}}})
			if o := origins[destination]; len(o) == 1 {
				for k := range o {
					server := add(seen{Key: "runtime:" + k, Kind: "model_gateway", Name: k, Used: last, Facts: []fact{{"url", k, Observed}}})
					uses[[2]string{server, key}] = &edge{From: server, To: key, Kind: "serves", Basis: Observed, Last: last}
				}
			}
		case "tool":
			name, tool, ok := strings.Cut(ref, "/")
			r, known := rs[name]
			if !ok || !known || r.kind != "mcp" {
				continue
			}
			x, ok := r.server()
			if !ok {
				continue
			}
			x.Used, x.Secondhand = last, false
			server := add(x)
			key = add(seen{Key: clipKey(server + "#tool:" + tool), Kind: "mcp_tool", Name: tool, Parent: server, Used: last})
			uses[[2]string{server, key}] = &edge{From: server, To: key, Kind: "offers", Basis: Observed, Last: last}
		}
		if from, ok := agents[subject]; ok && key != "" {
			e := uses[[2]string{from, key}]
			if e == nil {
				e = &edge{From: from, To: key, Kind: "uses", Basis: Observed}
				uses[[2]string{from, key}] = e
			}
			e.Uses += n
			if last.After(e.Last) {
				e.Last = last
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return b, err
	}

	// Where agents sent data, and which classes passed.
	for _, q := range []struct{ attribute, sql string }{
		{"destination", `SELECT d.subject_id, d.destination_id, max(d.at) FROM decisions d WHERE d.at > $1 AND d.destination_id <> '' AND d.action NOT IN ('tool.result','model.response') AND ` + permitted + ` GROUP BY 1,2 ORDER BY 3 DESC LIMIT $2`},
		{"data_class", `SELECT d.subject_id, c, max(d.at) FROM decisions d CROSS JOIN LATERAL unnest(d.classes) c WHERE d.at > $1 AND ` + permitted + ` GROUP BY 1,2 ORDER BY 3 DESC LIMIT $2`},
	} {
		rows, err := tx.Query(ctx, q.sql, since, maxGroups)
		if err != nil {
			return b, err
		}
		for rows.Next() {
			var subject, value string
			var last time.Time
			if err := rows.Scan(&subject, &value, &last); err != nil {
				rows.Close()
				return b, err
			}
			if key, ok := agents[subject]; ok {
				i := index[key]
				b.Seen[i].Facts = append(b.Seen[i].Facts, fact{q.attribute, value, Observed})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return b, err
		}
	}
	for _, e := range uses {
		b.Edges = append(b.Edges, *e)
	}
	return b, nil
}

// ObserveGateway takes in what the gateway and the registry of agents and
// routes know.
func (s *Service) ObserveGateway(ctx context.Context, tenant ids.UUID) (int, error) {
	var n int
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		n = 0
		reg, err := registry(ctx, tx)
		if err != nil {
			return err
		}
		f, err := s.apply(ctx, tx, tenant, reg)
		if err != nil {
			return err
		}
		n += f.New
		t, err := traffic(ctx, tx, s.now().Add(-usedWithin))
		if err != nil {
			return err
		}
		f, err = s.apply(ctx, tx, tenant, t)
		n += f.New
		return err
	})
	return n, err
}
