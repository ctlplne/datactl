package activity

import (
	"context"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Resolution finds the principals and objects of the inventory that a batch of
// events names, by the rules of the provider. What it cannot find stays
// unresolved and visible.

type principal struct {
	id         ids.UUID
	providerID string
	name       string
	email      string
	kind       string
}

type object struct {
	id         ids.UUID
	providerID string
	namespace  string
	path       string
}

type resolver struct {
	sourceKind string
	byProvider map[string]*principal
	byName     map[string][]*principal
	byEmail    map[string][]*principal
	accounts   map[string][]*principal // MySQL accounts by user name
	objID      map[string]*object
	objPath    map[string]*object   // namespace NUL path
	objName    map[string][]*object // namespace NUL last element
}

func lastElement(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// mysqlAccount splits the provider identifier my:u:user@host.
func mysqlAccount(providerID string) (user, host string, ok bool) {
	rest, ok := strings.CutPrefix(providerID, "my:u:")
	if !ok {
		return "", "", false
	}
	user, host, ok = strings.Cut(rest, "@")
	unescape := strings.NewReplacer("%2F", "/", "%40", "@", "%25", "%")
	return unescape.Replace(user), unescape.Replace(host), ok
}

func newResolver(ctx context.Context, tx db.Tx, source ids.UUID, sourceKind string, events []Event) (*resolver, error) {
	r := &resolver{sourceKind: sourceKind, byProvider: map[string]*principal{}, byName: map[string][]*principal{}, byEmail: map[string][]*principal{},
		accounts: map[string][]*principal{}, objID: map[string]*object{}, objPath: map[string]*object{}, objName: map[string][]*object{}}
	var whoIDs, names, emails, users []string
	var objIDs, namespaces, paths, last []string
	for i := range events {
		e := &events[i]
		if sourceKind == "s3" && e.What.Namespace != "" && e.What.Path != "" && len(e.What.IDs) == 0 {
			e.What.IDs = []string{s3.ObjectID(e.What.Namespace, e.What.Path)}
		}
		whoIDs = append(whoIDs, e.Who.IDs...)
		if e.Who.Name != "" {
			names = append(names, e.Who.Name)
			users = append(users, e.Who.Name)
		}
		if e.Who.Email != "" {
			emails = append(emails, strings.ToLower(e.Who.Email))
		}
		objIDs = append(objIDs, e.What.IDs...)
		if e.What.Path != "" || e.What.Name != "" {
			namespaces = append(namespaces, e.What.Namespace)
		}
		if e.What.Path != "" {
			paths = append(paths, e.What.Path)
		}
		if e.What.Name != "" {
			last = append(last, e.What.Name)
		}
	}
	for _, l := range []*[]string{&whoIDs, &names, &emails, &users, &objIDs, &namespaces, &paths, &last} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
		if *l == nil {
			*l = []string{}
		}
	}
	if len(whoIDs)+len(names)+len(emails) > 0 {
		where := "provider_id = ANY($2) OR name = ANY($3) OR lower(email) = ANY($4) AND email <> ''"
		args := []any{source.String(), whoIDs, names, emails}
		if sourceKind == "mysql" {
			where += " OR provider_id LIKE ANY($5)"
			like := make([]string, len(users))
			escape := strings.NewReplacer("%", "%25", "/", "%2F", "@", "%40")
			for i, u := range users {
				like[i] = "my:u:" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(escape.Replace(u)) + "@%"
			}
			args = append(args, like)
		}
		if sourceKind == "s3" {
			// A session names its role without the path that the role may have.
			like := []string{}
			literal := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
			for _, id := range whoIDs {
				if i := strings.Index(id, ":role/"); strings.HasPrefix(id, "s3:arn:") && i > 0 {
					like = append(like, literal.Replace(id[:i])+":role/%/"+literal.Replace(lastElement(id)))
				}
			}
			where += " OR provider_id LIKE ANY($5)"
			args = append(args, like)
		}
		rows, err := tx.Query(ctx, "SELECT id::text, provider_id, name, lower(email), kind FROM principals WHERE source_id = $1 AND ("+where+") ORDER BY ended_at DESC NULLS FIRST, id", args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			p := &principal{}
			if err := rows.Scan(&id, &p.providerID, &p.name, &p.email, &p.kind); err != nil {
				return nil, err
			}
			if p.id, err = ids.ParseUUID(id); err != nil {
				return nil, err
			}
			r.byProvider[p.providerID] = p
			r.byName[p.name] = append(r.byName[p.name], p)
			if p.email != "" {
				r.byEmail[p.email] = append(r.byEmail[p.email], p)
			}
			if u, _, ok := mysqlAccount(p.providerID); ok && sourceKind == "mysql" && p.kind == "user" {
				r.accounts[u] = append(r.accounts[u], p)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(objIDs)+len(paths)+len(last) == 0 {
		return r, nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text, provider_id, namespace, path FROM objects WHERE source_id = $1 AND removed_at IS NULL
		AND (provider_id = ANY($2) OR namespace = ANY($3) AND path = ANY($4) OR namespace = ANY($3) AND regexp_replace(path, '^.*/', '') = ANY($5))`,
		source.String(), objIDs, namespaces, paths, last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		o := &object{}
		if err := rows.Scan(&id, &o.providerID, &o.namespace, &o.path); err != nil {
			return nil, err
		}
		if o.id, err = ids.ParseUUID(id); err != nil {
			return nil, err
		}
		r.objID[o.providerID] = o
		r.objPath[o.namespace+"\x00"+o.path] = o
		k := o.namespace + "\x00" + lastElement(o.path)
		r.objName[k] = append(r.objName[k], o)
	}
	return r, rows.Err()
}

func only[T any](l []*T) *T {
	if len(l) == 1 {
		return l[0]
	}
	return nil
}

// hostMatches compares the host of a MySQL account, which may hold the
// wildcards % and _, with the host of a client.
func hostMatches(pattern, host string) bool {
	if pattern == "" || pattern == "%" {
		return true
	}
	p, h := strings.ToLower(pattern), strings.ToLower(host)
	var match func(i, j int) bool
	seen := map[[2]int]bool{}
	match = func(i, j int) bool {
		if i == len(p) {
			return j == len(h)
		}
		if seen[[2]int{i, j}] {
			return false
		}
		seen[[2]int{i, j}] = true
		switch p[i] {
		case '%':
			return match(i+1, j) || j < len(h) && match(i, j+1)
		case '_':
			return j < len(h) && match(i+1, j+1)
		}
		return j < len(h) && p[i] == h[j] && match(i+1, j+1)
	}
	return match(0, 0)
}

// specificity orders MySQL accounts as the server does: the host with fewer
// wildcards, then the longer one, is matched first.
func specificity(host string) int {
	i := strings.IndexAny(host, "%_")
	switch {
	case host == "":
		return 0
	case i < 0:
		return 1 << 20
	}
	return 1 + i
}

func (r *resolver) who(w Who) *principal {
	for _, id := range w.IDs {
		if p := r.byProvider[id]; p != nil {
			return p
		}
	}
	if r.sourceKind == "mysql" {
		var best *principal
		score := -1
		for _, p := range r.accounts[w.Name] {
			_, host, _ := mysqlAccount(p.providerID)
			if hostMatches(host, w.Host) && specificity(host) > score {
				best, score = p, specificity(host)
			}
		}
		return best
	}
	if r.sourceKind == "s3" {
		// A role with a path is named by the last element of its ARN.
		for _, id := range w.IDs {
			i := strings.Index(id, ":role/")
			if !strings.HasPrefix(id, "s3:arn:") || i < 0 {
				continue
			}
			var found []*principal
			for pid, p := range r.byProvider {
				if strings.HasPrefix(pid, id[:i]+":role/") && lastElement(pid) == lastElement(id) {
					found = append(found, p)
				}
			}
			if p := only(found); p != nil {
				return p
			}
		}
		return nil
	}
	if w.Name != "" {
		if p := only(r.byName[w.Name]); p != nil {
			return p
		}
	}
	if w.Email != "" {
		return only(r.byEmail[strings.ToLower(w.Email)])
	}
	return nil
}

func (r *resolver) what(w What) *object {
	for _, id := range w.IDs {
		if o := r.objID[id]; o != nil {
			return o
		}
	}
	if w.Path != "" {
		if o := r.objPath[w.Namespace+"\x00"+w.Path]; o != nil {
			return o
		}
		if r.sourceKind == "s3" && w.Namespace != "" {
			return nil
		}
	}
	if w.Name != "" {
		// Without a schema the name has to be the only one of its kind in the
		// database; the search path of the session is not logged.
		return only(r.objName[w.Namespace+"\x00"+w.Name])
	}
	return nil
}

// refs says how an unresolved actor and object are kept. A name read out of
// statement text is never kept.
func refs(e Event, p *principal, o *object) (principalRef, objectRef string, attrs map[string]string) {
	attrs = map[string]string{}
	for k, v := range e.Attrs {
		attrs[k] = v
	}
	if p == nil {
		principalRef = clip(firstOf(e.Who.Name, first(e.Who.IDs), e.Who.Email), 512)
		if e.Who.Host != "" && principalRef != "" {
			principalRef += "@" + clip(e.Who.Host, 255)
		}
	}
	if o != nil || e.What.empty() {
		return
	}
	switch {
	case e.What.FromText:
		attrs["object"] = "not_in_inventory"
	case e.What.Path != "" || e.What.Name != "":
		objectRef = clip(strings.TrimPrefix(e.What.Namespace+"/"+firstOf(e.What.Path, e.What.Name), "/"), 2048)
	default:
		objectRef = clip(first(e.What.IDs), 2048)
	}
	return
}

func first(l []string) string {
	if len(l) > 0 {
		return l[0]
	}
	return ""
}
