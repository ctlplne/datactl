package bigquery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const maxAncestors = 12

// The special groups of a dataset entry and the basic role whose holders are
// their members.
var specialRoles = map[string]string{"projectReaders": "roles/viewer", "projectWriters": "roles/editor", "projectOwners": "roles/owner"}

type viewAccess struct {
	id      string
	dataset string
	// view is the view, or nil for an authorised dataset, which lets every view
	// in it read.
	view *tableRef
	all  string // the authorised dataset
}

type collector struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
	// readers holds, by resource, the principals that a binding lets read data.
	readers map[string][]string
	edges   map[string]bool
	gaps    []string
}

func (c *collector) gap(what string) {
	if len(c.gaps) < 10 && !slices.Contains(c.gaps, what) {
		c.gaps = append(c.gaps, what)
	}
}

func (s *session) memberID(member string) string { return "bigquery://member/" + member }

// principal makes the principal of an IAM member. Who is in a group or a
// domain is not read.
func (c *collector) principal(member string) (string, error) {
	id := c.s.memberID(member)
	if c.seen[id] {
		return id, nil
	}
	kindName, name, ok := strings.Cut(member, ":")
	if !ok {
		name = member
	}
	p := connector.Principal{Ref: connector.Ref{Account: c.s.set.project, ID: id, Path: member}, Name: name, Attributes: map[string]string{"member": member}}
	switch {
	case member == "allUsers":
		p.Kind = "anonymous"
	case member == "allAuthenticatedUsers":
		p.Kind = "everyone"
	case kindName == "user":
		p.Kind, p.Email = "user", name
	case kindName == "serviceAccount":
		p.Kind, p.Email = "service", name
	case kindName == "group", kindName == "domain":
		p.Kind, p.Attributes["members"] = "group", connector.MembersUnknown
		if kindName == "group" {
			p.Email = name
		}
	default: // principal, principalSet, special groups, a dataset or view
		p.Kind, p.Attributes["members"] = "group", connector.MembersUnknown
		p.Name = member
	}
	c.seen[id] = true
	return id, c.emit(connector.AccessFact{Principal: &p})
}

func (c *collector) join(member, group, why string) error {
	if c.edges[member+"\x00"+group] || member == group {
		return nil
	}
	c.edges[member+"\x00"+group] = true
	return c.emit(connector.AccessFact{Membership: &connector.Membership{Member: member, Group: group, Inherits: true, Condition: why}})
}

// grant emits the right that a role gives a member on a resource.
func (c *collector) grant(ctx context.Context, resource, member, role string, cond *condition, attrs map[string]string, ref, inherited string) error {
	if strings.HasPrefix(member, "deleted:") {
		return nil
	}
	r, err := c.s.role(ctx, role)
	if errors.Is(err, errRole) {
		r, err = rolePermissions{}, nil
	}
	if err != nil {
		return err
	}
	if r.known && len(r.actions) == 0 {
		return nil
	}
	who, err := c.principal(member)
	if err != nil {
		return err
	}
	g := &connector.Grant{Resource: resource, Principal: who, Actions: r.actions, Native: role, Effect: "allow", ChangeRef: ref, Inherited: inherited,
		Attributes: map[string]string{"scope": "tree"}}
	for k, v := range attrs {
		g.Attributes[k] = v
	}
	if !r.known {
		g.Actions = []string{"read"}
		g.Condition = "what the role " + role + " allows is unknown, because it cannot be read"
		c.gap("a role cannot be read")
	}
	if cond != nil {
		g.Condition = strings.TrimSpace(g.Condition + " condition " + cond.Title + ": " + cond.Expression)
	}
	if slices.Contains(g.Actions, "read") {
		c.readers[resource] = append(c.readers[resource], who)
	}
	return c.emit(connector.AccessFact{Grant: g})
}

// ancestors are the folders and the organisation above the project, nearest
// first.
func (s *session) ancestors(ctx context.Context) ([]string, error) {
	var out []string
	name := "projects/" + s.set.project
	for range maxAncestors {
		var x struct {
			Parent string `json:"parent"`
		}
		if err := s.do(ctx, call{method: "GET", base: s.set.crm, path: resourcePath(name)}, &x); err != nil {
			return out, err
		}
		if !strings.HasPrefix(x.Parent, "folders/") && !strings.HasPrefix(x.Parent, "organizations/") {
			return out, nil
		}
		name = x.Parent
		out = append(out, name)
	}
	return out, errors.New("bigquery: too many folders above the project")
}

// ReadAccess reads the IAM policies of the project and of what is above it,
// the access list of every dataset, the policy of every table and the
// listings. There are no denials in these; IAM deny policies are not read.
//
// The special groups projectReaders, projectWriters and projectOwners hold
// whoever has the basic role. An authorised view or dataset lets whoever may
// read the view see what the view selects, so they are members of a group that
// stands for the view, under that condition.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c := &collector{s: s, emit: emit, seen: map[string]bool{}, readers: map[string][]string{}, edges: map[string]bool{}}
	project := s.projectID()
	denied := func(err error, what string) error {
		if errors.Is(err, connector.ErrDenied) {
			c.gap(what + " cannot be read")
			return nil
		}
		return err
	}
	// Who holds the basic roles, for the special groups.
	basic := map[string][]string{}
	allKnown := true
	levels := []string{"projects/" + s.set.project}
	above, err := s.ancestors(ctx)
	if err != nil {
		if err := denied(err, "what is above the project"); err != nil {
			return err
		}
		allKnown = false
	}
	for i, name := range append(levels, above...) {
		p, err := s.resourcePolicy(ctx, name)
		if err != nil {
			if err := denied(err, "the IAM policy of "+name); err != nil {
				return err
			}
			allKnown = false
			continue
		}
		for _, b := range p.Bindings {
			for _, m := range b.Members {
				basic[b.Role] = append(basic[b.Role], m)
				attrs, ref := map[string]string{"level": "project"}, ""
				if i == 0 {
					ref = changeRef{Op: opBinding, Level: levelProject, Role: b.Role, Member: m, Condition: b.Condition}.String()
				} else {
					attrs = map[string]string{"level": name, "not_changeable": "it is inherited from " + name + " and has to be removed there"}
				}
				if err := c.grant(ctx, project, m, b.Role, b.Condition, attrs, ref, ""); err != nil {
					return err
				}
			}
		}
	}
	special := func(group string) (string, error) {
		id := s.memberID("special:" + group)
		if c.seen[id] {
			return id, nil
		}
		p := connector.Principal{Ref: connector.Ref{Account: s.set.project, ID: id, Path: group}, Kind: "group", Name: group, Attributes: map[string]string{}}
		if !allKnown {
			p.Attributes["members"] = connector.MembersUnknown
		}
		c.seen[id] = true
		if err := c.emit(connector.AccessFact{Principal: &p}); err != nil {
			return "", err
		}
		for _, m := range basic[specialRoles[group]] {
			who, err := c.principal(m)
			if err != nil {
				return "", err
			}
			if err := c.join(who, id, ""); err != nil {
				return "", err
			}
		}
		return id, nil
	}
	datasets, err := s.datasets(ctx, scope)
	if err != nil {
		return err
	}
	var views []viewAccess
	tables := map[string][]string{}
	// listed holds the datasets whose access list and tables were read, so
	// that the readers of a view in them are known.
	listed := map[string]bool{}
	for _, d := range datasets {
		j, err := s.dataset(ctx, d)
		if err != nil {
			if err := denied(err, "the access list of dataset "+d); err != nil {
				return err
			}
			continue
		}
		res := s.datasetID(d)
		listed[d] = true
		for _, raw := range j.Access {
			var e entry
			if json.Unmarshal(raw, &e) != nil {
				return errors.New("bigquery: unreadable dataset entry")
			}
			switch {
			case e.View != nil:
				views = append(views, viewAccess{id: "view:" + e.View.ProjectID + "." + e.View.DatasetID + "." + e.View.TableID, dataset: d, view: e.View})
				continue
			case e.Dataset != nil && e.Dataset.Dataset != nil:
				x := e.Dataset.Dataset
				other, proj := x.DatasetID+x.DatasetID2, x.ProjectID+x.ProjectID2
				views = append(views, viewAccess{id: "views-of:" + proj + "." + other, dataset: d, all: other})
				if proj != s.set.project {
					views[len(views)-1].all = ""
				}
				continue
			case e.Routine != nil:
				views = append(views, viewAccess{id: "routine:" + e.Routine.ProjectID + "." + e.Routine.DatasetID + "." + e.Routine.RoutineID, dataset: d})
				continue
			}
			m := e.member()
			if m == "" {
				c.gap("a dataset entry of an unknown kind")
				continue
			}
			role := e.Role
			if r, ok := datasetRoles[role]; ok {
				role = r
			}
			if group, ok := strings.CutPrefix(m, "special:"); ok {
				if _, err := special(group); err != nil {
					return err
				}
			}
			ref := changeRef{Op: opEntry, Level: levelDataset, Dataset: d, Entry: canonical(raw)}.String()
			if err := c.grant(ctx, res, m, role, e.Condition, map[string]string{"level": "dataset"}, ref, ""); err != nil {
				return err
			}
		}
		token := ""
		for range maxPages {
			names, next, err := s.listTables(ctx, d, token)
			if err != nil {
				if err := denied(err, "the tables of dataset "+d); err != nil {
					return err
				}
				listed[d] = false
				break
			}
			for _, t := range names {
				tables[d] = append(tables[d], t)
				p, err := s.tablePolicy(ctx, d, t)
				if err != nil {
					if errors.Is(err, connector.ErrNotFound) {
						continue
					}
					if err := denied(err, "the IAM policies of tables of dataset "+d); err != nil {
						return err
					}
					listed[d] = false
					continue
				}
				for _, b := range p.Bindings {
					for _, m := range b.Members {
						ref := changeRef{Op: opBinding, Level: levelTable, Dataset: d, Table: t, Role: b.Role, Member: m, Condition: b.Condition}.String()
						if err := c.grant(ctx, s.tableID(d, t), m, b.Role, b.Condition, map[string]string{"level": "table"}, ref, ""); err != nil {
							return err
						}
					}
				}
			}
			if next == "" || next == token {
				break
			}
			token = next
		}
	}
	if err := c.authorised(views, tables, listed); err != nil {
		return err
	}
	if err := c.shared(ctx); err != nil {
		if err := denied(err, "the Analytics Hub listings"); err != nil {
			return err
		}
	}
	if len(c.gaps) > 0 {
		return fmt.Errorf("%w: %s", connector.ErrIncomplete, strings.Join(c.gaps, "; "))
	}
	return nil
}

// authorised gives each authorised view a group of whoever may read it, and
// that group the right to read the dataset through the view. A view that reads
// another authorised view is a view authorised on that view's dataset, so its
// group is a member of the other view's group, as deep as the views go. Where
// the chain reaches a view whose dataset was not read, the members of its group
// are unknown.
func (c *collector) authorised(views []viewAccess, tables map[string][]string, listed map[string]bool) error {
	s := c.s
	inner := map[string][]string{} // dataset -> groups of the views authorised on it
	for _, v := range views {
		inner[v.dataset] = append(inner[v.dataset], s.memberID(v.id))
	}
	// read is the dataset of a view, when its access was read.
	read := func(v viewAccess) string {
		switch {
		case v.view != nil && v.view.ProjectID == s.set.project && listed[v.view.DatasetID]:
			return v.view.DatasetID
		case v.all != "" && listed[v.all]:
			return v.all
		}
		return ""
	}
	// Every group first: one view's group can be a member of another's.
	for _, v := range views {
		id := s.memberID(v.id)
		if c.seen[id] {
			continue
		}
		c.seen[id] = true
		p := connector.Principal{Ref: connector.Ref{Account: s.set.project, ID: id, Path: v.id}, Kind: "group", Name: "authorised " + v.id, Attributes: map[string]string{}}
		// A view of another project or of a dataset that was not read, and a
		// routine, have readers that are not known.
		if read(v) == "" {
			p.Attributes["members"] = connector.MembersUnknown
		}
		if err := c.emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
	}
	for _, v := range views {
		id, in := s.memberID(v.id), read(v)
		var of []string // the resources whose readers can run the view
		switch {
		case in == "":
		case v.view != nil:
			of = []string{s.projectID(), s.datasetID(in), s.tableID(in, v.view.TableID)}
		default:
			of = []string{s.projectID(), s.datasetID(in)}
			for _, t := range tables[in] {
				of = append(of, s.tableID(in, t))
			}
		}
		readers := slices.Clone(inner[in])
		for _, r := range of {
			readers = append(readers, c.readers[r]...)
		}
		for _, r := range readers {
			if err := c.join(r, id, "through "+v.id+", which returns only what its query selects"); err != nil {
				return err
			}
		}
		if err := c.emit(connector.AccessFact{Grant: &connector.Grant{Resource: s.datasetID(v.dataset), Principal: id, Actions: []string{"read"}, Native: "authorised " + v.id, Effect: "allow",
			Attributes: map[string]string{"scope": "tree", "level": "dataset", "not_changeable": "remove the authorisation in the dataset"}}}); err != nil {
			return err
		}
	}
	return nil
}

// shared shows the subscribers of an Analytics Hub listing as outside readers
// whose members are unknown.
func (c *collector) shared(ctx context.Context) error {
	ls, err := c.s.listings(ctx)
	if err != nil {
		return err
	}
	for _, l := range ls {
		id := c.s.memberID("listing:" + l.id)
		p := connector.Principal{Ref: connector.Ref{Account: c.s.set.project, ID: id, Path: l.name}, Kind: "external", Name: "subscribers of listing " + l.name,
			Attributes: map[string]string{"outside": "true", "members": connector.MembersUnknown}}
		if err := c.emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
		if l.dataset == "" || !c.s.wanted(connector.Scope{}, l.dataset) {
			continue
		}
		if err := c.emit(connector.AccessFact{Grant: &connector.Grant{Resource: c.s.datasetID(l.dataset), Principal: id, Actions: []string{"read"}, Native: "Analytics Hub listing", Effect: "allow",
			Attributes: map[string]string{"scope": "tree", "not_changeable": "a listing is changed in Analytics Hub"}}}); err != nil {
			return err
		}
	}
	return nil
}
