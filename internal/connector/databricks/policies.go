package databricks

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Attribute-based policies sit on a catalog, schema or table and do not show in
// the description of a table.
type policy struct {
	Name   string   `json:"name"`
	Type   string   `json:"policy_type"`
	To     []string `json:"to_principals"`
	Except []string `json:"except_principals"`
}

type policies struct {
	known bool
	list  []policy
}

func (s *session) policies(ctx context.Context, kind string, names ...string) (policies, error) {
	full := strings.Join(names, ".")
	out := policies{known: true}
	q := paged("include_inherited", "true")
	err := list(ctx, s.c, uc+"policies/"+kind+"/"+escapePath(full), q, "policies", func(p policy) error { out.list = append(out.list, p); return nil })
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return policies{}, nil
	}
	return out, err
}

// named lists the policies of one type, whoever they apply to.
func (p policies) named(kind string) []string {
	var out []string
	for _, x := range p.list {
		if x.Type == kind {
			out = append(out, x.Name)
		}
	}
	slices.Sort(out)
	return out
}

// applies names a policy of the type that may change what this identity reads.
func (p policies) applies(kind string, me []string) string {
	holds := func(l []string) bool {
		return slices.ContainsFunc(l, func(n string) bool {
			return n == "account users" || slices.ContainsFunc(me, func(m string) bool { return strings.EqualFold(m, n) })
		})
	}
	for _, x := range p.list {
		if x.Type == kind && !holds(x.Except) && (len(x.To) == 0 || holds(x.To)) {
			return x.Name
		}
	}
	return ""
}

type self struct {
	Name   string `json:"userName"`
	Groups []struct {
		Display string `json:"display"`
	} `json:"groups"`
}

// me gives the names under which this identity is granted: its own and those of
// its groups.
func (s *session) me(ctx context.Context) ([]string, error) {
	var u self
	if err := s.c.get(ctx, "/api/2.0/preview/scim/v2/Me", nil, &u); err != nil {
		return nil, err
	}
	var out []string
	for _, n := range []string{u.Name, s.set.clientID} {
		if n != "" {
			out = append(out, n)
		}
	}
	for _, g := range u.Groups {
		out = append(out, g.Display)
	}
	return out, nil
}
