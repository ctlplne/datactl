package opensearch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type identity struct {
	name  string
	roles []string
}

func (s *session) whoAmI(ctx context.Context) (identity, error) {
	var who struct {
		User   string   `json:"username"`
		OSUser string   `json:"user_name"`
		Roles  []string `json:"roles"`
	}
	path := "/_plugins/_security/authinfo"
	if s.elastic {
		path = "/_security/_authenticate"
	}
	err := s.c.get(ctx, path, nil, &who)
	if code := status(err); !s.elastic && (code == 400 || code == 404) {
		return identity{name: s.set.user}, nil // no security plugin
	}
	if err != nil {
		return identity{}, err
	}
	name := who.User
	if name == "" {
		name = who.OSUser
	}
	return identity{name: name, roles: who.Roles}, nil
}

// Check proves the reads and names what is missing and what is too much.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: s.product() + " " + s.version, Properties: map[string]string{"cluster": s.name}}
	who, err := s.whoAmI(ctx)
	if err != nil {
		return rep, err
	}
	rep.Reachable, rep.Identity = true, who.name
	if !s.set.tls {
		rep.Warnings = append(rep.Warnings, "TLS is off: the credential and documents travel in clear text")
	}
	inv, err := s.listInventory(ctx, connector.Scope{})
	switch {
	case errors.Is(err, connector.ErrDenied):
		rep.Missing = append(rep.Missing, "discover: "+err.Error())
		rep.ReadProof = "read the name and version of the cluster"
	case err != nil:
		return rep, err
	default:
		rep.ReadProof = fmt.Sprintf("listed %d indices and data streams", len(inv.indices))
		i := slices.IndexFunc(inv.indices, func(i *indexInfo) bool { return !i.closed })
		if i < 0 {
			rep.Warnings = append(rep.Warnings, "no open index is in scope, so no document was read")
			break
		}
		name := inv.indices[i].name
		if _, err := s.readMapping(ctx, name); err != nil {
			rep.Missing = append(rep.Missing, "discover: "+err.Error())
		}
		if _, err := s.search(ctx, name, map[string]any{"size": 1, "_source": false}); err != nil {
			rep.Missing = append(rep.Missing, "sample: "+err.Error())
		} else {
			rep.ReadProof += " and searched one of them for one document identifier"
		}
	}
	reads := []string{securityAPI + "internalusers", securityAPI + "roles", securityAPI + "rolesmapping", securityAPI + "actiongroups"}
	if s.elastic {
		reads = []string{"/_security/user", "/_security/role", "/_security/role_mapping", "/_security/api_key"}
	}
	secured, err := s.security(ctx)
	if err != nil {
		return rep, err
	}
	if secured == securityOff {
		rep.Warnings = append(rep.Warnings, "the cluster does not ask anybody to sign in: whoever reaches it can read, change and delete everything")
		return rep, nil
	}
	for _, p := range reads {
		if err := s.c.get(ctx, p, nil, nil); errors.Is(err, connector.ErrDenied) {
			rep.Missing = append(rep.Missing, "permissions: "+err.Error())
		} else if err != nil {
			return rep, err
		}
	}
	if s.elastic {
		return rep, s.excessElastic(ctx, &rep)
	}
	return rep, s.excessOpen(ctx, &rep, who)
}

func (s *session) excessElastic(ctx context.Context, rep *connector.CheckReport) error {
	ask := map[string]any{
		"cluster": []string{"all", "manage", "manage_security"},
		"index":   []any{map[string]any{"names": []string{"*"}, "privileges": []string{"write", "delete", "delete_index", "manage"}}},
	}
	var out struct {
		Cluster map[string]bool            `json:"cluster"`
		Index   map[string]map[string]bool `json:"index"`
	}
	err := s.c.do(ctx, http.MethodPost, "/_security/user/_has_privileges", nil, ask, &out)
	if errors.Is(err, connector.ErrDenied) {
		rep.Warnings = append(rep.Warnings, "the privileges of the account could not be asked for")
		return nil
	}
	if err != nil {
		return err
	}
	for _, p := range sortedKeys(out.Cluster) {
		if out.Cluster[p] {
			rep.Excess = append(rep.Excess, "cluster privilege "+p)
		}
	}
	for _, p := range sortedKeys(out.Index["*"]) {
		if out.Index["*"][p] {
			rep.Excess = append(rep.Excess, p+" on every index")
		}
	}
	return nil
}

// excessOpen looks at the roles of the account. The plugin has no request that
// asks what an account may do.
func (s *session) excessOpen(ctx context.Context, rep *connector.CheckReport, who identity) error {
	var roles map[string]osRole
	groups, err := s.actionGroups(ctx)
	if err == nil {
		err = s.c.get(ctx, securityAPI+"roles", nil, &roles)
	}
	if errors.Is(err, connector.ErrDenied) {
		rep.Warnings = append(rep.Warnings, "what the roles of the account allow could not be read")
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range who.roles {
		def, ok := roles[n]
		if !ok {
			continue
		}
		r, _ := openRole(n, def, groups)
		if len(r.cluster) > 0 {
			rep.Excess = append(rep.Excess, "the role "+n+" administers the security of the cluster")
		}
		var more []string
		for _, rule := range r.indices {
			for _, p := range rule.gives {
				for _, a := range p.actions {
					if a == aWrite || a == aDelete || a == aAdmin {
						more = appendNew(more, a)
					}
				}
			}
		}
		if len(more) > 0 {
			slices.Sort(more)
			rep.Excess = append(rep.Excess, "the role "+n+" gives "+strings.Join(more, ", ")+" on indices")
		}
	}
	return nil
}
