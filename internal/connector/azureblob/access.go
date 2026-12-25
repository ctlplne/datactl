package azureblob

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const prefixData = "Microsoft.Storage/storageAccounts/blobServices/containers/"

// dataClasses maps data actions to the normalised actions of a grant.
var dataClasses = []struct {
	action  string
	actions []string
}{
	{prefixData + "read", []string{"list"}},
	{prefixData + "blobs/read", []string{"read", "list"}},
	{prefixData + "blobs/write", []string{"write"}},
	{prefixData + "blobs/add/action", []string{"write"}},
	{prefixData + "blobs/move/action", []string{"write"}},
	{prefixData + "write", []string{"write"}},
	{prefixData + "blobs/delete", []string{"delete"}},
	{prefixData + "blobs/deleteBlobVersion/action", []string{"delete"}},
	{prefixData + "delete", []string{"delete"}},
	{prefixData + "blobs/modifyPermissions/action", []string{"admin"}},
	{prefixData + "blobs/manageOwnership/action", []string{"admin"}},
	{prefixData + "immutableStorage/runAsSuperUser/action", []string{"admin"}},
}

const listKeysAction = "Microsoft.Storage/storageAccounts/listKeys/action"

var allActions = []string{"admin", "delete", "list", "read", "write"}

// actionsOf returns the normalised actions that permission sets give on blob data.
func actionsOf(sets []permissionSet) []string {
	var out []string
	for _, c := range dataClasses {
		if allowed(sets, c.action, true) {
			for _, a := range c.actions {
				if !slices.Contains(out, a) {
					out = append(out, a)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

type principalRef struct {
	id, kind, name string
	attrs          map[string]string
}

type accessEmitter struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
	errs []error
}

func (a *accessEmitter) principal(p principalRef) error {
	if a.seen[p.id] {
		return nil
	}
	a.seen[p.id] = true
	return a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: p.id, Path: p.name}, Kind: p.kind, Name: p.name, Attributes: cloneMap(p.attrs)}})
}

func (a *accessEmitter) grant(g connector.Grant, p principalRef) error {
	if err := a.principal(p); err != nil {
		return err
	}
	g.Principal = p.id
	return a.emit(connector.AccessFact{Grant: &g})
}

// fail records what broke off for the whole account, so that nothing of it is
// taken for gone.
func (a *accessEmitter) fail(err error) {
	a.errs = append(a.errs, fmt.Errorf("%w: %w", connector.ErrIncomplete, err))
}

// closed reports one container or path whose permissions could not be read.
// What was known about it stays, and the rest of the account is read as usual.
func (a *accessEmitter) closed(object, why string) error {
	return a.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: why}})
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+4)
	for k, v := range m {
		out[k] = v
	}
	return out
}

var holders = map[string]string{"members": connector.MembersUnknown, "outside": "true"}

var (
	// Whoever holds a key or a token is a set of people that Azure cannot name,
	// and they need not belong to the organisation.
	anonymous = principalRef{id: "azure:anonymous", kind: "anonymous", name: "Anyone, including unauthenticated callers", attrs: map[string]string{"outside": "true"}}
	sharedKey = principalRef{id: "azure:shared-key", kind: "group", name: "Anyone who holds an account key", attrs: holders}
	sasHolder = principalRef{id: "azure:sas", kind: "group", name: "Anyone who holds a SAS token for the account", attrs: holders}
)

func oidRef(id, ptype string) principalRef {
	kind := "user"
	switch strings.ToLower(ptype) {
	case "group", "foreigngroup":
		kind = "group"
	case "serviceprincipal", "device":
		kind = "service"
	case "":
		kind = "external"
	}
	attrs := map[string]string{"object_id": strings.ToLower(id), "principal_type": ptype}
	if kind == "group" {
		attrs["members"] = connector.MembersUnknown // Microsoft Graph is not read
	}
	if strings.EqualFold(ptype, "ForeignGroup") {
		attrs["outside"] = "true" // a group of another tenant
	}
	return principalRef{id: "azure:principal:" + strings.ToLower(id), kind: kind, name: id, attrs: attrs}
}

// ReadAccess reports who can reach the data and why: public access of
// containers, stored access policies, the account key and SAS tokens, role and
// deny assignments (with a configured subscription) and Data Lake ACLs. Wording
// stays the provider's in Native. Whatever could not be read is returned as an
// error after the facts, never as silence.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	cs, err := s.containers(ctx, scope)
	if err != nil {
		return err
	}
	info, infoErr := s.account(ctx)
	prot := s.accountProtection(ctx, info, infoErr)
	a := &accessEmitter{s: s, emit: emit, seen: map[string]bool{}}
	var usable []containerInfo
	for _, c := range cs {
		if c.state != connector.StatePresent || c.err != nil {
			if c.err != nil && !errors.Is(c.err, connector.ErrNotFound) {
				if err := a.closed(s.containerID(c.name), "the container could not be read"); err != nil {
					return err
				}
			}
			continue
		}
		usable = append(usable, c)
		if err := a.container(ctx, c, prot); err != nil {
			return err
		}
	}
	if s.managed() {
		if err := a.assignments(ctx, usable); err != nil {
			return err
		}
	}
	if info.HNS && s.set.dfs != nil {
		for _, c := range usable {
			if err := a.acls(ctx, c, scope); err != nil {
				return err
			}
		}
	} else if info.HNS {
		a.fail(errors.New("file and folder ACLs were not read: set dfs_endpoint for this account"))
	}
	return errors.Join(a.errs...)
}

// publicAllowed words the account setting that can switch off anonymous access.
func publicCondition(prot map[string]string) (skip bool, cond string) {
	switch prot["allow_blob_public_access"] {
	case "false":
		return true, ""
	case "true":
		return false, ""
	default:
		return false, "unknown: whether the account forbids public access was not read"
	}
}

func sharedKeyCondition(prot map[string]string) (skip bool, cond string) {
	switch prot["allow_shared_key_access"] {
	case "false":
		return true, ""
	case "true":
		return false, ""
	default:
		return false, "unknown: whether the account allows shared key authorisation was not read"
	}
}

func (a *accessEmitter) container(ctx context.Context, c containerInfo, prot map[string]string) error {
	s := a.s
	cid := s.containerID(c.name)
	base := map[string]string{"container": c.name, "network_default_action": prot["network_default_action"], "public_network_access": prot["public_network_access"]}
	// Public access.
	level := c.prot["public_access"]
	switch level {
	case "container", "blob":
		skip, cond := publicCondition(prot)
		if !skip {
			actions := []string{"read"}
			if level == "container" {
				actions = []string{"list", "read"}
			}
			attrs := cloneMap(base)
			attrs["source"], attrs["resource_scope"], attrs["public_access_level"] = "public_access", "container", level
			if err := a.grant(connector.Grant{Resource: cid, Actions: actions, Native: "public access level " + level, Effect: "allow", Condition: cond, Attributes: attrs}, anonymous); err != nil {
				return err
			}
		}
	}
	// The account key and SAS tokens bypass roles, deny assignments and ACLs.
	if skip, cond := sharedKeyCondition(prot); !skip {
		attrs := cloneMap(base)
		attrs["source"], attrs["resource_scope"], attrs["bypasses"] = "shared_key", "container", "role assignments, deny assignments and ACLs"
		if err := a.grant(connector.Grant{Resource: cid, Actions: allActions, Native: "account key (shared key authorisation)", Effect: "allow", Condition: cond, Attributes: attrs}, sharedKey); err != nil {
			return err
		}
	}
	{
		attrs := cloneMap(base)
		attrs["source"], attrs["resource_scope"], attrs["bypasses"] = "sas", "container", "role assignments, deny assignments and ACLs"
		cond := "depends on which SAS tokens were issued, their permissions and expiry; they cannot be listed"
		if err := a.grant(connector.Grant{Resource: cid, Actions: allActions, Native: "shared access signature", Effect: "allow", Condition: cond, Attributes: attrs}, sasHolder); err != nil {
			return err
		}
	}
	// Stored access policies.
	var ids signedIdentifiers
	if err := s.getXML(ctx, "GetContainerACL", call{method: http.MethodGet, base: s.set.blob, path: blobPath(c.name, ""), query: url.Values{"restype": {"container"}, "comp": {"acl"}}}, &ids); err != nil {
		return a.closed(cid, "the stored access policies of the container could not be read")
	}
	for _, it := range ids.Items {
		var actions []string
		for _, r := range it.Permission {
			switch r {
			case 'r':
				actions = append(actions, "read")
			case 'l':
				actions = append(actions, "list")
			case 'w', 'a', 'c':
				actions = append(actions, "write")
			case 'd', 'x', 'y':
				actions = append(actions, "delete")
			}
		}
		slices.Sort(actions)
		actions = slices.Compact(actions)
		if len(actions) == 0 {
			continue
		}
		p := principalRef{id: "azure:sas-policy:" + c.name + ":" + it.ID, kind: "group", name: "Anyone who holds a SAS token bound to stored access policy " + it.ID,
			attrs: map[string]string{"policy": it.ID, "container": c.name, "members": connector.MembersUnknown, "outside": "true"}}
		attrs := cloneMap(base)
		attrs["source"], attrs["resource_scope"], attrs["policy_id"], attrs["permission"] = "stored_access_policy", "container", it.ID, it.Permission
		g := connector.Grant{Resource: cid, Actions: actions, Native: "stored access policy " + it.ID + " (" + it.Permission + ")", Effect: "allow",
			Condition: "usable only with a SAS that names this policy and is signed with the account key", Attributes: attrs,
			ChangeRef: "storedaccesspolicy:" + c.name + "/" + it.ID}
		if t := parseTime(it.Expiry); !t.IsZero() {
			g.ExpiresAt = t
		}
		if err := a.grant(g, p); err != nil {
			return err
		}
	}
	return nil
}

// assignments reads role assignments and deny assignments at the account and
// above (and below, at container scope) and turns them into grants on the
// containers they reach.
func (a *accessEmitter) assignments(ctx context.Context, cs []containerInfo) error {
	s := a.s
	base := s.accountScope()
	roles := map[string][]permissionSet{}
	roleName := map[string]string{}
	role := func(id string) ([]permissionSet, string, error) {
		if p, ok := roles[id]; ok {
			return p, roleName[id], nil
		}
		if !strings.HasPrefix(id, "/") || strings.Contains(id, "..") || strings.ContainsAny(id, "?#") {
			return nil, "", errors.New("unexpected role definition id")
		}
		var def struct {
			Properties struct {
				RoleName    string          `json:"roleName"`
				Permissions []permissionSet `json:"permissions"`
			} `json:"properties"`
		}
		if err := s.armGet(ctx, "GetRoleDefinition", escapePath(id), apiAuthz, &def); err != nil {
			return nil, "", err
		}
		roles[id], roleName[id] = def.Properties.Permissions, def.Properties.RoleName
		return def.Properties.Permissions, def.Properties.RoleName, nil
	}
	type assignment struct {
		ID         string `json:"id"`
		Properties struct {
			RoleDefinitionID string `json:"roleDefinitionId"`
			PrincipalID      string `json:"principalId"`
			PrincipalType    string `json:"principalType"`
			Scope            string `json:"scope"`
			Condition        string `json:"condition"`
		} `json:"properties"`
	}
	var list []assignment
	seen := map[string]bool{}
	for _, filter := range []url.Values{{"$filter": {"atScope()"}}, nil} {
		next := call{method: http.MethodGet, base: s.set.mgmt, path: base + "/providers/Microsoft.Authorization/roleAssignments", aud: audManagement,
			query: url.Values{"api-version": {apiAuthz}}}
		for k, v := range filter {
			next.query[k] = v
		}
		for pages := 0; next.path != "" && pages < 100; pages++ {
			var out struct {
				Value    []assignment `json:"value"`
				NextLink string       `json:"nextLink"`
			}
			if err := s.getJSON(ctx, "ListRoleAssignments", next, &out); err != nil {
				a.fail(fmt.Errorf("role assignments: %w", err))
				break
			}
			for _, x := range out.Value {
				if !seen[x.ID] {
					seen[x.ID] = true
					list = append(list, x)
				}
			}
			var err error
			if next, err = s.nextLink(next, out.NextLink); err != nil {
				a.fail(err)
				break
			}
		}
	}
	prot := s.accountProtection(ctx, accountInfo{}, nil)
	skipKeys, keysCond := sharedKeyCondition(prot)
	for _, x := range list {
		p := x.Properties
		if p.PrincipalID == "" || p.RoleDefinitionID == "" {
			continue
		}
		perms, name, err := role(p.RoleDefinitionID)
		if err != nil {
			a.fail(fmt.Errorf("role definition of assignment %s: %w", lastSegment(x.ID), err))
			continue
		}
		targets := scopeTargets(p.Scope, s.accountScope(), cs)
		if len(targets) == 0 {
			continue
		}
		who := oidRef(p.PrincipalID, p.PrincipalType)
		cond := ""
		if p.Condition != "" {
			cond = "unknown: ABAC condition not evaluated: " + clip(p.Condition, 300)
		}
		acts := actionsOf(perms)
		viaKey := allowed(perms, listKeysAction, false)
		for _, c := range targets {
			attrs := map[string]string{"source": "role_assignment", "resource_scope": "container", "role": name, "role_definition_id": p.RoleDefinitionID,
				"assignment_scope": p.Scope, "principal_type": p.PrincipalType, "container": c.name}
			if len(acts) > 0 {
				if err := a.grant(connector.Grant{Resource: s.containerID(c.name), Actions: acts, Native: "role " + name + " at " + p.Scope, Effect: "allow", Condition: cond,
					Attributes: attrs, ChangeRef: "roleassignment:" + x.ID}, who); err != nil {
					return err
				}
			}
			if viaKey && !skipKeys {
				ka := cloneMap(attrs)
				ka["source"], ka["bypasses"] = "role_assignment_listkeys", "role assignments, deny assignments and ACLs"
				kc := keysCond
				if cond != "" {
					kc = strings.TrimSpace(kc + "; " + cond)
				}
				if err := a.grant(connector.Grant{Resource: s.containerID(c.name), Actions: allActions, Native: "role " + name + " can read the account key (" + listKeysAction + ")", Effect: "allow",
					Condition: joinCond("can obtain the account key and then use it", kc), Attributes: ka, ChangeRef: "roleassignment:" + x.ID}, who); err != nil {
					return err
				}
			}
		}
	}
	return a.denyAssignments(ctx, cs)
}

func joinCond(a, b string) string {
	if b == "" {
		return a
	}
	return a + "; " + b
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func lastSegment(id string) string {
	if i := strings.LastIndexByte(id, '/'); i >= 0 {
		return id[i+1:]
	}
	return id
}

// escapePath percent-escapes each segment of a Resource Manager ID.
func escapePath(id string) string {
	segs := strings.Split(id, "/")
	for i, sg := range segs {
		segs[i] = url.PathEscape(sg)
	}
	return strings.Join(segs, "/")
}

// scopeTargets picks the containers a role assignment scope reaches: the
// account, anything above it, or one container below it.
func scopeTargets(scope, account string, cs []containerInfo) []containerInfo {
	ls, la := strings.ToLower(scope), strings.ToLower(account)
	switch {
	case ls == la || strings.HasPrefix(la, ls+"/") || ls == "/":
		return cs
	case strings.HasPrefix(ls, la+"/blobservices/default/containers/"):
		name := strings.TrimPrefix(ls, la+"/blobservices/default/containers/")
		var out []containerInfo
		for _, c := range cs {
			if strings.EqualFold(c.name, name) {
				out = append(out, c)
			}
		}
		return out
	}
	return nil
}

// nextLink follows a continuation link only on the management host.
func (s *session) nextLink(cur call, link string) (call, error) {
	if link == "" {
		cur.path = ""
		return cur, nil
	}
	u, err := url.Parse(link)
	if err != nil || !strings.EqualFold(u.Host, s.set.mgmt.Host) || u.Scheme != s.set.mgmt.Scheme {
		return cur, errors.New("the service sent a continuation link to another host")
	}
	cur.path, cur.query = u.EscapedPath(), u.Query()
	return cur, nil
}

func (a *accessEmitter) denyAssignments(ctx context.Context, cs []containerInfo) error {
	s := a.s
	type deny struct {
		ID         string `json:"id"`
		Properties struct {
			Name        string          `json:"denyAssignmentName"`
			Scope       string          `json:"scope"`
			Permissions []permissionSet `json:"permissions"`
			Principals  []struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			} `json:"principals"`
			Excluded []struct {
				ID string `json:"id"`
			} `json:"excludePrincipals"`
			System bool `json:"isSystemProtected"`
		} `json:"properties"`
	}
	next := call{method: http.MethodGet, base: s.set.mgmt, path: s.accountScope() + "/providers/Microsoft.Authorization/denyAssignments", aud: audManagement,
		query: url.Values{"api-version": {apiAuthz}, "$filter": {"atScope()"}}}
	for pages := 0; next.path != "" && pages < 100; pages++ {
		var out struct {
			Value    []deny `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := s.getJSON(ctx, "ListDenyAssignments", next, &out); err != nil {
			a.fail(fmt.Errorf("deny assignments: %w", err))
			return nil
		}
		for _, d := range out.Value {
			p := d.Properties
			acts := actionsOf(p.Permissions)
			if len(acts) == 0 {
				continue
			}
			var excluded []string
			for _, e := range p.Excluded {
				excluded = append(excluded, "azure:principal:"+strings.ToLower(e.ID))
			}
			for _, pr := range p.Principals {
				var who principalRef
				switch {
				case pr.ID == "00000000-0000-0000-0000-000000000000" || strings.EqualFold(pr.Type, "SystemDefined"):
					who = principalRef{id: "azure:everyone", kind: "everyone", name: "Every principal (system-defined)"}
					if len(excluded) > 0 {
						who = principalRef{id: "azure:everyone-except:" + strings.Join(excluded, ","), kind: "everyone", name: "Everyone except " + strings.Join(excluded, ", "),
							attrs: map[string]string{"principal_type": "not_principal", "excluded": strings.Join(excluded, "|")}}
					}
				default:
					who = oidRef(pr.ID, pr.Type)
				}
				for _, c := range scopeTargets(p.Scope, s.accountScope(), cs) {
					if err := a.grant(connector.Grant{Resource: s.containerID(c.name), Actions: acts, Native: "deny assignment " + p.Name + " at " + p.Scope, Effect: "deny",
						Attributes: map[string]string{"source": "deny_assignment", "resource_scope": "container", "system_protected": strconv.FormatBool(p.System), "container": c.name}}, who); err != nil {
						return err
					}
				}
			}
		}
		var err error
		if next, err = s.nextLink(next, out.NextLink); err != nil {
			a.fail(err)
			return nil
		}
	}
	return nil
}
