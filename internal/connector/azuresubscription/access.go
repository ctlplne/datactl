package azuresubscription

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

const (
	apiAuthorization = "2022-04-01"
	maxAssignments   = 100_000
	maxGrants        = 500_000
	everyoneID       = "00000000-0000-0000-0000-000000000000"
)

type permission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
	Condition      string   `json:"condition"`
}

type definition struct {
	name        string
	permissions []permission
}

type assignment struct {
	ID         string `json:"id"`
	Properties struct {
		PrincipalID   string `json:"principalId"`
		PrincipalType string `json:"principalType"`
		Role          string `json:"roleDefinitionId"`
		Scope         string `json:"scope"`
		Condition     string `json:"condition"`
	} `json:"properties"`
}

type denial struct {
	ID         string `json:"id"`
	Properties struct {
		Name        string       `json:"denyAssignmentName"`
		Permissions []permission `json:"permissions"`
		Principals  []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"principals"`
		Exclude []struct {
			ID string `json:"id"`
		} `json:"excludePrincipals"`
		Scope            string `json:"scope"`
		NotToChildScopes bool   `json:"doNotApplyToChildScopes"`
		Condition        string `json:"condition"`
	} `json:"properties"`
}

type authorizations struct {
	assignments  []assignment
	definitions  map[string]definition // by lower case role definition GUID
	denials      []denial
	deniesUnread bool
}

func lastPart(id string) string { return strings.ToLower(id[strings.LastIndexByte(id, '/')+1:]) }

// authorizations reads the role assignments, the role definitions and the deny
// assignments of a subscription.
func (s *session) authorizations(ctx context.Context, sub string) (authorizations, error) {
	out := authorizations{definitions: map[string]definition{}}
	base := "/subscriptions/" + sub + "/providers/Microsoft.Authorization/"
	seen := map[string]bool{}
	// The documentation does not say whether the list without a filter holds
	// what is inherited from above; atScope() is "at or above".
	for _, filter := range []string{"", "atScope()"} {
		q := url.Values{"api-version": {apiAuthorization}}
		if filter != "" {
			q.Set("$filter", filter)
		}
		err := s.list(ctx, "Microsoft.Authorization/roleAssignments/read", base+"roleAssignments", q, func(raw json.RawMessage) error {
			var a assignment
			if err := json.Unmarshal(raw, &a); err != nil {
				return &apiError{action: "Microsoft.Authorization/roleAssignments/read", code: "the answer could not be read", state: connector.StateUnreadable}
			}
			if seen[a.ID] {
				return nil
			}
			if seen[a.ID] = true; len(out.assignments) >= maxAssignments {
				return errors.New("azure_subscription: too many role assignments")
			}
			out.assignments = append(out.assignments, a)
			return nil
		})
		if err != nil {
			return out, err
		}
	}
	err := s.list(ctx, "Microsoft.Authorization/roleDefinitions/read", base+"roleDefinitions", url.Values{"api-version": {apiAuthorization}}, func(raw json.RawMessage) error {
		var d struct {
			ID         string `json:"id"`
			Properties struct {
				Name        string       `json:"roleName"`
				Permissions []permission `json:"permissions"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return &apiError{action: "Microsoft.Authorization/roleDefinitions/read", code: "the answer could not be read", state: connector.StateUnreadable}
		}
		out.definitions[lastPart(d.ID)] = definition{d.Properties.Name, d.Properties.Permissions}
		return nil
	})
	if err != nil {
		return out, err
	}
	err = s.list(ctx, "Microsoft.Authorization/denyAssignments/read", base+"denyAssignments", url.Values{"api-version": {apiAuthorization}}, func(raw json.RawMessage) error {
		var d denial
		if err := json.Unmarshal(raw, &d); err != nil {
			return &apiError{action: "Microsoft.Authorization/denyAssignments/read", code: "the answer could not be read", state: connector.StateUnreadable}
		}
		out.denials = append(out.denials, d)
		return nil
	})
	if err != nil {
		out.deniesUnread = true
	}
	return out, nil
}

// matchAction applies the wildcard of role definitions, which stands for any
// text; action names ignore case.
func matchAction(patterns []string, action string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return s3.Glob(strings.ToLower(p), strings.ToLower(action)) })
}

func (p permission) gives(op operation) bool {
	if op.data {
		return matchAction(p.DataActions, op.name) && !matchAction(p.NotDataActions, op.name)
	}
	return matchAction(p.Actions, op.name) && !matchAction(p.NotActions, op.name)
}

// classesOf is what a set of permissions gives on a kind of store. whole are
// the classes of which every operation is given.
func classesOf(kind string, permissions []permission) (some, whole []string) {
	total, given := map[string]int{}, map[string]int{}
	for _, op := range storeOperations[kind] {
		ok := slices.ContainsFunc(permissions, func(p permission) bool { return p.gives(op) })
		for _, c := range op.classes {
			total[c]++
			if ok {
				given[c]++
			}
		}
	}
	for c, n := range given {
		some = append(some, c)
		if n == total[c] {
			whole = append(whole, c)
		}
	}
	slices.Sort(some)
	slices.Sort(whole)
	return some, whole
}

// place says how a scope lies to a store: above all of the subscription,
// around the store, on it, or on a part of it.
type place int

const (
	elsewhere place = iota
	wholeSubscription
	onStore
	partOfStore
)

func placeOf(scope, sub string, f found) place {
	scope = strings.ToLower(strings.TrimSuffix(scope, "/"))
	id := strings.ToLower(f.id)
	switch {
	case scope == "" || scope == "/subscriptions/"+sub || strings.HasPrefix(scope, "/providers/microsoft.management/managementgroups/"):
		return wholeSubscription
	case scope == id || scope == "/subscriptions/"+sub+"/resourcegroups/"+f.group:
		return onStore
	case strings.HasPrefix(scope, id+"/"):
		return partOfStore
	}
	return elsewhere
}

type collector struct {
	emit   func(connector.AccessFact) error
	seen   map[string]bool
	grants int
	gaps   cloudstore.Gaps
}

var errGrantLimit = errors.New("azure_subscription: too many permission facts")

func (c *collector) principal(id, kind string, attrs map[string]string) (string, error) {
	key := "azure:principal:" + strings.ToLower(id)
	if id == everyoneID {
		key = "azure:everyone"
	}
	if c.seen[key] {
		return key, nil
	}
	c.seen[key] = true
	name, k := id, "service"
	switch {
	case id == everyoneID:
		name, k = "Everyone", "everyone"
	case kind == "User":
		k = "user"
	case strings.Contains(kind, "Group"):
		k = "group"
		attrs["members"] = connector.MembersUnknown
		if kind == "ForeignGroup" {
			attrs["outside"] = "true"
		}
	}
	if kind != "" {
		attrs["principal_type"] = kind
	}
	return key, c.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: key, Path: name}, Kind: k, Name: name, Attributes: attrs}})
}

func (c *collector) grant(g connector.Grant) error {
	if c.grants++; c.grants > maxGrants {
		return errGrantLimit
	}
	return c.emit(connector.AccessFact{Grant: &g})
}

const partly = "denies only some of these actions"

func joined(notes ...string) string {
	notes = slices.DeleteFunc(notes, func(n string) bool { return n == "" })
	slices.Sort(notes)
	return strings.Join(slices.Compact(notes), "; ")
}

// spread turns one assignment or denial into grants: one on the subscription
// for the kinds of store that it covers there, or one on each store that its
// scope holds.
func (c *collector) spread(sub, scope, principal, native, ref, effect, condition string, permissions []permission, attrs map[string]string, stores []found) error {
	with := func(extra map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range attrs {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	emit := func(resource string, classes []string, cond string, extra map[string]string) error {
		if len(classes) == 0 {
			return nil
		}
		return c.grant(connector.Grant{Resource: resource, Principal: principal, Actions: classes, Native: native, Effect: effect, Condition: cond,
			ChangeRef: ref, Attributes: with(extra)})
	}
	// both gives an allow its classes, and a denial what it takes away whole
	// and what only in part. Kinds of store that share a grant agree in both.
	both := func(resource, kind string, extra map[string]string, notes ...string) error {
		some, whole := classesOf(kind, permissions)
		if effect != "deny" {
			return emit(resource, some, joined(append(notes, condition)...), extra)
		}
		if err := emit(resource, whole, joined(append(notes, condition)...), extra); err != nil {
			return err
		}
		rest := slices.DeleteFunc(some, func(x string) bool { return slices.Contains(whole, x) })
		return emit(resource, rest, joined(append(notes, condition, partly)...), extra)
	}
	groups := map[string][]string{} // classes to kinds, for the subscription
	for _, f := range stores {
		if f.account != sub {
			continue
		}
		switch placeOf(scope, sub, f) {
		case wholeSubscription:
		case onStore:
			if err := both(f.id, f.kind, nil); err != nil {
				return err
			}
		case partOfStore:
			if err := both(f.id, f.kind, nil, "only for the part "+scope); err != nil {
				return err
			}
		}
	}
	// A scope above the subscription covers every kind of store, not only the
	// kinds that were just listed: a list that was refused must not take the
	// permission away from what was seen there before.
	var kinds []string
	if placeOf(scope, sub, found{}) == wholeSubscription {
		for k := range storeOperations {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		some, whole := classesOf(k, permissions)
		// One grant per set of classes: two grants that differ only in their
		// kinds of store are one fact to the inventory, and one would be lost.
		key := strings.Join(some, " ")
		if effect == "deny" {
			key += "|" + strings.Join(whole, " ")
		}
		groups[key] = append(groups[key], k)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if some, _ := classesOf(groups[key][0], permissions); len(some) == 0 {
			continue
		}
		if err := both(accountNode(sub), groups[key][0], map[string]string{"store_types": strings.Join(groups[key], " ")}); err != nil {
			return err
		}
	}
	return nil
}

// ReadAccess implements connector.AccessReader.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	s.mu.Lock()
	complete := s.complete
	s.mu.Unlock()
	if !complete {
		if err := s.Discover(ctx, scope, "", func(connector.Object) error { return nil }, func(string) error { return nil }); err != nil {
			return err
		}
	}
	subs, err := s.subscriptions(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	stores := slices.Clone(s.found)
	c := &collector{emit: emit, seen: map[string]bool{}, gaps: s.unlisted.Clone()}
	s.mu.Unlock()
	slices.SortFunc(stores, func(a, b found) int { return strings.Compare(a.id, b.id) })
	for _, sub := range subs {
		if !scope.MayContain(sub.id) {
			continue
		}
		if err = s.collect(ctx, c, sub.id, stores); err != nil {
			break
		}
	}
	if errors.Is(err, errGrantLimit) {
		// The read broke off: nothing may end.
		return fmt.Errorf("%w: there are too many permission facts", connector.ErrIncomplete)
	}
	if err != nil {
		return err
	}
	return c.gaps.Emit(emit)
}

func (s *session) collect(ctx context.Context, c *collector, sub string, stores []found) error {
	a, err := s.authorizations(ctx, sub)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		c.gaps.Object(accountNode(sub), "its role assignments or role definitions were not read ("+reason(err)+")")
		return nil
	}
	if a.deniesUnread {
		c.gaps.Object(accountNode(sub), "its deny assignments were not read")
	}
	for _, x := range a.assignments {
		p := x.Properties
		d, ok := a.definitions[lastPart(p.Role)]
		if !ok {
			c.gaps.Object(accountNode(sub), "a role definition was not returned")
			continue
		}
		if !guid.MatchString(p.PrincipalID) {
			continue
		}
		principal, err := c.principal(p.PrincipalID, p.PrincipalType, map[string]string{})
		if err != nil {
			return err
		}
		if err := c.spread(sub, p.Scope, principal, d.name+" at "+p.Scope, x.ID, "allow", p.Condition, d.permissions, map[string]string{"source": "role_assignment", "role": d.name}, stores); err != nil {
			return err
		}
	}
	for _, x := range a.denials {
		p := x.Properties
		var excluded []string
		for _, e := range p.Exclude {
			excluded = append(excluded, "azure:principal:"+strings.ToLower(e.ID))
		}
		for _, who := range p.Principals {
			if !guid.MatchString(who.ID) {
				continue
			}
			attrs := map[string]string{}
			principal, err := c.principal(who.ID, who.Type, attrs)
			if err != nil {
				return err
			}
			g := map[string]string{"source": "deny_assignment"}
			if len(excluded) > 0 {
				g["excluded_from_grant"] = strings.Join(excluded, "|")
			}
			cond := p.Condition
			for _, pm := range p.Permissions {
				cond = joined(cond, pm.Condition)
			}
			if p.NotToChildScopes {
				cond = joined(cond, "not for what lies below "+p.Scope)
			}
			if err := c.spread(sub, p.Scope, principal, "deny assignment "+p.Name, x.ID, "deny", cond, p.Permissions, g, stores); err != nil {
				return err
			}
		}
	}
	// Vaults that do not use role assignments for their data.
	for _, f := range stores {
		if f.account != sub || f.kind != "key_vault" || f.rbacVault {
			continue
		}
		for _, p := range f.policies {
			if !guid.MatchString(p.ObjectID) {
				continue
			}
			principal, err := c.principal(p.ObjectID, "", map[string]string{})
			if err != nil {
				return err
			}
			var classes []string
			for _, all := range [][]string{p.Permissions.Secrets, p.Permissions.Keys, p.Permissions.Certificates} {
				for _, v := range all {
					switch strings.ToLower(v) {
					case "get", "backup":
						classes = append(classes, "read")
					case "list":
						classes = append(classes, "list")
					case "set", "create", "import", "update", "restore":
						classes = append(classes, "write")
					case "delete", "purge":
						classes = append(classes, "delete")
					case "all":
						classes = append(classes, "read", "list", "write", "delete")
					}
				}
			}
			slices.Sort(classes)
			if classes = slices.Compact(classes); len(classes) == 0 {
				continue
			}
			if err := c.grant(connector.Grant{Resource: f.id, Principal: principal, Actions: classes, Native: "key vault access policy", Effect: "allow",
				Attributes: map[string]string{"source": "vault_access_policy"}}); err != nil {
				return err
			}
		}
	}
	return nil
}
