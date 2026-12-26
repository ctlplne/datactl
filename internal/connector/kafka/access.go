package kafka

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/ctlplne/datactl/internal/connector"
)

const maxGrants = 500000

const (
	everyoneID  = "kafka:everyone"
	anonymousID = "kafka:anonymous"
	superID     = "kafka:super-users"
)

var everyAction = []string{"read", "write", "delete", "admin", "list"}

// binding is one ACL.
type binding struct {
	ResourceType kmsg.ACLResourceType        `json:"rt"`
	Name         string                      `json:"rn"`
	Pattern      kmsg.ACLResourcePatternType `json:"pt"`
	Principal    string                      `json:"p"`
	Host         string                      `json:"h"`
	Operation    kmsg.ACLOperation           `json:"o"`
	Permission   kmsg.ACLPermissionType      `json:"a"`
}

// covers tells whether the resource pattern of a binding names a topic.
func (b binding) covers(topic string) bool {
	switch b.Pattern {
	case kmsg.ACLResourcePatternTypePrefixed:
		return strings.HasPrefix(topic, b.Name)
	case kmsg.ACLResourcePatternTypeLiteral:
		return b.Name == topic || b.Name == "*"
	}
	return false
}

// onTopic and onCluster are what an operation gives. A permission to read,
// write, delete or alter implies to describe.
func onTopic(op kmsg.ACLOperation) []string {
	switch op {
	case kmsg.ACLOperationAll:
		return everyAction
	case kmsg.ACLOperationRead:
		return []string{"read", "list"}
	case kmsg.ACLOperationWrite:
		return []string{"write", "list"}
	case kmsg.ACLOperationDelete:
		return []string{"delete", "list"}
	case kmsg.ACLOperationAlter:
		return []string{"admin", "list"}
	case kmsg.ACLOperationAlterConfigs:
		return []string{"admin"}
	case kmsg.ACLOperationDescribe, kmsg.ACLOperationDescribeConfigs:
		return []string{"list"}
	}
	return nil
}

// actions of a binding. A denial takes away only what its operation is, not
// what that implies.
func actions(b binding) []string {
	a := onTopic(b.Operation)
	if b.Permission == kmsg.ACLPermissionTypeDeny && b.Operation != kmsg.ACLOperationAll && b.Operation != kmsg.ACLOperationDescribe && b.Operation != kmsg.ACLOperationDescribeConfigs && len(a) > 1 {
		return a[:1]
	}
	return a
}

// acls reads every ACL. secured is false when the brokers have no authorizer.
func (s *session) acls(ctx context.Context) (list []binding, secured bool, err error) {
	req := kmsg.NewPtrDescribeACLsRequest()
	req.ResourceType = kmsg.ACLResourceTypeAny
	req.ResourcePatternType = kmsg.ACLResourcePatternTypeAny
	req.Operation = kmsg.ACLOperationAny
	req.PermissionType = kmsg.ACLPermissionTypeAny
	resp, err := req.RequestWith(ctx, s.c)
	if err != nil {
		return nil, true, fail("describe ACLs", err)
	}
	if resp.ErrorCode == kerr.SecurityDisabled.Code {
		return nil, false, nil
	}
	if err := code(resp.ErrorCode); err != nil {
		return nil, true, fail("describe ACLs", err)
	}
	for _, r := range resp.Resources {
		for _, a := range r.ACLs {
			list = append(list, binding{r.ResourceType, r.ResourceName, r.ResourcePatternType, a.Principal, a.Host, a.Operation, a.PermissionType})
		}
	}
	slices.SortFunc(list, func(a, b binding) int { return strings.Compare(bindingRef(a), bindingRef(b)) })
	return list, true, nil
}

// brokerConfig reads settings of one broker that concern authorization. A value
// that the broker does not reveal is not in the answer.
func (s *session) brokerConfig(ctx context.Context) (map[string]string, error) {
	if len(s.brokers) == 0 {
		return nil, errors.New("kafka: no broker")
	}
	req := kmsg.NewPtrDescribeConfigsRequest()
	r := kmsg.NewDescribeConfigsRequestResource()
	r.ResourceType, r.ResourceName = kmsg.ConfigResourceTypeBroker, strconv.Itoa(int(s.brokers[0]))
	r.ConfigNames = []string{"super.users", "allow.everyone.if.no.acl.found"}
	req.Resources = append(req.Resources, r)
	resp, err := req.RequestWith(ctx, s.c)
	if err != nil {
		return nil, fail("describe the settings of a broker", err)
	}
	out := map[string]string{}
	for _, x := range resp.Resources {
		if err := code(x.ErrorCode); err != nil {
			return nil, fail("describe the settings of a broker", err)
		}
		for _, e := range x.Configs {
			if e.Value != nil {
				out[e.Name] = *e.Value
			}
		}
	}
	return out, nil
}

type collected struct {
	principals  map[string]*connector.Principal
	memberships map[[2]string]bool
	grants      []connector.Grant
	gaps        []connector.Gap
	full        bool
}

func (a *collected) principal(id, kind, name string) *connector.Principal {
	if p := a.principals[id]; p != nil {
		return p
	}
	p := &connector.Principal{Ref: connector.Ref{ID: id}, Kind: kind, Name: name, Attributes: map[string]string{}}
	a.principals[id] = p
	return p
}

func (a *collected) grant(g connector.Grant) {
	if len(a.grants) >= maxGrants {
		a.full = true
		return
	}
	a.grants = append(a.grants, g)
}

// named turns the principal of an ACL into one of the inventory.
func (a *collected) named(principal string) string {
	kind, name, ok := strings.Cut(principal, ":")
	switch {
	case ok && kind == "User" && name == "*":
		return a.principal(everyoneID, "everyone", "every client, signed in or not").Ref.ID
	case ok && kind == "User" && name == "ANONYMOUS":
		return a.principal(anonymousID, "anonymous", "clients that do not sign in").Ref.ID
	case ok && kind == "User":
		return a.principal("kafka:user:"+name, "user", name).Ref.ID
	}
	p := a.principal("kafka:principal:"+principal, "group", principal)
	p.Attributes["members"] = connector.MembersUnknown
	return p.Ref.ID
}

// ReadAccess implements connector.AccessReader.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	topics, err := s.listTopics(ctx, scope)
	if err != nil {
		return err
	}
	a := &collected{principals: map[string]*connector.Principal{}, memberships: map[[2]string]bool{}}
	// The cluster is the one object that a part that may not be read hides.
	gap := func(reason string) {
		if len(a.gaps) == 0 {
			a.gaps = append(a.gaps, connector.Gap{Object: s.clusterID(), Reason: reason})
		}
	}
	list, secured, err := s.acls(ctx)
	switch {
	case errors.Is(err, connector.ErrDenied):
		gap("the ACLs may not be read, so who can reach this is not known")
	case err != nil:
		return err
	case !secured:
		a.principal(everyoneID, "everyone", "every client, signed in or not")
		a.grant(connector.Grant{Resource: s.clusterID(), Principal: everyoneID, Actions: everyAction, Native: "no authorizer", Effect: "allow"})
		s.note("the brokers have no authorizer: whoever reaches them can read, write and delete everything")
	}
	if secured {
		if err := s.authorized(ctx, a, topics, list, errors.Is(err, connector.ErrDenied), gap); err != nil {
			return err
		}
	}
	if err := s.identities(ctx, a, gap); err != nil {
		return err
	}
	// Whoever is named is one of every client.
	if a.principals[everyoneID] != nil {
		a.principal(anonymousID, "anonymous", "clients that do not sign in")
		for id, p := range a.principals {
			if id != everyoneID && (p.Kind == "user" || p.Kind == "anonymous") {
				a.memberships[[2]string{id, everyoneID}] = true
			}
		}
	}
	if err := a.emit(emit); err != nil {
		return err
	}
	if a.full {
		return errors.Join(connector.ErrIncomplete, errors.New("kafka: more grants than one read reports"))
	}
	return nil
}

// authorized turns the ACLs and the settings of the brokers into grants.
func (s *session) authorized(ctx context.Context, a *collected, topics []topic, bindings []binding, unread bool, gap func(string)) error {
	cfg, err := s.brokerConfig(ctx)
	if err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return err
		}
		gap("the settings of the brokers may not be read, so super users are not known")
		cfg = map[string]string{}
	}
	supers := s.set.superUsers
	if v, ok := cfg["super.users"]; ok {
		supers = nil
		for _, u := range list(v, ";") {
			supers = append(supers, strings.TrimPrefix(u, "User:"))
		}
	}
	all := func(to string, native string) {
		a.grant(connector.Grant{Resource: s.clusterID(), Principal: to, Actions: everyAction, Native: native, Effect: "allow"})
	}
	if len(supers) == 0 {
		// Who they are is not revealed. Unknown is not nobody.
		p := a.principal(superID, "group", "the super users of the brokers")
		p.Attributes["members"] = connector.MembersUnknown
		all(superID, "super.users")
		s.note("the brokers do not reveal their super users; name them in the setting super_users")
	}
	for _, u := range supers {
		all(a.named("User:"+u), "super.users")
	}
	allowNoACL := s.set.allowNoACL
	if v, ok := cfg["allow.everyone.if.no.acl.found"]; ok {
		allowNoACL = v == "true"
	}
	grant := func(object string, b binding, acts []string, scoped, change bool) {
		g := connector.Grant{Resource: object, Principal: a.named(b.Principal), Actions: acts, Native: b.Operation.String(), Effect: "allow", Attributes: map[string]string{}}
		if b.Permission == kmsg.ACLPermissionTypeDeny {
			g.Effect = "deny"
		} else if change {
			g.ChangeRef = bindingRef(b)
		}
		if b.Host != "*" {
			g.Condition = "only from the host " + b.Host
		}
		if scoped {
			g.Attributes["scope"] = "this"
		}
		a.grant(g)
	}
	clusterACL := false
	for _, b := range bindings {
		if b.ResourceType != kmsg.ACLResourceTypeCluster {
			continue
		}
		clusterACL = true
		// Alter on the cluster writes ACLs, and so gives anything.
		switch b.Operation {
		case kmsg.ACLOperationAll, kmsg.ACLOperationAlter:
			grant(s.clusterID(), b, []string{"admin"}, false, true)
		case kmsg.ACLOperationAlterConfigs:
			grant(s.clusterID(), b, []string{"admin"}, true, true)
		}
	}
	// What has no ACL at all is open to everybody when the brokers say so.
	for _, t := range topics {
		found := false
		for _, b := range bindings {
			if b.ResourceType == kmsg.ACLResourceTypeTopic && b.covers(t.name) {
				found = true
				if acts := actions(b); acts != nil {
					grant(s.topicID(t.name), b, acts, true, true)
				}
			}
		}
		if !found && allowNoACL && !unread {
			a.principal(everyoneID, "everyone", "every client, signed in or not")
			a.grant(connector.Grant{Resource: s.topicID(t.name), Principal: everyoneID, Actions: everyAction, Native: "allow.everyone.if.no.acl.found", Effect: "allow", Attributes: map[string]string{"scope": "this"}})
		}
	}
	if !clusterACL && allowNoACL && !unread {
		a.principal(everyoneID, "everyone", "every client, signed in or not")
		a.grant(connector.Grant{Resource: s.clusterID(), Principal: everyoneID, Actions: []string{"admin"}, Native: "allow.everyone.if.no.acl.found", Effect: "allow"})
	}
	return nil
}

// identities adds the users that have a SCRAM credential, their quotas and the
// delegation tokens.
func (s *session) identities(ctx context.Context, a *collected, gap func(string)) error {
	users, err := kmsg.NewPtrDescribeUserSCRAMCredentialsRequest().RequestWith(ctx, s.c)
	if err == nil {
		err = code(users.ErrorCode)
	}
	switch {
	case err == nil:
		for _, u := range users.Results {
			p := a.principal("kafka:user:"+u.User, "user", u.User)
			p.Attributes["scram"] = "true"
		}
	case errors.Is(fail("describe SCRAM users", err), connector.ErrDenied):
		s.note("the SCRAM users may not be listed; a user without an ACL is not shown")
	case unsupported(err):
		s.note("the brokers do not list SCRAM users")
	default:
		return fail("describe SCRAM users", err)
	}
	quotas := kmsg.NewPtrDescribeClientQuotasRequest()
	c := kmsg.NewDescribeClientQuotasRequestComponent()
	c.EntityType, c.MatchType = "user", kmsg.QuotasMatchTypeAny
	quotas.Components = append(quotas.Components, c)
	q, err := quotas.RequestWith(ctx, s.c)
	if err == nil {
		err = code(q.ErrorCode)
	}
	switch {
	case err == nil:
		for _, e := range q.Entries {
			for _, x := range e.Entity {
				if x.Type != "user" || x.Name == nil {
					continue
				}
				if p := a.principals["kafka:user:"+*x.Name]; p != nil {
					for _, v := range e.Values {
						p.Attributes["quota_"+v.Key] = strconv.FormatFloat(v.Value, 'f', -1, 64)
					}
				}
			}
		}
	case errors.Is(fail("describe quotas", err), connector.ErrDenied) || unsupported(err):
		s.note("quotas could not be read")
	default:
		return fail("describe quotas", err)
	}
	req := kmsg.NewPtrDescribeDelegationTokenRequest()
	tokens, err := req.RequestWith(ctx, s.c)
	if err == nil {
		err = code(tokens.ErrorCode)
	}
	switch {
	case err == nil:
		a.tokens(tokens.TokenDetails, time.Now())
	case errors.Is(err, kerr.DelegationTokenAuthDisabled) || errors.Is(err, kerr.DelegationTokenRequestNotAllowed) || unsupported(err):
		// The brokers have no tokens.
	case errors.Is(fail("describe delegation tokens", err), connector.ErrDenied):
		gap("delegation tokens may not be listed, so programs that act as a user are not known")
	case ctx.Err() != nil:
		return ctx.Err()
	default:
		gap("delegation tokens could not be listed, so programs that act as a user are not known")
	}
	return nil
}

// unsupported tells that the brokers do not know a request. The client says so
// without sending it, in errors that it does not export.
func unsupported(err error) bool {
	return errors.Is(err, kerr.UnsupportedVersion) || strings.Contains(err.Error(), "broker is too old") || strings.Contains(err.Error(), "request key is unknown")
}

// tokens adds the delegation tokens. A token acts as its owner. The answer
// carries the secret of every token; it is wiped and never looked at.
func (a *collected) tokens(list []kmsg.DescribeDelegationTokenResponseTokenDetail, now time.Time) {
	for i := range list {
		t := &list[i]
		clear(t.HMAC)
		expires := time.UnixMilli(t.ExpiryTimestamp).UTC()
		if t.ExpiryTimestamp > 0 && expires.Before(now) {
			continue
		}
		p := a.principal("kafka:token:"+t.TokenID, "application", "delegation token "+t.TokenID)
		p.Attributes["expires"] = expires.Format(time.RFC3339)
		a.memberships[[2]string{p.Ref.ID, a.named(t.PrincipalType + ":" + t.PrincipalName)}] = true
	}
}

func (a *collected) emit(emit func(connector.AccessFact) error) error {
	ids := make([]string, 0, len(a.principals))
	for id := range a.principals {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := emit(connector.AccessFact{Principal: a.principals[id]}); err != nil {
			return err
		}
	}
	var pairs [][2]string
	for k := range a.memberships {
		pairs = append(pairs, k)
	}
	slices.SortFunc(pairs, func(x, y [2]string) int { return strings.Compare(x[0]+x[1], y[0]+y[1]) })
	for _, k := range pairs {
		if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: k[0], Group: k[1], Inherits: true}}); err != nil {
			return err
		}
	}
	for i := range a.grants {
		if err := emit(connector.AccessFact{Grant: &a.grants[i]}); err != nil {
			return err
		}
	}
	for i := range a.gaps {
		if err := emit(connector.AccessFact{Gap: &a.gaps[i]}); err != nil {
			return err
		}
	}
	return nil
}
