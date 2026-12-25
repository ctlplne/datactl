package awsaccount

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// maxGrants bounds the permission facts of one collection.
const maxGrants = 500_000

// maxEntities bounds the users, groups, roles and policies of one account.
const maxEntities = 50_000

type identity struct {
	arn, name, kind string // user, group or role
	statements      []s3.Statement
	groups          []string // ARNs of the groups of a user
	boundary        string
	trust           []s3.Statement
	problem         string // a policy of the identity that could not be read
	trustUnread     bool
}

// identities reads the users, groups and roles of an account with their
// policies.
func (s *session) identities(ctx context.Context, a *account) ([]identity, error) {
	c := iam.NewFromConfig(s.sdk(a.aws, "us-east-1"), func(o *iam.Options) { o.BaseEndpoint = aws.String("https://" + iamHost) })
	var users []iamtypes.UserDetail
	var groups []iamtypes.GroupDetail
	var roles []iamtypes.RoleDetail
	policies := map[string]string{} // ARN to the document of the default version
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.GetAccountAuthorizationDetails(ctx, &iam.GetAccountAuthorizationDetailsInput{Marker: token, MaxItems: aws.Int32(1000)})
		if err != nil {
			return nil, err
		}
		users, groups, roles = append(users, r.UserDetailList...), append(groups, r.GroupDetailList...), append(roles, r.RoleDetailList...)
		for _, p := range r.Policies {
			for _, v := range p.PolicyVersionList {
				if v.IsDefaultVersion {
					policies[aws.ToString(p.Arn)] = aws.ToString(v.Document)
				}
			}
		}
		if len(users)+len(groups)+len(roles)+len(policies) > maxEntities {
			return nil, errors.New("too many entities")
		}
		if !r.IsTruncated {
			return nil, nil
		}
		return r.Marker, nil
	})
	if err != nil {
		return nil, s.failed("iam:GetAccountAuthorizationDetails", err)
	}
	// Documents come URL-encoded (RFC 3986).
	read := func(id *identity, encoded string) []s3.Statement {
		text, err := url.PathUnescape(encoded)
		if err == nil {
			var st []s3.Statement
			if st, err = s3.ParseStatements(text); err == nil {
				return st
			}
		}
		id.problem = "a policy could not be read"
		return nil
	}
	attach := func(id *identity, inline []iamtypes.PolicyDetail, attached []iamtypes.AttachedPolicy) {
		for _, p := range inline {
			id.statements = append(id.statements, read(id, aws.ToString(p.PolicyDocument))...)
		}
		for _, p := range attached {
			doc, ok := policies[aws.ToString(p.PolicyArn)]
			if !ok {
				id.problem = "an attached policy was not returned"
				continue
			}
			id.statements = append(id.statements, read(id, doc)...)
		}
	}
	var out []identity
	groupARN := map[string]string{}
	for _, g := range groups {
		id := identity{arn: aws.ToString(g.Arn), name: aws.ToString(g.GroupName), kind: "group"}
		attach(&id, g.GroupPolicyList, g.AttachedManagedPolicies)
		groupARN[id.name] = id.arn
		out = append(out, id)
	}
	for _, u := range users {
		id := identity{arn: aws.ToString(u.Arn), name: aws.ToString(u.UserName), kind: "user"}
		attach(&id, u.UserPolicyList, u.AttachedManagedPolicies)
		for _, g := range u.GroupList {
			if arn := groupARN[g]; arn != "" {
				id.groups = append(id.groups, arn)
			}
		}
		if b := u.PermissionsBoundary; b != nil {
			id.boundary = aws.ToString(b.PermissionsBoundaryArn)
		}
		out = append(out, id)
	}
	for _, r := range roles {
		id := identity{arn: aws.ToString(r.Arn), name: aws.ToString(r.RoleName), kind: "role"}
		attach(&id, r.RolePolicyList, r.AttachedManagedPolicies)
		if b := r.PermissionsBoundary; b != nil {
			id.boundary = aws.ToString(b.PermissionsBoundaryArn)
		}
		// What a trust policy that cannot be read hides is who may take the
		// role, not what the role may do.
		var trust identity
		id.trust = read(&trust, aws.ToString(r.AssumeRolePolicyDocument))
		id.trustUnread = trust.problem != ""
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b identity) int { return strings.Compare(a.arn, b.arn) })
	return out, nil
}

// own turns an ID of the S3 connector into one of this source.
func own(id string) string {
	if rest, ok := strings.CutPrefix(id, "s3:"); ok {
		return "aws:" + rest
	}
	return id
}

type collector struct {
	emit   func(connector.AccessFact) error
	seen   map[string]bool
	grants int
	gaps   cloudstore.Gaps
	rules  map[string]guardrails // by account
}

func (c *collector) principal(id, kind, name string, attrs map[string]string) error {
	if c.seen[id] {
		return nil
	}
	c.seen[id] = true
	return c.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id, Path: name}, Kind: kind, Name: name, Attributes: attrs}})
}

// named emits a principal that a policy names and returns its ID.
func (c *collector) named(p s3.PolicyPrincipal, account string) (string, error) {
	attrs := map[string]string{}
	for k, v := range p.Attributes {
		attrs[k] = v
	}
	if a := attrs["account"]; a != "" && a != account {
		attrs["outside"] = "true"
	}
	if (p.Kind == "group" || p.Kind == "role") && p.Attributes["principal_type"] != "iam_role" {
		attrs["members"] = connector.MembersUnknown
	}
	return own(p.ID), c.principal(own(p.ID), p.Kind, p.Name, attrs)
}

var errGrantLimit = errors.New("aws_account: too many permission facts")

func (c *collector) grant(g connector.Grant) error {
	if c.grants++; c.grants > maxGrants {
		return errGrantLimit
	}
	return c.emit(connector.AccessFact{Grant: &g})
}

func condition(notes []string) string {
	slices.Sort(notes)
	return strings.Join(slices.Compact(notes), "; ")
}

// policyOf turns the statements of one identity into grants: on the account
// node for statements about every resource, else on each store they name.
func (c *collector) policyOf(id identity, account string, stores []found) error {
	principal := "aws:arn:" + id.arn
	var boundary []string
	if note := c.rules[account].identity; note != "" {
		boundary = append(boundary, note)
	}
	if id.boundary != "" {
		boundary = append(boundary, "the permission boundary "+id.boundary+" may not allow this")
	}
	for i, st := range id.statements {
		effect := lower(st.Effect)
		limits := func(notes []string) string {
			if effect == "allow" {
				notes = append(notes, boundary...)
			}
			return condition(notes)
		}
		native := strings.Join(st.Actions, ",")
		if len(st.NotActions) > 0 {
			native = "NotAction:" + strings.Join(st.NotActions, ",")
		}
		handle := st.Sid
		if handle == "" {
			handle = fmt.Sprintf("#%d", i)
		}
		ref := "iam:" + id.arn + "#" + handle
		everywhere := appliesEverywhere(st)
		// Stores of the own account under one grant on the account, grouped by
		// what the statement gives on their kind.
		byClasses := map[string][]string{}
		if everywhere {
			// Every kind of store, not only the kinds that were just listed: a
			// list that was refused must not take the permission away from
			// what was seen there before.
			any := st
			any.Resources = []string{"*"}
			for _, kind := range storeKinds() {
				for _, r := range evaluate(any, account, found{id: "arn:aws:x:x:" + account + ":x", kind: kind, account: account, region: "x"}) {
					k := strings.Join(r.classes, " ") + "|" + limits(r.notes)
					byClasses[k] = append(byClasses[k], kind)
				}
			}
		}
		for _, f := range stores {
			own := f.account == account
			if everywhere && own {
				continue
			}
			// Everything in another account needs a permission there. Without
			// an exact name, an allow is not assumed; a denial holds.
			if everywhere && !own && effect == "allow" {
				continue
			}
			for _, r := range evaluate(st, account, f) {
				if err := c.grant(connector.Grant{Resource: f.id, Principal: principal, Actions: r.classes, Native: native, Effect: effect, Condition: limits(r.notes),
					ChangeRef: ref, Attributes: map[string]string{"source": "identity_policy"}}); err != nil {
					return err
				}
			}
		}
		keys := make([]string, 0, len(byClasses))
		for k := range byClasses {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			classes, cond, _ := strings.Cut(k, "|")
			slices.Sort(byClasses[k])
			if err := c.grant(connector.Grant{Resource: accountNode(account), Principal: principal, Actions: strings.Fields(classes), Native: native, Effect: effect,
				Condition: cond, ChangeRef: ref, Attributes: map[string]string{"source": "identity_policy", "store_types": strings.Join(byClasses[k], " ")}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// trusts records who may take a role. A Deny keeps the memberships of the
// policy open. What cannot be read at all is a gap of the role.
func (c *collector) trusts(id identity, account string) error {
	role := "aws:arn:" + id.arn
	if id.trustUnread {
		c.gaps.Group(role, "the trust policy could not be read")
	}
	denies := slices.ContainsFunc(id.trust, func(st s3.Statement) bool { return st.Effect != "Allow" })
	for _, st := range id.trust {
		if st.Effect != "Allow" || len(st.NotPrincipal) > 0 {
			continue
		}
		ps, err := s3.PolicyPrincipals(st.Principal)
		if err != nil {
			c.gaps.Group(role, "a principal of the trust policy is not understood")
			continue
		}
		notes := []string{st.Condition}
		if denies {
			notes = append(notes, "a Deny statement of the trust policy may take this away")
		}
		for _, p := range ps {
			member, err := c.named(p, account)
			if err != nil {
				return err
			}
			notes := slices.DeleteFunc(slices.Clone(notes), func(n string) bool { return n == "" })
			if err := c.emit(connector.AccessFact{Membership: &connector.Membership{Member: member, Group: role, Inherits: false, Condition: condition(notes)}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// resourceGrants turns the resource policy of a store into grants.
func (c *collector) resourceGrants(f found, text string) error {
	statements, err := s3.ParseStatements(text)
	if err != nil {
		c.gaps.Object(f.id, "its resource policy could not be parsed")
		return nil //nolint:nilerr // the gap says it
	}
	for i, st := range statements {
		if len(st.Resources) > 0 && !slices.ContainsFunc(st.Resources, func(r string) bool {
			some, _ := prefixMatch(r, f.id)
			return some
		}) {
			continue
		}
		// The policy is on the store, so it is about this store whatever its
		// Resource says.
		any := st
		any.Resources, any.NotResources = []string{"*"}, nil
		results := evaluate(any, f.account, f)
		if len(results) == 0 {
			continue
		}
		var ps []s3.PolicyPrincipal
		var notes []string
		if len(st.NotPrincipal) > 0 {
			ps = []s3.PolicyPrincipal{{ID: "s3:anonymous", Kind: "anonymous", Name: "Anyone, including unauthenticated callers"}}
			notes = append(notes, "except the principals that NotPrincipal names")
		} else if ps, err = s3.PolicyPrincipals(st.Principal); err != nil || len(ps) == 0 {
			c.gaps.Object(f.id, "a principal of its resource policy is not understood")
			continue
		}
		handle := st.Sid
		if handle == "" {
			handle = fmt.Sprintf("#%d", i)
		}
		for _, r := range results {
			for _, p := range ps {
				principal, err := c.named(p, f.account)
				if err != nil {
					return err
				}
				own := append(slices.Clone(r.notes), notes...)
				if note := c.rules[f.account].resource; note != "" && st.Effect == "Allow" {
					own = append(own, note)
				}
				if a := p.Attributes["account"]; a != "" && a != f.account && st.Effect == "Allow" {
					own = append(own, "the identity policy in account "+a+" has to allow this too")
				}
				if err := c.grant(connector.Grant{Resource: f.id, Principal: principal, Actions: r.classes, Native: strings.Join(append(slices.Clone(st.Actions), st.NotActions...), ","),
					Effect: lower(st.Effect), Condition: condition(slices.Clone(own)), ChangeRef: "resourcepolicy:" + f.id + "#" + handle,
					Attributes: map[string]string{"source": "resource_policy"}}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *session) bucketAccess(ctx context.Context, c *collector, a *account, f found) error {
	err := a.aws.BucketAccess(ctx, a.id, f.region, f.name, func(x connector.AccessFact) error {
		switch {
		case x.Principal != nil:
			p := *x.Principal
			p.Ref.ID = own(p.Ref.ID)
			if c.seen[p.Ref.ID] {
				return nil
			}
			c.seen[p.Ref.ID] = true
			return c.emit(connector.AccessFact{Principal: &p})
		case x.Grant != nil:
			g := *x.Grant
			g.Principal = own(g.Principal)
			if g.Resource != s3.BucketResource(f.name) {
				return nil
			}
			g.Resource = f.id
			return c.grant(g)
		}
		return nil
	})
	if errors.Is(err, errGrantLimit) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err != nil {
		c.gaps.Object(f.id, "some of its access settings could not be read")
	}
	return nil
}

// ReadAccess implements connector.AccessReader: the identities of each account,
// what their policies give on the stores that were found, and what the policies
// on the stores give.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	s.mu.Lock()
	complete := s.complete
	s.mu.Unlock()
	if !complete {
		if err := s.Discover(ctx, scope, "", func(connector.Object) error { return nil }, func(string) error { return nil }); err != nil {
			return err
		}
	}
	accounts, err := s.accountList(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	stores := slices.Clone(s.found)
	c := &collector{emit: emit, seen: map[string]bool{}, gaps: s.unlisted.Clone()}
	s.mu.Unlock()
	slices.SortFunc(stores, func(a, b found) int { return strings.Compare(a.id, b.id) })
	err = s.collectAccess(ctx, c, scope, accounts, stores)
	if errors.Is(err, errGrantLimit) {
		// The read broke off: nothing may end.
		return fmt.Errorf("%w: there are more than %d permission facts", connector.ErrIncomplete, maxGrants)
	}
	if err != nil {
		return err
	}
	return c.gaps.Emit(emit)
}

func (s *session) collectAccess(ctx context.Context, c *collector, scope connector.Scope, accounts []*account, stores []found) error {
	if s.set.org {
		// The control policies of all accounts come first: a resource policy
		// of one account can name the resources of another.
		c.rules = map[string]guardrails{}
		targets := map[string][2][]string{}
		for _, a := range accounts {
			if !scope.MayContain(a.id) {
				continue
			}
			g, err := s.guardrails(ctx, a.id, targets)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
				g = guardrails{identity: unlistedRules, resource: unlistedRules}
			}
			c.rules[a.id] = g
		}
	}
	for _, a := range accounts {
		if !scope.MayContain(a.id) || a.state != "" && a.state != "ACTIVE" {
			continue
		}
		ids, err := s.identities(ctx, a)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			c.gaps.Object(accountNode(a.id), "its users and roles were not read ("+reason(err)+")")
		}
		// All principals come first, so that memberships and grants find them.
		for _, id := range ids {
			kind := id.kind
			attrs := map[string]string{"arn": id.arn, "account": a.id, "principal_type": "iam_" + id.kind}
			if id.boundary != "" {
				attrs["permission_boundary"] = id.boundary
			}
			// Who is meant by everybody except some is not known.
			if slices.ContainsFunc(id.trust, func(st s3.Statement) bool { return st.Effect == "Allow" && len(st.NotPrincipal) > 0 }) {
				attrs["members"] = connector.MembersUnknown
			}
			if err := c.principal("aws:arn:"+id.arn, kind, id.name, attrs); err != nil {
				return err
			}
			if id.problem != "" {
				c.gaps.Object(accountNode(a.id), id.problem+" of the "+id.kind+" "+id.name)
			}
		}
		for _, id := range ids {
			for _, g := range id.groups {
				if err := c.emit(connector.AccessFact{Membership: &connector.Membership{Member: "aws:arn:" + id.arn, Group: "aws:arn:" + g, Inherits: true}}); err != nil {
					return err
				}
			}
			if err := c.trusts(id, a.id); err != nil {
				return err
			}
			if err := c.policyOf(id, a.id, stores); err != nil {
				return err
			}
		}
		for _, f := range stores {
			if f.account != a.id {
				continue
			}
			if f.kind == "s3_bucket" {
				if err := s.bucketAccess(ctx, c, a, f); err != nil {
					return err
				}
				continue
			}
			if f.denied {
				c.gaps.Object(f.id, "its resource policy could not be read")
			}
			if err := c.dataAccess(f); err != nil {
				return err
			}
			for _, p := range f.policies {
				if err := c.resourceGrants(f, p); err != nil {
					return err
				}
			}
			if err := c.sharing(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// sharing records a snapshot or image that others were given, and a file
// system that its default policy opens inside its network.
func (c *collector) sharing(f found) error {
	give := func(id, kind, name string, attrs map[string]string, classes []string, native, cond string) error {
		if err := c.principal(id, kind, name, attrs); err != nil {
			return err
		}
		return c.grant(connector.Grant{Resource: f.id, Principal: id, Actions: classes, Native: native, Effect: "allow", Condition: cond,
			Attributes: map[string]string{"source": "sharing"}})
	}
	if f.public && strings.HasSuffix(f.kind, "snapshot") || f.public && f.kind == "ami" {
		if err := give("aws:anonymous", "anonymous", "Anyone, including unauthenticated callers", nil, []string{"read"}, "public snapshot or image", "needs an AWS account"); err != nil {
			return err
		}
	}
	for _, a := range f.sharedWith {
		if !strings.HasSuffix(f.kind, "snapshot") && f.kind != "ami" {
			break
		}
		// An account, or the ARN of an organisation or a part of it.
		id, name := "aws:account:"+a, "AWS account "+a
		if !isAccountID(a) {
			id, name = "aws:arn:"+a, a
		}
		if err := give(id, "group", name, map[string]string{"outside": "true", "members": connector.MembersUnknown},
			[]string{"read"}, "snapshot or image shared with it", ""); err != nil {
			return err
		}
	}
	if f.openInNetwork {
		return give("aws:anonymous", "anonymous", "Anyone, including unauthenticated callers", nil, []string{"read", "write"},
			"default file system policy", "only clients that reach a mount target in the virtual network")
	}
	return nil
}

// dataAccess records the data access policies of a serverless collection. The
// identity also needs aoss:APIAccessAll, which is named on every grant.
func (c *collector) dataAccess(f found) error {
	for _, g := range f.data {
		var classes []string
		for _, p := range g.permissions {
			switch {
			case p == "aoss:*":
				classes = append(classes, "read", "write", "delete", "admin", "list")
			case p == "aoss:ReadDocument":
				classes = append(classes, "read")
			case p == "aoss:WriteDocument":
				classes = append(classes, "write")
			case strings.HasPrefix(p, "aoss:Delete"):
				classes = append(classes, "delete")
			case strings.HasPrefix(p, "aoss:Describe"):
				classes = append(classes, "list")
			default:
				classes = append(classes, "admin")
			}
		}
		slices.Sort(classes)
		if classes = slices.Compact(classes); len(classes) == 0 {
			continue
		}
		for _, arn := range g.principals {
			id, kind := "aws:arn:"+arn, "user"
			attrs := map[string]string{"arn": arn}
			switch {
			case strings.Contains(arn, ":role/"):
				kind = "role"
			case strings.HasPrefix(arn, "saml/"):
				// SAML users and groups are written "saml/account/provider/…".
				id, kind = "aws:"+arn, "external"
			}
			if a := arnAccount(arn); a != "" {
				attrs["account"] = a
				if a != f.account {
					attrs["outside"] = "true"
				}
			}
			if err := c.principal(id, kind, arn, attrs); err != nil {
				return err
			}
			cond := "the identity also needs the IAM permission aoss:APIAccessAll"
			if !strings.Contains(g.scope, "collection/") {
				cond += "; only for the indices " + g.scope
			}
			if err := c.grant(connector.Grant{Resource: f.id, Principal: id, Actions: classes, Native: strings.Join(g.permissions, ","), Effect: "allow",
				Condition: cond, Attributes: map[string]string{"source": "data_access_policy"}}); err != nil {
				return err
			}
		}
	}
	return nil
}
