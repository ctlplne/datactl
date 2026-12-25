package s3

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"

	"github.com/ctlplne/datactl/internal/connector"
)

// grantSource describes where a set of statements came from.
type grantSource struct {
	kind       string // bucket_policy, access_point, minio_policy
	ref        string // handle used in ChangeRef
	attrs      map[string]string
	principals []principalRef // fixed principals for policies that have no Principal element
	apName     string
	apARN      string
}

type accessEmitter struct {
	s          *session
	emit       func(connector.AccessFact) error
	seen       map[string]bool
	errs       []error
	ownAccount string
}

func (a *accessEmitter) principal(p principalRef) error {
	if a.seen[p.id] {
		return nil
	}
	a.seen[p.id] = true
	attrs := map[string]string{}
	for k, v := range p.attrs {
		attrs[k] = v
	}
	if acc := attrs["account"]; acc != "" && a.ownAccount != "" {
		attrs["same_account"] = fmt.Sprint(acc == a.ownAccount)
		if acc != a.ownAccount {
			attrs["outside"] = "true"
		}
	}
	if (p.kind == "group" || p.kind == "role") && attrs["source"] != "minio_admin" {
		attrs["members"] = connector.MembersUnknown // IAM knows who uses an account or a role; a policy does not say
	}
	return a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: p.id, Path: p.name}, Kind: p.kind, Name: p.name, Attributes: attrs}})
}

// principalEnabled emits a principal whose enabled state is known.
func (a *accessEmitter) principalEnabled(p principalRef, status string) error {
	if a.seen[p.id] {
		return nil
	}
	a.seen[p.id] = true
	var en *bool
	if status == "enabled" || status == "disabled" {
		v := status == "enabled"
		en = &v
	}
	return a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: p.id, Path: p.name}, Kind: p.kind, Name: p.name, Enabled: en, Attributes: cloneMap(p.attrs)}})
}

func (a *accessEmitter) fail(format string, args ...any) {
	a.errs = append(a.errs, fmt.Errorf(format, args...))
}

// ReadAccess reports bucket policies, bucket ACLs, public access blocks and
// access point policies, and for MinIO the users, groups and policies from the
// admin API. Wording stays the provider's in Native; conditions stay as text.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	bs, err := s.buckets(ctx)
	if err != nil {
		return err
	}
	a := &accessEmitter{s: s, emit: emit, seen: map[string]bool{}}
	acct := ""
	if s.set.isAWS() {
		a.ownAccount = s.accountID(ctx)
		acct = "unknown"
		if a.ownAccount != "" {
			acct = s.accountPAB(ctx, a.ownAccount)
		}
	}
	var inScope []bucketInfo
	for _, b := range bs {
		if !scope.MayContain(b.Name) {
			continue
		}
		inScope = append(inScope, b)
		c, err := s.client(b.Region)
		if err != nil {
			a.fail("bucket %s: %w", b.Name, err)
			continue
		}
		if err := a.bucket(ctx, c, b, acct); err != nil {
			return err
		}
	}
	if s.set.adminKeyID != "" {
		if err := a.minioAdmin(ctx, inScope); err != nil {
			return err
		}
	}
	return errors.Join(a.errs...)
}

func (s *session) accountPAB(ctx context.Context, account string) string {
	r, err := s.controlClient().GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: aws.String(account)})
	if err != nil {
		switch e := classify(err); {
		case e.code == "NoSuchPublicAccessBlockConfiguration":
			return "none"
		case e.denied():
			return "unknown: access denied"
		default:
			return "unknown: " + reasonText(err)
		}
	}
	c := r.PublicAccessBlockConfiguration
	if c == nil {
		return "none"
	}
	return fmt.Sprintf("block_public_acls=%t,ignore_public_acls=%t,block_public_policy=%t,restrict_public_buckets=%t",
		aws.ToBool(c.BlockPublicAcls), aws.ToBool(c.IgnorePublicAcls), aws.ToBool(c.BlockPublicPolicy), aws.ToBool(c.RestrictPublicBuckets))
}

// unreadable classifies a read failure: unsupported settings are not an
// error, everything else is, so that missing access never looks like no access.
func (a *accessEmitter) unreadable(what string, err error) {
	e := classify(err)
	switch {
	case absentCodes[e.code], notImplemented(e):
	case e.denied():
		a.errs = append(a.errs, fmt.Errorf("%s: %w", what, connector.ErrDenied))
	default:
		a.errs = append(a.errs, fmt.Errorf("%s: %w", what, wrap("read", err)))
	}
}

func (a *accessEmitter) bucket(ctx context.Context, c *awss3.Client, b bucketInfo, accountPAB string) error {
	bkt := aws.String(b.Name)
	attrs := map[string]string{}
	pab := "unknown"
	if r, err := c.GetPublicAccessBlock(ctx, &awss3.GetPublicAccessBlockInput{Bucket: bkt}); err == nil {
		pab = pabText(r.PublicAccessBlockConfiguration)
	} else if absentCodes[classify(err).code] {
		pab = "none"
	} else if e := classify(err); e.denied() {
		pab = "unknown: access denied"
	} else if notImplemented(e) {
		pab = "unsupported by store"
	}
	attrs["bucket_public_access_block"] = pab
	if accountPAB != "" {
		attrs["account_public_access_block"] = accountPAB
	}
	if a.s.set.isAWS() {
		if r, err := c.GetBucketPolicyStatus(ctx, &awss3.GetBucketPolicyStatusInput{Bucket: bkt}); err == nil && r.PolicyStatus != nil {
			attrs["policy_status_public"] = fmt.Sprint(aws.ToBool(r.PolicyStatus.IsPublic))
		}
	}
	// Policy.
	pol, err := c.GetBucketPolicy(ctx, &awss3.GetBucketPolicyInput{Bucket: bkt})
	if err != nil {
		a.unreadable("bucket "+b.Name+" policy", err)
	} else if text := aws.ToString(pol.Policy); text != "" {
		sts, perr := parsePolicy(text)
		if perr != nil {
			a.fail("bucket %s policy: %w", b.Name, perr)
		}
		for i, st := range sts {
			if err := a.statement(grantSource{kind: "bucket_policy", ref: "bucketpolicy:" + b.Name, attrs: attrs}, b.Name, st, i); err != nil {
				return err
			}
		}
	}
	// ACL.
	acl, err := c.GetBucketAcl(ctx, &awss3.GetBucketAclInput{Bucket: bkt})
	if err != nil {
		a.unreadable("bucket "+b.Name+" acl", err)
	} else if err := a.acl(b.Name, acl, attrs); err != nil {
		return err
	}
	if a.s.set.isAWS() {
		return a.accessPoints(ctx, b)
	}
	return nil
}

var aclGroups = map[string]principalRef{
	"http://acs.amazonaws.com/groups/global/AllUsers":           anonymousRef(),
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers": {id: "s3:authenticated-users", kind: "everyone", name: "Any authenticated AWS account holder"},
	"http://acs.amazonaws.com/groups/s3/LogDelivery":            {id: "s3:log-delivery", kind: "service", name: "S3 log delivery group"},
}

// Bucket ACLs apply to the bucket and its listing, not to object content;
// object reads need object ACLs, which are not read.
var aclActions = map[types.Permission][]string{
	types.PermissionRead:        {"list"},
	types.PermissionWrite:       {"write", "delete"},
	types.PermissionReadAcp:     {"list"},
	types.PermissionWriteAcp:    {"admin"},
	types.PermissionFullControl: {"admin", "delete", "list", "write"},
}

func (a *accessEmitter) acl(bucket string, acl *awss3.GetBucketAclOutput, base map[string]string) error {
	owner := ""
	if acl.Owner != nil {
		owner = aws.ToString(acl.Owner.ID)
	}
	for _, g := range acl.Grants {
		if g.Grantee == nil {
			continue
		}
		var p principalRef
		switch g.Grantee.Type {
		case types.TypeGroup:
			var ok bool
			if p, ok = aclGroups[aws.ToString(g.Grantee.URI)]; !ok {
				p = principalRef{id: "s3:group:" + aws.ToString(g.Grantee.URI), kind: "group", name: aws.ToString(g.Grantee.URI)}
			}
		case types.TypeCanonicalUser:
			id := aws.ToString(g.Grantee.ID)
			name := aws.ToString(g.Grantee.DisplayName)
			if name == "" {
				name = id
			}
			p = principalRef{id: "s3:canonical:" + id, kind: "user", name: name, attrs: map[string]string{"canonical_id": id}}
			if owner != "" && id != owner {
				p.attrs["outside"] = "true" // the canonical ID of another account
			}
		case types.TypeAmazonCustomerByEmail:
			p = principalRef{id: "s3:email:" + aws.ToString(g.Grantee.EmailAddress), kind: "user", name: aws.ToString(g.Grantee.EmailAddress)}
		default:
			continue
		}
		actions, ok := aclActions[g.Permission]
		if !ok {
			a.fail("bucket %s acl: permission %q is not understood", bucket, g.Permission)
			continue
		}
		if err := a.principal(p); err != nil {
			return err
		}
		attrs := cloneMap(base)
		attrs["source"], attrs["resource_scope"], attrs["acl_permission"] = "bucket_acl", "bucket", string(g.Permission)
		if err := a.emit(connector.AccessFact{Grant: &connector.Grant{
			Resource: bucketID(bucket), Principal: p.id, Actions: actions, Native: "ACL " + string(g.Permission) + " on bucket",
			Effect: "allow", Attributes: attrs,
		}}); err != nil {
			return err
		}
	}
	return nil
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+4)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (a *accessEmitter) accessPoints(ctx context.Context, b bucketInfo) error {
	aps, err := a.s.accessPoints(ctx, b.Name)
	if err != nil {
		if e := classify(err); e.denied() {
			a.errs = append(a.errs, fmt.Errorf("bucket %s access points: %w", b.Name, connector.ErrDenied))
		} else if a.ownAccount != "" && !notImplemented(e) {
			a.fail("bucket %s access points: %w", b.Name, wrap("ListAccessPoints", err))
		}
		return nil
	}
	cc := a.s.controlClient()
	for _, ap := range aps {
		r, err := cc.GetAccessPointPolicy(ctx, &s3control.GetAccessPointPolicyInput{AccountId: aws.String(a.ownAccount), Name: aws.String(ap.name)})
		if err != nil {
			if e := classify(err); e.code == "NoSuchAccessPointPolicy" {
				continue
			}
			a.unreadable("access point "+ap.name+" policy", err)
			continue
		}
		sts, perr := parsePolicy(aws.ToString(r.Policy))
		if perr != nil {
			a.fail("access point %s policy: %w", ap.name, perr)
			continue
		}
		attrs := map[string]string{"access_point": ap.name, "access_point_arn": ap.arn, "network_origin": ap.network}
		for i, st := range sts {
			if err := a.statement(grantSource{kind: "access_point", ref: "accesspoint:" + ap.name, attrs: attrs, apName: ap.name, apARN: ap.arn}, b.Name, st, i); err != nil {
				return err
			}
		}
	}
	return nil
}

// statement turns one policy statement into grants on one bucket.
func (a *accessEmitter) statement(src grantSource, bucket string, st statement, idx int) error {
	effect := strings.ToLower(st.Effect)
	if effect != "allow" && effect != "deny" {
		a.fail("%s %s statement %d: effect %q is not understood", src.kind, bucket, idx, st.Effect)
		return nil
	}
	var principals []principalRef
	var notes []string
	switch {
	case src.principals != nil:
		principals = src.principals
	case len(st.NotPrincipal) > 0:
		list, err := policyPrincipals(st.NotPrincipal)
		if err != nil {
			a.fail("%s %s statement %d: %w", src.kind, bucket, idx, err)
			return nil
		}
		names := make([]string, len(list))
		for i, p := range list {
			names[i] = p.id
		}
		sort.Strings(names)
		// Everybody else, and that includes callers who did not sign in.
		principals = []principalRef{{id: "s3:not-principal:" + strings.Join(names, ","), kind: "anonymous",
			name: "Everyone except " + strings.Join(names, ", "), attrs: map[string]string{"principal_type": "not_principal", "excluded": strings.Join(names, "|")}}}
		if alone := withoutAccount(list); effect == "deny" && len(alone) > 0 {
			notes = append(notes, "NotPrincipal names "+strings.Join(alone, ", ")+" without the account, so AWS may deny them as well")
		}
	default:
		var err error
		if principals, err = policyPrincipals(st.Principal); err != nil {
			a.fail("%s %s statement %d: %w", src.kind, bucket, idx, err)
			return nil
		}
		if len(principals) == 0 {
			a.fail("%s %s statement %d: no principal", src.kind, bucket, idx)
			return nil
		}
	}
	negate := len(st.NotAction) > 0
	raw := st.Action
	if negate {
		raw = st.NotAction
	}
	actions, err := strList(raw)
	if err != nil {
		a.fail("%s %s statement %d: action: %w", src.kind, bucket, idx, err)
		return nil
	}
	var resources []string
	var notResource []string
	if len(st.NotResource) > 0 {
		if notResource, err = strList(st.NotResource); err != nil {
			a.fail("%s %s statement %d: notresource: %w", src.kind, bucket, idx, err)
			return nil
		}
		resources = []string{"arn:aws:s3:::" + bucket, "arn:aws:s3:::" + bucket + "/*"}
		notes = append(notes, "NotResource "+strings.Join(notResource, "|")+" is not subtracted; the grant may be broader than written")
	} else if resources, err = strList(st.Resource); err != nil {
		a.fail("%s %s statement %d: resource: %w", src.kind, bucket, idx, err)
		return nil
	}
	targets := targetsFor(resources, bucket)
	if src.kind == "access_point" {
		targets = apTargets(resources, src.apARN)
	}
	cond, condAttrs := conditionText(st.Condition)
	handle := st.Sid
	if handle == "" {
		handle = fmt.Sprintf("#%d", idx)
	}
	native := strings.Join(actions, ",")
	if negate {
		native = "NotAction:" + native
	}
	for _, t := range targets {
		lvl := levelBucket
		if t.scope == "objects" {
			lvl = levelObject
		}
		classes, n2 := expandActions(actions, negate, lvl)
		// ListAllMyBuckets is a service-level action and is not a bucket fact.
		if len(classes) == 0 {
			continue
		}
		for _, p := range principals {
			if err := a.principal(p); err != nil {
				return err
			}
			attrs := cloneMap(src.attrs)
			for k, v := range condAttrs {
				attrs[k] = v
			}
			attrs["source"], attrs["resource_scope"], attrs["resource_arn"] = src.kind, t.scope, t.arn
			if t.scope == "objects" {
				attrs["key_pattern"] = t.pattern
			}
			if st.Sid != "" {
				attrs["sid"] = st.Sid
			}
			if all := append(slices.Clone(notes), n2...); len(all) > 0 {
				attrs["notes"] = strings.Join(all, "; ")
			}
			if err := a.emit(connector.AccessFact{Grant: &connector.Grant{
				Resource: bucketID(bucket), Principal: p.id, Actions: classes, Native: native + " on " + t.arn, Effect: effect,
				Condition: cond, Attributes: attrs, ChangeRef: src.ref + "#" + handle,
			}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// apTargets maps access point ARNs to bucket or object scope.
func apTargets(resources []string, apARN string) []resourceTarget {
	var out []resourceTarget
	for _, r := range resources {
		switch {
		case r == apARN:
			out = append(out, resourceTarget{arn: r, scope: "bucket"})
		case strings.HasPrefix(r, apARN+"/object/"):
			out = append(out, resourceTarget{arn: r, scope: "objects", pattern: strings.TrimPrefix(r, apARN+"/object/")})
		case r == "*":
			out = append(out, resourceTarget{arn: r, scope: "bucket"}, resourceTarget{arn: r, scope: "objects", pattern: "*"})
		}
	}
	return out
}
