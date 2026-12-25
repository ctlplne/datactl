package s3

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/ctlplne/datactl/internal/connector"
)

// This file is what the AWS account connector shares with this one: the same
// ways to sign in, the same HTTP limits and the same reading of policies.

// SignIn names one of the credential modes of this package and what it needs.
// The secrets are asked for through connector.Config.
type SignIn struct {
	Mode         string
	Region       string   // the home region: token service and global calls
	Regions      []string // further regions that bucket reads may use
	AccessKeyID  string
	RoleARN      string
	ExternalID   string
	SessionName  string
	TokenFile    string
	ContainerURL *url.URL
}

// AWS is an open sign-in at AWS. The SDK default chain is never used.
type AWS struct{ s *session }

// OpenAWS signs in. wrap, when not nil, replaces the transport below the
// request limits; tests use it to lead the AWS host names to a stand-in.
func OpenAWS(ctx context.Context, cfg connector.Config, in SignIn, wrap func(http.RoundTripper) http.RoundTripper) (*AWS, error) {
	set := &settings{flavor: "aws", region: in.Region, regions: in.Regions, addressing: "virtual", mode: in.Mode,
		accessKeyID: in.AccessKeyID, roleARN: in.RoleARN, externalID: in.ExternalID, sessionName: in.SessionName,
		tokenFile: in.TokenFile, containerURL: in.ContainerURL}
	s, err := newSession(ctx, cfg, set)
	if err != nil {
		return nil, err
	}
	if wrap != nil {
		s.ins.base = wrap(s.ins.base)
	}
	return &AWS{s: s}, nil
}

// Config is the SDK configuration with the credentials of this sign-in.
func (a *AWS) Config() aws.Config { return a.s.awsc.Copy() }

// Assume returns a sign-in that takes a role with the credentials of this one.
// It shares the request limits.
func (a *AWS) Assume(roleARN, externalID, sessionName string) *AWS {
	c := sts.NewFromConfig(a.s.awsc)
	p := stscreds.NewAssumeRoleProvider(c, roleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = sessionName
		if externalID != "" {
			o.ExternalID = aws.String(externalID)
		}
		o.Duration = time.Hour
	})
	n := &session{cfg: a.s.cfg, set: a.s.set, ins: a.s.ins, hc: a.s.hc, clients: map[string]*awss3.Client{}, retryBase: a.s.retryBase}
	n.awsc = a.s.awsc.Copy()
	n.awsc.Credentials = aws.NewCredentialsCache(p)
	return &AWS{s: n}
}

// Requests reports how many HTTP requests were sent.
func (a *AWS) Requests() int64 { return a.s.ins.requests.Load() }

// Close drops idle connections.
func (a *AWS) Close() {
	if t, ok := a.s.ins.base.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

// BucketAccess reports who can reach one bucket according to its policy, its
// ACL, its public access blocks and its access points. account is the account
// of the sign-in. The principal IDs and the resource start with "s3:".
func (a *AWS) BucketAccess(ctx context.Context, account, region, bucket string, emit func(connector.AccessFact) error) error {
	e := &accessEmitter{s: a.s, emit: emit, seen: map[string]bool{}, ownAccount: account}
	pab := "unknown"
	if account != "" {
		pab = a.s.accountPAB(ctx, account)
	}
	c, err := a.s.client(region)
	if err != nil {
		return err
	}
	if err := e.bucket(ctx, c, bucketInfo{Name: bucket, Region: region}, pab); err != nil {
		return err
	}
	return errors.Join(e.errs...)
}

// BucketResource is the resource that BucketAccess names in its grants.
func BucketResource(bucket string) string { return bucketID(bucket) }

// Statement is one statement of a policy document.
type Statement struct {
	Sid, Effect             string
	Principal, NotPrincipal json.RawMessage
	Actions, NotActions     []string
	Resources, NotResources []string
	Condition               string // as written, in a stable order; empty without one
	ConditionAttributes     map[string]string
}

// ParseStatements reads a policy document. A document that cannot be read
// completely is an error, never a shorter list.
func ParseStatements(text string) ([]Statement, error) {
	list, err := parsePolicy(text)
	if err != nil {
		return nil, err
	}
	out := make([]Statement, 0, len(list))
	for _, st := range list {
		s := Statement{Sid: st.Sid, Effect: st.Effect, Principal: st.Principal, NotPrincipal: st.NotPrincipal}
		if s.Effect != "Allow" && s.Effect != "Deny" {
			return nil, errors.New("a statement has an effect that is neither Allow nor Deny")
		}
		for _, f := range []struct {
			raw json.RawMessage
			out *[]string
		}{{st.Action, &s.Actions}, {st.NotAction, &s.NotActions}, {st.Resource, &s.Resources}, {st.NotResource, &s.NotResources}} {
			if *f.out, err = strList(f.raw); err != nil {
				return nil, errors.New("a statement has an action or resource that is not a string or a list of strings")
			}
		}
		s.Condition, s.ConditionAttributes = conditionText(st.Condition)
		out = append(out, s)
	}
	return out, nil
}

// PolicyPrincipal is a principal that a policy names.
type PolicyPrincipal struct {
	ID, Kind, Name string
	Attributes     map[string]string
}

// PolicyPrincipals resolves a Principal element. IDs start with "s3:".
func PolicyPrincipals(raw json.RawMessage) ([]PolicyPrincipal, error) {
	list, err := policyPrincipals(raw)
	if err != nil {
		return nil, err
	}
	out := make([]PolicyPrincipal, len(list))
	for i, p := range list {
		out[i] = PolicyPrincipal{ID: p.id, Kind: p.kind, Name: p.name, Attributes: p.attrs}
	}
	return out, nil
}

// Glob matches the wildcards * and ? of policies.
func Glob(pattern, s string) bool { return globMatch(pattern, s) }

// VerbClass is the class of an action that no list names, judged by its verb.
func VerbClass(action string) string { return verbClass(action) }

// ActionClasses returns the classes of S3 actions that the patterns name, for
// a bucket or for the objects in it.
func ActionClasses(patterns []string, negate, objects bool) []string {
	lvl := levelBucket
	if objects {
		lvl = levelObject
	}
	classes, _ := expandActions(patterns, negate, lvl)
	return slices.Compact(classes)
}

// Actions lists the S3 actions that the normaliser knows, for a bucket or for
// the objects in it, with their class.
func Actions(objects bool) map[string]string {
	lvl := levelBucket
	if objects {
		lvl = levelObject
	}
	out := map[string]string{}
	for name, info := range catalog {
		if info.lvl == lvl {
			out[name] = info.class
		}
	}
	return out
}
