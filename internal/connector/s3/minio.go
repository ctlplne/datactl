package s3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/ctlplne/datactl/internal/connector"
)

// emptyPayloadHash is the SHA-256 of an empty body. Admin reads have no body.
const emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const adminResponseLimit = 8 << 20

// adminGet performs a signed GET against the MinIO admin API.
func (s *session) adminGet(ctx context.Context, p string, q url.Values) ([]byte, error) {
	secret, err := s.cfg.Secrets(ctx, "admin_secret_key")
	if err != nil {
		return nil, fmt.Errorf("s3: resolve admin secret: %w", err)
	}
	u := *s.set.endpoint
	u.Path = strings.TrimSuffix(u.Path, "/") + "/minio/admin/v3/" + p
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Content-Sha256", emptyPayloadHash)
	creds := aws.Credentials{AccessKeyID: s.set.adminKeyID, SecretAccessKey: secret}
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, emptyPayloadHash, "s3", s.set.region, time.Now()); err != nil {
		return nil, fmt.Errorf("s3: sign admin request: %w", err)
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3: admin request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, adminResponseLimit+1))
	if err != nil {
		return nil, fmt.Errorf("s3: read admin response: %w", err)
	}
	if len(body) > adminResponseLimit {
		return nil, errors.New("s3: admin response is larger than the limit")
	}
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("s3: admin %s: %w", p, connector.ErrDenied)
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented:
		return nil, fmt.Errorf("s3: admin %s: not available on this server (status %d)", p, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("s3: admin %s: status %d", p, resp.StatusCode)
	}
	return body, nil
}

type minioGroup struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Members []string `json:"members"`
	Policy  string   `json:"policy"`
}

// minioUser lists only the fields that are read. The response also carries a
// secret key field that is deliberately not decoded.
type minioUser struct {
	PolicyName string   `json:"policyName"`
	MemberOf   []string `json:"memberOf"`
	Status     string   `json:"status"`
}

func splitPolicies(s string) []string { return splitList(s) }

// minioAdmin reads identities and policy attachments. The admin API encrypts
// its user listing and its policy-entity listing with a scheme this connector
// does not implement, so users are found through group membership and the
// admin_extra_users setting, and each is read with the plain user-info call.
// A user that is in no group and not listed in the setting cannot be seen.
func (a *accessEmitter) minioAdmin(ctx context.Context, buckets []bucketInfo) error {
	s := a.s
	userID := func(n string) string { return "minio:user:" + n }
	groupID := func(n string) string { return "minio:group:" + n }
	type attach struct {
		p      principalRef
		policy string
	}
	var attachments []attach
	users := map[string]bool{}
	for _, u := range s.set.adminUsers {
		users[u] = true
	}
	gb, err := s.adminGet(ctx, "groups", nil)
	if err != nil {
		a.errs = append(a.errs, err)
		return nil
	}
	var names []string
	if err := json.Unmarshal(gb, &names); err != nil {
		a.fail("s3: admin group list is not valid JSON: %w", err)
		return nil
	}
	sort.Strings(names)
	type membership struct{ user, group string }
	var memberships []membership
	for _, n := range names {
		db, err := s.adminGet(ctx, "group", url.Values{"group": {n}})
		if err != nil {
			a.errs = append(a.errs, err)
			continue
		}
		var g minioGroup
		if err := json.Unmarshal(db, &g); err != nil {
			a.fail("s3: admin group %s is not valid JSON: %w", n, err)
			continue
		}
		gp := principalRef{id: groupID(n), kind: "group", name: n, attrs: map[string]string{"source": "minio_admin"}}
		if g.Status != "" {
			gp.attrs["status"] = g.Status
		}
		if err := a.principal(gp); err != nil {
			return err
		}
		for _, m := range g.Members {
			users[m] = true
			memberships = append(memberships, membership{m, n})
		}
		for _, pol := range splitPolicies(g.Policy) {
			attachments = append(attachments, attach{gp, pol})
		}
	}
	userNames := make([]string, 0, len(users))
	for u := range users {
		userNames = append(userNames, u)
	}
	sort.Strings(userNames)
	for _, n := range userNames {
		ub, err := s.adminGet(ctx, "user-info", url.Values{"accessKey": {n}})
		if err != nil {
			a.errs = append(a.errs, fmt.Errorf("user %s: %w", n, err))
			continue
		}
		var u minioUser
		if err := json.Unmarshal(ub, &u); err != nil {
			a.fail("s3: admin user %s is not valid JSON: %w", n, err)
			continue
		}
		up := principalRef{id: userID(n), kind: "user", name: n, attrs: map[string]string{"source": "minio_admin", "status": u.Status}}
		if err := a.principalEnabled(up, u.Status); err != nil {
			return err
		}
		for _, pol := range splitPolicies(u.PolicyName) {
			attachments = append(attachments, attach{up, pol})
		}
		for _, g := range u.MemberOf {
			memberships = append(memberships, membership{n, g})
		}
	}
	seenMember := map[membership]bool{}
	for _, m := range memberships {
		if seenMember[m] {
			continue
		}
		seenMember[m] = true
		if err := a.emit(connector.AccessFact{Membership: &connector.Membership{Member: userID(m.user), Group: groupID(m.group), Inherits: true}}); err != nil {
			return err
		}
	}
	pb, err := s.adminGet(ctx, "list-canned-policies", nil)
	if err != nil {
		a.errs = append(a.errs, err)
		return nil
	}
	var policies map[string]json.RawMessage
	if err := json.Unmarshal(pb, &policies); err != nil {
		a.fail("s3: admin policy list is not valid JSON: %w", err)
		return nil
	}
	for _, at := range attachments {
		raw, ok := policies[at.policy]
		if !ok {
			a.fail("s3: admin policy %q attached to %s was not returned", at.policy, at.p.name)
			continue
		}
		sts, err := parsePolicy(string(raw))
		if err != nil {
			a.fail("s3: admin policy %q: %w", at.policy, err)
			continue
		}
		for _, b := range buckets {
			for i, st := range sts {
				src := grantSource{kind: "minio_policy", ref: "minio-policy:" + at.policy, principals: []principalRef{at.p},
					attrs: map[string]string{"minio_policy": at.policy}}
				if err := a.statement(src, b.Name, st, i); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
