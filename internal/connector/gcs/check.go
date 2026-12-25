package gcs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const maxCheckBuckets = 20

// Permissions the scan needs, and permissions beyond it that testIamPermissions
// can tell without trying them.
var (
	needDiscover = []string{"storage.buckets.get", "storage.objects.list"}
	needSample   = []string{"storage.objects.get"}
	needAccess   = []string{"storage.buckets.getIamPolicy"}
	excessPerms  = []string{"storage.objects.create", "storage.objects.delete", "storage.objects.update", "storage.buckets.update", "storage.buckets.delete",
		"storage.buckets.setIamPolicy", "storage.objects.setIamPolicy", "storage.managedFolders.setIamPolicy", "storage.hmacKeys.create", "storage.hmacKeys.update", "storage.hmacKeys.delete"}
)

// Check proves the authorised read without changing anything.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Google Cloud Storage", Properties: map[string]string{"credential_mode": s.set.mode}}
	if s.set.project != "" {
		rep.Properties["project"] = s.set.project
	}
	// A token proves the credential before any storage call.
	if _, err := s.tokens(audStorage).Token(ctx); err != nil {
		rep.Missing = append(rep.Missing, "every operation: no access token could be obtained")
		return rep, fmt.Errorf("gcs token: %w", classifyTokenError(err))
	}
	rep.Identity = s.identity(ctx)
	bs, err := s.buckets(ctx, connector.Scope{})
	switch {
	case errors.Is(err, connector.ErrDenied):
		rep.Missing = append(rep.Missing, "discover: the credential cannot list the buckets of the project (storage.buckets.list); name them in buckets")
	case err != nil:
		return rep, err
	}
	rep.Reachable = true
	if s.hc.Plaintext() {
		rep.Warnings = append(rep.Warnings, "the connection uses plain http to an endpoint declared as an emulator or private store")
	} else if v := s.hc.TLSVersion(); v != "" {
		rep.Properties["tls"] = v
	}
	var proofs []string
	if err == nil && len(s.set.buckets) == 0 {
		proofs = append(proofs, fmt.Sprintf("List Buckets returned %d", len(bs)))
	}
	readable := 0
	for _, b := range bs[:min(len(bs), maxCheckBuckets)] {
		if b.state != connector.StatePresent {
			if b.state == connector.StateDenied {
				rep.Missing = append(rep.Missing, "discover: cannot read the settings of bucket "+b.name+" (storage.buckets.get)")
			} else if b.err != nil {
				return rep, b.err
			}
			continue
		}
		l, lerr := s.listObjects(ctx, b.name, "", "", "5", false)
		switch {
		case errors.Is(lerr, connector.ErrDenied):
			rep.Missing = append(rep.Missing, "discover: cannot list objects in bucket "+b.name+" (storage.objects.list)")
		case errors.Is(lerr, connector.ErrNotFound):
			rep.Missing = append(rep.Missing, "discover: bucket "+b.name+" was not found")
		case lerr != nil:
			return rep, lerr
		default:
			proofs = append(proofs, "List Objects in "+b.name)
			for _, o := range l.Items {
				if o.CSEK != nil || strings.HasSuffix(o.Name, "/") || o.SoftDeleteTime != "" {
					continue
				}
				r, _, rerr := s.OpenObject(ctx, connector.Ref{Namespace: b.name, Path: o.Name, Revision: "generation:" + o.Generation}, connector.ReadPlan{Mode: "sample", MaxBytes: 1})
				switch {
				case rerr == nil:
					_ = r.Close()
					readable++
					proofs = append(proofs, "1 byte read from "+b.name)
				case errors.Is(rerr, connector.ErrDenied):
					rep.Missing = append(rep.Missing, "sample: cannot read objects in bucket "+b.name+" (storage.objects.get)")
				case errors.Is(rerr, connector.ErrNotFound), errors.Is(rerr, ErrChanged):
				default:
					return rep, rerr
				}
				break
			}
		}
		s.testPermissions(ctx, b.name, &rep)
	}
	if readable == 0 && !slices.ContainsFunc(rep.Missing, func(m string) bool { return strings.HasPrefix(m, "sample") }) {
		rep.Warnings = append(rep.Warnings, "no readable object was found to prove a content read")
	}
	rep.ReadProof = strings.Join(proofs, "; ")
	rep.Missing = dedupe(rep.Missing)
	rep.Excess = dedupe(rep.Excess)
	return rep, nil
}

func classifyTokenError(err error) error {
	if errors.Is(err, connector.ErrDenied) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrCredential, err)
}

func dedupe(l []string) []string {
	slices.Sort(l)
	return slices.Compact(l)
}

// testPermissions asks IAM which of the permissions the caller holds on the
// bucket. It changes nothing and needs no permission of its own.
func (s *session) testPermissions(ctx context.Context, bucket string, rep *connector.CheckReport) {
	all := slices.Concat(needDiscover, needSample, needAccess, excessPerms)
	q := url.Values{"permissions": all}
	var out struct {
		Permissions []string `json:"permissions"`
	}
	if err := s.getJSON(ctx, "TestIamPermissions", call{method: http.MethodGet, base: s.set.api, path: bucketPath(bucket, "iam", "testPermissions"), query: q}, &out); err != nil {
		rep.Warnings = append(rep.Warnings, "privileges beyond the manifest on bucket "+bucket+" are unknown: "+unknownReason(err))
		return
	}
	for _, p := range needDiscover {
		if !slices.Contains(out.Permissions, p) {
			rep.Missing = append(rep.Missing, "discover: "+p+" on bucket "+bucket)
		}
	}
	for _, p := range needSample {
		if !slices.Contains(out.Permissions, p) {
			rep.Missing = append(rep.Missing, "sample: "+p+" on bucket "+bucket)
		}
	}
	for _, p := range needAccess {
		if !slices.Contains(out.Permissions, p) {
			rep.Missing = append(rep.Missing, "permissions: "+p+" on bucket "+bucket+" (optional)")
		}
	}
	for _, p := range excessPerms {
		if slices.Contains(out.Permissions, p) {
			rep.Excess = append(rep.Excess, p+" on bucket "+bucket)
		}
	}
}
