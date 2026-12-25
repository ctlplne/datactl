package s3

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
)

// absentCodes lists the provider codes that mean "this setting is not
// configured", which is an answer and not a failure.
var absentCodes = map[string]bool{
	"ServerSideEncryptionConfigurationNotFoundError": true,
	"ObjectLockConfigurationNotFoundError":           true,
	"NoSuchLifecycleConfiguration":                   true,
	"ReplicationConfigurationNotFoundError":          true,
	"NoSuchPublicAccessBlockConfiguration":           true,
	"NoSuchBucketPolicy":                             true,
	"OwnershipControlsNotFoundError":                 true,
	"NoSuchTagSet":                                   true,
}

func notImplemented(e errInfo) bool {
	switch e.code {
	case "NotImplemented", "XNotImplemented", "MethodNotAllowed", "XMinioNotImplemented", "XMinioAdminNotImplemented", "InvalidRequest":
		return e.code != "InvalidRequest"
	}
	return e.status == 501
}

// setting records one configuration read: value on success, "none" style text
// when the provider says it is absent, and an explicit unknown otherwise.
func setting(prot map[string]string, key, absent string, fn func() (string, error)) {
	v, err := fn()
	if err == nil {
		prot[key] = v
		return
	}
	e := classify(err)
	switch {
	case absentCodes[e.code]:
		prot[key] = absent
	case e.denied():
		prot[key] = "unknown: access denied"
	case e.throttled():
		prot[key] = "unknown: throttled"
	case notImplemented(e):
		prot[key] = "unsupported: not implemented by this store"
	case e.code == "NoSuchBucket":
		prot[key] = "unknown: bucket not found"
	default:
		code := e.code
		if code == "" {
			code = "request failed"
		}
		prot[key] = "unknown: " + code
	}
}

// bucketProtection reads the protection settings of one bucket. It returns the
// settings and the versioning state: enabled, suspended, disabled or unknown.
func (s *session) bucketProtection(ctx context.Context, c *awss3.Client, bucket string) (map[string]string, string) {
	b := aws.String(bucket)
	p := map[string]string{}
	versioning := "unknown"
	setting(p, "versioning", "unknown", func() (string, error) {
		r, err := c.GetBucketVersioning(ctx, &awss3.GetBucketVersioningInput{Bucket: b})
		if err != nil {
			return "", err
		}
		switch r.Status {
		case "Enabled":
			versioning = "enabled"
		case "Suspended":
			versioning = "suspended"
		default:
			versioning = "disabled"
		}
		if r.MFADelete == "Enabled" {
			p["mfa_delete"] = "enabled"
		}
		return versioning, nil
	})
	setting(p, "encryption", "none", func() (string, error) {
		r, err := c.GetBucketEncryption(ctx, &awss3.GetBucketEncryptionInput{Bucket: b})
		if err != nil {
			return "", err
		}
		if r.ServerSideEncryptionConfiguration == nil || len(r.ServerSideEncryptionConfiguration.Rules) == 0 {
			return "none", nil
		}
		var out []string
		for _, rule := range r.ServerSideEncryptionConfiguration.Rules {
			d := rule.ApplyServerSideEncryptionByDefault
			if d == nil {
				continue
			}
			v := string(d.SSEAlgorithm)
			if id := aws.ToString(d.KMSMasterKeyID); id != "" {
				v += ":" + id
			}
			if aws.ToBool(rule.BucketKeyEnabled) {
				v += " bucket-key"
			}
			out = append(out, v)
		}
		return strings.Join(out, "; "), nil
	})
	setting(p, "object_lock", "disabled", func() (string, error) {
		r, err := c.GetObjectLockConfiguration(ctx, &awss3.GetObjectLockConfigurationInput{Bucket: b})
		if err != nil {
			return "", err
		}
		cfg := r.ObjectLockConfiguration
		if cfg == nil || cfg.ObjectLockEnabled != "Enabled" {
			return "disabled", nil
		}
		if cfg.Rule != nil && cfg.Rule.DefaultRetention != nil {
			d := cfg.Rule.DefaultRetention
			span := ""
			if d.Days != nil {
				span = fmt.Sprintf("%d days", aws.ToInt32(d.Days))
			} else if d.Years != nil {
				span = fmt.Sprintf("%d years", aws.ToInt32(d.Years))
			}
			p["retention_default"] = strings.TrimSpace(string(d.Mode) + " " + span)
		} else {
			p["retention_default"] = "none"
		}
		return "enabled", nil
	})
	setting(p, "lifecycle", "none", func() (string, error) {
		r, err := c.GetBucketLifecycleConfiguration(ctx, &awss3.GetBucketLifecycleConfigurationInput{Bucket: b})
		if err != nil {
			return "", err
		}
		return lifecycleSummary(r.Rules), nil
	})
	setting(p, "replication", "none", func() (string, error) {
		r, err := c.GetBucketReplication(ctx, &awss3.GetBucketReplicationInput{Bucket: b})
		if err != nil {
			return "", err
		}
		if r.ReplicationConfiguration == nil || len(r.ReplicationConfiguration.Rules) == 0 {
			return "none", nil
		}
		var dest []string
		for _, rule := range r.ReplicationConfiguration.Rules {
			if rule.Destination != nil {
				d := aws.ToString(rule.Destination.Bucket)
				if rule.Status != "Enabled" {
					d += " (disabled)"
				}
				dest = append(dest, d)
			}
		}
		slices.Sort(dest)
		return strings.Join(slices.Compact(dest), ", "), nil
	})
	setting(p, "logging", "disabled", func() (string, error) {
		r, err := c.GetBucketLogging(ctx, &awss3.GetBucketLoggingInput{Bucket: b})
		if err != nil {
			return "", err
		}
		if r.LoggingEnabled == nil {
			return "disabled", nil
		}
		return aws.ToString(r.LoggingEnabled.TargetBucket) + "/" + aws.ToString(r.LoggingEnabled.TargetPrefix), nil
	})
	setting(p, "public_access_block", "none", func() (string, error) {
		r, err := c.GetPublicAccessBlock(ctx, &awss3.GetPublicAccessBlockInput{Bucket: b})
		if err != nil {
			return "", err
		}
		return pabText(r.PublicAccessBlockConfiguration), nil
	})
	if s.set.isAWS() {
		setting(p, "policy_status", "unknown", func() (string, error) {
			r, err := c.GetBucketPolicyStatus(ctx, &awss3.GetBucketPolicyStatusInput{Bucket: b})
			if err != nil {
				if e := classify(err); e.code == "NoSuchBucketPolicy" {
					return "no policy", nil
				}
				return "", err
			}
			if r.PolicyStatus != nil && aws.ToBool(r.PolicyStatus.IsPublic) {
				return "public", nil
			}
			return "not public", nil
		})
		setting(p, "ownership", "none", func() (string, error) {
			r, err := c.GetBucketOwnershipControls(ctx, &awss3.GetBucketOwnershipControlsInput{Bucket: b})
			if err != nil {
				return "", err
			}
			var out []string
			if r.OwnershipControls != nil {
				for _, rule := range r.OwnershipControls.Rules {
					out = append(out, string(rule.ObjectOwnership))
				}
			}
			return strings.Join(out, ","), nil
		})
		aps, err := s.accessPoints(ctx, bucket)
		switch {
		case err != nil:
			p["access_points"] = "unknown: " + reasonText(err)
		case len(aps) == 0:
			p["access_points"] = "none"
		default:
			names := make([]string, len(aps))
			for i, a := range aps {
				names[i] = a.name
			}
			p["access_points"] = strings.Join(names, ",")
		}
	} else {
		p["policy_status"] = "not read: not an AWS store"
		p["access_points"] = "not read: not an AWS store"
	}
	return p, versioning
}

func reasonText(err error) string {
	if e := classify(err); e.code != "" {
		return e.code
	}
	return "unavailable"
}

func pabText(c *types.PublicAccessBlockConfiguration) string {
	if c == nil {
		return "none"
	}
	return fmt.Sprintf("block_public_acls=%t,ignore_public_acls=%t,block_public_policy=%t,restrict_public_buckets=%t",
		aws.ToBool(c.BlockPublicAcls), aws.ToBool(c.IgnorePublicAcls), aws.ToBool(c.BlockPublicPolicy), aws.ToBool(c.RestrictPublicBuckets))
}

// lifecycleSummary condenses the rules into what matters for retention: how
// many are enabled, the shortest expiry and where data is moved.
func lifecycleSummary(rules []types.LifecycleRule) string {
	if len(rules) == 0 {
		return "none"
	}
	enabled, minExpiry := 0, int32(0)
	classes := map[string]bool{}
	for _, r := range rules {
		if r.Status != types.ExpirationStatusEnabled {
			continue
		}
		enabled++
		if r.Expiration != nil && r.Expiration.Days != nil {
			if d := aws.ToInt32(r.Expiration.Days); minExpiry == 0 || d < minExpiry {
				minExpiry = d
			}
		}
		for _, t := range r.Transitions {
			classes[string(t.StorageClass)] = true
		}
	}
	out := fmt.Sprintf("%d rules, %d enabled", len(rules), enabled)
	if minExpiry > 0 {
		out += fmt.Sprintf(", shortest expiry %d days", minExpiry)
	}
	if len(classes) > 0 {
		cs := make([]string, 0, len(classes))
		for c := range classes {
			cs = append(cs, c)
		}
		slices.Sort(cs)
		out += ", transitions to " + strings.Join(cs, ",")
	}
	return out
}

type accessPoint struct {
	name    string
	arn     string
	network string
}

func (s *session) accountID(ctx context.Context) string {
	s.mu.Lock()
	acc := s.account
	s.mu.Unlock()
	if acc != "" {
		return acc
	}
	if _, a, err := s.identity(ctx); err == nil {
		return a
	}
	return ""
}

func (s *session) controlClient() *s3control.Client {
	return s3control.NewFromConfig(s.awsc, func(o *s3control.Options) {
		o.BaseEndpoint = baseEndpoint(s.set.controlEndpoint)
	})
}

func (s *session) accessPoints(ctx context.Context, bucket string) ([]accessPoint, error) {
	acc := s.accountID(ctx)
	if acc == "" {
		return nil, fmt.Errorf("account id unknown")
	}
	c := s.controlClient()
	var out []accessPoint
	var token *string
	for range 1000 {
		r, err := c.ListAccessPoints(ctx, &s3control.ListAccessPointsInput{AccountId: aws.String(acc), Bucket: aws.String(bucket), NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, a := range r.AccessPointList {
			ap := accessPoint{name: aws.ToString(a.Name), arn: aws.ToString(a.AccessPointArn), network: string(a.NetworkOrigin)}
			out = append(out, ap)
		}
		if r.NextToken == nil {
			break
		}
		token = r.NextToken
	}
	return out, nil
}
