package awsaccount

import (
	"context"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const listRegion = "us-east-1" // the list of all buckets of an account

func (l *lister) buckets(region string) *awss3.Client {
	return awss3.NewFromConfig(l.s.sdk(l.a.aws, region))
}

type blocks struct{ ignoreACLs, restrict, known bool }

// accountBlock reads the public access block of the whole account.
func (l *lister) accountBlock(ctx context.Context) (blocks, error) {
	c := s3control.NewFromConfig(l.s.sdk(l.a.aws, l.s.set.home))
	r, err := c.GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: &l.a.id})
	switch {
	case hasCode(err, "NoSuchPublicAccessBlockConfiguration"):
		return blocks{known: true}, nil
	case err != nil:
		return blocks{}, l.s.failed("s3:GetAccountPublicAccessBlock", err)
	}
	b := blocks{known: true}
	if p := r.PublicAccessBlockConfiguration; p != nil {
		b.ignoreACLs, b.restrict = aws.ToBool(p.IgnorePublicAcls), aws.ToBool(p.RestrictPublicBuckets)
	}
	return b, nil
}

func listS3(ctx context.Context, l *lister) error {
	c := l.buckets(listRegion)
	type bucket struct {
		name, region string
		st           cloudstore.Store
	}
	var list []bucket
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListBuckets(ctx, &awss3.ListBucketsInput{ContinuationToken: token, MaxBuckets: aws.Int32(1000)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Buckets {
			name, region := aws.ToString(x.Name), aws.ToString(x.BucketRegion)
			list = append(list, bucket{name: name, region: region, st: cloudstore.Store{ID: "arn:aws:s3:::" + name, Type: "s3_bucket", Category: "object",
				Name: name, Region: region, Engine: "s3", Created: aws.ToTime(x.CreationDate)}})
		}
		if len(list) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.ContinuationToken, nil
	})
	if err != nil {
		return l.s.failed("s3:ListAllMyBuckets", err)
	}
	slices.SortFunc(list, func(a, b bucket) int { return strings.Compare(a.name, b.name) })
	account, blockErr := l.accountBlock(ctx)
	for _, b := range limit(ctx, list) {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := b.st
		if blockErr != nil {
			st.Miss(reason(blockErr))
		}
		if !regionPattern.MatchString(b.region) || len(l.s.set.regions) > 0 && !slices.Contains(l.s.set.regions, b.region) && b.region != listRegion {
			st.Miss("its settings were not read: the region " + b.region + " is not in the configured regions")
			if err := l.store(ctx, st); err != nil {
				return err
			}
			continue
		}
		policy := l.bucketSettings(ctx, &st, b.region, account)
		if err := l.store(ctx, st, policy); err != nil {
			return err
		}
	}
	return nil
}

var publicGroups = []string{"http://acs.amazonaws.com/groups/global/AllUsers", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}

// bucketSettings reads the protection of one bucket and returns its policy.
func (l *lister) bucketSettings(ctx context.Context, st *cloudstore.Store, region string, account blocks) (policy string) {
	c := l.buckets(region)
	name := aws.String(st.Name)
	miss := func(action string, err error) { st.Miss(reason(l.s.failed(action, err))) }
	// What blocks public access: the account's block, then the bucket's.
	block := account
	r, err := c.GetPublicAccessBlock(ctx, &awss3.GetPublicAccessBlockInput{Bucket: name})
	switch {
	case hasCode(err, "NoSuchPublicAccessBlockConfiguration"):
	case err != nil:
		miss("s3:GetBucketPublicAccessBlock", err)
		block.known = false
	default:
		if p := r.PublicAccessBlockConfiguration; p != nil {
			block.ignoreACLs = block.ignoreACLs || aws.ToBool(p.IgnorePublicAcls)
			block.restrict = block.restrict || aws.ToBool(p.RestrictPublicBuckets)
		}
	}
	unsettled := ""
	status, err := c.GetBucketPolicyStatus(ctx, &awss3.GetBucketPolicyStatusInput{Bucket: name})
	switch {
	case hasCode(err, "NoSuchBucketPolicy"):
	case err != nil:
		miss("s3:GetBucketPolicyStatus", err)
		unsettled = "whether its policy is public could not be read"
	case status.PolicyStatus != nil && aws.ToBool(status.PolicyStatus.IsPublic):
		if !block.restrict {
			if block.known {
				st.Expose("the bucket policy is public")
			} else {
				unsettled = "the bucket policy is public; a public access block could not be read"
			}
		}
	}
	acl, err := c.GetBucketAcl(ctx, &awss3.GetBucketAclInput{Bucket: name})
	switch {
	case err != nil:
		miss("s3:GetBucketAcl", err)
		unsettled = "its access control list could not be read"
	default:
		for _, g := range acl.Grants {
			if g.Grantee == nil || !slices.Contains(publicGroups, aws.ToString(g.Grantee.URI)) || block.ignoreACLs {
				continue
			}
			if block.known {
				st.Expose("the access control list grants everyone")
			} else {
				unsettled = "the access control list grants everyone; a public access block could not be read"
			}
		}
	}
	switch {
	case unsettled != "":
		st.Doubt(unsettled)
	case st.Public == "":
		st.Public = cloudstore.No
	}
	p, err := c.GetBucketPolicy(ctx, &awss3.GetBucketPolicyInput{Bucket: name})
	switch {
	case hasCode(err, "NoSuchBucketPolicy"):
	case err != nil:
		miss("s3:GetBucketPolicy", err)
	default:
		policy = aws.ToString(p.Policy)
		// The policy status of S3 decides whether it is public; here only the
		// other accounts that it names are recorded.
		public, reasons := st.Public, slices.Clone(st.PublicReasons)
		resourcePolicy(st, policy)
		st.Public, st.PublicReasons = public, reasons
	}
	e, err := c.GetBucketEncryption(ctx, &awss3.GetBucketEncryptionInput{Bucket: name})
	switch {
	case hasCode(err, "ServerSideEncryptionConfigurationNotFoundError"):
		st.Encrypted = cloudstore.Unknown
	case err != nil:
		miss("s3:GetEncryptionConfiguration", err)
	case e.ServerSideEncryptionConfiguration != nil && len(e.ServerSideEncryptionConfiguration.Rules) > 0:
		st.Encrypted = cloudstore.Yes
		if d := e.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault; d != nil {
			st.Key = aws.ToString(d.KMSMasterKeyID)
		}
	}
	versioned := false
	v, err := c.GetBucketVersioning(ctx, &awss3.GetBucketVersioningInput{Bucket: name})
	if err != nil {
		miss("s3:GetBucketVersioning", err)
	} else {
		versioned = v.Status == "Enabled"
		st.Extra = map[string]string{"versioning": string(yesNo(versioned))}
	}
	rep, err := c.GetBucketReplication(ctx, &awss3.GetBucketReplicationInput{Bucket: name})
	switch {
	case hasCode(err, "ReplicationConfigurationNotFoundError"):
		st.Backup, st.BackupNote = cloudstore.No, "not replicated; AWS Backup holds no recovery point of it"
		if versioned {
			st.Backup, st.BackupNote = cloudstore.Unknown, "versioned but not replicated; AWS Backup holds no recovery point of it"
		}
	case err != nil:
		miss("s3:GetReplicationConfiguration", err)
	case rep.ReplicationConfiguration != nil:
		for _, rule := range rep.ReplicationConfiguration.Rules {
			if rule.Status != "Enabled" || rule.Destination == nil {
				continue
			}
			st.Backup, st.BackupNote = cloudstore.Yes, "replicated to another bucket"
			st.Share(aws.ToString(rule.Destination.Account))
		}
	}
	t, err := c.GetBucketTagging(ctx, &awss3.GetBucketTaggingInput{Bucket: name})
	switch {
	case hasCode(err, "NoSuchTagSet"):
	case err != nil:
		miss("s3:GetBucketTagging", err)
	default:
		st.Tags = map[string]string{}
		for _, x := range t.TagSet {
			st.Tags[aws.ToString(x.Key)] = aws.ToString(x.Value)
		}
	}
	return policy
}
