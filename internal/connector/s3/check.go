package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/ctlplne/datactl/internal/connector"
)

// checkBucketLimit bounds the per-bucket probes of one Check call.
const checkBucketLimit = 100

type bucketInfo struct {
	Name    string
	Created time.Time
	Region  string
	Owner   string
}

// buckets returns the configured buckets or every bucket the credential lists,
// sorted by name.
func (s *session) buckets(ctx context.Context) ([]bucketInfo, error) {
	if len(s.set.buckets) > 0 {
		out := make([]bucketInfo, 0, len(s.set.buckets))
		for _, b := range s.set.buckets {
			bi := bucketInfo{Name: b, Region: s.set.region}
			if s.set.isAWS() {
				bi.Region = s.bucketRegion(ctx, b)
			}
			out = append(out, bi)
		}
		return out, nil
	}
	c, err := s.client("")
	if err != nil {
		return nil, err
	}
	var out []bucketInfo
	var token *string
	for range 10_000 {
		res, err := c.ListBuckets(ctx, &awss3.ListBucketsInput{ContinuationToken: token, MaxBuckets: pageMax(s.set)})
		if err != nil {
			return nil, wrap("ListBuckets", err)
		}
		owner := ""
		if res.Owner != nil {
			owner = aws.ToString(res.Owner.ID)
		}
		for _, b := range res.Buckets {
			bi := bucketInfo{Name: aws.ToString(b.Name), Created: aws.ToTime(b.CreationDate), Region: aws.ToString(b.BucketRegion), Owner: owner}
			if bi.Region == "" {
				bi.Region = s.set.region
			}
			out = append(out, bi)
		}
		if res.ContinuationToken == nil || aws.ToString(res.ContinuationToken) == "" {
			break
		}
		token = res.ContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func pageMax(set *settings) *int32 {
	if set.isAWS() {
		return aws.Int32(1000)
	}
	return nil
}

// bucketRegion finds the region of a configured bucket on AWS with HEAD, which
// answers even when the caller may not list the bucket.
func (s *session) bucketRegion(ctx context.Context, bucket string) string {
	c, err := s.client("")
	if err != nil {
		return s.set.region
	}
	res, err := c.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(bucket)})
	if err == nil {
		if r := aws.ToString(res.BucketRegion); r != "" {
			return r
		}
		return s.set.region
	}
	if h := responseHeader(err, "X-Amz-Bucket-Region"); h != "" {
		return h
	}
	return s.set.region
}

func responseHeader(err error, name string) string {
	var re interface{ HTTPStatusCode() int }
	if !errors.As(err, &re) {
		return ""
	}
	type resper interface{ HTTPResponse() *http.Response }
	var rr resper
	if errors.As(err, &rr) {
		if resp := rr.HTTPResponse(); resp != nil { //nolint:bodyclose // only the headers are read; the SDK owns the body
			return resp.Header.Get(name)
		}
	}
	return ""
}

func (s *session) identity(ctx context.Context) (id, account string, err error) {
	if !s.set.isAWS() {
		return "access key " + s.set.accessKeyID, "", nil
	}
	c := sts.NewFromConfig(s.awsc, func(o *sts.Options) { o.BaseEndpoint = baseEndpoint(s.set.stsEndpoint) })
	res, err := c.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", "", wrap("GetCallerIdentity", err)
	}
	s.mu.Lock()
	s.account, s.arn = aws.ToString(res.Account), aws.ToString(res.Arn)
	s.mu.Unlock()
	return aws.ToString(res.Arn), aws.ToString(res.Account), nil
}

// Check proves the read works and reports what is missing or excessive.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Region: s.set.region, Properties: map[string]string{}}
	var reads []string
	if id, _, err := s.identity(ctx); err != nil {
		rep.Identity = "access key " + s.set.accessKeyID
		if s.set.accessKeyID == "" {
			rep.Identity = "unknown"
		}
		rep.Missing = append(rep.Missing, "caller identity unavailable: "+reason(err))
		if e := classify(errors.Unwrap(err)); !e.denied() && e.code != "" && e.status >= 400 && e.status < 500 {
			return rep, fmt.Errorf("s3 check: credential rejected: %w", err)
		}
	} else {
		rep.Identity = id
		reads = append(reads, "sts:GetCallerIdentity")
	}
	if s.set.isAWS() {
		rep.Product = "Amazon S3"
	} else {
		rep.Product = s.set.flavor + " (S3 API)"
	}
	bs, err := s.buckets(ctx)
	if len(s.set.buckets) > 0 {
		reads = append(reads, fmt.Sprintf("HEAD Bucket for %d configured buckets", len(s.set.buckets)))
	} else {
		reads = append(reads, "GET / (ListBuckets)")
	}
	if err != nil {
		if errors.Is(err, connector.ErrDenied) {
			rep.Missing = append(rep.Missing, "s3:ListAllMyBuckets denied: list the buckets in the buckets setting or grant the permission")
			rep.Reachable = true
			rep.ReadProof = strings.Join(reads, "; ")
			return rep, nil
		}
		rep.ReadProof = strings.Join(reads, "; ")
		return rep, err
	}
	rep.Reachable = true
	rep.Properties["buckets"] = fmt.Sprint(len(bs))
	if len(bs) > checkBucketLimit {
		rep.Properties["buckets_not_probed"] = fmt.Sprint(len(bs) - checkBucketLimit)
		bs = bs[:checkBucketLimit]
	}
	reads = append(reads, "GET bucket?list-type=2&max-keys=1 per bucket", "GET object with Range: bytes=0-0 on the first listed object per bucket (one byte, discarded)")
	var ok, listDenied, getDenied int
	for _, b := range bs {
		res := s.probeBucket(ctx, b)
		rep.Properties["bucket."+b.Name] = res.detail
		rep.Missing = append(rep.Missing, res.missing...)
		switch {
		case res.listDenied:
			listDenied++
		case res.getDenied:
			getDenied++
		default:
			ok++
		}
	}
	rep.Properties["buckets_readable"] = fmt.Sprint(ok)
	rep.Properties["buckets_list_denied"] = fmt.Sprint(listDenied)
	rep.Properties["buckets_get_denied"] = fmt.Sprint(getDenied)
	rep.ReadProof = strings.Join(reads, "; ")
	s.transportReport(&rep)
	s.excess(ctx, &rep, bs)
	return rep, nil
}

func reason(err error) string {
	if e := classify(errors.Unwrap(err)); e.code != "" {
		return e.code
	}
	return "request failed"
}

type probeResult struct {
	detail                string
	missing               []string
	listDenied, getDenied bool
}

func (s *session) probeBucket(ctx context.Context, b bucketInfo) probeResult {
	var r probeResult
	c, err := s.client(b.Region)
	if err != nil {
		r.detail = "not probed: " + err.Error()
		r.missing = append(r.missing, "bucket "+b.Name+": "+err.Error())
		return r
	}
	list, err := c.ListObjectsV2(ctx, &awss3.ListObjectsV2Input{Bucket: aws.String(b.Name), MaxKeys: aws.Int32(1), EncodingType: "url"})
	if err != nil {
		e := classify(err)
		switch {
		case e.denied():
			r.listDenied = true
			r.detail = "list denied"
			r.missing = append(r.missing, "bucket "+b.Name+": s3:ListBucket denied")
		case e.code == "NoSuchBucket":
			r.detail = "bucket not found"
			r.missing = append(r.missing, "bucket "+b.Name+": not found")
		case e.throttled():
			r.detail = "throttled"
			r.missing = append(r.missing, "bucket "+b.Name+": throttled, probe again later")
		default:
			r.detail = "list failed: " + e.code
			r.missing = append(r.missing, "bucket "+b.Name+": list failed ("+e.code+")")
		}
		return r
	}
	if len(list.Contents) == 0 {
		r.detail = "list ok; get not verified (bucket is empty)"
		return r
	}
	key, err := decodeKey(aws.ToString(list.Contents[0].Key))
	if err != nil {
		r.detail = "list ok; get not verified (key not decodable)"
		return r
	}
	if sc := list.Contents[0].StorageClass; sc == "GLACIER" || sc == "DEEP_ARCHIVE" {
		r.detail = "list ok; get not verified (first object is archived)"
		return r
	}
	obj, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(b.Name), Key: aws.String(key), Range: aws.String("bytes=0-0")})
	if err != nil {
		e := classify(err)
		switch {
		case e.kms():
			r.getDenied = true
			r.detail = "list ok; get blocked by encryption key"
			r.missing = append(r.missing, "bucket "+b.Name+": object is encrypted with a key this credential cannot use")
		case e.denied():
			r.getDenied = true
			r.detail = "list ok; get denied"
			r.missing = append(r.missing, "bucket "+b.Name+": s3:GetObject denied on the object tried (other prefixes may differ)")
		case e.code == "InvalidObjectState":
			r.detail = "list ok; get not verified (object is archived)"
		default:
			r.detail = "list ok; get failed: " + e.code
			r.missing = append(r.missing, "bucket "+b.Name+": get failed ("+e.code+")")
		}
		return r
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(obj.Body, 16))
	_ = obj.Body.Close()
	r.detail = "list ok; get ok"
	return r
}

func (s *session) transportReport(rep *connector.CheckReport) {
	switch {
	case s.ins.plain.Load():
		rep.Properties["transport_security"] = "none: plain http. Requests are signed, but object names, metadata and content cross the network readable."
	default:
		if t := s.ins.tlsSeen.Load(); t != nil {
			rep.Properties["transport_security"] = "https, " + t.version + ", certificate verified"
		} else {
			rep.Properties["transport_security"] = "unknown: no TLS session was observed"
		}
	}
}

// writeProbes are the actions whose presence goes beyond the read manifest.
var writeProbes = []string{
	"s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectAcl", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
	"s3:PutBucketAcl", "s3:PutBucketPublicAccessBlock", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning", "s3:DeleteBucket",
}

// excess finds write permissions with IAM policy simulation, which evaluates
// policies without calling S3. Without permission to simulate the answer is
// unknown, never "none".
func (s *session) excess(ctx context.Context, rep *connector.CheckReport, bs []bucketInfo) {
	if !s.set.simulate {
		rep.Properties["excess_permissions"] = "unknown: not checked. Set excess_check to simulate on AWS, or review the credential's policy."
		return
	}
	s.mu.Lock()
	arn := s.arn
	s.mu.Unlock()
	src := principalPolicyARN(arn)
	if src == "" {
		rep.Properties["excess_permissions"] = "unknown: the identity is not an IAM user or role that can be simulated"
		return
	}
	var resources []string
	for _, b := range bs {
		resources = append(resources, "arn:aws:s3:::"+b.Name, "arn:aws:s3:::"+b.Name+"/*")
	}
	if len(resources) == 0 {
		resources = []string{"*"}
	}
	c := iam.NewFromConfig(s.awsc, func(o *iam.Options) {
		o.Region = "us-east-1"
		o.BaseEndpoint = baseEndpoint(s.set.iamEndpoint)
	})
	var found []string
	for chunk := range slices.Chunk(resources, 20) {
		var marker *string
		for range 100 {
			res, err := c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{PolicySourceArn: aws.String(src), ActionNames: writeProbes, ResourceArns: chunk, Marker: marker})
			if err != nil {
				rep.Properties["excess_permissions"] = "unknown: policy simulation failed (" + classify(err).code + "); grant iam:SimulatePrincipalPolicy on the identity or review its policy"
				return
			}
			for _, r := range res.EvaluationResults {
				if r.EvalDecision == "allowed" {
					found = append(found, aws.ToString(r.EvalActionName)+" on "+aws.ToString(r.EvalResourceName))
				}
			}
			if !res.IsTruncated {
				break
			}
			marker = res.Marker
		}
	}
	rep.Properties["excess_permissions"] = "checked with iam:SimulatePrincipalPolicy; identity policies only, permission boundaries and SCPs are included by IAM, resource policies are not"
	slices.Sort(found)
	rep.Excess = append(rep.Excess, found...)
}

// principalPolicyARN maps an STS caller ARN to the IAM ARN that policy
// simulation accepts. Role paths are not visible in an assumed-role ARN.
func principalPolicyARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 {
		return ""
	}
	res := parts[5]
	switch {
	case strings.HasPrefix(res, "user/"), strings.HasPrefix(res, "role/"):
		return arn
	case strings.HasPrefix(res, "assumed-role/"):
		seg := strings.Split(res, "/")
		if len(seg) >= 2 {
			return strings.Join(parts[:2], ":") + ":iam::" + parts[4] + ":role/" + seg[1]
		}
	}
	return ""
}
