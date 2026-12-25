package s3

import (
	"context"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/ctlplne/datactl/internal/connector"
)

var _ connector.LogStore = (*session)(nil)

// ObjectID is the inventory identifier of a key, for readers of access logs.
func ObjectID(bucket, key string) string { return objectID(bucket, key, "") }

func (s *session) logClient(ctx context.Context, bucket string) (*awss3.Client, error) {
	region := s.set.region
	if s.set.isAWS() {
		region = s.bucketRegion(ctx, bucket)
	}
	return s.client(region)
}

// LogFiles lists the access logs or CloudTrail files below a prefix of a bucket.
// It needs s3:ListBucket on the log bucket and nothing else of the source.
func (s *session) LogFiles(ctx context.Context, bucket, prefix string, limit int) ([]connector.LogFile, bool, error) {
	c, err := s.logClient(ctx, bucket)
	if err != nil {
		return nil, false, err
	}
	var out []connector.LogFile
	var token *string
	for {
		in := &awss3.ListObjectsV2Input{Bucket: aws.String(bucket), ContinuationToken: token}
		if prefix != "" {
			in.Prefix = aws.String(prefix)
		}
		r, err := c.ListObjectsV2(ctx, in)
		if err != nil {
			return nil, false, wrap("ListObjectsV2", err)
		}
		for _, o := range r.Contents {
			if len(out) == limit {
				return out, true, nil
			}
			name := aws.ToString(o.Key)
			if strings.HasSuffix(name, "/") {
				continue
			}
			out = append(out, connector.LogFile{Name: name, Size: aws.ToInt64(o.Size), Modified: aws.ToTime(o.LastModified), Version: strings.Trim(aws.ToString(o.ETag), `"`)})
		}
		if !aws.ToBool(r.IsTruncated) || aws.ToString(r.NextContinuationToken) == "" {
			return out, false, nil
		}
		token = r.NextContinuationToken
	}
}

// OpenLog streams one log file. It needs s3:GetObject on the log bucket.
func (s *session) OpenLog(ctx context.Context, bucket, name string) (io.ReadCloser, error) {
	c, err := s.logClient(ctx, bucket)
	if err != nil {
		return nil, err
	}
	r, err := c.GetObject(ctx, &awss3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(name)})
	if err != nil {
		return nil, wrap("GetObject", err)
	}
	return r.Body, nil
}
