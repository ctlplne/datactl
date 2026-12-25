package estate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// s3Client is a minimal SigV4 client for the few operations the estate needs.
// It uses only the standard library so the lab does not depend on a vendor SDK.
type s3Client struct {
	endpoint string // http://127.0.0.1:PORT
	access   string
	secret   string
	hc       *http.Client
}

func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (c *s3Client) do(ctx context.Context, method, bucket, key string, hdr map[string]string, body []byte) (*http.Response, error) {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return nil, err
	}
	path := "/" + bucket
	if key != "" {
		path += "/" + key
	}
	enc := uriEncode(path, true)
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+enc, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(body))
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	all := map[string]string{"host": u.Host, "x-amz-date": amzDate, "x-amz-content-sha256": payload}
	for k, v := range hdr {
		all[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	names := make([]string, 0, len(all))
	for k := range all {
		names = append(names, k)
	}
	sort.Strings(names)
	var canon strings.Builder
	for _, k := range names {
		canon.WriteString(k + ":" + all[k] + "\n")
	}
	signed := strings.Join(names, ";")
	creq := strings.Join([]string{method, enc, "", canon.String(), signed, payload}, "\n")
	scope := day + "/us-east-1/s3/aws4_request"
	h := sha256.Sum256([]byte(creq))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	k := hmacSHA([]byte("AWS4"+c.secret), day)
	k = hmacSHA(k, "us-east-1")
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, sts))
	for name, v := range all {
		if name != "host" {
			req.Header.Set(name, v)
		}
	}
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c.access, scope, signed, sig))
	return c.hc.Do(req)
}

func (c *s3Client) expect(ctx context.Context, what, method, bucket, key string, hdr map[string]string, body []byte, ok ...int) error {
	resp, err := c.do(ctx, method, bucket, key, hdr, body)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	for _, s := range ok {
		if resp.StatusCode == s {
			return nil
		}
	}
	return fmt.Errorf("%s: HTTP %d %s", what, resp.StatusCode, strings.TrimSpace(string(b)))
}

func (c *s3Client) makeBucket(ctx context.Context, bucket string) error {
	resp, err := c.do(ctx, http.MethodPut, bucket, "", nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK || (resp.StatusCode == http.StatusConflict && bytes.Contains(b, []byte("BucketAlready"))) {
		return nil
	}
	return fmt.Errorf("make bucket: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
}

func (c *s3Client) put(ctx context.Context, bucket, key, contentType, owner string, body []byte) error {
	hdr := map[string]string{"content-type": contentType}
	if owner != "" {
		hdr["x-amz-meta-owner"] = owner
	}
	return c.expect(ctx, "put object", http.MethodPut, bucket, key, hdr, body, 200)
}

func (c *s3Client) copyObject(ctx context.Context, bucket, from, to string) error {
	hdr := map[string]string{"x-amz-copy-source": uriEncode("/"+bucket+"/"+from, true)}
	return c.expect(ctx, "copy object", http.MethodPut, bucket, to, hdr, nil, 200)
}

func (c *s3Client) remove(ctx context.Context, bucket, key string) error {
	return c.expect(ctx, "delete object", http.MethodDelete, bucket, key, nil, nil, 200, 204, 404)
}

func (c *s3Client) exists(ctx context.Context, bucket, key string) (bool, error) {
	resp, err := c.do(ctx, http.MethodHead, bucket, key, nil, nil)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK, nil
}

// Upload puts a file into a company's bucket the way a colleague would, after
// the estate was built.
func (e *Estate) Upload(ctx context.Context, ep *Endpoints, tenant, key, contentType string, body []byte) error {
	t, ok := ep.Tenants[tenant]
	if ep.Minio == nil || !ok || t.Bucket == "" {
		return fmt.Errorf("the estate has no bucket for %s", tenant)
	}
	c := &s3Client{endpoint: ep.Minio.Endpoint, access: ep.Minio.RootUser, secret: ep.Minio.RootPassword, hc: &http.Client{Timeout: 60 * time.Second}}
	return c.put(ctx, t.Bucket, key, contentType, "", body)
}
