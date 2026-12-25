package activity

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// s3Fields splits a server access log line. Quoted fields may hold spaces and
// the time is in brackets.
func s3Fields(s string) []string {
	var out []string
	for i := 0; i < len(s) && len(out) < 40; {
		switch s[i] {
		case ' ':
			i++
			continue
		case '"', '[':
			end := byte('"')
			if s[i] == '[' {
				end = ']'
			}
			j := i + 1
			for j < len(s) && s[j] != end {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			out = append(out, s[i+1:min(j, len(s))])
			i = j + 1
		default:
			j := strings.IndexByte(s[i:], ' ')
			if j < 0 {
				out = append(out, s[i:])
				return out
			}
			out = append(out, s[i:i+j])
			i += j
		}
	}
	return out
}

// s3Operation maps an access log operation such as REST.GET.OBJECT.
func s3Operation(op string) (action string, export bool) {
	parts := strings.Split(op, ".")
	if len(parts) < 3 {
		return "", false
	}
	verb, what := parts[1], parts[len(parts)-1]
	switch what {
	case "ACL", "BUCKETPOLICY", "OBJECT_ACL", "PUBLIC_ACCESS_BLOCK":
		if verb == "PUT" || verb == "DELETE" {
			return ActionShare, false
		}
		return ActionList, false
	case "OBJECT", "PART", "UPLOAD", "UPLOADS", "MULTI_OBJECT_DELETE", "OBJECT_GET":
		switch verb {
		case "GET":
			return ActionRead, what == "OBJECT"
		case "HEAD":
			return ActionList, false
		case "PUT", "POST", "COPY":
			if what == "MULTI_OBJECT_DELETE" {
				return ActionDelete, false
			}
			return ActionWrite, false
		case "DELETE":
			return ActionDelete, false
		}
	case "BUCKET", "BUCKETVERSIONS":
		if verb == "GET" || verb == "HEAD" {
			return ActionList, false
		}
		return ActionAdmin, false
	}
	if verb == "GET" || verb == "HEAD" {
		return ActionList, false
	}
	return ActionAdmin, false
}

// s3Who names a requester: an ARN, a canonical ID, or - for anybody.
func s3Who(requester string) Who {
	if requester == "-" || requester == "" {
		return Who{IDs: []string{"s3:anonymous"}, Name: "anonymous"}
	}
	w := Who{Name: clip(requester, 512)}
	if !strings.HasPrefix(requester, "arn:") {
		w.IDs = []string{"s3:canonical:" + requester}
		return w
	}
	w.IDs = []string{"s3:arn:" + requester}
	p := strings.SplitN(requester, ":", 6)
	if len(p) != 6 {
		return w
	}
	if rest, ok := strings.CutPrefix(p[5], "assumed-role/"); ok {
		// A session is the role that was assumed. A role with a path is found
		// by its name.
		name, _, _ := strings.Cut(rest, "/")
		w.IDs = append(w.IDs, "s3:arn:arn:"+p[1]+":iam::"+p[4]+":role/"+name)
		w.Name = clip("arn:"+p[1]+":iam::"+p[4]+":role/"+name, 512)
	}
	if p[5] == "root" {
		w.IDs = append(w.IDs, "s3:account:"+p[4])
	}
	return w
}

func s3What(bucket, key string) What {
	w := What{Namespace: bucket, Path: key}
	if bucket == "" {
		return What{}
	}
	if key == "" {
		w.IDs = []string{"s3://" + bucket}
	}
	return w
}

func parseS3Access(b []byte) (Parsed, error) {
	f := s3Fields(string(b))
	if len(f) < 17 {
		return Parsed{}, ProblemMalformed
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", f[2])
	if err != nil {
		return Parsed{}, ProblemMalformed
	}
	out := Parsed{At: at.UTC()}
	bucket, address, requester, request, op, key, status, code, sent := f[1], f[3], f[4], f[5], f[6], f[7], f[9], f[10], f[11]
	action, whole := s3Operation(op)
	if action == "" {
		return out, nil // lifecycle and other work of the store itself
	}
	if key == "-" {
		key = ""
	} else if k, err := url.QueryUnescape(key); err == nil {
		key = k
		// Older logs encode the key twice.
		if strings.Contains(key, "%") {
			if k, err := url.QueryUnescape(key); err == nil {
				key = k
			}
		}
	}
	st, _ := strconv.Atoi(status)
	ev := Event{At: out.At, Key: "s3/" + request + "/" + op + "/" + key, Ref: clip("request "+request, 100), Who: s3Who(requester), What: s3What(bucket, key),
		Action: action, Outcome: OutcomeSuccess, Native: clip(op, 60), Client: clip(f[16], 64), Address: clip(address, 64)}
	switch {
	case st == 403 || code == "AccessDenied":
		ev.Outcome = OutcomeDenied
	case st >= 400:
		return out, nil // nothing was used
	}
	if n, err := strconv.ParseInt(sent, 10, 64); err == nil && n > 0 && ev.Outcome == OutcomeSuccess && action == ActionRead {
		ev.Volume, ev.Unit, ev.Transfer = n, UnitBytes, whole
	}
	out.Events = []Event{ev}
	return out, nil
}

type cloudTrail struct {
	Time   string `json:"eventTime"`
	Source string `json:"eventSource"`
	Name   string `json:"eventName"`
	ID     string `json:"eventID"`
	User   struct {
		Type    string `json:"type"`
		ARN     string `json:"arn"`
		ID      string `json:"principalId"`
		Account string `json:"accountId"`
		Session struct {
			Issuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	IP      string `json:"sourceIPAddress"`
	Agent   string `json:"userAgent"`
	Request struct {
		Bucket string `json:"bucketName"`
		Key    string `json:"key"`
	} `json:"requestParameters"`
	Error      string `json:"errorCode"`
	RequestID  string `json:"requestID"`
	Additional struct {
		Out float64 `json:"bytesTransferredOut"`
	} `json:"additionalEventData"`
}

var trailNames = map[string]string{
	"GetObject": ActionRead, "GetObjectTorrent": ActionRead, "SelectObjectContent": ActionRead,
	"PutObject": ActionWrite, "CopyObject": ActionWrite, "CompleteMultipartUpload": ActionWrite, "UploadPart": ActionWrite, "CreateMultipartUpload": ActionWrite, "UploadPartCopy": ActionWrite, "RestoreObject": ActionWrite,
	"DeleteObject": ActionDelete, "DeleteObjects": ActionDelete, "DeleteBucket": ActionDelete,
	"PutObjectAcl": ActionShare, "PutBucketAcl": ActionShare, "PutBucketPolicy": ActionShare, "DeleteBucketPolicy": ActionShare, "PutBucketPublicAccessBlock": ActionShare, "DeleteBucketPublicAccessBlock": ActionShare,
	"HeadObject": ActionList, "HeadBucket": ActionList, "ListObjects": ActionList, "ListObjectsV2": ActionList, "ListObjectVersions": ActionList, "GetObjectAcl": ActionList, "GetObjectTagging": ActionList, "GetBucketAcl": ActionList, "GetBucketPolicy": ActionList,
}

func parseCloudTrail(b []byte) (Parsed, error) {
	if !shallow(b) {
		return Parsed{}, ProblemTooDeep
	}
	var x cloudTrail
	if json.Unmarshal(b, &x) != nil {
		return Parsed{}, ProblemMalformed
	}
	at, err := time.Parse(time.RFC3339, x.Time)
	if err != nil {
		return Parsed{}, ProblemMalformed
	}
	out := Parsed{At: at.UTC()}
	action := trailNames[x.Name]
	if x.Source != "s3.amazonaws.com" || action == "" {
		return out, nil
	}
	if x.ID == "" {
		return out, ProblemMalformed
	}
	requester := firstOf(x.User.ARN, x.User.ID)
	if x.User.Type == "AnonymousUser" || x.User.ID == "ANONYMOUS_PRINCIPAL" {
		requester = "-"
	}
	who := s3Who(requester)
	if issuer := x.User.Session.Issuer.ARN; issuer != "" {
		who.IDs = append(who.IDs, "s3:arn:"+issuer)
		who.Name = clip(issuer, 512)
	}
	ev := Event{At: out.At, Key: "trail/" + x.ID, Ref: clip("event "+x.ID, 100), Who: who, What: s3What(x.Request.Bucket, x.Request.Key), Action: action,
		Outcome: OutcomeSuccess, Native: clip(x.Name, 60), Client: clip(x.Agent, 64), Address: clip(x.IP, 64)}
	switch x.Error {
	case "":
	case "AccessDenied", "Client.UnauthorizedOperation":
		ev.Outcome = OutcomeDenied
	default:
		return out, nil
	}
	if x.Additional.Out > 0 && ev.Outcome == OutcomeSuccess && action == ActionRead {
		ev.Volume, ev.Unit, ev.Transfer = int64(x.Additional.Out), UnitBytes, true
	}
	out.Events = []Event{ev}
	return out, nil
}
