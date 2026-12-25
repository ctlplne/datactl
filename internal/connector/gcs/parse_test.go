package gcs

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestMemberMapping(t *testing.T) {
	cases := map[string][3]string{
		"allUsers":                          {"gcs:allUsers", "anonymous", ""},
		"allAuthenticatedUsers":             {"gcs:allAuthenticatedUsers", "everyone", ""},
		"user:a@example.test":               {"gcs:user:a@example.test", "user", ""},
		"serviceAccount:s@p.iam.test":       {"gcs:serviceAccount:s@p.iam.test", "service", ""},
		"group:g@example.test":              {"gcs:group:g@example.test", "group", ""},
		"domain:example.test":               {"gcs:domain:example.test", "group", ""},
		"projectViewer:p":                   {"gcs:projectViewer:p", "group", ""},
		"principal://iam.example/x/subject": {"gcs:principal://iam.example/x/subject", "external", ""},
		"deleted:user:d@example.test?uid=1": {"gcs:deleted:user:d@example.test", "user", "deleted"},
	}
	for in, want := range cases {
		p := memberRef(in)
		if p.id != want[0] || p.kind != want[1] || (want[2] == "deleted") != p.disabled {
			t.Errorf("%s: %+v", in, p)
		}
	}
}

func TestEntityKinds(t *testing.T) {
	for in, want := range map[string]string{"allUsers": "anonymous", "user-a@x": "user", "group-g@x": "group", "domain-x.test": "group", "project-owners-1": "group", "weird": "external"} {
		if k, _ := entityKind(in); k != want {
			t.Errorf("%s = %s", in, k)
		}
	}
}

func TestDigests(t *testing.T) {
	if digestOf("1B2M2Y8AsgTpgAmY7PhCfg==", "") != "md5:d41d8cd98f00b204e9800998ecf8427e" || digestOf("", "AAAAAA==") != "crc32c:00000000" || digestOf("x", "y") != "" {
		t.Fatal("digests")
	}
	if hashHeader("crc32c=AAAAAA==, md5=1B2M2Y8AsgTpgAmY7PhCfg==") != "md5:d41d8cd98f00b204e9800998ecf8427e" || hashHeader("crc32c=AAAAAA==") != "crc32c:00000000" {
		t.Fatal("hash header")
	}
}

func TestParseImpersonationAnswer(t *testing.T) {
	tok, err := parseImpersonation(200, []byte(`{"accessToken":"a","expireTime":"2030-01-01T00:00:00Z"}`))
	if err != nil || tok.Value != "a" || tok.Expires.Year() != 2030 {
		t.Fatalf("%+v %v", tok, err)
	}
	if _, err := parseImpersonation(403, []byte(`{"error":{"message":"secret detail"}}`)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("%v", err)
	}
}

func TestErrorClassification(t *testing.T) {
	for _, c := range []struct {
		e    apiError
		want error
	}{
		{apiError{status: 403, reason: "forbidden"}, connector.ErrDenied},
		{apiError{status: 403, reason: "rateLimitExceeded"}, ErrThrottled},
		{apiError{status: 401, reason: "authError"}, ErrCredential},
		{apiError{status: 404, reason: "notFound"}, connector.ErrNotFound},
		{apiError{status: 412, reason: "conditionNotMet"}, ErrChanged},
		{apiError{status: 400, text: "the object is encrypted with a customer-supplied encryption key"}, ErrKeyUnavailable},
		{apiError{status: 400, reason: "cloudKmsKeyPermissionDenied"}, ErrKeyUnavailable},
	} {
		if err := c.e.wrap("op"); !strings.Contains(err.Error(), "op") || !errorsIs(err, c.want) {
			t.Errorf("%+v -> %v", c.e, err)
		}
	}
	if err := (apiError{status: 403, reason: "forbidden"}).wrap("op"); errorsIs(err, connector.ErrNotFound) {
		t.Fatal("permission loss looks like deletion")
	}
}

func FuzzDecodeListings(f *testing.F) {
	f.Add(`{"items":[{"name":"a","size":"1","generation":"2","customerEncryption":{"keySha256":"x"},"acl":[{"entity":"allUsers","role":"READER"}]}],"nextPageToken":"t"}`)
	f.Add(`{"bindings":[{"role":"r","members":["a"],"condition":{"expression":"x"}}]}`)
	f.Fuzz(func(t *testing.T, s string) {
		var o objectList
		_ = decodeJSON([]byte(s), &o)
		var b bucketList
		_ = decodeJSON([]byte(s), &b)
		var p policyJSON
		_ = decodeJSON([]byte(s), &p)
		var fl folderList
		_ = decodeJSON([]byte(s), &fl)
		for _, it := range o.Items {
			cv := &converter{s: &session{set: &settings{}}, bucket: "b"}
			_ = cv.object(it, "", false)
		}
		for _, it := range b.Items {
			_ = protection(it)
		}
		for _, m := range p.Bindings {
			for _, x := range m.Members {
				_ = memberRef(x)
			}
		}
		_ = jwtClaim(s, "sub")
		_, _ = parseImpersonation(200, []byte(s))
	})
}
