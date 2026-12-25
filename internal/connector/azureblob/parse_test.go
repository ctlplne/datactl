package azureblob

import (
	"strings"
	"testing"
	"time"
)

func TestParseACL(t *testing.T) {
	got, err := parseACL("user::rwx,user:abc:r-x,group::r--,mask::rwx,other::---,default:user::rwx")
	if err != nil || len(got) != 6 || !got[5].Default || got[1].ID != "abc" || got[1].W || !got[1].X {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"user:rwx", "bogus::rwx", "user::rwz", "user::rw", "user:a:b:rwx"} {
		if _, err := parseACL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseSAS(t *testing.T) {
	i, err := parseSAS("?sv=2022-11-02&sp=rl&se=2030-01-02T03:04:05Z&sr=c&spr=https&sip=10.0.0.1&si=pol&sig=abc")
	if err != nil || i.Perms != "rl" || i.Expiry.Year() != 2030 || i.Resource != "c" || i.Policy != "pol" || i.IPRange != "10.0.0.1" {
		t.Fatalf("%+v %v", i, err)
	}
	if _, err := parseSAS("sv=1&sp=r"); err == nil {
		t.Fatal("a token without a signature was accepted")
	}
	if got := strings.Join(sasExcess(sasInfo{Perms: "rwdlxy"}), ","); got != "write (w),delete (d),permanent delete (x),permanent delete (y)" {
		t.Fatalf("excess = %s", got)
	}
}

func TestParseBlobListNames(t *testing.T) {
	var l blobList
	doc := `<EnumerationResults><Blobs><Blob><Name Encoded="true">a%20b%0A.txt</Name><Properties><Content-Length>12</Content-Length></Properties>
	<Metadata><Owner>pat</Owner><hdi_isfolder>true</hdi_isfolder></Metadata></Blob></Blobs><NextMarker>m</NextMarker></EnumerationResults>`
	if err := decodeXML([]byte(doc), &l); err != nil {
		t.Fatal(err)
	}
	b := l.Blobs[0]
	if b.Name.String() != "a b\n.txt" || b.meta("owner") != "pat" || b.meta("hdi_isfolder") != "true" || l.NextMarker != "m" {
		t.Fatalf("%+v", b)
	}
}

func TestTimesAndDigests(t *testing.T) {
	if parseTime("Mon, 02 Jan 2006 15:04:05 GMT").Year() != 2006 || parseTime("2030-01-02T03:04:05.1234567Z").Year() != 2030 || !parseTime("junk").IsZero() {
		t.Fatal("time parsing")
	}
	if md5Digest("1B2M2Y8AsgTpgAmY7PhCfg==") != "md5:d41d8cd98f00b204e9800998ecf8427e" || md5Digest("short") != "" {
		t.Fatal("md5 digest")
	}
	if !parseTime("2030-01-02T03:04:05Z").After(time.Now()) {
		t.Fatal("clock")
	}
}

func FuzzParseACL(f *testing.F) {
	f.Add("user::rwx,group::r-x,other::---")
	f.Add("default:user:x:rw-")
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseACL(s) })
}

func FuzzDecodeBlobList(f *testing.F) {
	f.Add(`<EnumerationResults><Blobs><Blob><Name>a</Name><Properties><Etag>x</Etag></Properties><Metadata><k>v</k></Metadata></Blob></Blobs><NextMarker>m</NextMarker></EnumerationResults>`)
	f.Add(`<EnumerationResults><Containers><Container><Name Encoded="true">%zz</Name></Container></Containers></EnumerationResults>`)
	f.Fuzz(func(t *testing.T, s string) {
		var l blobList
		_ = decodeXML([]byte(s), &l)
		var c containerList
		_ = decodeXML([]byte(s), &c)
		var si signedIdentifiers
		_ = decodeXML([]byte(s), &si)
		for _, b := range l.Blobs {
			_ = b.Name.String()
			_ = b.meta("owner")
		}
	})
}

func FuzzParseSASAndPaths(f *testing.F) {
	f.Add("sv=1&sp=r&sig=x", `{"paths":[{"name":"a","isDirectory":"true"}]}`)
	f.Fuzz(func(t *testing.T, sas, js string) {
		_, _ = parseSAS(sas)
		_, _ = parseDFSPaths([]byte(js))
		_ = tokenIdentity(sas)
		_ = actionMatch(sas, js)
	})
}
