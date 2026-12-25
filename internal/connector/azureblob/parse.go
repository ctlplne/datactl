package azureblob

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The types in this file are what the REST documentation says the service
// returns. They are decoded defensively: every field is optional, sizes are
// bounded by the body limit, and failures never repeat the document.

type containerList struct {
	NextMarker string         `xml:"NextMarker"`
	Containers []containerXML `xml:"Containers>Container"`
}

type containerXML struct {
	Name       string `xml:"Name"`
	Deleted    bool   `xml:"Deleted"`
	Properties struct {
		LastModified                string `xml:"Last-Modified"`
		LeaseState                  string `xml:"LeaseState"`
		PublicAccess                string `xml:"PublicAccess"`
		HasImmutabilityPolicy       string `xml:"HasImmutabilityPolicy"`
		HasLegalHold                string `xml:"HasLegalHold"`
		DefaultEncryptionScope      string `xml:"DefaultEncryptionScope"`
		DenyEncryptionScopeOverride string `xml:"DenyEncryptionScopeOverride"`
		ImmutableWithVersioning     string `xml:"ImmutableStorageWithVersioningEnabled"`
		RemainingRetentionDays      string `xml:"RemainingRetentionDays"`
	} `xml:"Properties"`
}

type blobList struct {
	NextMarker string    `xml:"NextMarker"`
	Blobs      []blobXML `xml:"Blobs>Blob"`
}

type xmlName struct {
	Encoded bool   `xml:"Encoded,attr"`
	Value   string `xml:",chardata"`
}

func (n xmlName) String() string {
	if n.Encoded {
		if v, err := url.PathUnescape(n.Value); err == nil {
			return v
		}
	}
	return n.Value
}

type blobXML struct {
	Name           xmlName `xml:"Name"`
	Deleted        bool    `xml:"Deleted"`
	Snapshot       string  `xml:"Snapshot"`
	VersionID      string  `xml:"VersionId"`
	IsCurrent      *bool   `xml:"IsCurrentVersion"`
	HasVersionOnly bool    `xml:"HasVersionsOnly"`
	Properties     struct {
		Created                string `xml:"Creation-Time"`
		LastModified           string `xml:"Last-Modified"`
		ETag                   string `xml:"Etag"`
		Length                 string `xml:"Content-Length"`
		ContentType            string `xml:"Content-Type"`
		ContentMD5             string `xml:"Content-MD5"`
		BlobType               string `xml:"BlobType"`
		AccessTier             string `xml:"AccessTier"`
		ArchiveStatus          string `xml:"ArchiveStatus"`
		ServerEncrypted        string `xml:"ServerEncrypted"`
		CPKSHA256              string `xml:"CustomerProvidedKeySha256"`
		EncryptionScope        string `xml:"EncryptionScope"`
		ImmutabilityUntil      string `xml:"ImmutabilityPolicyUntilDate"`
		ImmutabilityMode       string `xml:"ImmutabilityPolicyMode"`
		LegalHold              string `xml:"LegalHold"`
		RemainingRetentionDays string `xml:"RemainingRetentionDays"`
		DeletedTime            string `xml:"DeletedTime"`
	} `xml:"Properties"`
	Metadata struct {
		Items []metaItem `xml:",any"`
	} `xml:"Metadata"`
}

type metaItem struct {
	Name  string `xml:"-"`
	Value string `xml:",chardata"`
}

// UnmarshalXML keeps the element name, which is the metadata key.
func (m *metaItem) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	m.Name = start.Name.Local
	var v string
	if err := d.DecodeElement(&v, &start); err != nil {
		return err
	}
	m.Value = v
	return nil
}

func (b blobXML) meta(key string) string {
	for _, it := range b.Metadata.Items {
		if strings.EqualFold(it.Name, key) {
			return it.Value
		}
	}
	return ""
}

func parseTime(v string) time.Time {
	for _, layout := range []string{http1123, time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

const http1123 = "Mon, 02 Jan 2006 15:04:05 GMT"

func parseSize(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// md5Digest turns Content-MD5 (base64) into the digest form of Object.Digest.
func md5Digest(v string) string {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != 16 {
		return ""
	}
	return "md5:" + hex.EncodeToString(b)
}

// signedIdentifiers is the body of Get Container ACL.
type signedIdentifiers struct {
	Items []struct {
		ID           string `xml:"Id"`
		Start        string `xml:"AccessPolicy>Start"`
		Expiry       string `xml:"AccessPolicy>Expiry"`
		Permission   string `xml:"AccessPolicy>Permission"`
		HasAccessTag bool   `xml:"-"`
	} `xml:"SignedIdentifier"`
}

// serviceProperties is the part of Get Blob Service Properties that is read.
type serviceProperties struct {
	DeleteRetention struct {
		Enabled string `xml:"Enabled"`
		Days    string `xml:"Days"`
	} `xml:"DeleteRetentionPolicy"`
	StaticWebsite struct {
		Enabled string `xml:"Enabled"`
	} `xml:"StaticWebsite"`
	Logging struct {
		Read, Write, Delete string
	} `xml:"Logging"`
}

// dfsPaths is the JSON of List Paths.
type dfsPaths struct {
	Paths []struct {
		Name        string `json:"name"`
		IsDirectory string `json:"isDirectory"`
		Owner       string `json:"owner"`
		Group       string `json:"group"`
		Permissions string `json:"permissions"`
		Length      string `json:"contentLength"`
		ETag        string `json:"etag"`
	} `json:"paths"`
}

func parseDFSPaths(b []byte) (dfsPaths, error) {
	var p dfsPaths
	if err := json.Unmarshal(b, &p); err != nil {
		return p, errors.New("malformed json")
	}
	return p, nil
}

// aclEntry is one entry of a POSIX style ACL as Data Lake writes it.
type aclEntry struct {
	Default bool
	Type    string // user, group, mask or other
	ID      string // object ID, empty for the owner, the owning group, mask and other
	R, W, X bool
}

// parseACL reads "user::rwx,user:<oid>:r-x,group::r-x,mask::rwx,other::---,default:user::rwx".
func parseACL(s string) ([]aclEntry, error) {
	var out []aclEntry
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		var e aclEntry
		if rest, ok := strings.CutPrefix(part, "default:"); ok {
			e.Default, part = true, rest
		}
		f := strings.Split(part, ":")
		if len(f) != 3 {
			return nil, errors.New("unreadable ACL entry")
		}
		switch f[0] {
		case "user", "group", "mask", "other":
		default:
			return nil, errors.New("unreadable ACL entry")
		}
		e.Type, e.ID = f[0], f[1]
		bits := f[2]
		if len(bits) != 3 || !strings.ContainsRune("r-", rune(bits[0])) || !strings.ContainsRune("w-", rune(bits[1])) || !strings.ContainsRune("x-t", rune(bits[2])) {
			return nil, errors.New("unreadable ACL permissions")
		}
		e.R, e.W, e.X = bits[0] == 'r', bits[1] == 'w', bits[2] == 'x'
		out = append(out, e)
	}
	return out, nil
}

// sasInfo is what a SAS token says about itself. Nothing else of it is kept.
type sasInfo struct {
	Perms    string
	Services string // account SAS: ss
	Resource string // service SAS: sr
	Expiry   time.Time
	Start    time.Time
	Protocol string
	Policy   string // stored access policy identifier (si)
	IPRange  string
	Version  string
	Delegate bool // user delegation (skoid present)
}

func parseSAS(token string) (sasInfo, error) {
	v, err := url.ParseQuery(strings.TrimPrefix(strings.TrimSpace(token), "?"))
	if err != nil || v.Get("sig") == "" {
		return sasInfo{}, errors.New("not a SAS token")
	}
	return sasInfo{Perms: v.Get("sp"), Services: v.Get("ss"), Resource: v.Get("sr"), Expiry: parseTime(v.Get("se")), Start: parseTime(v.Get("st")),
		Protocol: v.Get("spr"), Policy: v.Get("si"), IPRange: v.Get("sip"), Version: v.Get("sv"), Delegate: v.Get("skoid") != ""}, nil
}
