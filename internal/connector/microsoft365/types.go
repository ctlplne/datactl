package microsoft365

import (
	"net/url"
	"strings"
	"time"
)

// The fields of Graph resources that this connector reads.

type identity struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type driveItem struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	ETag     string    `json:"eTag"`
	CTag     string    `json:"cTag"`
	Created  time.Time `json:"createdDateTime"`
	Modified time.Time `json:"lastModifiedDateTime"`
	WebURL   string    `json:"webUrl"`
	File     *struct {
		MimeType string `json:"mimeType"`
		Hashes   struct {
			QuickXor string `json:"quickXorHash"`
			SHA256   string `json:"sha256Hash"`
		} `json:"hashes"`
	} `json:"file"`
	Folder  *struct{} `json:"folder"`
	Root    *struct{} `json:"root"`
	Deleted *struct{} `json:"deleted"`
	Package *struct{} `json:"package"`
	Malware *struct{} `json:"malware"`
	Parent  *struct {
		ID      string `json:"id"`
		DriveID string `json:"driveId"`
		SiteID  string `json:"siteId"`
		Path    string `json:"path"`
	} `json:"parentReference"`
	Publication *struct {
		Level string `json:"level"`
	} `json:"publication"`
	CreatedBy *struct {
		User *identity `json:"user"`
	} `json:"createdBy"`
	Download string `json:"@microsoft.graph.downloadUrl"`
}

// revision names the content of a file as precisely as the listing allows. The
// delta documentation says that OneDrive for Business leaves cTag out, so the
// content hash comes first and the eTag, which also moves with metadata, last.
// A want of "" takes the best one there is; otherwise the same kind as want.
func (i *driveItem) revision(want string) string {
	kinds := []struct{ prefix, value string }{{"q:", ""}, {"c:", i.CTag}, {"e:", i.ETag}}
	if i.File != nil {
		kinds[0].value = i.File.Hashes.QuickXor
	}
	for _, k := range kinds {
		if k.value != "" && (want == "" || strings.HasPrefix(want, k.prefix)) {
			return k.prefix + k.value
		}
	}
	return ""
}

type site struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	WebURL      string `json:"webUrl"`
	Personal    bool   `json:"isPersonalSite"`
}

type drive struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"driveType"`
	WebURL string `json:"webUrl"`
}

type list struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	WebURL      string `json:"webUrl"`
	List        struct {
		Template string `json:"template"`
		Hidden   bool   `json:"hidden"`
	} `json:"list"`
}

type column struct {
	Name   string `json:"name"`
	Hidden bool   `json:"hidden"`
}

type listItem struct {
	ID     string         `json:"id"`
	Fields map[string]any `json:"fields"`
}

type user struct {
	ID      string `json:"id"`
	Name    string `json:"displayName"`
	UPN     string `json:"userPrincipalName"`
	Mail    string `json:"mail"`
	Type    string `json:"userType"`
	Enabled *bool  `json:"accountEnabled"`
}

type team struct {
	ID   string `json:"id"`
	Name string `json:"displayName"`
}

type channel struct {
	ID       string `json:"id"`
	Name     string `json:"displayName"`
	Type     string `json:"membershipType"`
	TenantID string `json:"tenantId"`
	WebURL   string `json:"webUrl"`
}

type chatMessage struct {
	ID       string     `json:"id"`
	ETag     string     `json:"etag"`
	Created  time.Time  `json:"createdDateTime"`
	Modified time.Time  `json:"lastModifiedDateTime"`
	Deleted  *time.Time `json:"deletedDateTime"`
	Type     string     `json:"messageType"`
	Subject  string     `json:"subject"`
	Body     struct {
		ContentType string `json:"contentType"`
		Content     string `json:"content"`
	} `json:"body"`
	Replies     []chatMessage `json:"replies"`
	RepliesNext string        `json:"replies@odata.nextLink"`
}

type mailFolder struct {
	ID       string `json:"id"`
	Name     string `json:"displayName"`
	Children int    `json:"childFolderCount"`
}

type mailMessage struct {
	ID        string    `json:"id"`
	ChangeKey string    `json:"changeKey"`
	Received  time.Time `json:"receivedDateTime"`
	Modified  time.Time `json:"lastModifiedDateTime"`
}

// Object IDs are built from the provider's own IDs, so that they survive
// renames and moves. Each part is escaped.
func (s *session) id(parts ...string) string {
	var b strings.Builder
	b.WriteString("m365://" + s.set.tenant)
	for _, p := range parts {
		b.WriteString("/" + url.PathEscape(p))
	}
	return b.String()
}

// parseID returns the parts of an object ID of this tenant.
func (s *session) parseID(id string) ([]string, bool) {
	rest, ok := strings.CutPrefix(id, "m365://"+s.set.tenant+"/")
	if !ok || len(id) > 4096 {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil || v == "" || v == "." || v == ".." {
			return nil, false
		}
		parts[i] = v
	}
	return parts, true
}

// label makes a provider name safe as one element of a path.
func label(name string) string {
	name = strings.ReplaceAll(strings.TrimSpace(name), "/", "_")
	if name == "" {
		return "_"
	}
	return name
}
