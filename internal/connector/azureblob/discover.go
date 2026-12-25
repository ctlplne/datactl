package azureblob

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const cursorPrefix = "azb1:"

// cursor is the resume point. Containers are visited in name order, so
// everything before Container is finished. Marker is the service's opaque
// continuation token for the container's listing.
type cursor struct {
	Container string `json:"c,omitempty"`
	Marker    string `json:"m,omitempty"`
	Started   bool   `json:"s,omitempty"`
	Done      bool   `json:"d,omitempty"`
}

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok {
		return cursor{}, errors.New("azureblob: unreadable discovery cursor; start a full listing")
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &cur) != nil || len(b) > 4096 {
		return cursor{}, errors.New("azureblob: unreadable discovery cursor; start a full listing")
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// escapeID escapes what would make an object ID ambiguous.
func escapeID(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '%' || r == '?' || r == '#' || r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "%%%02X", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *session) containerID(container string) string {
	return "azblob://" + s.set.account + "/" + container
}

func (s *session) objectID(container, name, suffix string) string {
	id := s.containerID(container) + "/" + escapeID(name)
	if suffix != "" {
		id += "?" + suffix
	}
	return id
}

type containerInfo struct {
	name    string
	modTime time.Time
	prot    map[string]string
	state   connector.ObjectState
	note    string
	err     error
}

// containers lists the containers in scope in name order. A configured name
// that cannot be read is returned with its state instead of being dropped.
func (s *session) containers(ctx context.Context, scope connector.Scope) ([]containerInfo, error) {
	var out []containerInfo
	if len(s.set.containers) > 0 {
		for _, n := range s.set.containers {
			if !scope.MayContain(n) {
				continue
			}
			out = append(out, s.containerProps(ctx, n))
		}
		return out, nil
	}
	marker := ""
	for {
		q := url.Values{"comp": {"list"}, "maxresults": {"5000"}, "include": {"metadata"}}
		if marker != "" {
			q.Set("marker", marker)
		}
		var page containerList
		if err := s.getXML(ctx, "ListContainers", call{method: http.MethodGet, base: s.set.blob, path: "/", query: q}, &page); err != nil {
			return nil, err
		}
		for _, c := range page.Containers {
			if c.Deleted || !scope.MayContain(c.Name) {
				continue
			}
			out = append(out, containerInfo{name: c.Name, modTime: parseTime(c.Properties.LastModified), prot: containerProtection(c), state: connector.StatePresent})
		}
		if page.NextMarker == "" {
			break
		}
		if page.NextMarker == marker {
			return nil, errors.New("azureblob ListContainers: service repeated its continuation token")
		}
		marker = page.NextMarker
	}
	slices.SortFunc(out, func(a, b containerInfo) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

func containerProtection(c containerXML) map[string]string {
	p := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			p[k] = v
		}
	}
	access := c.Properties.PublicAccess
	if access == "" {
		access = "none"
	}
	p["public_access"] = access
	set("immutability_policy", c.Properties.HasImmutabilityPolicy)
	set("legal_hold", c.Properties.HasLegalHold)
	set("immutable_storage_with_versioning", c.Properties.ImmutableWithVersioning)
	set("default_encryption_scope", c.Properties.DefaultEncryptionScope)
	set("deny_encryption_scope_override", c.Properties.DenyEncryptionScopeOverride)
	set("lease_state", c.Properties.LeaseState)
	return p
}

// containerProps reads one configured container.
func (s *session) containerProps(ctx context.Context, name string) containerInfo {
	ci := containerInfo{name: name, state: connector.StatePresent}
	resp, err := s.do(ctx, call{method: http.MethodGet, base: s.set.blob, path: blobPath(name, ""), query: url.Values{"restype": {"container"}}})
	if err != nil {
		ci.err = fmt.Errorf("azureblob container properties: %w", err)
		return ci
	}
	if resp.StatusCode/100 != 2 {
		e := readError(resp)
		ci.err = e.wrap("container properties")
		switch {
		case e.notFound():
			ci.state, ci.note = connector.StateDeleted, "the container no longer exists"
		case e.denied():
			ci.state, ci.note = connector.StateDenied, "the credential cannot read the container"
		case e.throttled():
			ci.state, ci.note = connector.StateThrottled, "the service kept refusing for load; retry later"
		}
		return ci
	}
	h := resp.Header
	resp.Body.Close()
	access := h.Get("x-ms-blob-public-access")
	if access == "" {
		access = "none"
	}
	ci.prot = map[string]string{"public_access": access}
	for k, hk := range map[string]string{"immutability_policy": "x-ms-has-immutability-policy", "legal_hold": "x-ms-has-legal-hold",
		"immutable_storage_with_versioning": "x-ms-immutable-storage-with-versioning-enabled", "default_encryption_scope": "x-ms-default-encryption-scope",
		"deny_encryption_scope_override": "x-ms-deny-encryption-scope-override", "lease_state": "x-ms-lease-state"} {
		if v := h.Get(hk); v != "" {
			ci.prot[k] = v
		}
	}
	ci.modTime = parseTime(h.Get("Last-Modified"))
	return ci
}

// Estimate reports the cost of a listing. The service has no cheap count.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	cs, err := s.containers(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Requests: int64(1 + len(cs))}, nil
}

// Discover emits containers and their blobs. Containers that cannot be listed
// are still reported, with the reason, so that absence is never read as emptiness.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	cs, err := s.containers(ctx, scope)
	if err != nil {
		return err
	}
	info, infoErr := s.account(ctx)
	acct := s.accountProtection(ctx, info, infoErr)
	for _, c := range cs {
		var cc cursor
		switch {
		case start.Container != "" && c.name < start.Container, start.Container == c.name && start.Done:
			continue
		case start.Container == c.name:
			cc = start
		default:
			cc = cursor{Container: c.name}
		}
		if err := s.discoverContainer(ctx, scope, c, cc, info.HNS, acct, emit, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverContainer(ctx context.Context, scope connector.Scope, c containerInfo, cc cursor, hns bool, acct map[string]string, emit func(connector.Object) error, checkpoint func(string) error) error {
	co := connector.Object{
		Ref:  connector.Ref{Account: s.set.account, Namespace: c.name, ID: s.containerID(c.name), Path: c.name},
		Kind: "bucket", Name: c.name, Modified: c.modTime, State: c.state, StateNote: c.note,
		Attributes: map[string]string{"hierarchical_namespace": strconv.FormatBool(hns)},
	}
	co.Protection = mergeMaps(acct, c.prot)
	resumed := cc.Started
	done := func() error { return checkpoint(cursor{Container: c.name, Done: true}.String()) }
	if c.err != nil || c.state != connector.StatePresent {
		if !resumed {
			if err := emit(co); err != nil {
				return err
			}
		}
		if c.state == connector.StateThrottled || c.state == connector.StatePresent {
			return c.err
		}
		return done()
	}
	first, perr := s.listBlobs(ctx, c.name, literalPrefix(c.name, scope), cc.Marker)
	if perr != nil {
		switch {
		case errors.Is(perr, connector.ErrDenied):
			co.State, co.StateNote = connector.StateDenied, "listing the container is not allowed for this credential"
		case errors.Is(perr, ErrThrottled):
			co.State, co.StateNote = connector.StateThrottled, "the service kept refusing for load; retry later"
		case errors.Is(perr, connector.ErrNotFound):
			co.State, co.StateNote = connector.StateDeleted, "the container no longer exists"
		default:
			return perr
		}
		if !resumed {
			if err := emit(co); err != nil {
				return err
			}
		}
		if co.State == connector.StateThrottled {
			return perr
		}
		return done()
	}
	if !resumed {
		if err := emit(co); err != nil {
			return err
		}
		cc.Started = true
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
	}
	cv := &converter{s: s, container: c.name, scope: scope, hns: hns, depth: s.set.folderDepth}
	pg := first
	prefix := literalPrefix(c.name, scope)
	for {
		for _, b := range pg.Blobs {
			if err := cv.handle(b, emit); err != nil {
				return err
			}
		}
		if pg.NextMarker == "" {
			return done()
		}
		if err := checkpoint(cursor{Container: c.name, Started: true, Marker: pg.NextMarker}.String()); err != nil {
			return err
		}
		if pg, perr = s.listBlobs(ctx, c.name, prefix, pg.NextMarker); perr != nil {
			return perr
		}
	}
}

func mergeMaps(a, b map[string]string) map[string]string {
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// literalPrefix is the longest name prefix shared by every include pattern of
// the container, so that the listing can ask for it and skip the rest.
func literalPrefix(container string, scope connector.Scope) string {
	if len(scope.Include) == 0 {
		return ""
	}
	var prefix string
	first := true
	for _, in := range scope.Include {
		in = strings.Trim(in, "/")
		var rest string
		switch {
		case in == container:
			return ""
		case strings.HasPrefix(in, container+"/"):
			rest = strings.TrimPrefix(in, container+"/")
		case strings.ContainsAny(strings.SplitN(in, "/", 2)[0], "*?["):
			return ""
		default:
			continue
		}
		if j := strings.IndexAny(rest, "*?["); j >= 0 {
			rest = rest[:j]
		}
		if first {
			prefix, first = rest, false
		} else {
			n := min(len(prefix), len(rest))
			i := 0
			for i < n && prefix[i] == rest[i] {
				i++
			}
			prefix = prefix[:i]
		}
		if prefix == "" {
			return ""
		}
	}
	return prefix
}

func (s *session) listBlobs(ctx context.Context, container, prefix, marker string) (blobList, error) {
	inc := []string{"metadata"}
	if s.set.listVersion {
		inc = append(inc, "versions")
	}
	if s.set.listDeleted {
		inc = append(inc, "deleted")
	}
	if s.set.listSnaps {
		inc = append(inc, "snapshots")
	}
	q := url.Values{"restype": {"container"}, "comp": {"list"}, "maxresults": {strconv.Itoa(s.set.pageSize)}, "include": {strings.Join(inc, ",")}}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if marker != "" {
		q.Set("marker", marker)
	}
	var page blobList
	if err := s.getXML(ctx, "ListBlobs", call{method: http.MethodGet, base: s.set.blob, path: blobPath(container, ""), query: q}, &page); err != nil {
		return page, err
	}
	if page.NextMarker != "" && page.NextMarker == marker {
		return page, errors.New("azureblob ListBlobs: service repeated its continuation token")
	}
	return page, nil
}

type converter struct {
	s           *session
	container   string
	scope       connector.Scope
	hns         bool
	depth       int
	lastFolders []string
}

func (cv *converter) handle(b blobXML, emit func(connector.Object) error) error {
	name := b.Name.String()
	if ok, _ := cv.scope.Match(cv.container + "/" + name); !ok {
		return nil
	}
	parent, err := cv.folders(name, emit)
	if err != nil {
		return err
	}
	return emit(cv.object(b, name, parent))
}

// folders reports name prefixes down to the configured depth on accounts that
// have no real folders. Names arrive in order, so the previous prefix at each
// depth is enough to know when a new one starts.
func (cv *converter) folders(name string, emit func(connector.Object) error) (string, error) {
	s := cv.s
	parent := s.containerID(cv.container)
	if cv.hns {
		if i := strings.LastIndex(strings.TrimSuffix(name, "/"), "/"); i >= 0 {
			return s.objectID(cv.container, name[:i], ""), nil
		}
		return parent, nil
	}
	if cv.depth == 0 {
		return parent, nil
	}
	elems := strings.Split(name, "/")
	for d := 1; d <= cv.depth && d < len(elems); d++ {
		p := strings.Join(elems[:d], "/") + "/"
		if len(cv.lastFolders) < d {
			cv.lastFolders = append(cv.lastFolders, "")
		}
		if cv.lastFolders[d-1] != p {
			cv.lastFolders[d-1] = p
			cv.lastFolders = cv.lastFolders[:d]
			if ok, _ := cv.scope.Match(cv.container + "/" + p); p != name && (ok || cv.scope.MayContain(cv.container+"/"+p)) {
				f := connector.Object{Ref: connector.Ref{Account: s.set.account, Namespace: cv.container, ID: s.objectID(cv.container, p, ""), Path: p},
					Parent: parent, Kind: "folder", Name: path.Base(p), State: connector.StatePresent}
				if err := emit(f); err != nil {
					return "", err
				}
			}
		}
		parent = s.objectID(cv.container, p, "")
	}
	return parent, nil
}

func (cv *converter) object(b blobXML, name, parent string) connector.Object {
	s := cv.s
	p := b.Properties
	size := parseSize(p.Length)
	kind := "file"
	if b.meta("hdi_isfolder") == "true" || (strings.HasSuffix(name, "/") && size == 0) {
		kind = "folder"
	}
	suffix, rev := "", ""
	etag := strings.Trim(p.ETag, `"`)
	switch {
	case b.Snapshot != "":
		suffix, rev = "snapshot="+b.Snapshot, "snapshot:"+b.Snapshot
	case b.VersionID != "" && (b.IsCurrent == nil || !*b.IsCurrent):
		suffix, rev = "versionid="+b.VersionID, "version:"+b.VersionID
	case etag != "":
		rev = "etag:" + etag
	}
	o := connector.Object{
		Ref:    connector.Ref{Account: s.set.account, Namespace: cv.container, ID: s.objectID(cv.container, name, suffix), Path: name, Revision: rev},
		Parent: parent, Kind: kind, Name: path.Base(strings.TrimSuffix(name, "/")), Size: size, MediaType: p.ContentType,
		Created: parseTime(p.Created), Modified: parseTime(p.LastModified), State: connector.StatePresent, Attributes: map[string]string{}, Protection: map[string]string{},
	}
	if kind == "folder" {
		o.Size = 0
	}
	if s.set.ownerKey != "" {
		o.Owner = b.meta(s.set.ownerKey)
	}
	if kind == "file" {
		o.Digest = md5Digest(p.ContentMD5)
	}
	set := func(m map[string]string, k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	set(o.Attributes, "etag", etag)
	set(o.Attributes, "blob_type", p.BlobType)
	set(o.Attributes, "access_tier", p.AccessTier)
	set(o.Attributes, "version_id", b.VersionID)
	set(o.Attributes, "snapshot", b.Snapshot)
	if b.IsCurrent != nil {
		o.Attributes["is_current_version"] = strconv.FormatBool(*b.IsCurrent)
	}
	switch {
	case p.CPKSHA256 != "":
		o.Protection["encryption"] = "customer-provided key (sha256 " + p.CPKSHA256 + ")"
	case p.EncryptionScope != "":
		o.Protection["encryption"] = "encryption scope " + p.EncryptionScope
	case strings.EqualFold(p.ServerEncrypted, "true"):
		o.Protection["encryption"] = "platform-managed or scope key (server encrypted)"
	case p.ServerEncrypted != "":
		o.Protection["encryption"] = "unknown: service reports not encrypted"
	}
	if p.ImmutabilityMode != "" || p.ImmutabilityUntil != "" {
		o.Protection["retention"] = strings.TrimSpace(p.ImmutabilityMode + " until " + p.ImmutabilityUntil)
	}
	set(o.Protection, "legal_hold", p.LegalHold)
	switch {
	case b.Deleted:
		o.State = connector.StateDeleted
		o.StateNote = "soft-deleted"
		if p.RemainingRetentionDays != "" {
			o.StateNote += ", " + p.RemainingRetentionDays + " retention days remain"
		}
	case p.CPKSHA256 != "":
		o.State, o.StateNote = connector.StateEncrypted, "encrypted with a customer-provided key that datactl does not hold"
	case strings.EqualFold(p.AccessTier, "Archive") && kind == "file":
		o.State = connector.StateUnsupported
		o.StateNote = "archived: rehydrate the blob before it can be read"
		if p.ArchiveStatus != "" {
			o.StateNote += " (" + p.ArchiveStatus + ")"
		}
	}
	return o
}
