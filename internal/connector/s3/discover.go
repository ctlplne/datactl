package s3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/ctlplne/datactl/internal/connector"
)

const cursorPrefix = "s3v1:"

// cursor is the resume point. Buckets are visited in name order, so everything
// before Bucket is finished. Inside a bucket After (listing by key) or
// KeyMarker and VersionMarker (listing versions) say where the next page
// starts.
type cursor struct {
	Bucket        string `json:"b"`
	Done          bool   `json:"d,omitempty"`
	Started       bool   `json:"s,omitempty"`
	Versions      bool   `json:"v,omitempty"`
	After         string `json:"a,omitempty"`
	KeyMarker     string `json:"k,omitempty"`
	VersionMarker string `json:"m,omitempty"`
}

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok || json.Unmarshal([]byte(body), &cur) != nil || cur.Bucket == "" {
		return cursor{}, errors.New("s3: unreadable discovery cursor; start a full listing")
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + string(b)
}

// rawEntry is one listed key or version before conversion.
type rawEntry struct {
	key          string
	size         int64
	etag         string
	modified     time.Time
	storageClass string
	versionID    string
	isLatest     bool
	deleteMarker bool
	owner        string
	checksum     string
	restore      *types.RestoreStatus
}

type page struct {
	entries []rawEntry
	next    cursor
	done    bool
}

func decodeKey(k string) (string, error) {
	d, err := url.QueryUnescape(k)
	if err != nil {
		return "", errors.New("key is not valid url encoding")
	}
	return d, nil
}

// objectID is the stable identifier. Characters that would make the version
// suffix ambiguous are escaped; ordinary keys, including Unicode, stay readable.
func objectID(bucket, key, version string) string {
	var b strings.Builder
	b.WriteString("s3://" + bucket + "/")
	if !utf8.ValidString(key) {
		b.WriteString(strings.ReplaceAll(url.PathEscape(key), "%2F", "/"))
	} else {
		for _, r := range key {
			if r == '%' || r == '?' || r == '#' || r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, "%%%02X", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	if version != "" {
		b.WriteString("?versionId=" + url.QueryEscape(version))
	}
	return b.String()
}

func bucketID(bucket string) string { return "s3://" + bucket }

// literalPrefix is the longest key prefix shared by every include pattern of
// the bucket, so the listing can ask for it and skip the rest server side.
func literalPrefix(bucket string, scope connector.Scope) string {
	if len(scope.Include) == 0 {
		return ""
	}
	var prefix string
	for i, in := range scope.Include {
		in = strings.Trim(in, "/")
		var rest string
		switch {
		case in == bucket:
			return ""
		case strings.HasPrefix(in, bucket+"/"):
			rest = strings.TrimPrefix(in, bucket+"/")
		case strings.ContainsAny(strings.SplitN(in, "/", 2)[0], "*?["):
			return ""
		default:
			continue // names another bucket
		}
		if j := strings.IndexAny(rest, "*?["); j >= 0 {
			rest = rest[:j]
		}
		if i == 0 || prefix == "" {
			prefix = rest
		} else {
			prefix = commonPrefix(prefix, rest)
		}
		if prefix == "" {
			return ""
		}
	}
	return prefix
}

func commonPrefix(a, b string) string {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return a[:i]
}

// Discover emits buckets and their objects. Buckets that cannot be listed are
// still reported, with the reason, so that absence is never read as emptiness.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	bs, err := s.buckets(ctx)
	if err != nil {
		return err
	}
	heads := 0
	for _, b := range bs {
		if !scope.MayContain(b.Name) {
			continue
		}
		var cc cursor
		switch {
		case start.Bucket != "" && b.Name < start.Bucket, start.Bucket == b.Name && start.Done:
			continue
		case start.Bucket == b.Name:
			cc = start
		default:
			cc = cursor{Bucket: b.Name}
		}
		if err := s.discoverBucket(ctx, scope, b, cc, &heads, emit, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverBucket(ctx context.Context, scope connector.Scope, b bucketInfo, cc cursor, heads *int, emit func(connector.Object) error, checkpoint func(string) error) error {
	c, regionErr := s.client(b.Region)
	bobj := connector.Object{
		Ref:  connector.Ref{Account: s.accountSnapshot(), Region: b.Region, Namespace: b.Name, ID: bucketID(b.Name), Path: b.Name},
		Kind: "bucket", Name: b.Name, Created: b.Created, State: connector.StatePresent, Owner: b.Owner,
		Attributes: map[string]string{"flavor": s.set.flavor},
	}
	if regionErr != nil {
		bobj.State, bobj.StateNote = connector.StateExcluded, "bucket is in region "+b.Region+", which is not in the configured regions"
		if cc.Started {
			return nil
		}
		return emit(bobj)
	}
	resumed := cc.Started
	var prot map[string]string
	var versioning string
	if resumed {
		// Protection was emitted before the interruption. Versioning decides
		// the listing mode and is fixed in the cursor.
		versioning = map[bool]string{true: "enabled", false: "disabled"}[cc.Versions]
	} else {
		prot, versioning = s.bucketProtection(ctx, c, b.Name)
		bobj.Protection = prot
		cc.Versions = s.set.listVersion && (versioning == "enabled" || versioning == "suspended")
	}
	prefix := literalPrefix(b.Name, scope)
	if !scope.MayContain(b.Name) {
		return nil
	}
	first, perr := s.listPage(ctx, c, b.Name, prefix, cc)
	if perr != nil {
		e := classify(errors.Unwrap(perr))
		switch {
		case errors.Is(perr, connector.ErrDenied):
			bobj.State, bobj.StateNote = connector.StateDenied, "listing the bucket is not allowed for this credential"
		case errors.Is(perr, ErrThrottled):
			bobj.State, bobj.StateNote = connector.StateThrottled, "the store kept refusing for load; retry later"
		case e.notFound():
			bobj.State, bobj.StateNote = connector.StateDeleted, "the bucket no longer exists"
		default:
			return perr
		}
		if !resumed {
			if err := emit(bobj); err != nil {
				return err
			}
		}
		if bobj.State == connector.StateThrottled {
			return perr
		}
		return checkpoint(cursor{Bucket: b.Name, Done: true}.String())
	}
	if !resumed {
		if err := emit(bobj); err != nil {
			return err
		}
		cc.Started = true
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
	}
	conv := &converter{s: s, c: c, b: b, prot: prot, scope: scope, folderDepth: s.set.folderDepth, versioning: versioning, heads: heads}
	pg := first
	for {
		for _, e := range pg.entries {
			if err := conv.handle(ctx, e, emit); err != nil {
				return err
			}
		}
		if pg.done {
			return checkpoint(cursor{Bucket: b.Name, Done: true}.String())
		}
		if err := checkpoint(pg.next.String()); err != nil {
			return err
		}
		if pg, perr = s.listPage(ctx, c, b.Name, prefix, pg.next); perr != nil {
			return perr
		}
	}
}

func (s *session) accountSnapshot() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account
}

// listPage reads one page. Memory is bounded by the page size.
func (s *session) listPage(ctx context.Context, c *awss3.Client, bucket, prefix string, cc cursor) (page, error) {
	var pg page
	pgSize := aws.Int32(int32(s.set.pageSize))
	var pre *string
	if prefix != "" {
		pre = aws.String(prefix)
	}
	if cc.Versions {
		in := &awss3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: pre, MaxKeys: pgSize, EncodingType: types.EncodingTypeUrl}
		if cc.KeyMarker != "" {
			in.KeyMarker = aws.String(cc.KeyMarker)
			if cc.VersionMarker != "" {
				in.VersionIdMarker = aws.String(cc.VersionMarker)
			}
		}
		r, err := c.ListObjectVersions(ctx, in)
		if err != nil {
			return pg, wrap("ListObjectVersions", err)
		}
		pg.entries = make([]rawEntry, 0, len(r.Versions)+len(r.DeleteMarkers))
		for _, v := range r.Versions {
			k, err := decodeKey(aws.ToString(v.Key))
			if err != nil {
				return pg, fmt.Errorf("s3 ListObjectVersions: %w", err)
			}
			pg.entries = append(pg.entries, rawEntry{key: k, size: aws.ToInt64(v.Size), etag: aws.ToString(v.ETag), modified: aws.ToTime(v.LastModified),
				storageClass: string(v.StorageClass), versionID: aws.ToString(v.VersionId), isLatest: aws.ToBool(v.IsLatest), owner: ownerText(v.Owner), checksum: algoText(v.ChecksumAlgorithm)})
		}
		for _, v := range r.DeleteMarkers {
			k, err := decodeKey(aws.ToString(v.Key))
			if err != nil {
				return pg, fmt.Errorf("s3 ListObjectVersions: %w", err)
			}
			pg.entries = append(pg.entries, rawEntry{key: k, modified: aws.ToTime(v.LastModified), versionID: aws.ToString(v.VersionId),
				isLatest: aws.ToBool(v.IsLatest), deleteMarker: true, owner: ownerText(v.Owner)})
		}
		if aws.ToBool(r.IsTruncated) {
			nk, err := decodeKey(aws.ToString(r.NextKeyMarker))
			if err != nil {
				return pg, fmt.Errorf("s3 ListObjectVersions: %w", err)
			}
			// Version markers are opaque and are not url-encoded.
			pg.next = cursor{Bucket: bucket, Started: true, Versions: true, KeyMarker: nk, VersionMarker: aws.ToString(r.NextVersionIdMarker)}
			if nk == "" || (nk == cc.KeyMarker && pg.next.VersionMarker == cc.VersionMarker) {
				return pg, errors.New("s3 ListObjectVersions: store returned no progress marker")
			}
		} else {
			pg.done = true
		}
		return pg, nil
	}
	in := &awss3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: pre, MaxKeys: pgSize, EncodingType: types.EncodingTypeUrl, FetchOwner: aws.Bool(true)}
	if s.set.isAWS() {
		in.OptionalObjectAttributes = []types.OptionalObjectAttributes{types.OptionalObjectAttributesRestoreStatus}
	}
	if cc.After != "" {
		in.StartAfter = aws.String(cc.After)
	}
	r, err := c.ListObjectsV2(ctx, in)
	if err != nil {
		return pg, wrap("ListObjectsV2", err)
	}
	pg.entries = make([]rawEntry, 0, len(r.Contents))
	for _, o := range r.Contents {
		k, err := decodeKey(aws.ToString(o.Key))
		if err != nil {
			return pg, fmt.Errorf("s3 ListObjectsV2: %w", err)
		}
		var algo string
		if len(o.ChecksumAlgorithm) > 0 {
			algo = string(o.ChecksumAlgorithm[0])
		}
		pg.entries = append(pg.entries, rawEntry{key: k, size: aws.ToInt64(o.Size), etag: aws.ToString(o.ETag), modified: aws.ToTime(o.LastModified),
			storageClass: string(o.StorageClass), isLatest: true, owner: ownerText(o.Owner), checksum: algo, restore: o.RestoreStatus})
	}
	if aws.ToBool(r.IsTruncated) && len(pg.entries) > 0 {
		pg.next = cursor{Bucket: bucket, Started: true, After: pg.entries[len(pg.entries)-1].key}
		// Start-after compares raw keys, so the last raw key is the resume point.
		if pg.next.After <= cc.After && cc.After != "" {
			return pg, errors.New("s3 ListObjectsV2: store returned keys out of order")
		}
	} else if aws.ToBool(r.IsTruncated) {
		return pg, errors.New("s3 ListObjectsV2: store reported more keys but returned none")
	} else {
		pg.done = true
	}
	return pg, nil
}

func ownerText(o *types.Owner) string {
	if o == nil {
		return ""
	}
	if n := aws.ToString(o.DisplayName); n != "" {
		return n
	}
	return aws.ToString(o.ID)
}

func algoText[T ~string](l []T) string {
	if len(l) == 0 {
		return ""
	}
	return string(l[0])
}

type converter struct {
	s           *session
	c           *awss3.Client
	b           bucketInfo
	prot        map[string]string
	scope       connector.Scope
	folderDepth int
	versioning  string
	heads       *int
	lastFolders []string
}

func (cv *converter) handle(ctx context.Context, e rawEntry, emit func(connector.Object) error) error {
	if ok, _ := cv.scope.Match(cv.b.Name + "/" + e.key); !ok {
		return nil
	}
	parent, err := cv.folders(e.key, emit)
	if err != nil {
		return err
	}
	o := cv.object(e, parent)
	if err := cv.enrich(ctx, e, &o); err != nil {
		return err
	}
	return emit(o)
}

// folders reports key prefixes down to the configured depth. Keys arrive in
// order, so remembering the previous prefix at each depth is enough.
func (cv *converter) folders(key string, emit func(connector.Object) error) (string, error) {
	parent := bucketID(cv.b.Name)
	if cv.folderDepth == 0 {
		return parent, nil
	}
	elems := strings.Split(key, "/")
	for d := 1; d <= cv.folderDepth && d < len(elems); d++ {
		p := strings.Join(elems[:d], "/") + "/"
		if len(cv.lastFolders) < d {
			cv.lastFolders = append(cv.lastFolders, "")
		}
		if cv.lastFolders[d-1] != p {
			cv.lastFolders[d-1] = p
			cv.lastFolders = cv.lastFolders[:d]
			// A zero-byte marker with this very key is emitted as the folder itself.
			if ok, _ := cv.scope.Match(cv.b.Name + "/" + p); p != key && (ok || cv.scope.MayContain(cv.b.Name+"/"+p)) {
				f := connector.Object{Ref: connector.Ref{Account: cv.s.accountSnapshot(), Region: cv.b.Region, Namespace: cv.b.Name, ID: objectID(cv.b.Name, p, ""), Path: p},
					Parent: parent, Kind: "folder", Name: path.Base(p), State: connector.StatePresent}
				if err := emit(f); err != nil {
					return "", err
				}
			}
		}
		parent = objectID(cv.b.Name, p, "")
	}
	return parent, nil
}

var archiveClasses = map[string]bool{"GLACIER": true, "DEEP_ARCHIVE": true}

func (cv *converter) object(e rawEntry, parent string) connector.Object {
	kind := "file"
	if strings.HasSuffix(e.key, "/") && e.size == 0 {
		kind = "folder" // zero-byte folder marker created by consoles
	}
	rev := ""
	switch {
	case e.versionID != "":
		rev = "version:" + e.versionID
	case e.etag != "":
		rev = "etag:" + strings.Trim(e.etag, `"`)
	}
	version := ""
	if cv.versioning == "enabled" || cv.versioning == "suspended" {
		version = e.versionID // only set when versions were listed
	}
	o := connector.Object{
		Ref:    connector.Ref{Account: cv.s.accountSnapshot(), Region: cv.b.Region, Namespace: cv.b.Name, ID: objectID(cv.b.Name, e.key, version), Path: e.key, Revision: rev},
		Parent: parent, Kind: kind, Name: path.Base(strings.TrimSuffix(e.key, "/")), Size: e.size, Modified: e.modified.UTC(), State: connector.StatePresent,
		Owner: e.owner, Attributes: map[string]string{},
	}
	if e.key == "" {
		o.Name = ""
	}
	if o.Kind == "file" {
		o.Digest = etagDigest(e.etag, cv.prot["encryption"])
	}
	if e.etag != "" {
		o.Attributes["etag"] = strings.Trim(e.etag, `"`)
	}
	if e.storageClass != "" {
		o.Attributes["storage_class"] = e.storageClass
	}
	if e.versionID != "" {
		o.Attributes["version_id"] = e.versionID
		o.Attributes["is_latest"] = strconv.FormatBool(e.isLatest)
	}
	if e.checksum != "" {
		o.Attributes["checksum_algorithm"] = e.checksum
	}
	switch {
	case e.deleteMarker:
		o.State, o.StateNote, o.Digest = connector.StateDeleted, "delete marker; the key has no readable current version", ""
		o.Attributes["delete_marker"] = "true"
	case archiveClasses[e.storageClass]:
		o.State = connector.StateUnsupported
		o.StateNote = "archived in " + e.storageClass + "; restore the object to read it"
		if e.restore != nil {
			switch {
			case aws.ToBool(e.restore.IsRestoreInProgress):
				o.StateNote += " (restore in progress)"
			case e.restore.RestoreExpiryDate != nil:
				o.State, o.StateNote = connector.StatePresent, ""
				o.Attributes["restored_until"] = e.restore.RestoreExpiryDate.UTC().Format(time.RFC3339)
			}
		}
	}
	return o
}

// etagDigest states what an ETag can and cannot prove. Only a single-part,
// unencrypted upload has an ETag that is the MD5 of the content.
func etagDigest(etag, bucketEncryption string) string {
	e := strings.Trim(etag, `"`)
	if e == "" {
		return ""
	}
	if i := strings.LastIndexByte(e, '-'); i > 0 {
		if _, err := strconv.Atoi(e[i+1:]); err == nil {
			return "etag-multipart:" + e
		}
	}
	if len(e) != 32 || strings.ContainsFunc(e, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
		return "etag-opaque:" + e
	}
	// An object may have been encrypted with KMS before or after the bucket
	// default changed. The listing cannot tell, so a KMS default is treated as
	// possibly encrypted rather than claiming a content hash.
	if strings.Contains(bucketEncryption, "kms") {
		return "etag-opaque:" + e
	}
	return "etag-md5:" + strings.ToLower(e)
}

// enrich spends the HEAD budget on owner metadata and on discovering
// objects that cannot be read.
func (cv *converter) enrich(ctx context.Context, e rawEntry, o *connector.Object) error {
	set := cv.s.set
	if e.deleteMarker || o.Kind != "file" || *cv.heads >= set.maxHead || o.State != connector.StatePresent {
		return nil
	}
	*cv.heads++
	in := &awss3.HeadObjectInput{Bucket: aws.String(cv.b.Name), Key: aws.String(e.key)}
	if e.versionID != "" && o.Ref.ID != objectID(cv.b.Name, e.key, "") {
		in.VersionId = aws.String(e.versionID)
	}
	r, err := cv.c.HeadObject(ctx, in)
	if err != nil {
		w := wrap("HeadObject", err)
		switch {
		case errors.Is(w, ErrKeyUnavailable):
			o.State, o.StateNote = connector.StateEncrypted, "encrypted with a key this credential cannot use"
		case errors.Is(w, connector.ErrDenied):
			o.State, o.StateNote = connector.StateDenied, "s3:GetObject is not allowed on this object"
		case errors.Is(w, ErrThrottled):
			o.State, o.StateNote = connector.StateThrottled, "the store refused the metadata request for load; retry later"
		case errors.Is(w, connector.ErrNotFound):
			o.State, o.StateNote = connector.StateDeleted, "the object disappeared during discovery"
		case errors.Is(w, context.Canceled), errors.Is(w, context.DeadlineExceeded):
			return w
		default:
			o.Attributes["head_error"] = reasonText(err)
		}
		return nil
	}
	if set.ownerKey != "" {
		for k, v := range r.Metadata { // the SDK lower-cases user metadata keys
			if strings.EqualFold(k, set.ownerKey) && v != "" {
				o.Owner = v
			}
		}
	}
	if r.ContentType != nil {
		o.MediaType = aws.ToString(r.ContentType)
	}
	if o.Protection == nil {
		o.Protection = map[string]string{}
	}
	enc := "none"
	switch {
	case r.SSECustomerAlgorithm != nil:
		enc = "sse-c"
	case r.ServerSideEncryption != "":
		enc = string(r.ServerSideEncryption)
		if id := aws.ToString(r.SSEKMSKeyId); id != "" {
			enc += ":" + id
		}
	}
	o.Protection["encryption"] = enc
	if enc != "none" && enc != string(types.ServerSideEncryptionAes256) {
		if strings.HasPrefix(o.Digest, "etag-md5:") {
			o.Digest = "etag-opaque:" + strings.TrimPrefix(o.Digest, "etag-md5:")
		}
	}
	if r.ObjectLockMode != "" {
		o.Protection["retention"] = string(r.ObjectLockMode)
		if r.ObjectLockRetainUntilDate != nil {
			o.Protection["retention"] += " until " + r.ObjectLockRetainUntilDate.UTC().Format(time.RFC3339)
		}
	}
	if r.ObjectLockLegalHoldStatus != "" {
		o.Protection["legal_hold"] = string(r.ObjectLockLegalHoldStatus)
	}
	if r.ArchiveStatus != "" {
		o.State, o.StateNote = connector.StateUnsupported, "archive access tier "+string(r.ArchiveStatus)+"; restore the object to read it"
	}
	if r.Restore != nil {
		o.Attributes["restore"] = aws.ToString(r.Restore)
	}
	return nil
}

// Estimate cannot count objects without listing them, so it only states the
// request cost of a full pass.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	bs, err := s.buckets(ctx)
	if err != nil {
		return connector.Estimate{}, err
	}
	n := 0
	for _, b := range bs {
		if scope.MayContain(b.Name) {
			n++
		}
	}
	// About a dozen configuration reads per bucket plus one listing page each;
	// every further 1000 keys cost one more request and are unknown here.
	return connector.Estimate{Requests: int64(n)*14 + 1}, nil
}
