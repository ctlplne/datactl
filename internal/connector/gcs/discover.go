package gcs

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

	"github.com/ctlplne/datactl/internal/connector"
)

const cursorPrefix = "gcs1:"

// Discovery of a bucket has phases: managed folders are read before the bucket
// is reported, then folders of a hierarchical namespace, objects and
// soft-deleted objects. Buckets are visited in name order.
const (
	phaseFolders = "f"
	phaseObjects = "o"
	phaseDeleted = "s"
)

type cursor struct {
	Bucket  string `json:"b,omitempty"`
	Phase   string `json:"p,omitempty"`
	Token   string `json:"t,omitempty"`
	Started bool   `json:"s,omitempty"`
	Done    bool   `json:"d,omitempty"`
}

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok {
		return cursor{}, errors.New("gcs: unreadable discovery cursor; start a full listing")
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &cur) != nil {
		return cursor{}, errors.New("gcs: unreadable discovery cursor; start a full listing")
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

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

func bucketID(bucket string) string { return "gs://" + bucket }

func objectID(bucket, name, suffix string) string {
	id := bucketID(bucket) + "/" + escapeID(name)
	if suffix != "" {
		id += "?" + suffix
	}
	return id
}

type bucketInfo struct {
	name  string
	j     bucketJSON
	known bool // metadata was read
	state connector.ObjectState
	note  string
	err   error
}

func (s *session) projectQuery() url.Values { return url.Values{"project": {s.set.project}} }

// buckets lists the buckets in scope in name order. A configured name that
// cannot be read is returned with its state instead of being dropped.
func (s *session) buckets(ctx context.Context, scope connector.Scope) ([]bucketInfo, error) {
	var out []bucketInfo
	if len(s.set.buckets) > 0 {
		for _, n := range s.set.buckets {
			if !scope.MayContain(n) {
				continue
			}
			bi := bucketInfo{name: n, state: connector.StatePresent}
			err := s.getJSON(ctx, "GetBucket", call{method: http.MethodGet, base: s.set.api, path: bucketPath(n)}, &bi.j)
			switch {
			case err == nil:
				bi.known = true
			case errors.Is(err, connector.ErrNotFound):
				bi.state, bi.note, bi.err = connector.StateDeleted, "the service reports no bucket of this name", err
			case errors.Is(err, connector.ErrDenied):
				bi.state, bi.note, bi.err = connector.StateDenied, "the credential cannot read the bucket's settings", err
			case errors.Is(err, ErrThrottled):
				bi.state, bi.note, bi.err = connector.StateThrottled, "the service kept refusing for load; retry later", err
			default:
				return nil, err
			}
			out = append(out, bi)
		}
		return out, nil
	}
	tok := ""
	for pages := 0; pages < 10000; pages++ {
		q := s.projectQuery()
		q.Set("maxResults", "1000")
		if tok != "" {
			q.Set("pageToken", tok)
		}
		var page bucketList
		if err := s.getJSON(ctx, "ListBuckets", call{method: http.MethodGet, base: s.set.api, path: "/storage/v1/b", query: q}, &page); err != nil {
			return nil, err
		}
		for _, b := range page.Items {
			if scope.MayContain(b.Name) {
				out = append(out, bucketInfo{name: b.Name, j: b, known: true, state: connector.StatePresent})
			}
		}
		if page.NextPageToken == "" {
			break
		}
		if page.NextPageToken == tok {
			return nil, errors.New("gcs ListBuckets: service repeated its page token")
		}
		tok = page.NextPageToken
	}
	slices.SortFunc(out, func(a, b bucketInfo) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// protection turns bucket metadata into protection facts. A fact the API did
// not return is "unsupported" or "unknown", never "off".
func protection(b bucketJSON) map[string]string {
	p := map[string]string{}
	switch {
	case b.Encryption != nil && b.Encryption.DefaultKMSKeyName != "":
		p["encryption"] = "customer-managed key " + b.Encryption.DefaultKMSKeyName
	default:
		p["encryption"] = "google-managed key"
	}
	p["versioning"] = strconv.FormatBool(b.Versioning != nil && b.Versioning.Enabled)
	if b.RetentionPolicy != nil && b.RetentionPolicy.RetentionPeriod != "" {
		lock := "unlocked"
		if b.RetentionPolicy.IsLocked {
			lock = "locked"
		}
		p["retention"] = b.RetentionPolicy.RetentionPeriod + " seconds, " + lock
	} else {
		p["retention"] = "none"
	}
	n := 0
	if b.Lifecycle != nil {
		n = len(b.Lifecycle.Rule)
	}
	p["lifecycle_policy"] = fmt.Sprintf("%d rules", n)
	switch {
	case b.SoftDeletePolicy == nil:
		p["soft_delete"] = "unknown: not reported"
	case b.SoftDeletePolicy.Seconds == "0":
		p["soft_delete"] = "disabled"
	default:
		p["soft_delete"] = "enabled, " + b.SoftDeletePolicy.Seconds + " seconds"
	}
	ubla, pap := "unknown: not reported", "unknown: not reported"
	if b.IAMConfiguration != nil {
		if b.IAMConfiguration.UBLA != nil {
			ubla = strconv.FormatBool(b.IAMConfiguration.UBLA.Enabled)
		}
		if b.IAMConfiguration.PAP != "" {
			pap = b.IAMConfiguration.PAP
		}
	}
	p["uniform_bucket_level_access"], p["public_access_prevention"] = ubla, pap
	p["location"] = b.Location
	p["location_type"] = b.LocationType
	replication := "none"
	switch strings.ToLower(b.LocationType) {
	case "dual-region", "multi-region":
		replication = strings.ToLower(b.LocationType)
		if b.RPO != "" {
			replication += ", rpo " + b.RPO
		}
	case "":
		replication = "unknown: not reported"
	}
	p["replication"] = replication
	p["hierarchical_namespace"] = strconv.FormatBool(b.HNS != nil && b.HNS.Enabled)
	if b.Logging != nil && b.Logging.LogBucket != "" {
		p["access_logging"] = "to gs://" + b.Logging.LogBucket
	} else {
		p["access_logging"] = "none"
	}
	if b.IPFilter != nil && b.IPFilter.Mode != "" {
		p["public_network_access"] = "ip filter " + b.IPFilter.Mode
	} else {
		p["public_network_access"] = "not restricted by the bucket; VPC Service Controls are set on the organisation and are not read"
	}
	p["autoclass"] = strconv.FormatBool(b.Autoclass != nil && b.Autoclass.Enabled)
	return p
}

func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	bs, err := s.buckets(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Requests: int64(1 + len(bs))}, nil
}

// Discover emits buckets and their folders and objects. Buckets that cannot
// be read are still reported with the reason, so that absence is never read
// as emptiness.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	bs, err := s.buckets(ctx, scope)
	if err != nil {
		return err
	}
	for _, b := range bs {
		var cc cursor
		switch {
		case start.Bucket != "" && b.name < start.Bucket, start.Bucket == b.name && start.Done:
			continue
		case start.Bucket == b.name:
			cc = start
		default:
			cc = cursor{Bucket: b.name}
		}
		if err := s.discoverBucket(ctx, scope, b, cc, emit, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverBucket(ctx context.Context, scope connector.Scope, b bucketInfo, cc cursor, emit func(connector.Object) error, checkpoint func(string) error) error {
	bo := connector.Object{
		Ref:  connector.Ref{Region: b.j.Location, Namespace: b.name, ID: bucketID(b.name), Path: b.name},
		Kind: "bucket", Name: b.name, Created: parseTime(b.j.TimeCreated), Modified: parseTime(b.j.Updated), State: b.state, StateNote: b.note,
		Attributes: map[string]string{"storage_class": b.j.StorageClass},
	}
	resumed := cc.Started
	done := func() error { return checkpoint(cursor{Bucket: b.name, Done: true}.String()) }
	if !b.known {
		if !resumed {
			if err := emit(bo); err != nil {
				return err
			}
		}
		if b.state == connector.StateThrottled {
			return b.err
		}
		return done()
	}
	prot := protection(b.j)
	s.mu.Lock()
	s.prot[b.name] = prot
	s.mu.Unlock()
	hns := b.j.HNS != nil && b.j.HNS.Enabled
	var managed []string
	if !resumed {
		// Managed folders are read first so that the bucket can say how many exist.
		if hns {
			prot["managed_folders"] = "unsupported: hierarchical namespace buckets have folders instead"
		} else {
			var err error
			if managed, err = s.managedFolders(ctx, b.name); err != nil {
				prot["managed_folders"] = unknownReason(err)
			} else {
				prot["managed_folders"] = strconv.Itoa(len(managed))
			}
		}
	}
	bo.Protection = prot
	// Probe the listing before reporting the bucket so a refusal is its state.
	pageSize := strconv.Itoa(s.set.pageSize)
	if cc.Phase == "" {
		cc.Phase = phaseFolders
		if !hns {
			cc.Phase = phaseObjects
		}
	}
	var firstPage *objectList
	if cc.Phase == phaseObjects || !resumed && hns {
		pg, err := s.listObjects(ctx, b.name, literalPrefix(b.name, scope), cc.Token, pageSize, false)
		if err != nil {
			switch {
			case errors.Is(err, connector.ErrDenied):
				bo.State, bo.StateNote = connector.StateDenied, "listing the bucket is not allowed for this credential"
			case errors.Is(err, ErrThrottled):
				bo.State, bo.StateNote = connector.StateThrottled, "the service kept refusing for load; retry later"
			case errors.Is(err, connector.ErrNotFound):
				bo.State, bo.StateNote = connector.StateDeleted, "the service reports no bucket of this name"
			default:
				return err
			}
			if !resumed {
				if err := emit(bo); err != nil {
					return err
				}
			}
			if bo.State == connector.StateThrottled {
				return err
			}
			return done()
		}
		firstPage = &pg
	}
	if !resumed {
		if err := emit(bo); err != nil {
			return err
		}
		for _, m := range managed {
			if ok, _ := scope.Match(b.name + "/" + m); !ok && !scope.MayContain(b.name+"/"+m) {
				continue
			}
			f := connector.Object{Ref: connector.Ref{Region: b.j.Location, Namespace: b.name, ID: objectID(b.name, m, ""), Path: m}, Parent: bucketID(b.name),
				Kind: "folder", Name: path.Base(m), State: connector.StatePresent, Attributes: map[string]string{"managed_folder": "true"}}
			if err := emit(f); err != nil {
				return err
			}
		}
		cc.Started = true
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
	}
	cv := &converter{s: s, bucket: b.name, region: b.j.Location, scope: scope, hns: hns, depth: s.set.folderDepth, prot: prot}
	for _, phase := range []string{phaseFolders, phaseObjects, phaseDeleted} {
		if phase < cc.Phase || phase == phaseFolders && !hns || phase == phaseDeleted && !s.set.listDeleted {
			continue
		}
		tok := ""
		if phase == cc.Phase {
			tok = cc.Token
		}
		for {
			var next string
			var err error
			switch phase {
			case phaseFolders:
				next, err = s.folderPage(ctx, cv, tok, emit)
			default:
				pg := firstPage
				if pg == nil || phase != phaseObjects || tok != cc.Token || firstPage == nil {
					var l objectList
					if l, err = s.listObjects(ctx, b.name, literalPrefix(b.name, scope), tok, pageSize, phase == phaseDeleted); err != nil {
						return err
					}
					pg = &l
				}
				firstPage = nil
				for _, o := range pg.Items {
					if err = cv.handle(o, phase == phaseDeleted, emit); err != nil {
						return err
					}
				}
				next = pg.NextPageToken
			}
			if err != nil {
				return err
			}
			if next == "" {
				break
			}
			if err := checkpoint(cursor{Bucket: b.name, Phase: phase, Token: next, Started: true}.String()); err != nil {
				return err
			}
			tok = next
		}
		if n := nextPhase(phase); n != "" {
			if err := checkpoint(cursor{Bucket: b.name, Phase: n, Started: true}.String()); err != nil {
				return err
			}
		}
	}
	return done()
}

func nextPhase(p string) string {
	switch p {
	case phaseFolders:
		return phaseObjects
	case phaseObjects:
		return phaseDeleted
	}
	return ""
}

func unknownReason(err error) string {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return "unknown: access denied"
	case errors.Is(err, ErrThrottled):
		return "unknown: throttled"
	case errors.Is(err, connector.ErrNotFound):
		return "unsupported: not available for this bucket"
	case errors.Is(err, ErrCredential):
		return "unknown: credential rejected"
	}
	return "unknown: could not be read"
}

// maxManaged bounds the managed folders held in memory per bucket.
const maxManaged = 20000

func (s *session) managedFolders(ctx context.Context, bucket string) ([]string, error) {
	var out []string
	tok := ""
	for pages := 0; pages < 1000; pages++ {
		q := url.Values{"pageSize": {"1000"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		var l folderList
		if err := s.getJSON(ctx, "ListManagedFolders", call{method: http.MethodGet, base: s.set.api, path: bucketPath(bucket, "managedFolders"), query: q}, &l); err != nil {
			return nil, err
		}
		for _, it := range l.Items {
			if len(out) >= maxManaged {
				return out, fmt.Errorf("gcs ListManagedFolders: %w: more than %d managed folders", connector.ErrIncomplete, maxManaged)
			}
			out = append(out, it.Name)
		}
		if l.NextPageToken == "" || l.NextPageToken == tok {
			break
		}
		tok = l.NextPageToken
	}
	slices.Sort(out)
	return out, nil
}

func (s *session) folderPage(ctx context.Context, cv *converter, tok string, emit func(connector.Object) error) (string, error) {
	q := url.Values{"pageSize": {strconv.Itoa(s.set.pageSize)}}
	if tok != "" {
		q.Set("pageToken", tok)
	}
	var l folderList
	if err := s.getJSON(ctx, "ListFolders", call{method: http.MethodGet, base: s.set.api, path: bucketPath(cv.bucket, "folders"), query: q}, &l); err != nil {
		return "", err
	}
	for _, it := range l.Items {
		if ok, _ := cv.scope.Match(cv.bucket + "/" + it.Name); !ok && !cv.scope.MayContain(cv.bucket+"/"+it.Name) {
			continue
		}
		parent := bucketID(cv.bucket)
		if p := parentFolder(it.Name); p != "" {
			parent = objectID(cv.bucket, p, "")
		}
		f := connector.Object{Ref: connector.Ref{Region: cv.region, Namespace: cv.bucket, ID: objectID(cv.bucket, it.Name, ""), Path: it.Name}, Parent: parent,
			Kind: "folder", Name: path.Base(it.Name), State: connector.StatePresent, Attributes: map[string]string{"hierarchical_namespace": "true"}}
		if err := emit(f); err != nil {
			return "", err
		}
	}
	if l.NextPageToken != "" && l.NextPageToken == tok {
		return "", errors.New("gcs ListFolders: service repeated its page token")
	}
	return l.NextPageToken, nil
}

// parentFolder returns the folder that holds name, with its trailing slash.
func parentFolder(name string) string {
	t := strings.TrimSuffix(name, "/")
	if i := strings.LastIndexByte(t, '/'); i >= 0 {
		return t[:i+1]
	}
	return ""
}

func literalPrefix(bucket string, scope connector.Scope) string {
	if len(scope.Include) == 0 {
		return ""
	}
	var prefix string
	first := true
	for _, in := range scope.Include {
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

const listFields = "items(name,generation,size,md5Hash,crc32c,etag,timeCreated,updated,timeDeleted,softDeleteTime,hardDeleteTime,storageClass,contentType,kmsKeyName,customerEncryption,retentionExpirationTime,eventBasedHold,temporaryHold,metadata,retention),nextPageToken"

func (s *session) listObjects(ctx context.Context, bucket, prefix, tok, pageSize string, softDeleted bool) (objectList, error) {
	q := url.Values{"maxResults": {pageSize}, "fields": {listFields}}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if tok != "" {
		q.Set("pageToken", tok)
	}
	if s.set.listVersion {
		q.Set("versions", "true")
	}
	if softDeleted {
		q.Set("softDeleted", "true")
	}
	var l objectList
	if err := s.getJSON(ctx, "ListObjects", call{method: http.MethodGet, base: s.set.api, path: bucketPath(bucket, "o"), query: q}, &l); err != nil {
		return l, err
	}
	if l.NextPageToken != "" && l.NextPageToken == tok {
		return l, errors.New("gcs ListObjects: service repeated its page token")
	}
	return l, nil
}

type converter struct {
	s           *session
	bucket      string
	region      string
	scope       connector.Scope
	hns         bool
	depth       int
	prot        map[string]string
	lastFolders []string
}

func (cv *converter) handle(o objectJSON, deleted bool, emit func(connector.Object) error) error {
	if ok, _ := cv.scope.Match(cv.bucket + "/" + o.Name); !ok {
		return nil
	}
	parent, err := cv.folders(o.Name, emit)
	if err != nil {
		return err
	}
	return emit(cv.object(o, parent, deleted))
}

func (cv *converter) folders(name string, emit func(connector.Object) error) (string, error) {
	parent := bucketID(cv.bucket)
	if cv.hns {
		if p := parentFolder(name); p != "" {
			return objectID(cv.bucket, p, ""), nil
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
			if ok, _ := cv.scope.Match(cv.bucket + "/" + p); p != name && (ok || cv.scope.MayContain(cv.bucket+"/"+p)) {
				f := connector.Object{Ref: connector.Ref{Region: cv.region, Namespace: cv.bucket, ID: objectID(cv.bucket, p, ""), Path: p}, Parent: parent,
					Kind: "folder", Name: path.Base(p), State: connector.StatePresent}
				if err := emit(f); err != nil {
					return "", err
				}
			}
		}
		parent = objectID(cv.bucket, p, "")
	}
	return parent, nil
}

func (cv *converter) object(o objectJSON, parent string, deleted bool) connector.Object {
	size := parseSize(o.Size)
	kind := "file"
	if strings.HasSuffix(o.Name, "/") && size == 0 {
		kind = "folder"
	}
	live := o.TimeDeleted == "" && !deleted
	suffix, rev := "", "generation:"+o.Generation
	if !live {
		suffix, rev = "generation="+o.Generation, "version:"+o.Generation
	}
	obj := connector.Object{
		Ref:    connector.Ref{Region: cv.region, Namespace: cv.bucket, ID: objectID(cv.bucket, o.Name, suffix), Path: o.Name, Revision: rev},
		Parent: parent, Kind: kind, Name: path.Base(strings.TrimSuffix(o.Name, "/")), Size: size, MediaType: o.ContentType,
		Created: parseTime(o.TimeCreated), Modified: parseTime(o.Updated), State: connector.StatePresent, Attributes: map[string]string{}, Protection: map[string]string{},
	}
	if kind == "folder" {
		obj.Size = 0
	} else {
		obj.Digest = digestOf(o.MD5, o.CRC32C)
	}
	if cv.s.set.ownerKey != "" {
		obj.Owner = o.Metadata[cv.s.set.ownerKey]
	}
	set := func(m map[string]string, k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	set(obj.Attributes, "generation", o.Generation)
	set(obj.Attributes, "etag", o.ETag)
	set(obj.Attributes, "storage_class", o.StorageClass)
	obj.Attributes["live"] = strconv.FormatBool(live)
	switch {
	case o.CSEK != nil:
		obj.Protection["encryption"] = "customer-supplied key (sha256 " + o.CSEK.SHA256 + ")"
	case o.KMSKeyName != "":
		obj.Protection["encryption"] = "customer-managed key " + o.KMSKeyName
	default:
		obj.Protection["encryption"] = "google-managed key"
	}
	switch {
	case o.Retention != nil && o.Retention.Mode != "":
		obj.Protection["retention"] = strings.TrimSpace(o.Retention.Mode + " until " + o.Retention.Until)
	case o.RetentionExpiration != "":
		obj.Protection["retention"] = "until " + o.RetentionExpiration
	}
	if o.EventHold || o.TempHold {
		obj.Protection["legal_hold"] = fmt.Sprintf("event_based=%t temporary=%t", o.EventHold, o.TempHold)
	}
	switch {
	case deleted || o.SoftDeleteTime != "":
		obj.State, obj.StateNote = connector.StateDeleted, "soft-deleted: not live, held by the soft-delete policy"
		if o.HardDeleteTime != "" {
			obj.StateNote += " until " + o.HardDeleteTime
		}
	case o.CSEK != nil:
		obj.State, obj.StateNote = connector.StateEncrypted, "encrypted with a customer-supplied key that datactl does not hold"
	}
	return obj
}
