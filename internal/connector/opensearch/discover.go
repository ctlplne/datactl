package opensearch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
)

// Bounds of one listing.
const (
	maxIndices     = 20000
	maxColumns     = 5000
	maxDepth       = 20
	maxAttachments = 100 // binary values that are listed as files, per index
)

// Kinds of object.
const (
	kindCluster    = "cluster"
	kindIndex      = "index"
	kindStream     = "data_stream"
	kindAlias      = "alias"
	kindRepository = "snapshot_repository"
	kindFile       = "file"
)

// Columns that the connector adds to what the mapping names.
const (
	columnID       = "_id"
	columnUnmapped = "_unmapped"
)

type session struct {
	set settings
	cfg connector.Config
	c   *client

	uuid, name, version string
	elastic             bool

	mu    sync.Mutex
	notes []string
}

func (s *session) Close() error { s.c.close(); return nil }

func (s *session) note(n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.notes, n) && len(s.notes) < 50 {
		s.notes = append(s.notes, n)
	}
}

// Notes implements connector.Noter.
func (s *session) Notes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.notes)
}

func (s *session) product() string {
	if s.elastic {
		return "Elasticsearch"
	}
	return "OpenSearch"
}

func (s *session) root(ctx context.Context) error {
	var r struct {
		Name    string `json:"cluster_name"`
		UUID    string `json:"cluster_uuid"`
		Version struct {
			Distribution string `json:"distribution"`
			Number       string `json:"number"`
		} `json:"version"`
		Tagline string `json:"tagline"`
	}
	if err := s.c.get(ctx, "/", nil, &r); err != nil {
		return err
	}
	switch {
	case r.Version.Distribution == "opensearch":
	case r.Version.Distribution == "" && r.Tagline == "You Know, for Search":
		s.elastic = true
	default:
		return errors.New("opensearch: the server does not answer as OpenSearch or Elasticsearch")
	}
	if r.UUID == "" || r.UUID == "_na_" {
		return errors.New("opensearch: the cluster has not formed and has no identifier yet")
	}
	s.uuid, s.name, s.version = r.UUID, r.Name, r.Version.Number
	return nil
}

// Identifiers. An index keeps its identifier when it is made again under the
// same name; its revision then changes.
func (s *session) clusterID() string { return "search:" + s.uuid }
func (s *session) indexID(name string) string {
	return s.clusterID() + "/index/" + name
}
func (s *session) streamID(name string) string {
	return s.clusterID() + "/stream/" + name
}
func (s *session) aliasID(name string) string { return s.clusterID() + "/alias/" + name }
func (s *session) repoID(name string) string  { return s.clusterID() + "/repository/" + name }

// indexInfo is one index or data stream that is in scope.
type indexInfo struct {
	name    string
	kind    string // kindIndex or kindStream
	id      string
	uuid    string
	docs    int64
	bytes   int64
	closed  bool
	health  string
	backing []string // of a data stream
	aliases []string
}

type aliasInfo struct {
	name     string
	members  []string // index or stream names
	filtered bool
}

type inventory struct {
	indices []*indexInfo // indices and data streams, sorted by name
	aliases []aliasInfo
}

func (s *session) listInventory(ctx context.Context, scope connector.Scope) (*inventory, error) {
	var rows []struct {
		Health string `json:"health"`
		Status string `json:"status"`
		Index  string `json:"index"`
		UUID   string `json:"uuid"`
		Docs   string `json:"docs.count"`
		Size   string `json:"store.size"`
	}
	if err := s.c.get(ctx, "/_cat/indices", url.Values{"format": {"json"}, "bytes": {"b"}, "expand_wildcards": {"open,closed"}}, &rows); err != nil {
		return nil, err
	}
	var streams struct {
		Streams []struct {
			Name    string `json:"name"`
			Hidden  bool   `json:"hidden"`
			Indices []struct {
				Name string `json:"index_name"`
			} `json:"indices"`
		} `json:"data_streams"`
	}
	if err := s.c.get(ctx, "/_data_stream", nil, &streams); err != nil {
		return nil, fmt.Errorf("list data streams: %w", err)
	}
	var aliases map[string]struct {
		Aliases map[string]struct {
			Filter json.RawMessage `json:"filter"`
		} `json:"aliases"`
	}
	if err := s.c.get(ctx, "/_alias", nil, &aliases); err != nil {
		return nil, fmt.Errorf("list aliases: %w", err)
	}
	wanted := func(name string) bool {
		return !strings.HasPrefix(name, ".") && slices.ContainsFunc(s.set.indices, func(p string) bool { return glob(p, name) }) &&
			allows(scope, name)
	}
	byName := map[string]*indexInfo{}
	backing := map[string]*indexInfo{}
	out := &inventory{}
	add := func(i *indexInfo) {
		byName[i.name] = i
		out.indices = append(out.indices, i)
	}
	for _, d := range streams.Streams {
		if d.Hidden || !wanted(d.Name) {
			for _, b := range d.Indices {
				backing[b.Name] = nil // never listed on its own
			}
			continue
		}
		i := &indexInfo{name: d.Name, kind: kindStream, id: s.streamID(d.Name)}
		for _, b := range d.Indices {
			i.backing = append(i.backing, b.Name)
			backing[b.Name] = i
		}
		add(i)
	}
	for _, r := range rows {
		docs, _ := strconv.ParseInt(r.Docs, 10, 64)
		size, _ := strconv.ParseInt(r.Size, 10, 64)
		if stream, ok := backing[r.Index]; ok {
			if stream != nil {
				stream.docs, stream.bytes, stream.uuid = stream.docs+docs, stream.bytes+size, stream.uuid+r.UUID
			}
			continue
		}
		if wanted(r.Index) {
			add(&indexInfo{name: r.Index, kind: kindIndex, id: s.indexID(r.Index), uuid: r.UUID, docs: docs, bytes: size, closed: r.Status == "close", health: r.Health})
		}
	}
	if len(out.indices) > maxIndices {
		return nil, fmt.Errorf("more than %d indices are in scope; narrow the setting indices", maxIndices)
	}
	sort.Slice(out.indices, func(i, j int) bool { return out.indices[i].name < out.indices[j].name })
	members := map[string]*aliasInfo{}
	for index, v := range aliases {
		target := byName[index]
		if stream := backing[index]; stream != nil {
			target = stream
		}
		if target == nil {
			continue
		}
		for name, a := range v.Aliases {
			if strings.HasPrefix(name, ".") {
				continue
			}
			x := members[name]
			if x == nil {
				x = &aliasInfo{name: name}
				members[name] = x
			}
			if !slices.Contains(x.members, target.name) {
				x.members = append(x.members, target.name)
			}
			x.filtered = x.filtered || len(a.Filter) > 0
			if !slices.Contains(target.aliases, name) {
				target.aliases = append(target.aliases, name)
			}
		}
	}
	for _, x := range members {
		slices.Sort(x.members)
		out.aliases = append(out.aliases, *x)
	}
	sort.Slice(out.aliases, func(i, j int) bool { return out.aliases[i].name < out.aliases[j].name })
	for _, i := range out.indices {
		slices.Sort(i.aliases)
	}
	return out, nil
}

// property is one field of a mapping.
type property struct {
	Type       string              `json:"type"`
	Properties map[string]property `json:"properties"`
	Fields     map[string]property `json:"fields"`
	Enabled    *json.RawMessage    `json:"enabled"`
	Dynamic    *json.RawMessage    `json:"dynamic"`
}

type mapping struct {
	types    map[string]string // field path to type
	unmapped bool              // documents can hold fields that the mapping does not name
	multi    int
	cut      bool
}

func (m *mapping) add(prefix string, p property, depth int) {
	if off := p.Enabled != nil && strings.Trim(string(*p.Enabled), `"`) == "false"; off {
		m.unmapped = true
		return
	}
	if p.Dynamic != nil && strings.Trim(string(*p.Dynamic), `"`) != "true" && strings.Trim(string(*p.Dynamic), `"`) != "strict" {
		m.unmapped = true
	}
	m.multi += len(p.Fields)
	switch {
	case len(p.Properties) > 0:
		if depth >= maxDepth {
			m.cut, m.unmapped = true, true
			return
		}
		for name, sub := range p.Properties {
			m.add(prefix+name+".", sub, depth+1)
		}
	case p.Type == "" || p.Type == "object" || p.Type == "nested":
		if prefix != "" {
			m.unmapped = true // an object with no named fields
		}
	case p.Type == "alias":
		// Another name of a field that is read under its own.
	case len(m.types) < maxColumns:
		m.types[strings.TrimSuffix(prefix, ".")] = p.Type
	default:
		m.cut, m.unmapped = true, true
	}
}

// readMapping merges the mappings of one index, or of the backing indices of a
// data stream.
func (s *session) readMapping(ctx context.Context, name string) (*mapping, error) {
	var out map[string]struct {
		Mappings property `json:"mappings"`
	}
	if err := s.c.get(ctx, "/"+url.PathEscape(name)+"/_mapping", nil, &out); err != nil {
		return nil, err
	}
	m := &mapping{types: map[string]string{}}
	for _, v := range out {
		m.add("", v.Mappings, 0)
	}
	return m, nil
}

func (m *mapping) columns() []connector.Column {
	names := make([]string, 0, len(m.types))
	for n := range m.types {
		names = append(names, n)
	}
	slices.Sort(names)
	out := []connector.Column{{Name: columnID, Type: "keyword"}}
	for _, n := range names {
		out = append(out, connector.Column{Name: n, Type: m.types[n], Nullable: true})
	}
	if m.unmapped {
		out = append(out, connector.Column{Name: columnUnmapped, Type: "json", Nullable: true, Comment: "fields of a document that the mapping does not name"})
	}
	return out
}

func (s *session) ref(id, path string) connector.Ref {
	return connector.Ref{ID: id, Path: path, Namespace: s.name}
}

// Discover lists the cluster, its indices and data streams, their aliases, the
// binary values that are read as files and the snapshot repositories. The
// cursor is the path of the last object that was emitted.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	inv, err := s.listInventory(ctx, scope)
	if err != nil {
		return err
	}
	n := 0
	put := func(o connector.Object) error {
		if o.Ref.Path <= cursor && cursor != "" {
			return nil
		}
		if err := emit(o); err != nil {
			return err
		}
		if n++; n%200 == 0 {
			return checkpoint(o.Ref.Path)
		}
		return nil
	}
	// Paths are ordered: "alias/", "index/" and "repository/" after the root.
	root := connector.Object{Ref: s.ref(s.clusterID(), ""), Kind: kindCluster, Name: s.name, State: connector.StatePresent,
		Attributes: map[string]string{"product": s.product(), "version": s.version}}
	if err := emit(root); err != nil {
		return err
	}
	for _, a := range inv.aliases {
		attr := map[string]string{"of": strings.Join(a.members, ",")}
		if a.filtered {
			attr["filtered"] = "true"
		}
		if err := put(connector.Object{Ref: s.ref(s.aliasID(a.name), "alias/"+a.name), Parent: s.clusterID(), Kind: kindAlias, Name: a.name,
			State: connector.StatePresent, Attributes: attr}); err != nil {
			return err
		}
	}
	for _, i := range inv.indices {
		o := connector.Object{Ref: s.ref(i.id, "index/"+i.name), Parent: s.clusterID(), Kind: i.kind, Name: i.name,
			Rows: i.docs, Size: i.bytes, State: connector.StatePresent, Attributes: map[string]string{}}
		if len(i.aliases) > 0 {
			o.Attributes["aliases"] = strings.Join(i.aliases, ",")
		}
		var binaries []string
		switch {
		case i.closed:
			o.State, o.StateNote = connector.StateUnreadable, "the index is closed, so its documents cannot be read"
		default:
			m, err := s.readMapping(ctx, i.name)
			switch {
			case errors.Is(err, connector.ErrDenied):
				o.State, o.StateNote = connector.StateDenied, "the mapping may not be read: "+err.Error()
			case errors.Is(err, connector.ErrNotFound):
				continue // deleted since it was listed
			case err != nil:
				o.State, o.StateNote = connector.StateUnreadable, "the mapping could not be read"
			default:
				o.Columns = m.columns()
				o.Ref.Revision = revision(i, o.Columns)
				for name, t := range m.types {
					if t == "binary" {
						binaries = append(binaries, name)
					}
				}
				if m.multi > 0 {
					o.Attributes["multi_fields"] = strconv.Itoa(m.multi)
				}
				if m.cut {
					o.Attributes["fields_cut"] = "true"
					s.note("an index has more fields than are listed one by one; the rest are read as unmapped fields")
				}
			}
		}
		if err := put(o); err != nil {
			return err
		}
		slices.Sort(binaries)
		if len(binaries) > 0 {
			if err := s.attachments(ctx, i, binaries, put); err != nil {
				return err
			}
		}
	}
	if err := s.repositories(ctx, put); err != nil {
		return err
	}
	return nil
}

// revision changes when documents, size, mapping or the index itself do.
func revision(i *indexInfo, cols []connector.Column) string {
	parts := []string{i.uuid, strconv.FormatInt(i.docs, 10), strconv.FormatInt(i.bytes, 10)}
	for _, c := range cols {
		parts = append(parts, c.Name, c.Type)
	}
	return digest(parts...)
}

// attachments lists binary values as files, so that the parser reads what is in
// them. Only a bounded number per index is listed.
func (s *session) attachments(ctx context.Context, i *indexInfo, fields []string, put func(connector.Object) error) error {
	// A binary field without doc values cannot be asked for by exists, so the
	// documents are taken as they come.
	hits, err := s.search(ctx, i.name, map[string]any{"size": maxAttachments, "_source": map[string]any{"includes": fields}, "sort": []any{"_doc"}})
	if errors.Is(err, connector.ErrDenied) {
		return nil // the index says that it is denied when it is read
	}
	if err != nil {
		return err
	}
	n := 0
	for _, h := range hits.Hits.Hits {
		values := map[string]any{}
		flatten("", h.Source, values, 0)
		for _, f := range fields {
			v, ok := values[f].(string)
			if !ok || n >= maxAttachments {
				continue
			}
			n++
			id := h.ID + "/" + f
			o := connector.Object{Ref: s.ref(i.id+"/doc/"+id, "index/"+i.name+"/"+id), Parent: i.id, Kind: kindFile, Name: f,
				Size: int64(base64.StdEncoding.DecodedLen(len(v))), State: connector.StatePresent}
			o.Ref.Revision = digest(v)
			if err := put(o); err != nil {
				return err
			}
		}
	}
	if int64(len(hits.Hits.Hits)) < i.docs {
		s.note("binary values are read as files from a bounded number of documents of each index")
	}
	return nil
}

// OpenObject implements connector.ObjectReader for one binary value.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var none connector.ObjectVersion
	rest, ok := strings.CutPrefix(ref.ID, s.clusterID()+"/")
	kind, rest, _ := strings.Cut(rest, "/")
	name, doc, found := strings.Cut(rest, "/doc/")
	cut := strings.LastIndexByte(doc, '/')
	if !ok || !found || cut < 0 || (kind != "index" && kind != "stream") {
		return nil, none, connector.ErrNotFound
	}
	id, field := doc[:cut], doc[cut+1:]
	hits, err := s.search(ctx, name, map[string]any{"size": 1, "query": map[string]any{"ids": map[string]any{"values": []string{id}}}, "_source": map[string]any{"includes": []string{field}}})
	if err != nil {
		return nil, none, err
	}
	if len(hits.Hits.Hits) == 0 {
		return nil, none, connector.ErrNotFound
	}
	values := map[string]any{}
	flatten("", hits.Hits.Hits[0].Source, values, 0)
	v, ok := values[field].(string)
	if !ok {
		return nil, none, connector.ErrNotFound
	}
	data, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		data = []byte(v) // not base64 after all
	}
	size := int64(len(data))
	if plan.MaxBytes > 0 && int64(len(data)) > plan.MaxBytes {
		data = data[:plan.MaxBytes]
	}
	return io.NopCloser(strings.NewReader(string(data))), connector.ObjectVersion{Revision: digest(v), Size: size}, nil
}

func (s *session) repositories(ctx context.Context, put func(connector.Object) error) error {
	var out map[string]struct {
		Type     string `json:"type"`
		Settings struct {
			Bucket    string `json:"bucket"`
			BasePath  string `json:"base_path"`
			Container string `json:"container"`
			Location  string `json:"location"`
			URL       string `json:"url"`
		} `json:"settings"`
	}
	err := s.c.get(ctx, "/_snapshot", nil, &out)
	if errors.Is(err, connector.ErrDenied) {
		s.note("snapshot repositories may not be listed, so copies of the data outside the cluster are unknown")
		return nil
	}
	if err != nil {
		return fmt.Errorf("list snapshot repositories: %w", err)
	}
	names := make([]string, 0, len(out))
	for n := range out {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		r := out[n]
		attr := map[string]string{"type": r.Type}
		for k, v := range map[string]string{"bucket": r.Settings.Bucket, "base_path": r.Settings.BasePath, "container": r.Settings.Container, "location": r.Settings.Location, "url": withoutSecrets(r.Settings.URL)} {
			if v != "" {
				attr[k] = v
			}
		}
		if err := put(connector.Object{Ref: s.ref(s.repoID(n), "repository/"+n), Parent: s.clusterID(), Kind: kindRepository, Name: n,
			State: connector.StatePresent, Attributes: attr}); err != nil {
			return err
		}
	}
	return nil
}

// withoutSecrets drops the parts of an address that can hold a credential.
func withoutSecrets(raw string) string {
	u, err := url.Parse(raw)
	if raw == "" || err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// Estimate counts what is in scope from the listing.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	inv, err := s.listInventory(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	e := connector.Estimate{Objects: int64(len(inv.indices) + len(inv.aliases) + 1), ObjectsKnown: true, BytesKnown: true, Requests: int64(len(inv.indices) + 4)}
	for _, i := range inv.indices {
		e.Bytes += i.bytes
	}
	return e, nil
}

func allows(scope connector.Scope, name string) bool {
	ok, _ := scope.Match(name)
	return ok
}
