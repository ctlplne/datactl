package bigquery

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type tableRef struct {
	ProjectID string `json:"projectId"`
	DatasetID string `json:"datasetId"`
	TableID   string `json:"tableId"`
}

type field struct {
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Mode        string  `json:"mode"`
	Description string  `json:"description"`
	Fields      []field `json:"fields"`
	PolicyTags  *struct {
		Names []string `json:"names"`
	} `json:"policyTags"`
}

// tagged reports a policy tag on the field or on a field inside it.
func (f field) tagged(depth int) string {
	if f.PolicyTags != nil && len(f.PolicyTags.Names) > 0 {
		return f.PolicyTags.Names[0]
	}
	for _, c := range f.Fields {
		if depth < 15 {
			if t := c.tagged(depth + 1); t != "" {
				return t
			}
		}
	}
	return ""
}

type tableJSON struct {
	TableReference   tableRef          `json:"tableReference"`
	Type             string            `json:"type"`
	Description      string            `json:"description"`
	Labels           map[string]string `json:"labels"`
	NumRows          string            `json:"numRows"`
	NumBytes         string            `json:"numBytes"`
	CreationTime     string            `json:"creationTime"`
	LastModifiedTime string            `json:"lastModifiedTime"`
	ExpirationTime   string            `json:"expirationTime"`
	Etag             string            `json:"etag"`
	Schema           struct {
		Fields []field `json:"fields"`
	} `json:"schema"`
	External *struct {
		SourceFormat string   `json:"sourceFormat"`
		SourceURIs   []string `json:"sourceUris"`
		ConnectionID string   `json:"connectionId"`
	} `json:"externalDataConfiguration"`
	Biglake  *json.RawMessage `json:"biglakeConfiguration"`
	Snapshot *struct {
		Base tableRef `json:"baseTableReference"`
		Time string   `json:"snapshotTime"`
	} `json:"snapshotDefinition"`
	Clone *struct {
		Base tableRef `json:"baseTableReference"`
		Time string   `json:"cloneTime"`
	} `json:"cloneDefinition"`
}

type datasetJSON struct {
	Etag             string `json:"etag"`
	DatasetReference struct {
		DatasetID string `json:"datasetId"`
	} `json:"datasetReference"`
	Description        string            `json:"description"`
	Labels             map[string]string `json:"labels"`
	Location           string            `json:"location"`
	Type               string            `json:"type"`
	CreationTime       string            `json:"creationTime"`
	LastModifiedTime   string            `json:"lastModifiedTime"`
	MaxTimeTravelHours string            `json:"maxTimeTravelHours"`
	Access             []json.RawMessage `json:"access"`
	Linked             *struct {
		Source struct {
			ProjectID string `json:"projectId"`
			DatasetID string `json:"datasetId"`
		} `json:"sourceDataset"`
	} `json:"linkedDatasetSource"`
}

func ms(v string) time.Time {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(n).UTC()
}

func number(v string) int64 { n, _ := strconv.ParseInt(v, 10, 64); return n }

func (s *session) projectID() string { return "bigquery://" + s.set.project }
func (s *session) datasetID(d string) string {
	return s.projectID() + "/" + url.PathEscape(d)
}
func (s *session) tableID(d, t string) string { return s.datasetID(d) + "/" + url.PathEscape(t) }

func objectPath(parts ...string) string {
	p := make([]string, len(parts))
	for i, x := range parts {
		p[i] = strings.ReplaceAll(strings.ReplaceAll(x, "%", "%25"), "/", "%2F")
	}
	return strings.Join(p, "/")
}

func pathNames(p string) []string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(parts[i], "%2F", "/"), "%25", "%")
	}
	return parts
}

func (s *session) wanted(scope connector.Scope, d string) bool {
	return (len(s.set.datasets) == 0 || slices.Contains(s.set.datasets, d)) && scope.MayContain(objectPath(d))
}

// datasets lists the datasets in scope in the order of their IDs.
func (s *session) datasets(ctx context.Context, scope connector.Scope) ([]string, error) {
	var out []string
	err := pages(func(token string) (string, error) {
		q := url.Values{"maxResults": {"1000"}}
		if token != "" {
			q.Set("pageToken", token)
		}
		var page struct {
			Datasets []datasetJSON `json:"datasets"`
			Next     string        `json:"nextPageToken"`
		}
		if err := s.get(ctx, s.projectPath()+"/datasets", q, &page); err != nil {
			return "", err
		}
		for _, d := range page.Datasets {
			if id := d.DatasetReference.DatasetID; s.wanted(scope, id) {
				out = append(out, id)
			}
		}
		return page.Next, nil
	})
	slices.Sort(out)
	return out, err
}

func (s *session) dataset(ctx context.Context, d string) (datasetJSON, error) {
	var out datasetJSON
	err := s.get(ctx, s.datasetPath(d), url.Values{"accessPolicyVersion": {"3"}}, &out)
	return out, err
}

func (s *session) table(ctx context.Context, d, t string) (tableJSON, error) {
	var out tableJSON
	err := s.get(ctx, s.tablePath(d, t), nil, &out)
	return out, err
}

// listTables calls each with the IDs of one page of tables.
func (s *session) listTables(ctx context.Context, d, token string) (ids []string, next string, err error) {
	q := url.Values{"maxResults": {"500"}}
	if token != "" {
		q.Set("pageToken", token)
	}
	var page struct {
		Tables []struct {
			Ref tableRef `json:"tableReference"`
		} `json:"tables"`
		Next string `json:"nextPageToken"`
	}
	if err := s.get(ctx, s.datasetPath(d)+"/tables", q, &page); err != nil {
		return nil, "", err
	}
	for _, t := range page.Tables {
		ids = append(ids, t.Ref.TableID)
	}
	return ids, page.Next, nil
}

var tableKinds = map[string]string{"TABLE": "table", "VIEW": "view", "MATERIALIZED_VIEW": "materialized_view", "EXTERNAL": "external_table", "SNAPSHOT": "snapshot"}

func (s *session) tableObject(d string, t tableJSON) connector.Object {
	name := t.TableReference.TableID
	kind := tableKinds[t.Type]
	o := connector.Object{Ref: connector.Ref{Account: s.set.project, Namespace: d, ID: s.tableID(d, name), Path: objectPath(d, name),
		Revision: "modified:" + t.LastModifiedTime + ";type:" + t.Type + ";rows:" + t.NumRows}, Parent: s.datasetID(d), Kind: kind, Name: name,
		Rows: number(t.NumRows), Size: number(t.NumBytes), Created: ms(t.CreationTime), Modified: ms(t.LastModifiedTime), State: connector.StatePresent,
		Attributes: map[string]string{"description": t.Description}, Protection: map[string]string{}}
	if kind == "" {
		o.Kind, o.State, o.StateNote = "table", connector.StateUnsupported, "a type of table that this connector does not know"
	}
	if (kind == "view" || kind == "materialized_view" || kind == "external_table") && !s.set.queryViews {
		o.State, o.StateNote = connector.StateUnsupported, "it can only be read with a query, which is off (query_views)"
	}
	for k, v := range t.Labels {
		o.Attributes["label:"+k] = v
	}
	if t.ExpirationTime != "" {
		o.Attributes["expires"] = ms(t.ExpirationTime).Format(time.RFC3339)
	}
	if x := t.External; x != nil {
		o.Attributes["source_format"] = x.SourceFormat
		if x.ConnectionID != "" {
			o.Attributes["biglake"] = "true"
		}
		if len(x.SourceURIs) > 0 {
			u, _, _ := strings.Cut(x.SourceURIs[0], "?")
			o.Attributes["source_uri"] = u
		}
	}
	if t.Biglake != nil {
		o.Attributes["biglake"] = "true"
	}
	if x := t.Snapshot; x != nil {
		o.Attributes["snapshot_of"] = x.Base.DatasetID + "." + x.Base.TableID
		o.Attributes["snapshot_time"] = x.Time
	}
	if x := t.Clone; x != nil {
		o.Attributes["clone_of"] = x.Base.DatasetID + "." + x.Base.TableID
		o.Attributes["clone_time"] = x.Time
	}
	for _, f := range t.Schema.Fields {
		c := connector.Column{Name: f.Name, Type: f.Type, Nullable: f.Mode != "REQUIRED", Comment: f.Description}
		if f.Mode == "REPEATED" {
			c.Type = "ARRAY<" + f.Type + ">"
		}
		if tag := f.tagged(0); tag != "" {
			c.Masked = "policy tag " + tag
		}
		o.Columns = append(o.Columns, c)
	}
	return o
}

func (s *session) datasetObject(d string, j datasetJSON) connector.Object {
	o := connector.Object{Ref: connector.Ref{Account: s.set.project, Region: j.Location, Namespace: d, ID: s.datasetID(d), Path: objectPath(d)}, Parent: s.projectID(),
		Kind: "dataset", Name: d, Created: ms(j.CreationTime), Modified: ms(j.LastModifiedTime), State: connector.StatePresent,
		Attributes: map[string]string{"description": j.Description, "type": j.Type}, Protection: map[string]string{"location": j.Location}}
	if j.MaxTimeTravelHours != "" {
		o.Protection["time_travel"] = j.MaxTimeTravelHours + " hours: earlier versions can still be read"
	}
	if j.Linked != nil {
		o.Attributes["shared_in"] = "true"
		o.Attributes["linked_from"] = j.Linked.Source.ProjectID + "." + j.Linked.Source.DatasetID
	}
	for k, v := range j.Labels {
		o.Attributes["label:"+k] = v
	}
	return o
}

// state turns a refusal for one object into its state. Other errors end the
// listing.
func state(o *connector.Object, err error, what string) error {
	switch {
	case errors.Is(err, connector.ErrDenied):
		o.State, o.StateNote = connector.StateDenied, what+" is not allowed for this service account"
	case errors.Is(err, connector.ErrNotFound):
		o.State, o.StateNote = connector.StateDeleted, "the service reports nothing of this name"
	default:
		return err
	}
	return nil
}

const cursorPrefix = "bq1:"

type cursor struct {
	Dataset string `json:"d,omitempty"`
	Token   string `json:"t,omitempty"`
	Inside  bool   `json:"i,omitempty"`
	Done    bool   `json:"f,omitempty"`
}

var errCursor = errors.New("bigquery: unreadable discovery cursor; start a full listing")

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok || len(body) > 8000 {
		return cursor{}, errCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &cur) != nil {
		return cursor{}, errCursor
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Estimate counts the datasets only: the sizes of tables need a request each.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	ds, err := s.datasets(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Requests: int64(1 + 2*len(ds))}, nil
}

// Discover lists the project, its datasets in the order of their IDs with
// their tables, and Analytics Hub listings.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	ds, err := s.datasets(ctx, scope)
	if err != nil {
		return err
	}
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); o.Kind != "project" && !ok && !scope.MayContain(o.Ref.Path) {
			return nil
		}
		return emit(o)
	}
	if cur == "" {
		if err := send(connector.Object{Ref: connector.Ref{Account: s.set.project, ID: s.projectID(), Path: s.set.project}, Kind: "project", Name: s.set.project, State: connector.StatePresent}); err != nil {
			return err
		}
	}
	for _, d := range ds {
		if d < start.Dataset || d == start.Dataset && start.Done {
			continue
		}
		cc := cursor{Dataset: d}
		if d == start.Dataset {
			cc = start
		}
		if err := s.discoverDataset(ctx, d, cc, send, checkpoint); err != nil {
			return err
		}
		if err := checkpoint(cursor{Dataset: d, Done: true}.String()); err != nil {
			return err
		}
	}
	return s.discoverListings(ctx, send)
}

func (s *session) discoverDataset(ctx context.Context, d string, cc cursor, send func(connector.Object) error, checkpoint func(string) error) error {
	j, err := s.dataset(ctx, d)
	o := s.datasetObject(d, j)
	if err != nil {
		if err := state(&o, err, "reading the settings of the dataset"); err != nil {
			return err
		}
		return send(o)
	}
	ids, next, err := s.listTables(ctx, d, cc.Token)
	if err != nil {
		if err := state(&o, err, "listing the tables of the dataset"); err != nil {
			return err
		}
		return send(o)
	}
	if !cc.Inside {
		if err := send(o); err != nil {
			return err
		}
		cc.Inside = true
	}
	for range maxPages {
		for _, name := range ids {
			t, err := s.table(ctx, d, name)
			t.TableReference.TableID = name
			obj := s.tableObject(d, t)
			if err != nil {
				obj.Kind, obj.Ref.Revision = "table", ""
				if err := state(&obj, err, "reading the table"); err != nil {
					return err
				}
				if obj.State == connector.StateDeleted {
					continue
				}
			}
			if err := send(obj); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		cc.Token = next
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
		if ids, next, err = s.listTables(ctx, d, cc.Token); err != nil {
			return err
		}
		if next == cc.Token {
			return errors.New("bigquery: the service repeated its page token")
		}
	}
	return errors.New("bigquery: a dataset has too many pages of tables")
}

type listing struct {
	name, id, dataset, state string
}

// listings reads the Analytics Hub listings of the project in one location.
func (s *session) listings(ctx context.Context) ([]listing, error) {
	if s.set.hubLocation == "" {
		return nil, nil
	}
	var exchanges []string
	list := func(path string, each func([]byte) (string, error)) error {
		return pages(func(token string) (string, error) {
			q := url.Values{}
			if token != "" {
				q.Set("pageToken", token)
			}
			var raw json.RawMessage
			if err := s.do(ctx, call{method: http.MethodGet, base: s.set.hub, path: path, query: q, scope: scopeHub}, &raw); err != nil {
				return "", err
			}
			return each(raw)
		})
	}
	err := list("/v1/projects/"+url.PathEscape(s.set.project)+"/locations/"+url.PathEscape(s.set.hubLocation)+"/dataExchanges", func(b []byte) (string, error) {
		var page struct {
			Exchanges []struct {
				Name string `json:"name"`
			} `json:"dataExchanges"`
			Next string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(b, &page); err != nil {
			return "", errors.New("bigquery: unreadable list of exchanges")
		}
		for _, e := range page.Exchanges {
			exchanges = append(exchanges, e.Name)
		}
		return page.Next, nil
	})
	var out []listing
	for _, e := range exchanges {
		if err != nil {
			break
		}
		parts := strings.Split(e, "/")
		for i := range parts {
			parts[i] = url.PathEscape(parts[i])
		}
		err = list("/v1/"+strings.Join(parts, "/")+"/listings", func(b []byte) (string, error) {
			var page struct {
				Listings []struct {
					Name        string `json:"name"`
					DisplayName string `json:"displayName"`
					State       string `json:"state"`
					Dataset     struct {
						Dataset string `json:"dataset"`
					} `json:"bigqueryDataset"`
				} `json:"listings"`
				Next string `json:"nextPageToken"`
			}
			if err := json.Unmarshal(b, &page); err != nil {
				return "", errors.New("bigquery: unreadable list of listings")
			}
			for _, l := range page.Listings {
				ds := l.Dataset.Dataset[strings.LastIndex(l.Dataset.Dataset, "/")+1:]
				out = append(out, listing{name: l.DisplayName, id: l.Name, dataset: ds, state: l.State})
			}
			return page.Next, nil
		})
	}
	return out, err
}

func (s *session) discoverListings(ctx context.Context, send func(connector.Object) error) error {
	ls, err := s.listings(ctx)
	switch {
	case errors.Is(err, connector.ErrDenied):
		return send(connector.Object{Ref: connector.Ref{Account: s.set.project, ID: s.projectID() + "/listings", Path: "listings"}, Parent: s.projectID(), Kind: "share", Name: "listings",
			State: connector.StateDenied, StateNote: "Analytics Hub listings cannot be read, so what is shared through them is unknown"})
	case err != nil:
		return err
	}
	for _, l := range ls {
		if err := send(connector.Object{Ref: connector.Ref{Account: s.set.project, ID: "bigquery://listing/" + l.id, Path: objectPath("listings", l.name)}, Parent: s.projectID(),
			Kind: "share", Name: l.name, State: connector.StatePresent, Attributes: map[string]string{"direction": "outbound", "dataset": l.dataset, "state": l.state}}); err != nil {
			return err
		}
	}
	return nil
}
