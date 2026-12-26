package remote

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/reader"
)

// Veil keeps names at a site. Before an answer leaves, everything in it that can
// name something at the site is sealed with a key that only the site has: names
// of objects, columns and people, identifiers, addresses, and texts of the
// source. What stays readable is what a central team needs to work with: kinds,
// sizes, times, counts, classes, levels, states and the words of permissions.
// Equal names have equal seals, so the server can still follow an object, a
// person or a membership without knowing who or what it is.
//
// The rule is the other way round from a filter: a field is sealed unless this
// file lets it through. TestEveryFieldThatLeavesOpenIsNamed holds the list.
type Veil struct{ key crypto.NameKey }

// NewVeil makes the veil of a site from its key.
func NewVeil(k crypto.Key) *Veil { return &Veil{key: crypto.NameKeyFrom(k)} }

// Seal tells what a name or a path of the site is called at the server.
func (v *Veil) Seal(s string) string { return v.path("", s) }

// Host seals the name of the host that a worker runs on.
func (v *Veil) Host(s string) string { return v.name(s, 200) }

// KeyID tells whether two workers have the same key.
func (v *Veil) KeyID() string { return v.key.ID() }

// errKept refuses a step that a worker which keeps names cannot do.
func errKept(text string) error {
	return jobs.Permanent(&jobs.Coded{Code: "names_stay", Text: text})
}

// The limits that the inventory puts on texts. A seal that is cut cannot be
// opened again, so a text is cut before it is sealed.
const (
	limName  = 500
	limText  = 500
	limID    = 2000
	limPath  = 4000
	limShort = 300
)

// room is how many bytes of a name fit into a seal of at most limit characters.
func room(limit int) int { return ((limit-1)*5/8-12)/16*16 - 1 }

var tooLong = "\x00too long: "

// name seals one name. One that is too long for its place is replaced by a mark
// that keeps names apart and that a worker knows again.
func (v *Veil) name(s string, limit int) string {
	if len(s) > room(limit) {
		s = tooLong + hex.EncodeToString(v.key.Digest([]byte(s), 16))
	}
	return v.key.Seal(s)
}

// text seals a sentence and cuts it to its place first.
func (v *Veil) text(s string, limit int) string {
	if n := room(limit); len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return v.key.Seal(s)
}

func (v *Veil) id(s string) string { return v.name(s, limID) }

func (v *Veil) texts(list []string) {
	for i := range list {
		list[i] = v.text(list[i], limShort)
	}
}

// The names that a product gives and no customer chose. They stay readable.
var given = map[string]map[string]bool{
	"postgres": set("public pg_catalog information_schema postgres template0 template1 PUBLIC"),
	"files":    {"Everyone else (other class)": true, "everyone": true},
}

func (v *Veil) called(kind, s string, limit int) string {
	if s == "" || given[kind][s] {
		return s
	}
	return v.name(s, limit)
}

// path seals each step of a path, so that what lies below what stays visible.
func (v *Veil) path(kind, p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	n := len(parts) - 1
	for i, s := range parts {
		parts[i] = v.called(kind, s, limName)
		n += len(parts[i])
	}
	if n > limPath {
		return v.name(p, limPath)
	}
	return strings.Join(parts, "/")
}

// Words of permissions and states. They say what somebody may do, never who or
// where.
var words = set(`allow deny read write delete admin share list
	true false none unknown granted missing enabled enabled_forced disabled
	owner group other everyone user role service application agent link anonymous external acl acl_user acl_group ACL mask traverse
	superuser predefined_role database_owner ownership
	SELECT INSERT UPDATE DELETE TRUNCATE REFERENCES TRIGGER MAINTAIN USAGE CREATE CONNECT TEMPORARY TEMP EXECUTE SET ALTER SYSTEM OWNER SUPERUSER PUBLIC ALL MERGE COPY CALL WITH GRANT OPTION
	database schema table view matview sequence function routine column file folder symlink special partitioned_table foreign_table materialized_view
	success denied`)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var (
	// Kinds, states and codes of datactl itself.
	code = regexp.MustCompile(`^[a-z][a-z0-9_]{0,59}$`)
	// Classes of data, also those that an organisation defined at the server.
	class = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,119}$`)
	media = regexp.MustCompile(`^[a-z]+/[a-z0-9.+-]{1,100}$`)
	// Numbers, times, permission bits and the names of reserved roles.
	plain = regexp.MustCompile(`^(-?[0-9]+(\.[0-9]+)?|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z|[-dlpscb][-rwxsStT]{9}|pg_[a-z_]{1,40})$`)
	// Types of columns that the products define.
	dbType = regexp.MustCompile(`(?i)^(character varying|character|varchar|char|text|citext|name|uuid|integer|int|int2|int4|int8|bigint|smallint|numeric|decimal|real|double precision|float4|float8|money|boolean|bool|date|time|timetz|timestamp|timestamptz|interval|bytea|json|jsonb|xml|inet|cidr|macaddr|bit|bit varying|oid|tsvector|point|array)( ?\([0-9, ]+\))?( with(out)? time zone)?(\[\])*$`)
	// Products and their versions, without what a packager or operator added.
	version = regexp.MustCompile(`^(local file system|PostgreSQL|EnterpriseDB Advanced Server|Linux|macOS|Darwin|FreeBSD|Windows)( [0-9][0-9.]{0,20})?`)
)

// open lets a value through when it is a plain word of permissions or a number.
func open(s string) bool {
	if s == "" || plain.MatchString(s) {
		return true
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !words[w] && !plain.MatchString(w) {
			return false
		}
	}
	return true
}

func (v *Veil) word(s string) string {
	if open(s) || code.MatchString(s) {
		return s
	}
	return v.text(s, limShort)
}

// said are numbers that name somebody or something.
var said = set("uid gid queryid user_id group_id oid")

// attributes seals the values that are neither numbers nor words of permissions,
// and the part of a key that a customer chose, as in "label.department".
func (v *Veil) attributes(m map[string]string) map[string]string {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]string, len(m))
	for k, s := range m {
		key := k
		if !code.MatchString(k) {
			if head, rest, ok := strings.Cut(k, "."); ok && code.MatchString(head) {
				key = head + "." + v.name(rest, 150)
			} else {
				key = v.name(k, 200)
			}
		}
		if said[k] && s != "" {
			out[key] = v.id(s)
		} else if open(s) {
			out[key] = s
		} else {
			out[key] = v.text(s, limID)
		}
	}
	return out
}

func (v *Veil) ref(kind string, r *connector.Ref) {
	r.Account, r.Region = v.id(r.Account), v.id(r.Region)
	r.Namespace, r.ID, r.Path, r.Revision = v.id(r.Namespace), v.id(r.ID), v.path(kind, r.Path), v.id(r.Revision)
}

func (v *Veil) object(kind string, o *connector.Object) {
	v.ref(kind, &o.Ref)
	o.Parent = v.id(o.Parent)
	o.Kind, o.State = v.word(o.Kind), connector.ObjectState(v.word(string(o.State)))
	o.Name, o.Owner = v.called(kind, o.Name, 1000), v.name(o.Owner, limName)
	o.StateNote = v.text(o.StateNote, limText)
	if o.Digest != "" {
		o.Digest = "site:" + crypto.FormatDigest(v.key.Digest([]byte(o.Digest), 32))
	}
	o.MediaType = v.mediaType(o.MediaType)
	o.Protection, o.Attributes = v.attributes(o.Protection), v.attributes(o.Attributes)
	o.Columns = slices.Clone(o.Columns)
	for i := range o.Columns {
		c := &o.Columns[i]
		c.Name, c.Comment = v.name(c.Name, limName), v.text(c.Comment, limName)
		if c.Type != "" && !dbType.MatchString(c.Type) {
			c.Type = v.name(c.Type, 200)
		}
		if c.Masked != "" {
			c.Masked = v.text(c.Masked, 200)
		}
	}
}

func (v *Veil) mediaType(s string) string {
	s, _, _ = strings.Cut(strings.ToLower(s), ";")
	if s = strings.TrimSpace(s); s == "" || media.MatchString(s) {
		return s
	}
	return "application/octet-stream"
}

func (v *Veil) fact(kind string, f *connector.AccessFact) {
	if p := f.Principal; p != nil {
		q := *p
		v.ref(kind, &q.Ref)
		q.Kind, q.Name = v.word(p.Kind), v.called(kind, p.Name, limName)
		q.Email = v.name(strings.ToLower(p.Email), 320)
		q.Attributes = v.attributes(p.Attributes)
		f.Principal = &q
	}
	if m := f.Membership; m != nil {
		q := *m
		q.Member, q.Group, q.Condition = v.id(m.Member), v.id(m.Group), v.text(m.Condition, 1000)
		q.ChangeRef = "" // nobody at the server could read what they approve
		q.Attributes = v.attributes(m.Attributes)
		f.Membership = &q
	}
	if g := f.Grant; g != nil {
		q := *g
		q.Resource, q.Principal, q.Inherited = v.id(g.Resource), v.id(g.Principal), v.id(g.Inherited)
		q.Actions = slices.Clone(g.Actions)
		for i := range q.Actions {
			q.Actions[i] = v.word(q.Actions[i])
		}
		q.Effect = v.word(g.Effect)
		if !open(g.Native) {
			q.Native = v.text(g.Native, limText)
		}
		q.Columns = slices.Clone(g.Columns)
		for i := range q.Columns {
			q.Columns[i] = v.name(q.Columns[i], limName)
		}
		q.Condition, q.GrantedBy, q.ChangeRef = v.text(g.Condition, 1000), v.id(g.GrantedBy), ""
		q.Attributes = v.attributes(g.Attributes)
		f.Grant = &q
	}
	if g := f.Gap; g != nil {
		f.Gap = &connector.Gap{Object: v.id(g.Object), Group: v.id(g.Group), Reason: v.text(g.Reason, limText)}
	}
}

func (v *Veil) use(u *connector.Activity) {
	u.Principal, u.Resource = v.id(u.Principal), v.id(u.Resource)
	u.Action, u.Outcome = v.word(u.Action), v.word(u.Outcome)
	if !open(u.Native) {
		u.Native = v.text(u.Native, 60)
	}
	u.Client, u.Address = v.name(u.Client, 200), v.name(u.Address, 200)
	// The identity of an event only has to stay the same.
	event := u.Attributes["event_id"]
	u.Attributes = v.attributes(u.Attributes)
	if event != "" {
		u.Attributes["event_id"] = v.name(event, 200)
	}
}

// result seals what was found in one object. columns are the names of its
// columns: a field below one keeps its place there.
func (v *Veil) result(r *reader.Result, columns []connector.Column) error {
	r.Revision = v.id(r.Revision)
	r.State = v.word(r.State)
	if !code.MatchString(r.Reason) {
		r.Reason = v.text(r.Reason, 200)
	}
	if len(r.Detail) > 0 {
		// Values of several types stand here, so they are taken as JSON.
		raw, err := json.Marshal(r.Detail)
		if err != nil {
			return err
		}
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		r.Detail, _ = v.value("", d).(map[string]any)
	}
	if r.Exact != "" {
		r.Exact = crypto.FormatDigest(v.key.Digest([]byte(r.Exact), 32))
	}
	r.Similar = slices.Clone(r.Similar)
	for i, b := range r.Similar {
		r.Similar[i] = v.key.Digest(b, len(b))
	}
	r.Report.Findings = slices.Clone(r.Report.Findings)
	for i := range r.Report.Findings {
		f := &r.Report.Findings[i]
		if !class.MatchString(f.Class) {
			return errors.New("a finding of a class without a name")
		}
		f.Field = v.field(f.Field, columns)
		f.Signals, f.Contrary = v.signals(f.Signals), v.signals(f.Contrary)
		f.Locations = slices.Clone(f.Locations)
		for j := range f.Locations {
			l := &f.Locations[j]
			l.Container = slices.Clone(l.Container)
			for k := range l.Container {
				l.Container[k] = v.name(l.Container[k], limName)
			}
			l.Part = v.part(l.Part)
		}
	}
	possible := map[string]int64{}
	for c, n := range r.Report.Possible {
		if class.MatchString(c) {
			possible[c] = n
		}
	}
	if r.Report.Possible != nil {
		r.Report.Possible = possible
	}
	return nil
}

// field seals the name of a field. What a value inside a column holds is named
// after the column, and stays recognisable as something inside it.
func (v *Veil) field(s string, columns []connector.Column) string {
	best := ""
	for _, c := range columns {
		if s == c.Name {
			return v.name(s, limName)
		}
		if strings.HasPrefix(s, c.Name+".") && len(c.Name) > len(best) {
			best = c.Name
		}
	}
	if best != "" {
		return v.name(best, 250) + "." + v.name(s[len(best)+1:], 250)
	}
	return v.name(s, limName)
}

// The explanation of a finding names labels and fields of a document. Its kind
// and its weight stay.
func (v *Veil) signals(list []classify.Signal) []classify.Signal {
	list = slices.Clone(list)
	for i := range list {
		list[i].Kind, list[i].Detail = v.word(list[i].Kind), v.text(list[i].Detail, limShort)
	}
	return list
}

var parts = regexp.MustCompile(`^(body|comment|comments|properties|image|audio|schema|style|script|document|hook|header|headers|tracked changes|cell overflow|(page|slide|line|section|message) [0-9]+)$`)

func (v *Veil) part(s string) string {
	if s == "" || parts.MatchString(s) {
		return s
	}
	return v.name(s, limName)
}

// value seals the texts of a structure whose fields datactl names itself.
func (v *Veil) value(key string, x any) any {
	switch x := x.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, y := range x {
			if !code.MatchString(k) {
				k = v.name(k, 200)
			}
			out[k] = v.value(k, y)
		}
		return out
	case []any:
		for i := range x {
			x[i] = v.value(key, x[i])
		}
		return x
	case string:
		switch {
		case key == "code" && code.MatchString(x), key == "media_type" && media.MatchString(x), key == "isolation", key == "method" && x == "full", open(x):
			return x
		}
		return v.text(x, limText)
	}
	return x
}

// Frame seals an answer in place. items are what the step asked about, as the
// source names them.
func (v *Veil) Frame(f *Frame, source Source, items []reader.Item) error {
	for i := range f.Objects {
		v.object(source.Kind, &f.Objects[i])
	}
	for i := range f.Facts {
		v.fact(source.Kind, &f.Facts[i])
	}
	for i := range f.Changes {
		f.Changes[i].Kind = v.word(f.Changes[i].Kind)
		v.object(source.Kind, &f.Changes[i].Object)
	}
	for i := range f.Uses {
		v.use(&f.Uses[i])
	}
	for i := range f.Labels {
		l := &f.Labels[i]
		l.Resource, l.LabelID, l.Name, l.Source = v.id(l.Resource), v.id(l.LabelID), v.name(l.Name, limName), v.word(l.Source)
	}
	for i := range f.Found {
		var columns []connector.Column
		if at := slices.IndexFunc(items, func(it reader.Item) bool { return it.ID == f.Found[i].ID }); at >= 0 {
			columns = items[at].Columns
		}
		if err := v.result(&f.Found[i], columns); err != nil {
			return err
		}
	}
	f.Cursor = v.key.Seal(f.Cursor)
	if e := f.End; e != nil {
		q := *e
		f.End = &q
		if q.Failure != nil {
			x := *q.Failure
			if x.Code != "names_stay" && x.Code != "host_refused" {
				x.Text = "What the source said stays at the site: " + v.text(x.Text, limShort-50)
			} else if x.Code == "host_refused" {
				x.Text = "The host of the worker does not allow this: " + v.text(x.Text, limShort-50)
			}
			q.Failure = &x
		}
		if c := q.Check; c != nil {
			x := *c
			x.Identity, x.Region, x.ReadProof = v.name(c.Identity, limShort), v.name(c.Region, limShort), v.text(c.ReadProof, limText)
			if x.Product = version.FindString(c.Product); x.Product == "" {
				x.Product = v.text(c.Product, limShort)
			}
			x.Missing, x.Excess, x.Warnings = slices.Clone(c.Missing), slices.Clone(c.Excess), slices.Clone(c.Warnings)
			v.texts(x.Missing)
			v.texts(x.Excess)
			v.texts(x.Warnings)
			x.Properties = v.attributes(c.Properties)
			q.Check = &x
		}
		q.Next = v.key.Seal(q.Next)
		q.Identity = v.name(q.Identity, limShort)
		q.Target = nil
		q.Notes = slices.Clone(q.Notes)
		v.texts(q.Notes)
	}
	return nil
}

// Open turns the seals of a step back into names. A step that a worker without
// readable names cannot do is refused here.
func (v *Veil) Open(c *Call) error {
	if !reader.Sealable[c.Source.Kind] {
		return errKept("Sources of the kind " + reader.Clip(c.Source.Kind, 60) + " cannot be read at a site whose names stay there.")
	}
	if changes(c.Method) {
		return errKept("Nothing is changed at a site whose names stay there: nobody at the server could read what they approve.")
	}
	var bad error
	open := func(s *string) {
		if *s == "" || bad != nil || given[c.Source.Kind][*s] {
			return
		}
		name, err := v.key.Open(*s)
		if err == nil && strings.HasPrefix(name, tooLong) {
			err = errors.New("remote: a name that was too long to keep")
		}
		if err != nil {
			bad = err
			return
		}
		*s = name
	}
	ref := func(r *connector.Ref) {
		steps := strings.Split(r.Path, "/")
		for i := range steps {
			open(&steps[i])
		}
		r.Path = strings.Join(steps, "/")
		for _, s := range []*string{&r.Account, &r.Region, &r.Namespace, &r.ID, &r.Revision} {
			open(s)
		}
	}
	open(&c.Args.Cursor)
	for i := range c.Args.Objects {
		ref(&c.Args.Objects[i])
	}
	for i := range c.Args.Items {
		it := &c.Args.Items[i]
		ref(&it.Ref)
		open(&it.Name)
		open(&it.Revision)
		for j := range it.Columns {
			col := &it.Columns[j]
			open(&col.Name)
			open(&col.Comment)
			open(&col.Masked)
			if strings.HasPrefix(col.Type, crypto.SealMark) {
				open(&col.Type)
			}
		}
	}
	if bad != nil {
		return errKept("This worker has another key for names than the one that sealed them, or a name was too long to keep.")
	}
	return nil
}

// Reveal opens the names in a text that a person at the site looks at.
func (v *Veil) Reveal(text string, write func(string) string) string {
	return v.key.Reveal(text, func(s string) string {
		if strings.HasPrefix(s, tooLong) {
			s = "(a name that was too long to keep)"
		}
		if write != nil {
			return write(s)
		}
		return s
	})
}

// Known lists the words that may leave a site, for the page that says so.
func Known() []string { return slices.Sorted(maps.Keys(words)) }
