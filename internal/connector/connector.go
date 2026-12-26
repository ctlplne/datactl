// Package connector defines how datactl reads a data store, a file system, an
// application or a directory without changing it.
//
// Reading and changing are separate. A Session only reads. Provider changes go
// through Changer, which is created with a different credential and used only
// by the change contract after approval.
//
// Connectors run in a worker close to the data. They report metadata, access
// facts and bounded content to the caller in the same process. The caller
// classifies content locally; content never goes to the control plane.
package connector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/netx"
)

// Descriptor documents a connector for the setup wizard, the support matrix
// and the permission manifest.
type Descriptor struct {
	Kind        string       `json:"kind"` // stable identifier such as "postgres"
	Title       string       `json:"title"`
	Family      string       `json:"family"` // relational, document, object, analytics, file, collaboration, business, development, ai, identity, cloud or operations
	Summary     string       `json:"summary"`
	Settings    []Setting    `json:"settings"`
	Permissions []Permission `json:"permissions"`
	Operations  []Operation  `json:"operations"`
	Changes     []ChangeKind `json:"changes,omitempty"` // reviewed changes it can make, with an identity of their own
	Notes       []string     `json:"notes,omitempty"`   // provider limits an operator must know
}

// Setting is one configuration field.
type Setting struct {
	Key      string   `json:"key"`
	Title    string   `json:"title"`
	Help     string   `json:"help,omitempty"`
	Required bool     `json:"required,omitempty"`
	Secret   bool     `json:"secret,omitempty"` // stored as a credential reference, never in settings
	Default  string   `json:"default,omitempty"`
	Options  []string `json:"options,omitempty"`
	Example  string   `json:"example,omitempty"`
	Group    string   `json:"group,omitempty"` // "changes" for the account that makes reviewed changes; empty for scanning
	// Binds marks a value that decides who can see the stored credentials, such
	// as the TLS mode or the authority that signs the server. Changing it, or
	// anything that changes the endpoints, needs the credentials again.
	Binds bool `json:"binds,omitempty"`
	// Host says that the value names something on the host that runs the
	// connector: "file", "credential", "folders" or "endpoint". See HostUse.
	Host string `json:"host,omitempty"`
	// ProviderHosts are the domains of the provider for a setting of the kind
	// "endpoint". Another host has to be allowed by the operator of the server.
	ProviderHosts []string `json:"-"`
	// HostOptions are the options that sign in as that host itself, with the
	// identity that its cloud provider gave it.
	HostOptions []string `json:"host_options,omitempty"`
}

// Permission is one least-privilege requirement.
type Permission struct {
	Operation string `json:"operation"` // discover, sample, permissions, activity, labels or change.<kind>
	Grant     string `json:"grant"`     // the exact statement, role or scope to grant
	Why       string `json:"why"`
	Optional  bool   `json:"optional,omitempty"`
	Revoke    string `json:"revoke,omitempty"` // how to remove it again
}

// Operation states what the connector supports and how well it is proven.
type Operation struct {
	Name    string `json:"name"`    // discover, sample, full_read, permissions, activity, labels, delta or change.<kind>
	Support string `json:"support"` // yes, partial or no
	Limits  string `json:"limits,omitempty"`
}

// Supports reports whether the connector fully or partly supports an operation.
func (d Descriptor) Supports(op string) bool {
	return slices.ContainsFunc(d.Operations, func(o Operation) bool { return o.Name == op && o.Support != "no" })
}

// Config is what an operator configured for one source.
type Config struct {
	SourceID string
	Settings map[string]string
	// Secrets resolves a secret setting by key at the moment of use.
	Secrets func(ctx context.Context, key string) (string, error)
	// ReadFile reads a file of the host that a setting names, from the places
	// that its operator set aside for the organisation. Use File.
	ReadFile func(ctx context.Context, path string) ([]byte, error)
	// Own lists the files and folders of datactl itself. No source reads them.
	Own []string
	// Net is the egress policy already restricted to this source.
	Net *netx.Policy
	// Budget limits the load this source accepts.
	Budget Budget
}

// Setting returns a configured value or the default from the descriptor.
func (c Config) Setting(d Descriptor, key string) string {
	if v := strings.TrimSpace(c.Settings[key]); v != "" {
		return v
	}
	for _, s := range d.Settings {
		if s.Key == key {
			return s.Default
		}
	}
	return ""
}

// Budget bounds the load placed on a source. Zero values mean the connector's
// documented default, never "unlimited".
type Budget struct {
	MaxConcurrency    int
	RequestsPerSecond float64
	BytesPerSecond    int64
	StatementTimeout  time.Duration
}

// BudgetSpec is the stored and public form of a budget.
type BudgetSpec struct {
	MaxConcurrency     int     `json:"max_concurrency,omitempty" minimum:"0" maximum:"64" doc:"Parallel requests or connections; 0 uses the connector default"`
	RequestsPerSecond  float64 `json:"requests_per_second,omitempty" minimum:"0"`
	BytesPerSecond     int64   `json:"bytes_per_second,omitempty" minimum:"0"`
	StatementTimeoutMS int64   `json:"statement_timeout_ms,omitempty" minimum:"0" maximum:"3600000"`
}

// Budget converts to the form connectors use.
func (b BudgetSpec) Budget() Budget {
	return Budget{MaxConcurrency: b.MaxConcurrency, RequestsPerSecond: b.RequestsPerSecond, BytesPerSecond: b.BytesPerSecond,
		StatementTimeout: time.Duration(b.StatementTimeoutMS) * time.Millisecond}
}

// Connector creates read sessions for one kind of system.
type Connector interface {
	Descriptor() Descriptor
	// Endpoints lists the network destinations a configuration needs. The
	// worker allows exactly these for the session. An error means the settings
	// are invalid; the text is shown to the operator.
	Endpoints(cfg Config) ([]netx.Rule, error)
	Open(ctx context.Context, cfg Config) (Session, error)
}

// Session reads one source. Implementations are safe for use by one goroutine
// unless they document otherwise.
type Session interface {
	// Check proves the authorised read works without altering anything. It
	// reports the identity in use, required privileges that are missing and
	// privileges beyond the manifest, such as write access.
	Check(ctx context.Context) (CheckReport, error)
	// Estimate predicts object counts and bytes for a scope using metadata.
	Estimate(ctx context.Context, scope Scope) (Estimate, error)
	// Discover emits objects in a stable order and returns a cursor after each
	// completed page through checkpoint. A later call with that cursor resumes
	// without missing objects. Objects seen again are harmless.
	Discover(ctx context.Context, scope Scope, cursor string, emit func(Object) error, checkpoint func(cursor string) error) error
	Close() error
}

// ParallelReader is implemented by sessions whose OpenObject and ReadTable may
// be called by several goroutines at once. Everything else of a session stays
// for one goroutine.
type ParallelReader interface {
	// ParallelReads is how many of them may be open at once without going over
	// the budget of the source. One means one after another.
	ParallelReads() int
}

// TableReader is implemented by sessions that return structured records.
type TableReader interface {
	// ReadTable emits rows according to the plan. Column order matches the
	// Columns of the discovered object.
	ReadTable(ctx context.Context, ref Ref, plan ReadPlan, emit func(Row) error) (ReadStats, error)
}

// ObjectReader is implemented by sessions that return files or messages.
type ObjectReader interface {
	// OpenObject returns a stream of at most plan.MaxBytes bytes and the exact
	// revision that was opened.
	OpenObject(ctx context.Context, ref Ref, plan ReadPlan) (io.ReadCloser, ObjectVersion, error)
}

// AccessReader reports who can reach data and why.
type AccessReader interface {
	// ReadAccess emits principals, memberships and grants for the scope.
	ReadAccess(ctx context.Context, scope Scope, emit func(AccessFact) error) error
}

// ActivityReader reports observed use since a time.
type ActivityReader interface {
	ReadActivity(ctx context.Context, since time.Time, emit func(Activity) error) (through time.Time, err error)
}

// LabelReader reads provider sensitivity labels.
type LabelReader interface {
	ReadLabels(ctx context.Context, scope Scope, emit func(ObjectLabel) error) error
}

// ActivitySpan is the part of a provider's event history that one call of
// ReadActivity reads: from since, at most a window long, and not into the last
// stretch, where rows may still be missing. More says that further history is
// waiting. A reader that reports events returns the end of the span, wraps
// ErrIncomplete when there is more, and puts the provider's identity of each
// event in the attribute "event_id".
func ActivitySpan(since, now time.Time, late, window time.Duration) (from, to time.Time, more bool) {
	to = now.Add(-late).UTC().Truncate(time.Millisecond)
	from = since.UTC()
	if from.IsZero() {
		from = to.Add(-window)
	}
	if end := from.Add(window); end.Before(to) {
		return from, end, true
	}
	return from, to, false
}

// Lagging is implemented by a Connector whose scanning identity sees a change
// only later, because the provider builds its views of permissions with a
// delay. The effect of a change is looked at after this delay.
type Lagging interface{ ObservationDelay() time.Duration }

// DeltaReader reads changes since a provider cursor. ErrCursorExpired tells the
// caller to reconcile with a full listing.
//
// With an empty cursor it reports no change and returns the current place in
// the feed, which a caller takes before a complete listing. An object that is
// merely out of sight is an upsert with the state denied; delete is for what the
// provider says is deleted.
type DeltaReader interface {
	ReadDelta(ctx context.Context, scope Scope, cursor string, emit func(Change) error) (next string, err error)
}

// ObjectAccessReader reads the permissions of single objects, for example after
// a change feed named them. It reports every permission that is set on them, so
// that one that it does not report has ended. Principals come before the grants
// that name them.
type ObjectAccessReader interface {
	ReadObjectAccess(ctx context.Context, objects []Ref, emit func(AccessFact) error) error
}

// Noter says, after a session was used, what was left out on purpose or could
// not be known and is not an error: a listing that an optional permission would
// have allowed, or parts that the provider does not reveal. The scan keeps the
// notes with its coverage. They are safe text without values or names.
type Noter interface {
	Notes() []string
}

// As returns what a session can do besides the basics. A session that stands for
// one at another site has every method, and says itself which of them its other
// end has.
func As[T any](s Session) (T, bool) {
	t, ok := s.(T)
	if far, stands := s.(interface{ Can(what any) bool }); ok && stands && !far.Can((*T)(nil)) {
		ok = false
	}
	return t, ok
}

// ErrCursorExpired means the provider no longer accepts a delta cursor.
var ErrCursorExpired = errors.New("connector: change cursor expired")

// ErrIncomplete means a read emitted valid facts but broke off, so that what is
// missing cannot be named. The caller keeps what was emitted and must not
// conclude from the absence of a fact that it no longer exists. A read that
// only could not look into some containers or groups reports a Gap for each and
// returns no error.
var ErrIncomplete = errors.New("connector: collection incomplete")

// ErrDenied wraps provider refusals so callers can tell a permission problem
// from an empty result.
var ErrDenied = errors.New("connector: permission denied")

// ErrNotFound means the object existed at discovery and is now gone.
var ErrNotFound = errors.New("connector: object not found")

// CheckReport describes a connection test.
type CheckReport struct {
	Reachable  bool              `json:"reachable"`
	Identity   string            `json:"identity"`          // principal the source sees
	Product    string            `json:"product,omitempty"` // server name and version
	Region     string            `json:"region,omitempty"`
	Missing    []string          `json:"missing,omitempty"`  // operations that will not work, with the reason
	Excess     []string          `json:"excess,omitempty"`   // privileges beyond the manifest, for example "INSERT on public.orders"
	Warnings   []string          `json:"warnings,omitempty"` // settings that work but weaken protection, for example an unverified TLS mode
	ReadProof  string            `json:"read_proof"`         // the exact read that was performed
	Properties map[string]string `json:"properties,omitempty"`
}

// Scope restricts an operation. Empty Include means everything the credential
// can reach. Patterns use forward-slash paths and the wildcards * and **.
type Scope struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

// Estimate predicts work. Known is false when the provider cannot say cheaply.
type Estimate struct {
	Objects      int64 `json:"objects"`
	ObjectsKnown bool  `json:"objects_known"`
	Bytes        int64 `json:"bytes"`
	BytesKnown   bool  `json:"bytes_known"`
	Requests     int64 `json:"requests"`
}

// Ref identifies one object revision at the provider.
type Ref struct {
	Account   string `json:"account,omitempty"`
	Region    string `json:"region,omitempty"`
	Namespace string `json:"namespace"` // database, bucket, site or drive
	ID        string `json:"id"`        // provider's stable identifier; falls back to the path when none exists
	Path      string `json:"path"`      // human-readable path inside the namespace
	Revision  string `json:"revision,omitempty"`
}

// Object is a data store, container, table, file or message.
type Object struct {
	Ref        Ref               `json:"ref"`
	Parent     string            `json:"parent,omitempty"` // ID of the containing object
	Kind       string            `json:"kind"`             // database, schema, table, view, bucket, folder, file, message, collection, index, dataset, ...
	Name       string            `json:"name"`
	Size       int64             `json:"size"` // bytes, or estimated rows for tables when Rows is set
	Rows       int64             `json:"rows,omitempty"`
	Columns    []Column          `json:"columns,omitempty"`
	Digest     string            `json:"digest,omitempty"` // provider content hash with an algorithm prefix, for example "etag-md5:"
	MediaType  string            `json:"media_type,omitempty"`
	Owner      string            `json:"owner,omitempty"`
	Created    time.Time         `json:"created,omitzero"`
	Modified   time.Time         `json:"modified,omitzero"`
	State      ObjectState       `json:"state"`
	StateNote  string            `json:"state_note,omitempty"`
	Protection map[string]string `json:"protection,omitempty"` // encryption, retention, versioning, replication
	Attributes map[string]string `json:"attributes,omitempty"` // safe provider metadata
}

// ObjectState separates what is known from what could not be seen.
type ObjectState string

const (
	StatePresent     ObjectState = "present"
	StateDenied      ObjectState = "denied"      // listed or implied, but not readable with this credential
	StateUnsupported ObjectState = "unsupported" // a kind this connector does not read
	StateEncrypted   ObjectState = "encrypted"   // encrypted with a key the credential cannot use
	StateDeleted     ObjectState = "deleted"     // provider reported a deletion
	StateThrottled   ObjectState = "throttled"   // provider refused for load; retry later
	StateExcluded    ObjectState = "excluded"    // outside the configured scope
	StateUnreadable  ObjectState = "unreadable"  // a container whose contents could not be listed for another reason
	StateOff         ObjectState = "off"         // the source says that the service is turned off here
)

// Column describes one field of a structured object.
type Column struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Masked   string `json:"masked,omitempty"` // provider masking or tokenisation policy that applies to this reader
}

// ReadPlan bounds a content read.
type ReadPlan struct {
	Mode     string   `json:"mode"` // sample or full
	MaxRows  int64    `json:"max_rows,omitempty"`
	MaxBytes int64    `json:"max_bytes,omitempty"`
	Columns  []string `json:"columns,omitempty"` // empty means all
	Seed     int64    `json:"seed,omitempty"`    // makes a sample repeatable where the provider allows
	Since    string   `json:"since,omitempty"`   // revision or watermark for incremental reads, or the Resume token of an earlier read of the same object
}

// Row is one record. Values are text; a nil value is a database null.
type Row struct {
	Number int64
	Values []*string
}

// ReadStats records what a read touched, for cost and coverage reporting.
type ReadStats struct {
	Method   string `json:"method"` // for example "TABLESAMPLE SYSTEM (1)" or "full"
	Rows     int64  `json:"rows"`
	Bytes    int64  `json:"bytes"`
	Complete bool   `json:"complete"` // every row or byte in scope was read
	Note     string `json:"note,omitempty"`
	// Resume is an opaque position after the last row emitted, set by readers
	// that page by key. Passing it as ReadPlan.Since continues the read after
	// that row. Readers that cannot resume leave it empty.
	Resume string `json:"resume,omitempty"`
}

// ObjectVersion is the exact revision a stream came from.
type ObjectVersion struct {
	Revision  string
	Digest    string
	Size      int64
	MediaType string
}

// Gap says that permissions could not be read: those of one object with
// everything inside it, or the members of one group. What was known there stays,
// is shown as unconfirmed and is not ended by the read. Exactly one of Object
// and Group is set.
type Gap struct {
	Object string `json:"object,omitempty"` // object ID
	Group  string `json:"group,omitempty"`  // principal ID, reported before the gap
	Reason string `json:"reason"`           // safe text without provider messages or values
	// Off says that the source itself answered that the service is turned off,
	// by its documented reason, so that nothing is expected there. A refusal is
	// never Off. Where something was seen there before, the gap counts like any
	// other.
	Off bool `json:"off,omitempty"`
}

// AccessFact is one identity or permission statement. Exactly one field is set.
type AccessFact struct {
	Principal  *Principal  `json:"principal,omitempty"`
	Membership *Membership `json:"membership,omitempty"`
	Grant      *Grant      `json:"grant,omitempty"`
	Gap        *Gap        `json:"gap,omitempty"`
}

// MembersUnknown is the value of the attribute "members" of a group or role
// whose members the source does not reveal, such as an account of another
// customer or a group of a directory that is not connected. It is then shown
// as somebody who has access, not left out because nobody is known to be in it.
const MembersUnknown = "unknown"

// Principal is an identity known to the provider.
type Principal struct {
	Ref        Ref               `json:"ref"`
	Kind       string            `json:"kind"` // user, group, role, service, application, agent, link, anonymous, everyone or external
	Name       string            `json:"name"`
	Email      string            `json:"email,omitempty"`
	Enabled    *bool             `json:"enabled,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Membership says Member inherits what Group has.
type Membership struct {
	Member    string    `json:"member"`   // principal ID
	Group     string    `json:"group"`    // principal ID
	Inherits  bool      `json:"inherits"` // false when membership needs an explicit switch, such as NOINHERIT roles
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Condition string    `json:"condition,omitempty"`
	// ChangeRef is the provider handle a change executor needs to remove exactly
	// this membership. Attributes carry provider options such as set or admin.
	ChangeRef  string            `json:"change_ref,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Grant gives or denies access to a resource.
type Grant struct {
	Resource   string            `json:"resource"`            // object ID
	Principal  string            `json:"principal"`           // principal ID
	Actions    []string          `json:"actions"`             // normalised: read, write, delete, admin, share or list
	Native     string            `json:"native"`              // provider wording, for example "SELECT"
	Effect     string            `json:"effect"`              // allow or deny
	Columns    []string          `json:"columns,omitempty"`   // empty means the whole resource
	Condition  string            `json:"condition,omitempty"` // row filter, policy condition or link password
	Inherited  string            `json:"inherited,omitempty"` // ID of the parent the grant comes from
	GrantedBy  string            `json:"granted_by,omitempty"`
	ExpiresAt  time.Time         `json:"expires_at,omitzero"`
	ChangeRef  string            `json:"change_ref,omitempty"` // provider handle needed to remove exactly this grant
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Activity is one observed use of data.
type Activity struct {
	At         time.Time         `json:"at"`
	Principal  string            `json:"principal"`
	Resource   string            `json:"resource"`
	Action     string            `json:"action"`
	Outcome    string            `json:"outcome"` // success, denied or unknown
	Native     string            `json:"native"`
	Client     string            `json:"client,omitempty"` // application name or user agent
	Address    string            `json:"address,omitempty"`
	Volume     int64             `json:"volume,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// ObjectLabel is a provider label on an object.
type ObjectLabel struct {
	Resource string `json:"resource"`
	LabelID  string `json:"label_id"`
	Name     string `json:"name"`
	Source   string `json:"source"`
}

// Change is one entry of a provider change feed. Kind is upsert, delete, or
// missing for an object that the provider does not show any more without saying
// whether it was deleted. A delete or a missing needs only the object's ID, and
// what is known about the object stays.
type Change struct {
	Kind   string
	Object Object
}

var (
	regMu    sync.RWMutex
	registry = map[string]Connector{}
)

// Register makes a connector available. It panics on a duplicate kind because
// that is a build mistake.
func Register(c Connector) {
	regMu.Lock()
	defer regMu.Unlock()
	kind := c.Descriptor().Kind
	if _, dup := registry[kind]; dup || kind == "" {
		panic(fmt.Sprintf("connector: invalid or duplicate kind %q", kind))
	}
	registry[kind] = c
}

// Lookup returns the connector for a kind.
func Lookup(kind string) (Connector, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	c, ok := registry[kind]
	return c, ok
}

// Descriptors lists every registered connector sorted by kind.
func Descriptors() []Descriptor {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Descriptor, 0, len(registry))
	for _, c := range registry {
		out = append(out, c.Descriptor())
	}
	slices.SortFunc(out, func(a, b Descriptor) int { return strings.Compare(a.Kind, b.Kind) })
	return out
}

// LogFile is one log that a system wrote into a store of its own.
type LogFile struct {
	Name     string
	Size     int64
	Modified time.Time
	Version  string // changes when the content does, such as an entity tag
}

// LogStore is implemented by sessions that can read the logs a provider writes
// into a bucket. Both calls only read.
type LogStore interface {
	// LogFiles lists at most max files below a prefix in name order. More says
	// that there are further files.
	LogFiles(ctx context.Context, bucket, prefix string, max int) (files []LogFile, more bool, err error)
	OpenLog(ctx context.Context, bucket, name string) (io.ReadCloser, error)
}
