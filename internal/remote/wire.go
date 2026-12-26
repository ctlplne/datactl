// Package remote lets the sources of a site be read by workers that run there.
//
// The server keeps the orchestration: it decides what is read, stores what was
// found and writes the audit trail. One step at a source, such as listing it or
// looking into a hundred of its objects, is a call. The workers of a site ask for
// calls over HTTPS, so nothing has to be open towards the site. The worker that
// gets one carries it out and sends what it found in frames.
//
// No frame can hold content: the protocol has no call that returns any.
package remote

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/reader"
)

// Protocol is the version of these messages. New fields and new methods do not
// change it, because a worker refuses a method that it does not know and says so.
const Protocol = 1

// What a worker can be asked to do.
const (
	MethodOpen          = "open" // sign in, and tell what else can be asked
	MethodCheck         = "check"
	MethodEstimate      = "estimate"
	MethodDiscover      = "discover"
	MethodAccess        = "access"
	MethodObjectAccess  = "object_access"
	MethodDelta         = "delta"
	MethodActivity      = "activity"
	MethodLabels        = "labels"
	MethodInspect       = "inspect"
	MethodChangeInspect = "change.inspect"
	MethodChangeApply   = "change.apply"
	MethodChangeRevert  = "change.revert"
	MethodChangeWho     = "change.identity"
)

// changes says whether a method uses the account that makes reviewed changes.
func changes(method string) bool { return strings.HasPrefix(method, "change.") }

// Hello is how a worker introduces itself each time it asks for a call.
type Hello struct {
	Protocol int      `json:"protocol"`
	Worker   string   `json:"worker"` // this process, made at its start
	Host     string   `json:"host"`
	Version  string   `json:"version"`
	Kinds    []string `json:"kinds"`               // of sources that it can read
	Changes  bool     `json:"changes"`             // its operator lets it make reviewed changes
	Opaque   bool     `json:"opaque"`              // its operator keeps names at the site
	NamesKey string   `json:"names_key,omitempty"` // which key seals them; it says nothing about the key
	Slots    int      `json:"slots"`
	Busy     int      `json:"busy"`
	Stopping bool     `json:"stopping,omitempty"` // it takes no more calls
}

// Call is one step at one source.
type Call struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	Source Source `json:"source"`
	Args   Args   `json:"args"`
}

// Source is what a worker needs to open a source.
type Source struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Name     string            `json:"name"`
	Settings map[string]string `json:"settings"`
	Scope    connector.Scope   `json:"scope"`
	Budget   connector.Budget  `json:"budget"`
	ReadMode string            `json:"read_mode"`
	Opaque   bool              `json:"opaque,omitempty"` // names stay at the site
	// Credentials are the ones that this call needs and no others.
	Credentials map[string]Credential `json:"credentials"`
}

// Credential is a secret that is kept in datactl, or the name of one that the
// operator of the worker keeps on its host.
type Credential struct {
	Value     string `json:"value,omitempty"`
	Reference string `json:"reference,omitempty"`
}

// Args are the arguments of a call. Each method uses some of them.
type Args struct {
	Cursor  string            `json:"cursor,omitempty"`
	Since   time.Time         `json:"since,omitzero"`
	Objects []connector.Ref   `json:"objects,omitempty"`
	Items   []reader.Item     `json:"items,omitempty"`
	Rules   string            `json:"rules,omitempty"` // revision of the rules to look with
	Ref     string            `json:"ref,omitempty"`   // of the permission to change
	Target  *connector.Target `json:"target,omitempty"`
}

// Frame is a part of an answer. Its lists are in the order in which the source
// gave them.
type Frame struct {
	Worker string `json:"worker"`
	Seq    int64  `json:"seq"` // 1, 2 and so on; 0 only says that the worker is still at it

	Objects []connector.Object      `json:"objects,omitempty"`
	Facts   []connector.AccessFact  `json:"facts,omitempty"`
	Changes []Change                `json:"changes,omitempty"`
	Uses    []connector.Activity    `json:"uses,omitempty"`
	Labels  []connector.ObjectLabel `json:"labels,omitempty"`
	Found   []reader.Result         `json:"found,omitempty"`

	Cursor string `json:"cursor,omitempty"` // a listing can go on from here
	End    *End   `json:"end,omitempty"`    // nothing follows
}

// Change is connector.Change on the way.
type Change struct {
	Kind   string           `json:"kind"`
	Object connector.Object `json:"object"`
}

// End is the result of a call.
type End struct {
	Failure  *Failure               `json:"failure,omitempty"`
	Can      *Can                   `json:"can,omitempty"`
	Engine   string                 `json:"engine,omitempty"`
	Check    *connector.CheckReport `json:"check,omitempty"`
	Estimate *connector.Estimate    `json:"estimate,omitempty"`
	Next     string                 `json:"next,omitempty"` // place in a feed of changes
	Through  time.Time              `json:"through,omitzero"`
	Target   *connector.Target      `json:"target,omitempty"`
	Identity string                 `json:"identity,omitempty"`
	Notes    []string               `json:"notes,omitempty"` // connector.Noter
}

// Can says what the session at the other end does besides listing.
type Can struct {
	Access       bool `json:"access,omitempty"`
	ObjectAccess bool `json:"object_access,omitempty"`
	Delta        bool `json:"delta,omitempty"`
	Activity     bool `json:"activity,omitempty"`
	Labels       bool `json:"labels,omitempty"`
}

// CanDo looks at a real session.
func CanDo(s connector.Session) *Can {
	var c Can
	_, c.Access = s.(connector.AccessReader)
	_, c.ObjectAccess = s.(connector.ObjectAccessReader)
	_, c.Delta = s.(connector.DeltaReader)
	_, c.Activity = s.(connector.ActivityReader)
	_, c.Labels = s.(connector.LabelReader)
	return &c
}

// Failure is an error on the way. What a caller tells apart keeps its meaning.
type Failure struct {
	Kind      string `json:"kind,omitempty"`
	Code      string `json:"code,omitempty"`
	Text      string `json:"text"`
	Permanent bool   `json:"permanent,omitempty"`
}

// ErrMethod means that the worker does not know a method.
var ErrMethod = errors.New("remote: the worker does not know this step; it may be older than the server")

var kinds = []struct {
	name string
	err  error
}{
	{"incomplete", connector.ErrIncomplete},
	{"denied", connector.ErrDenied},
	{"not_found", connector.ErrNotFound},
	{"cursor_expired", connector.ErrCursorExpired},
	{"conflict", connector.ErrConflict},
	{"uncertain", connector.ErrUncertain},
	{"impossible", connector.ErrImpossible},
	{"no_changer", reader.ErrNoChanger},
	{"not_allowed", netx.ErrNotAllowed},
	{"method", ErrMethod},
	{"timeout", context.DeadlineExceeded},
}

// Failed prepares an error for the way. It returns nil for nil.
func Failed(err error) *Failure {
	if err == nil {
		return nil
	}
	f := &Failure{Text: reader.Clip(err.Error(), 1000), Permanent: jobs.IsPermanent(err)}
	for _, k := range kinds {
		if errors.Is(err, k.err) {
			f.Kind = k.name
			break
		}
	}
	var c *jobs.Coded
	if errors.As(err, &c) {
		f.Code, f.Text = c.Code, reader.Clip(c.Text, 1000)
	}
	return f
}

// Err gives the error back.
func (f *Failure) Err() error {
	if f == nil {
		return nil
	}
	text := reader.Clip(f.Text, 1000)
	err := errors.New(text)
	if f.Code != "" {
		err = &jobs.Coded{Code: reader.Clip(f.Code, 60), Text: text}
	}
	for _, k := range kinds {
		if k.name == f.Kind {
			err = &known{text: text, kind: k.err, coded: err}
		}
	}
	if f.Permanent {
		err = jobs.Permanent(err)
	}
	return err
}

// known is an error with the text of the other end that still is one of the
// errors that callers look for.
type known struct {
	text        string
	kind, coded error
}

func (k *known) Error() string   { return k.text }
func (k *known) Unwrap() []error { return []error{k.kind, k.coded} }

// Answer is what the server says to a frame.
type Answer struct {
	Go bool `json:"go" doc:"False when nobody waits for the rest; the worker stops"`
}

// maxItems bounds one frame, and maxFrame its bytes.
const (
	maxItems = 5000
	MaxFrame = 16 << 20
)

var resultStates = map[string]bool{"complete": true, "sampled": true, "partial": true, "masked": true, "unsupported": true, "encrypted": true, "corrupt": true,
	"denied": true, "throttled": true, "failed": true, "empty": true}

// check refuses a frame that no working worker sends. Texts are cleaned where
// they are stored.
func (f *Frame) check() error {
	if n := len(f.Objects) + len(f.Facts) + len(f.Changes) + len(f.Uses) + len(f.Labels) + len(f.Found); n > maxItems {
		return fmt.Errorf("a frame with %d items", n)
	}
	for i := range f.Found {
		r := &f.Found[i]
		if !resultStates[r.State] {
			return fmt.Errorf("an object in the unknown state %q", reader.Clip(r.State, 40))
		}
		if r.Rows < 0 || r.Bytes < 0 || len(r.Similar) > 64 || len(r.Report.Findings) > 20000 || len(r.Engine) > 300 {
			return errors.New("a result out of bounds")
		}
		for _, b := range r.Similar {
			if len(b) > 64 {
				return errors.New("a result out of bounds")
			}
		}
		for _, x := range r.Report.Findings {
			if x.Class == "" || len(x.Class) > 120 || x.Confidence < 0 || x.Confidence > 1 || x.Occurrences < 0 || x.Distinct < 0 || x.Examined < 0 {
				return errors.New("a finding out of bounds")
			}
		}
	}
	return nil
}
