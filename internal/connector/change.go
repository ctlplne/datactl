package connector

import (
	"context"
	"errors"
	"time"
)

// Changing a provider is separate from reading it. A connector that can make
// changes implements ChangeOpener. The session it opens uses an identity of its
// own that the operator configured for changes, never the one that scans, and
// it is called only by the change contract after another person approved the
// exact plan.

// ChangeOpener opens a session that can make reviewed changes.
type ChangeOpener interface {
	OpenChanger(ctx context.Context, cfg Config) (Changer, error)
}

// Changer makes one precise change at a time. A change reference names the
// target together with the operation, for example "take this membership away".
// Only the connector that wrote a reference reads it.
type Changer interface {
	// Inspect reads the live state of the target.
	Inspect(ctx context.Context, ref string) (Target, error)
	// Apply makes the change when the target is still exactly in the expected
	// state, and touches nothing else. It returns ErrConflict when it is not.
	Apply(ctx context.Context, ref string, expect Target) error
	// Revert puts back what Apply took, with the same options, when nothing
	// took its place meanwhile.
	Revert(ctx context.Context, ref string, was Target) error
	// Identity names the account that makes the changes.
	Identity(ctx context.Context) (string, error)
	Close() error
}

// Target is the live state of what a change is about.
type Target struct {
	// Applied means that the change is in effect: the permission is gone, the
	// file is in quarantine, the label has the wanted value.
	Applied bool `json:"applied"`
	// Version identifies this exact state. Any edit by anybody changes it.
	Version string `json:"version,omitempty"`
	// Detail holds the options that a reversal needs, in provider terms.
	Detail map[string]string `json:"detail,omitempty"`
	// Expires is the end that the provider itself had set for the permission.
	// Nobody gets it back after that.
	Expires *time.Time `json:"expires_at,omitempty"`
	// Text describes the target for people.
	Text string `json:"text,omitempty"`
	// Statement is what Apply would send, for the reviewer.
	Statement string `json:"statement,omitempty"`
	// Undo is what Revert would send.
	Undo string `json:"undo,omitempty"`
}

// NoWayBack is the key of Target.Detail under which a connector says why a step
// cannot be taken back. The plan then says so, and a reversal is refused.
const NoWayBack = "no_way_back"

// ChangeKind describes one kind of change a connector can make.
type ChangeKind struct {
	ID    string `json:"id"` // remove_membership or remove_grant
	Title string `json:"title"`
	Grant string `json:"grant"` // least privileges of the change identity
	Why   string `json:"why"`
	// Script sets up an identity that can do no more than this, ready for an
	// administrator of the source to review and run.
	Script string `json:"script,omitempty"`
}

var (
	// ErrConflict means somebody else changed the target meanwhile. Nothing was
	// done.
	ErrConflict = errors.New("connector: the target changed since it was reviewed")
	// ErrUncertain means the provider did not answer after the change was sent.
	// It may have happened. The caller inspects before it does anything else.
	ErrUncertain = errors.New("connector: the outcome of the change is not known")
	// ErrImpossible means the provider will never make this change. Any other
	// error counts as an outage: the caller looks at the target and tries again.
	ErrImpossible = errors.New("connector: the provider cannot make this change")
)
