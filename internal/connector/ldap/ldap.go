// Package ldap reads LDAP directories (OpenLDAP, 389 Directory Server and
// other LDAPv3 servers) and Active Directory without changing them.
//
// The session can send a bind, searches, an abandon (the end of a paged
// search), an unbind, and the extended operations StartTLS and Who Am I. The
// only methods of the LDAP client that this package calls are those, which a
// source-level test enforces; a wire-level test records what a server
// receives. The bind account should still hold no write right, and Check says
// what it can see beyond what the connector needs.
//
// One implementation serves two connector kinds, "ldap" and
// "active_directory", which differ in their descriptor and preset only.
package ldap

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// Register makes both connectors available to connector.Lookup.
func Register() {
	connector.Register(New(KindLDAP))
	connector.Register(New(KindAD))
}

// New returns the connector of a kind without registering it. Kind is KindLDAP
// or KindAD; anything else is a build mistake.
func New(kind string) connector.Connector {
	if kind != KindLDAP && kind != KindAD {
		panic("ldap: unknown connector kind " + kind)
	}
	return driver{d: descriptorFor(kind)}
}

type driver struct{ d connector.Descriptor }

func (c driver) Descriptor() connector.Descriptor { return c.d }

// Open binds to the first server that accepts the account, so a wrong
// password, a locked account or an untrusted certificate fail here with a
// typed error.
func (c driver) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := c.open(ctx, cfg, nil)
	if err != nil {
		return nil, err // not s: a nil *session in the interface would be a non-nil Session
	}
	return s, nil
}

// open is Open with test hooks.
func (c driver) open(ctx context.Context, cfg connector.Config, hooks *hooks) (*session, error) {
	st, err := parseSettings(c.d, cfg)
	if err == nil {
		err = st.readAuthority(ctx, cfg)
	}
	if err != nil {
		return nil, newErr(KindSettings, "open", "", 0, err.Error(), nil)
	}
	if cfg.Net == nil {
		return nil, newErr(KindSettings, "open", "", 0, "no egress policy was supplied", nil)
	}
	s := &session{d: c.d, st: st, cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if hooks != nil {
		s.hooks = *hooks
	}
	if st.bindDN != "" {
		if cfg.Secrets == nil {
			return nil, newErr(KindSettings, "open", "", 0, "a bind account needs a password", nil)
		}
		if s.password, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, newErr(KindSettings, "open", "", 0, "the bind password could not be resolved", nil)
		}
		if s.password == "" {
			return nil, newErr(KindSettings, "open", "", 0, "the bind account has no password; an empty password would be an unauthenticated bind", nil)
		}
	}
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// hooks let tests observe and shape a session. None is set in production.
type hooks struct {
	// onOp receives the name of every protocol operation the session sends.
	onOp func(op string)
	// backoff replaces the retry delay when set.
	backoff func(attempt int) int // milliseconds
	// now replaces the clock used to judge expiry.
	now func() time.Time
}
