// Package reader opens a source on the host where it runs and looks at what is in
// it. The server does this for sources that it reaches itself. A worker does it
// for the sources of its site: content is read, parsed and classified there, and
// only what was found leaves the site.
package reader

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Source is what an operator configured, as a session needs it.
type Source struct {
	ID       ids.UUID
	Kind     string
	Name     string
	Settings map[string]string
	Scope    connector.Scope
	Budget   connector.Budget
	ReadMode string
	Secrets  map[string]Secret
	// Site is where the source is. The workers of that site read it when Away is
	// set, and otherwise the server does.
	Site ids.UUID
	Away bool
	// Opaque means that names stay at the site.
	Opaque bool
}

// Sealable are the kinds of sources whose permissions give the same answers when
// a site seals their names. The rules of other kinds look into names, such as
// patterns of keys, and would answer wrongly, so those sources are not read at a
// site that keeps its names.
var Sealable = map[string]bool{"files": true, "postgres": true}

// Secret is either sealed with the key of its organisation or a reference that
// is resolved on the host that opens the source.
type Secret struct {
	Sealed    []byte
	Reference string
}

// Host is what sources may use of the host that opens them.
type Host struct {
	Place   secretref.Place
	Observe netx.Observer // receives every outbound connection attempt
	// Allow is where sources may lead at all. Nil allows whatever the settings of
	// a source name.
	Allow []netx.Rule
}

// Lent refuses settings that use more of the host than its operator lends to
// the organisation.
func Lent(place secretref.Place, d connector.Descriptor, settings map[string]string) error {
	for _, u := range d.HostUses(settings) {
		var err error
		switch u.Kind {
		case connector.HostFolders:
			err = place.Folder(u.Value)
		case connector.HostEndpoint:
			err = place.TokenService(u.Value)
		case connector.HostIdentity:
			err = place.Identity()
		default:
			err = place.Check("file:" + u.Value)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", u.Title, err)
		}
	}
	return nil
}

// Config is the only way to a configuration that opens a source, so whatever the
// settings use of the host is checked here every time, also when they were saved
// before its operator changed what is lent. The egress policy allows exactly the
// destinations that the connector declares.
func (h Host) Config(src Source, c connector.Connector, purpose string, secret func(ctx context.Context, key string) (string, error)) (connector.Config, error) {
	place := h.Place
	if err := Lent(place, c.Descriptor(), src.Settings); err != nil {
		return connector.Config{}, jobs.Permanent(&jobs.Coded{Code: "host_refused", Text: Clip(err.Error(), 300)})
	}
	policy := netx.NewPolicy()
	policy.Observe(h.Observe)
	if place.Guest != "" {
		policy.Shield(netx.OfTheHost)
	}
	cfg := connector.Config{SourceID: ids.Format("src", src.ID), Settings: src.Settings, Budget: src.Budget, Net: policy, Secrets: secret,
		Own: place.Own, ReadFile: func(_ context.Context, path string) ([]byte, error) { return place.File(path) }}
	rules, err := c.Endpoints(cfg)
	if err != nil {
		return cfg, jobs.Permanent(&jobs.Coded{Code: "invalid_settings", Text: err.Error()})
	}
	for i, r := range rules {
		if h.Allow != nil && !slices.ContainsFunc(h.Allow, func(a netx.Rule) bool { return a.Covers(r) }) {
			return cfg, jobs.Permanent(&jobs.Coded{Code: "host_refused", Text: Clip(fmt.Sprintf("whoever runs the host does not allow connections to %s, port %d", r.Host, r.Port), 300)})
		}
		rules[i].Purpose = purpose + " " + cfg.SourceID
	}
	policy.Set(rules)
	return cfg, nil
}

// Known returns the connector of a source.
func Known(kind string) (connector.Connector, error) {
	c, ok := connector.Lookup(kind)
	if !ok {
		return nil, jobs.Permanent(&jobs.Coded{Code: "unknown_connector", Text: "this version has no connector for " + kind})
	}
	return c, nil
}

// ErrNoChanger means that a source cannot be changed: its connector does not
// support it, or no account for changes is configured.
var ErrNoChanger = errors.New("reader: this source has no account for changes")

// Changes returns the part of a connector that changes a source.
func Changes(src Source) (connector.Connector, connector.ChangeOpener, error) {
	c, ok := connector.Lookup(src.Kind)
	if !ok {
		return nil, nil, ErrNoChanger
	}
	o, ok := c.(connector.ChangeOpener)
	if !ok || src.Settings["change_user"] == "" {
		return nil, nil, ErrNoChanger
	}
	return c, o, nil
}

// Explain turns an error of a source into one with a stable code and a text that
// is safe to store.
func Explain(err error) error {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return &jobs.Coded{Code: "access_denied", Text: "the source refused the configured identity"}
	case errors.Is(err, netx.ErrNotAllowed):
		return jobs.Permanent(&jobs.Coded{Code: "egress_refused", Text: "the connector tried to reach a destination that is not part of its settings"})
	case errors.Is(err, context.DeadlineExceeded):
		return &jobs.Coded{Code: "timeout", Text: "the source did not answer in time"}
	}
	var c *jobs.Coded
	if errors.As(err, &c) {
		return err
	}
	return &jobs.Coded{Code: "source_error", Text: Clip(err.Error(), 300)}
}

// Clip shortens a text of a source for a person and takes out what would break a
// line.
func Clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
