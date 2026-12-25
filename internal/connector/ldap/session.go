package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// OIDs the session may use. Nothing else is ever sent as an extended request.
const (
	oidStartTLS = "1.3.6.1.4.1.1466.20037"
	oidWhoAmI   = "1.3.6.1.4.1.4203.1.11.3"
	oidShowDel  = "1.2.840.113556.1.4.417"
	oidPaging   = "1.2.840.113556.1.4.319"
	oidInChain  = "1.2.840.113556.1.4.1941"
)

type session struct {
	d        connector.Descriptor
	st       settings
	cfg      connector.Config
	password string
	log      *slog.Logger
	hooks    hooks

	l      *goldap.Conn
	server serverAddr // the server l is connected to
	secure bool       // the connection is protected by TLS
	next   int        // index of the server to try first
	closed bool

	// effective limits learnt from the server
	pageSize int
	root     *rootDSE
	policy   *bindInfo

	// referrals seen during this session, by target host:port
	referrals map[string]*referral
	// partitions of the forest that the directory says are not domains, by
	// normalised DN; nil until somebody needs to know
	partitions map[string]bool
	// notes collected by the current read, shown by Check and the report
	incomplete       []string
	incompleteN      int
	incompleteGroups int
}

// bindInfo is what the bind result said besides success.
type bindInfo struct {
	passwordExpiresIn int // seconds, -1 when unknown
	graceLogins       int
}

type referral struct {
	host      string
	underBase bool // the referral names a DN below a configured base
	empty     bool // all it names are partitions that hold no accounts
	followed  bool
	allowed   bool // the target host is a configured server
}

func (s *session) op(name string) {
	if s.hooks.onOp != nil {
		s.hooks.onOp(name)
	}
}

// ensure makes sure there is a bound connection, trying servers in order
// starting after the last one that failed.
func (s *session) ensure(ctx context.Context) error {
	if s.closed {
		return newErr(KindServerGone, "open", "", 0, "the session is closed", nil)
	}
	if s.l != nil && !s.l.IsClosing() {
		return nil
	}
	var last error
	for i := 0; i < len(s.st.servers); i++ {
		idx := (s.next + i) % len(s.st.servers)
		sa := s.st.servers[idx]
		l, secure, err := s.dialBind(ctx, sa)
		if err == nil {
			s.l, s.server, s.secure, s.next = l, sa, secure, idx
			if s.pageSize == 0 {
				s.pageSize = s.st.pageSize
			}
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A refused credential will be refused by every server of the same
		// directory, and retrying it risks locking the account.
		switch KindOf(err) {
		case KindBadCredentials, KindAccountLocked, KindAccountDisabled, KindAccountExpired, KindPasswordExpired, KindLogonRestricted, KindSettings, KindEgress:
			return err
		}
	}
	return last
}

// dialBind opens one connection through the egress policy, secures it and
// binds.
func (s *session) dialBind(ctx context.Context, sa serverAddr) (*goldap.Conn, bool, error) {
	addr := sa.String()
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := s.cfg.Net.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, false, classify("dial", addr, err, nil)
	}
	nc := raw
	secure := false
	if sa.mode == "ldaps" {
		tc := tls.Client(raw, s.st.tlsConfig(sa.host))
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = raw.Close()
			return nil, false, classify("tls", addr, err, nil)
		}
		nc, secure = tc, true
	}
	if sa.mode == "starttls" {
		s.op("extended:" + oidStartTLS)
		tc, err := startTLS(dctx, raw, s.st.tlsConfig(sa.host))
		if err != nil {
			_ = raw.Close()
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, classify("starttls", addr, err, nil)
		}
		nc, secure = tc, true
	}
	l := goldap.NewConn(nc, secure)
	l.Start()
	l.SetTimeout(s.st.timeout)
	if err := s.bind(ctx, l, addr, secure); err != nil {
		_ = l.Close()
		return nil, false, err
	}
	return l, secure, nil
}

func (s *session) bind(ctx context.Context, l *goldap.Conn, addr string, secure bool) error {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	s.op("bind")
	if s.st.bindDN == "" {
		if err := l.UnauthenticatedBind(""); err != nil {
			return classify("bind", addr, ctxErr(ctx, err), nil)
		}
		return nil
	}
	if !secure && !s.st.cleartext {
		// Defence in depth: settings validation already refuses this.
		return newErr(KindSettings, "bind", addr, 0, "refusing to send a password over a connection without TLS", nil)
	}
	pol := goldap.NewControlBeheraPasswordPolicy()
	res, err := l.SimpleBind(&goldap.SimpleBindRequest{Username: s.st.bindDN, Password: s.password, Controls: []goldap.Control{pol}})
	var bp *goldap.ControlBeheraPasswordPolicy
	if res != nil {
		if c := goldap.FindControl(res.Controls, goldap.ControlTypeBeheraPasswordPolicy); c != nil {
			bp, _ = c.(*goldap.ControlBeheraPasswordPolicy)
		}
	}
	if err != nil {
		return classify("bind", addr, ctxErr(ctx, err), bp)
	}
	s.policy = &bindInfo{passwordExpiresIn: -1}
	if bp != nil {
		s.policy.passwordExpiresIn, s.policy.graceLogins = int(bp.Expire), int(bp.Grace)
	}
	return nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// drop discards the connection after a failure and moves on to the next
// server for the following attempt.
func (s *session) drop() {
	if s.l != nil {
		_ = s.l.Close()
		s.l = nil
	}
	s.next = (s.next + 1) % len(s.st.servers)
}

// Close sends the unbind and closes the connection.
func (s *session) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.l != nil && !s.l.IsClosing() {
		s.op("unbind")
		_ = s.l.Unbind()
	}
	s.l = nil
	return nil
}

// retrying runs fn and, when it fails in a way that another attempt or another
// server can cure, runs it again on a fresh connection. fn must be safe to
// repeat: it emits facts that are harmless when seen twice.
func (s *session) retrying(ctx context.Context, fn func() error) error {
	const attempts = 3
	var err error
	for i := 0; i < attempts; i++ {
		if err = s.ensure(ctx); err == nil {
			err = fn()
		}
		if err == nil {
			return nil
		}
		var e *Error
		if ctx.Err() != nil || !errors.As(err, &e) || !e.Retryable() || i == attempts-1 {
			return err
		}
		s.drop()
		d := time.Duration(500*(i+1)) * time.Millisecond
		if e.Kind == KindBusy {
			d *= 4
		}
		if s.hooks.backoff != nil {
			d = time.Duration(s.hooks.backoff(i)) * time.Millisecond
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	return err
}

// Estimate cannot say cheaply how large a directory is, so it reports only
// the page size it will use.
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}

// Discover lists nothing: a directory holds identities, not data objects. The
// principals, memberships and their gaps come from ReadAccess.
func (s *session) Discover(ctx context.Context, _ connector.Scope, _ string, _ func(connector.Object) error, checkpoint func(string) error) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	return checkpoint("")
}

// searchReq is one search.
type searchReq struct {
	base     string
	scope    int
	filter   string
	attrs    []string
	controls []goldap.Control
	limit    int // size limit, 0 for none
	page     int // page size, 0 for an unpaged search
}

type searchStats struct {
	entries   int
	pages     int
	sizeLimit bool // the server stopped the result at a size limit
}

// search runs a search and calls fn for every entry as its page arrives, so
// memory stays bounded by the page size. A size limit is not an error here:
// the entries already delivered are valid, and the stats say the result was
// cut. Every other failure is returned typed after the entries received so
// far have been delivered.
func (s *session) search(ctx context.Context, r searchReq, fn func(*goldap.Entry) error) (searchStats, error) {
	var st searchStats
	if err := s.ensure(ctx); err != nil {
		return st, err
	}
	l, addr := s.l, s.server.String()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()

	var paging *goldap.ControlPaging
	if r.page > 0 {
		paging = goldap.NewControlPaging(uint32(r.page))
	}
	timeLimit := int(s.st.timeout / time.Second)
	var refs []string
	for {
		controls := slices.Clone(r.controls)
		if paging != nil {
			controls = append(controls, paging)
		}
		req := goldap.NewSearchRequest(r.base, r.scope, goldap.NeverDerefAliases, r.limit, timeLimit, false, r.filter, r.attrs, controls)
		s.op("search")
		res, err := l.Search(req)
		if res != nil {
			st.pages++
			refs = append(refs, res.Referrals...)
			for _, e := range res.Entries {
				st.entries++
				if ferr := fn(e); ferr != nil {
					if paging != nil && len(paging.Cookie) > 0 {
						s.abandonPaging(l, req, paging)
					}
					return st, ferr
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return st, ctx.Err()
			}
			cerr := classify("search", addr, err, nil)
			if KindOf(cerr) == KindSizeLimit && r.limit > 0 {
				// The caller asked for a limit and got it.
				st.sizeLimit = true
				s.noteReferrals(ctx, r, refs, fn)
				return st, nil
			}
			if KindOf(cerr) == KindSizeLimit {
				st.sizeLimit = true
			}
			return st, cerr
		}
		if paging == nil {
			break
		}
		var cookie []byte
		if c := goldap.FindControl(res.Controls, goldap.ControlTypePaging); c != nil {
			if pc, ok := c.(*goldap.ControlPaging); ok {
				cookie = pc.Cookie
			}
		}
		if len(cookie) == 0 {
			break
		}
		paging.SetCookie(cookie)
	}
	s.noteReferrals(ctx, r, refs, fn)
	return st, nil
}

// abandonPaging tells the server to drop the cursor of a paged search whose
// consumer stopped early (RFC 2696: a page size of zero).
func (s *session) abandonPaging(l *goldap.Conn, req *goldap.SearchRequest, paging *goldap.ControlPaging) {
	paging.PagingSize = 0
	req.SizeLimit = 0
	s.op("search")
	_, _ = l.Search(req)
}

// noteReferrals records the referrals a search returned and follows those
// whose target is a configured server.
func (s *session) noteReferrals(ctx context.Context, r searchReq, refs []string, fn func(*goldap.Entry) error) {
	for _, raw := range refs {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			s.recordReferral("", false, false, false)
			s.markIncomplete("a referral that cannot be read as an address was not followed")
			continue
		}
		dn := strings.TrimPrefix(u.Path, "/")
		host := u.Hostname()
		underBase := false
		if dn != "" {
			for _, b := range s.st.bases {
				if dnUnder(dn, b) {
					underBase = true
				}
			}
		}
		if s.noAccounts(ctx, dn) {
			s.recordReferral(strings.ToLower(u.Host), underBase, true, s.configured(host, u))
			continue
		}
		ref := s.recordReferral(strings.ToLower(u.Host), underBase, false, s.configured(host, u))
		// Every search that meets the referral follows it: the index, the
		// principals and the groups are read by separate searches and each
		// needs the entries behind it.
		followed := false
		if ref != nil && ref.allowed && r.base != "" {
			if err := s.followReferral(ctx, u, dn, r, fn); err == nil {
				ref.followed, followed = true, true
			}
		}
		// A referral to a DN below a base names data that this read did not see.
		if underBase && !followed {
			name, _ := validText(dn)
			s.markIncomplete(name + " is part of a search base, but another server holds it: " + strings.ToLower(u.Host) + " was not asked. Add that server, or read this part as a source of its own")
		}
	}
}

// noAccounts reports whether a DN is a partition of an Active Directory forest
// that cannot hold accounts or groups. A search from the root of a domain
// always returns references to the configuration and to the DNS zones, whose
// names look as if they were below the domain. Only domains hold accounts, and
// the directory lists which of its partitions are domains.
func (s *session) noAccounts(ctx context.Context, dn string) bool {
	if dn == "" {
		return false
	}
	root, err := s.rootDSE(ctx)
	if err != nil || !root.isAD() {
		return false
	}
	config := root.first("configurationNamingContext")
	if config != "" && dnUnder(dn, config) {
		return true
	}
	n := normDN(dn)
	if strings.HasPrefix(n, "dc=domaindnszones,") || strings.HasPrefix(n, "dc=forestdnszones,") {
		return true
	}
	if s.partitions == nil && config != "" {
		s.partitions = map[string]bool{} // also when the list cannot be read: nothing is assumed then
		const isDomain = 2               // FLAG_CR_NTDS_DOMAIN
		_, _ = s.search(ctx, searchReq{base: "CN=Partitions," + config, scope: goldap.ScopeSingleLevel, filter: "(objectClass=crossRef)", attrs: []string{"nCName", "systemFlags"}, page: min(s.pageSize, 200)}, func(e *goldap.Entry) error {
			v := newView(e)
			if flags, err := strconv.ParseInt(v.str("systemFlags"), 10, 64); err == nil && flags&isDomain == 0 && v.str("nCName") != "" {
				s.partitions[normDN(v.str("nCName"))] = true
			}
			return nil
		})
	}
	return s.partitions[n]
}

func (s *session) recordReferral(host string, underBase, empty, allowed bool) *referral {
	if s.referrals == nil {
		s.referrals = map[string]*referral{}
	}
	key := host
	if key == "" {
		key = "(unparsable)"
	}
	r := s.referrals[key]
	if r == nil {
		r = &referral{host: key, empty: true}
		s.referrals[key] = r
	}
	r.underBase = r.underBase || underBase
	r.empty = r.empty && empty
	r.allowed = allowed
	return r
}

// configured reports whether the referral target is one of the servers the
// operator listed, by host and port.
func (s *session) configured(host string, u *url.URL) bool {
	_, ok := s.configuredServer(host, u)
	return ok
}

func (s *session) configuredServer(host string, u *url.URL) (serverAddr, bool) {
	port := u.Port()
	if port == "" {
		if u.Scheme == "ldaps" {
			port = "636"
		} else {
			port = "389"
		}
	}
	for _, sa := range s.st.servers {
		if strings.EqualFold(sa.host, host) && fmt.Sprint(sa.port) == port {
			return sa, true
		}
	}
	return serverAddr{}, false
}

// followReferral repeats a search on a configured server named by a referral.
// It uses its own connection, goes through the egress policy like every
// other, and never follows a referral found on that connection.
func (s *session) followReferral(ctx context.Context, u *url.URL, dn string, r searchReq, fn func(*goldap.Entry) error) error {
	target, ok := s.configuredServer(u.Hostname(), u)
	if !ok || sameServer(target, s.server) {
		return errors.New("ldap: the referral leads to a server that has already answered or is not configured")
	}
	l, secure, err := s.dialBind(ctx, target)
	if err != nil {
		return err
	}
	sub := &session{d: s.d, st: s.st, cfg: s.cfg, password: s.password, log: s.log, hooks: s.hooks, l: l, server: target, secure: secure, pageSize: s.pageSize, referrals: s.referrals}
	sub.st.servers = []serverAddr{target}
	defer func() { _ = sub.Close() }()
	if dn != "" && dnUnder(dn, r.base) {
		r.base = dn
	}
	_, err = sub.search(ctx, r, fn)
	return err
}

func sameServer(a, b serverAddr) bool { return strings.EqualFold(a.host, b.host) && a.port == b.port }

// startTLS performs the StartTLS extended operation (RFC 4511 section 4.14)
// on a raw connection and then the TLS handshake, before the LDAP client takes
// the connection over. Doing it here keeps the handshake error typed, so a bad
// certificate is reported as one.
func startTLS(ctx context.Context, c net.Conn, cfg *tls.Config) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
		defer func() { _ = c.SetDeadline(time.Time{}) }()
	}
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "message id"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationExtendedRequest, nil, "")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.TagEOC, oidStartTLS, "request name"))
	env.AppendChild(op)
	if _, err := c.Write(env.Bytes()); err != nil {
		return nil, err
	}
	resp, err := ber.ReadPacket(c)
	if err != nil {
		return nil, err
	}
	if err := goldap.GetLDAPError(resp); err != nil {
		return nil, err
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tc, nil
}
