package ldap

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind classifies a failure for the operator and for retry decisions.
type Kind string

const (
	KindSettings           Kind = "settings"
	KindEgress             Kind = "egress_refused"
	KindUnreachable        Kind = "unreachable"
	KindCertificate        Kind = "certificate"
	KindTLS                Kind = "tls"
	KindBadCredentials     Kind = "bad_credentials"
	KindAccountLocked      Kind = "account_locked"
	KindAccountDisabled    Kind = "account_disabled"
	KindAccountExpired     Kind = "account_expired"
	KindPasswordExpired    Kind = "password_expired"
	KindLogonRestricted    Kind = "logon_restricted"
	KindInsufficientAccess Kind = "insufficient_access"
	KindNoSuchObject       Kind = "no_such_object"
	KindUnwilling          Kind = "unwilling_to_perform"
	KindBusy               Kind = "busy"
	KindUnavailable        Kind = "unavailable"
	KindSizeLimit          Kind = "size_limit"
	KindTimeLimit          Kind = "time_limit"
	KindAdminLimit         Kind = "admin_limit"
	KindServerGone         Kind = "server_gone"
	KindMalformed          Kind = "malformed"
	KindProtocol           Kind = "protocol"
	KindSecurityRequired   Kind = "security_required"
)

// Error is the only error type this connector returns for provider problems.
// Its text names the operation, the server address and the kind. It never
// carries the password, a filter or an attribute value, and it does not copy
// the server's free-text diagnostic, which can echo a distinguished name or a
// value. The numeric result code and, for Active Directory bind failures, the
// documented sub-code are kept.
type Error struct {
	Kind   Kind
	Op     string // bind, search, starttls, whoami, dial, tls
	Server string // host:port
	Code   int    // LDAP result code, 0 when none
	Sub    string // Active Directory bind sub-code in hex, for example 775
	Hint   string // short fixed text that helps an operator
	cause  error
}

func (e *Error) Error() string {
	var sb strings.Builder
	sb.WriteString("ldap ")
	sb.WriteString(e.Op)
	if e.Server != "" {
		sb.WriteString(" on ")
		sb.WriteString(e.Server)
	}
	sb.WriteString(": ")
	sb.WriteString(string(e.Kind))
	if e.Code != 0 {
		sb.WriteString(" (result code ")
		sb.WriteString(strconv.Itoa(e.Code))
		if n, ok := goldap.LDAPResultCodeMap[uint16(e.Code)]; ok {
			sb.WriteString(" ")
			sb.WriteString(n)
		}
		if e.Sub != "" {
			sb.WriteString(", sub-code ")
			sb.WriteString(e.Sub)
		}
		sb.WriteString(")")
	}
	if e.Hint != "" {
		sb.WriteString(": ")
		sb.WriteString(e.Hint)
	}
	return sb.String()
}

// Unwrap exposes the cause for errors.As (for example a certificate error)
// without adding its text to Error().
func (e *Error) Unwrap() error { return e.cause }

// Is lets callers test the common connector sentinels.
func (e *Error) Is(target error) bool {
	switch target {
	case connector.ErrDenied:
		switch e.Kind {
		case KindBadCredentials, KindAccountLocked, KindAccountDisabled, KindAccountExpired, KindPasswordExpired, KindLogonRestricted, KindInsufficientAccess:
			return true
		}
	case netx.ErrNotAllowed:
		return e.Kind == KindEgress
	}
	return false
}

// Retryable reports whether the same request may succeed a little later or on
// another server.
func (e *Error) Retryable() bool {
	switch e.Kind {
	case KindBusy, KindUnavailable, KindServerGone, KindUnreachable, KindTimeLimit:
		return true
	}
	return false
}

// KindOf returns the kind of a connector error, or "" for any other error.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func newErr(kind Kind, op, server string, code int, hint string, cause error) *Error {
	return &Error{Kind: kind, Op: op, Server: server, Code: code, Hint: hint, cause: cause}
}

var adSubCode = regexp.MustCompile(`(?i)\bdata ([0-9a-f]{3,4})\b`)

// adBindKinds maps the sub-codes Active Directory and Samba put after
// "data" in the diagnostic of an invalid-credentials result.
var adBindKinds = map[string]struct {
	kind Kind
	hint string
}{
	"52e": {KindBadCredentials, "the user name or password is wrong"},
	"525": {KindBadCredentials, "the account does not exist"},
	"530": {KindLogonRestricted, "the account may not log on at this time"},
	"531": {KindLogonRestricted, "the account may not log on from this workstation"},
	"532": {KindPasswordExpired, "the password has expired"},
	"533": {KindAccountDisabled, "the account is disabled"},
	"568": {KindLogonRestricted, "too many context identifiers"},
	"701": {KindAccountExpired, "the account has expired"},
	"773": {KindPasswordExpired, "the password must be changed before the account can bind"},
	"775": {KindAccountLocked, "the account is locked out"},
}

// classify turns anything a call returned into a typed error. Context errors
// pass through unchanged so that callers can still test for cancellation.
func classify(op, server string, err error, bindPolicy *goldap.ControlBeheraPasswordPolicy) error {
	if err == nil {
		return nil
	}
	var typed *Error
	if errors.As(err, &typed) {
		return err
	}
	if errors.Is(err, netx.ErrNotAllowed) {
		return newErr(KindEgress, op, server, 0, "the destination is not part of this source's settings", err)
	}
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var inval x509.CertificateInvalidError
	var rec *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknown):
		return newErr(KindCertificate, op, server, 0, "the server certificate is signed by an authority that is not trusted; set the CA certificate", err)
	case errors.As(err, &host):
		return newErr(KindCertificate, op, server, 0, "the server certificate is not valid for the host name used; use a name in the certificate or set tls_server_name", err)
	case errors.As(err, &inval):
		return newErr(KindCertificate, op, server, 0, certReason(inval.Reason), err)
	case errors.As(err, &rec):
		// Platform verifiers (macOS, Windows) return plain text errors, so the
		// reason is taken from the text. The text is not copied into ours.
		m := strings.ToLower(rec.Error())
		switch {
		case strings.Contains(m, "expired") || strings.Contains(m, "not yet valid"):
			return newErr(KindCertificate, op, server, 0, certReason(x509.Expired), err)
		case strings.Contains(m, "not trusted") || strings.Contains(m, "unknown authority") || strings.Contains(m, "unable to get local issuer") || strings.Contains(m, "untrusted"):
			return newErr(KindCertificate, op, server, 0, "the server certificate is signed by an authority that is not trusted; set the CA certificate", err)
		case strings.Contains(m, "not valid for") || strings.Contains(m, "does not match") || strings.Contains(m, "host name") || strings.Contains(m, "hostname"):
			return newErr(KindCertificate, op, server, 0, "the server certificate is not valid for the host name used; use a name in the certificate or set tls_server_name", err)
		}
		return newErr(KindCertificate, op, server, 0, "the server certificate could not be verified", err)
	}
	var tlsRecord tls.RecordHeaderError
	if errors.As(err, &tlsRecord) {
		return newErr(KindTLS, op, server, 0, "the server did not answer with TLS; check the port and the TLS mode", err)
	}
	var le *goldap.Error
	if errors.As(err, &le) {
		return classifyResult(op, server, le, bindPolicy)
	}
	if errors.Is(err, goldap.ErrSizeLimitExceeded) {
		return newErr(KindSizeLimit, op, server, goldap.LDAPResultSizeLimitExceeded, "", err)
	}
	if m := err.Error(); strings.Contains(m, "unable to read LDAP response packet") {
		for _, gone := range []string{"EOF", "closed", "reset by peer", "broken pipe"} {
			if strings.Contains(m, gone) {
				return newErr(KindServerGone, op, server, 0, "the connection was closed by the server or the network", err)
			}
		}
		return newErr(KindMalformed, op, server, 0, "the server sent a message that is not valid LDAP", err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return newErr(KindTimeLimit, op, server, 0, "the server did not answer in time", err)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return newErr(KindServerGone, op, server, 0, "the connection was closed by the server or the network", err)
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		if oe.Op == "dial" {
			return newErr(KindUnreachable, op, server, 0, "the server could not be reached", err)
		}
		return newErr(KindServerGone, op, server, 0, "the connection was lost", err)
	}
	return newErr(KindProtocol, op, server, 0, "", err)
}

func certReason(r x509.InvalidReason) string {
	switch r {
	case x509.Expired:
		return "the server certificate has expired or is not yet valid"
	case x509.IncompatibleUsage:
		return "the server certificate is not valid for server authentication"
	case x509.NameMismatch, x509.NameConstraintsWithoutSANs:
		return "the server certificate does not match the host name"
	default:
		return "the server certificate is not acceptable"
	}
}

func classifyResult(op, server string, le *goldap.Error, pol *goldap.ControlBeheraPasswordPolicy) error {
	code := int(le.ResultCode)
	diag := ""
	if le.Err != nil {
		diag = le.Err.Error()
	}
	mk := func(k Kind, hint string) *Error { return newErr(k, op, server, code, hint, le) }
	switch le.ResultCode {
	case goldap.ErrorNetwork:
		if errors.Is(le.Err, io.EOF) || errors.Is(le.Err, net.ErrClosed) || strings.Contains(diag, "closed") || strings.Contains(diag, "EOF") || strings.Contains(diag, "reset by peer") || strings.Contains(diag, "broken pipe") {
			return newErr(KindServerGone, op, server, 0, "the connection was closed by the server or the network", le)
		}
		if strings.Contains(diag, "timed out") || strings.Contains(diag, "timeout") {
			return newErr(KindTimeLimit, op, server, 0, "the server did not answer in time", le)
		}
		return newErr(KindServerGone, op, server, 0, "the connection failed", le)
	case goldap.ErrorMalformedPacket, goldap.ErrorUnexpectedResponse, goldap.ErrorUnexpectedMessage:
		return newErr(KindMalformed, op, server, 0, "the server sent a message that is not valid LDAP", le)
	case goldap.ErrorEmptyPassword:
		return newErr(KindSettings, op, server, 0, "an empty password is refused because it would be an unauthenticated bind", le)
	case goldap.LDAPResultInvalidCredentials:
		e := mk(KindBadCredentials, "the bind DN or password is wrong")
		if m := adSubCode.FindStringSubmatch(diag); m != nil {
			sub := strings.ToLower(m[1])
			if k, ok := adBindKinds[sub]; ok {
				e.Kind, e.Hint, e.Sub = k.kind, k.hint, sub
			}
		}
		if pol != nil && pol.Error >= 0 {
			switch pol.Error {
			case 0:
				e.Kind, e.Hint = KindPasswordExpired, "the password has expired"
			case 1:
				e.Kind, e.Hint = KindAccountLocked, "the account is locked out by the password policy"
			case 2:
				e.Kind, e.Hint = KindPasswordExpired, "the password must be changed before the account can bind"
			}
		}
		lower := strings.ToLower(diag)
		if e.Kind == KindBadCredentials && (strings.Contains(lower, "inactivat") || strings.Contains(lower, "account locked")) {
			e.Kind, e.Hint = KindAccountLocked, "the account is locked or inactivated"
		}
		return e
	case goldap.LDAPResultInsufficientAccessRights, goldap.LDAPResultAuthorizationDenied:
		return mk(KindInsufficientAccess, "the account may not read this part of the directory")
	case goldap.LDAPResultNoSuchObject:
		return mk(KindNoSuchObject, "the base DN does not exist or is not visible to this account")
	case goldap.LDAPResultUnwillingToPerform:
		return mk(KindUnwilling, "the server refused the request, for example because a bind over clear text is not allowed, or the search is too expensive")
	case goldap.LDAPResultBusy:
		return mk(KindBusy, "the server is busy; the read will be retried")
	case goldap.LDAPResultUnavailable, goldap.LDAPResultServerDown, goldap.LDAPResultConnectError:
		return mk(KindUnavailable, "the server is not accepting requests")
	case goldap.LDAPResultSizeLimitExceeded:
		return mk(KindSizeLimit, "the server stopped the result at its size limit")
	case goldap.LDAPResultTimeLimitExceeded, goldap.LDAPResultTimeout:
		return mk(KindTimeLimit, "the server stopped the search at its time limit")
	case goldap.LDAPResultAdminLimitExceeded:
		return mk(KindAdminLimit, "the server stopped the search at an administrative limit")
	case goldap.LDAPResultStrongAuthRequired, goldap.LDAPResultConfidentialityRequired:
		return mk(KindSecurityRequired, "the server requires a protected connection; use LDAPS or StartTLS")
	case goldap.LDAPResultProtocolError, goldap.LDAPResultOperationsError:
		// Active Directory answers a search with a bad cookie, a missing
		// bind or an unsupported control with these codes.
		return mk(KindProtocol, "")
	}
	return mk(KindProtocol, "")
}

// IncompleteError reports facts that were emitted correctly but did not cover
// everything in scope. It matches connector.ErrIncomplete.
type IncompleteError struct {
	Reasons []string // short, fixed wording; never attribute values
	Groups  int      // groups whose member list is partial
}

func (e *IncompleteError) Error() string {
	n := len(e.Reasons)
	switch {
	case n == 0:
		return "ldap: the collection is incomplete"
	case n <= 3:
		return "ldap: the collection is incomplete: " + strings.Join(e.Reasons, "; ")
	}
	return fmt.Sprintf("ldap: the collection is incomplete: %s; and %d more", strings.Join(e.Reasons[:3], "; "), n-3)
}

// Is matches the connector-level sentinel.
func (e *IncompleteError) Is(target error) bool { return target == connector.ErrIncomplete }
