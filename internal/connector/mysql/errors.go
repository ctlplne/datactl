package mysql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// ErrorKind says what went wrong in terms an operator can act on.
type ErrorKind string

const (
	ErrAuth            ErrorKind = "auth_failed"           // wrong user or password, or the host is not allowed
	ErrPasswordExpired ErrorKind = "password_expired"      // the account must change its password before it can read
	ErrAccountLocked   ErrorKind = "account_locked"        // the account is locked
	ErrUnreachable     ErrorKind = "unreachable"           // no server answered at the configured address
	ErrTLS             ErrorKind = "tls"                   // the TLS handshake or verification failed, or the server has no TLS
	ErrTooManyConns    ErrorKind = "too_many_connections"  // the server or the account has no free connection
	ErrPermission      ErrorKind = "permission_denied"     // a privilege is missing, possibly revoked during the scan
	ErrConnectionLost  ErrorKind = "connection_lost"       // the connection ended: restart, failover, kill or network
	ErrQueryKilled     ErrorKind = "query_killed"          // a statement was killed by an administrator
	ErrTimeout         ErrorKind = "timeout"               // a statement or lock wait exceeded its limit
	ErrNotFound        ErrorKind = "not_found"             // the database or table no longer exists
	ErrEgress          ErrorKind = "egress_refused"        // the egress policy refused the destination
	ErrUnsuitable      ErrorKind = "no_suitable_host"      // no configured host matches replica_preference
	ErrReadOnlyRefused ErrorKind = "read_only_unavailable" // the server did not accept a read-only session, so nothing is read
	ErrServer          ErrorKind = "server_error"          // anything else the server reported
)

// Error is a connector failure with a message that is safe to show and to
// store: it never contains row values, a password or a connection string.
// The driver's own text is dropped because it can quote values (for example a
// key in a comparison error) and the account's address.
type Error struct {
	Kind    ErrorKind
	Message string
	// Number is the server error number, or zero.
	Number uint16
	is     error
}

func (e *Error) Error() string { return "mysql: " + e.Message }

// Unwrap lets errors.Is match the connector contract's sentinels:
// ErrDenied for auth, expiry, lock and privilege failures, ErrNotFound for a
// missing object, netx.ErrNotAllowed for an egress refusal, and the context
// errors for timeouts.
func (e *Error) Unwrap() error { return e.is }

// KindOf returns the kind of a classified error, or "" for any other error.
func KindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func newErr(kind ErrorKind, number uint16, is error, format string, args ...any) *Error {
	return &Error{Kind: kind, Number: number, is: is, Message: fmt.Sprintf(format, args...)}
}

// Server error numbers used for classification (MySQL and MariaDB share them).
const (
	errTooManyConns       = 1040
	errTableAccessDenied  = 1142
	errColAccessDenied    = 1143
	errDBAccessDenied     = 1044
	errAccessDenied       = 1045
	errBadDB              = 1049
	errBadTable           = 1051
	errNoSuchTable        = 1146
	errHostNotPrivileged  = 1130
	errSpecificAccess     = 1227
	errServerShutdown     = 1053
	errQueryInterrupted   = 1317
	errConnectionKilled   = 1927
	errNoSuchUser         = 1449
	errLockWaitTimeout    = 1205
	errDeadlock           = 1213
	errMustChangePassword = 1820
	errPasswordExpired    = 1862
	errAccountLocked      = 3118
	errQueryTimeout       = 3024
	errStatementTimeout   = 1969
	errUserLimit          = 1226
	errTooManyUserConns   = 1203
	errReadOnlyTx         = 1792
	errReadOnlyServer     = 1290
	errReadOnlyMaria      = 1836
	errSpecificSelect     = 1370
	errNoDefaultDB        = 1046
	errHostIsBlocked      = 1129
	errAccessDeniedNoPW   = 1698
	errSecureTransport    = 3159
	errAccountLockedMaria = 4151
)

// classify turns any error from the driver, the network or the policy into an
// *Error. Context cancellation and deadlines pass through unchanged so callers
// can tell a stop request from a failure.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var typed *Error
	if errors.As(err, &typed) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, netx.ErrNotAllowed) {
		return newErr(ErrEgress, 0, netx.ErrNotAllowed, "the egress policy refused the connection: the destination is not one of the configured hosts")
	}
	var me *gomysql.MySQLError
	if errors.As(err, &me) {
		return classifyServer(me.Number)
	}
	switch {
	case errors.Is(err, gomysql.ErrNoTLS):
		return newErr(ErrTLS, 0, nil, "the server does not support TLS, but tls_mode requires it; enable TLS on the server or choose tls_mode disable deliberately")
	case errors.Is(err, gomysql.ErrCleartextPassword):
		return newErr(ErrAuth, 0, connector.ErrDenied, "the server asked for the password in clear text (mysql_clear_password), which this connector refuses to send")
	case errors.Is(err, gomysql.ErrNativePassword), errors.Is(err, gomysql.ErrOldPassword), errors.Is(err, gomysql.ErrUnknownPlugin):
		return newErr(ErrAuth, 0, connector.ErrDenied, "the account uses an authentication plugin this connector does not support")
	}
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var verifyErr *tls.CertificateVerificationError
	var recHdr tls.RecordHeaderError
	switch {
	case errors.As(err, &hostErr):
		return newErr(ErrTLS, 0, nil, "the server certificate is not valid for the configured host name; use the name in the certificate, or tls_mode verify-ca")
	case errors.As(err, &unknownAuth):
		return newErr(ErrTLS, 0, nil, "the server certificate is not signed by a trusted authority; set tls_ca to the server's CA certificate")
	case errors.As(err, &certInvalid):
		return newErr(ErrTLS, 0, nil, "the server certificate is not valid (expired, not yet valid or not allowed for this use)")
	case errors.As(err, &verifyErr):
		return newErr(ErrTLS, 0, nil, "the server certificate could not be verified; set tls_ca to the server's CA certificate")
	case errors.As(err, &recHdr), strings.Contains(err.Error(), "tls: "):
		return newErr(ErrTLS, 0, nil, "the TLS handshake with the server failed")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return newErr(ErrTimeout, 0, context.DeadlineExceeded, "the server did not answer in time")
	}
	var ne net.Error
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, gomysql.ErrInvalidConn) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, net.ErrClosed) {
		return newErr(ErrConnectionLost, 0, nil, "the connection to the server ended; the server may have restarted, failed over or killed the session")
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			return newErr(ErrUnreachable, 0, nil, "the server refused the connection at the configured address and port")
		case errors.As(err, &ne) && ne.Timeout():
			return newErr(ErrUnreachable, 0, nil, "the server did not answer at the configured address and port in time")
		}
		return newErr(ErrUnreachable, 0, nil, "the server could not be reached at the configured address and port")
	}
	if errors.As(err, &ne) && ne.Timeout() {
		return newErr(ErrTimeout, 0, nil, "the connection to the server timed out")
	}
	if errors.As(err, &op) {
		return newErr(ErrConnectionLost, 0, nil, "the connection to the server ended")
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return newErr(ErrUnreachable, 0, nil, "the host name could not be resolved")
	}
	// Anything else may carry text from a library; keep only that it happened.
	return newErr(ErrServer, 0, nil, "the operation failed (%s)", errorClass(err))
}

// errorClass names the Go type of an error without its text.
func errorClass(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return fmt.Sprintf("%T", err)
		}
		err = next
	}
}

func classifyServer(n uint16) error {
	switch n {
	case errAccessDenied, errHostNotPrivileged, errNoSuchUser, errAccessDeniedNoPW, errNoDefaultDB:
		if n == errNoDefaultDB {
			return newErr(ErrServer, n, nil, "the server reported error %d: no database selected", n)
		}
		return newErr(ErrAuth, n, connector.ErrDenied, "the server refused the user or password, or the account is not allowed from this address (error %d)", n)
	case errSecureTransport:
		return newErr(ErrTLS, n, nil, "the server accepts only encrypted connections (error %d); use tls_mode require, verify-ca or verify-full", n)
	case errHostIsBlocked:
		return newErr(ErrAuth, n, connector.ErrDenied, "the server blocked this address after repeated connection errors (error %d); run FLUSH HOSTS on the server", n)
	case errPasswordExpired, errMustChangePassword:
		return newErr(ErrPasswordExpired, n, connector.ErrDenied, "the account's password has expired and must be changed before it can read (error %d)", n)
	case errAccountLocked, errAccountLockedMaria:
		return newErr(ErrAccountLocked, n, connector.ErrDenied, "the account is locked (error %d)", n)
	case errTooManyConns, errTooManyUserConns, errUserLimit:
		return newErr(ErrTooManyConns, n, nil, "the server or the account has no free connection (error %d); lower the source's concurrency or raise the limit", n)
	case errTableAccessDenied, errColAccessDenied, errDBAccessDenied, errSpecificAccess, errSpecificSelect:
		return newErr(ErrPermission, n, connector.ErrDenied, "a privilege is missing or was revoked (error %d)", n)
	case errBadDB, errBadTable, errNoSuchTable:
		return newErr(ErrNotFound, n, connector.ErrNotFound, "the database or table no longer exists (error %d)", n)
	case errQueryInterrupted, errConnectionKilled:
		return newErr(ErrQueryKilled, n, nil, "the statement was killed on the server (error %d)", n)
	case errQueryTimeout, errStatementTimeout:
		return newErr(ErrTimeout, n, context.DeadlineExceeded, "the statement exceeded the statement timeout (error %d); raise the budget's statement timeout or lower the row limit", n)
	case errLockWaitTimeout, errDeadlock:
		return newErr(ErrTimeout, n, nil, "the statement waited too long for a lock on the server (error %d)", n)
	case errServerShutdown:
		return newErr(ErrConnectionLost, n, nil, "the server is shutting down (error %d)", n)
	case errReadOnlyTx, errReadOnlyServer, errReadOnlyMaria:
		return newErr(ErrReadOnlyRefused, n, nil, "the server refused a statement because the session is read-only (error %d)", n)
	}
	return newErr(ErrServer, n, nil, "the server reported error %d", n)
}

// transient reports whether repeating an idempotent read can succeed.
func transient(err error) bool {
	switch KindOf(err) {
	case ErrConnectionLost, ErrUnreachable:
		return true
	case ErrTimeout:
		var e *Error
		return errors.As(err, &e) && (e.Number == errLockWaitTimeout || e.Number == errDeadlock)
	}
	return false
}
