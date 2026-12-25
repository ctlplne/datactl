package mongodb

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// ErrorKind says what went wrong in terms an operator can act on.
type ErrorKind string

const (
	ErrAuth           ErrorKind = "auth_failed"          // wrong user, password or mechanism, or the authentication database is wrong
	ErrUnreachable    ErrorKind = "unreachable"          // no server answered at the configured addresses
	ErrTLS            ErrorKind = "tls"                  // the handshake or the certificate check failed, or the server has no TLS
	ErrReplicaSet     ErrorKind = "replica_set_mismatch" // the servers belong to another replica set than replica_set
	ErrNoMember       ErrorKind = "no_suitable_member"   // no listed member matches read_preference, or the members that exist are not on the allow list
	ErrPermission     ErrorKind = "permission_denied"    // a privilege is missing, possibly revoked during the scan
	ErrConnectionLost ErrorKind = "connection_lost"      // the connection ended: restart, failover, kill or network
	ErrFailover       ErrorKind = "primary_changed"      // an election or a step-down interrupted the command
	ErrQueryKilled    ErrorKind = "operation_killed"     // an administrator ended the operation
	ErrTimeout        ErrorKind = "timeout"              // maxTimeMS or the deadline was exceeded
	ErrNotFound       ErrorKind = "not_found"            // the database or collection no longer exists
	ErrEgress         ErrorKind = "egress_refused"       // the egress policy refused the destination
	ErrThrottled      ErrorKind = "throttled"            // the server asked clients to back off
	ErrSeedList       ErrorKind = "seed_list"            // the DNS seed list could not be resolved or is not acceptable
	ErrResponseTooBig ErrorKind = "response_too_large"   // a command returned more than the connector accepts
	ErrServer         ErrorKind = "server_error"         // anything else the server reported
)

// Error is a connector failure with a message that is safe to show and to
// store: it never contains a document value, a password or a connection
// string. The driver's own text is dropped because it can quote values and
// the account's address.
type Error struct {
	Kind    ErrorKind
	Message string
	// Code is the server error code, or zero.
	Code int32
	is   error
}

func (e *Error) Error() string { return "mongodb: " + e.Message }

// Unwrap lets errors.Is match the connector contract's sentinels:
// ErrDenied for authentication and privilege failures, ErrNotFound for a
// missing collection, netx.ErrNotAllowed for an egress refusal, and the
// context errors for timeouts.
func (e *Error) Unwrap() error { return e.is }

// KindOf returns the kind of a classified error, or "" for any other error.
func KindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func newErr(kind ErrorKind, code int32, is error, format string, args ...any) *Error {
	return &Error{Kind: kind, Code: code, is: is, Message: fmt.Sprintf(format, args...)}
}

// Server error codes used for classification.
const (
	codeUnauthorized         = 13
	codeAuthFailed           = 18
	codeNamespaceNotFound    = 26
	codeCursorNotFound       = 43
	codeMaxTimeMSExpired     = 50
	codeExceededTimeLimit    = 262
	codeShutdown             = 91
	codeInterrupted          = 11601
	codeInterruptedShutdown  = 11600
	codeInterruptedReplState = 11602
	codeStepDown             = 189
	codeNotWritablePrimary   = 10107
	codeNotPrimaryNoSecOK    = 13435
	codeNotPrimaryOrSec      = 13436
	codeCursorKilled         = 237
	codeUserNotFound         = 11
	codeNoSuchRole           = 31
	codeResponseTooBig       = 10334
	codeSystemOverloaded     = 462 // IngressRequestRateLimitExceeded; also reported through the label
	codeBadValue             = 2
	codeBadHint              = 2
)

// classify turns any error from the driver, the network or the policy into an
// *Error. Context cancellation passes through unchanged so callers can tell a
// stop request from a failure.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var typed *Error
	if errors.As(err, &typed) {
		return err
	}
	var cb *callbackError
	if errors.As(err, &cb) || errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, netx.ErrNotAllowed) {
		return newErr(ErrEgress, 0, err, "a destination the server announced or the seed list returned is not on the egress allow list; add every replica set member to hosts, or check the DNS seed list")
	}
	var se mongo.ServerError
	isServer := errors.As(err, &se)
	if isServer && firstCode(se) != 0 {
		return classifyServer(se)
	}
	text := err.Error()
	low := strings.ToLower(text)
	switch {
	case isTLSError(err, low):
		return newErr(ErrTLS, 0, err, "the TLS handshake failed or the server certificate was not accepted; check tls_mode, tls_ca and the server certificate's names and validity")
	case strings.Contains(low, "authenticationfailed") || strings.Contains(low, "authentication failed") || strings.Contains(low, "auth error") || strings.Contains(low, "unable to authenticate"):
		return newErr(ErrAuth, codeAuthFailed, connector.ErrDenied, "authentication failed; check the user, the password, auth_source and auth_mechanism")
	case strings.Contains(low, "replica set name") || strings.Contains(low, "replicaset") && strings.Contains(low, "mismatch"):
		return newErr(ErrReplicaSet, 0, err, "the servers belong to another replica set than the configured replica_set")
	case (errors.Is(err, context.DeadlineExceeded) || strings.Contains(low, "context deadline exceeded") || strings.Contains(low, "i/o timeout") && !strings.Contains(low, "server selection")) && !strings.Contains(low, "server selection"):
		return newErr(ErrTimeout, 0, err, "the operation did not finish within its time limit; raise the statement timeout or read less")
	case strings.Contains(low, "server selection"):
		if strings.Contains(low, "netx: destination is not configured") {
			return newErr(ErrEgress, 0, netx.ErrNotAllowed, "the only members that match are not on the egress allow list; add every replica set member to hosts")
		}
		if strings.Contains(low, "connection refused") || strings.Contains(low, "no such host") || strings.Contains(low, "i/o timeout") || strings.Contains(low, "no route") || strings.Contains(low, "network is unreachable") {
			return newErr(ErrUnreachable, 0, err, "no server answered at the configured addresses; check hosts, the port and the network path")
		}
		return newErr(ErrNoMember, 0, err, "no member that matches read_preference and replica_set could be reached within the selection timeout; check that the members are up, listed in hosts, and that replica_set is right")
	case isNetwork(err):
		return newErr(ErrConnectionLost, 0, err, "the connection to the server ended; the server restarted, failed over, killed the connection or the network dropped it")
	case isServer:
		return classifyServer(se)
	}
	return newErr(ErrServer, 0, err, "the driver reported an error that is not classified (%T)", err)
}

func isTLSError(err error, low string) bool {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	if errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &hn) {
		return true
	}
	return strings.Contains(low, "x509:") || strings.Contains(low, "tls:") || strings.Contains(low, "certificate") || strings.Contains(low, "handshake failure")
}

func isNetwork(err error) bool {
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &ne) || mongo.IsNetworkError(err)
}

func classifyServer(se mongo.ServerError) error {
	code := int32(0)
	for _, c := range []int{codeUnauthorized, codeAuthFailed, codeNamespaceNotFound, codeCursorNotFound, codeMaxTimeMSExpired, codeExceededTimeLimit, codeShutdown, codeInterrupted,
		codeInterruptedShutdown, codeInterruptedReplState, codeStepDown, codeNotWritablePrimary, codeNotPrimaryNoSecOK, codeNotPrimaryOrSec, codeCursorKilled, codeUserNotFound, codeNoSuchRole,
		codeResponseTooBig, codeSystemOverloaded} {
		if se.HasErrorCode(c) {
			code = int32(c)
			break
		}
	}
	switch {
	case se.HasErrorLabel("SystemOverloadedError") || code == codeSystemOverloaded:
		return newErr(ErrThrottled, code, nil, "the server is overloaded and asked clients to back off; lower max_concurrency or requests_per_second")
	case code == codeUnauthorized:
		return newErr(ErrPermission, code, connector.ErrDenied, "a privilege is missing or was revoked; Check lists the exact grants")
	case code == codeAuthFailed || code == codeUserNotFound:
		return newErr(ErrAuth, code, connector.ErrDenied, "authentication failed; check the user, the password, auth_source and auth_mechanism")
	case code == codeNamespaceNotFound:
		return newErr(ErrNotFound, code, connector.ErrNotFound, "the database or collection no longer exists")
	case code == codeNoSuchRole:
		return newErr(ErrNotFound, code, connector.ErrNotFound, "a role named by a user no longer exists")
	case code == codeMaxTimeMSExpired || code == codeExceededTimeLimit:
		return newErr(ErrTimeout, code, context.DeadlineExceeded, "the operation exceeded its time limit (maxTimeMS); raise the statement timeout or read less")
	case code == codeStepDown || code == codeNotWritablePrimary || code == codeNotPrimaryNoSecOK || code == codeNotPrimaryOrSec || code == codeInterruptedReplState || code == codeShutdown || code == codeInterruptedShutdown:
		return newErr(ErrFailover, code, nil, "the member stepped down or shut down while the command ran; the read continues on the member that is primary or secondary now")
	case code == codeInterrupted || code == codeCursorKilled:
		return newErr(ErrQueryKilled, code, nil, "the operation was ended by an administrator (killOp)")
	case code == codeCursorNotFound:
		return newErr(ErrConnectionLost, code, nil, "the cursor is gone because the member restarted, changed role or timed it out")
	case code == codeResponseTooBig:
		return newErr(ErrResponseTooBig, code, nil, "a reply was larger than the server allows")
	}
	return newErr(ErrServer, int32(firstCode(se)), nil, "the server refused the command with code %d (%s)", firstCode(se), safeName(se))
}

func firstCode(se mongo.ServerError) int {
	var ce mongo.CommandError
	if errors.As(se, &ce) {
		return int(ce.Code)
	}
	return 0
}

// safeName returns the server's symbolic error name, which is a fixed word such
// as "NamespaceNotFound", never a message that could quote data.
func safeName(se mongo.ServerError) string {
	var ce mongo.CommandError
	if errors.As(se, &ce) && ce.Name != "" {
		return ce.Name
	}
	return "unnamed"
}

// retryable reports whether a failed batch may be asked again from the same
// position: the server was away or moved, nothing else.
func retryable(err error) bool {
	switch KindOf(err) {
	case ErrConnectionLost, ErrFailover, ErrNoMember, ErrUnreachable, ErrThrottled:
		return true
	}
	return false
}
