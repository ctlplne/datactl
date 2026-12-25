package redis

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// ErrorKind says what went wrong in terms an operator can act on.
type ErrorKind string

const (
	ErrAuth           ErrorKind = "auth_failed"       // wrong user or password
	ErrAuthRequired   ErrorKind = "auth_required"     // the server wants a password and none was configured
	ErrPermission     ErrorKind = "permission_denied" // the ACL refuses a command or a key
	ErrUnreachable    ErrorKind = "unreachable"
	ErrTLS            ErrorKind = "tls"
	ErrConnectionLost ErrorKind = "connection_lost"
	ErrTimeout        ErrorKind = "timeout"
	ErrEgress         ErrorKind = "egress_refused"
	ErrLoading        ErrorKind = "loading"          // the server is still loading its data set
	ErrBusy           ErrorKind = "busy"             // a script or a save blocks the server
	ErrCluster        ErrorKind = "cluster_redirect" // the key lives on another node of a cluster
	ErrUnsupported    ErrorKind = "unsupported"      // an unknown command or a module that is missing
	ErrNotFound       ErrorKind = "not_found"
	ErrServer         ErrorKind = "server_error"
)

// Error is a connector failure whose text never contains a key, a value, a
// password or an address.
type Error struct {
	Kind    ErrorKind
	Message string
	is      error
}

func (e *Error) Error() string { return "redis: " + e.Message }
func (e *Error) Unwrap() error { return e.is }

// KindOf returns the kind of a classified error, or "" for any other error.
func KindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func newErr(kind ErrorKind, is error, format string, args ...any) *Error {
	return &Error{Kind: kind, is: is, Message: fmt.Sprintf(format, args...)}
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var typed *Error
	if errors.As(err, &typed) || errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, netx.ErrNotAllowed) {
		return newErr(ErrEgress, err, "the destination is not on the egress allow list")
	}
	var se *serverError
	if errors.As(err, &se) {
		return classifyCode(se.code)
	}
	low := strings.ToLower(err.Error())
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var ne net.Error
	switch {
	case errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) || strings.Contains(low, "x509:") || strings.Contains(low, "tls:"):
		return newErr(ErrTLS, err, "the TLS handshake failed or the server certificate was not accepted; check tls_mode, tls_ca and the certificate")
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return newErr(ErrTimeout, context.DeadlineExceeded, "the command did not finish within its time limit")
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(low, "no such host") || strings.Contains(low, "no route") || strings.Contains(low, "network is unreachable"):
		return newErr(ErrUnreachable, err, "no server answered at the configured address; check hosts and the network path")
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.As(err, &ne):
		return newErr(ErrConnectionLost, err, "the connection ended: the server restarted, closed an idle connection or the network dropped it")
	}
	return newErr(ErrServer, err, "an unclassified failure (%T)", err)
}

func classifyCode(code string) error {
	switch code {
	case "WRONGPASS":
		return newErr(ErrAuth, connector.ErrDenied, "authentication failed; check user and password")
	case "NOAUTH":
		return newErr(ErrAuthRequired, connector.ErrDenied, "the server requires authentication; configure a password")
	case "NOPERM":
		return newErr(ErrPermission, connector.ErrDenied, "the ACL refuses a command or a key; Check names what is missing")
	case "LOADING":
		return newErr(ErrLoading, nil, "the server is loading its data set")
	case "BUSY", "MASTERDOWN", "TRYAGAIN":
		return newErr(ErrBusy, nil, "the server is busy")
	case "MOVED", "ASK", "CROSSSLOT", "CLUSTERDOWN":
		return newErr(ErrCluster, nil, "the key lives on another node of a cluster; list every master in hosts")
	case "ERR":
		return newErr(ErrServer, nil, "the server refused the command")
	}
	return newErr(ErrServer, nil, "the server replied %s", code)
}

func retryable(err error) bool {
	switch KindOf(err) {
	case ErrConnectionLost, ErrLoading, ErrBusy, ErrUnreachable:
		return true
	}
	return false
}
