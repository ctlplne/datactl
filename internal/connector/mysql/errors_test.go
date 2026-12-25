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
	"testing"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestServerErrorsBecomeTypedErrorsWithSafeMessages(t *testing.T) {
	cases := []struct {
		number uint16
		kind   ErrorKind
		denied bool
		notFnd bool
	}{
		{1045, ErrAuth, true, false},
		{1130, ErrAuth, true, false},
		{1129, ErrAuth, true, false},
		{1862, ErrPasswordExpired, true, false},
		{1820, ErrPasswordExpired, true, false},
		{3118, ErrAccountLocked, true, false},
		{1040, ErrTooManyConns, false, false},
		{1203, ErrTooManyConns, false, false},
		{1226, ErrTooManyConns, false, false},
		{1142, ErrPermission, true, false},
		{1143, ErrPermission, true, false},
		{1044, ErrPermission, true, false},
		{1227, ErrPermission, true, false},
		{1049, ErrNotFound, false, true},
		{1146, ErrNotFound, false, true},
		{1317, ErrQueryKilled, false, false},
		{1927, ErrQueryKilled, false, false},
		{3024, ErrTimeout, false, false},
		{1969, ErrTimeout, false, false},
		{1205, ErrTimeout, false, false},
		{1053, ErrConnectionLost, false, false},
		{1792, ErrReadOnlyRefused, false, false},
		{1064, ErrServer, false, false},
	}
	for _, c := range cases {
		// A server message that quotes a value and an account, as real ones do.
		raw := &gomysql.MySQLError{Number: c.number, Message: "Duplicate entry 'ada.lovelace@example.com' for key; user 'scan'@'10.1.2.3' password hunter2"}
		err := classify(fmt.Errorf("query: %w", raw))
		if KindOf(err) != c.kind {
			t.Errorf("%d: kind %q, want %q", c.number, KindOf(err), c.kind)
		}
		if errors.Is(err, connector.ErrDenied) != c.denied || errors.Is(err, connector.ErrNotFound) != c.notFnd {
			t.Errorf("%d: ErrDenied=%v ErrNotFound=%v", c.number, errors.Is(err, connector.ErrDenied), errors.Is(err, connector.ErrNotFound))
		}
		for _, leak := range []string{"ada.lovelace", "hunter2", "10.1.2.3", "scan"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%d: the message repeats %q: %s", c.number, leak, err)
			}
		}
		var typed *Error
		if !errors.As(err, &typed) || typed.Number != c.number {
			t.Errorf("%d: number not kept: %+v", c.number, typed)
		}
	}
	if !errors.Is(classify(&gomysql.MySQLError{Number: 3024}), context.DeadlineExceeded) {
		t.Error("a statement timeout is a deadline for callers that classify by errors.Is")
	}
}

func TestTransportErrorsAreClassified(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	var timeoutErr error = &net.OpError{Op: "dial", Net: "tcp", Err: timeoutError{}}
	cases := []struct {
		name string
		err  error
		kind ErrorKind
	}{
		{"refused", dial, ErrUnreachable},
		{"dial timeout", timeoutErr, ErrUnreachable},
		{"bad conn", driver.ErrBadConn, ErrConnectionLost},
		{"invalid conn", gomysql.ErrInvalidConn, ErrConnectionLost},
		{"eof", io.EOF, ErrConnectionLost},
		{"unexpected eof", io.ErrUnexpectedEOF, ErrConnectionLost},
		{"reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, ErrConnectionLost},
		{"no tls", gomysql.ErrNoTLS, ErrTLS},
		{"unknown authority", x509.UnknownAuthorityError{}, ErrTLS},
		{"host name", x509.HostnameError{Host: "db.internal"}, ErrTLS},
		{"invalid cert", x509.CertificateInvalidError{Reason: x509.Expired}, ErrTLS},
		{"verification", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, ErrTLS},
		{"handshake", errors.New("tls: handshake failure"), ErrTLS},
		{"cleartext", gomysql.ErrCleartextPassword, ErrAuth},
		{"plugin", gomysql.ErrUnknownPlugin, ErrAuth},
		{"deadline", context.DeadlineExceeded, ErrTimeout},
		{"egress", fmt.Errorf("%w: 10.9.9.9:3306", netx.ErrNotAllowed), ErrEgress},
	}
	for _, c := range cases {
		err := classify(c.err)
		if KindOf(err) != c.kind {
			t.Errorf("%s: kind %q, want %q (%v)", c.name, KindOf(err), c.kind, err)
		}
	}
	if !errors.Is(classify(fmt.Errorf("%w: 10.9.9.9:3306", netx.ErrNotAllowed)), netx.ErrNotAllowed) {
		t.Error("an egress refusal must stay recognisable to the scan executor")
	}
	if err := classify(context.Canceled); !errors.Is(err, context.Canceled) || KindOf(err) != "" {
		t.Errorf("a cancellation must pass through unchanged: %v", err)
	}
	if classify(nil) != nil {
		t.Error("nil stays nil")
	}
	// A classified error is not classified twice.
	first := classify(&gomysql.MySQLError{Number: 1045})
	if again := classify(fmt.Errorf("wrapped: %w", first)); KindOf(again) != ErrAuth || !errors.Is(again, connector.ErrDenied) {
		t.Error("double classification changed the kind")
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestUnknownErrorsLoseTheirText(t *testing.T) {
	secret := "root:hunter2@tcp(10.0.0.5:3306)/payroll?tls=skip-verify"
	err := classify(errors.New("invalid DSN " + secret))
	if KindOf(err) != ErrServer || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "payroll") || strings.Contains(err.Error(), "10.0.0.5") {
		t.Errorf("an unrecognised error leaked its text: %v", err)
	}
}

func TestOnlyConnectionLossesAreRetried(t *testing.T) {
	if !transient(classify(driver.ErrBadConn)) || !transient(classify(&gomysql.MySQLError{Number: 1213})) || !transient(classify(&gomysql.MySQLError{Number: 1205})) {
		t.Error("connection loss, deadlock and lock wait are worth repeating")
	}
	for _, e := range []error{classify(&gomysql.MySQLError{Number: 1045}), classify(&gomysql.MySQLError{Number: 1142}), classify(&gomysql.MySQLError{Number: 3024}),
		classify(&gomysql.MySQLError{Number: 1317}), classify(&gomysql.MySQLError{Number: 1040}), context.Canceled, nil} {
		if transient(e) {
			t.Errorf("%v must not be repeated", e)
		}
	}
}
