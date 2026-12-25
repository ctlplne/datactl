package trial

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"time"
)

// Another lab tool operates the product the way the trial does: it starts the
// program, signs people in and calls the public API.
type (
	// Product is one running datactl program.
	Product = product
	// Person is one signed-in user.
	Person = person
)

// NewProduct describes a datactl program to run. ready is the address whose
// /readyz answers when it has started.
func NewProduct(exe, dir, logFile, ready string, args []string) *Product {
	return &product{exe: exe, dir: dir, logFile: logFile, URL: ready, args: args}
}

// Start runs the program and waits until it is ready.
func (p *product) Start(ctx context.Context) (time.Duration, error) { return p.start(ctx) }

// Stop asks for a clean shutdown.
func (p *product) Stop(limit time.Duration) error { return p.stop(limit) }

// PID is the running process, or 0.
func (p *product) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Claim makes the first administrator with the setup code of the host.
func (p *product) Claim(ctx context.Context, company, name, email string) (*Person, error) {
	u := p.person(name, email)
	return u, u.claim(ctx, company)
}

// Invite adds a colleague with roles and signs them in.
func (u *person) Invite(ctx context.Context, name, email string, roles ...string) (*Person, error) {
	return u.invite(ctx, name, email, roles...)
}

// Call performs one API operation and keeps nothing of the answer.
func (u *person) Call(ctx context.Context, method, path string, in, out any) error {
	err := u.call(ctx, method, path, in, out)
	u.seen.Reset()
	return err
}

// Session is the client that carries the person's cookies, for reads that the
// caller times itself. It is safe for concurrent use.
func (u *person) Session() *http.Client { return u.http }

// SignInAgain starts a new session with a second factor confirmed now. A long
// run needs it: a session ends after half an hour without use, and some actions
// want a factor confirmed in the last minutes.
func (u *person) SignInAgain(ctx context.Context) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	u.http, u.csrf = &http.Client{Jar: jar, Timeout: u.http.Timeout}, ""
	var s session
	if err := u.Call(ctx, "POST", "/api/v1/session", map[string]any{"email": u.email, "password": password}, &s); err != nil {
		return err
	}
	u.csrf = s.CSRF
	for time.Now().Unix()/30 <= u.step {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	at := time.Now()
	u.step = at.Unix() / 30
	return u.Call(ctx, "POST", "/api/v1/session/factor", map[string]any{"code": authenticator(u.secret, at)}, nil)
}
