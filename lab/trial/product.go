package trial

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 authenticator codes use SHA-1
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// product is one datactl installation.
type product struct {
	exe     string
	dir     string // data directory
	args    []string
	URL     string
	Gateway string
	logFile string
	cmd     *exec.Cmd
	done    chan struct{}
	exit    error
}

func freeAddr() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "127.0.0.1:0"
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// freeBlock finds 32 consecutive free ports.
func freeBlock() int {
	for base := 21000 + int(time.Now().UnixNano()%8000); ; base += 40 {
		if base > 60000 {
			base = 21000
		}
		ok := true
		for p := base; p < base+32 && ok; p++ {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				ok = false
				break
			}
			_ = l.Close()
		}
		if ok {
			return base
		}
	}
}

// cleanEnv drops settings of the evaluator's own shell that could reach the
// product.
func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "DATACTL_") || strings.HasPrefix(k, "PG") || strings.HasPrefix(k, "AWS_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func (p *product) start(ctx context.Context) (time.Duration, error) {
	f, err := os.OpenFile(p.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	p.cmd = exec.Command(p.exe, p.args...) //nolint:gosec // the program under test
	p.cmd.Stdout, p.cmd.Stderr, p.cmd.Env = f, f, cleanEnv()
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	begin := time.Now()
	if err := p.cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan struct{})
	p.done = done
	go func(c *exec.Cmd) { p.exit = c.Wait(); close(done) }(p.cmd)
	err = eventually(ctx, 3*time.Minute, "datactl is ready", func() (bool, error) {
		select {
		case <-done:
			return false, fmt.Errorf("datactl stopped: %w", p.exit)
		default:
		}
		return status(p.URL+"/readyz") == http.StatusNoContent, nil
	})
	return time.Since(begin), err
}

// stop asks for a clean shutdown.
func (p *product) stop(limit time.Duration) error {
	if p.cmd == nil {
		return nil
	}
	select {
	case <-p.done:
		return nil
	default:
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		if p.exit != nil {
			return fmt.Errorf("datactl ended with %w", p.exit)
		}
		return nil
	case <-time.After(limit):
		_ = p.cmd.Process.Kill()
		<-p.done
		return fmt.Errorf("datactl did not stop within %s", limit)
	}
}

// kill ends the process without warning, as a power loss or the kernel would.
func (p *product) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

func status(url string) int {
	c := http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// person is one signed-in user of the product.
type person struct {
	p      *product
	name   string
	email  string
	http   *http.Client
	csrf   string
	secret string // authenticator
	step   int64  // of the last code, which the product takes only once
	seen   *bytes.Buffer
}

// apiError is a refusal by the product.
type apiError struct {
	Status int
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%d %s: %s %s", e.Status, e.Code, e.Title, e.Detail)
}

func (p *product) person(name, email string) *person {
	jar, _ := cookiejar.New(nil)
	return &person{p: p, name: name, email: email, http: &http.Client{Jar: jar, Timeout: 60 * time.Second}, seen: &bytes.Buffer{}}
}

// call performs one API operation. Everything the product answers is kept, so
// that the trial can search it for values that must not be there.
func (u *person) call(ctx context.Context, method, path string, in, out any) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.p.URL+path, rd)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if u.csrf != "" {
		req.Header.Set("X-CSRF-Token", u.csrf)
	}
	resp, err := u.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	u.seen.Write(raw)
	u.seen.WriteByte('\n')
	if resp.StatusCode >= 400 {
		e := &apiError{}
		_ = json.Unmarshal(raw, e)
		e.Status = resp.StatusCode
		return fmt.Errorf("%s %s as %s: %w", method, path, u.name, e)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// refused checks that a POST fails with a code.
func (u *person) refused(ctx context.Context, path string, in any, code string) error {
	err := u.call(ctx, "POST", path, in, nil)
	var e *apiError
	if errors.As(err, &e) && e.Code == code {
		return nil
	}
	if err == nil {
		err = errors.New("it succeeded")
	}
	return fmt.Errorf("%s as %s should be refused with %s: %w", path, u.name, code, err)
}

const password = "copper kettle 9 swims"

type session struct {
	CSRF         string `json:"csrf"`
	SecondFactor string `json:"second_factor"`
}

// claim creates the first administrator with the setup code from the host.
func (u *person) claim(ctx context.Context, company string) error {
	code, err := os.ReadFile(filepath.Join(u.p.dir, "setup-code"))
	if err != nil {
		return err
	}
	var s session
	if err := u.call(ctx, "POST", "/api/v1/installation/claim", map[string]any{"code": strings.TrimSpace(string(code)), "company": company, "name": u.name, "email": u.email, "password": password}, &s); err != nil {
		return err
	}
	u.csrf = s.CSRF
	return u.enroll(ctx)
}

func (u *person) enroll(ctx context.Context) error {
	var e struct {
		Secret string `json:"secret"`
	}
	if err := u.call(ctx, "POST", "/api/v1/session/factor/enroll", map[string]any{}, &e); err != nil {
		return err
	}
	u.secret = e.Secret
	at := time.Now()
	u.step = at.Unix() / 30
	return u.call(ctx, "POST", "/api/v1/session/factor/confirm", map[string]any{"code": authenticator(e.Secret, at)}, nil)
}

// invite adds a colleague with one role and signs them in on their own client.
func (u *person) invite(ctx context.Context, name, email string, roles ...string) (*person, error) {
	var grants []map[string]string
	for _, r := range roles {
		// "data_owner@source:src_…" limits a role to one source.
		if role, source, ok := strings.Cut(r, "@source:"); ok {
			grants = append(grants, map[string]string{"role": role, "scope_type": "source", "scope_id": source})
			continue
		}
		grants = append(grants, map[string]string{"role": r, "scope_type": "tenant"})
	}
	var inv struct {
		Token string `json:"token"`
	}
	if err := u.call(ctx, "POST", "/api/v1/users", map[string]any{"email": email, "name": name, "roles": grants}, &inv); err != nil {
		return nil, err
	}
	n := u.p.person(name, email)
	var s session
	if err := n.call(ctx, "POST", "/api/v1/invites/accept", map[string]any{"token": inv.Token, "password": password}, &s); err != nil {
		return nil, err
	}
	n.csrf = s.CSRF
	if s.SecondFactor == "enrollment_required" {
		return n, n.enroll(ctx)
	}
	return n, nil
}

// authenticator computes a code the way a phone does (RFC 6238).
func authenticator(secret string, at time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(strings.ReplaceAll(secret, " ", ""), "=")))
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30)) //nolint:gosec // times after 1970
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}
