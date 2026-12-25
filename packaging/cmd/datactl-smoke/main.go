// Command datactl-smoke checks a running installation from the outside, the
// way an operator would: it claims the first administrator with the setup
// code, signs in, adds a PostgreSQL source, runs one scan and reads the
// findings. It prints counts and states only, never values.
//
// It is a test tool for the release rehearsal and is never shipped.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

type client struct {
	base string
	http *http.Client
	csrf string
	n    int
}

func (c *client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet && c.csrf != "" {
		c.n++
		req.Header.Set("X-CSRF-Token", c.csrf)
		req.Header.Set("Idempotency-Key", fmt.Sprintf("smoke-%d-%d", time.Now().UnixNano(), c.n))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		var p struct{ Code, Detail, Title string }
		_ = json.Unmarshal(raw, &p)
		return fmt.Errorf("%s %s: %d %s %s", method, path, resp.StatusCode, p.Code, firstNonEmpty(p.Detail, p.Title))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func main() {
	base := flag.String("url", "", "console address, for example https://localhost:8470")
	ca := flag.String("cacert", "", "PEM file of the authority that signed the server certificate")
	code := flag.String("code", "", "setup code")
	codeFile := flag.String("code-file", "", "file with the setup code")
	email := flag.String("email", "ada@example.test", "administrator email")
	pass := flag.String("password", "", "administrator password (default: generated and not printed)")
	labHost := flag.String("lab-host", "", "host:port of the lab PostgreSQL to scan; empty skips the scan")
	labPassword := flag.String("lab-password", "lab-scan-password-only", "password of the lab scanning role")
	wait := flag.Duration("wait", 3*time.Minute, "how long to wait for the scan")
	state := flag.String("state", "", "file where the administrator's email, password and authenticator secret are kept (mode 0600), so that a later run can sign in")
	gwToken := flag.String("gateway-token-file", "", "after the claim, create a gateway identity and write its token to this file (mode 0600)")
	firstPolicy := flag.Bool("first-policy", false, "with --state: invite an author and an approver, deploy a first policy to the group default and register a receiver, a route and an application")
	receiver := flag.String("receiver", "", "with --first-policy: address of the receiving service as the gateway reaches it, for example http://receiver.datactl.svc:8080")
	checkGW := flag.String("check-gateway", "", "with --state: address of a gateway; one request must be refused and one must reach the receiver")
	copies := flag.Int("copies", 0, "with --check-gateway: the gateway groups view must show this many copies of the gateway")
	newWorker := flag.String("worker-token-file", "", "with --state: add a site that workers read and an identity for its worker, and write its token to this file (mode 0600)")
	checkWorker := flag.Bool("check-worker", false, "with --state and --lab-host: a connected worker has to read the lab database, which the server must not reach")
	release := flag.Bool("release", false, "sign in with --state on a restored installation, release the hold and look for the findings again")
	flag.Parse()
	statePath = *state
	gatewayTokenFile = *gwToken
	if *firstPolicy || *checkGW != "" {
		var err error
		if *firstPolicy {
			err = runFirstPolicy(*base, *ca, *receiver)
		} else {
			err = runCheckGateway(*base, *ca, *checkGW, *copies)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "datactl-smoke:", err)
			os.Exit(1)
		}
		return
	}
	if *newWorker != "" || *checkWorker {
		var err error
		if *newWorker != "" {
			err = runNewWorker(*base, *ca, *newWorker)
		} else {
			err = runCheckWorker(*base, *ca, *labHost, *wait)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "datactl-smoke:", err)
			os.Exit(1)
		}
		return
	}
	if *release {
		if err := runRelease(*base, *ca); err != nil {
			fmt.Fprintln(os.Stderr, "datactl-smoke:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*base, *ca, *code, *codeFile, *email, *pass, *labHost, *labPassword, *wait); err != nil {
		fmt.Fprintln(os.Stderr, "datactl-smoke:", err)
		os.Exit(1)
	}
}

func run(base, ca, code, codeFile, email, pass, labHost, labPassword string, wait time.Duration) error {
	if base == "" {
		return errors.New("give --url")
	}
	if codeFile != "" {
		b, err := os.ReadFile(codeFile)
		if err != nil {
			return err
		}
		code = strings.TrimSpace(string(b))
	}
	if pass == "" {
		_, k := crypto.GenerateKey()
		pass = "Smoke-" + k
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ca != "" {
		b, err := os.ReadFile(ca)
		if err != nil {
			return err
		}
		if !pool.AppendCertsFromPEM(b) {
			return fmt.Errorf("%s holds no certificate", ca)
		}
	}
	jar, _ := cookiejar.New(nil)
	c := &client{base: strings.TrimRight(base, "/"), http: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}
	ctx, cancel := context.WithTimeout(context.Background(), wait+2*time.Minute)
	defer cancel()
	step := func(s string, a ...any) { fmt.Printf("ok   "+s+"\n", a...) }

	var inst struct {
		Claimed   bool `json:"claimed"`
		ClaimOpen bool `json:"claim_open"`
	}
	if err := c.do(ctx, "GET", "/api/v1/installation", nil, &inst); err != nil {
		return err
	}
	if inst.Claimed || !inst.ClaimOpen {
		return errors.New("the installation is already set up or has no open setup code; start from a blank one")
	}
	step("the installation is blank and waits for its first administrator")

	// The claim is public and has no session yet: send it without a token header.
	var sess struct {
		CSRF         string `json:"csrf"`
		SecondFactor string `json:"second_factor"`
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/installation/claim", strings.NewReader(mustJSON(map[string]string{"code": code, "company": "Rehearsal Co", "name": "Ada Example", "email": email, "password": pass})))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("claim: %d %s", resp.StatusCode, firstLine(raw))
	}
	_ = json.Unmarshal(raw, &sess)
	c.csrf = sess.CSRF
	step("the first administrator was created with the setup code (second factor: %s)", sess.SecondFactor)

	if err := c.do(ctx, "POST", "/api/v1/installation/claim", map[string]string{"code": code, "company": "Again", "name": "Eve Example", "email": "eve@example.test", "password": pass}, nil); err == nil {
		return errors.New("the setup code worked a second time")
	}
	step("the setup code does not work twice")

	var enr struct{ Secret string }
	if err := c.do(ctx, "POST", "/api/v1/session/factor/enroll", nil, &enr); err != nil {
		return err
	}
	if statePath != "" {
		if err := os.WriteFile(statePath, []byte(mustJSON(map[string]string{"email": email, "password": pass, "totp": enr.Secret})), 0o600); err != nil {
			return err
		}
	}
	otp, err := crypto.TOTPCode(enr.Secret, time.Now())
	if err != nil {
		return err
	}
	if err := c.do(ctx, "POST", "/api/v1/session/factor/confirm", map[string]string{"code": otp}, nil); err != nil {
		return err
	}
	var me struct {
		SecondFactor string   `json:"second_factor"`
		Roles        []string `json:"roles"`
		CSRF         string   `json:"csrf"`
	}
	if err := c.do(ctx, "GET", "/api/v1/session", nil, &me); err != nil {
		return err
	}
	if me.CSRF != "" {
		c.csrf = me.CSRF
	}
	step("signed in; second factor %s; roles %v", me.SecondFactor, me.Roles)
	if gatewayTokenFile != "" {
		var svc struct{ Token string }
		if err := c.do(ctx, "POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": gatewayName}, &svc); err != nil {
			return err
		}
		if err := os.WriteFile(gatewayTokenFile, []byte(svc.Token), 0o600); err != nil {
			return err
		}
		step("a gateway identity was created; its token is in %s", gatewayTokenFile)
	}
	if labHost == "" {
		fmt.Println("skip no lab database given: the scan was not run")
		return nil
	}

	var sites struct{ Items []struct{ ID, Name string } }
	if err := c.do(ctx, "GET", "/api/v1/sites", nil, &sites); err != nil {
		return err
	}
	site := ""
	if len(sites.Items) > 0 {
		site = sites.Items[0].ID
	}
	src := map[string]any{
		"kind": "postgres", "name": "Lab application database", "description": "Rehearsal lab database with invented customers", "site_id": site, "environment": "test",
		"settings":  map[string]string{"hosts": labHost, "database": "labapp", "user": "datactl_scan", "sslmode": "disable"},
		"secrets":   map[string]string{"password": labPassword},
		"scope":     map[string]any{"include": []string{}, "exclude": []string{}},
		"budget":    map[string]any{"max_concurrency": 2},
		"read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0,
	}
	var created struct{ ID string }
	if err := c.do(ctx, "POST", "/api/v1/sources", src, &created); err != nil {
		return err
	}
	step("source %s added as a draft", created.ID)
	var check map[string]any
	if err := c.do(ctx, "POST", "/api/v1/sources/"+created.ID+"/check", nil, &check); err != nil {
		return err
	}
	step("connection check answered (state %v)", check["state"])
	if err := c.do(ctx, "POST", "/api/v1/sources/"+created.ID+"/status", map[string]string{"status": "active", "reason": "rehearsal"}, nil); err != nil {
		return err
	}
	var scan struct{ ID, Status string }
	if err := c.do(ctx, "POST", "/api/v1/sources/"+created.ID+"/scans", map[string]string{"kind": "full"}, &scan); err != nil {
		return err
	}
	step("scan %s started", scan.ID)
	deadline := time.Now().Add(wait)
	for scan.Status == "queued" || scan.Status == "running" || scan.Status == "" {
		if time.Now().After(deadline) {
			return fmt.Errorf("scan %s is still %s after %s", scan.ID, scan.Status, wait)
		}
		time.Sleep(2 * time.Second)
		if err := c.do(ctx, "GET", "/api/v1/scans/"+scan.ID, nil, &scan); err != nil {
			return err
		}
	}
	if scan.Status != "succeeded" && scan.Status != "partial" {
		return fmt.Errorf("scan %s ended as %s", scan.ID, scan.Status)
	}
	step("scan finished: %s", scan.Status)
	var findings struct {
		Items []struct{ Class string } `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/findings?limit=100", nil, &findings); err != nil {
		return err
	}
	if len(findings.Items) == 0 {
		return errors.New("the scan produced no findings from a lab table with test card numbers")
	}
	classes := map[string]int{}
	for _, f := range findings.Items {
		classes[f.Class]++
	}
	step("the scan produced %d finding(s) by class: %v", len(findings.Items), classes)
	return nil
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

var statePath, gatewayTokenFile string

func newClient(base, ca string) (*client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ca != "" {
		b, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool.AppendCertsFromPEM(b)
	}
	jar, _ := cookiejar.New(nil)
	return &client{base: strings.TrimRight(base, "/"), http: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}, nil
}

// runRelease signs in to a restored installation, ends the hold and checks that
// the findings of the lab scan are there again.
func runRelease(base, ca string) error {
	b, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var st struct{ Email, Password, Totp string }
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	c, err := newClient(base, ca)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var inst struct{ Held bool }
	if err := c.do(ctx, "GET", "/api/v1/installation", nil, &inst); err != nil {
		return err
	}
	if !inst.Held {
		return errors.New("the restored installation is not held; a restore must come back held")
	}
	fmt.Println("ok   the restored installation is held until an administrator releases it")
	if err := c.signIn(ctx, st.Email, st.Password, st.Totp); err != nil {
		return err
	}
	fmt.Println("ok   signed in again with the old password and authenticator")
	if err := c.do(ctx, "POST", "/api/v1/installation/release", map[string]any{"note": "rehearsal: checked the list", "accept_older_policy": false}, nil); err != nil {
		return err
	}
	if err := c.do(ctx, "GET", "/api/v1/installation", nil, &inst); err != nil {
		return err
	}
	if inst.Held {
		return errors.New("the installation is still held after the release")
	}
	fmt.Println("ok   released")
	var findings struct {
		Items []struct{ Class string } `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/findings?limit=100", nil, &findings); err != nil {
		return err
	}
	if len(findings.Items) == 0 {
		return errors.New("no finding after the restore")
	}
	fmt.Printf("ok   %d finding(s) are back after the restore\n", len(findings.Items))
	return nil
}
