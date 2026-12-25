//go:build channels

package channels_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/lab/receivers"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/receiver"
	datactl "github.com/ctlplne/datactl/sdk/go"
)

// These tests run a real Squid and a real Postfix in containers, one at a
// time, with names that start with datactl-chan-. They need Docker and the
// image that testdata/Dockerfile describes; build tag: channels.

func hexName() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "datactl-chan-" + hex.EncodeToString(b)
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// image builds the test image once per run and removes exactly it.
func image(t *testing.T) string {
	t.Helper()
	name := hexName() + "-img"
	docker(t, "build", "-q", "-t", name, "testdata")
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", name).Run() })
	return name
}

func startContainer(t *testing.T, host hostSide, args ...string) (name string) {
	t.Helper()
	name = hexName()
	docker(t, slices.Concat([]string{"run", "-d", "--name", name}, host.run, args)...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", name).CombinedOutput()
			t.Logf("container log:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	return name
}

func mapped(t *testing.T, name, port string) string {
	t.Helper()
	out := docker(t, "port", name, port+"/tcp")
	_, p, _ := strings.Cut(strings.Split(out, "\n")[0], "127.0.0.1:")
	return "127.0.0.1:" + p
}

// waitLog waits until the program in the container says that it is ready.
// Docker accepts connections on a published port before the program does.
func waitLog(t *testing.T, name, line string) {
	t.Helper()
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if out, _ := exec.Command("docker", "logs", name).CombinedOutput(); strings.Contains(string(out), line) {
			return
		}
	}
	t.Fatalf("%s never said %q", name, line)
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
	}
	t.Fatalf("nothing listens on %s", addr)
}

// waitSMTP waits for the greeting of a mail server. A connection alone proves
// nothing: Docker takes it before the server in the container is up.
func waitSMTP(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if c, err := smtp.Dial(addr); err == nil {
			_ = c.Quit()
			return
		}
	}
	t.Fatalf("no mail server answers on %s", addr)
}

func sum(b []byte) string { return datactl.Digest(b) }

func TestSquidSendsUploadsThroughTheGateway(t *testing.T) {
	img := image(t)
	host := findHostSide(t)
	store, err := capture.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	// Two origin servers: a registered partner and one that nobody registered.
	origin := func() (string, *capture.Store) {
		st, _ := capture.Open(t.TempDir())
		t.Cleanup(func() { _ = st.Close() })
		ln := host.listenForContainers(t)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = capture.Serve(ctx, ln, capture.Middleware(st, capture.Options{Listener: "o"}, receiver.Handler(st, receiver.Options{})), slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		t.Cleanup(func() { cancel(); <-done })
		return ln.Addr().String(), st
	}
	partnerAddr, partner := origin()
	strangerAddr, stranger := origin()
	_, pport := hostPort(partnerAddr)
	var offered atomic.Value
	files := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		offered.Store(r.Header.Get("Accept-Encoding"))
		rw.Header().Set("Content-Type", "text/csv")
		if r.URL.Path == "/customers.csv" {
			_, _ = io.WriteString(rw, "name,card_number\nNora,4532 0177 8899 0128\n")
			return
		}
		_, _ = io.WriteString(rw, "sku,qty\nTT-2,14\n")
	}))
	_ = files.Listener.Close()
	files.Listener = host.listenForContainers(t)
	files.Start()
	t.Cleanup(files.Close)
	_, fport := hostPort(files.Listener.Addr().String())

	w := newWorld(t, func(w *world) {
		p := w.destination("Partner", "partner", "approved_external", "external", map[string]any{"host": "host.docker.internal", "port": pport}, map[string]any{"host": "host.docker.internal", "port": fport})
		web := w.destination("Other web", "application", "unapproved", "external")
		_ = p
		w.route("web-upload", "icap", "icap", "icap://127.0.0.1:1344", web, map[string]any{"channel": map[string]any{"trusted_proxies": host.trusted}})
	})
	w.waitRoute("web-upload")
	ln := host.listenForContainers(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.g.ServeICAP(ctx, ln, gateway.ICAPOptions{}) }()
	t.Cleanup(func() { cancel(); <-done })
	_, iport := hostPort(ln.Addr().String())

	conf, _ := os.ReadFile("testdata/squid.conf")
	dir := t.TempDir()
	confPath := filepath.Join(dir, "squid.conf")
	_ = os.WriteFile(confPath, bytes.ReplaceAll(conf, []byte("@GATEWAY@"), []byte(fmt.Sprintf("host.docker.internal:%d", iport))), 0o644)
	name := startContainer(t, host, "-p", "127.0.0.1::3128", "-v", confPath+":/etc/squid/test.conf:ro", img, "squid", "-N", "-d1", "-f", "/etc/squid/test.conf")
	proxy := mapped(t, name, "3128")
	waitLog(t, name, "Accepting HTTP Socket connections")
	waitTCP(t, proxy)

	pu, _ := url.Parse("http://" + proxy)
	// A block page closes its connection; a new one is used for each request.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}, Timeout: 60 * time.Second}
	_, sport := hostPort(strangerAddr)
	put := func(host string, port int, path string, body io.Reader, ct string) (int, string) {
		req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://%s:%d%s", host, port, path), body)
		req.Header.Set("Content-Type", ct)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("through the proxy: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	card := "4532 0177 8899 0128"
	var big bytes.Buffer
	big.WriteString("sku,note\n")
	for i := 0; big.Len() < 200<<10; i++ {
		fmt.Fprintf(&big, "TT-%d,regular line %d\n", i, i)
	}
	good := append([]byte(nil), big.Bytes()...)
	bad := append(append([]byte(nil), big.Bytes()...), []byte("TT-x,card_number: "+card+"\n")...)

	if code, _ := put("host.docker.internal", pport, "/a.csv", bytes.NewReader(good), "text/csv"); code != 200 {
		t.Fatalf("a clean upload to the partner: %d", code)
	}
	if code, page := put("host.docker.internal", pport, "/b.csv", bytes.NewReader(bad), "text/csv"); code != 403 || !strings.Contains(page, "restricted_class") || strings.Contains(page, card) {
		t.Fatalf("an upload with a card number: %d %.300s", code, page)
	}
	// A card number cut by a chunk border in a body of unknown length.
	pr, pw := io.Pipe()
	go func() {
		s := string(bad)
		i := strings.Index(s, card) + 9
		_, _ = pw.Write([]byte(s[:i]))
		time.Sleep(200 * time.Millisecond)
		_, _ = pw.Write([]byte(s[i:]))
		pw.Close()
	}()
	if code, _ := put("host.docker.internal", pport, "/c.csv", pr, "text/csv"); code != 403 {
		t.Fatalf("a chunked upload with a split card number: %d", code)
	}
	// A multipart form.
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("file", "x.csv")
	fw.Write(bad)
	mw.Close()
	if code, _ := put("host.docker.internal", pport, "/d", &form, mw.FormDataContentType()); code != 403 {
		t.Fatalf("a multipart upload with a card number: %d", code)
	}
	if code, _ := put("host.docker.internal", pport, "/e.csv", bytes.NewReader(good), "text/csv"); code != 200 {
		t.Fatalf("an upload after refusals: %d", code)
	}
	// Downloads come back through the gateway as well (RESPMOD).
	get := func(path string) (int, string) {
		resp, err := client.Get(fmt.Sprintf("http://host.docker.internal:%d%s", fport, path))
		if err != nil {
			t.Fatalf("through the proxy: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/stock.csv"); code != 200 || !strings.Contains(body, "TT-2") {
		t.Fatalf("a clean download: %d %q", code, body)
	}
	if code, body := get("/customers.csv"); code != 403 || strings.Contains(body, card) || !strings.Contains(body, "restricted_class") {
		t.Fatalf("a download with a card number: %d %.300s", code, body)
	}
	ask, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://host.docker.internal:%d/stock.csv", fport), nil)
	ask.Header.Set("Accept-Encoding", "br, zstd")
	if resp, err := client.Do(ask); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("a download that offers brotli: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	if got := offered.Load(); got != "gzip, deflate" {
		t.Fatalf("the server was offered %v", got)
	}
	// A value in the address of a request without a body.
	if code, body := get("/search?card_number=4532+0177+8899+0128"); code != 403 || !strings.Contains(body, "restricted_class") {
		t.Fatalf("a card number in the address: %d %.300s", code, body)
	}
	if code, page := put("host.docker.internal", sport, "/f.csv", bytes.NewReader(good), "text/csv"); code != 403 || !strings.Contains(page, "destination_unapproved") {
		t.Fatalf("an upload to an unregistered server: %d", code)
	}

	// At the receivers: two exact copies at the partner, nothing else anywhere.
	got := partner.Entries()
	if len(got) != 2 || got[0].SHA256 != strings.TrimPrefix(sum(good), "sha256:") && got[0].SHA256 != sum(good) || got[1].SHA256 != got[0].SHA256 {
		t.Fatalf("the partner recorded %d uploads: %+v", len(got), got)
	}
	if n := len(stranger.Entries()); n != 0 {
		t.Fatalf("the unregistered server got %d uploads", n)
	}
	for _, e := range got {
		b, _ := os.ReadFile(partner.Dir() + "/" + e.BodyFile)
		if strings.Contains(string(b), card) {
			t.Fatal("a refused value reached the partner")
		}
	}
	_ = store
}

func TestPostfixHandsMailToTheGateway(t *testing.T) {
	img := image(t)
	host := findHostSide(t)
	next, err := receivers.NewSMTP(receivers.SMTPOptions{Host: host.listen})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	mln := host.listenForContainers(t)
	_, fport := hostPort(mln.Addr().String())

	script, _ := os.ReadFile("testdata/postfix.sh")
	script = bytes.ReplaceAll(script, []byte("@FILTER_PORT@"), []byte(fmt.Sprint(fport)))
	script = bytes.ReplaceAll(script, []byte("@RELAY_PORT@"), []byte(fmt.Sprint(next.Port())))
	sp := filepath.Join(t.TempDir(), "postfix.sh")
	_ = os.WriteFile(sp, script, 0o755)
	name := startContainer(t, host, "-p", "127.0.0.1::25", "-p", "127.0.0.1::10026", "-v", sp+":/run.sh:ro", img, "sh", "/run.sh")
	submit := mapped(t, name, "25")
	reinject := mapped(t, name, "10026")
	waitSMTP(t, submit)
	waitSMTP(t, reinject)
	_, rport := hostPort(reinject)

	w := newWorld(t, func(w *world) {
		w.destination("Company", "person", "approved", "local", map[string]any{"host": "corp.example", "port": 25})
		w.destination("Partner mail", "partner", "approved_external", "external", map[string]any{"host": "partner.example", "port": 25})
		hop := w.destination("Postfix reinjection", "application", "approved", "local", map[string]any{"host": "127.0.0.1", "port": rport})
		w.route("outbound-mail", "mail", "smtp", fmt.Sprintf("smtp://127.0.0.1:%d", rport), hop, map[string]any{"channel": map[string]any{"networks": host.trusted, "own_domains": []string{"corp.example"}, "hold_hours": 1}})
	})
	w.waitRoute("outbound-mail")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.g.ServeMail(ctx, mln, gateway.MailOptions{Hostname: "gateway.corp.example", PlainNextHop: true, AllowPlainInbound: true, RetryBase: time.Second})
	}()
	t.Cleanup(func() { cancel(); <-done })

	send := func(from string, to []string, msg string) error {
		c, err := smtp.Dial(submit)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.Hello("client.corp.example"); err != nil {
			return err
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		for _, r := range to {
			if err := c.Rcpt(r); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	mkmsg := func(id, body string) string {
		return "From: nora@corp.example\r\nTo: x@y.example\r\nSubject: " + id + "\r\nMessage-ID: <" + id + "@corp.example>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\n\r\n" + body + "\r\n"
	}
	mails := func(n int) []receivers.Mail {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if m := next.Mails(); len(m) >= n {
				return m
			}
		}
		t.Fatalf("the next hop got %d mails, want %d", len(next.Mails()), n)
		return nil
	}
	body := func(raw []byte) string {
		_, b, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
		return string(b)
	}
	to := func(m receivers.Mail, who string) bool {
		for _, x := range m.To {
			if strings.EqualFold(x, who) {
				return true
			}
		}
		return false
	}

	// 1. A plain message to the partner arrives, body for body.
	good := mkmsg("plain1", "The quarterly figures are attached to the next message.")
	if err := send("nora@corp.example", []string{"kim@partner.example"}, good); err != nil {
		t.Fatal(err)
	}
	m := mails(1)[0]
	if body(m.Raw) != body([]byte(good)) || !to(m, "kim@partner.example") {
		t.Fatalf("the next hop got something else: %q", m.Raw)
	}

	// 2. Three recipients, one of them not allowed to get a card number.
	card := "4532 0177 8899 0128"
	secret := mkmsg("mixed1", "Please charge card_number: "+card+" for the order.")
	if err := send("nora@corp.example", []string{"a@corp.example", "p@partner.example", "b@corp.example"}, secret); err != nil {
		t.Fatal(err)
	}
	var delivered, notice bool
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && (!delivered || !notice); time.Sleep(300 * time.Millisecond) {
		for _, x := range next.Mails() {
			if strings.Contains(string(x.Raw), "mixed1@corp.example") && to(x, "a@corp.example") && to(x, "b@corp.example") && !to(x, "p@partner.example") {
				delivered = true
			}
			if strings.Contains(string(x.Raw), "X-Datactl-Notice") && strings.Contains(string(x.Raw), "p@partner.example") {
				notice = true
			}
		}
	}
	if !delivered || !notice {
		t.Fatalf("delivered=%v notice=%v", delivered, notice)
	}
	time.Sleep(2 * time.Second)
	for _, x := range next.Mails() {
		if to(x, "p@partner.example") && strings.Contains(string(x.Raw), card) {
			t.Fatal("the partner got the card number")
		}
		if strings.Contains(string(x.Raw), "X-Datactl-Notice") && strings.Contains(string(x.Raw), card) {
			t.Fatal("a notice repeats the content")
		}
	}

	// 3. A message that waits for a reviewer, and is released by one.
	held := mkmsg("held1", "Please post it to Nora Lindqvist, Lindenstrasse 14, 10969 Berlin, Germany.")
	before := len(next.Mails())
	if err := send("nora@corp.example", []string{"kim@partner.example"}, held); err != nil {
		t.Fatal(err)
	}
	var list struct{ Items []gatewayctl.MailHold }
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && len(list.Items) == 0; time.Sleep(500 * time.Millisecond) {
		w.admin.Must("GET", "/api/v1/mail-holds?state=held", nil, &list)
	}
	if len(list.Items) != 1 {
		t.Fatalf("held mail at the control plane: %d", len(list.Items))
	}
	for _, x := range next.Mails()[before:] {
		if strings.Contains(string(x.Raw), "held1@corp.example") && to(x, "kim@partner.example") {
			t.Fatal("held mail was delivered")
		}
	}
	var out gatewayctl.MailHold
	reviewer := w.admin.Join("reviewer@halden.example", apitest.Role("approver"))
	reviewer.Must("POST", "/api/v1/mail-holds/"+list.Items[0].ID+"/release", map[string]any{"note": "reviewed"}, &out)
	var count int
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && count == 0; time.Sleep(500 * time.Millisecond) {
		for _, x := range next.Mails() {
			if strings.Contains(string(x.Raw), "held1@corp.example") && to(x, "kim@partner.example") {
				count++
			}
		}
	}
	time.Sleep(3 * time.Second)
	count = 0
	for _, x := range next.Mails() {
		if strings.Contains(string(x.Raw), "held1@corp.example") && to(x, "kim@partner.example") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("the released message arrived %d times", count)
	}
}
