package receiver

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/services/capture"
)

func start(t *testing.T, o Options) (*capture.Store, string) {
	t.Helper()
	store, err := capture.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := capture.Middleware(store, capture.Options{Listener: "approved"}, Handler(store, o))
	return store, capture.StartHTTP(t, h)
}

func rawSend(t *testing.T, addr, data string, reset bool) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if reset {
		_ = c.(*net.TCPConn).SetLinger(0)
	}
	c.Close()
}

func TestStoresRequestExactly(t *testing.T) {
	store, addr := start(t, Options{})
	raw := "PUT /any/path?x=1 HTTP/1.1\r\nHost: example.test\r\nx-ODD-Case: Value\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\nhello\x00world"
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	resp, _ := io.ReadAll(c)
	if !bytes.Contains(resp, []byte(`"stored":true`)) {
		t.Fatalf("response %q", resp)
	}
	es := store.Entries()
	if len(es) != 1 {
		t.Fatalf("entries: %d", len(es))
	}
	e := es[0]
	head, _ := os.ReadFile(filepath.Join(store.Dir(), e.HeadFile))
	body, _ := os.ReadFile(filepath.Join(store.Dir(), e.BodyFile))
	if string(head) != raw[:strings.Index(raw, "\r\n\r\n")+4] {
		t.Fatalf("raw head not preserved: %q", head)
	}
	sum := sha256.Sum256([]byte("hello\x00world"))
	if string(body) != "hello\x00world" || e.SHA256 != hex.EncodeToString(sum[:]) || !e.Complete || e.Bytes != 11 {
		t.Fatalf("entry %+v body %q", e, body)
	}
	if e.Method != http.MethodPut || e.Path != "/any/path?x=1" || e.Listener != "approved" {
		t.Fatalf("entry %+v", e)
	}
}

func TestPartialBodyAfterDisconnect(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run(fmt.Sprintf("reset=%v", reset), func(t *testing.T) {
			store, addr := start(t, Options{})
			rawSend(t, addr, "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n"+strings.Repeat("a", 300), reset)
			e := capture.WaitEntry(t, store, 1)[0]
			body, _ := os.ReadFile(filepath.Join(store.Dir(), e.BodyFile))
			if e.Complete || e.Bytes != 300 || len(body) != 300 || !strings.Contains(e.Note, "client_disconnect") {
				t.Fatalf("want incomplete 300 bytes, got %+v", e)
			}
			if e.DeclaredLength != 1000 {
				t.Fatalf("declared %d", e.DeclaredLength)
			}
		})
	}
}

func TestPartialChunkedBody(t *testing.T) {
	store, addr := start(t, Options{})
	rawSend(t, addr, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nwor", true)
	e := capture.WaitEntry(t, store, 1)[0]
	body, _ := os.ReadFile(filepath.Join(store.Dir(), e.BodyFile))
	if e.Complete || !strings.HasPrefix(string(body), "hello") {
		t.Fatalf("entry %+v body %q", e, body)
	}
}

func TestMultipartPartsSplit(t *testing.T) {
	store, addr := start(t, Options{})
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("note", "plain value")
	fw, _ := mw.CreateFormFile("file", "report.bin")
	payload := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 4000)
	_, _ = fw.Write(payload)
	_ = mw.Close()
	resp, err := http.Post("http://"+addr+"/upload", mw.FormDataContentType(), bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	e := store.Entries()[0]
	if len(e.Parts) != 2 || e.Parts[1].Filename != "report.bin" || e.Parts[1].Bytes != int64(len(payload)) || !e.Parts[1].Complete {
		t.Fatalf("parts %+v", e.Parts)
	}
	got, _ := os.ReadFile(filepath.Join(store.Dir(), e.Parts[1].File))
	if !bytes.Equal(got, payload) {
		t.Fatal("part bytes differ")
	}
}

func TestPartialMultipartKeepsFirstParts(t *testing.T) {
	store, addr := start(t, Options{})
	body := "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfirst\r\n--B\r\nContent-Disposition: form-data; name=\"b\"; filename=\"f\"\r\n\r\nsecond part is cut"
	rawSend(t, addr, fmt.Sprintf("POST /u HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: %d\r\n\r\n%s", len(body)+500, body), false)
	e := capture.WaitEntry(t, store, 1)[0]
	if e.Complete || len(e.Parts) != 2 || e.Parts[0].Complete != true || e.Parts[1].Complete {
		t.Fatalf("%+v", e.Parts)
	}
}

func TestFailAfterAndQuota(t *testing.T) {
	store, addr := start(t, Options{FailAfter: 5000})
	resp0, err := http.Post("http://"+addr+"/u", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("z"), 100000)))
	if err == nil {
		resp0.Body.Close()
		t.Fatal("expected the transfer to fail")
	}
	e := capture.WaitEntry(t, store, 1)[0]
	if e.Complete || e.Bytes < 5000 || e.Note != "server_fail_after" {
		t.Fatalf("%+v", e)
	}

	store2, addr2 := start(t, Options{Quota: 1000})
	resp, err := http.Post("http://"+addr2+"/u", "text/plain", strings.NewReader(strings.Repeat("q", 600)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("first upload: %v", err)
	}
	resp.Body.Close()
	resp, err = http.Post("http://"+addr2+"/u", "text/plain", strings.NewReader(strings.Repeat("q", 600)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if es := store2.Entries(); len(es) != 2 || es[1].Complete {
		t.Fatalf("%+v", es)
	}
}

func TestControlIsReadOnlyAndServesBodies(t *testing.T) {
	store, addr := start(t, Options{})
	resp, _ := http.Post("http://"+addr+"/x", "text/plain", strings.NewReader("payload-1"))
	resp.Body.Close()
	ctl := capture.StartHTTP(t, capture.ControlHandler(store))
	r, err := http.Get("http://" + ctl + "/v1/captures?listener=approved")
	if err != nil {
		t.Fatal(err)
	}
	var list struct{ Captures []capture.Entry }
	_ = json.NewDecoder(r.Body).Decode(&list)
	r.Body.Close()
	if len(list.Captures) != 1 {
		t.Fatalf("%+v", list)
	}
	r, _ = http.Get(fmt.Sprintf("http://%s/v1/captures/%d/body", ctl, list.Captures[0].Seq))
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "payload-1" {
		t.Fatalf("body %q", b)
	}
	r, _ = http.Post("http://"+ctl+"/v1/captures", "text/plain", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("control accepted a write: %d", r.StatusCode)
	}
}

func TestSequenceContinuesAfterReopen(t *testing.T) {
	dir := t.TempDir()
	s, _ := capture.Open(dir)
	p, _ := s.Begin(nil)
	p.Finish(capture.FinishOptions{Complete: true})
	s.Close()
	s2, _ := capture.Open(dir)
	defer s2.Close()
	p2, _ := s2.Begin(nil)
	if p2.Seq() != 2 {
		t.Fatalf("seq %d", p2.Seq())
	}
}
