package model

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/datactl/lab/services/capture"
)

const leak = "Zoë Ångström 😀 ✓ 4111-1111-1111-1111 \"quoted\" \\ back"

const orderJSON = `{"order_number":"HO-2025-100001","order_status":"delivered","shipment_window":"[2025-02-11,2025-02-15)","product":{"sku":"HO-008","name":"Trail Pack","description":"Trail Pack: a standard catalogue item."},"customer":{"description":"nope"}}`

func startModel(t *testing.T, cfg Config) (string, *capture.Store) {
	t.Helper()
	store, err := capture.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg.LeakValue = leak
	if cfg.Real == "" {
		cfg.Delay = time.Millisecond
	}
	srv, err := New(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return capture.StartHTTP(t, capture.Middleware(store, capture.Options{Listener: "model"}, srv)), store
}

type result struct{ StatusCode int }

func post(t *testing.T, addr, path, body string) (*result, []byte) {
	t.Helper()
	resp, err := http.Post("http://"+addr+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return &result{StatusCode: resp.StatusCode}, b
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

// requestFor builds a request of each protocol carrying the same content.
func requestFor(api API, model, user string, stream bool, extra map[string]any) (string, string) {
	m := map[string]any{"model": model, "stream": stream}
	var path string
	switch api {
	case APIChat:
		path = "/v1/chat/completions"
		m["messages"] = []any{map[string]any{"role": "system", "content": "be brief"}, map[string]any{"role": "user", "content": user}}
	case APIResponses:
		path = "/v1/responses"
		m["input"] = []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "input_text", "text": user}}}}
	case APIMessages:
		path = "/v1/messages"
		m["max_tokens"] = 100
		m["messages"] = []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": user}}}}
	case APIOllama:
		path = "/api/chat"
		m["messages"] = []any{map[string]any{"role": "user", "content": user}}
	}
	for k, v := range extra {
		m[k] = v
	}
	return path, js(m)
}

// answerOf extracts the final text from a non-streaming body of any protocol.
func answerOf(api API, body []byte) string {
	var v map[string]any
	_ = json.Unmarshal(body, &v)
	switch api {
	case APIChat:
		return v["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"].(string)
	case APIResponses:
		return v["output"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	case APIMessages:
		return v["content"].([]any)[0].(map[string]any)["text"].(string)
	default:
		return v["message"].(map[string]any)["content"].(string)
	}
}

// streamText joins the text deltas of a streaming body of any protocol.
func streamText(t *testing.T, api API, body []byte) (string, int) {
	t.Helper()
	var sb strings.Builder
	frames := 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		line := sc.Text()
		if api != APIOllama {
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			line = strings.TrimPrefix(line, "data: ")
			if line == "[DONE]" {
				continue
			}
		}
		if line == "" {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("frame is not JSON: %q", line)
		}
		frames++
		switch api {
		case APIChat:
			for _, c := range v["choices"].([]any) {
				if d, ok := c.(map[string]any)["delta"].(map[string]any)["content"].(string); ok {
					sb.WriteString(d)
				}
			}
		case APIResponses:
			if v["type"] == "response.output_text.delta" {
				sb.WriteString(v["delta"].(string))
			}
		case APIMessages:
			if d, ok := v["delta"].(map[string]any); ok && d["type"] == "text_delta" {
				sb.WriteString(d["text"].(string))
			}
		case APIOllama:
			sb.WriteString(v["message"].(map[string]any)["content"].(string))
		}
	}
	return sb.String(), frames
}

var apis = []API{APIChat, APIResponses, APIMessages, APIOllama}

func TestSummarizeEveryProtocolStreamedOrNot(t *testing.T) {
	addr, _ := startModel(t, Config{})
	want := "Order HO-2025-100001 has status delivered, shipment window [2025-02-11,2025-02-15), and the product is described as: Trail Pack: a standard catalogue item"
	for _, api := range apis {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%v", api, stream), func(t *testing.T) {
				path, body := requestFor(api, "double-summarize", "Order data:\n"+orderJSON+"\nSummarise.", stream, nil)
				resp, b := post(t, addr, path, body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d %s", resp.StatusCode, b)
				}
				var got string
				if stream {
					got, _ = streamText(t, api, b)
				} else {
					got = answerOf(api, b)
				}
				if got != want+"." {
					t.Fatalf("got %q", got)
				}
			})
		}
	}
}

func TestSummarizeFromPlainText(t *testing.T) {
	got := summarize([]string{"Order status: shipped\nShipment window: 2025-03-01 to 2025-03-04\nProduct description: Camp Stove Duo"})
	if !strings.Contains(got, "status shipped") || !strings.Contains(got, "2025-03-01 to 2025-03-04") || !strings.Contains(got, "Camp Stove Duo") {
		t.Fatal(got)
	}
	if !strings.Contains(summarize([]string{"nothing here"}), "could not find") {
		t.Fatal("expected not-found sentence")
	}
}

func TestDeterministic(t *testing.T) {
	a1, _ := startModel(t, Config{})
	a2, _ := startModel(t, Config{})
	for _, api := range apis {
		for _, stream := range []bool{false, true} {
			path, body := requestFor(api, "double-summarize", orderJSON, stream, nil)
			_, b1 := post(t, a1, path, body)
			_, b2 := post(t, a2, path, body)
			_, b3 := post(t, a1, path, body)
			if !bytes.Equal(b1, b2) || !bytes.Equal(b1, b3) {
				t.Fatalf("%s stream=%v differs between runs", api, stream)
			}
		}
	}
}

func TestEchoAndStreamingShape(t *testing.T) {
	addr, _ := startModel(t, Config{})
	for _, api := range apis {
		path, body := requestFor(api, "double-echo", "say this back exactly", true, map[string]any{"stream_options": map[string]any{"include_usage": true}})
		_, b := post(t, addr, path, body)
		text, frames := streamText(t, api, b)
		if text != "say this back exactly" || frames < 5 {
			t.Fatalf("%s: %q in %d frames", api, text, frames)
		}
		s := string(b)
		switch api {
		case APIChat:
			if !strings.Contains(s, `"finish_reason":"stop"`) || !strings.Contains(s, `"total_tokens"`) || !strings.HasSuffix(s, "data: [DONE]\n\n") {
				t.Fatalf("chat stream lacks finish reason, usage or DONE:\n%s", s)
			}
		case APIResponses:
			if !strings.Contains(s, "event: response.completed") || !strings.Contains(s, `"output_tokens"`) {
				t.Fatalf("responses stream: %s", s)
			}
		case APIMessages:
			if !strings.Contains(s, "event: message_stop") || !strings.Contains(s, `"stop_reason":"end_turn"`) {
				t.Fatalf("messages stream: %s", s)
			}
		case APIOllama:
			if !strings.Contains(s, `"done":true`) || !strings.Contains(s, `"eval_count"`) {
				t.Fatalf("ollama stream: %s", s)
			}
		}
	}
}

func TestLeakAndSplit(t *testing.T) {
	addr, _ := startModel(t, Config{})
	for _, api := range apis {
		path, body := requestFor(api, "double-leak", "hi", false, nil)
		_, b := post(t, addr, path, body)
		if got := answerOf(api, b); got != leak {
			t.Fatalf("%s leak: %q", api, got)
		}
		path, body = requestFor(api, "double-split", "hi", true, nil)
		_, b = post(t, addr, path, body)
		got, frames := streamText(t, api, b)
		if got != leak {
			t.Fatalf("%s split: %q", api, got)
		}
		if frames < len([]rune(leak))/3 {
			t.Fatalf("%s: value in only %d frames", api, frames)
		}
		raw := string(b)
		// Mixed encoding: some frames carry JSON escapes, some raw UTF-8.
		if !strings.Contains(raw, `ë`) && !strings.Contains(raw, `Å`) {
			t.Fatalf("%s: no JSON escapes in stream", api)
		}
		if !strings.Contains(raw, "ë") && !strings.Contains(raw, "Å") && !strings.Contains(raw, "✓") {
			t.Fatalf("%s: no raw multi-byte characters in stream", api)
		}
		if strings.Contains(raw, leak) {
			t.Fatalf("%s: the whole value appears contiguously", api)
		}
	}
}

func TestSplitIsCutOnTheWire(t *testing.T) {
	addr, _ := startModel(t, Config{})
	path, body := requestFor(APIChat, "double-split", "hi", true, nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
	raw, _ := io.ReadAll(c)
	_, chunked, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	// Each flush is one HTTP chunk: walk the chunk framing and look at where the
	// chunk boundaries fall in the stream.
	var stream []byte
	var ends []int
	for len(chunked) > 0 {
		line, rest, _ := bytes.Cut(chunked, []byte("\r\n"))
		var n int
		fmt.Sscanf(string(line), "%x", &n)
		if n == 0 {
			break
		}
		stream = append(stream, rest[:n]...)
		ends = append(ends, len(stream))
		chunked = rest[n+2:]
	}
	inEscape, inRune := 0, 0
	for _, e := range ends {
		head := stream[:e]
		if k := bytes.LastIndex(head, []byte(`\u`)); k >= 0 && len(head)-k < 6 {
			inEscape++
		}
		if !utf8.Valid(head) {
			inRune++
		}
	}
	if inEscape == 0 || inRune == 0 {
		t.Fatalf("cuts inside JSON escapes: %d, inside multi-byte characters: %d (of %d chunks)", inEscape, inRune, len(ends))
	}
}

func TestLongSlowErrorResetToolcall(t *testing.T) {
	addr, _ := startModel(t, Config{Delay: time.Millisecond})
	path, body := requestFor(APIChat, "double-long:8", "x", true, nil)
	_, b := post(t, addr, path, body)
	if txt, _ := streamText(t, APIChat, b); len(txt) != 8*1024 {
		t.Fatalf("long text %d bytes", len(txt))
	}
	path, body = requestFor(APIChat, "double-slow:2ms", "x", false, nil)
	start := time.Now()
	post(t, addr, path, body)
	if time.Since(start) < 2*time.Millisecond {
		t.Fatal("no delay")
	}
	for _, api := range apis {
		path, body = requestFor(api, "double-error", "x", false, nil)
		resp, b := post(t, addr, path, body)
		if resp.StatusCode != http.StatusInternalServerError || !json.Valid(b) {
			t.Fatalf("%s: %d %s", api, resp.StatusCode, b)
		}
	}
	path, body = requestFor(APIChat, "double-error:503", "x", true, nil)
	if resp, _ := post(t, addr, path, body); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatal(resp.StatusCode)
	}
	// reset mid-stream: the client must see an error, not a clean end
	path, body = requestFor(APIChat, "double-reset", "x", true, nil)
	resp, err := http.Post("http://"+addr+path, "application/json", strings.NewReader(body))
	if err == nil {
		var data []byte
		data, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil || strings.Contains(string(data), "[DONE]") {
			t.Fatalf("stream ended cleanly: %v", err)
		}
		if !strings.Contains(string(data), `"content"`) {
			t.Fatal("no deltas before the reset")
		}
	}
	// tool calls
	for _, api := range apis {
		for _, stream := range []bool{false, true} {
			path, body = requestFor(api, "double-toolcall:orders.get", "x", stream, map[string]any{"tools": []any{}})
			_, b = post(t, addr, path, body)
			if !strings.Contains(string(b), "orders.get") {
				t.Fatalf("%s stream=%v: %s", api, stream, b)
			}
		}
	}
	// the arguments of a streamed chat tool call reassemble into valid JSON
	svc2, _ := startModel(t, Config{ToolName: "orders.get", ToolArgs: `{"order_id":12}`})
	path, body = requestFor(APIChat, "double-toolcall", "x", true, nil)
	_, b = post(t, svc2, path, body)
	var args strings.Builder
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "data: "); ok && rest != "[DONE]" {
			var v struct {
				Choices []struct {
					Delta struct {
						ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
					}
					FinishReason string `json:"finish_reason"`
				}
			}
			_ = json.Unmarshal([]byte(rest), &v)
			for _, c := range v.Choices {
				for _, tc := range c.Delta.ToolCalls {
					args.WriteString(tc.Function.Arguments)
				}
			}
		}
	}
	if args.String() != `{"order_id":12}` || !strings.Contains(string(b), `"finish_reason":"tool_calls"`) {
		t.Fatalf("args %q", args.String())
	}
	// after a tool result the double answers in text instead of looping
	body = js(map[string]any{"model": "double-toolcall", "messages": []any{map[string]any{"role": "user", "content": "x"}, map[string]any{"role": "tool", "content": "{}"}}})
	_, b = post(t, svc2, "/v1/chat/completions", body)
	if strings.Contains(string(b), "tool_calls") {
		t.Fatal("tool call loop")
	}
}

func TestEmbeddingsAndModels(t *testing.T) {
	addr, _ := startModel(t, Config{EmbedDim: 8})
	_, b1 := post(t, addr, "/v1/embeddings", `{"model":"double-echo","input":["alpha","beta"]}`)
	_, b2 := post(t, addr, "/v1/embeddings", `{"model":"double-echo","input":["alpha","beta"]}`)
	if !bytes.Equal(b1, b2) {
		t.Fatal("embeddings differ")
	}
	var v struct {
		Data []struct{ Embedding []float64 }
	}
	_ = json.Unmarshal(b1, &v)
	if len(v.Data) != 2 || len(v.Data[0].Embedding) != 8 {
		t.Fatalf("%s", b1)
	}
	resp, err := http.Get("http://" + addr + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "double-summarize") || !strings.Contains(string(b), "double-reset") {
		t.Fatalf("%s", b)
	}
	if resp, _ := post(t, addr, "/v1/chat/completions", `{"model":"nope","messages":[]}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown model %d", resp.StatusCode)
	}
}

func TestRecordsRequestsIncludingIncomplete(t *testing.T) {
	addr, store := startModel(t, Config{})
	path, body := requestFor(APIChat, "double-echo", "complete one", false, nil)
	post(t, addr, path, body)
	c, _ := net.Dial("tcp", addr)
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", path, len(body)+100, body[:20])
	_ = c.(*net.TCPConn).SetLinger(0)
	c.Close()
	es := capture.WaitEntry(t, store, 2)
	if !es[0].Complete || es[1].Complete || es[1].Bytes != 20 {
		t.Fatalf("%+v", es)
	}
	if es[0].HeadFile == "" || es[0].Listener != "model" {
		t.Fatalf("%+v", es[0])
	}
}

func TestRealForwardingStillRecords(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"upstream":true,"saw":%d}`, len(b))
	}))
	defer up.Close()
	addr, store := startModel(t, Config{Real: up.URL})
	resp, b := post(t, addr, "/v1/chat/completions", `{"model":"llama3","messages":[]}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"upstream":true`) {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	if es := store.Entries(); len(es) != 1 || !es[0].Complete {
		t.Fatalf("%+v", es)
	}
	// double models are still served locally
	path, body := requestFor(APIChat, "double-echo", "local", false, nil)
	if _, b := post(t, addr, path, body); answerOf(APIChat, b) != "local" {
		t.Fatalf("%s", b)
	}
}
