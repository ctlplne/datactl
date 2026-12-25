// Package agent is the sample support agent the evaluation lab runs behind a
// gateway. It fetches an order through an MCP tool, builds a prompt only from
// what the tool returned, asks a model over plain HTTP and optionally uploads
// the result. It reports what the gateway did to each step.
package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config is the agent configuration, from flags or a JSON file.
type Config struct {
	MCPURL     string            `json:"mcp_url"`
	ModelURL   string            `json:"model_base_url"`
	ModelPath  string            `json:"model_path,omitempty"` // overrides the path implied by the style
	API        string            `json:"api"`                  // openai, openai-responses, anthropic or ollama
	Model      string            `json:"model"`
	Token      string            `json:"bearer_token,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	OrderID    int               `json:"order_id"`
	Stream     bool              `json:"stream"`
	Attachment string            `json:"attachment,omitempty"`
	UploadURL  string            `json:"upload_url,omitempty"`
	TimeoutSec int               `json:"timeout_seconds,omitempty"`

	// Between, when set, runs after the tool answered and before the model is
	// asked. An evaluation uses it to change something in the middle of a task.
	Between func() error `json:"-"`
}

// Exit codes.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitRefused = 3
)

// Problem is a refusal document: an RFC 9457 problem or any JSON error body.
type Problem struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
	Text   string          `json:"text,omitempty"`
}

// MCPError is a JSON-RPC error returned for a tool call.
type MCPError struct {
	Code    int64           `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Refusal says which step was refused and how.
type Refusal struct {
	Stage    string    `json:"stage"` // mcp, model or upload
	Status   int       `json:"status,omitempty"`
	Problem  *Problem  `json:"problem,omitempty"`
	MCPError *MCPError `json:"mcp_error,omitempty"`
}

// Result is printed as JSON.
type Result struct {
	OK        bool           `json:"ok"`
	ExitCode  int            `json:"exit_code"`
	Answer    string         `json:"answer,omitempty"`
	Tool      *ToolSeen      `json:"tool,omitempty"`
	Status    StatusCodes    `json:"status_codes"`
	Refusals  []Refusal      `json:"refusals,omitempty"`
	TimingsMS map[string]int `json:"timings_ms"`
	Model     *ModelSeen     `json:"model,omitempty"`
	Upload    *UploadSeen    `json:"upload,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// ToolSeen is the tool result the agent saw, exactly.
type ToolSeen struct {
	Name    string `json:"name"`
	IsError bool   `json:"is_error"`
	Text    string `json:"text"`
}

// StatusCodes of every HTTP exchange.
type StatusCodes struct {
	MCP    []int `json:"mcp"`
	Model  int   `json:"model,omitempty"`
	Upload int   `json:"upload,omitempty"`
}

// ModelSeen describes the model exchange.
type ModelSeen struct {
	API           string          `json:"api"`
	URL           string          `json:"url"`
	Stream        bool            `json:"stream"`
	FinishReason  string          `json:"finish_reason,omitempty"`
	Usage         json.RawMessage `json:"usage,omitempty"`
	Events        int             `json:"events,omitempty"`
	RequestBytes  int             `json:"request_bytes"`
	ResponseBytes int             `json:"response_bytes"`
}

// UploadSeen describes the upload.
type UploadSeen struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
}

// recorder wraps a RoundTripper: adds headers, records statuses and the body
// of non-2xx responses (bounded), without changing what the caller reads.
type recorder struct {
	base     http.RoundTripper
	headers  map[string]string
	token    string
	statuses []int
	lastBad  *Problem
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	r.statuses = append(r.statuses, resp.StatusCode)
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		r.lastBad = problemOf(resp.StatusCode, b)
		resp.Body = io.NopCloser(bytes.NewReader(b))
	}
	return resp, nil
}

func problemOf(status int, body []byte) *Problem {
	p := &Problem{Status: status}
	if json.Valid(body) {
		p.Body = json.RawMessage(bytes.TrimSpace(body))
	} else if len(body) > 0 {
		p.Text = strings.TrimSpace(string(body))
	}
	return p
}

func ms(d time.Duration) int { return int(d.Milliseconds()) }

// Run executes the workflow and returns the result with its exit code.
func Run(ctx context.Context, cfg Config) *Result {
	start := time.Now()
	res := &Result{TimingsMS: map[string]int{}}
	finish := func() *Result {
		res.TimingsMS["total"] = ms(time.Since(start))
		switch {
		case len(res.Refusals) > 0:
			res.ExitCode = ExitRefused
		case res.Error != "":
			res.ExitCode = ExitError
		default:
			res.ExitCode = ExitOK
		}
		res.OK = res.ExitCode == ExitOK
		return res
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = 60
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSec)*time.Second)
	defer cancel()

	toolText, ok := callTool(ctx, cfg, res)
	if !ok {
		return finish()
	}
	if cfg.Between != nil {
		if err := cfg.Between(); err != nil {
			res.Error = "between the steps: " + err.Error()
			return finish()
		}
	}
	prompt := "You are a customer support assistant. Using only the order data below, answer in one sentence with the order status, the shipment window and the product description.\n\nOrder data:\n" + toolText
	answer, ok := callModel(ctx, cfg, prompt, res)
	if !ok {
		return finish()
	}
	res.Answer = answer
	if cfg.UploadURL != "" {
		upload(ctx, cfg, answer, res)
	}
	return finish()
}

func callTool(ctx context.Context, cfg Config, res *Result) (string, bool) {
	t0 := time.Now()
	rec := &recorder{base: http.DefaultTransport, headers: cfg.Headers, token: cfg.Token}
	hc := &http.Client{Transport: rec}
	client := mcp.NewClient(&mcp.Implementation{Name: "datactl-lab-support-agent", Version: "1"}, nil)
	defer func() {
		res.Status.MCP = rec.statuses
		res.TimingsMS["mcp"] = ms(time.Since(t0))
	}()
	fail := func(err error) (string, bool) {
		var je *jsonrpc.Error
		// -32005 and -32000 are the SDK's own transport failures, not an answer.
		switch {
		case errors.As(err, &je) && je.Code != -32005 && je.Code != -32000:
			res.Refusals = append(res.Refusals, Refusal{Stage: "mcp", MCPError: &MCPError{Code: je.Code, Message: je.Message, Data: je.Data}})
		case rec.lastBad != nil && rec.lastBad.Status >= 400 && rec.lastBad.Status < 500:
			res.Refusals = append(res.Refusals, Refusal{Stage: "mcp", Status: rec.lastBad.Status, Problem: rec.lastBad})
		default:
			res.Error = "mcp: " + err.Error()
		}
		return "", false
	}
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: cfg.MCPURL, HTTPClient: hc, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = session.Close() }()
	out, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "orders.get", Arguments: map[string]any{"order_id": cfg.OrderID}})
	if err != nil {
		return fail(err)
	}
	var texts []string
	for _, c := range out.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	text := strings.Join(texts, "\n")
	if text == "" && out.StructuredContent != nil {
		b, _ := json.Marshal(out.StructuredContent)
		text = string(b)
	}
	res.Tool = &ToolSeen{Name: "orders.get", IsError: out.IsError, Text: text}
	if out.IsError {
		if p := problemOf(200, []byte(text)); p.Body != nil && looksLikeProblem(p.Body) {
			res.Refusals = append(res.Refusals, Refusal{Stage: "mcp", Problem: p})
		} else {
			res.Error = "tool returned an error"
		}
		return "", false
	}
	return text, true
}

func looksLikeProblem(b json.RawMessage) bool {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	_, a := m["type"]
	_, c := m["code"]
	_, s := m["status"]
	return (a || c) && (s || m["title"] != nil)
}

type modelCall struct {
	url, ctype string
	body       []byte
	headers    map[string]string
}

func buildModelCall(cfg Config, prompt string) (modelCall, error) {
	var att []byte
	var mt, name string
	if cfg.Attachment != "" {
		b, err := os.ReadFile(cfg.Attachment)
		if err != nil {
			return modelCall{}, fmt.Errorf("read attachment: %w", err)
		}
		att, name = b, filepath.Base(cfg.Attachment)
		if mt = mime.TypeByExtension(filepath.Ext(name)); mt == "" {
			mt = "application/octet-stream"
		}
	}
	b64 := base64.StdEncoding.EncodeToString(att)
	base := strings.TrimRight(cfg.ModelURL, "/")
	mc := modelCall{ctype: "application/json", headers: map[string]string{}}
	var body map[string]any
	var path string
	switch cfg.API {
	case "openai", "":
		path = "/chat/completions"
		parts := []any{map[string]any{"type": "text", "text": prompt}}
		if att != nil {
			parts = append(parts, map[string]any{"type": "file", "file": map[string]any{"filename": name, "file_data": "data:" + mt + ";base64," + b64}})
		}
		body = map[string]any{"model": cfg.Model, "messages": []any{map[string]any{"role": "user", "content": parts}}, "stream": cfg.Stream}
		if cfg.Stream {
			body["stream_options"] = map[string]any{"include_usage": true}
		}
	case "openai-responses":
		path = "/responses"
		parts := []any{map[string]any{"type": "input_text", "text": prompt}}
		if att != nil {
			parts = append(parts, map[string]any{"type": "input_file", "filename": name, "file_data": "data:" + mt + ";base64," + b64})
		}
		body = map[string]any{"model": cfg.Model, "input": []any{map[string]any{"role": "user", "content": parts}}, "stream": cfg.Stream}
	case "anthropic":
		path = "/v1/messages"
		parts := []any{map[string]any{"type": "text", "text": prompt}}
		if att != nil {
			kind := "document"
			if strings.HasPrefix(mt, "image/") {
				kind = "image"
			}
			parts = append(parts, map[string]any{"type": kind, "source": map[string]any{"type": "base64", "media_type": mt, "data": b64}})
		}
		body = map[string]any{"model": cfg.Model, "max_tokens": 512, "messages": []any{map[string]any{"role": "user", "content": parts}}, "stream": cfg.Stream}
		mc.headers["anthropic-version"] = "2023-06-01"
	case "ollama":
		path = "/api/chat"
		msg := map[string]any{"role": "user", "content": prompt}
		if att != nil {
			msg["images"] = []any{b64}
		}
		body = map[string]any{"model": cfg.Model, "messages": []any{msg}, "stream": cfg.Stream}
	default:
		return modelCall{}, fmt.Errorf("unknown api style %q (openai, openai-responses, anthropic, ollama)", cfg.API)
	}
	if cfg.ModelPath != "" {
		path = cfg.ModelPath
	}
	mc.url = base + path
	var err error
	mc.body, err = json.Marshal(body)
	return mc, err
}

func callModel(ctx context.Context, cfg Config, prompt string, res *Result) (string, bool) {
	mc, err := buildModelCall(cfg, prompt)
	if err != nil {
		res.Error = err.Error()
		return "", false
	}
	seen := &ModelSeen{API: cfg.API, URL: mc.url, Stream: cfg.Stream, RequestBytes: len(mc.body)}
	if seen.API == "" {
		seen.API = "openai"
	}
	res.Model = seen
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, mc.url, bytes.NewReader(mc.body))
	req.Header.Set("Content-Type", mc.ctype)
	for k, v := range mc.headers {
		req.Header.Set(k, v)
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	t0 := time.Now()
	var first time.Time
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotFirstResponseByte: func() { first = time.Now() }}))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		res.Error = "model: " + err.Error()
		return "", false
	}
	defer resp.Body.Close()
	res.Status.Model = resp.StatusCode
	defer func() {
		if !first.IsZero() {
			res.TimingsMS["model_first_byte"] = ms(first.Sub(t0))
		}
		res.TimingsMS["model_total"] = ms(time.Since(t0))
	}()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		p := problemOf(resp.StatusCode, b)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			res.Refusals = append(res.Refusals, Refusal{Stage: "model", Status: resp.StatusCode, Problem: p})
		} else {
			res.Error = fmt.Sprintf("model: HTTP %d", resp.StatusCode)
		}
		return "", false
	}
	var answer string
	if cfg.Stream {
		answer, err = readStream(resp.Body, cfg.API, seen)
	} else {
		var b []byte
		b, err = io.ReadAll(resp.Body)
		seen.ResponseBytes = len(b)
		if err == nil {
			answer, err = readWhole(b, cfg.API, seen)
		}
	}
	if err != nil {
		res.Error = "model: " + err.Error()
		return answer, false
	}
	return answer, true
}

func upload(ctx context.Context, cfg Config, answer string, res *Result) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="result"; filename="result.json"`)
	h.Set("Content-Type", "application/json")
	fw, _ := mw.CreatePart(h)
	b, _ := json.Marshal(map[string]any{"order_id": cfg.OrderID, "answer": answer})
	_, _ = fw.Write(b)
	_ = mw.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, cfg.UploadURL, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	t0 := time.Now()
	resp, err := http.DefaultClient.Do(req)
	res.TimingsMS["upload"] = ms(time.Since(t0))
	res.Upload = &UploadSeen{URL: cfg.UploadURL}
	if err != nil {
		res.Error = "upload: " + err.Error()
		return
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	res.Status.Upload, res.Upload.Status = resp.StatusCode, resp.StatusCode
	switch {
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		res.Refusals = append(res.Refusals, Refusal{Stage: "upload", Status: resp.StatusCode, Problem: problemOf(resp.StatusCode, rb)})
	case resp.StatusCode >= 300:
		res.Error = fmt.Sprintf("upload: HTTP %d", resp.StatusCode)
	}
}
