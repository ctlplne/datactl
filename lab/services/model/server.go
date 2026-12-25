// Package model is a deterministic double of the model APIs a gateway
// protects: OpenAI Chat Completions, Responses, Embeddings and Models, the
// Anthropic Messages API and Ollama /api/chat. The model name chooses the
// behaviour. Every request is recorded exactly as received.
package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/services/capture"
)

// Config configures the double.
type Config struct {
	LeakValue string
	Delay     time.Duration
	LongKB    int
	ToolName  string
	ToolArgs  string
	EmbedDim  int
	Created   int64
	Real      string
}

// Server is the HTTP handler of the model double.
type Server struct {
	cfg   Config
	store *capture.Store
	log   *slog.Logger
	real  *httputil.ReverseProxy
}

// Behaviours lists the model names the double knows.
var Behaviours = []string{
	"double-summarize", "double-echo", "double-leak", "double-split", "double-slow",
	"double-long", "double-error", "double-reset", "double-toolcall",
}

// New builds the handler. Wrap it with capture.Middleware.
func New(cfg Config, store *capture.Store, log *slog.Logger) (*Server, error) {
	if cfg.EmbedDim <= 0 {
		cfg.EmbedDim = 16
	}
	if cfg.LongKB <= 0 {
		cfg.LongKB = 64
	}
	if cfg.Created == 0 {
		cfg.Created = 1759309200 // 2025-10-01T09:00:00Z, the dataset clock
	}
	if cfg.Delay == 0 {
		cfg.Delay = 200 * time.Millisecond
	}
	s := &Server{cfg: cfg, store: store, log: log}
	if cfg.Real != "" {
		u, err := url.Parse(cfg.Real)
		if err != nil {
			return nil, err
		}
		s.real = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				pr.Out.Host = u.Host
			},
			FlushInterval: -1,
		}
	}
	return s, nil
}

// ServeHTTP routes by path.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	var api API
	switch {
	case r.Method == http.MethodGet && (path == "/v1/models" || path == "/models"):
		s.models(w, r)
		return
	case r.Method == http.MethodGet && path == "/api/tags":
		s.models(w, r)
		return
	case path == "/v1/chat/completions" || path == "/chat/completions":
		api = APIChat
	case path == "/v1/responses" || path == "/responses":
		api = APIResponses
	case path == "/v1/embeddings" || path == "/embeddings":
		api = APIEmbeddings
	case path == "/v1/messages":
		api = APIMessages
	case path == "/api/chat":
		api = APIOllama
	default:
		s.finish(r)
		writeError(w, api, 404, "not_found", "unknown path")
		return
	}
	if r.Method != http.MethodPost {
		s.finish(r)
		writeError(w, api, 405, "invalid_request", "POST required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 256<<20))
	rec := capture.From(r)
	if err != nil {
		// The client went away mid-upload: the partial body is already stored.
		if rec != nil {
			rec.Done()
		}
		return
	}
	if rec != nil {
		rec.Done()
	}
	rq, perr := parseRequest(api, body)
	if perr != nil {
		writeError(w, api, 400, "invalid_request", "body is not JSON")
		return
	}
	rp, ok := s.decide(rq)
	if !ok {
		if s.real != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			s.real.ServeHTTP(w, r)
			return
		}
		writeError(w, api, 404, "model_not_found", "unknown model")
		return
	}
	s.respond(w, r, rq, rp)
}

func (s *Server) finish(r *http.Request) {
	if rec := capture.From(r); rec != nil {
		rec.Done()
	}
}

func (s *Server) models(w http.ResponseWriter, r *http.Request) {
	s.finish(r)
	var data, tags []map[string]any
	for _, b := range Behaviours {
		data = append(data, map[string]any{"id": b, "object": "model", "created": s.cfg.Created, "owned_by": "datactl-lab"})
		tags = append(tags, map[string]any{"name": b, "model": b, "modified_at": "2025-10-01T09:00:00Z", "size": 0})
	}
	w.Header().Set("Content-Type", "application/json")
	if strings.HasSuffix(r.URL.Path, "/api/tags") {
		_ = json.NewEncoder(w).Encode(map[string]any{"models": tags})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

func (s *Server) respond(w http.ResponseWriter, r *http.Request, rq *request, rp reply) {
	if rq.API == APIEmbeddings {
		s.embeddings(w, rq)
		return
	}
	switch rp.kind {
	case kindError:
		writeError(w, rq.API, rp.status, "server_error", "the model double was asked to fail")
		return
	case kindReset:
		if !rq.Stream {
			capture.ResetConn(r)
			panic(http.ErrAbortHandler)
		}
	}
	id := s.id(rq)
	if rq.Stream {
		s.stream(w, r, rq, rp, id)
		return
	}
	var body []byte
	switch rq.API {
	case APIChat:
		body = s.chatBody(rq, rp, id)
	case APIResponses:
		body = s.responsesBody(rq, rp, id)
	case APIMessages:
		body = s.messagesBody(rq, rp, id)
	case APIOllama:
		body = s.ollamaBody(rq, rp)
	}
	if rp.delay > 0 {
		time.Sleep(rp.delay)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// id derives a stable identifier from the model name and the request body so
// that the same request always gets the same answer.
func (s *Server) id(rq *request) string {
	h := sha256.New()
	h.Write([]byte(rq.Model))
	for _, m := range rq.Messages {
		h.Write([]byte(m.Role + "\x00" + m.Text + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func (s *Server) embeddings(w http.ResponseWriter, rq *request) {
	data := make([]map[string]any, 0, len(rq.Inputs))
	total := 0
	for i, in := range rq.Inputs {
		sum := sha256.Sum256([]byte(in))
		vec := make([]float64, s.cfg.EmbedDim)
		var norm float64
		for j := range vec {
			h := sha256.Sum256(append(sum[:], byte(j)))
			v := float64(int32(binary.BigEndian.Uint32(h[:4]))) / float64(math.MaxInt32)
			vec[j] = v
			norm += v * v
		}
		norm = math.Sqrt(norm)
		for j := range vec {
			vec[j] = math.Round(vec[j]/norm*1e6) / 1e6
		}
		total += tokens(in)
		data = append(data, map[string]any{"object": "embedding", "index": i, "embedding": vec})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list", "data": data, "model": rq.Model,
		"usage": map[string]any{"prompt_tokens": total, "total_tokens": total},
	})
}

func writeError(w http.ResponseWriter, api API, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	var v any
	switch api {
	case APIMessages:
		v = map[string]any{"type": "error", "error": map[string]any{"type": "api_error", "message": msg}}
	case APIOllama:
		v = map[string]any{"error": msg}
	default:
		v = map[string]any{"error": map[string]any{"message": msg, "type": "server_error", "code": code}}
	}
	_ = json.NewEncoder(w).Encode(v)
}
