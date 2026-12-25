package capture

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ControlHandler is the read-only query interface for an evaluator.
//
//	GET /healthz
//	GET /v1/captures?listener=&method=&path_prefix=&since=SEQ&limit=N
//	GET /v1/captures/SEQ            the index entry
//	GET /v1/captures/SEQ/body       the stored body bytes
//	GET /v1/captures/SEQ/head       the raw header block (HTTP)
//	GET /v1/captures/SEQ/parts/N    one multipart part
func ControlHandler(s *Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/v1/captures", func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		q := r.URL.Query()
		since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 1000
		}
		var out []Entry
		var next int64
		for _, e := range s.Entries() {
			if e.Seq <= since ||
				(q.Get("listener") != "" && e.Listener != q.Get("listener")) ||
				(q.Get("method") != "" && e.Method != q.Get("method")) ||
				(q.Get("path_prefix") != "" && !strings.HasPrefix(e.Path, q.Get("path_prefix"))) {
				continue
			}
			if len(out) == limit {
				break
			}
			out = append(out, e)
			next = e.Seq
		}
		writeJSON(w, http.StatusOK, map[string]any{"captures": out, "next_since": next, "count": len(out)})
	})
	mux.HandleFunc("/v1/captures/", func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		rest := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/captures/"), "/")
		seq, err := strconv.ParseInt(rest[0], 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		e, ok := s.Get(seq)
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case len(rest) == 1:
			writeJSON(w, http.StatusOK, e)
		case rest[1] == "body" && len(rest) == 2:
			serveFile(w, s.dir, e.BodyFile)
		case rest[1] == "head" && len(rest) == 2 && e.HeadFile != "":
			serveFile(w, s.dir, e.HeadFile)
		case rest[1] == "parts" && len(rest) == 3:
			i, err := strconv.Atoi(rest[2])
			if err != nil || i < 0 || i >= len(e.Parts) {
				http.NotFound(w, r)
				return
			}
			serveFile(w, s.dir, e.Parts[i].File)
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "read only", http.StatusMethodNotAllowed)
	return false
}

func serveFile(w http.ResponseWriter, dir, name string) {
	b, err := os.ReadFile(filepath.Join(dir, filepath.Base(name)))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
