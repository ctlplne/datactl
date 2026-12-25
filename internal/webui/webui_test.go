package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestServesTheConsole(t *testing.T) {
	built := serve(fstest.MapFS{
		"index.html":         {Data: []byte("<!doctype html><title>datactl</title>")},
		"favicon.svg":        {Data: []byte("<svg/>")},
		"assets/index-1a.js": {Data: []byte("export {}")},
	})
	for _, c := range []struct {
		method, path string
		status       int
		body, cache  string
	}{
		{"GET", "/", 200, "<title>datactl", "no-cache"},
		{"GET", "/index.html", 200, "<title>datactl", "no-cache"},
		{"GET", "/cases/cas_01kd9v5s3ye4z8x0qf3m2c7h1a", 200, "<title>datactl", "no-cache"}, // a deep link
		{"GET", "/assets/index-1a.js", 200, "export", "public, max-age=31536000, immutable"},
		{"GET", "/favicon.svg", 200, "<svg", ""},
		{"GET", "/assets/index-0.js", 404, "", ""},             // from before an upgrade; the page must not come back as a script
		{"GET", "/assets/", 200, "<title>datactl", "no-cache"}, // the page, not a listing
		{"GET", "/api/v1/nothing", 404, "", ""},                // a program must not take the page for an answer
		{"GET", "/../webui.go", 200, "<title>datactl", "no-cache"},
		{"POST", "/", 405, "", ""},
	} {
		w := httptest.NewRecorder()
		built.ServeHTTP(w, httptest.NewRequest(c.method, "http://datactl.test"+c.path, nil))
		if w.Code != c.status || !strings.Contains(w.Body.String(), c.body) || w.Header().Get("Cache-Control") != c.cache {
			t.Errorf("%s %s: %d %q, cache %q", c.method, c.path, w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
		}
	}
	w := httptest.NewRecorder()
	serve(fstest.MapFS{"README.txt": {Data: []byte("x")}}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "make console") {
		t.Errorf("a binary without the console: %d %s", w.Code, w.Body.String())
	}
}
