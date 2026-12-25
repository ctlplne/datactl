// Package tooldef gives a tool, resource or prompt definition of an MCP server
// a stable identity. Discovery and the gateway must agree on it, so both use
// this package and nothing else.
package tooldef

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
)

// MaxBytes bounds one definition.
const MaxBytes = 64 << 10

// members are what a caller of a tool reads or relies on. Anything else, such
// as per-request metadata, may change without changing what the tool is.
var members = []string{"name", "title", "uri", "uriTemplate", "description", "mimeType", "inputSchema", "outputSchema", "annotations", "arguments"}

// Canonical returns the members of a definition that count, in canonical form.
func Canonical(raw []byte) ([]byte, error) {
	if len(raw) > MaxBytes {
		return nil, errors.New("tooldef: the definition is too large")
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil || all == nil {
		return nil, errors.New("tooldef: the definition is not a JSON object")
	}
	kept := map[string]json.RawMessage{}
	for _, m := range members {
		if v, ok := all[m]; ok && string(v) != "null" {
			kept[m] = v
		}
	}
	doc, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	return canon.Normalize(doc)
}

// Digest identifies a definition.
func Digest(raw []byte) (string, error) {
	c, err := Canonical(raw)
	if err != nil {
		return "", err
	}
	return crypto.Digest(c), nil
}

// URL is the identity of an HTTP endpoint: scheme, host, port and path, without
// credentials, query or a trailing slash. It is empty when raw is not one.
func URL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + net.JoinHostPort(host, port) + strings.TrimRight(u.EscapedPath(), "/")
}

// Origin is URL without the path: the identity of a model service.
func Origin(raw string) string {
	u, err := url.Parse(URL(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
