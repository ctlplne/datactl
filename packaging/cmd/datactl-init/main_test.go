package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrepareIsIdempotentAndKeepsSecretsPrivate(t *testing.T) {
	d := t.TempDir()
	s := settings{ConfigDir: filepath.Join(d, "config"), PGSecretDir: filepath.Join(d, "pg"), DataDir: "/var/lib/datactl", PublicURL: "https://datactl.example.test:8470", DBHost: "postgres", Program: "/x"}
	now := time.Now()
	if err := s.prepare(now); err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(s.ConfigDir, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first := map[string]string{}
	for _, f := range []string{"owner.password", "app.password", "admin.password", "backup.password", "root.key", "tls/server.crt"} {
		first[f] = read(f)
		if len(strings.TrimSpace(first[f])) < 30 {
			t.Errorf("%s is too short", f)
		}
	}
	for _, f := range []string{"owner.password", "app.password", "admin.password", "backup.password", "root.key", "server.yaml", "tls/server.key"} {
		st, err := os.Stat(filepath.Join(s.ConfigDir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	if first["owner.password"] == first["app.password"] || first["app.password"] == first["admin.password"] {
		t.Error("two roles share a password")
	}
	if err := s.prepare(now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for f, v := range first {
		if read(f) != v {
			t.Errorf("%s changed on the second run", f)
		}
	}
	if !strings.Contains(read("server.yaml"), "public_url: https://datactl.example.test:8470") {
		t.Error("server.yaml does not carry the public address")
	}
	// A new host name gets a new certificate and keeps every secret.
	s.PublicURL = "https://other.example.test:8470"
	if err := s.prepare(now); err != nil {
		t.Fatal(err)
	}
	if read("tls/server.crt") == first["tls/server.crt"] || read("root.key") != first["root.key"] {
		t.Error("the certificate must follow the host name and the root key must stay")
	}
	s.PublicURL = "http://plain.example.test"
	if err := s.prepare(now); err == nil {
		t.Error("a plain http public address was accepted")
	}
}
