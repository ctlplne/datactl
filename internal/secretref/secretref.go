// Package secretref resolves secrets that an operator keeps outside datactl,
// named as env:NAME or file:/absolute/path. The value is read on the host that
// needs it, at the moment of use.
package secretref

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var errForm = errors.New("a secret reference must name an environment variable or a file")

// Resolve reads the secret.
func Resolve(ref string) (string, error) {
	kind, rest, ok := strings.Cut(ref, ":")
	if !ok {
		return "", errForm
	}
	switch kind {
	case "env":
		v, set := os.LookupEnv(rest)
		if !set {
			return "", fmt.Errorf("environment variable %s is not set on this host", rest)
		}
		return v, nil
	case "file":
		if !filepath.IsAbs(rest) {
			return "", errors.New("a secret file reference needs an absolute path")
		}
		b, err := os.ReadFile(rest)
		if err != nil {
			return "", fmt.Errorf("secret file: %w", err)
		}
		if len(b) > 64<<10 {
			return "", errors.New("the secret file is larger than 64 KiB")
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return "", errForm
}

// Valid checks the form of a reference without reading it.
func Valid(ref string) bool {
	kind, rest, ok := strings.Cut(ref, ":")
	return ok && rest != "" && (kind == "env" && !strings.ContainsAny(rest, "= ") || kind == "file" && filepath.IsAbs(rest))
}
