package scan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveReference reads a secret that the operator keeps outside datactl, as
// env:NAME or file:/absolute/path. The value stays on the worker host.
func ResolveReference(ref string) (string, error) {
	kind, rest, ok := strings.Cut(ref, ":")
	if !ok {
		return "", errors.New("scan: a secret reference must name an environment variable or a file")
	}
	switch kind {
	case "env":
		v, set := os.LookupEnv(rest)
		if !set {
			return "", fmt.Errorf("scan: environment variable %s is not set on the worker", rest)
		}
		return v, nil
	case "file":
		if !filepath.IsAbs(rest) {
			return "", errors.New("scan: a secret file reference needs an absolute path")
		}
		b, err := os.ReadFile(rest)
		if err != nil {
			return "", fmt.Errorf("scan: secret file: %w", err)
		}
		if len(b) > 64<<10 {
			return "", errors.New("scan: the secret file is larger than 64 KiB")
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return "", errors.New("scan: a secret reference must name an environment variable or a file")
}

// ValidReference checks the form of a reference without reading it.
func ValidReference(ref string) bool {
	kind, rest, ok := strings.Cut(ref, ":")
	return ok && rest != "" && (kind == "env" && !strings.ContainsAny(rest, "= ") || kind == "file" && filepath.IsAbs(rest))
}
