package packaging

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/evalpg"
)

// PostgresArchive returns the bundled PostgreSQL archive that the binary of a
// platform accepts. It is fetched once from Maven Central into cache, checked
// against the digest that is compiled into the product, and never used if the
// digest differs.
func PostgresArchive(ctx context.Context, cache string, t Target) (name string, data []byte, err error) {
	p, ok := evalpg.PinnedFor(t.OS, t.Arch)
	if !ok {
		return "", nil, fmt.Errorf("no pinned PostgreSQL archive for %s", t)
	}
	if err := os.MkdirAll(cache, 0o750); err != nil {
		return "", nil, err
	}
	local := filepath.Join(cache, p.File+"."+p.Digest[len("sha256:"):][:12])
	if b, err := os.ReadFile(local); err == nil && crypto.Digest(b) == p.Digest {
		return p.File, b, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.JarURL, nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("fetch %s: %w", p.JarName, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("fetch %s: %s", p.JarName, resp.Status)
	}
	jar, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return "", nil, err
	}
	if _, err := zip.NewReader(bytes.NewReader(jar), int64(len(jar))); err != nil {
		return "", nil, err
	}
	txz, err := evalpg.FromJAR(jar, p.File)
	if err != nil {
		return "", nil, err
	}
	if got := crypto.Digest(txz); got != p.Digest {
		return "", nil, fmt.Errorf("%s has digest %s, but the product pins %s; it was not used", p.File, got, p.Digest)
	}
	return p.File, txz, os.WriteFile(local, txz, 0o600)
}
