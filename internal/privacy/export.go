package privacy

// The package that is handed over: JSON and a readable page in one archive,
// sealed with a key that only the link and the code together give. datactl
// keeps hashes of both and cannot open a package by itself.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const (
	maxPackage   = 32 << 20
	downloadPath = "/public/privacy/download"
)

var readable = template.Must(template.New("package").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Your data, {{.Request}}</title></head><body>
<h1>Your data</h1>
<p>Request {{.Request}}. The same content is in data.json.</p>
{{range .Items}}<section><h2>{{.Source}} — {{.Where}}</h2><table>{{range .Fields}}<tr><th scope="row">{{if .Name}}{{.Name}}{{else}}Text{{end}}</th><td>{{.Value}}</td></tr>{{end}}</table></section>
{{else}}<p>No record about you was found in the systems that were searched.</p>
{{end}}{{if .NotSearched}}<h2>Not searched completely</h2><ul>{{range .NotSearched}}<li>{{.Source}}</li>{{end}}</ul>{{end}}
</body></html>
`))

func pack(c *Content, at time.Time) ([]byte, error) {
	doc, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	var page bytes.Buffer
	if err := readable.Execute(&page, c); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, f := range []struct {
		name string
		body []byte
	}{{"index.html", page.Bytes()}, {"data.json", doc}} {
		w, err := z.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: at})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.body); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Handover is how a package reaches the person. It is shown once.
type Handover struct {
	Link      string    `json:"link" doc:"Send this one way"`
	Code      string    `json:"code" doc:"Send this another way"`
	ExpiresAt time.Time `json:"expires_at" doc:"The package is removed after this or after one download"`
}

func packageKey(link, code string) (crypto.Key, error) {
	return crypto.KeyFromBytes(crypto.MAC([]byte(link), []byte("privacy-package/"+code)))
}

// Package builds the approved content and returns the link and the code. An
// earlier package of the request stops working.
func (s *Service) Package(ctx context.Context, p *authn.Principal, id ids.UUID) (*Handover, error) {
	review, err := s.review(ctx, p.Tenant, id)
	if err != nil {
		return nil, err
	}
	out := &Handover{}
	now := s.now()
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if !disclosing(r.kind) || r.approved == "" || r.purged != nil {
			return ErrState
		}
		if err := r.in("fulfilling", "completed"); err != nil {
			return err
		}
		if review.Digest != r.approved {
			return ErrStale
		}
		settings, _, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		archive, err := pack(review.Content, now)
		if err != nil {
			return err
		}
		if len(archive) > maxPackage {
			return invalid("the package is larger than %d MiB", maxPackage>>20)
		}
		link, code := crypto.NewToken("pdl"), newCode(10)
		key, err := packageKey(link, code)
		if err != nil {
			return err
		}
		pkg := ids.New()
		sealed, err := key.Seal(archive, "privacy/package/"+pkg.String())
		if err != nil {
			return err
		}
		digest, err := digestOf(review.Content)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_packages SET state = 'expired', content = NULL WHERE request_id = $1 AND state = 'ready'", id.String()); err != nil {
			return err
		}
		out.ExpiresAt = now.Add(time.Duration(settings.DownloadHours) * time.Hour)
		if _, err := tx.Exec(ctx, `INSERT INTO privacy_packages (tenant_id, id, request_id, state, content, content_digest, size_bytes, link_hash, code_hash, expires_at, created_by, created_at)
			VALUES ($1,$2,$3,'ready',$4,$5,$6,$7,$8,$9,$10,$11)`, p.Tenant.String(), pkg.String(), id.String(), sealed, digest, len(archive),
			crypto.HashToken(link), k.hash("download", code), out.ExpiresAt, p.ID.String(), now); err != nil {
			return err
		}
		out.Link, out.Code = strings.TrimRight(s.PublicURL, "/")+downloadPath+"?t="+url.QueryEscape(link), code
		return s.note(ctx, tx, p, k, id, "package", "", map[string]any{"records": len(review.Content.Items), "bytes": len(archive), "digest": digest})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Fetch opens a package once, with the link and the code.
func (s *Service) Fetch(ctx context.Context, link, code string) ([]byte, string, error) {
	if !crypto.ValidToken("pdl", link) {
		return nil, "", ErrCode
	}
	var tenantText, pkgText string
	if err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT tenant_id::text, package_id::text FROM datactl.find_privacy_package($1)", crypto.HashToken(link)).Scan(&tenantText, &pkgText)
	}); err != nil {
		if db.IsNoRows(err) {
			return nil, "", ErrCode
		}
		return nil, "", err
	}
	tenant, err := ids.ParseUUID(tenantText)
	if err != nil {
		return nil, "", err
	}
	pkg, err := ids.ParseUUID(pkgText)
	if err != nil {
		return nil, "", err
	}
	var archive []byte
	var name string
	err = s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		archive = nil
		k, err := s.keysOf(ctx, tx, tenant)
		if err != nil {
			return err
		}
		var state, requestText string
		var content, codeHash []byte
		var expires time.Time
		var attempts int
		if err := tx.QueryRow(ctx, "SELECT state, request_id::text, content, code_hash, expires_at, attempts FROM privacy_packages WHERE id = $1 FOR UPDATE", pkg.String()).
			Scan(&state, &requestText, &content, &codeHash, &expires, &attempts); err != nil {
			return err
		}
		if state != "ready" || !expires.After(s.now()) {
			return nil
		}
		request, err := ids.ParseUUID(requestText)
		if err != nil {
			return err
		}
		if !crypto.EqualHash(codeHash, k.hash("download", cleanCode(code))) {
			state := "ready"
			if attempts+1 >= codeAttempts {
				state = "expired"
			}
			if _, err := tx.Exec(ctx, "UPDATE privacy_packages SET attempts = attempts + 1, state = $1, content = CASE WHEN $1 = 'ready' THEN content END WHERE id = $2", state, pkg.String()); err != nil {
				return err
			}
			return s.note(ctx, tx, nil, k, request, "download_refused", "", map[string]any{"attempt": attempts + 1})
		}
		key, err := packageKey(link, cleanCode(code))
		if err != nil {
			return err
		}
		if archive, err = key.Open(content, "privacy/package/"+pkg.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_packages SET state = 'downloaded', content = NULL, downloaded_at = $1 WHERE id = $2", s.now(), pkg.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_tasks SET state = 'done', reason = 'downloaded', done_at = $1 WHERE request_id = $2 AND kind = 'disclose' AND state = 'open'", s.now(), request.String()); err != nil {
			return err
		}
		r, err := loadRow(ctx, tx, request, false)
		if err != nil {
			return err
		}
		name = r.name()
		if err := s.note(ctx, tx, nil, k, request, "download", "", nil); err != nil {
			return err
		}
		return s.progress(ctx, tx, k, request)
	})
	if err != nil {
		return nil, "", err
	}
	if archive == nil {
		return nil, "", ErrCode
	}
	return archive, name, nil
}
