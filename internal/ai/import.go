package ai

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Bounds of one import.
const (
	maxImportBytes = 1 << 20
	maxImportRows  = 2000
)

// ImportRequest previews or applies a registry of AI systems that a customer
// keeps elsewhere.
type ImportRequest struct {
	Format  string `json:"format" enum:"csv,json"`
	Content string `json:"content" maxLength:"1048576" doc:"CSV with a header row, or a JSON array of entries"`
	Apply   bool   `json:"apply" doc:"False only previews"`
	Preview string `json:"preview_digest,omitempty" doc:"Required to apply: the digest of the preview you looked at"`
}

// ImportRow says what would happen, or happened, to one row.
type ImportRow struct {
	Row     int    `json:"row"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Action  string `json:"action" enum:"create,annotate,invalid" doc:"annotate adds what is declared to an entry that exists"`
	Entry   string `json:"asset_id,omitempty"`
	Problem string `json:"problem,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// ImportResult is the outcome of a preview or an import.
type ImportResult struct {
	Digest  string         `json:"preview_digest"`
	Applied bool           `json:"applied"`
	Counts  map[string]int `json:"counts"`
	Rows    []ImportRow    `json:"rows"`
}

var columns_ = []string{"kind", "name", "description", "purpose", "environment", "url", "digest", "service_id", "account_ids"}

func parseImport(in ImportRequest) ([]Entry, error) {
	if len(in.Content) > maxImportBytes {
		return nil, fmt.Errorf("%w: at most 1 MiB", ErrInvalid)
	}
	var out []Entry
	switch in.Format {
	case "json":
		dec := json.NewDecoder(strings.NewReader(in.Content))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); err != nil {
			return nil, fmt.Errorf("%w: the content is not a JSON array of entries with the fields %s", ErrInvalid, strings.Join(columns_, ", "))
		}
	case "csv":
		r := csv.NewReader(bytes.NewReader([]byte(strings.TrimPrefix(in.Content, "\ufeff"))))
		header, err := r.Read()
		if err != nil {
			return nil, fmt.Errorf("%w: a CSV file needs a header row", ErrInvalid)
		}
		for i := range header {
			header[i] = strings.ToLower(strings.TrimSpace(header[i]))
			if !slices.Contains(columns_, header[i]) {
				return nil, fmt.Errorf("%w: unknown column; the columns are %s", ErrInvalid, strings.Join(columns_, ", "))
			}
		}
		for {
			rec, err := r.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("%w: line %d is not valid CSV", ErrInvalid, len(out)+2)
			}
			if len(out) >= maxImportRows {
				break
			}
			v := map[string]string{}
			for i, c := range header {
				v[c] = strings.TrimSpace(rec[i])
			}
			e := Entry{Kind: v["kind"], Name: v["name"], Description: v["description"], Purpose: v["purpose"], Environment: v["environment"], URL: v["url"], Digest: v["digest"], ServiceID: v["service_id"]}
			if a := v["account_ids"]; a != "" {
				e.Accounts = strings.Split(a, ";")
			}
			out = append(out, e)
		}
	default:
		return nil, fmt.Errorf("%w: the format is csv or json", ErrInvalid)
	}
	if len(out) > maxImportRows {
		return nil, fmt.Errorf("%w: at most %d rows", ErrInvalid, maxImportRows)
	}
	return out, nil
}

var errPreview = errors.New("preview only")

// Import previews or applies a registry. An import never changes a review
// status and never overwrites what was observed.
func (s *Service) Import(ctx context.Context, p *authn.Principal, in ImportRequest) (*ImportResult, error) {
	entries, err := parseImport(in)
	if err != nil {
		return nil, err
	}
	digest := crypto.Digest([]byte(in.Format + "\n" + in.Content))
	if in.Apply && in.Preview != digest {
		return nil, ErrChanged
	}
	var out *ImportResult
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out = &ImportResult{Digest: digest, Counts: map[string]int{}, Rows: []ImportRow{}}
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		for i, e := range entries {
			row := ImportRow{Row: i + 1, Name: clean(e.Name, maxName), Kind: clean(e.Kind, 40)}
			// A row that fails leaves nothing behind.
			sp, err := tx.Begin(ctx)
			if err != nil {
				return err
			}
			id, action, warning, err := s.importRow(ctx, sp, p, e)
			switch {
			case err == nil:
				if err := sp.Commit(ctx); err != nil {
					return err
				}
				row.Action, row.Warning = action, warning
				if action == "annotate" || in.Apply {
					row.Entry = ids.Format("ais", id)
				}
			case errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) || errors.Is(err, ids.ErrInvalid):
				if err := sp.Rollback(ctx); err != nil {
					return err
				}
				row.Action, row.Problem = "invalid", strings.TrimPrefix(err.Error(), "ai: ")
			default:
				return err
			}
			out.Counts[row.Action]++
			out.Rows = append(out.Rows, row)
		}
		if !in.Apply {
			return errPreview // undo everything that the preview did
		}
		out.Applied = true
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), "ai.import", "ai_asset", "", map[string]any{"created": out.Counts["create"], "annotated": out.Counts["annotate"], "invalid": out.Counts["invalid"]}); err != nil {
			return err
		}
		return s.reconsider(ctx, tx, p.Tenant)
	})
	if errors.Is(err, errPreview) {
		err = nil
	}
	return out, err
}

func (s *Service) importRow(ctx context.Context, tx db.Tx, p *authn.Principal, e Entry) (ids.UUID, string, string, error) {
	var id ids.UUID
	if err := e.check(); err != nil {
		return id, "", "", err
	}
	key, err := e.key()
	if err != nil {
		return id, "", "", err
	}
	k, err := lookup(ctx, tx, clipKey(key))
	if err != nil {
		return id, "", "", err
	}
	if k != nil {
		if k.kind != e.Kind {
			return id, "", "", fmt.Errorf("%w: the inventory has this as a %s", ErrConflict, k.kind)
		}
		accounts, err := checkAccounts(ctx, tx, e.Accounts)
		if err != nil {
			return id, "", "", err
		}
		if _, err := tx.Exec(ctx, "UPDATE ai_assets SET declared = true, purpose = CASE WHEN purpose = '' THEN $1 ELSE purpose END WHERE id = $2", e.Purpose, k.id.String()); err != nil {
			return id, "", "", err
		}
		return k.id, "annotate", "", s.declare(ctx, tx, p.Tenant, k.id, "import", e.URL, e.Purpose, e.Environment, accounts)
	}
	var same bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM ai_assets WHERE kind = $1 AND name_key = $2 AND merged_into IS NULL)", e.Kind, fold(e.Name)).Scan(&same); err != nil {
		return id, "", "", err
	}
	warning := ""
	if same {
		warning = "Another entry has the same kind and name. They stay apart until somebody says they are one."
	}
	id, err = s.add(ctx, tx, p, e, "import")
	return id, "create", warning, err
}
