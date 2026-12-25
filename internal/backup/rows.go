package backup

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// fields splits a row of COPY text and undoes its escapes. A field that is NULL
// is nil. The server writes only the escapes handled here.
func fields(row []byte) ([][]byte, error) {
	var out [][]byte
	for f := range bytes.SplitSeq(row, []byte{'\t'}) {
		if string(f) == `\N` {
			out = append(out, nil)
			continue
		}
		if bytes.IndexByte(f, '\\') < 0 {
			out = append(out, f)
			continue
		}
		v := make([]byte, 0, len(f))
		for i := 0; i < len(f); i++ {
			if f[i] != '\\' {
				v = append(v, f[i])
				continue
			}
			if i++; i == len(f) {
				return nil, errors.New("a row ends in the middle of an escape")
			}
			j := bytes.IndexByte([]byte(`bfnrtv\`), f[i])
			if j < 0 {
				return nil, errors.New("a row has an unknown escape")
			}
			v = append(v, "\b\f\n\r\t\v\\"[j])
		}
		out = append(out, v)
	}
	return out, nil
}

// each calls fn with chosen columns of every row of a part.
func each(part []byte, width int, cols []int, fn func(v [][]byte) error) error {
	pick := make([][]byte, len(cols))
	for row := range bytes.Lines(part) {
		f, err := fields(bytes.TrimSuffix(row, []byte{'\n'}))
		if err != nil {
			return err
		}
		if len(f) != width {
			return errors.New("a row has the wrong number of columns")
		}
		for i, c := range cols {
			pick[i] = f[c]
		}
		if err := fn(pick); err != nil {
			return err
		}
	}
	return nil
}

func columnsOf(have []string, want ...string) ([]int, error) {
	out := make([]int, len(want))
	for i, w := range want {
		if out[i] = slices.Index(have, w); out[i] < 0 {
			return nil, fmt.Errorf("the column %s is missing", w)
		}
	}
	return out, nil
}

// chainCheck follows the audit chains of all tenants.
type chainCheck struct {
	width int
	cols  []int
	heads map[string]Mark
	n     int64
}

func newChainCheck(columns []string) (*chainCheck, error) {
	cols, err := columnsOf(columns, "tenant_id", "seq", "canonical", "prev_hash", "hash")
	return &chainCheck{width: len(columns), cols: cols, heads: map[string]Mark{}}, err
}

func (c *chainCheck) part(b []byte) error {
	return each(b, c.width, c.cols, func(v [][]byte) error {
		tenant := string(v[0])
		seq, err := strconv.ParseInt(string(v[1]), 10, 64)
		if err != nil {
			return errors.New("an audit record has no number")
		}
		h, seen := c.heads[tenant]
		if !seen {
			h.Hash = fmt.Sprintf("%064d", 0)
		}
		if seq != h.Seq+1 || string(v[3]) != `\x`+h.Hash {
			return fmt.Errorf("%w: the audit trail of a tenant breaks at record %d", ErrIncomplete, seq)
		}
		sum := crypto.HashBytes(v[2])
		if string(v[4]) != fmt.Sprintf(`\x%x`, sum) {
			return fmt.Errorf("%w: audit record %d was changed", ErrIncomplete, seq)
		}
		c.heads[tenant] = Mark{Seq: seq, Hash: fmt.Sprintf("%x", sum)}
		c.n++
		return nil
	})
}

func (c *chainCheck) finish(marks []Mark) (int64, error) {
	for _, m := range marks {
		u, err := ids.Parse("ten", m.Tenant)
		if err != nil {
			return c.n, err
		}
		if h := c.heads[u.String()]; h.Seq != m.Seq || h.Hash != m.Hash {
			return c.n, fmt.Errorf("%w: the audit trail of the tenant %s ends at record %d instead of %d", ErrIncomplete, m.Slug, h.Seq, m.Seq)
		}
	}
	return c.n, nil
}

// keyCheck tries the root key on the wrapped keys of every tenant. A backup
// with the wrong root key would restore, and then open no credential.
type keyCheck struct {
	width int
	cols  []int
	rows  [][4]string
}

func newKeyCheck(columns []string) (*keyCheck, error) {
	cols, err := columnsOf(columns, "tenant_id", "id", "purpose", "wrapped")
	return &keyCheck{width: len(columns), cols: cols}, err
}

func (k *keyCheck) part(b []byte) error {
	return each(b, k.width, k.cols, func(v [][]byte) error {
		k.rows = append(k.rows, [4]string{string(v[0]), string(v[1]), string(v[2]), string(v[3])})
		return nil
	})
}

func (k *keyCheck) finish(root crypto.Key) error {
	for _, r := range k.rows {
		tenant, err1 := ids.ParseUUID(r[0])
		id, err2 := ids.ParseUUID(r[1])
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if err := keys.Opens(root, tenant, id, r[2], unhex(r[3][min(2, len(r[3])):])); err != nil {
			return fmt.Errorf("%w: the root key in it does not open the keys in it", ErrIncomplete)
		}
	}
	return nil
}
