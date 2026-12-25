package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// kv is a small bounded store of sealed documents on local disk. The decision
// API keeps idempotent answers, issued decisions that wait for a receipt and
// asynchronous jobs in it. Every entry has an end of life, and the number of
// entries is capped, so that a client cannot fill the disk through it.
type kv struct {
	mu   sync.Mutex
	dir  string
	key  crypto.Key
	max  int
	n    int
	skew func() time.Time
}

type envelope struct {
	Until time.Time       `json:"until"`
	Value json.RawMessage `json:"value"`
}

var errKVFull = errors.New("gateway: the local store is full")

func openKV(dir string, key crypto.Key, max int, now func() time.Time) (*kv, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := &kv{dir: dir, key: key, max: max, skew: now}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		switch {
		case strings.HasSuffix(e.Name(), ".tmp"):
			_ = os.Remove(filepath.Join(dir, e.Name())) // an interrupted write
		case strings.HasSuffix(e.Name(), ".sealed"):
			k.n++
		}
	}
	return k, nil
}

func (k *kv) file(ns, id string) string {
	return filepath.Join(k.dir, ns+"-"+hexHash(ns + "\x00" + id)[:40]+".sealed")
}

// put stores v until the given time. A fresh write replaces an older one
// without counting twice.
func (k *kv) put(ns, id string, v any, until time.Time) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(envelope{Until: until, Value: raw})
	if err != nil {
		return err
	}
	sealed, err := k.key.Seal(plain, ns+"/"+id)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	path := k.file(ns, id)
	_, statErr := os.Stat(path)
	fresh := statErr != nil
	if fresh && k.n >= k.max {
		k.sweepLocked()
		if k.n >= k.max {
			return errKVFull
		}
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(sealed)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// The modification time carries the end of life, so that a sweep needs no
	// key and no id.
	if err := os.Chtimes(tmp, until, until); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if fresh {
		k.n++
	}
	return nil
}

// get reads an entry that has not ended. An entry that cannot be opened
// counts as missing.
func (k *kv) get(ns, id string, v any) bool {
	b, err := os.ReadFile(k.file(ns, id))
	if err != nil {
		return false
	}
	plain, err := k.key.Open(b, ns+"/"+id)
	if err != nil {
		return false
	}
	var e envelope
	if json.Unmarshal(plain, &e) != nil || !k.skew().Before(e.Until) {
		return false
	}
	return json.Unmarshal(e.Value, v) == nil
}

// sweep removes entries whose time has come.
func (k *kv) sweep() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweepLocked()
}

func (k *kv) sweepLocked() {
	ents, err := os.ReadDir(k.dir)
	if err != nil {
		return
	}
	now := k.skew()
	n := 0
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".sealed") {
			continue
		}
		path := filepath.Join(k.dir, e.Name())
		st, err := e.Info()
		if err != nil {
			continue
		}
		if !now.Before(st.ModTime()) {
			_ = os.Remove(path)
			continue
		}
		n++
	}
	k.n = n
}
