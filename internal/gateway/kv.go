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
	mu      sync.Mutex
	dir     string
	key     crypto.Key
	max     int
	n       int
	skew    func() time.Time
	sync    func(*os.File) error // tests make the disk slow
	writers chan struct{}        // bound concurrent temporary files even on a stalled disk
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
	k := &kv{dir: dir, key: key, max: max, skew: now, sync: (*os.File).Sync, writers: make(chan struct{}, min(max, 128))}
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
	select {
	case k.writers <- struct{}{}:
		defer func() { <-k.writers }()
	default:
		return errKVFull
	}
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
	// Written and flushed beside the others, so that nobody waits for another
	// request's disk. Only the count and the name are changed under the lock.
	f, err := os.CreateTemp(k.dir, "*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // nothing is there once it has its name
	_, werr := f.Write(sealed)
	// The modification time carries the end of life. Persist it with the bytes
	// so a restart does not mistake the creation time for the expiry.
	if err := errors.Join(werr, os.Chtimes(tmp, until, until), k.sync(f), f.Close()); err != nil {
		return err
	}
	if err := k.publish(tmp, k.file(ns, id)); err != nil {
		return err
	}
	return syncDirectory(k.dir)
}

func (k *kv) publish(tmp, path string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, statErr := os.Stat(path)
	fresh := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !fresh {
		return statErr
	}
	if fresh && k.n >= k.max {
		k.sweepLocked()
		if k.n >= k.max {
			return errKVFull
		}
	}
	if err := os.Rename(tmp, path); err != nil {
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
		if err == nil && !now.Before(st.ModTime()) && os.Remove(path) == nil {
			continue
		}
		n++
	}
	k.n = n
}
