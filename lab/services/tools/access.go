package tools

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// AccessEntry is one line of the access log: which rows a tool call read or
// changed. It carries record keys only, never values.
type AccessEntry struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Tenant string    `json:"tenant"`
	Tool   string    `json:"tool"`
	Op     string    `json:"op"` // call, read, write
	Table  string    `json:"table,omitempty"`
	Keys   []string  `json:"keys"`
}

// accessLog appends JSON lines and keeps them for the control endpoint.
type accessLog struct {
	mu      sync.Mutex
	f       *os.File
	seq     int64
	tenant  string
	entries []AccessEntry
}

func openAccessLog(path, tenant string) (*accessLog, error) {
	a := &accessLog{tenant: tenant}
	if path == "" {
		return a, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	a.f = f
	return a, nil
}

func (a *accessLog) add(tool, op, table string, keys []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	if keys == nil {
		keys = []string{}
	}
	e := AccessEntry{Seq: a.seq, Time: time.Now().UTC(), Tenant: a.tenant, Tool: tool, Op: op, Table: table, Keys: keys}
	a.entries = append(a.entries, e)
	if a.f != nil {
		b, _ := json.Marshal(e)
		_, _ = a.f.Write(append(b, '\n'))
		_ = a.f.Sync()
	}
}

func (a *accessLog) since(seq int64) []AccessEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []AccessEntry
	for _, e := range a.entries {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out
}
