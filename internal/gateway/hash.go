package gateway

import (
	"hash"

	"github.com/ctlplne/datactl/internal/crypto"
)

// hashWriter digests released text in order, so evidence can be compared with
// what the application received.
type hashWriter struct{ h hash.Hash }

func newHashWriter() *hashWriter { return &hashWriter{h: crypto.NewDigest()} }

func (w *hashWriter) add(s string) { _, _ = w.h.Write([]byte(s)) }

func (w *hashWriter) digest() string { return crypto.FormatDigest(w.h.Sum(nil)) }
