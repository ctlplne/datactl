package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// RecoveryKey opens backups. The server that writes backups holds only the
// public part, so whoever takes over the server cannot read its old backups.
// The scheme is a hybrid of X25519 and ML-KEM-768 (HPKE, RFC 9180): backups are
// kept for years, and a copy taken today must stay closed later.
type RecoveryKey struct {
	seed []byte
	key  hpke.PrivateKey
}

// RecipientKey is the public part of a recovery key.
type RecipientKey struct{ key hpke.PublicKey }

const (
	recoverySecret = "dctl_recovery_" //nolint:gosec // the prefix of a key, not a key
	recoveryPublic = "datactl-recovery:"
)

// NewRecoveryKey creates a recovery key.
func NewRecoveryKey() RecoveryKey {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	k, err := recoveryFromSeed(seed)
	if err != nil {
		panic("crypto: recovery key: " + err.Error())
	}
	return k
}

func recoveryFromSeed(seed []byte) (RecoveryKey, error) {
	k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return RecoveryKey{}, errors.New("crypto: not a recovery key")
	}
	return RecoveryKey{seed: slices.Clone(seed), key: k}, nil
}

// Text returns the secret in the form that people keep.
func (k RecoveryKey) Text() string {
	body := recoverySecret + base64.RawURLEncoding.EncodeToString(k.seed)
	return body + checksum(body)
}

// Valid reports whether the key is usable.
func (k RecoveryKey) Valid() bool { return k.key != nil }

// Recipient returns the public part.
func (k RecoveryKey) Recipient() RecipientKey { return RecipientKey{k.key.PublicKey()} }

// ParseRecoveryKey reads the text of a recovery key.
func ParseRecoveryKey(text string) (RecoveryKey, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, recoverySecret) || len(text) != len(recoverySecret)+43+6 {
		return RecoveryKey{}, fmt.Errorf("crypto: not a recovery key; it starts with %q", recoverySecret)
	}
	body, sum := text[:len(text)-6], text[len(text)-6:]
	if subtle.ConstantTimeCompare([]byte(checksum(body)), []byte(sum)) != 1 {
		return RecoveryKey{}, errors.New("crypto: the recovery key has a typing error")
	}
	seed, err := base64.RawURLEncoding.DecodeString(body[len(recoverySecret):])
	if err != nil {
		return RecoveryKey{}, errors.New("crypto: the recovery key has a typing error")
	}
	return recoveryFromSeed(seed)
}

// Text returns the public key in the form used in configuration.
func (r RecipientKey) Text() string {
	return recoveryPublic + base64.StdEncoding.EncodeToString(r.key.Bytes())
}

// Valid reports whether the key is usable.
func (r RecipientKey) Valid() bool { return r.key != nil }

// ID identifies the key pair.
func (r RecipientKey) ID() string { return hex.EncodeToString(r.rawID()) }

func (r RecipientKey) rawID() []byte {
	sum := sha256.Sum256(append([]byte("datactl recovery key id\x00"), r.key.Bytes()...))
	return sum[:8]
}

// ParseRecipientKey reads the public part of a recovery key.
func ParseRecipientKey(text string) (RecipientKey, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(text), recoveryPublic)
	if !ok {
		if strings.HasPrefix(strings.TrimSpace(text), recoverySecret) {
			return RecipientKey{}, fmt.Errorf("crypto: this is the secret recovery key; the server must only have the public one, which starts with %q", recoveryPublic)
		}
		return RecipientKey{}, fmt.Errorf("crypto: not a public recovery key; it starts with %q", recoveryPublic)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return RecipientKey{}, errors.New("crypto: the public recovery key cannot be read")
	}
	k, err := hpke.MLKEM768X25519().NewPublicKey(raw)
	if err != nil {
		return RecipientKey{}, errors.New("crypto: the public recovery key cannot be read")
	}
	return RecipientKey{k}, nil
}

// Sealed streams ---------------------------------------------------------------

// A sealed stream is the magic line, the length and bytes of a clear header,
// and the body in chunks. Every chunk is sealed with AES-256-GCM. Its nonce is
// the number of the chunk and a mark on the last one, so chunks cannot be
// reordered, dropped or cut off at the end. The key of the body is derived from
// a random file key and the digest of everything before the body, so a changed
// header opens nothing. The file key is sealed for each recipient.
const (
	streamMagic   = "datactl-sealed/1\n"
	streamChunk   = 64 << 10
	streamHeader  = 1 << 20
	streamInfo    = "datactl/backup-key/v1"
	streamPurpose = "datactl/backup-body/v1"
	fileKeySize   = 32
)

// sealKey seals a file key for a recipient.
func (r RecipientKey) sealKey(fileKey []byte) ([]byte, error) {
	return hpke.Seal(r.key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(streamInfo+"/"+r.ID()), fileKey)
}

func (k RecoveryKey) openKey(sealed []byte) ([]byte, error) {
	return hpke.Open(k.key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(streamInfo+"/"+k.Recipient().ID()), sealed)
}

// SealedFor is a file key as one recipient can open it.
type SealedFor struct {
	KeyID  string `json:"key_id"`
	Sealed []byte `json:"sealed"`
}

type sealedWriter struct {
	w     io.Writer
	aead  cipher.AEAD
	buf   []byte
	out   []byte
	n     uint64
	done  bool
	fault error
}

// NewSealedWriter starts a sealed stream. header builds the clear header from
// the sealed file keys. Close writes the end; without it the stream does not
// open.
func NewSealedWriter(w io.Writer, recipients []RecipientKey, header func(keys []SealedFor) ([]byte, error)) (io.WriteCloser, error) {
	if len(recipients) == 0 {
		return nil, errors.New("crypto: a sealed stream needs a recipient")
	}
	fileKey := make([]byte, fileKeySize)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	var keys []SealedFor
	for _, r := range recipients {
		sealed, err := r.sealKey(fileKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, SealedFor{r.ID(), sealed})
	}
	head, err := header(keys)
	if err != nil {
		return nil, err
	}
	if len(head) > streamHeader {
		return nil, errors.New("crypto: the header of the stream is too long")
	}
	prefix := binary.BigEndian.AppendUint32([]byte(streamMagic), uint32(len(head))) //nolint:gosec // bounded above
	prefix = append(prefix, head...)
	aead, err := streamAEAD(fileKey, prefix)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(prefix); err != nil {
		return nil, err
	}
	return &sealedWriter{w: w, aead: aead, buf: make([]byte, 0, streamChunk)}, nil
}

func streamAEAD(fileKey, prefix []byte) (cipher.AEAD, error) {
	sum := sha256.Sum256(prefix)
	key, err := hkdf.Key(sha256.New, fileKey, sum[:], streamPurpose, KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func streamNonce(n uint64, last bool) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[3:11], n)
	if last {
		nonce[11] = 1
	}
	return nonce
}

func (s *sealedWriter) Write(p []byte) (int, error) {
	if s.done {
		return 0, errors.New("crypto: the sealed stream is closed")
	}
	total := len(p)
	for len(p) > 0 && s.fault == nil {
		// A full buffer is written only when more follows, because the last
		// chunk is marked.
		if len(s.buf) == streamChunk {
			s.flush(false)
		}
		n := min(len(p), streamChunk-len(s.buf))
		s.buf = append(s.buf, p[:n]...)
		p = p[n:]
	}
	return total - len(p), s.fault
}

func (s *sealedWriter) flush(last bool) {
	if s.fault != nil {
		return
	}
	s.out = s.aead.Seal(s.out[:0], streamNonce(s.n, last), s.buf, nil)
	s.n++
	s.buf = s.buf[:0]
	_, s.fault = s.w.Write(s.out)
}

func (s *sealedWriter) Close() error {
	if s.done {
		return s.fault
	}
	s.done = true
	s.flush(true)
	return s.fault
}

// ErrNotForThisKey means that the stream was sealed for other recovery keys.
var ErrNotForThisKey = errors.New("crypto: the file was not sealed for this recovery key")

// ErrDamaged means that a sealed stream was changed, cut off or mixed up.
var ErrDamaged = errors.New("crypto: the file is damaged or was changed")

// ReadSealedHeader reads the clear header of a sealed stream. Nothing in it can
// be trusted until the body has been opened.
func ReadSealedHeader(r io.Reader) (header, prefix []byte, err error) {
	prefix = make([]byte, len(streamMagic)+4)
	if _, err := io.ReadFull(r, prefix); err != nil || string(prefix[:len(streamMagic)]) != streamMagic {
		return nil, nil, errors.New("crypto: not a sealed datactl file")
	}
	n := binary.BigEndian.Uint32(prefix[len(streamMagic):])
	if n > streamHeader {
		return nil, nil, ErrDamaged
	}
	header = make([]byte, n)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, nil, ErrDamaged
	}
	return header, append(prefix, header...), nil
}

type sealedReader struct {
	r     io.Reader
	aead  cipher.AEAD
	in    []byte
	have  int // bytes of in that were read ahead
	plain []byte
	n     uint64
	last  bool
	fault error
}

// OpenSealed opens the body of a stream after ReadSealedHeader. The reader
// returns io.EOF only when the marked end was reached.
func OpenSealed(r io.Reader, prefix []byte, keys []SealedFor, key RecoveryKey) (io.Reader, error) {
	id := key.Recipient().ID()
	for _, k := range keys {
		if k.KeyID != id {
			continue
		}
		fileKey, err := key.openKey(k.Sealed)
		if err != nil || len(fileKey) != fileKeySize {
			return nil, ErrDamaged
		}
		aead, err := streamAEAD(fileKey, prefix)
		if err != nil {
			return nil, err
		}
		return &sealedReader{r: r, aead: aead, in: make([]byte, streamChunk+aead.Overhead()+1)}, nil
	}
	return nil, ErrNotForThisKey
}

func (s *sealedReader) Read(p []byte) (int, error) {
	for len(s.plain) == 0 {
		if s.fault != nil {
			return 0, s.fault
		}
		if s.last {
			s.fault = io.EOF
			return 0, io.EOF
		}
		s.next()
	}
	n := copy(p, s.plain)
	s.plain = s.plain[n:]
	return n, nil
}

// next opens one chunk. It reads one byte more than a chunk has, which tells
// whether the chunk is the last one.
func (s *sealedReader) next() {
	full := streamChunk + s.aead.Overhead()
	n, err := io.ReadFull(s.r, s.in[s.have:])
	n += s.have
	switch {
	case err == nil:
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		s.last = true
	default:
		s.fault = fmt.Errorf("read sealed file: %w", err)
		return
	}
	size := min(n, full)
	if n > full {
		s.last = false
	}
	carry := s.in[size:n]
	plain, err := s.aead.Open(nil, streamNonce(s.n, s.last), s.in[:size], nil)
	if err != nil {
		s.fault = ErrDamaged
		return
	}
	s.n++
	s.plain = plain
	s.have = copy(s.in, carry)
}
