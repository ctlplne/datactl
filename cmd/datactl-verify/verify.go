package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Limits of section 4 of the format document.
const (
	maxEntries      = 1024
	maxEntryBytes   = 1 << 30
	maxTotalBytes   = 4 << 30
	maxManifest     = 16 << 20
	maxLine         = 4 << 20
	maxRatio        = 100
	ratioFloor      = 1 << 20
	zeroHash        = "0000000000000000000000000000000000000000000000000000000000000000"
	schemaEvidence  = "datactl.evidence/v1"
	schemaEvent     = "datactl.audit/v1"
	schemaWithheld  = "datactl.audit-withheld/v1"
	schemaCheckRec  = "datactl.checkpoint-record/v1"
	schemaCheckStmt = "datactl.checkpoint/v1"
	schemaKeys      = "datactl.keys/v1"
	schemaSig       = "datactl.signature/v1"
	schemaChange    = "datactl.change/v1"
	schemaDecision  = "datactl.decision/v1"
	schemaPolicy    = "datactl.policy/v1"
	schemaPeople    = "datactl.people/v1"
	schemaCase      = "datactl.case/v1"
	schemaApproval  = "datactl.access-approval/v1"
	schemaOwnership = "datactl.ownership/v1"
)

var (
	nameRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?$`)
	hex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRe  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

const (
	sevError     = "error"     // the bundle is not what it claims
	sevUnchecked = "unchecked" // something could not be checked with what the reader has
	sevNote      = "note"      // worth knowing, not a failure
)

type finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	File     string `json:"file,omitempty"`
	Detail   string `json:"detail"`
}

type declaredGap struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type report struct {
	File     string         `json:"file"`
	Verdict  string         `json:"verdict"`
	Exit     int            `json:"exit_code"`
	Summary  string         `json:"summary"`
	Signer   string         `json:"signer"`
	Bundle   map[string]any `json:"bundle,omitempty"`
	Contents map[string]int `json:"contents,omitempty"`
	Findings []finding      `json:"findings"`
	Gaps     []declaredGap  `json:"declared_gaps"`
	NotProof []string       `json:"does_not_prove"`

	isExport bool
}

type manifestFile struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Size    int64  `json:"size"`
	Records int64  `json:"records"`
	Schema  string `json:"schema"`
}

type manifest struct {
	Schema      string `json:"schema"`
	ExportID    string `json:"export_id"`
	Instance    string `json:"instance"`
	Tenant      string `json:"tenant"`
	CreatedAt   string `json:"created_at"`
	RequestedBy string `json:"requested_by"`
	Product     struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"product"`
	Scope      map[string]any `json:"scope"`
	Restricted bool           `json:"restricted"`
	People     struct {
		NamesIncluded bool `json:"names_included"`
	} `json:"people"`
	SigningKey string `json:"signing_key"`
	Audit      struct {
		Events    int64  `json:"events"`
		FirstSeq  int64  `json:"first_seq"`
		LastSeq   int64  `json:"last_seq"`
		FirstPrev string `json:"first_prev"`
	} `json:"audit"`
	Files []manifestFile   `json:"files"`
	Gaps  []map[string]any `json:"gaps"`
}

// external is a checkpoint kept outside datactl.
type external struct {
	name      string
	statement []byte
	signature []byte
}

type verifier struct {
	rep      *report
	keys     []publicKey
	ext      []external
	zr       *zip.ReadCloser
	entries  map[string]*zip.File
	man      manifest
	keyRecs  map[string]*keyRecord
	sigOK    bool // the manifest signature verified with a key the reader supplied
	wanted   map[int64]bool
	hashAt   map[int64]string
	withheld map[string]int64
	stubs    int64
	// facts for the gap checks
	cpSeqs     []int64
	summarised int64
	unobserved []string
	policies   map[string]policyFile
	noted      map[string]bool
	subjects   map[string]*subject // by the type of an audit target
	restores   []restored
	export     bool             // a complete export, not an evidence bundle
	targets    map[string]int64 // what the audit records of an export are about, with the last record
}

// restored is a record that says that the installation came back from a backup.
// The trail before it ends where the backup ended. What was recorded after
// that was lost with the old installation, and its numbers were used again.
type restored struct {
	seq          int64
	at, snapshot string
	when         time.Time
}

type policyFile struct {
	Digest string
}

func (v *verifier) add(sev, code, file, format string, args ...any) {
	v.rep.Findings = append(v.rep.Findings, finding{Severity: sev, Code: code, File: file, Detail: fmt.Sprintf(format, args...)})
}

func (v *verifier) fail(code, file, format string, args ...any) {
	v.add(sevError, code, file, format, args...)
}

// verify checks one bundle and returns the report.
func verify(path string, keys []publicKey, ext []external) *report {
	v := &verifier{rep: &report{File: path, Findings: []finding{}, Gaps: []declaredGap{}}, keys: keys, ext: ext,
		keyRecs: map[string]*keyRecord{}, wanted: map[int64]bool{}, hashAt: map[int64]string{}, withheld: map[string]int64{}, policies: map[string]policyFile{}, noted: map[string]bool{}, subjects: newSubjects(), targets: map[string]int64{}}
	v.rep.NotProof = notProven
	v.run(path)
	v.conclude()
	return v.rep
}

func (v *verifier) run(path string) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		v.add(sevUnchecked, "archive.unreadable", "", "The file cannot be read as a ZIP archive: %v.", cleanErr(err))
		return
	}
	defer func() { _ = zr.Close() }()
	v.zr = zr
	if !v.archive() {
		return
	}
	if !v.readManifest() || !v.withinLimits() {
		return
	}
	v.checkFiles()
	v.checkSignature()
	v.checkKeys()
	if v.export {
		v.checkCheckpointsFile()
		v.checkChain()
		v.checkCheckpoints()
		v.checkExternal()
		v.checkTables()
		v.checkGaps()
		return
	}
	v.loadPolicies()
	v.checkCheckpointsFile()
	v.checkChangesFile()
	v.checkCases()
	v.checkApprovals()
	v.checkOwnership()
	v.checkChain()
	v.checkCheckpoints()
	v.checkExternal()
	v.checkDecisions()
	v.checkPeople()
	v.checkGaps()
}

// cleanErr keeps system paths out of messages.
func cleanErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && strings.Contains(s[:i], "/") {
		return s[i+2:]
	}
	return s
}

// archive checks names and sizes before anything is read. It returns false when
// the archive cannot be processed at all.
func (v *verifier) archive() bool {
	v.entries = map[string]*zip.File{}
	if len(v.zr.File) > maxExportEntries {
		v.fail("archive.too_many_entries", "", "The archive has %d entries; the limit is %d.", len(v.zr.File), maxExportEntries)
		return false
	}
	seen := map[string]bool{}
	ok := true
	for _, f := range v.zr.File {
		name := f.Name
		switch {
		case strings.HasSuffix(name, "/"):
			v.fail("archive.name_invalid", name, "A directory entry is not allowed.")
			ok = false
			continue
		case !nameRule.MatchString(name) || strings.Contains(name, ".."):
			v.fail("archive.name_invalid", printable(name), "The name is not allowed (absolute, parent directory, unusual characters or too deep).")
			ok = false
			continue
		}
		low := strings.ToLower(name)
		if seen[low] {
			v.fail("archive.name_duplicate", name, "Two entries have this name (compared without regard to case). The archive says two different things about one file.")
			ok = false
			continue
		}
		seen[low] = true
		if f.Flags&1 != 0 {
			v.fail("archive.encrypted", name, "The entry is encrypted.")
			ok = false
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			v.fail("archive.method", name, "The entry uses a compression method that is not allowed.")
			ok = false
		}
		if f.UncompressedSize64 > maxEntryBytes {
			v.fail("archive.too_large", name, "The entry would expand to %d bytes; the limit is %d.", f.UncompressedSize64, uint64(maxEntryBytes))
			ok = false
		}
		if f.UncompressedSize64 > ratioFloor && f.UncompressedSize64 > maxRatio*max(f.CompressedSize64, 1) {
			v.fail("archive.ratio", name, "The entry expands %d bytes to %d bytes, more than %d times. This is the shape of a compression bomb and it was not expanded.",
				f.CompressedSize64, f.UncompressedSize64, maxRatio)
			ok = false
		}
		v.entries[name] = f
	}
	return ok
}

// withinLimits checks the number and the total size of the entries against the
// limits of the format, before the content is read.
func (v *verifier) withinLimits() bool {
	entries, bytes := maxEntries, uint64(maxTotalBytes)
	if v.export {
		entries, bytes = maxExportEntries, uint64(maxExportBytes)
	}
	if len(v.zr.File) > entries {
		v.fail("archive.too_many_entries", "", "The archive has %d entries; the limit is %d.", len(v.zr.File), entries)
		return false
	}
	var total uint64
	for _, f := range v.zr.File {
		total += f.UncompressedSize64
	}
	if total > bytes {
		v.fail("archive.too_large", "", "The archive would expand to %d bytes in total; the limit is %d.", total, bytes)
		return false
	}
	return true
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\x%02x", r)
		} else {
			b.WriteRune(r)
		}
	}
	if b.Len() > 120 {
		return b.String()[:120] + "..."
	}
	return b.String()
}

// open returns a reader that stops one byte after the declared size.
func (v *verifier) open(name string) (io.Reader, func(), bool) {
	f := v.entries[name]
	if f == nil {
		return nil, nil, false
	}
	rc, err := f.Open()
	if err != nil {
		v.fail("archive.damaged", name, "The entry cannot be opened: %v.", cleanErr(err))
		return nil, nil, false
	}
	return io.LimitReader(rc, int64(f.UncompressedSize64)+1), func() { _ = rc.Close() }, true
}

// readSmall reads a whole entry that must be small.
func (v *verifier) readSmall(name string, limit int64) ([]byte, bool) {
	r, closeFn, ok := v.open(name)
	if !ok {
		return nil, false
	}
	defer closeFn()
	if v.entries[name].UncompressedSize64 > uint64(limit) {
		v.fail("archive.too_large", name, "The file is larger than the %d bytes allowed for it.", limit)
		return nil, false
	}
	b, err := io.ReadAll(r)
	if err != nil {
		v.fail("archive.damaged", name, "The entry is damaged: %v.", cleanErr(err))
		return nil, false
	}
	if uint64(len(b)) != v.entries[name].UncompressedSize64 {
		v.fail("archive.size_mismatch", name, "The entry holds more data than its header says.")
		return nil, false
	}
	return b, true
}

func (v *verifier) readManifest() bool {
	if v.entries["manifest.json"] == nil {
		v.fail("manifest.missing", "manifest.json", "The archive has no manifest.json.")
		return false
	}
	raw, ok := v.readSmall("manifest.json", maxManifest)
	if !ok {
		return false
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		v.fail("manifest.unreadable", "manifest.json", "The manifest is not valid JSON.")
		return false
	}
	v.export = probe.Schema == schemaExport
	v.rep.isExport = v.export
	if probe.Schema != schemaEvidence && !v.export {
		v.add(sevUnchecked, "manifest.schema", "manifest.json", "The bundle uses the format %q; this program checks %s and %s.", printable(probe.Schema), schemaEvidence, schemaExport)
		return false
	}
	if canon, err := canonicalize(raw); err != nil {
		v.fail("manifest.unreadable", "manifest.json", "The manifest is not valid canonical JSON: %v.", err)
		return false
	} else if !bytes.Equal(canon, raw) {
		v.fail("manifest.not_canonical", "manifest.json", "The manifest is not written in canonical form.")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&v.man); err != nil {
		v.fail("manifest.invalid", "manifest.json", "The manifest has members of the wrong type.")
		return false
	}
	m := &v.man
	if m.Tenant == "" || m.ExportID == "" || m.SigningKey == "" || m.Product.Name == "" {
		v.fail("manifest.invalid", "manifest.json", "The manifest lacks tenant, export, product or signing key.")
		return false
	}
	if _, err := time.Parse(time.RFC3339Nano, m.CreatedAt); err != nil {
		v.fail("manifest.invalid", "manifest.json", "created_at is not an RFC 3339 time.")
		return false
	}
	v.rep.Bundle = map[string]any{"export": m.ExportID, "tenant": m.Tenant, "instance": m.Instance, "created_at": m.CreatedAt, "requested_by": m.RequestedBy,
		"product": m.Product.Name + " " + m.Product.Version, "names_included": m.People.NamesIncluded, "restricted": m.Restricted, "scope": m.Scope}
	for _, g := range m.Gaps {
		code, _ := g["code"].(string)
		detail, _ := g["detail"].(string)
		v.rep.Gaps = append(v.rep.Gaps, declaredGap{Code: code, Detail: detail})
	}
	return true
}

var requiredFiles = []string{"README.txt", "keys.json", "audit.jsonl", "checkpoints.jsonl", "changes.jsonl", "decisions.jsonl"}

// checkFiles compares the archive with the list in the manifest.
func (v *verifier) checkFiles() {
	listed := map[string]bool{}
	v.rep.Contents = map[string]int{}
	for _, mf := range v.man.Files {
		if listed[mf.Name] {
			v.fail("manifest.invalid", "manifest.json", "The file %s is listed twice.", printable(mf.Name))
			continue
		}
		listed[mf.Name] = true
		if mf.Name == "manifest.json" || mf.Name == "manifest.sig" {
			v.fail("manifest.invalid", "manifest.json", "The manifest lists %s, which it cannot cover.", mf.Name)
		}
		if !digestRe.MatchString(mf.Digest) {
			v.fail("manifest.invalid", "manifest.json", "The digest of %s is not a sha256 digest.", printable(mf.Name))
		}
		if mf.Name != "README.txt" {
			v.rep.Contents[mf.Name] = int(mf.Records)
		}
		f := v.entries[mf.Name]
		if f == nil {
			v.fail("archive.missing_file", mf.Name, "The manifest lists this file but the archive does not contain it.")
			continue
		}
		digest, size, lines, endsNL, err := v.measure(mf.Name)
		if err != nil {
			v.fail("archive.damaged", mf.Name, "The entry is damaged: %v.", cleanErr(err))
			continue
		}
		if uint64(size) != f.UncompressedSize64 {
			v.fail("archive.size_mismatch", mf.Name, "The entry holds %d bytes but its header says %d.", size, f.UncompressedSize64)
		}
		if size != mf.Size {
			v.fail("file.size", mf.Name, "The file has %d bytes; the manifest says %d.", size, mf.Size)
		}
		if digest != mf.Digest {
			v.fail("file.digest", mf.Name, "The content does not match the digest in the manifest. The file was changed after the manifest was signed, or damaged.")
		}
		switch {
		case strings.HasSuffix(mf.Name, ".jsonl"):
			if size > 0 && !endsNL {
				v.fail("file.format", mf.Name, "The last line does not end with a line break.")
			}
			if lines != mf.Records {
				v.fail("file.records", mf.Name, "The file has %d lines; the manifest says %d.", lines, mf.Records)
			}
		case strings.HasPrefix(mf.Name, "policies/") && mf.Records != 1:
			v.fail("file.records", mf.Name, "A policy file counts as one record.")
		}
	}
	names := make([]string, 0, len(v.entries))
	for n := range v.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if n != "manifest.json" && n != "manifest.sig" && !listed[n] {
			v.fail("archive.unexpected_file", n, "The archive contains a file that the manifest does not list.")
		}
	}
	required := requiredFiles
	if v.export {
		required = exportFiles
	}
	for _, n := range required {
		if !listed[n] {
			v.fail("manifest.invalid", "manifest.json", "The manifest does not list the required file %s.", n)
		}
	}
}

// measure reads an entry once and returns digest, size and number of lines.
func (v *verifier) measure(name string) (digest string, size, lines int64, endsNL bool, err error) {
	r, closeFn, ok := v.open(name)
	if !ok {
		return "", 0, 0, false, fmt.Errorf("cannot open")
	}
	defer closeFn()
	h := sha256.New()
	buf := make([]byte, 64<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			size += int64(n)
			lines += int64(bytes.Count(buf[:n], []byte{'\n'}))
			endsNL = bytes.HasSuffix(buf[:n], []byte{'\n'})
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", 0, 0, false, rerr
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), size, lines, endsNL, nil
}

// eachLine passes the lines of a JSON Lines file to fn until it returns false.
func (v *verifier) eachLine(name string, fn func(n int64, line []byte) bool) {
	r, closeFn, ok := v.open(name)
	if !ok {
		return
	}
	defer closeFn()
	limit := maxLine
	if v.export {
		limit = maxRow
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var n int64
	var acc []byte
	for {
		part, err := br.ReadSlice('\n')
		acc = append(acc, part...)
		if len(acc) > limit+1 {
			v.fail("file.format", name, "Line %d is longer than %d bytes.", n+1, limit)
			return
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if err != io.EOF {
				v.fail("archive.damaged", name, "The entry is damaged: %v.", cleanErr(err))
			}
			if len(acc) > 0 {
				v.fail("file.format", name, "The last line does not end with a line break.")
			}
			return
		}
		n++
		line := acc[:len(acc)-1]
		acc = acc[:0]
		if len(line) == 0 || bytes.IndexByte(line, '\r') >= 0 {
			v.fail("file.format", name, "Line %d is empty or contains a carriage return.", n)
			continue
		}
		if !fn(n, line) {
			return
		}
	}
}

// checkSignature verifies manifest.sig with the keys the reader supplied.
func (v *verifier) checkSignature() {
	raw, ok := v.readSmall("manifest.sig", 64<<10)
	if !ok {
		if v.entries["manifest.sig"] == nil {
			v.fail("signature.missing", "manifest.sig", "The archive has no manifest.sig, so nothing vouches for the manifest.")
		}
		return
	}
	var sig struct {
		Algorithm string `json:"algorithm"`
		KeyID     string `json:"key_id"`
		Purpose   string `json:"purpose"`
		Schema    string `json:"schema"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &sig); err != nil || sig.Schema != schemaSig || sig.Algorithm != "ed25519" || sig.Purpose != purposeManifest || !keyIDRe.MatchString(sig.KeyID) {
		v.fail("signature.malformed", "manifest.sig", "manifest.sig is not a datactl signature record.")
		return
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(sig.Signature)
	if err != nil {
		v.fail("signature.malformed", "manifest.sig", "The signature is not valid base64.")
		return
	}
	if sig.KeyID != v.man.SigningKey {
		v.fail("signature.malformed", "manifest.sig", "The manifest and manifest.sig name different keys.")
	}
	if len(v.keys) == 0 {
		v.rep.Signer = fmt.Sprintf("unknown: the bundle is signed by key %s and you supplied no key", sig.KeyID)
		v.add(sevUnchecked, "signature.no_key", "manifest.sig", "No key was supplied, so the signature cannot be checked. Give the public key you received separately with --key. A key found inside the bundle is never trusted on its own.")
		return
	}
	var have []string
	var found *publicKey
	for i := range v.keys {
		have = append(have, v.keys[i].id())
		if v.keys[i].purpose == purposeManifest && v.keys[i].id() == sig.KeyID {
			found = &v.keys[i]
		}
	}
	if found == nil {
		v.rep.Signer = fmt.Sprintf("unknown: the bundle is signed by key %s, which is not one of the keys you supplied", sig.KeyID)
		v.fail("signature.unknown_signer", "manifest.sig", "The bundle is signed by key %s. You supplied key(s) %s of the right purpose or not. Nobody you trust vouches for this bundle. Check that you have the right key; a key inside the bundle cannot replace it.", sig.KeyID, strings.Join(have, ", "))
		return
	}
	manifestBytes, ok := v.readSmall("manifest.json", maxManifest)
	if !ok {
		return
	}
	if !found.verify(manifestBytes, sigBytes) {
		v.rep.Signer = fmt.Sprintf("key %s, but the signature does not verify", sig.KeyID)
		v.fail("signature.bad", "manifest.sig", "The signature does not match the manifest. The manifest was changed after it was signed.")
		return
	}
	v.sigOK = true
	v.rep.Signer = fmt.Sprintf("key %s (%s), supplied by you", sig.KeyID, purposeManifest)
}

// checkKeys parses keys.json and checks the signing key against it.
func (v *verifier) checkKeys() {
	if v.entries["keys.json"] == nil {
		return
	}
	raw, ok := v.readSmall("keys.json", maxManifest)
	if !ok {
		return
	}
	canon, err := canonicalize(raw)
	if err != nil || !bytes.Equal(canon, raw) {
		v.fail("keys.invalid", "keys.json", "keys.json is not canonical JSON.")
		return
	}
	var doc struct {
		Schema string       `json:"schema"`
		Keys   []*keyRecord `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Schema != schemaKeys {
		v.fail("keys.invalid", "keys.json", "keys.json is not a key history.")
		return
	}
	for _, r := range doc.Keys {
		k, err := parseKey(r.PublicKey)
		if err != nil || k.purpose != r.Purpose || k.id() != r.ID || (r.Purpose != purposeManifest && r.Purpose != purposeCheckpoint) {
			v.fail("keys.invalid", "keys.json", "The key %s does not agree with its public key text or has a purpose that is not allowed.", printable(r.ID))
			continue
		}
		r.key = k
		if r.created, err = time.Parse(time.RFC3339Nano, r.CreatedAt); err != nil {
			v.fail("keys.invalid", "keys.json", "The key %s has no valid created_at.", r.ID)
			continue
		}
		for _, p := range []struct {
			text string
			to   **time.Time
		}{{r.RetiredAt, &r.retired}, {r.RevokedAt, &r.revoked}} {
			if p.text == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, p.text)
			if err != nil {
				v.fail("keys.invalid", "keys.json", "The key %s has an invalid time.", r.ID)
				continue
			}
			*p.to = &t
		}
		v.keyRecs[r.ID] = r
	}
	if v.rep.Contents != nil {
		v.rep.Contents["keys.json"] = len(doc.Keys)
	}
	if !v.sigOK {
		return
	}
	created, _ := time.Parse(time.RFC3339Nano, v.man.CreatedAt)
	rec := v.keyRecs[v.man.SigningKey]
	switch {
	case rec == nil || rec.Purpose != purposeManifest:
		v.fail("signature.key_unlisted", "keys.json", "The signing key is not in the key history of the bundle, so its validity cannot be checked.")
	default:
		if ok, why := rec.usableAt(created); !ok {
			v.fail("signature.key_validity", "keys.json", "The manifest was signed at %s but %s.", v.man.CreatedAt, why)
		}
	}
}

// checkpoint is the decoded statement of a checkpoint.
type checkpoint struct {
	At       string `json:"at"`
	Hash     string `json:"hash"`
	Instance string `json:"instance"`
	KeyID    string `json:"key_id"`
	Schema   string `json:"schema"`
	Seq      int64  `json:"seq"`
	Tenant   string `json:"tenant"`
}

type checkpointRecord struct {
	Schema    string `json:"schema"`
	Seq       int64  `json:"seq"`
	Signature string `json:"signature"`
	Statement string `json:"statement"`
}

// checkCheckpointsFile finds the sequence numbers that the chain pass must remember.
func (v *verifier) checkCheckpointsFile() {
	for _, e := range v.ext {
		var c checkpoint
		if json.Unmarshal(e.statement, &c) == nil && c.Seq > 0 {
			v.wanted[c.Seq] = true
		}
	}
	v.eachLine("checkpoints.jsonl", func(_ int64, line []byte) bool {
		var r checkpointRecord
		if json.Unmarshal(line, &r) == nil && r.Seq > 0 {
			v.wanted[r.Seq] = true
		}
		return true
	})
}

// checkChain walks audit.jsonl.
func (v *verifier) checkChain() {
	a := v.man.Audit
	if v.entries["audit.jsonl"] == nil {
		return
	}
	if a.Events == 0 {
		if a.FirstSeq != 0 || a.LastSeq != 0 || a.FirstPrev != "" {
			v.fail("chain.bounds", "audit.jsonl", "The manifest describes an empty chain with numbers.")
		}
		v.eachLine("audit.jsonl", func(int64, []byte) bool { return false })
		return
	}
	if a.FirstSeq < 1 || a.LastSeq != a.FirstSeq+a.Events-1 || !hex64.MatchString(a.FirstPrev) || (a.FirstSeq == 1 && a.FirstPrev != zeroHash) {
		v.fail("chain.bounds", "audit.jsonl", "The chain described in the manifest is not consistent (first %d, last %d, %d events, first_prev %s).", a.FirstSeq, a.LastSeq, a.Events, printable(a.FirstPrev))
	}
	prev := a.FirstPrev
	next := a.FirstSeq
	var count, broken int64
	report := func(code, format string, args ...any) {
		broken++
		if broken <= 20 {
			v.fail(code, "audit.jsonl", format, args...)
		}
	}
	v.eachLine("audit.jsonl", func(n int64, line []byte) bool {
		count++
		canon, err := canonicalize(line)
		if err != nil || !bytes.Equal(canon, line) {
			report("chain.not_canonical", "Line %d is not canonical JSON; its hash cannot be trusted.", n)
		}
		var probe struct {
			Schema string `json:"schema"`
			Seq    int64  `json:"seq"`
			Prev   string `json:"prev"`
			Tenant string `json:"tenant"`
			Hash   string `json:"hash"`
			Reason string `json:"reason"`
			At     string `json:"at"`
			Action string `json:"action"`
			Target struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"target"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			report("chain.not_canonical", "Line %d is not a JSON object.", n)
			next++
			return true
		}
		if probe.Seq != next {
			report("chain.seq", "Line %d has sequence number %d but %d was expected: records are missing, repeated or out of order.", n, probe.Seq, next)
		}
		var hash string
		switch probe.Schema {
		case schemaEvent:
			if probe.Tenant != v.man.Tenant {
				report("chain.tenant", "Line %d belongs to tenant %s, not %s.", n, printable(probe.Tenant), v.man.Tenant)
			}
			sum := sha256.Sum256(line)
			hash = hex.EncodeToString(sum[:])
			if v.export {
				v.targets[probe.Target.Type+" "+probe.Target.ID] = probe.Seq
			} else {
				v.checkEvent(n, probe.Target.Type, probe.Target.ID, probe.At)
			}
			if probe.Action == "installation.restore" && probe.Target.Type == "installation" {
				v.noteRestore(n, line, probe.Seq, probe.At)
			}
		case schemaWithheld:
			if !hex64.MatchString(probe.Hash) {
				report("chain.stub", "Line %d is a withheld record without a valid hash.", n)
			}
			if probe.Reason != "scope" && probe.Reason != "unrelated" && probe.Reason != "personal" {
				report("chain.stub", "Line %d is withheld for an unknown reason.", n)
			}
			hash = probe.Hash
			v.withheld[probe.Reason]++
			v.stubs++
		default:
			report("chain.schema", "Line %d has the schema %q, which is not an audit record.", n, printable(probe.Schema))
		}
		if probe.Prev != prev {
			if n == 1 {
				report("chain.first_prev", "The first record names a different predecessor than the manifest does.")
			} else {
				report("chain.link", "Line %d (sequence %d) does not follow the line before it: its predecessor hash differs. A record before it was changed, removed, added or reordered.", n, probe.Seq)
			}
		}
		if v.wanted[probe.Seq] {
			v.hashAt[probe.Seq] = hash
		}
		prev = hash
		next++
		return true
	})
	if count != a.Events {
		v.fail("chain.bounds", "audit.jsonl", "The file has %d records; the manifest says %d.", count, a.Events)
	}
	if broken > 20 {
		v.fail("chain.link", "audit.jsonl", "%d more problems in the chain are not listed.", broken-20)
	}
}

// noteRestore reads a record of a restore. It must follow the last record of
// the backup directly, or something between them is missing.
func (v *verifier) noteRestore(n int64, line []byte, seq int64, at string) {
	var ev struct {
		Detail struct {
			LastSeq    int64  `json:"last_seq"`
			SnapshotAt string `json:"snapshot_at"`
		} `json:"detail"`
	}
	jsonErr := json.Unmarshal(line, &ev)
	when, err := time.Parse(time.RFC3339Nano, at)
	_, snapErr := time.Parse(time.RFC3339Nano, ev.Detail.SnapshotAt)
	if jsonErr != nil || err != nil || snapErr != nil || ev.Detail.LastSeq != seq-1 {
		v.fail("chain.restore", "audit.jsonl", "Line %d (sequence %d) records a restore from a backup that does not end at the record before it.", n, seq)
		return
	}
	v.restores = append(v.restores, restored{seq: seq, at: at, snapshot: ev.Detail.SnapshotAt, when: when})
}

// lostIn finds the restore that a checkpoint does not survive: it was signed
// before the restore, for a number that the trail reached again only after it.
func (v *verifier) lostIn(c *checkpoint) *restored {
	at, err := time.Parse(time.RFC3339Nano, c.At)
	if err != nil {
		return nil
	}
	for i := range v.restores {
		if r := &v.restores[i]; c.Seq >= r.seq && at.Before(r.when) {
			return r
		}
	}
	return nil
}

// statementKey finds the key that checks a checkpoint and says how far it is trusted.
func (v *verifier) statementKey(keyID string) (rec *keyRecord, k *publicKey, trusted bool) {
	rec = v.keyRecs[keyID]
	for i := range v.keys {
		if v.keys[i].purpose == purposeCheckpoint && v.keys[i].id() == keyID {
			return rec, &v.keys[i], true
		}
	}
	if rec != nil && rec.Purpose == purposeCheckpoint {
		return rec, &rec.key, v.sigOK
	}
	return rec, nil, false
}

// checkStatement verifies one signed statement and returns it.
func (v *verifier) checkStatement(where, file string, statement, sig []byte) (*checkpoint, bool) {
	canon, err := canonicalize(statement)
	var c checkpoint
	if err != nil || !bytes.Equal(canon, statement) || json.Unmarshal(statement, &c) != nil || c.Schema != schemaCheckStmt || c.Seq < 1 || !hex64.MatchString(c.Hash) || !keyIDRe.MatchString(c.KeyID) {
		v.fail("checkpoint.invalid", file, "%s is not a canonical checkpoint statement.", where)
		return nil, false
	}
	if c.Tenant != v.man.Tenant {
		v.fail("checkpoint.tenant", file, "%s belongs to tenant %s, not %s.", where, printable(c.Tenant), v.man.Tenant)
		return &c, false
	}
	rec, k, trusted := v.statementKey(c.KeyID)
	if k == nil {
		v.fail("checkpoint.key_unknown", file, "%s is signed by key %s, which is neither supplied by you nor in the key history.", where, c.KeyID)
		return &c, false
	}
	if !k.verify(statement, sig) {
		v.fail("checkpoint.signature", file, "%s: the signature does not match the statement.", where)
		return &c, false
	}
	at, err := time.Parse(time.RFC3339Nano, c.At)
	switch {
	case err != nil:
		v.fail("checkpoint.invalid", file, "%s has no valid time.", where)
		return &c, false
	case rec == nil:
		if v.sigOK {
			v.fail("checkpoint.key_unlisted", file, "%s: key %s is not in the key history of the bundle, so its validity cannot be checked.", where, c.KeyID)
			return &c, false
		}
	default:
		if ok, why := rec.usableAt(at); !ok {
			v.fail("checkpoint.key_validity", file, "%s was signed at %s but %s.", where, c.At, why)
			return &c, false
		}
	}
	if !trusted && !v.noted["key"+c.KeyID] {
		v.noted["key"+c.KeyID] = true
		v.add(sevUnchecked, "checkpoint.untrusted_key", file, "%s verifies with key %s from the bundle, but nothing you trust vouches for that key.", where, c.KeyID)
	}
	return &c, true
}

func (v *verifier) checkCheckpoints() {
	if v.entries["checkpoints.jsonl"] == nil {
		return
	}
	a := v.man.Audit
	var last int64
	v.eachLine("checkpoints.jsonl", func(n int64, line []byte) bool {
		canon, err := canonicalize(line)
		var r checkpointRecord
		if err != nil || !bytes.Equal(canon, line) || json.Unmarshal(line, &r) != nil || r.Schema != schemaCheckRec {
			v.fail("checkpoint.invalid", "checkpoints.jsonl", "Line %d is not a checkpoint record in canonical form.", n)
			return true
		}
		where := fmt.Sprintf("Checkpoint on line %d", n)
		sig, err := base64.StdEncoding.Strict().DecodeString(r.Signature)
		if err != nil {
			v.fail("checkpoint.invalid", "checkpoints.jsonl", "%s has an unreadable signature.", where)
			return true
		}
		c, ok := v.checkStatement(where, "checkpoints.jsonl", []byte(r.Statement), sig)
		if c == nil {
			return true
		}
		if c.Seq != r.Seq {
			v.fail("checkpoint.invalid", "checkpoints.jsonl", "%s: the sequence number outside the statement differs from the signed one.", where)
		}
		if c.Seq <= last {
			v.fail("checkpoint.order", "checkpoints.jsonl", "%s is not in ascending order.", where)
		}
		last = c.Seq
		if a.Events == 0 || c.Seq < a.FirstSeq || c.Seq > a.LastSeq {
			v.fail("checkpoint.range", "checkpoints.jsonl", "%s is for sequence %d, outside the events in the bundle.", where, c.Seq)
			return true
		}
		v.cpSeqs = append(v.cpSeqs, c.Seq)
		if !ok {
			return true
		}
		if got := v.hashAt[c.Seq]; got != c.Hash {
			v.fail("checkpoint.mismatch", "checkpoints.jsonl", "%s says the chain had hash %s at sequence %d, but the records in the bundle give a different hash. The records were changed after the checkpoint was signed.", where, shortHash(c.Hash), c.Seq)
		}
		return true
	})
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12] + "..."
	}
	return h
}

// checkExternal compares checkpoints that the reader kept outside datactl.
func (v *verifier) checkExternal() {
	a := v.man.Audit
	for _, e := range v.ext {
		where := "External checkpoint " + e.name
		c, ok := v.checkStatement(where, "", e.statement, e.signature)
		if c == nil || !ok {
			continue
		}
		if r := v.lostIn(c); r != nil {
			v.add(sevNote, "checkpoint.lost_in_restore", "", "%s covers sequence %d and was signed at %s, before the installation was restored at %s. It shows that at least the records %d to %d were lost: they were written after the backup of %s.", where, c.Seq, c.At, r.at, r.seq, c.Seq, r.snapshot)
			continue
		}
		switch {
		case a.Events == 0 || c.Seq > a.LastSeq:
			v.fail("checkpoint.not_reached", "audit.jsonl", "%s covers sequence %d, but the bundle ends at %d. Records at the end are missing.", where, c.Seq, a.LastSeq)
		case c.Seq < a.FirstSeq:
			v.add(sevUnchecked, "checkpoint.before_range", "", "%s covers sequence %d, before the first record of the bundle (%d). It cannot be compared.", where, c.Seq, a.FirstSeq)
		case v.hashAt[c.Seq] != c.Hash:
			v.fail("checkpoint.mismatch", "audit.jsonl", "%s says the chain had hash %s at sequence %d; the bundle gives a different hash.", where, shortHash(c.Hash), c.Seq)
		default:
			v.add(sevNote, "checkpoint.external_ok", "", "%s matches the chain at sequence %d.", where, c.Seq)
		}
	}
}

type changeRecord struct {
	Schema      string          `json:"schema"`
	ID          string          `json:"id"`
	PlanDigest  string          `json:"plan_digest"`
	PlanForm    string          `json:"plan_form"`
	Plan        json.RawMessage `json:"plan"`
	Steps       int             `json:"steps"`
	StepsDone   int             `json:"steps_done"`
	ExecutedAt  string          `json:"executed_at"`
	Observation json.RawMessage `json:"observation"`
	Items       []struct {
		Seq   int    `json:"seq"`
		State string `json:"state"`
	} `json:"items"`
}

func (v *verifier) checkChangesFile() {
	if v.entries["changes.jsonl"] == nil {
		return
	}
	v.subjects["change"].skip = v.declared("changes")
	seen := v.subjects["change"].ids
	var prevID string
	v.eachLine("changes.jsonl", func(n int64, line []byte) bool {
		canon, err := canonicalize(line)
		var c changeRecord
		if err != nil || !bytes.Equal(canon, line) || json.Unmarshal(line, &c) != nil || c.Schema != schemaChange || c.ID == "" {
			v.fail("change.invalid", "changes.jsonl", "Line %d is not a change record in canonical form.", n)
			return true
		}
		if seen[c.ID] {
			v.fail("change.duplicate", "changes.jsonl", "The change %s appears twice.", c.ID)
		}
		seen[c.ID] = true
		if c.ID < prevID {
			v.fail("change.invalid", "changes.jsonl", "Line %d is out of order.", n)
		}
		prevID = c.ID
		switch c.PlanForm {
		case "full":
			if !v.man.People.NamesIncluded {
				v.fail("change.invalid", "changes.jsonl", "Change %s carries a full plan although the manifest says names are not included.", c.ID)
			}
			pc, err := canonicalize(c.Plan)
			if err != nil {
				v.fail("change.digest", "changes.jsonl", "The plan of %s is not valid JSON.", c.ID)
			} else {
				sum := sha256.Sum256(pc)
				if "sha256:"+hex.EncodeToString(sum[:]) != c.PlanDigest {
					v.fail("change.digest", "changes.jsonl", "The plan of %s does not match its digest. The approver reviewed a different plan than the one shown here.", c.ID)
				}
			}
		case "summary":
			v.summarised++
			if c.PlanDigest != "" && !digestRe.MatchString(c.PlanDigest) {
				v.fail("change.digest", "changes.jsonl", "The plan digest of %s is not a sha256 digest.", c.ID)
			}
		default:
			v.fail("change.invalid", "changes.jsonl", "Change %s has an unknown plan form.", c.ID)
		}
		done := 0
		for i, it := range c.Items {
			if it.Seq != i+1 {
				v.fail("change.items", "changes.jsonl", "The steps of %s are not numbered 1, 2, 3 and so on: a step is missing or repeated.", c.ID)
				break
			}
			if it.State == "done" || it.State == "already" {
				done++
			}
		}
		if c.Steps != len(c.Items) || c.StepsDone != done {
			v.fail("change.items", "changes.jsonl", "The step counts of %s (%d, %d done) do not match its %d listed steps (%d done).", c.ID, c.Steps, c.StepsDone, len(c.Items), done)
		}
		if c.ExecutedAt != "" && (len(c.Observation) == 0 || string(c.Observation) == "null") {
			v.unobserved = append(v.unobserved, c.ID)
		}
		return true
	})
	sort.Strings(v.unobserved)
}

type decisionRecord struct {
	Schema         string `json:"schema"`
	ID             string `json:"id"`
	At             string `json:"at"`
	PolicySet      string `json:"policy_set"`
	PolicyRevision int64  `json:"policy_revision"`
	PolicyDigest   string `json:"policy_digest"`
}

func (v *verifier) loadPolicies() {
	var names []string
	for _, mf := range v.man.Files {
		if strings.HasPrefix(mf.Name, "policies/") {
			names = append(names, mf.Name)
		}
	}
	for _, name := range names {
		raw, ok := v.readSmall(name, 64<<20)
		if !ok {
			continue
		}
		canon, err := canonicalize(raw)
		var p struct {
			Schema    string `json:"schema"`
			Set       string `json:"set"`
			Revision  int64  `json:"revision"`
			Canonical string `json:"canonical"`
			Digest    string `json:"digest"`
		}
		if err != nil || !bytes.Equal(canon, raw) || json.Unmarshal(raw, &p) != nil || p.Schema != schemaPolicy {
			v.fail("policy.invalid", name, "The file is not a policy record in canonical form.")
			continue
		}
		if name != "policies/"+p.Set+"-r"+strconv.FormatInt(p.Revision, 10)+".json" {
			v.fail("policy.name", name, "The file name does not match the policy it holds.")
		}
		sum := sha256.Sum256([]byte(p.Canonical))
		if "sha256:"+hex.EncodeToString(sum[:]) != p.Digest {
			v.fail("policy.digest", name, "The policy text does not match its digest.")
		}
		v.policies[p.Set+"/"+strconv.FormatInt(p.Revision, 10)] = policyFile{Digest: p.Digest}
		v.rep.Contents[name] = 1
	}
}

func (v *verifier) checkDecisions() {
	if v.entries["decisions.jsonl"] == nil {
		return
	}
	seen := map[string]bool{}
	type key struct{ at, id string }
	var prev key
	noted := map[string]bool{}
	v.eachLine("decisions.jsonl", func(n int64, line []byte) bool {
		canon, err := canonicalize(line)
		var d decisionRecord
		if err != nil || !bytes.Equal(canon, line) || json.Unmarshal(line, &d) != nil || d.Schema != schemaDecision || d.ID == "" {
			v.fail("decision.invalid", "decisions.jsonl", "Line %d is not a decision record in canonical form.", n)
			return true
		}
		at, err := time.Parse(time.RFC3339Nano, d.At)
		if err != nil {
			v.fail("decision.invalid", "decisions.jsonl", "Line %d has no valid time.", n)
			return true
		}
		cur := key{at.UTC().Format("2006-01-02T15:04:05.000000000Z"), d.ID}
		if n > 1 && (cur.at < prev.at || cur.at == prev.at && cur.id < prev.id) {
			v.fail("decision.order", "decisions.jsonl", "Line %d is out of order.", n)
		}
		prev = cur
		if seen[d.ID] {
			v.fail("decision.duplicate", "decisions.jsonl", "The decision %s appears twice.", d.ID)
		}
		seen[d.ID] = true
		if d.PolicySet != "" {
			ref := d.PolicySet + "/" + strconv.FormatInt(d.PolicyRevision, 10)
			if p, ok := v.policies[ref]; !ok {
				if !noted[ref] {
					noted[ref] = true
					v.add(sevNote, "decision.policy_missing", "decisions.jsonl", "Decisions refer to policy %s revision %d, which is not in the bundle.", printable(d.PolicySet), d.PolicyRevision)
				}
			} else if d.PolicyDigest != p.Digest {
				v.fail("decision.policy_digest", "decisions.jsonl", "Decision %s names a policy digest that differs from the policy file in the bundle.", d.ID)
			}
		}
		return true
	})
}

func (v *verifier) checkPeople() {
	has := false
	for _, mf := range v.man.Files {
		if mf.Name == "people.json" {
			has = true
		}
	}
	switch {
	case v.man.People.NamesIncluded && !has:
		v.fail("people.missing", "people.json", "The manifest says names are included but people.json is not listed.")
	case !v.man.People.NamesIncluded && has:
		v.fail("people.undeclared", "people.json", "people.json is present although the manifest says names are not included.")
	case has:
		raw, ok := v.readSmall("people.json", 64<<20)
		if !ok {
			return
		}
		canon, err := canonicalize(raw)
		var p struct {
			Schema string `json:"schema"`
			People []struct {
				Ref string `json:"ref"`
			} `json:"people"`
		}
		if err != nil || !bytes.Equal(canon, raw) || json.Unmarshal(raw, &p) != nil || p.Schema != schemaPeople {
			v.fail("people.invalid", "people.json", "people.json is not a people record in canonical form.")
			return
		}
		seen := map[string]bool{}
		for _, x := range p.People {
			if seen[x.Ref] {
				v.fail("people.invalid", "people.json", "A person appears twice.")
			}
			seen[x.Ref] = true
		}
		v.rep.Contents["people.json"] = len(p.People)
	}
}

func intOf(m map[string]any, k string) (int64, bool) {
	switch t := m[k].(type) {
	case float64:
		return int64(t), t == float64(int64(t))
	}
	return 0, false
}

// checkGaps compares the declared gaps with what is in the bundle.
func (v *verifier) checkGaps() {
	a := v.man.Audit
	declared := map[string][]map[string]any{}
	for _, g := range v.man.Gaps {
		code, _ := g["code"].(string)
		if code == "" {
			v.fail("gap.invalid", "manifest.json", "A declared gap has no code.")
			continue
		}
		declared[code] = append(declared[code], g)
	}
	one := func(code string) map[string]any {
		if len(declared[code]) == 0 {
			return nil
		}
		return declared[code][0]
	}
	mismatch := func(code, format string, args ...any) {
		v.fail("gap.mismatch", "manifest.json", "Declared gap %s: "+format, append([]any{code}, args...)...)
	}
	undeclared := func(code, format string, args ...any) {
		v.fail("gap.undeclared", "manifest.json", "Not declared as %s: "+format, append([]any{code}, args...)...)
	}
	// Events before and after the run.
	if g := one("audit.before_range"); g != nil {
		if n, ok := intOf(g, "count"); !ok || a.Events == 0 || n != a.FirstSeq-1 {
			mismatch("audit.before_range", "the count does not equal the %d events before the first record.", a.FirstSeq-1)
		}
	} else if a.Events > 0 && a.FirstSeq > 1 {
		undeclared("audit.before_range", "the bundle starts at sequence %d, so %d earlier events are not in it.", a.FirstSeq, a.FirstSeq-1)
	}
	if g := one("audit.after_range"); g != nil {
		if n, ok := intOf(g, "from_seq"); !ok || n != a.LastSeq+1 {
			mismatch("audit.after_range", "from_seq does not follow the last record.")
		}
	}
	if g := one("audit.outside_range"); g != nil && a.Events != 0 {
		mismatch("audit.outside_range", "it is only for a bundle without audit records.")
	}
	// Restores: each one in the trail is declared, and each one declared is in
	// the trail.
	said := map[int64]bool{}
	for _, g := range declared["audit.restored"] {
		n, _ := intOf(g, "seq")
		i := slices.IndexFunc(v.restores, func(r restored) bool { return r.seq == n })
		if i < 0 || said[n] || g["snapshot_at"] != v.restores[i].snapshot || g["restored_at"] != v.restores[i].at {
			mismatch("audit.restored", "the trail has no restore at sequence %d with these times.", n)
			continue
		}
		said[n] = true
	}
	for _, r := range v.restores {
		if !said[r.seq] {
			undeclared("audit.restored", "the installation was restored at sequence %d, so records after the backup are missing.", r.seq)
		}
	}
	// Withheld records.
	counted := map[string]int64{}
	for _, g := range declared["audit.withheld"] {
		reason, _ := g["reason"].(string)
		n, ok := intOf(g, "count")
		if !ok || counted[reason] > 0 || n != v.withheld[reason] {
			mismatch("audit.withheld", "the count for reason %q is %d but the file has %d withheld records.", printable(reason), n, v.withheld[reason])
		}
		counted[reason] = n + 1
	}
	for reason, n := range v.withheld {
		if counted[reason] == 0 && n > 0 {
			undeclared("audit.withheld", "%d records are withheld for the reason %q.", n, reason)
		}
	}
	// Truncations.
	if g := one("audit.truncated"); g != nil {
		if n, ok := intOf(g, "limit"); !ok || n != a.Events {
			mismatch("audit.truncated", "the limit does not equal the %d events in the file.", a.Events)
		}
		if n, ok := intOf(g, "after_seq"); !ok || n != a.LastSeq {
			mismatch("audit.truncated", "after_seq does not equal the last sequence number.")
		}
	}
	for _, x := range []struct{ code, file string }{{"checkpoints.truncated", "checkpoints.jsonl"}, {"changes.truncated", "changes.jsonl"}, {"decisions.truncated", "decisions.jsonl"},
		{"cases.truncated", "cases.jsonl"}, {"ownership.truncated", "ownership.jsonl"}, {"approvals.truncated", "approvals.jsonl"}} {
		if g := one(x.code); g != nil {
			n, ok := intOf(g, "limit")
			var rec int64 = -1
			for _, mf := range v.man.Files {
				if mf.Name == x.file {
					rec = mf.Records
				}
			}
			if !ok || n != rec {
				mismatch(x.code, "the limit does not equal the number of records in %s.", x.file)
			}
		}
	}
	if g := one("policies.truncated"); g != nil {
		if n, ok := intOf(g, "limit"); !ok || n != int64(len(v.policies)) {
			mismatch("policies.truncated", "the limit does not equal the number of policy files.")
		}
	}
	// Anchoring by checkpoints.
	if a.Events > 0 {
		from, count := a.FirstSeq, a.Events
		if len(v.cpSeqs) > 0 {
			c := v.cpSeqs[0]
			for _, s := range v.cpSeqs {
				c = max(c, s)
			}
			from, count = c+1, a.LastSeq-c
		}
		if g := one("audit.unanchored"); g != nil {
			f, ok1 := intOf(g, "from_seq")
			n, ok2 := intOf(g, "count")
			if count == 0 || !ok1 || !ok2 || f != from || n != count {
				mismatch("audit.unanchored", "from sequence %d, %d events are not covered by a checkpoint.", from, count)
			}
		} else if count > 0 {
			undeclared("audit.unanchored", "%d events from sequence %d are not covered by an included checkpoint.", count, from)
		}
	}
	// Changes.
	if g := one("changes.plan_summarised"); g != nil {
		if n, ok := intOf(g, "count"); !ok || n != v.summarised {
			mismatch("changes.plan_summarised", "the count does not equal the %d changes with a summarised plan.", v.summarised)
		}
	} else if v.summarised > 0 {
		undeclared("changes.plan_summarised", "%d changes carry only a summary of the plan.", v.summarised)
	}
	if g := one("changes.unobserved"); g != nil {
		var list []string
		if raw, ok := g["changes"].([]any); ok {
			for _, x := range raw {
				s, _ := x.(string)
				list = append(list, s)
			}
		}
		sort.Strings(list)
		if strings.Join(list, ",") != strings.Join(v.unobserved, ",") || len(list) == 0 {
			mismatch("changes.unobserved", "the list does not equal the changes that were carried out and never observed (%d).", len(v.unobserved))
		}
	} else if len(v.unobserved) > 0 {
		undeclared("changes.unobserved", "%d changes were carried out and never observed.", len(v.unobserved))
	}
	known := map[string]bool{"audit.before_range": true, "audit.after_range": true, "audit.withheld": true, "audit.restored": true, "audit.truncated": true, "audit.unanchored": true,
		"checkpoints.truncated": true, "changes.truncated": true, "decisions.truncated": true, "policies.truncated": true, "changes.outside_scope": true,
		"cases.truncated": true, "cases.outside_scope": true, "ownership.truncated": true, "ownership.outside_scope": true, "approvals.truncated": true, "approvals.outside_scope": true,
		"decisions.outside_scope": true, "audit.outside_range": true, "changes.plan_summarised": true, "changes.unobserved": true, "section.denied": true, "section.failed": true}
	for code := range declared {
		if !known[code] {
			v.add(sevNote, "gap.unknown", "manifest.json", "The bundle declares a gap %q that this program does not know. It is reported but not checked.", printable(code))
		}
	}
}

// conclude turns findings into a verdict.
func (v *verifier) conclude() {
	r := v.rep
	errs, unchecked := 0, 0
	for _, f := range r.Findings {
		switch f.Severity {
		case sevError:
			errs++
		case sevUnchecked:
			unchecked++
		}
	}
	if r.Signer == "" {
		r.Signer = "unknown: the signature was not checked"
	}
	switch {
	case errs > 0:
		r.Verdict, r.Exit = "invalid", 1
		r.Summary = fmt.Sprintf("Do not rely on this bundle. %d check(s) failed: it was changed, is damaged, or is not what it claims to be.", errs)
	case unchecked > 0:
		r.Verdict, r.Exit = "could_not_check", 3
		r.Summary = "The bundle could not be checked completely. Nothing found so far is wrong, but it is not proven either."
	case len(r.Gaps) > 0:
		r.Verdict, r.Exit = "valid_with_gaps", 2
		r.Summary = fmt.Sprintf("Every check passed. The bundle itself says that %d thing(s) are not in it; they are listed below.", len(r.Gaps))
	default:
		r.Verdict, r.Exit = "valid", 0
		r.Summary = "Every check passed and the bundle declares nothing missing."
	}
}

var notProven = []string{
	"It does not show that nothing else happened: an action that was never recorded, or that is not in this bundle, is not shown.",
	"It does not show that recorded facts are true, only that the server recorded them and that they were not changed afterwards.",
	"Events after the last checkpoint are protected by the hash chain, not by a signature.",
	"A withheld record shows that something happened at that place in the chain, not what.",
	"Someone who holds a stolen signing key can make a bundle that this key verifies. Remove revoked keys from your list.",
}
