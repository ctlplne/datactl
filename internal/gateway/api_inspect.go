package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
)

// Limits of the asynchronous inspection. They are documented in
// docs/reference/decision-api.md.
const (
	MaxPartBytes       = 8 << 20
	maxParts           = 4096
	defaultAsyncMax    = 256 << 20
	defaultDiskBytes   = 1 << 30
	defaultQueue       = 32
	receivingIdle      = time.Hour
	resultRetention    = 24 * time.Hour
	inspectionWorkers  = 2
	callbackAttempts   = 3
	callbackTimeout    = 10 * time.Second
	maxCallbackPayload = 256 << 10
)

// InspectionStart opens an asynchronous inspection of a large file.
type InspectionStart struct {
	AppRequest
	File     InspectFile `json:"file"`
	Callback *Callback   `json:"callback,omitempty"`
}

// InspectFile announces the file.
type InspectFile struct {
	Name   string `json:"name" maxLength:"200"`
	Size   int64  `json:"size" doc:"Total bytes; the upload must match"`
	SHA256 string `json:"sha256" doc:"sha256:<hex> of the whole file"`
}

// Callback asks for a signed notification at a registered destination.
type Callback struct {
	URL string `json:"url" doc:"The host must belong to a registered destination"`
}

// Inspection is the state of an asynchronous inspection.
type Inspection struct {
	Schema        string       `json:"schema"`
	ID            string       `json:"id"`
	State         string       `json:"state" enum:"receiving,queued,inspecting,done,failed,cancelled"`
	Parts         []int        `json:"parts_received"`
	Received      int64        `json:"received_bytes"`
	PartMax       int64        `json:"part_max_bytes"`
	ExpiresAt     time.Time    `json:"expires_at"`
	Error         *AppReason   `json:"error,omitempty"`
	Result        *AppDecision `json:"result,omitempty"`
	Callback      string       `json:"callback,omitempty" enum:",pending,delivered,failed"`
	CallbackError string       `json:"callback_error,omitempty"`
	Idempotent    bool         `json:"idempotent_replay,omitempty"`
}

type partInfo struct {
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

// job is persisted, sealed, in its own directory. It holds no content; the
// parts are separate sealed files.
type job struct {
	ID            string           `json:"id"`
	Agent         string           `json:"agent"`
	TokenHash     string           `json:"token_hash"`
	Grant         string           `json:"grant,omitempty"`
	Request       InspectionStart  `json:"request"`
	DestKey       string           `json:"dest_key"`
	State         string           `json:"state"`
	Parts         map[int]partInfo `json:"parts"`
	Total         int64            `json:"total"`
	Updated       time.Time        `json:"updated"`
	Until         time.Time        `json:"until"`
	Err           *AppReason       `json:"error,omitempty"`
	Result        *AppDecision     `json:"result,omitempty"`
	Callback      string           `json:"callback,omitempty"`
	CallbackError string           `json:"callback_error,omitempty"`
	MaxBytes      int64            `json:"max_bytes"`
	Idem          string           `json:"idem,omitempty"`
	CompleteAt    int              `json:"complete_parts,omitempty"`
}

// jobs runs asynchronous inspections.
type jobs struct {
	g     *Gateway
	dir   string
	key   crypto.Key
	mu    sync.Mutex
	all   map[string]*job
	used  int64
	qmu   sync.Mutex
	queue []string
	wake  chan struct{}
	// pending are results whose callback was not sent before the last stop.
	pending []*job
	max     int64
	slots   int
	// payloadMax bounds a callback body.
	payloadMax int
}

func openJobs(g *Gateway) (*jobs, error) {
	j := &jobs{g: g, dir: filepath.Join(g.cfg.StateDir, "inspect"), key: g.sealKey().Derive("inspection"), all: map[string]*job{}, max: g.cfg.InspectDiskBytes, slots: g.cfg.InspectQueue}
	if j.max <= 0 {
		j.max = defaultDiskBytes
	}
	if j.slots <= 0 {
		j.slots = defaultQueue
	}
	j.wake = make(chan struct{}, 1)
	j.payloadMax = maxCallbackPayload
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(j.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		jb, err := j.read(e.Name())
		if err != nil {
			// Nothing in a directory that cannot be read is worth keeping.
			_ = os.RemoveAll(filepath.Join(j.dir, e.Name()))
			continue
		}
		j.all[jb.ID] = jb
		for _, p := range jb.Parts {
			j.used += p.Size
		}
		switch jb.State {
		case "inspecting":
			jb.State = "queued"
			fallthrough
		case "queued":
			j.enqueue(jb.ID)
		case "done", "failed":
			if jb.Callback == "pending" && jb.Request.Callback != nil {
				j.pending = append(j.pending, jb)
			}
		}
	}
	return j, nil
}

func (j *jobs) path(id string, name string) string { return filepath.Join(j.dir, id, name) }

func (j *jobs) write(jb *job) error {
	if err := os.MkdirAll(filepath.Join(j.dir, jb.ID), 0o700); err != nil {
		return err
	}
	plain, err := json.Marshal(jb)
	if err != nil {
		return err
	}
	sealed, err := j.key.Seal(plain, "job/"+jb.ID)
	if err != nil {
		return err
	}
	tmp := j.path(jb.ID, "job.tmp")
	if err := writeSynced(tmp, sealed); err != nil {
		return err
	}
	return os.Rename(tmp, j.path(jb.ID, "job.sealed"))
}

func (j *jobs) read(id string) (*job, error) {
	b, err := os.ReadFile(j.path(id, "job.sealed"))
	if err != nil {
		return nil, err
	}
	plain, err := j.key.Open(b, "job/"+id)
	if err != nil {
		return nil, err
	}
	var jb job
	if err := json.Unmarshal(plain, &jb); err != nil {
		return nil, err
	}
	if jb.ID != id {
		return nil, errors.New("gateway: inspection state belongs to another job")
	}
	return &jb, nil
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// enqueue never drops: what was accepted is inspected, however many slots the
// configuration has now.
func (j *jobs) enqueue(id string) {
	j.qmu.Lock()
	j.queue = append(j.queue, id)
	j.qmu.Unlock()
	j.signal()
}

func (j *jobs) signal() {
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

func (j *jobs) next() (string, bool) {
	j.qmu.Lock()
	defer j.qmu.Unlock()
	if len(j.queue) == 0 {
		return "", false
	}
	id := j.queue[0]
	j.queue = j.queue[1:]
	if len(j.queue) > 0 {
		j.signal() // another worker may take the next one
	}
	return id, true
}

// wipe removes a job's files. The parts are sealed, so removing them is
// enough; their keys never leave the gateway.
func (j *jobs) wipe(jb *job) {
	for _, p := range jb.Parts {
		j.used -= p.Size
	}
	jb.Parts = map[int]partInfo{}
	_ = os.RemoveAll(filepath.Join(j.dir, jb.ID))
}

func (j *jobs) active() int {
	n := 0
	for _, jb := range j.all {
		if slices.Contains([]string{"receiving", "queued", "inspecting"}, jb.State) {
			n++
		}
	}
	return n
}

// run starts the workers and the housekeeping until ctx ends.
func (j *jobs) run(ctx context.Context) {
	var wg sync.WaitGroup
	for range inspectionWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if id, ok := j.next(); ok {
					j.work(ctx, id)
					continue
				}
				select {
				case <-ctx.Done():
					return
				case <-j.wake:
				}
			}
		}()
	}
	for _, jb := range j.pending {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j.notify(ctx, jb)
		}()
	}
	j.pending = nil
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
			j.expire()
			j.g.store.sweep()
		}
	}
}

func (j *jobs) expire() {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.g.now()
	for id, jb := range j.all {
		switch {
		case jb.State == "receiving" && now.After(jb.Updated.Add(receivingIdle)):
			jb.State, jb.Err = "cancelled", &AppReason{Code: "upload_abandoned", Message: "No part arrived for an hour; the stored parts were wiped."}
			jb.Until, jb.Callback = now.Add(resultRetention), ""
			j.wipe(jb)
			_ = j.write(jb)
		case !jb.Until.IsZero() && now.After(jb.Until):
			j.wipe(jb)
			delete(j.all, id)
		}
	}
}

func (g *Gateway) v1Inspections(w http.ResponseWriter, r *http.Request, s *state, c *caller, rest string) {
	j := g.jobs
	id, tail, _ := strings.Cut(rest, "/")
	switch {
	case id == "" && r.Method == http.MethodPost:
		j.start(w, r, s, c)
	case id != "" && tail == "" && r.Method == http.MethodGet:
		j.status(w, c, id)
	case id != "" && tail == "" && r.Method == http.MethodDelete:
		j.cancel(w, c, id)
	case id != "" && strings.HasPrefix(tail, "parts/") && r.Method == http.MethodPut:
		j.upload(w, r, c, id, strings.TrimPrefix(tail, "parts/"))
	case id != "" && tail == "complete" && r.Method == http.MethodPost:
		j.complete(w, r, c, id)
	default:
		writeProblem(w, http.StatusNotFound, "not_found", "There is no such operation in version 1 of the decision API.")
	}
}

func (j *jobs) view(jb *job) Inspection {
	out := Inspection{Schema: APISchema, ID: jb.ID, State: jb.State, Received: jb.Total, PartMax: MaxPartBytes, ExpiresAt: jb.Until, Error: jb.Err, Result: jb.Result, Callback: jb.Callback, CallbackError: jb.CallbackError, Parts: []int{}}
	if jb.Until.IsZero() {
		out.ExpiresAt = jb.Updated.Add(receivingIdle)
	}
	for n := range jb.Parts {
		out.Parts = append(out.Parts, n)
	}
	slices.Sort(out.Parts)
	return out
}

// own finds a job of the caller. Another caller's job does not exist.
func (j *jobs) own(c *caller, id string) *job {
	jb := j.all[id]
	if jb == nil || jb.Agent != c.agentID {
		return nil
	}
	return jb
}

func (j *jobs) start(w http.ResponseWriter, r *http.Request, s *state, c *caller) {
	var in InspectionStart
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil || in.Action == "" || !slices.Contains(decision.Actions(), in.Action) {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Send the action, destination and file description of the inspection.")
		return
	}
	if in.File.Size <= 0 || !strings.HasPrefix(in.File.SHA256, "sha256:") || len(in.File.SHA256) != len("sha256:")+64 {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Announce the file with its size and sha256:<hex> digest.")
		return
	}
	if in.Content.Text != "" || len(in.Content.Record) > 0 || in.Content.File != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "An inspection takes its content in parts, not in the request.")
		return
	}
	dest, dkey, perr := s.resolve(in.Destination)
	if perr != nil {
		writeProblem(w, perr.Status, perr.Code, perr.Msg)
		return
	}
	if !s.approvedFor(c, dest) {
		writeProblem(w, http.StatusForbidden, "route_not_allowed", "This application is not approved to send to this destination through the gateway.")
		return
	}
	if in.Callback != nil {
		u, err := url.Parse(in.Callback.URL)
		registered := false
		if err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
			cd, _ := s.matchHost(u.Host)
			registered = cd != nil
		}
		if !registered {
			writeProblem(w, http.StatusBadRequest, "callback_unregistered", "The callback must go to a host of a registered destination.")
			return
		}
	}
	max := int64(defaultAsyncMax)
	for _, rt := range s.routes {
		if rt.Kind == "app" && rt.dest.ID == dest.ID && rt.Settings.MaxRequestBytes > 0 {
			max = rt.Settings.MaxRequestBytes
		}
	}
	if in.File.Size > max {
		writeProblem(w, http.StatusRequestEntityTooLarge, "content_oversized", "This file is larger than the limit of the route.")
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	if len(idem) > maxIdemKey {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "The idempotency key is longer than 200 characters.")
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	fp := fingerprint(in.File.SHA256, strconv.FormatInt(in.File.Size, 10), string(in.Action), dkey, in.Purpose)
	if idem != "" {
		for _, jb := range j.all {
			if jb.Agent == c.agentID && jb.Idem == idem {
				if jb.Request.File.SHA256 != in.File.SHA256 || fingerprint(jb.Request.File.SHA256, strconv.FormatInt(jb.Request.File.Size, 10), string(jb.Request.Action), jb.DestKey, jb.Request.Purpose) != fp {
					writeProblem(w, http.StatusUnprocessableEntity, "idempotency_conflict", "This idempotency key was used for a different request.")
					return
				}
				v := j.view(jb)
				v.Idempotent = true
				writeJSON(w, http.StatusOK, v)
				return
			}
		}
	}
	// Honest limits: say no when there is no room.
	if j.active() >= j.slots {
		w.Header().Set("Retry-After", "30")
		writeProblem(w, http.StatusTooManyRequests, "queue_full", "The gateway has as many inspections open as it accepts. Try again later.")
		return
	}
	// Every open upload was promised the size it announced.
	reserved := int64(0)
	for _, jb := range j.all {
		if jb.State == "receiving" {
			reserved += jb.Request.File.Size - jb.Total
		}
	}
	if j.used+reserved+in.File.Size > j.max {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway has no room to keep this file while it is inspected. Try again later.")
		return
	}
	now := j.g.now()
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if !strings.EqualFold(strings.SplitN(r.Header.Get("Authorization"), " ", 2)[0], "Bearer") {
		tok = strings.TrimSpace(r.Header.Get("X-Api-Key"))
	}
	jb := &job{ID: ids.Format("ins", ids.New()), Agent: c.agentID, TokenHash: hexHash(tok), Grant: strings.TrimSpace(r.Header.Get("Datactl-Grant")), Request: in, DestKey: dkey,
		State: "receiving", Parts: map[int]partInfo{}, Updated: now, MaxBytes: max, Idem: idem}
	if in.Callback != nil {
		jb.Callback = "pending"
	}
	if err := j.write(jb); err != nil {
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway cannot store the inspection.")
		return
	}
	j.all[jb.ID] = jb
	writeJSON(w, http.StatusCreated, j.view(jb))
}

func (j *jobs) status(w http.ResponseWriter, c *caller, id string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	jb := j.own(c, id)
	if jb == nil {
		writeProblem(w, http.StatusNotFound, "inspection_unknown", "There is no such inspection.")
		return
	}
	writeJSON(w, http.StatusOK, j.view(jb))
}

func (j *jobs) cancel(w http.ResponseWriter, c *caller, id string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	jb := j.own(c, id)
	if jb == nil {
		writeProblem(w, http.StatusNotFound, "inspection_unknown", "There is no such inspection.")
		return
	}
	if jb.State != "done" && jb.State != "failed" && jb.State != "cancelled" {
		jb.State, jb.Err = "cancelled", &AppReason{Code: "cancelled", Message: "The application cancelled the inspection."}
	}
	jb.Until = j.g.now().Add(time.Hour)
	j.wipe(jb)
	_ = j.write(jb)
	writeJSON(w, http.StatusOK, j.view(jb))
}

func (j *jobs) upload(w http.ResponseWriter, r *http.Request, c *caller, id, num string) {
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || n > maxParts {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Part numbers run from 1 to 4096.")
		return
	}
	want := strings.TrimSpace(r.Header.Get("X-Part-Sha256"))
	if !strings.HasPrefix(want, "sha256:") || len(want) != len("sha256:")+64 {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Send the digest of the part as X-Part-Sha256: sha256:<hex>.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxPartBytes+1))
	if err != nil {
		return // a part that did not arrive completely is not stored
	}
	if len(body) > MaxPartBytes {
		writeProblem(w, http.StatusRequestEntityTooLarge, "part_oversized", "A part is at most 8 MiB.")
		return
	}
	if digest(body) != want {
		writeProblem(w, http.StatusUnprocessableEntity, "digest_mismatch", "The part does not have the digest you gave. Send it again.")
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	jb := j.own(c, id)
	if jb == nil {
		writeProblem(w, http.StatusNotFound, "inspection_unknown", "There is no such inspection.")
		return
	}
	if jb.State != "receiving" {
		writeProblem(w, http.StatusConflict, "inspection_not_receiving", "This inspection does not take more parts.")
		return
	}
	if old, ok := jb.Parts[n]; ok {
		if old.Digest == want {
			writeJSON(w, http.StatusOK, j.view(jb)) // the same part again
			return
		}
		writeProblem(w, http.StatusConflict, "part_exists", "Another part with this number was already stored.")
		return
	}
	if jb.Total+int64(len(body)) > jb.Request.File.Size {
		writeProblem(w, http.StatusRequestEntityTooLarge, "content_oversized", "The parts are larger than the size announced.")
		return
	}
	if j.used+int64(len(body)) > j.max {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway has no room for this part. Try again later.")
		return
	}
	sealed, err := j.key.Seal(body, fmt.Sprintf("part/%s/%d/%s", jb.ID, n, want))
	if err == nil {
		err = os.MkdirAll(filepath.Join(j.dir, jb.ID), 0o700)
	}
	if err == nil {
		err = writeSynced(j.path(jb.ID, fmt.Sprintf("part-%05d.sealed", n)), sealed)
	}
	if err != nil {
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway could not store the part. Try again later.")
		return
	}
	jb.Parts[n] = partInfo{Size: int64(len(body)), Digest: want}
	jb.Total += int64(len(body))
	j.used += int64(len(body))
	jb.Updated = j.g.now()
	if err := j.write(jb); err != nil {
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway could not store the part. Try again later.")
		return
	}
	writeJSON(w, http.StatusOK, j.view(jb))
}

// CompleteInspection ends the upload.
type CompleteInspection struct {
	Parts int `json:"parts" doc:"The number of parts; they are numbered 1 to this"`
}

func (j *jobs) complete(w http.ResponseWriter, r *http.Request, c *caller, id string) {
	var in CompleteInspection
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil || in.Parts < 1 || in.Parts > maxParts {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Say how many parts there are.")
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	jb := j.own(c, id)
	if jb == nil {
		writeProblem(w, http.StatusNotFound, "inspection_unknown", "There is no such inspection.")
		return
	}
	if jb.State != "receiving" {
		writeJSON(w, http.StatusAccepted, j.view(jb)) // completing twice is harmless
		return
	}
	for n := 1; n <= in.Parts; n++ {
		if _, ok := jb.Parts[n]; !ok {
			writeProblem(w, http.StatusConflict, "parts_missing", "Part "+strconv.Itoa(n)+" has not arrived.")
			return
		}
	}
	if len(jb.Parts) != in.Parts || jb.Total != jb.Request.File.Size {
		writeProblem(w, http.StatusConflict, "size_mismatch", "The parts do not add up to the size announced.")
		return
	}
	jb.State, jb.CompleteAt, jb.Updated = "queued", in.Parts, j.g.now()
	if err := j.write(jb); err != nil {
		writeProblem(w, http.StatusInsufficientStorage, "storage_full", "The gateway could not store the inspection.")
		return
	}
	j.enqueue(jb.ID)
	writeJSON(w, http.StatusAccepted, j.view(jb))
}

// partReader reads the sealed parts of a job in order.
type partReader struct {
	j   *jobs
	jb  *job
	n   int
	cur *bytes.Reader
}

func (p *partReader) Read(b []byte) (int, error) {
	for {
		if p.cur != nil {
			n, err := p.cur.Read(b)
			if n > 0 || err == nil {
				return n, nil
			}
			p.cur = nil
		}
		p.n++
		if p.n > p.jb.CompleteAt {
			return 0, io.EOF
		}
		raw, err := os.ReadFile(p.j.path(p.jb.ID, fmt.Sprintf("part-%05d.sealed", p.n)))
		if err != nil {
			return 0, err
		}
		plain, err := p.j.key.Open(raw, fmt.Sprintf("part/%s/%d/%s", p.jb.ID, p.n, p.jb.Parts[p.n].Digest))
		if err != nil {
			return 0, errors.New("gateway: a stored part was changed")
		}
		p.cur = bytes.NewReader(plain)
	}
}

func (j *jobs) work(ctx context.Context, id string) {
	j.mu.Lock()
	jb := j.all[id]
	if jb == nil || jb.State != "queued" {
		j.mu.Unlock()
		return
	}
	jb.State = "inspecting"
	_ = j.write(jb)
	// The inspection works on a copy: cancelling replaces the parts of the job.
	snap := *jb
	snap.Parts = maps.Clone(jb.Parts)
	j.mu.Unlock()

	res, fail := j.inspectJob(ctx, &snap)

	j.mu.Lock()
	if jb.State == "cancelled" {
		j.mu.Unlock()
		return
	}
	switch {
	case ctx.Err() != nil:
		jb.State = "queued" // the process is stopping; the next one resumes
	case fail != nil:
		jb.State, jb.Err = "failed", fail
	default:
		jb.State, jb.Result = "done", res
	}
	if jb.State != "queued" {
		jb.Until = j.g.now().Add(resultRetention)
		j.wipe(jb) // the bytes are not needed any more
	}
	_ = j.write(jb)
	cb := (jb.State == "done" || jb.State == "failed") && jb.Request.Callback != nil
	j.mu.Unlock()
	if cb {
		j.notify(ctx, jb)
	}
}

func (j *jobs) inspectJob(ctx context.Context, jb *job) (*AppDecision, *AppReason) {
	g := j.g
	s := g.state.Load()
	if s == nil {
		return nil, &AppReason{Code: decision.CodePolicyMissing, Message: "The gateway has no policy."}
	}
	// The digest first, over everything, so that a damaged or changed upload
	// is never decided on.
	h := crypto.NewDigest()
	if _, err := io.Copy(h, &partReader{j: j, jb: jb}); err != nil {
		return nil, &AppReason{Code: "storage_damaged", Message: "The stored parts could not be read."}
	}
	sum := crypto.FormatDigest(h.Sum(nil))
	if sum != jb.Request.File.SHA256 {
		return nil, &AppReason{Code: "digest_mismatch", Message: "The parts do not add up to the digest announced."}
	}
	c, ok := g.callerFor(s, jb.TokenHash, jb.Grant, "")
	if !ok {
		return nil, &AppReason{Code: "agent_unknown", Message: "The application is no longer active."}
	}
	dest, dkey, perr := s.resolve(jb.Request.Destination)
	if perr != nil || dkey != jb.DestKey {
		return nil, &AppReason{Code: "destination_changed", Message: "The destination changed while the file waited. Start again."}
	}
	in := jb.Request.AppRequest
	rt := &route{Route: bundle.Route{Name: "decision-api", Kind: "app"}, dest: dest}
	req := g.request(s, c, rt, in.Action, decision.ChannelAPI)
	req.Operation, req.Context.Justification, req.Context.Region = jb.Idem, in.Justification, in.Region
	if in.Purpose != "" {
		req.Purpose = clip(in.Purpose, 100)
	}
	if in.Resource != nil {
		req.Resources = []decision.Resource{{Ref: clip(in.Resource.ID, 300), Kind: clip(in.Resource.Type, 60)}}
		req.Delegation.ResourceMatch = "unknown"
		if c.claims != nil {
			req.Delegation.ResourceMatch = "mismatch"
			if c.claims.ResourceType == in.Resource.Type && c.claims.ResourceID == in.Resource.ID {
				req.Delegation.ResourceMatch = "match"
			}
		}
	}
	cl := newClaims(s.names[c.agentID])
	size := jb.Total
	lim := g.cfg.Limits
	lim.MaxInputBytes = max(lim.MaxInputBytes, size+1)
	cl.file("file", nil, &attachment{name: clip(jb.Request.File.Name, 200), size: size, open: func() (io.ReadCloser, error) {
		return io.NopCloser(&partReader{j: j, jb: jb}), nil
	}})
	out, _, aerr := g.completeAppLimits(ctx, s, c, req, &in, cl.parts, dest, dkey, nil, nil, nil, sum, lim)
	if aerr != nil {
		return nil, &AppReason{Code: aerr.Code, Message: aerr.Msg}
	}
	return out, nil
}

// notify delivers the signed callback with a few attempts. Whether it
// arrived is part of the state; a failed callback never changes the result.
func (j *jobs) notify(ctx context.Context, jb *job) {
	g := j.g
	j.mu.Lock()
	view := j.view(jb)
	cb := jb.Request.Callback.URL
	j.mu.Unlock()
	view.Callback = ""
	body, err := json.Marshal(view)
	if err != nil || len(body) > j.payloadMax {
		j.called(jb, "failed", "The result is too large to send. Read it from the inspection.")
		return
	}
	sig, err := g.vkey.SignToken("datactl.callback", map[string]any{"jti": jb.ID, "dig": digest(body), "iat": g.now().Unix()})
	state := "failed"
	if err == nil {
		for attempt := range callbackAttempts {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
				}
			}
			rctx, cancel := context.WithTimeout(ctx, callbackTimeout)
			req, rerr := http.NewRequestWithContext(rctx, http.MethodPost, cb, bytes.NewReader(body))
			if rerr != nil {
				cancel()
				break
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Datactl-Signature", sig)
			req.Header.Set("User-Agent", "datactl-gateway")
			resp, derr := g.upstream.RoundTrip(req)
			cancel()
			if derr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
				if resp.StatusCode < 300 {
					state = "delivered"
					break
				}
			}
		}
	}
	switch {
	case state == "delivered":
		j.called(jb, state, "")
	case ctx.Err() == nil:
		j.called(jb, state, "The receiver did not accept the callback.")
	} // stopped in the middle: it stays pending and is sent after the next start
}

func (j *jobs) called(jb *job, state, why string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.all[jb.ID] != jb {
		return
	}
	jb.Callback, jb.CallbackError = state, why
	_ = j.write(jb)
}
