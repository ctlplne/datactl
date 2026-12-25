package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

var (
	errMailFull = errors.New("gateway: the mail queue is full")
	errMailBusy = errors.New("gateway: the message is being taken in")
)

// Recipient states.
const (
	rQueued    = "queued"    // to be delivered
	rSending   = "sending"   // a connection to the next hop is open or was, and the answer is not known
	rDelivered = "delivered" // the next hop accepted it
	rFailed    = "failed"    // the next hop refused it for good, or it could not be delivered in time
	rRefused   = "refused"   // by policy, or by the reviewer
	rHeld      = "held"      // waits for a person
	rUnknown   = "unknown"   // the next hop may or may not have it; a person decides
	rExpired   = "expired"   // held too long
	rSettled   = "settled"   // another copy of the gateway carries the decision out
)

type mailRecipient struct {
	Address     string            `json:"address"`
	State       string            `json:"state"`
	Code        string            `json:"code"`
	Rule        string            `json:"rule,omitempty"`
	Message     string            `json:"message,omitempty"`
	Alternative string            `json:"alternative,omitempty"`
	Decision    string            `json:"decision"`
	Dest        string            `json:"dest,omitempty"`
	NeedsOther  bool              `json:"needs_other,omitempty"`
	Attempts    int               `json:"attempts,omitempty"`
	Next        time.Time         `json:"next,omitzero"`
	Reply       string            `json:"reply,omitempty"` // the next hop's reply code, never its text
	By          string            `json:"by,omitempty"`
	Req         decision.Request  `json:"request"`
	Dec         decision.Decision `json:"decision_doc"`
}

type mailHold struct {
	Round    int       `json:"round"`
	At       time.Time `json:"at"`
	Expires  time.Time `json:"expires"`
	Reported bool      `json:"reported,omitempty"`
	// Closed: how the hold ended has been noted for the control plane.
	Closed bool `json:"closed,omitempty"`
}

type mailMessage struct {
	ID         string          `json:"id"`
	Route      string          `json:"route"`
	Sender     string          `json:"sender"`
	Received   time.Time       `json:"received"`
	Digest     string          `json:"digest"`
	Bytes      int64           `json:"bytes"`
	Recipients []mailRecipient `json:"recipients"`
	Classes    []string        `json:"classes,omitempty"`
	MaxTier    string          `json:"max_tier,omitempty"`
	Hold       *mailHold       `json:"hold,omitempty"`
	Auto       bool            `json:"auto,omitempty"`   // no notices to the sender: they could loop or are unwanted
	Notice     bool            `json:"notice,omitempty"` // made by the gateway
	// Staged means stored and not yet acknowledged: nothing is delivered, and
	// the sender still holds the message.
	Staged   bool          `json:"staged,omitempty"`
	UTF8     bool          `json:"utf8,omitempty"`
	EightBit bool          `json:"eight_bit,omitempty"`
	Notified []string      `json:"notified,omitempty"`
	Applied  []appliedHold `json:"applied,omitempty"` // outcomes that the control plane has not confirmed yet
}

type appliedHold struct {
	Round int    `json:"round"`
	State string `json:"state"` // released, delivered, refused, expired, failed or unknown
}

// mailQueue is the durable queue of accepted mail. A message is on disk,
// sealed, before the sender is told that it is accepted.
type mailQueue struct {
	g     *Gateway
	relay *mailRelay
	opt   MailOptions
	dir   string
	key   crypto.Key
	mu    sync.Mutex
	msgs  map[string]*mailMessage
	used  int64
	sem   chan struct{}
}

func openMailQueue(g *Gateway, opt MailOptions) (*mailQueue, error) {
	q := &mailQueue{g: g, opt: opt, dir: filepath.Join(g.cfg.StateDir, "mail"), key: g.sealKey().Derive("mail-queue"), msgs: map[string]*mailMessage{}, sem: make(chan struct{}, 4)}
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return nil, err
	}
	// Before anything in the directory is touched.
	if err := q.readable(); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		// Message bytes that no state knows, left by a crash between the two
		// files, are content that nobody can ever act on.
		if id, ok := strings.CutSuffix(name, ".msg"); ok {
			if _, err := os.Stat(q.file(id, "state")); errors.Is(err, os.ErrNotExist) {
				_ = os.Remove(q.file(id, "msg"))
				continue
			}
		}
		switch {
		case strings.HasSuffix(name, ".tmp"):
			_ = os.Remove(filepath.Join(q.dir, name))
		case strings.HasSuffix(name, ".state"):
			id := strings.TrimSuffix(name, ".state")
			m, err := q.load(id)
			if err != nil {
				g.log.Error("a queued message cannot be read", "message", id)
				continue
			}
			if m.Staged {
				// Never acknowledged, so the sender sends it again.
				for i := range m.Recipients {
					if m.Recipients[i].State != rRefused {
						g.recordRecipient(&m.Recipients[i], "failed", m.Digest, m.Bytes, "the gateway stopped before it accepted the message")
					}
				}
				_ = os.Remove(q.file(id, "msg"))
				_ = os.Remove(q.file(id, "state"))
				continue
			}
			for i := range m.Recipients {
				// A delivery that was open when the process stopped may have
				// reached the next hop. It is not sent again by itself.
				if m.Recipients[i].State == rSending {
					m.Recipients[i].State = rUnknown
					m.Recipients[i].Code, m.Recipients[i].Message = "delivery_unknown", "The gateway stopped while it was handing this message over; whether the next hop has it is not known."
					g.recordRecipient(&m.Recipients[i], "unknown", m.Digest, m.Bytes, "the gateway stopped while handing the message over")
				}
			}
			if slices.ContainsFunc(m.Recipients, func(r mailRecipient) bool { return r.State == rUnknown && r.Code == "delivery_unknown" }) {
				g.askAgain(m)
			}
			_ = q.save(m)
			q.msgs[id] = m
		}
		if st, err := e.Info(); err == nil && (strings.HasSuffix(name, ".state") || strings.HasSuffix(name, ".msg")) {
			q.used += st.Size()
		}
	}
	return q, nil
}

// readable refuses a queue that this gateway cannot open whole. A message
// that cannot be read is accepted mail that somebody has to know about: the
// relay does not start beside it.
func (q *mailQueue) readable() error {
	ents, err := os.ReadDir(q.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var bad []string
	total := 0
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".state"); ok {
			total++
			if _, err := q.load(id); err != nil {
				bad = append(bad, id)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("gateway: %d of %d messages in the mail queue %s cannot be opened (the first is %s): the queue was written by another gateway identity or token, or files are damaged. Nothing was changed. Start the gateway that wrote it, or move those files aside and tell the senders", len(bad), total, q.dir, bad[0])
}

func (q *mailQueue) file(id, ext string) string { return filepath.Join(q.dir, id+"."+ext) }

func (q *mailQueue) load(id string) (*mailMessage, error) {
	b, err := os.ReadFile(q.file(id, "state"))
	if err != nil {
		return nil, err
	}
	plain, err := q.key.Open(b, "mailstate/"+id)
	if err != nil {
		return nil, err
	}
	var m mailMessage
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (q *mailQueue) save(m *mailMessage) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	sealed, err := q.key.Seal(plain, "mailstate/"+m.ID)
	if err != nil {
		return err
	}
	tmp := q.file(m.ID, "state.tmp")
	if err := writeSynced(tmp, sealed); err != nil {
		return err
	}
	if err := os.Rename(tmp, q.file(m.ID, "state")); err != nil {
		return err
	}
	// Without this a power loss can bring back the state from before a
	// delivery began, and the message goes out twice.
	return syncDir(q.dir)
}

func (q *mailQueue) readData(id string) ([]byte, error) {
	b, err := os.ReadFile(q.file(id, "msg"))
	if err != nil {
		return nil, err
	}
	return q.key.Open(b, "mailmsg/"+id)
}

// mailID is the identity of a message: the same sender, recipients and bytes
// are the same message, whenever and however often they arrive.
func mailID(from string, rcpts []string, data []byte) string {
	sorted := slices.Clone(rcpts)
	slices.Sort(sorted)
	h := crypto.NewDigest()
	fmt.Fprintf(h, "%s\x00%s\x00", from, strings.Join(sorted, "\x00"))
	h.Write(data)
	return "msg_" + hex.EncodeToString(h.Sum(nil))[:24]
}

// seen says whether this message was accepted before, or is being taken in by
// another connection right now.
func (q *mailQueue) seen(id string) (accepted, busy bool) {
	q.mu.Lock()
	m, ok := q.msgs[id]
	staged := ok && m.Staged
	q.mu.Unlock()
	if ok {
		return !staged, staged
	}
	var v bool
	return q.g.store.get("mailseen", id, &v), false
}

// stage puts a decided message on disk without making it deliverable. Refused
// recipients stay in the state so that the notice and the control plane can
// say why.
func (q *mailQueue) stage(m *mailMessage, data []byte) error {
	sealed, err := q.key.Seal(data, "mailmsg/"+m.ID)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.msgs[m.ID]; ok {
		return errMailBusy
	}
	m.Staged = true
	if q.used+int64(len(sealed))+64<<10 > q.opt.QueueBytes {
		return errMailFull
	}
	tmp := q.file(m.ID, "msg.tmp")
	if err := writeSynced(tmp, sealed); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, q.file(m.ID, "msg")); err != nil {
		return err
	}
	m.UTF8 = nonASCII(m.Sender)
	for _, r := range m.Recipients {
		m.UTF8 = m.UTF8 || nonASCII(r.Address)
	}
	m.EightBit = hasHighBit(data)
	if err := q.save(m); err != nil {
		_ = os.Remove(q.file(m.ID, "msg"))
		return err
	}
	if st, err := os.Stat(q.file(m.ID, "state")); err == nil {
		q.used += st.Size()
	}
	q.used += int64(len(sealed))
	q.msgs[m.ID] = m
	return nil
}

// activate makes a staged message deliverable, which is the last step before
// the sender is told that it is accepted.
func (q *mailQueue) activate(m *mailMessage) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	m.Staged = false
	if err := q.save(m); err != nil {
		m.Staged = true
		return err
	}
	q.noticesLocked(m)
	select {
	case q.relay.wake <- struct{}{}:
	default:
	}
	return nil
}

// drop forgets a staged message that was not accepted.
func (q *mailQueue) drop(m *mailMessage) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, ext := range []string{"msg", "state"} {
		if st, err := os.Stat(q.file(m.ID, ext)); err == nil {
			q.used -= st.Size()
		}
		_ = os.Remove(q.file(m.ID, ext))
	}
	delete(q.msgs, m.ID)
}

// askAgain opens the next round of a message's hold: a reviewer has to decide,
// whatever was decided before.
func (g *Gateway) askAgain(m *mailMessage) {
	if m.Hold == nil {
		m.Hold = &mailHold{}
	}
	m.Hold.Round++
	m.Hold.At, m.Hold.Expires, m.Hold.Reported, m.Hold.Closed = g.now(), g.now().Add(72*time.Hour), false, false
}

func nonASCII(s string) bool { return hasHighBit([]byte(s)) }

func hasHighBit(b []byte) bool {
	for _, c := range b {
		if c > 127 {
			return true
		}
	}
	return false
}

var syncDir = func(dir string) error {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return nil
}

// remove forgets a finished message.
func (q *mailQueue) removeLocked(m *mailMessage) {
	for _, ext := range []string{"msg", "state"} {
		if st, err := os.Stat(q.file(m.ID, ext)); err == nil {
			q.used -= st.Size()
		}
		_ = os.Remove(q.file(m.ID, ext))
	}
	delete(q.msgs, m.ID)
	_ = q.g.store.put("mailseen", m.ID, true, q.g.now().Add(48*time.Hour))
}

// suppressNotice says that a sender must not get notices: a null sender,
// automatic mail, bulk mail and mail from lists. A notice about a notice, or
// a bounce of a bounce, is how loops start.
func suppressNotice(data []byte, from string) bool {
	if from == "" {
		return true
	}
	msg, err := mail.ReadMessage(bytes.NewReader(data[:min(len(data), 256<<10)]))
	if err != nil {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(msg.Header.Get("Auto-Submitted"))); v != "" && v != "no" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(msg.Header.Get("Precedence"))) {
	case "bulk", "junk", "list", "auto_reply":
		return true
	}
	for _, h := range []string{"X-Datactl-Notice", "List-Id", "List-Unsubscribe", "X-Auto-Response-Suppress"} {
		if msg.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// ours reports whether the sender's address is in one of the organisation's
// own domains. A notice to any other address, which the sender only claims,
// would be backscatter and would tell a stranger who the recipients were.
func (q *mailQueue) ours(m *mailMessage) bool {
	s := q.g.state.Load()
	if s == nil || s.routes[m.Route] == nil {
		return false
	}
	return ownDomain(s.routes[m.Route].channel(), m.Sender)
}

// noticesLocked queues what the sender has to be told.
func (q *mailQueue) noticesLocked(m *mailMessage) {
	if m.Auto || m.Notice {
		return
	}
	for _, kind := range []string{rRefused, rHeld} {
		var rs []mailRecipient
		for _, r := range m.Recipients {
			if r.State == kind {
				rs = append(rs, r)
			}
		}
		if len(rs) > 0 {
			q.notifyLocked(m, kind, rs)
		}
	}
}

func (q *mailQueue) notifyLocked(m *mailMessage, kind string, rs []mailRecipient) {
	key := kind + "|" + strings.Join(func() []string {
		a := make([]string, len(rs))
		for i, r := range rs {
			a[i] = r.Address
		}
		slices.Sort(a)
		return a
	}(), ",")
	if slices.Contains(m.Notified, key) || m.Auto || m.Notice || !q.ours(m) {
		return
	}
	m.Notified = append(m.Notified, key)
	_ = q.save(m)
	body, utf8 := q.noticeBody(m, kind, rs)
	id := "ntc_" + hex.EncodeToString(crypto.HashBytes([]byte(m.ID + "|" + key)))[:24]
	if _, ok := q.msgs[id]; ok {
		return
	}
	data := []byte(body)
	sealed, err := q.key.Seal(data, "mailmsg/"+id)
	if err != nil || q.used+int64(len(sealed)) > q.opt.QueueBytes+(8<<20) {
		return // a notice is best effort; it never blocks mail
	}
	n := &mailMessage{ID: id, Route: m.Route, Sender: "", Received: q.g.now(), Digest: digest(data), Bytes: int64(len(data)), Notice: true, Auto: true, UTF8: utf8, EightBit: hasHighBit(data),
		Recipients: []mailRecipient{{Address: m.Sender, State: rQueued}}}
	if writeSynced(q.file(id, "msg"), sealed) != nil || q.save(n) != nil {
		return
	}
	q.used += int64(len(sealed))
	q.msgs[id] = n
}

// noticeBody writes a notice without content: recipients, the reason and what
// to do. It never repeats the subject or the text of the message.
func (q *mailQueue) noticeBody(m *mailMessage, kind string, rs []mailRecipient) (string, bool) {
	var b strings.Builder
	subject := "Your message was not delivered to all recipients"
	lead := "The following recipients did not get your message because of your organisation's data policy:"
	switch kind {
	case rHeld:
		subject = "Your message is held for review"
		lead = fmt.Sprintf("Your message to the following recipients is held until a reviewer decides, at the latest until %s UTC:", holdEnd(m))
	case rFailed:
		subject = "Your message could not be delivered"
		lead = "The mail system could not deliver your message to the following recipients:"
	case "refused_by_reviewer":
		subject = "A reviewer refused your message"
		lead = "A reviewer decided not to deliver your message to:"
	case rExpired:
		subject = "Your held message was not delivered"
		lead = "The review of your message did not end in time, and it was not delivered to:"
	case rUnknown:
		subject = "Delivery of your message is uncertain"
		lead = "The gateway cannot tell whether your message reached the following recipients. Nobody decided in time whether to send it again, and it was not sent again:"
	}
	host := q.opt.Hostname
	fmt.Fprintf(&b, "From: Mail gateway <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-generated\r\nPrecedence: bulk\r\nX-Datactl-Notice: 1\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
		q.opt.NoticeFrom, m.Sender, subject, q.g.now().Format(time.RFC1123Z), ids.Format("ntc", ids.New()), host)
	b.WriteString(lead + "\r\n\r\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "  %s\r\n    Reason: %s", r.Address, r.Code)
		if r.Message != "" {
			fmt.Fprintf(&b, " - %s", sanitizeLine(r.Message))
		}
		b.WriteString("\r\n")
		if r.Alternative != "" {
			fmt.Fprintf(&b, "    What you can do: %s\r\n", sanitizeLine(r.Alternative))
		}
	}
	fmt.Fprintf(&b, "\r\nYour message is identified by %s. The content of your message is not part of this notice.\r\nThis is an automatic message; do not reply to it.\r\n", m.ID)
	return b.String(), hasHighBit([]byte(b.String()))
}

func holdEnd(m *mailMessage) string {
	if m.Hold == nil {
		return ""
	}
	return m.Hold.Expires.UTC().Format("2006-01-02 15:04")
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 {
			return ' '
		}
		return r
	}, s)
}

// gather returns the recipients that are due now and marks them as sending,
// durably, before anything is sent.
func (q *mailQueue) due(now time.Time) []*mailMessage {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []*mailMessage
	for _, m := range q.msgs {
		for i := range m.Recipients {
			if !m.Staged && m.Recipients[i].State == rQueued && !now.Before(m.Recipients[i].Next) {
				out = append(out, m)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b *mailMessage) int { return a.Received.Compare(b.Received) })
	return out
}

func (q *mailQueue) run(ctx context.Context) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var wg sync.WaitGroup
	busy := map[string]bool{}
	var bmu sync.Mutex
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
		case <-q.relay.wake:
		}
		q.expireHolds()
		for _, m := range q.due(q.g.now()) {
			bmu.Lock()
			if busy[m.ID] {
				bmu.Unlock()
				continue
			}
			busy[m.ID] = true
			bmu.Unlock()
			select {
			case q.sem <- struct{}{}:
			case <-ctx.Done():
				wg.Wait()
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-q.sem }()
				defer func() { bmu.Lock(); delete(busy, m.ID); bmu.Unlock() }()
				q.deliver(ctx, m)
			}()
		}
	}
}

// expireHolds ends holds whose time has come: held mail that nobody decided
// is not delivered.
func (q *mailQueue) expireHolds() {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.g.now()
	for _, m := range q.msgs {
		if m.Staged || m.Hold == nil || now.Before(m.Hold.Expires) {
			continue
		}
		var gone, unsure []mailRecipient
		for i := range m.Recipients {
			switch r := &m.Recipients[i]; r.State {
			case rHeld:
				r.State = rExpired
				r.Code, r.Message = "hold_expired", "Nobody decided in time, so the message was not delivered."
				q.g.recordRecipient(r, "withheld", m.Digest, m.Bytes, "the hold ended without a decision")
				gone = append(gone, *r)
			case rUnknown:
				// Whether the next hop has it is still not known, and the end of
				// the hold does not change that.
				r.State = rExpired
				r.Message = "The gateway does not know whether this message arrived. Nobody decided in time, so it was not sent again."
				q.g.recordRecipient(r, "unknown", m.Digest, m.Bytes, "nobody decided in time; the message was not sent again")
				unsure = append(unsure, *r)
			}
		}
		if len(gone) == 0 && len(unsure) == 0 {
			continue
		}
		outcome := rExpired
		if len(unsure) > 0 {
			outcome = rUnknown
		}
		m.Applied = append(m.Applied, appliedHold{Round: m.Hold.Round, State: outcome})
		// Nothing is left to report about the hold itself, only how it ended.
		m.Hold.Reported, m.Hold.Closed = true, true
		if len(gone) > 0 {
			q.notifyLocked(m, rExpired, gone)
		}
		if len(unsure) > 0 {
			q.notifyLocked(m, rUnknown, unsure)
		}
		_ = q.save(m)
		q.finishLocked(m)
	}
}

// finishLocked removes a message when nothing is left to do for it. A message
// whose hold outcome the control plane has not heard of stays until it has.
func (q *mailQueue) finishLocked(m *mailMessage) {
	for _, r := range m.Recipients {
		if r.State == rQueued || r.State == rSending || r.State == rHeld || r.State == rUnknown {
			return
		}
	}
	// Nothing needs the message any more: its bytes go now, even when the
	// control plane still has to be told how it ended.
	if st, err := os.Stat(q.file(m.ID, "msg")); err == nil {
		q.used -= st.Size()
		_ = os.Remove(q.file(m.ID, "msg"))
	}
	if m.Hold != nil && !m.Hold.Closed && m.Hold.Reported {
		// the outcome of a held message is reported once
		final := "delivered"
		for _, r := range m.Recipients {
			if r.State != rDelivered && r.State != rRefused {
				final = "failed"
			}
		}
		m.Applied = append(m.Applied, appliedHold{Round: m.Hold.Round, State: final})
		m.Hold.Closed = true
		_ = q.save(m)
	}
	if m.Hold != nil && !m.Hold.Reported {
		return
	}
	if len(m.Applied) > 0 {
		return
	}
	q.removeLocked(m)
}

// recordRecipient writes the record of a later stage of one recipient's mail:
// delivered, released, withheld, unknown. It is its own record, so that the
// decision, the acceptance and the delivery stay apart.
func (g *Gateway) recordRecipient(r *mailRecipient, status, dig string, n int64, note string) {
	req := r.Req
	req.ID = ids.Format("req", ids.New())
	req.Context.Time = g.now()
	rel := gatewayctl.Release{Status: status, Digest: dig, Bytes: n, Note: note}
	if err := g.spool.record(gatewayctl.Record{At: req.Context.Time, Request: req, Decision: r.Dec, Release: rel}); err != nil {
		g.log.Error("decision record not stored", "request", req.ID)
	}
}
