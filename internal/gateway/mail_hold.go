package gateway

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// Held mail waits on the gateway. The control plane learns metadata: who sent
// it to whom, the classes and the reason. A reviewer's decision comes back
// with the next exchange and is carried out here. When the control plane is
// away, held mail stays held until its time runs out; it is never released
// for lack of an answer.

func (g *Gateway) mailSync(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// Often while something is held or still to be said, and otherwise as
		// often as the gateway reports anyway.
		every := syncIdle
		if g.mail.q.waiting() {
			every = syncOpen
		}
		if time.Since(last) < every {
			continue
		}
		last = time.Now()
		if err := g.mailSyncOnce(ctx); err != nil && ctx.Err() == nil {
			g.log.Debug("held mail waits for the control plane", "error", err)
		}
	}
}

const (
	syncOpen     = 2 * time.Second
	syncIdle     = 15 * time.Second // the interval of the gateway's heartbeat
	maxSyncBatch = 500
)

// waiting reports whether a reviewer's decision may be on its way or the
// control plane has something to hear.
func (q *mailQueue) waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, m := range q.msgs {
		if len(m.Applied) > 0 || m.Hold != nil && slices.ContainsFunc(m.Recipients, func(r mailRecipient) bool { return r.State == rHeld || r.State == rUnknown }) {
			return true
		}
	}
	return false
}

func (g *Gateway) mailSyncOnce(ctx context.Context) error {
	q := g.mail.q
	in := gatewayctl.MailSync{Copy: g.spool.identity(), Holds: []gatewayctl.MailHoldReport{}, Applied: []gatewayctl.MailApplied{}}
	// What goes into this exchange is noted, so that only that is marked as
	// told: what does not fit goes next time.
	type sent struct {
		m       *mailMessage
		applied int
		round   int // the round of the hold that was reported, zero for none
	}
	var batch []sent
	q.mu.Lock()
	for _, m := range q.msgs {
		if m.Staged || m.Hold == nil && len(m.Applied) == 0 {
			continue
		}
		sn := sent{m: m}
		if m.Hold != nil && !m.Hold.Reported && len(in.Holds) < maxSyncBatch {
			var rs []gatewayctl.MailRecipient
			var first *mailRecipient
			for i := range m.Recipients {
				r := &m.Recipients[i]
				if r.State == rHeld || r.State == rUnknown {
					rs = append(rs, gatewayctl.MailRecipient{Address: r.Address, State: r.State, Code: r.Code})
					if first == nil {
						first = r
					}
				}
			}
			if first != nil {
				in.Holds = append(in.Holds, gatewayctl.MailHoldReport{Round: m.Hold.Round, MessageID: m.ID, Route: m.Route, Sender: m.Sender, Recipients: rs, Classes: m.Classes, MaxTier: m.MaxTier,
					Code: first.Code, RuleID: first.Rule, DecisionID: first.Decision, Bytes: m.Bytes, NeedsOther: first.NeedsOther, HeldAt: m.Hold.At, ExpiresAt: m.Hold.Expires})
				sn.round = m.Hold.Round
			}
		}
		if n := len(m.Applied); n > 0 && len(in.Applied)+n <= maxSyncBatch {
			for _, a := range m.Applied {
				in.Applied = append(in.Applied, gatewayctl.MailApplied{Round: a.Round, MessageID: m.ID, Outcome: a.State})
			}
			sn.applied = n
		}
		if sn.round > 0 || sn.applied > 0 {
			batch = append(batch, sn)
		}
	}
	q.mu.Unlock()
	var out gatewayctl.MailCommands
	if _, err := g.call(ctx, http.MethodPost, "/api/v1/gateway/mail-holds/sync", in, &out); err != nil {
		return err
	}
	q.mu.Lock()
	for _, sn := range batch {
		if sn.round > 0 && sn.m.Hold != nil && sn.m.Hold.Round == sn.round {
			sn.m.Hold.Reported = true
		}
		if sn.applied > 0 && len(sn.m.Applied) >= sn.applied {
			sn.m.Applied = sn.m.Applied[sn.applied:]
		}
		_ = q.save(sn.m)
		q.finishLocked(sn.m)
	}
	q.mu.Unlock()
	for _, c := range out.Commands {
		q.apply(c)
	}
	return nil
}

// size counts the messages that the queue still keeps: to be delivered, held,
// or with an outcome that the control plane has not heard.
func (q *mailQueue) size() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.msgs)
}

// apply carries out the decision of a reviewer. A decision for mail that is no
// longer held does nothing.
func (q *mailQueue) apply(c gatewayctl.MailCommand) {
	g := q.g
	q.mu.Lock()
	defer q.mu.Unlock()
	m := q.msgs[c.MessageID]
	// A decision holds for the round it was made about, no other.
	// Nor after the hold has ended: a gateway that was away a long time must
	// not send old mail on a decision that waited for it.
	if m == nil || m.Staged || m.Hold == nil || c.Round != m.Hold.Round || c.Action != "drop" && !g.now().Before(m.Hold.Expires) {
		return
	}
	var refused []mailRecipient
	changed := false
	for i := range m.Recipients {
		r := &m.Recipients[i]
		if r.State != rHeld && r.State != rUnknown {
			continue
		}
		changed = true
		r.By = c.By
		switch c.Action {
		case "release":
			wasUnknown := r.State == rUnknown
			r.State, r.Next = rQueued, g.now()
			note := "released by a reviewer"
			if wasUnknown {
				note = "sent again on a reviewer's decision after an unknown outcome"
			}
			g.recordRecipient(r, "released", m.Digest, m.Bytes, note)
		case "drop":
			// Another copy holds the same message and carries the decision out:
			// this one forgets it, and says nothing to anybody.
			r.State, r.Code, r.Message = rSettled, "settled_elsewhere", ""
			g.recordRecipient(r, "withheld", m.Digest, m.Bytes, "another copy of the gateway holds the same message and carries out the decision")
		default:
			r.State, r.Code, r.Message = rRefused, "refused_by_reviewer", "A reviewer refused this message."
			g.recordRecipient(r, "withheld", m.Digest, m.Bytes, "refused by a reviewer")
			refused = append(refused, *r)
		}
	}
	if !changed {
		return
	}
	outcome := map[string]string{"release": "released", "drop": "settled"}[c.Action]
	if outcome == "" {
		outcome = "refused"
	}
	m.Applied = append(m.Applied, appliedHold{Round: m.Hold.Round, State: outcome})
	m.Hold.Reported = true                // the control plane knows; only the outcome is left to say
	m.Hold.Closed = c.Action != "release" // a released message ends when it is delivered
	if len(refused) > 0 {
		q.notifyLocked(m, "refused_by_reviewer", refused)
	}
	_ = q.save(m)
	select {
	case q.relay.wake <- struct{}{}:
	default:
	}
}
