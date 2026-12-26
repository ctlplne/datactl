package load

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// scanShare counts only worker execution inside the scheduled traffic window.
// A queued scan or work that continued after the load stopped cannot add overlap.
func scanShare(firstDue time.Time, length time.Duration, scan scanned) float64 {
	if length <= 0 || scan.Started.IsZero() || scan.Finished.IsZero() {
		return 0
	}
	begin, end := firstDue, firstDue.Add(length)
	if scan.Started.After(begin) {
		begin = scan.Started
	}
	if scan.Finished.Before(end) {
		end = scan.Finished
	}
	return max(0, end.Sub(begin).Seconds()/length.Seconds())
}

// An earlier request can finish after the last one scheduled.
func lastCompletion(sent []Sent) time.Time {
	var end time.Time
	for _, x := range sent {
		if at := x.Due.Add(x.Total); x.Total > 0 && at.After(end) {
			end = at
		}
	}
	return end
}

// The scan has its own goroutine. Observe the record drain as soon as traffic
// ends, then join the scan even if observation failed.
func observeDuringScan(other <-chan error, observe func() error) error {
	err := observe()
	if other != nil {
		return errors.Join(err, <-other)
	}
	return err
}

type drainObservation struct {
	elapsed  time.Duration
	complete bool
}

func (s *site) observeDrain(ctx context.Context, started time.Time, sent []Sent) (drainObservation, error) {
	last := lastCompletion(sent)
	if last.IsZero() {
		return drainObservation{}, ctx.Err()
	}
	const limit = 3 * time.Minute
	watch, cancel := context.WithDeadline(ctx, last.Add(limit))
	defer cancel()
	want := float64(2 * len(sent))
	for {
		n, err := s.number(watch, "SELECT count(*)::float8 FROM datactl.decisions WHERE at >= $1", started)
		if err != nil {
			if watch.Err() != nil && ctx.Err() == nil {
				// A drain timeout fails the record check. Keep the latencies.
				return drainObservation{elapsed: time.Since(last)}, nil
			}
			return drainObservation{}, err
		}
		elapsed := time.Since(last)
		if n >= want || elapsed >= limit {
			return drainObservation{elapsed: elapsed, complete: n == want && elapsed <= limit}, nil
		}
		select {
		case <-watch.Done():
			return drainObservation{elapsed: time.Since(last)}, ctx.Err()
		case <-time.After(min(200*time.Millisecond, limit-elapsed)):
		}
	}
}

// recordedRelease is the projection of a persisted gateway record. The
// digest and size belong to the release, not the chain or original content.
type recordedRelease struct {
	action, request, operation, decision, decidedRequest string
	scope, digest                                        string
	sequence, bytes                                      int64
	forwarded                                            bool
	count                                                int
}

type recordIndex struct {
	submits, answers map[string]recordedRelease
	identities       map[string]int
	total            int
}

func newRecordIndex() *recordIndex {
	return &recordIndex{submits: map[string]recordedRelease{}, answers: map[string]recordedRelease{}, identities: map[string]int{}}
}

func (v *recordIndex) add(r recordedRelease) {
	v.total++
	if !r.forwarded || r.scope == "" || r.sequence <= 0 || r.operation == "" || r.request == "" ||
		r.decision == "" || r.decidedRequest != r.request || r.digest == "" || r.bytes <= 0 {
		return
	}
	v.identities[r.request]++
	v.identities[r.decision]++
	switch r.action {
	case "model.submit":
		if r.request != r.operation {
			return
		}
		r.count = v.submits[r.digest].count + 1
		v.submits[r.digest] = r
	case "model.response":
		if r.request == r.operation {
			return
		}
		r.count = v.answers[r.decision].count + 1
		v.answers[r.decision] = r
	}
}

// A prompt digest seen at the model and a decision ID seen at the client
// must identify the same operation, from the same gateway copy and subject.
// Concurrent operations can interleave. Only order within each pair matters.
func (v *recordIndex) compare(sent []Sent) (without, twice int) {
	for _, x := range sent {
		submit, answer := v.submits[x.Digest], v.answers[x.Decision]
		delete(v.submits, x.Digest)
		delete(v.answers, x.Decision)
		if x.Error != "" || x.Status != http.StatusOK || x.Arrived == 0 ||
			submit.count == 0 || answer.count == 0 || submit.bytes != requestSize ||
			answer.digest != x.AppDigest || answer.bytes != x.AppBytes ||
			submit.operation != answer.operation || submit.scope != answer.scope || submit.sequence >= answer.sequence {
			without++
		}
		if x.Arrived > 1 || submit.count > 1 || answer.count > 1 ||
			v.identities[submit.request] > 1 || v.identities[submit.decision] > 1 ||
			v.identities[answer.request] > 1 || v.identities[answer.decision] > 1 {
			twice++
		}
	}
	return without, twice
}
