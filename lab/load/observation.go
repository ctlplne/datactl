package load

import (
	"context"
	"errors"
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

type answerReceipt struct {
	digest string
	count  int
}
type recordIndex struct {
	submits map[string]int
	answers map[string]answerReceipt
	total   int
}

func newRecordIndex() *recordIndex {
	return &recordIndex{submits: map[string]int{}, answers: map[string]answerReceipt{}}
}

func (v *recordIndex) add(action, id, digest string, forwarded bool) {
	v.total++
	if !forwarded || id == "" || digest == "" {
		return
	}
	switch action {
	case "model.submit":
		v.submits[digest]++
	case "model.response":
		v.answers[id] = answerReceipt{digest: digest, count: v.answers[id].count + 1}
	}
}

// Consume the records once. An unrelated extra row cannot take the place
// of a missing receipt, even when both requests present the same header.
func (v *recordIndex) compare(sent []Sent) (without, twice int) {
	for _, x := range sent {
		submit, answer := v.submits[x.Digest], v.answers[x.Decision]
		delete(v.submits, x.Digest)
		delete(v.answers, x.Decision)
		if x.Arrived == 0 || submit == 0 || answer.count == 0 || answer.digest != x.AppDigest {
			without++
		}
		if x.Arrived > 1 || submit > 1 || answer.count > 1 {
			twice++
		}
	}
	return without, twice
}
