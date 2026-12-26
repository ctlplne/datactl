package load

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// The gateway is measured against a model stand-in that waits a fixed time.
// Requests start on a fixed schedule whether or not earlier ones came back, and
// each is timed from the moment at which it was due, so a slow spell counts
// against every request that it delayed.

const (
	standInDelay = 40 * time.Millisecond
	requestSize  = 4096
	maxInFlight  = 2000
)

type standIn struct {
	URL    string
	server *http.Server
	mu     sync.Mutex
	seen   map[string]served // by the marker of the request
}

type served struct {
	took   time.Duration
	digest string // of the body that arrived
	times  int
}

const marker = "load-request-"

func startStandIn() (*standIn, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &standIn{URL: "http://" + l.Addr().String(), seen: map[string]served{}}
	s.server = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(s.answer)}
	go func() { _ = s.server.Serve(l) }()
	return s, nil
}

func (s *standIn) answer(w http.ResponseWriter, r *http.Request) {
	begin := time.Now()
	body, err := io.ReadAll(io.LimitReader(r.Body, requestSize+1))
	key := markerOf(string(body))
	// Count every arrival, including an interrupted or modified duplicate.
	s.mu.Lock()
	x := s.seen[key]
	x.times++
	s.seen[key] = x
	s.mu.Unlock()
	if err != nil || !originalPrompt(key, body) {
		http.Error(w, "unexpected prompt", http.StatusBadRequest)
		return
	}
	select {
	case <-time.After(standInDelay):
	case <-r.Context().Done():
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"id":"cmpl-`+key+`","object":"chat.completion","model":"stand-in","choices":[{"index":0,"message":{"role":"assistant","content":"The plan is on schedule."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":6,"total_tokens":1006}}`)
	digest := crypto.Digest(body)
	s.mu.Lock()
	x = s.seen[key]
	x.took, x.digest = time.Since(begin), digest
	s.seen[key] = x
	s.mu.Unlock()
}

// Rebuild the scheduled message from its run and ordinal. Echoing a marker
// alone cannot prove that the gateway delivered the 4 KiB prompt intact.
func originalPrompt(key string, body []byte) bool {
	if len(body) != requestSize || len(key) != len(marker)+12 || !strings.HasPrefix(key, marker) {
		return false
	}
	suffix := key[len(marker):]
	for _, c := range suffix[:2] {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	n, err := strconv.Atoi(suffix[3:])
	if err != nil || n < 0 {
		return false
	}
	want, bytesSent := prompt(suffix[:2], n)
	return key == want && bytes.Equal(body, bytesSent)
}

func markerOf(body string) string {
	i := strings.Index(body, marker)
	if i < 0 {
		return ""
	}
	return body[i:min(len(body), i+len(marker)+12)]
}

func (s *standIn) close() { _ = s.server.Close() }

// prompt is a request body of exactly requestSize bytes of ordinary words.
func prompt(run string, n int) (key string, body []byte) {
	key = marker + run + fmt.Sprintf("-%09d", n)
	key = key[:len(marker)+12]
	head := `{"model":"stand-in","messages":[{"role":"user","content":"` + key + " "
	const tail = `"}]}`
	var b strings.Builder
	b.WriteString(head)
	for i := n; b.Len() < requestSize; i++ {
		b.WriteString(words[i%len(words)])
		b.WriteByte(' ')
	}
	return key, append([]byte(b.String()[:requestSize-len(tail)]), tail...)
}

// Sent is one request of the load with what happened to it.
type Sent struct {
	Key       string
	Due       time.Time     // scheduled start, independent of delivery
	Queue     time.Duration // due to sent
	Total     time.Duration // due to the whole answer read
	StandIn   time.Duration
	Status    int
	Decision  string // the decision on the answer, from its header
	Digest    string // of the body as the model received it
	AppBytes  int64  // serialized body accepted by the application
	AppDigest string // of the answer the application actually received
	Arrived   int    // how often the model received it
	Error     string
}

// drive sends rate requests a second for a time and returns every one.
func drive(ctx context.Context, url, token, run string, rate int, d time.Duration, model *standIn) []Sent {
	n := int(d.Seconds() * float64(rate))
	out := make([]Sent, n)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConns: 512, MaxIdleConnsPerHost: 512}}
	defer client.CloseIdleConnections()
	var wg sync.WaitGroup
	free := make(chan struct{}, maxInFlight)
	start := time.Now().Add(100 * time.Millisecond)
	for i := range n {
		due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
		if wait := time.Until(due); wait > 0 {
			select {
			case <-ctx.Done():
				wg.Wait()
				return out[:i]
			case <-time.After(wait):
			}
		}
		key, body := prompt(run, i)
		out[i].Key, out[i].Due = key, due
		select {
		case free <- struct{}{}:
		default:
			out[i].Error = "not sent: " + strconv.Itoa(maxInFlight) + " requests were still open"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-free }()
			x := &out[i]
			x.Queue = time.Since(due)
			if err := send(ctx, client, url, token, body, x); err != nil {
				x.Error = err.Error()
			}
			x.Total = time.Since(due)
		}()
	}
	wg.Wait()
	model.mu.Lock()
	defer model.mu.Unlock()
	for i := range out {
		s := model.seen[out[i].Key]
		out[i].StandIn, out[i].Digest, out[i].Arrived = s.took, s.digest, s.times
	}
	return out
}

func send(ctx context.Context, c *http.Client, url, token string, body []byte, x *Sent) error {
	if x.Key == "" {
		// The readiness probe, unlike scheduled traffic, has no entry yet.
		x.Key = markerOf(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	x.Status, x.Decision = resp.StatusCode, resp.Header.Get("Datactl-Decision")
	if resp.StatusCode != http.StatusOK {
		var p struct {
			Datactl struct{ Code string } `json:"datactl"`
		}
		_ = json.Unmarshal(raw, &p)
		return errors.New("status " + strconv.Itoa(resp.StatusCode) + " " + p.Datactl.Code)
	}
	var answer struct {
		ID      string
		Choices []struct {
			Message struct{ Role, Content string }
		}
	}
	if x.Key == "" || len(raw) > 1<<20 || json.Unmarshal(raw, &answer) != nil || answer.ID != "cmpl-"+x.Key || len(answer.Choices) != 1 ||
		answer.Choices[0].Message.Role != "assistant" || answer.Choices[0].Message.Content != "The plan is on schedule." {
		return errors.New("the application did not receive the expected model answer")
	}
	x.AppBytes = int64(len(raw))
	x.AppDigest = crypto.Digest(raw)
	return nil
}

// latency reports the percentiles of one run of traffic.
func latency(r *Result, prefix string, sent []Sent) (failed int) {
	var total, standin, queue, added []time.Duration
	// Only otherwise complete pairs can be latency samples. A partial pair
	// already counts as an error and cannot displace a matched sample.
	paired := func(x Sent) bool { return x.Error == "" && x.Arrived == 1 && x.Digest != "" && x.Decision != "" }
	requests, decisions := map[string]int{}, map[string]int{}
	for _, x := range sent {
		if paired(x) {
			requests[x.Digest]++
			decisions[x.Decision]++
		}
	}
	for _, x := range sent {
		if !paired(x) || requests[x.Digest] != 1 || decisions[x.Decision] != 1 {
			failed++
			continue
		}
		total, standin, queue, added = append(total, x.Total), append(standin, x.StandIn), append(queue, x.Queue), append(added, x.Total-x.StandIn)
	}
	how := fmt.Sprintf("every one of %d answered requests of %d bytes, timed from the moment it was due", len(total), requestSize)
	for _, m := range []struct {
		name string
		d    []time.Duration
		how  string
	}{
		{"added", added, how + ", minus the time the stand-in measured for itself; includes queue, network, decision, recording and answer"},
		{"total", total, how},
		{"standin", standin, fmt.Sprintf("measured inside the stand-in, which waits %s", standInDelay)},
		{"queue", queue, how + ", until the load generator sent it"},
	} {
		if len(m.d) == 0 {
			continue // no samples, so no percentile can meet a target
		}
		ms := sortedMillis(m.d)
		for _, p := range []float64{50, 95, 99, 100} {
			name := fmt.Sprintf("p%g", p)
			if p == 100 {
				name = "max"
			}
			id := prefix + "." + m.name + "." + name
			if m.name == "added" && p == 99 {
				r.target(id, percentile(ms, p), "ms", m.how, 50)
				continue
			}
			r.metric(id, percentile(ms, p), "ms", m.how)
		}
	}
	r.metric(prefix+".requests", float64(len(sent)), "requests", "scheduled at a fixed rate")
	r.metric(prefix+".errors", float64(failed), "requests", "missing or duplicate delivery or decision, failure or incorrect answer")
	return failed
}
