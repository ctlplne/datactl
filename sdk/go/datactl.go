// Package datactl is a small client of the datactl decision API, version 1.
// It has no dependencies. An application asks the gateway whether it may send
// some content to a destination, sends exactly the bytes the answer covers,
// and reports what happened.
package datactl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one gateway.
type Client struct {
	BaseURL string       // for example https://gateway.internal:8480
	Token   string       // the application's token, dctl_svc_…
	Grant   string       // optional task grant, sent as Datactl-Grant
	HTTP    *http.Client // http.DefaultClient with a timeout when nil
}

// Destination names where content goes: a registered destination or a host.
type Destination struct {
	ID   string `json:"id,omitempty"`
	Host string `json:"host,omitempty"`
}

// Request asks for a decision. Send exactly one of Text, Record and File, or
// use DecideStream for content that is only bytes.
type Request struct {
	Action        string      `json:"action"`
	Destination   Destination `json:"destination"`
	Purpose       string      `json:"purpose,omitempty"`
	Resource      *Resource   `json:"resource,omitempty"`
	ActingFor     string      `json:"acting_for,omitempty"`
	Justification string      `json:"justification,omitempty"`
	Content       Content     `json:"content"`
	// IdempotencyKey makes a retry return the same decision.
	IdempotencyKey string `json:"-"`
}

// Resource names what is sent.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Content is the inline content of a request.
type Content struct {
	Text           string          `json:"text,omitempty"`
	Record         json.RawMessage `json:"record,omitempty"`
	File           *File           `json:"file,omitempty"`
	Records        *int64          `json:"records,omitempty"`
	UniqueSubjects *int64          `json:"unique_subjects,omitempty"`
}

// File is a file with its bytes in base64.
type File struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

// Decision is the answer of the gateway. Classes carry counts, never values.
type Decision struct {
	Schema string `json:"schema"`
	// Enforced is false when the deployment only observes. Nil, from an answer
	// that does not say, means enforced.
	Enforced   *bool  `json:"enforced"`
	DecisionID string `json:"decision_id"`
	Outcome    string `json:"outcome"`
	Mode       string `json:"mode"`
	Reason     struct {
		Code    string `json:"code"`
		Rule    string `json:"rule"`
		Message string `json:"message"`
	} `json:"reason"`
	Alternative string `json:"alternative"`
	Policy      struct {
		Revision int64 `json:"revision"`
	} `json:"policy"`
	Inspection string `json:"inspection"`
	Classes    []struct {
		Class string `json:"class"`
		Tier  string `json:"tier"`
		Count int64  `json:"count"`
	} `json:"classes"`
	Content *struct {
		Text string `json:"text"`
	} `json:"content"`
	Digest    string    `json:"digest"`
	Verdict   string    `json:"verdict"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Observing reports that the deployment records decisions without enforcing
// them: the application proceeds whatever the outcome.
func (d *Decision) Observing() bool { return d.Enforced != nil && !*d.Enforced }

// Allowed reports whether the content may be sent now.
func (d *Decision) Allowed() bool {
	if d.Observing() {
		return true
	}
	return d.Verdict != "" && (d.Outcome == "allow" || d.Outcome == "allow_with_obligations")
}

// Error is a problem answered by the gateway.
type Error struct {
	Status int
	Code   string
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("datactl: %d %s: %s", e.Status, e.Code, e.Detail) }

// Digest returns the digest form that the API uses.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, header map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if c.Grant != "" {
		req.Header.Set("Datactl-Grant", c.Grant)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(raw, &p)
		return &Error{resp.StatusCode, p.Code, p.Detail}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Decide asks whether the content may be sent.
func (c *Client) Decide(ctx context.Context, r Request) (*Decision, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Content-Type": "application/json"}
	if r.IdempotencyKey != "" {
		h["Idempotency-Key"] = r.IdempotencyKey
	}
	var d Decision
	return &d, c.do(ctx, http.MethodPost, "/v1/decisions", bytes.NewReader(b), h, &d)
}

// DecideStream asks about content that is a stream of bytes, such as a file.
func (c *Client) DecideStream(ctx context.Context, r Request, name string, body io.Reader) (*Decision, error) {
	meta, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Datactl-Request": base64.RawURLEncoding.EncodeToString(meta), "Datactl-Filename": url.PathEscape(name), "Content-Type": "application/octet-stream"}
	if r.IdempotencyKey != "" {
		h["Idempotency-Key"] = r.IdempotencyKey
	}
	var d Decision
	return &d, c.do(ctx, http.MethodPost, "/v1/decisions/stream", body, h, &d)
}

// VerdictCheck is what a verdict is checked against.
type VerdictCheck struct {
	Verdict     string `json:"verdict"`
	Digest      string `json:"digest"`
	Destination string `json:"destination"`
	Action      string `json:"action"`
	Purpose     string `json:"purpose,omitempty"`
}

// VerdictResult says whether a verdict holds.
type VerdictResult struct {
	Valid   bool   `json:"valid"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CheckVerdict asks the gateway whether the verdict still covers these bytes,
// this destination and this action, for this application.
func (c *Client) CheckVerdict(ctx context.Context, q VerdictCheck) (*VerdictResult, error) {
	b, _ := json.Marshal(q)
	var v VerdictResult
	return &v, c.do(ctx, http.MethodPost, "/v1/verdicts/check", bytes.NewReader(b), map[string]string{"Content-Type": "application/json"}, &v)
}

// Receipt reports what happened to a transfer.
type Receipt struct {
	DecisionID     string `json:"decision_id"`
	Status         string `json:"status"` // sent, refused_by_receiver or failed
	Digest         string `json:"digest,omitempty"`
	ReceiverStatus int    `json:"receiver_status,omitempty"`
}

// SendReceipt tells the gateway what became of a decision.
func (c *Client) SendReceipt(ctx context.Context, r Receipt) error {
	b, _ := json.Marshal(r)
	return c.do(ctx, http.MethodPost, "/v1/receipts", bytes.NewReader(b), map[string]string{"Content-Type": "application/json"}, nil)
}

// ErrNotAllowed is returned by Transfer when the policy does not allow the
// content. The Decision it returns says why.
var ErrNotAllowed = errors.New("datactl: the policy does not allow this transfer")

// Transfer wraps an upload. It streams the content to the gateway for a
// decision, checks the verdict for the bytes that will be sent, calls send
// only when everything holds, and reports the result. send receives the exact
// bytes and returns the status the receiver answered with. When the policy
// minimises the content, the minimised bytes are what send gets. In a
// deployment that only observes, nothing is held back.
func (c *Client) Transfer(ctx context.Context, r Request, data []byte, send func(ctx context.Context, data []byte) (int, error)) (*Decision, error) {
	r.Content = Content{}
	d, err := c.DecideStream(ctx, r, "transfer", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if !d.Allowed() {
		return d, ErrNotAllowed
	}
	out := data
	if d.Content != nil {
		out = []byte(d.Content.Text)
	}
	if !d.Observing() {
		host := r.Destination.ID
		if host == "" {
			host = r.Destination.Host
		}
		v, err := c.CheckVerdict(ctx, VerdictCheck{Verdict: d.Verdict, Digest: Digest(out), Destination: host, Action: r.Action, Purpose: r.Purpose})
		if err != nil {
			return d, err
		}
		if !v.Valid {
			return d, fmt.Errorf("datactl: the verdict does not hold (%s)", v.Code)
		}
	}
	status, sendErr := send(ctx, out)
	rc := Receipt{DecisionID: d.DecisionID, Digest: Digest(out), ReceiverStatus: status, Status: "sent"}
	switch {
	case sendErr != nil:
		rc.Status = "failed"
	case status >= 300:
		rc.Status = "refused_by_receiver"
	}
	if err := c.SendReceipt(ctx, rc); err != nil && sendErr == nil {
		return d, fmt.Errorf("datactl: the transfer happened, the receipt did not arrive: %w", err)
	}
	return d, sendErr
}
