package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Headers of a signed webhook.
const (
	HeaderSignature         = "Datactl-Signature"
	HeaderSignaturePrevious = "Datactl-Signature-Previous"
	HeaderMessageID         = "Datactl-Message-Id"
	HeaderReceipt           = "Datactl-Receipt"
	signatureTolerance      = 5 * time.Minute
)

// WebhookPayload is the JSON body of a signed webhook.
type WebhookPayload struct {
	ID         string    `json:"id" doc:"Stable across attempts; drop a message whose id you have seen"`
	Time       time.Time `json:"time"`
	Type       string    `json:"type"`
	Event      string    `json:"event" enum:"notify,acknowledge,resolve"`
	To         []string  `json:"to,omitempty" doc:"Addresses of the person, on a personal channel only"`
	Subject    string    `json:"subject"`
	Text       string    `json:"text"`
	Link       string    `json:"link,omitempty"`
	URL        string    `json:"url,omitempty"`
	Ref        Ref       `json:"ref"`
	Severity   string    `json:"severity"`
	ReceiptURL string    `json:"receipt_url,omitempty"`
}

// ReceiptBody is the text that a receipt signs. Receivers sign it with the
// shared secret to confirm that they have the message.
func ReceiptBody(messageID string) []byte { return []byte("receipt:" + messageID) }

// httpJob is what an HTTP-based channel needs to send one message.
type httpJob struct {
	kind      string
	set       Settings
	secrets   map[string]string
	previous  string // the signing secret before a rotation, while it still works
	rawURL    string
	delivery  Delivery
	text      string
	created   time.Time
	publicURL string // console address; may be empty
	receipt   string // callback address for receipts; may be empty
	to        []string
}

func (j httpJob) absolute() string {
	if j.delivery.Link == "" || j.publicURL == "" {
		return ""
	}
	return strings.TrimRight(j.publicURL, "/") + strings.ReplaceAll(j.delivery.Link, "|", "%7C")
}

func (s *Service) sendHTTP(ctx context.Context, d destination, j httpJob) outcome {
	now := s.now()
	var body []byte
	hdr := http.Header{"Content-Type": {"application/json"}}
	rawURL := j.rawURL
	switch j.kind {
	case KindWebhook:
		body, _ = json.Marshal(WebhookPayload{ID: j.delivery.ID, Time: j.created, Type: "datactl.notification", Event: j.delivery.Event, To: j.to, Subject: j.delivery.Subject, Text: j.text,
			Link: j.delivery.Link, URL: j.absolute(), Ref: j.delivery.Ref, Severity: j.delivery.Severity, ReceiptURL: j.receipt})
		secret := []byte(j.secrets["signing"])
		hdr.Set(HeaderSignature, crypto.WebhookSignature(secret, now, body))
		if j.previous != "" {
			hdr.Set(HeaderSignaturePrevious, crypto.WebhookSignature([]byte(j.previous), now, body))
		}
		hdr.Set(HeaderMessageID, j.delivery.ID)
	case KindSlack:
		body = slackBody(j)
		rawURL = j.secrets["url"]
	case KindTeams:
		body = teamsBody(j)
		rawURL = j.secrets["url"]
	case KindPagerDuty:
		body = pagerDutyBody(j)
		rawURL = j.set.URL
	}
	res, err := s.post(ctx, d, rawURL, hdr, body)
	if err != nil {
		return classifyConn(err)
	}
	o := classifyHTTP(res, now)
	if o.accepted && j.kind == KindWebhook {
		if verifyReceipt(res.header.Get(HeaderReceipt), j.delivery.ID, j.secrets["signing"], j.previous, now) {
			o.confirmed = "response"
		}
	}
	return o
}

// verifyReceipt checks a receipt against the current secret and, during a
// rotation, the previous one.
func verifyReceipt(header, messageID, current, previous string, now time.Time) bool {
	if header == "" {
		return false
	}
	for _, secret := range []string{current, previous} {
		if secret == "" {
			continue
		}
		if crypto.VerifyWebhookSignature([]byte(secret), header, ReceiptBody(messageID), now, signatureTolerance) == nil {
			return true
		}
	}
	return false
}

// AcceptReceipt records that a webhook receiver confirmed a message. The
// receiver proves it with the shared secret, so the operation needs no
// sign-in. It is safe to call again.
func (s *Service) AcceptReceipt(ctx context.Context, tenant, id ids.UUID, header string) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var channel string
		var state string
		err := tx.QueryRow(ctx, "SELECT channel_id::text, state FROM notify_deliveries WHERE id = $1 AND channel_id IS NOT NULL FOR UPDATE", id.String()).Scan(&channel, &state)
		if db.IsNoRows(err) {
			return ErrReceipt
		}
		if err != nil {
			return err
		}
		ch, err := ids.ParseUUID(channel)
		if err != nil {
			return err
		}
		c, err := s.loadChannel(ctx, tx, ch)
		if err != nil || c.Kind != KindWebhook {
			return ErrReceipt
		}
		cur, _, err := s.secret(ctx, tx, tenant, ch, "signing")
		if err != nil {
			return err
		}
		var prev string
		if c.PreviousSecretUntil != nil && c.PreviousSecretUntil.After(s.now()) {
			prev, _, err = s.secret(ctx, tx, tenant, ch, "signing_previous")
			if err != nil {
				return err
			}
		}
		if !verifyReceipt(header, ids.Format("ntf", id), cur, prev, s.now()) {
			return ErrReceipt
		}
		if state == Delivered || state == Read {
			return nil
		}
		// Whatever we believed before, the receiver says it has the message.
		if _, err := tx.Exec(ctx, `UPDATE notify_deliveries SET state = 'delivered', delivered_at = $2, accepted_at = COALESCE(accepted_at, $2), confirmed_by = 'callback',
			next_attempt_at = NULL, failed_at = NULL, expired_at = NULL, error_code = '', error_text = '' WHERE id = $1`, id.String(), s.now()); err != nil {
			return err
		}
		return s.result(ctx, tx, tenant, id)
	})
}

// ReceiptURL is the callback address that receivers are told about.
func (s *Service) receiptURL(tenant, id ids.UUID) string {
	if s.PublicURL == "" {
		return ""
	}
	return strings.TrimRight(s.PublicURL, "/") + "/api/v1/notify/receipts/" + ids.Format("ten", tenant) + "/" + ids.Format("ntf", id)
}
