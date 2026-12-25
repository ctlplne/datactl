package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/version"
)

type auditEntry struct {
	ID     string `json:"id"`
	Date   int64  `json:"date_create"`
	Action string `json:"action"`
	Actor  struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"actor"`
	Entity struct {
		Type string `json:"type"`
		File struct {
			ID string `json:"id"`
		} `json:"file"`
		Channel struct {
			ID string `json:"id"`
		} `json:"channel"`
	} `json:"entity"`
	Context struct {
		IP    string `json:"ip_address"`
		Agent string `json:"ua"`
	} `json:"context"`
}

type auditAnswer struct {
	Entries []auditEntry `json:"entries"`
	Meta    struct {
		Next string `json:"next_cursor"`
	} `json:"response_metadata"`
}

// audited are the actions that say something about use or exposure of data,
// and what they mean.
var audited = map[string]struct{ action, outcome string }{
	"file_downloaded":          {"read", "success"},
	"file_download_blocked":    {"read", "denied"},
	"public_channel_preview":   {"read", "success"},
	"file_public_link_created": {"share", "success"},
	"file_public_link_revoked": {"share", "success"},
	"user_channel_join":        {"share", "success"},
	"guest_channel_join":       {"share", "success"},
	"guest_channel_leave":      {"share", "success"},
}

func (s *session) auditPage(ctx context.Context, params url.Values) (auditAnswer, error) {
	var out auditAnswer
	// "up to 50 calls per minute" across the organisation.
	if err := s.pace(ctx, "audit", tier3); err != nil {
		return out, err
	}
	tok, err := s.token(ctx, "audit_token")
	if err != nil {
		return out, err
	}
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
		req, err := http.NewRequest(http.MethodGet, hosts.audit+"/audit/v1/logs?"+params.Encode(), nil)
		if err != nil {
			return nil, errors.New("slack: the request could not be built")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		return req, nil
	})
	if err != nil {
		return out, fmt.Errorf("slack audit log: %w", err)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return out, fmt.Errorf("slack audit log: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return out, fmt.Errorf("slack audit log: %w", ErrCredential)
	case http.StatusForbidden:
		return out, fmt.Errorf("slack audit log: %w", connector.ErrDenied)
	case http.StatusTooManyRequests:
		return out, fmt.Errorf("slack audit log: %w", ErrThrottled)
	default:
		return out, fmt.Errorf("slack audit log: unexpected answer (http %d)", resp.StatusCode)
	}
	if json.Unmarshal(b, &out) != nil || out.Entries == nil {
		return out, errors.New("slack audit log: the answer could not be parsed")
	}
	return out, nil
}

// ReadActivity reports who downloaded, previewed or shared what, from the Audit
// Logs API, which only Enterprise Grid organisations have. The log is newest
// first, so all of it since the last time is read.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if !s.set.activity {
		return since, fmt.Errorf("%w: the audit log is not switched on; it needs Enterprise Grid", connector.ErrDenied)
	}
	account, err := s.account(ctx)
	if err != nil {
		return since, err
	}
	params := url.Values{"limit": {"1000"}}
	if !since.IsZero() {
		params.Set("oldest", strconv.FormatInt(since.Unix()+1, 10))
	}
	through := since
	for range maxPages {
		a, err := s.auditPage(ctx, params)
		if err != nil {
			return since, err
		}
		for _, e := range a.Entries {
			at := time.Unix(e.Date, 0).UTC()
			if at.After(through) {
				through = at
			}
			what, ok := audited[e.Action]
			if !ok || e.Actor.User.ID == "" {
				continue
			}
			var resource string
			switch {
			case e.Entity.File.ID != "":
				resource = id(account, "file", e.Entity.File.ID)
			case e.Entity.Channel.ID != "":
				resource = id(account, "channel", e.Entity.Channel.ID)
			default:
				continue
			}
			if err := emit(connector.Activity{At: at, Principal: userID(e.Actor.User.ID), Resource: resource, Action: what.action, Outcome: what.outcome, Native: e.Action,
				Client: e.Context.Agent, Address: e.Context.IP}); err != nil {
				return since, err
			}
		}
		if a.Meta.Next == "" {
			return through, nil
		}
		params.Set("cursor", a.Meta.Next)
	}
	return since, errors.New("slack audit log: too many pages")
}
