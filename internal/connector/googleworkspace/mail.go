package googleworkspace

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type mailLabel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

type message struct {
	ID       string   `json:"id"`
	LabelIDs []string `json:"labelIds"`
	Size     int64    `json:"sizeEstimate"`
	Internal string   `json:"internalDate"`
	Raw      string   `json:"raw"`
	Payload  *struct {
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
	} `json:"payload"`
}

func (s *session) mailScope() string {
	if s.set.mail == MailContent {
		return scopeGmailRead
	}
	return scopeGmailMeta
}

func (s *session) mail(email, path string, q url.Values) call {
	return call{base: apiBases.gmail, path: "/gmail/v1/users/" + url.PathEscape(email) + path, query: q, subject: email, scope: s.mailScope(), why: forPerson}
}

func (s *session) labelID(email, label string) string { return s.id("mail", email, "label", label) }

// mailPage lists one page of a mailbox. The first page is preceded by the
// labels. Each message costs one request for its metadata.
func (s *session) mailPage(ctx context.Context, scope connector.Scope, u unit, tok string, first bool) ([]connector.Object, string, error) {
	var out []connector.Object
	if first {
		var l struct {
			Labels []mailLabel `json:"labels"`
		}
		if err := s.getJSON(ctx, "ListLabels", s.mail(u.email, "/labels", nil), &l); err != nil {
			return nil, "", err
		}
		slices.SortFunc(l.Labels, func(a, b mailLabel) int { return strings.Compare(a.ID, b.ID) })
		for _, x := range l.Labels {
			// The name of a label that a person made is their own words.
			name := x.Name
			if x.Type != "system" && !s.set.subjects {
				name = "label " + x.ID
			}
			out = append(out, connector.Object{
				Ref:    connector.Ref{Account: u.email, Namespace: u.email, ID: s.labelID(u.email, x.ID), Path: u.path() + "/" + name},
				Parent: s.mailboxID(u.email), Kind: "folder", Name: name, State: connector.StatePresent,
				Attributes: map[string]string{"gmail_label": x.ID, "label_type": x.Type},
			})
		}
	}
	q := url.Values{"maxResults": {strconv.Itoa(s.set.pageSize)}, "includeSpamTrash": {"true"}}
	if tok != "" {
		q.Set("pageToken", tok)
	}
	var page struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
		Next string `json:"nextPageToken"`
	}
	if err := s.getJSON(ctx, "ListMessages", s.mail(u.email, "/messages", q), &page); err != nil {
		return nil, "", err
	}
	for _, m := range page.Messages {
		o, err := s.message(ctx, u.email, m.ID)
		if errors.Is(err, connector.ErrNotFound) {
			continue // removed between the listing and the read
		}
		if err != nil {
			return nil, "", err
		}
		if ok, _ := scope.Match(o.Ref.Path); ok {
			out = append(out, o)
		}
	}
	return out, page.Next, nil
}

// message reads what is known about one message: never its body. A message is
// named by its date and Google's identifier. Subject and sender are content;
// they are only asked for when mail_subjects is on.
func (s *session) message(ctx context.Context, email, id string) (connector.Object, error) {
	q := url.Values{"format": {"minimal"}}
	if s.set.subjects {
		q = url.Values{"format": {"metadata"}, "metadataHeaders": {"Subject", "From"}}
	}
	var m message
	if err := s.getJSON(ctx, "GetMessage", s.mail(email, "/messages/"+url.PathEscape(id), q), &m); err != nil {
		return connector.Object{}, err
	}
	o := connector.Object{
		Ref:    connector.Ref{Account: email, Namespace: email, ID: s.id("mail", email, id), Path: "mail/" + email + "/" + id, Revision: "message:" + id},
		Parent: s.mailboxID(email), Kind: "message", Name: "message " + id, Size: m.Size, MediaType: "message/rfc822", Owner: email,
		State: connector.StatePresent, Attributes: map[string]string{"labels": strings.Join(m.LabelIDs, ",")},
	}
	if ms, err := strconv.ParseInt(m.Internal, 10, 64); err == nil {
		o.Created = time.UnixMilli(ms).UTC()
		o.Modified = o.Created
		o.Name = o.Created.Format("2006-01-02 15:04") + " " + id
	}
	if s.set.subjects && m.Payload != nil {
		for _, h := range m.Payload.Headers {
			switch strings.ToLower(h.Name) {
			case "subject":
				o.Name = clip(h.Value, 200)
			case "from":
				o.Attributes["from"] = clip(h.Value, 200)
			}
		}
	}
	return o, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}
