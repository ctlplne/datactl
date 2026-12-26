package privacy

// The two pages that need no account: a small form to make a request and the
// download of a package. Both are plain HTML without scripts, bounded and
// rate limited, and the form answers the same whoever writes.

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const (
	perAddress   = 5   // submissions or codes of one address in an hour
	maxWaiting   = 200 // requests from the form that nobody has looked at
	maxFormBytes = 16 << 10
	maxAddresses = 10_000
)

// limiter counts per address in memory. When it is full it forgets everything,
// which lets through a little more and never grows.
type limiter struct {
	mu    sync.Mutex
	since time.Time
	n     map[string]int
}

func (l *limiter) allow(who string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n == nil || now.Sub(l.since) > time.Hour || len(l.n) >= maxAddresses {
		l.n, l.since = map[string]int{}, now
	}
	l.n[who]++
	return l.n[who] <= perAddress
}

var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title></head>
<body><main><h1>{{.Title}}</h1>
{{if .Message}}<p role="status">{{.Message}}</p>{{end}}
{{if .Form}}{{if .Notice}}<p>{{.Notice}}</p>{{end}}
<form method="post">
<p><label for="kind">What do you ask for?</label><br><select id="kind" name="kind">
<option value="access">A copy of my data</option><option value="correction">Correct my data</option><option value="export">My data in a portable form</option>
<option value="objection">Stop using my data</option><option value="restriction">Restrict the use of my data</option><option value="deletion">Delete my data</option><option value="appeal">Appeal a decision</option></select></p>
<p><label for="name">Your name</label><br><input id="name" name="name" required maxlength="200" autocomplete="name"></p>
<p><label for="email">Your e-mail address</label><br><input id="email" name="email" type="email" required maxlength="320" autocomplete="email"></p>
<p><label for="number">Customer number, if you have one</label><br><input id="number" name="customer_number" maxlength="100"></p>
<p><label for="message">Anything that helps us</label><br><textarea id="message" name="message" maxlength="4000" rows="6" cols="40"></textarea></p>
<p><button type="submit">Send</button></p></form>{{end}}
{{if .Download}}<form method="post"><input type="hidden" name="t" value="{{.Token}}">
<p><label for="code">The code that you received separately</label><br><input id="code" name="code" required maxlength="40" autocomplete="one-time-code"></p>
<p><button type="submit">Download</button></p></form>{{end}}
</main></body></html>
`))

type pageData struct {
	Title, Message, Notice, Token string
	Form, Download                bool
}

func show(w http.ResponseWriter, status int, d pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_ = page.Execute(w, d)
}

// Public serves the pages below /public/privacy/.
func (s *Service) Public() http.Handler {
	forms, codes := &limiter{}, &limiter{}
	mux := http.NewServeMux()
	const title = "Request about your data"
	// The answer to a submission never depends on what datactl knows.
	const thanks = "Thank you. Your request has arrived. We will contact you."
	tooMany := pageData{Title: title, Message: "Too many requests. Please try again later."}
	gone := pageData{Title: title, Message: "There is no form at this address."}
	form := func(r *http.Request) (ids.UUID, Settings, error) {
		var tenant ids.UUID
		var settings Settings
		var text *string
		if err := s.DB.Lookup(r.Context(), func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT datactl.find_privacy_form($1)::text", r.PathValue("key")).Scan(&text)
		}); err != nil {
			return tenant, settings, err
		}
		if text == nil {
			return tenant, settings, ErrNotFound
		}
		tenant, err := ids.ParseUUID(*text)
		if err != nil {
			return tenant, settings, err
		}
		err = s.DB.ReadTenant(r.Context(), tenant, func(ctx context.Context, tx db.Tx) (err error) {
			settings, _, err = loadSettings(ctx, tx)
			return err
		})
		return tenant, settings, err
	}
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, ErrNotFound) {
			show(w, http.StatusNotFound, gone)
			return
		}
		s.log(r.Context(), "a public privacy page failed", err)
		show(w, http.StatusInternalServerError, pageData{Title: title, Message: "Something went wrong. Please try again later."})
	}
	mux.HandleFunc("GET "+formPath+"{key}", func(w http.ResponseWriter, r *http.Request) {
		_, settings, err := form(r)
		if err != nil {
			failed(w, r, err)
			return
		}
		show(w, http.StatusOK, pageData{Title: title, Notice: settings.IntakeNotice, Form: true})
	})
	mux.HandleFunc("POST "+formPath+"{key}", func(w http.ResponseWriter, r *http.Request) {
		if !forms.allow(api.RemoteAddr(r.Context()), s.now()) {
			show(w, http.StatusTooManyRequests, tooMany)
			return
		}
		tenant, _, err := form(r)
		if err != nil {
			failed(w, r, err)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			show(w, http.StatusBadRequest, pageData{Title: title, Message: "The form could not be read. Please send less text."})
			return
		}
		in := NewRequest{Kind: r.PostForm.Get("kind"), Message: r.PostForm.Get("message")}
		for _, kind := range []string{"name", "email", "customer_number"} {
			if v := strings.TrimSpace(r.PostForm.Get(kind)); v != "" {
				in.Identifiers = append(in.Identifiers, Identifier{Kind: kind, Value: v})
			}
		}
		if len(in.Identifiers) < 2 {
			show(w, http.StatusBadRequest, pageData{Title: title, Message: "Please enter your name and your e-mail address.", Form: true})
			return
		}
		full := false
		err = s.DB.InTenant(r.Context(), tenant, func(ctx context.Context, tx db.Tx) error {
			var waiting int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM privacy_requests WHERE state = 'received'").Scan(&waiting); err != nil {
				return err
			}
			if full = waiting >= maxWaiting; full {
				return nil
			}
			_, err := s.intake(ctx, tx, nil, tenant, "web", in)
			return err
		})
		switch {
		case errors.Is(err, ErrInvalid):
			show(w, http.StatusBadRequest, pageData{Title: title, Message: "Please check your entries.", Form: true})
		case err != nil:
			failed(w, r, err)
		case full:
			show(w, http.StatusTooManyRequests, tooMany)
		default:
			show(w, http.StatusOK, pageData{Title: title, Message: thanks})
		}
	})
	mux.HandleFunc("GET "+downloadPath, func(w http.ResponseWriter, r *http.Request) {
		show(w, http.StatusOK, pageData{Title: "Your download", Token: r.URL.Query().Get("t"), Download: true})
	})
	mux.HandleFunc("POST "+downloadPath, func(w http.ResponseWriter, r *http.Request) {
		if !codes.allow(api.RemoteAddr(r.Context()), s.now()) {
			show(w, http.StatusTooManyRequests, tooMany)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			show(w, http.StatusBadRequest, pageData{Title: "Your download", Message: "The form could not be read."})
			return
		}
		body, name, err := s.Fetch(r.Context(), r.PostForm.Get("t"), r.PostForm.Get("code"))
		if errors.Is(err, ErrCode) {
			show(w, http.StatusForbidden, pageData{Title: "Your download", Message: "The code is not right, or the link has expired or was already used.", Token: r.PostForm.Get("t"), Download: true})
			return
		}
		if err != nil {
			failed(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.zip"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	})
	return mux
}

func (s *Service) log(ctx context.Context, message string, err error) {
	if s.Log != nil {
		s.Log.ErrorContext(ctx, message, "error", err)
	}
}
