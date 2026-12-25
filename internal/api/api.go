// Package api serves the versioned REST API. The OpenAPI document is generated
// from the registered operations, so the published contract always matches the
// code. Every operation declares who may call it; the router refuses to start
// with an operation that does not.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/version"
)

// Deps are the services the API exposes.
type Deps struct {
	DB            *db.DB
	Keys          *keys.Manager
	Authn         *authn.Service
	Log           *slog.Logger
	SecureCookies bool // true when the console is reached over HTTPS
	Extensions    []Extension
	Held          func() bool // the installation was restored and waits for an administrator
	// KeysChanged runs in the transaction that replaces or revokes a signing
	// key, so that what depends on it changes with it. signedSince is when a
	// revoked key began to sign, and nil when none was revoked.
	KeysChanged func(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose, signedSince *time.Time) error
}

// Extension registers more operations, so that each domain package owns its
// own API surface.
type Extension interface {
	Register(a *API)
}

// API is the operation registry.
type API struct {
	huma        huma.API
	deps        Deps
	routes      []Route
	registering registration
}

// Route describes one operation for the capability inventory and tests.
type Route struct {
	ID         string           `json:"id"`
	Method     string           `json:"method"`
	Path       string           `json:"path"`
	Permission authz.Permission `json:"permission,omitempty"`
	Access     string           `json:"access"` // public, signed_in, permission, service or credential
	StepUp     bool             `json:"step_up,omitempty"`
}

// Op declares one operation.
type Op struct {
	ID          string
	Method      string
	Path        string
	Tag         string
	Summary     string
	Description string
	Status      int // success status; 200 when zero, 204 when the output is empty

	Public     bool             // no sign-in needed
	Credential bool             // the operation checks a credential of its own kind, such as the bearer credential of provisioning
	SignedIn   bool             // any signed-in person
	Permission authz.Permission // required permission
	Scoped     bool             // permission may be limited to a site or source; the handler filters
	Services   []string         // service kinds allowed instead of people
	PendingMFA bool             // reachable before the second factor is done
	StepUp     bool             // needs a second factor confirmed in the last minutes
	MaxBody    int64            // request body limit; 1 MiB when zero
	Secret     bool             // the answer holds a one-time secret that is never stored
	WhileHeld  bool             // services may call it while a restored installation is held
}

// Problem is the error body, an RFC 9457 problem document with a stable code.
type Problem struct {
	Type      string              `json:"type"`
	Title     string              `json:"title"`
	Status    int                 `json:"status"`
	Detail    string              `json:"detail,omitempty"`
	Code      string              `json:"code" doc:"Stable machine-readable code"`
	RequestID string              `json:"request_id,omitempty"`
	Errors    []*huma.ErrorDetail `json:"errors,omitempty"`
}

func (p *Problem) Error() string  { return p.Code + ": " + p.Detail }
func (p *Problem) GetStatus() int { return p.Status }
func (p *Problem) ContentType(string) string {
	return "application/problem+json"
}

// Fail builds a problem.
func Fail(status int, code, detail string) *Problem {
	return &Problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: detail}
}

func init() {
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		p := Fail(status, codeFor(status), msg)
		for _, e := range errs {
			var d huma.ErrorDetailer
			if errors.As(e, &d) {
				det := d.ErrorDetail()
				// The rejected value could be a password; never echo it.
				p.Errors = append(p.Errors, &huma.ErrorDetail{Message: det.Message, Location: det.Location})
			} else if e != nil {
				p.Errors = append(p.Errors, &huma.ErrorDetail{Message: e.Error()})
			}
		}
		return p
	}
}

func codeFor(status int) string {
	switch status {
	case http.StatusUnprocessableEntity, http.StatusBadRequest:
		return "invalid_request"
	case http.StatusRequestEntityTooLarge:
		return "body_too_large"
	case http.StatusUnsupportedMediaType:
		return "unsupported_media_type"
	case http.StatusNotFound:
		return "not_found"
	default:
		return "error"
	}
}

type ctxKey int

const (
	principalKey ctxKey = iota
	requestIDKey
	idempotencyCtx
)

// PrincipalFrom returns the caller, or nil for public operations.
func PrincipalFrom(ctx context.Context) *authn.Principal {
	p, _ := ctx.Value(principalKey).(*authn.Principal)
	return p
}

// RequestID returns the request identifier for audit events.
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(requestIDKey).(string)
	return s
}

// New builds the API on mux.
func New(mux *http.ServeMux, deps Deps) *API {
	cfg := huma.DefaultConfig("datactl API", version.Get().Version)
	cfg.OpenAPIPath = "/api/v1/openapi"
	cfg.DocsPath = "" // the console ships its own reference; no remote assets
	cfg.SchemasPath = "/api/v1/schemas"
	cfg.CreateHooks = nil // no $schema links in bodies
	cfg.Info.Description = "Every console feature is available here. Errors are problem documents with a stable code. " +
		"Send an Idempotency-Key header with POST requests that create or change something to make retries safe."
	a := &API{deps: deps}
	cfg.Components.Schemas = huma.NewMapRegistry("#/components/schemas/", schemaNamer(&a.registering))
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"token":        {Type: "http", Scheme: "bearer", Description: "API token (dctl_api_…) or service token (dctl_svc_…)"},
		"provisioning": {Type: "http", Scheme: "bearer", Description: "SCIM provisioning credential (dctl_scm_…) of one tenant; it can call nothing outside SCIM"},
		"session":      {Type: "apiKey", In: "cookie", Name: "__Host-datactl", Description: "Console session. Unsafe methods also need the X-CSRF-Token header."},
	}
	a.huma = humago.New(mux, cfg)
	a.registerInstallation()
	a.registerSession()
	a.registerUsers()
	a.registerServices()
	a.registerAudit()
	for _, e := range deps.Extensions {
		e.Register(a)
	}
	return a
}

// OpenAPI returns the generated document.
func (a *API) OpenAPI() *huma.OpenAPI { return a.huma.OpenAPI() }

// Routes lists every operation.
func (a *API) Routes() []Route { return slices.Clone(a.routes) }

// Deps gives extensions access to shared services.
func (a *API) Deps() Deps { return a.deps }

// SessionCookie builds the cookie of a new session.
func (a *API) SessionCookie(value string, expires time.Time) http.Cookie {
	return a.cookie(value, expires)
}

// Secure reports whether the console is reached over HTTPS.
func (a *API) Secure() bool { return a.deps.SecureCookies }

// CookieName is the session cookie. The __Host- prefix makes browsers refuse
// cookies without Secure, with a Domain or from an insecure origin.
func (a *API) CookieName() string {
	if a.deps.SecureCookies {
		return "__Host-datactl"
	}
	return "datactl_local"
}

func (o Op) access() (string, error) {
	n := 0
	kind := ""
	for _, c := range []struct {
		on   bool
		name string
	}{{o.Public, "public"}, {o.SignedIn, "signed_in"}, {o.Permission != "", "permission"}, {len(o.Services) > 0, "service"}, {o.Credential, "credential"}} {
		if c.on {
			n++
			kind = c.name
		}
	}
	if n != 1 {
		return "", fmt.Errorf("api: operation %s must declare exactly one access rule", o.ID)
	}
	return kind, nil
}

// Register adds an operation. It panics on a wrong declaration, because that is
// a programming error that must not reach production.
func Register[I, O any](a *API, o Op, handler func(ctx context.Context, p *authn.Principal, in *I) (*O, error)) {
	access, err := o.access()
	if err != nil {
		panic(err)
	}
	if o.ID == "" || o.Summary == "" || o.Tag == "" || !strings.HasPrefix(o.Path, "/api/v1/") {
		panic(fmt.Sprintf("api: operation %q needs an id, tag, summary and a path below /api/v1/", o.ID))
	}
	hop := huma.Operation{
		OperationID: o.ID, Method: o.Method, Path: o.Path, Summary: o.Summary, Description: o.Description,
		Tags: []string{o.Tag}, DefaultStatus: o.Status, MaxBodyBytes: o.MaxBody,
		Extensions: map[string]any{"x-datactl-access": access},
		Errors:     []int{http.StatusBadRequest, http.StatusTooManyRequests, http.StatusInternalServerError},
	}
	if hop.MaxBodyBytes == 0 {
		hop.MaxBodyBytes = 1 << 20
	}
	if o.Credential {
		hop.Security = []map[string][]string{{"provisioning": {}}}
		hop.Errors = append(hop.Errors, http.StatusUnauthorized)
	} else if !o.Public {
		hop.Security = []map[string][]string{{"session": {}}, {"token": {}}}
		hop.Errors = append(hop.Errors, http.StatusUnauthorized, http.StatusForbidden)
	}
	if o.Permission != "" {
		hop.Extensions["x-datactl-permission"] = string(o.Permission)
	}
	if o.StepUp {
		hop.Extensions["x-datactl-step-up"] = true
	}
	hop.Middlewares = huma.Middlewares{a.guard(o)}
	a.routes = append(a.routes, Route{ID: o.ID, Method: o.Method, Path: o.Path, Permission: o.Permission, Access: access, StepUp: o.StepUp})
	a.registering = registration{id: o.ID, in: bodyOf[I](), out: bodyOf[O]()}
	huma.Register(a.huma, hop, func(ctx context.Context, in *I) (*O, error) {
		p := PrincipalFrom(ctx)
		var out *O
		var err error
		if key := idempotencyKey(ctx); key != "" && p != nil && o.Method == http.MethodPost {
			out, err = idempotent(ctx, a, o, p, key, in, handler)
		} else {
			out, err = handler(ctx, p, in)
		}
		if err != nil {
			return nil, a.problem(ctx, o, err)
		}
		return out, nil
	})
	a.checkPath(o)
}

// checkPath refuses an operation whose input does not receive every path
// parameter. Huma skips embedded structs with unexported names without a
// warning, and the handler would then see an empty identifier.
func (a *API) checkPath(o Op) {
	item := a.huma.OpenAPI().Paths[o.Path]
	var op *huma.Operation
	switch o.Method {
	case http.MethodGet:
		op = item.Get
	case http.MethodPost:
		op = item.Post
	case http.MethodPut:
		op = item.Put
	case http.MethodPatch:
		op = item.Patch
	case http.MethodDelete:
		op = item.Delete
	}
	for _, m := range pathParam.FindAllStringSubmatch(o.Path, -1) {
		if op == nil || !slices.ContainsFunc(op.Parameters, func(p *huma.Param) bool { return p.In == "path" && p.Name == m[1] }) {
			panic(fmt.Sprintf("api: operation %s does not bind path parameter %q; embed api.PathID or an exported type", o.ID, m[1]))
		}
	}
}

var pathParam = regexp.MustCompile(`\{([a-z_]+)\}`)

// PathID binds the {id} path parameter. Embed it in an input type.
type PathID struct {
	ID string `path:"id" maxLength:"40"`
}

// guard authenticates and authorises before the body is read.
func (a *API) guard(o Op) func(huma.Context, func(huma.Context)) {
	return func(c huma.Context, next func(huma.Context)) {
		if o.Public || o.Credential {
			next(c)
			return
		}
		refuse := func(p *Problem) {
			p.RequestID = RequestID(c.Context())
			_ = huma.WriteErr(a.huma, c, p.Status, p.Detail)
		}
		token, viaCookie := bearer(c), false
		if token == "" {
			if v := cookie(c.Header("Cookie"), a.CookieName()); v != "" {
				token, viaCookie = v, true
			}
		}
		if token == "" {
			a.write(c, Fail(http.StatusUnauthorized, "sign_in_required", "Sign in to continue."))
			return
		}
		p, err := a.deps.Authn.Authenticate(c.Context(), token)
		if err != nil {
			if !errors.Is(err, authn.ErrUnauthorized) {
				a.deps.Log.ErrorContext(c.Context(), "authentication failed", "error", err)
				refuse(Fail(http.StatusInternalServerError, "internal", "The request could not be checked."))
				return
			}
			a.write(c, Fail(http.StatusUnauthorized, "sign_in_required", "Your session has ended. Sign in again."))
			return
		}
		if viaCookie && !safeMethod(o.Method) && !p.CheckCSRF(c.Header("X-CSRF-Token")) {
			a.write(c, Fail(http.StatusForbidden, "csrf", "The request did not come from the console. Reload the page and try again."))
			return
		}
		if a.deps.Held != nil && a.deps.Held() && !mayWhileHeld(o, p) {
			c.SetHeader("Retry-After", "30")
			a.write(c, Fail(http.StatusServiceUnavailable, "held", "This installation was restored from a backup. An administrator is checking what the backup cannot know. Try again later."))
			return
		}
		if prob := a.authorize(o, p); prob != nil {
			if prob.Status == http.StatusForbidden && prob.Code == "forbidden" {
				_ = a.deps.DB.InTenant(c.Context(), p.Tenant, func(ctx context.Context, tx db.Tx) error {
					return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "api.denied", Outcome: audit.Denied, Reason: string(o.Permission),
						Target: audit.Target{Type: "operation", ID: o.ID}, RequestID: RequestID(ctx)})
				})
			}
			a.write(c, prob)
			return
		}
		c = huma.WithValue(c, principalKey, p)
		if key := strings.TrimSpace(c.Header("Idempotency-Key")); key != "" {
			if len(key) > 200 {
				a.write(c, Fail(http.StatusBadRequest, "invalid_request", "The Idempotency-Key header may have at most 200 characters."))
				return
			}
			c = huma.WithValue(c, idempotencyCtx, key)
		}
		next(c)
	}
}

// mayWhileHeld lets platform administrators work on a restored installation,
// lets everybody see who they are and sign out, and takes reports of gateways.
// Somebody who was suspended after the backup would otherwise be back at work.
func mayWhileHeld(o Op, p *authn.Principal) bool {
	if p.Kind == "service" {
		return o.WhileHeld
	}
	return o.PendingMFA || p.PlatformTenant && p.Access.Can(authz.PlatformSettings)
}

func (a *API) authorize(o Op, p *authn.Principal) *Problem {
	if len(o.Services) > 0 {
		if p.Kind != "service" || !slices.Contains(o.Services, p.ServiceKind) {
			return Fail(http.StatusForbidden, "forbidden", "This operation is for enrolled services.")
		}
		return nil
	}
	if p.Kind != "user" {
		return Fail(http.StatusForbidden, "forbidden", "This operation is for people. Services have their own endpoints.")
	}
	if !o.PendingMFA {
		switch err := p.Ready(); {
		case errors.Is(err, authn.ErrMFARequired):
			return Fail(http.StatusForbidden, "second_factor_required", "Enter the code from your authenticator.")
		case errors.Is(err, authn.ErrMFAEnrollment):
			return Fail(http.StatusForbidden, "second_factor_enrollment_required", "Your role needs a second factor. Set up an authenticator to continue.")
		}
	}
	if o.Permission != "" {
		ok := p.Access.Can(o.Permission) || o.Scoped && p.Access.CanSomewhere(o.Permission)
		if !ok {
			return Fail(http.StatusForbidden, "forbidden", "Your role does not include "+string(o.Permission)+". Ask an administrator for access.")
		}
	}
	if o.StepUp && !a.deps.Authn.Fresh(p) {
		if p.Session.IsNil() {
			return Fail(http.StatusForbidden, "step_up_required", "This action needs a person who confirms with a second factor in the console.")
		}
		if !p.MFAEnrolled {
			return Fail(http.StatusForbidden, "second_factor_enrollment_required", "Set up an authenticator to do this.")
		}
		return Fail(http.StatusForbidden, "step_up_required", "Confirm with your second factor to continue.")
	}
	return nil
}

func (a *API) write(c huma.Context, p *Problem) {
	p.RequestID = RequestID(c.Context())
	c.SetHeader("Content-Type", "application/problem+json")
	c.SetStatus(p.Status)
	_, _ = c.BodyWriter().Write(mustJSON(p))
}

// problem maps domain errors to responses. Unknown errors are logged with the
// request ID and answered without detail.
func (a *API) problem(ctx context.Context, o Op, err error) error {
	var p *Problem
	if errors.As(err, &p) {
		p.RequestID = RequestID(ctx)
		return p
	}
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	for _, m := range errorMap {
		if errors.Is(err, m.err) {
			p := Fail(m.status, m.code, strings.TrimSpace(strings.TrimPrefix(err.Error(), "authn: ")))
			p.Detail = sentence(p.Detail)
			p.RequestID = RequestID(ctx)
			return p
		}
	}
	if errors.Is(err, context.Canceled) {
		p := Fail(499, "cancelled", "The request was cancelled.")
		p.Title = "Client closed request"
		return p
	}
	a.deps.Log.ErrorContext(ctx, "request failed", "operation", o.ID, "request_id", RequestID(ctx), "error", err)
	q := Fail(http.StatusInternalServerError, "internal", "Something went wrong on the server. Give the request ID to your administrator.")
	q.RequestID = RequestID(ctx)
	return q
}

type mapping struct {
	err    error
	status int
	code   string
}

var errorMap = []mapping{
	{authn.ErrCredentials, http.StatusUnauthorized, "wrong_credentials"},
	{authn.ErrLocked, http.StatusTooManyRequests, "locked"},
	{authn.ErrUnauthorized, http.StatusUnauthorized, "sign_in_required"},
	{keys.ErrPending, http.StatusConflict, "key_pending"},
	{keys.ErrNoKey, http.StatusNotFound, "not_found"},
	{authn.ErrStepUp, http.StatusForbidden, "step_up_required"},
	{authn.ErrMFARequired, http.StatusForbidden, "second_factor_required"},
	{authn.ErrMFAEnrollment, http.StatusForbidden, "second_factor_enrollment_required"},
	{authn.ErrClaim, http.StatusForbidden, "claim_invalid"},
	{authn.ErrClaimed, http.StatusConflict, "already_claimed"},
	{authn.ErrInvite, http.StatusForbidden, "invite_invalid"},
	{authn.ErrForbidden, http.StatusForbidden, "forbidden"},
	{authn.ErrSingleSignOn, http.StatusForbidden, "single_sign_on_required"},
	{authn.ErrOwnPrivileges, http.StatusForbidden, "own_account"},
	{authn.ErrPlatformScope, http.StatusForbidden, "platform_scope"},
	{authn.ErrTokenAuthority, http.StatusForbidden, "token_authority"},
	{authn.ErrTokenLifetime, http.StatusBadRequest, "invalid_request"},
	{authn.ErrLastAdmin, http.StatusConflict, "last_administrator"},
	{authn.ErrConflict, http.StatusConflict, "conflict"},
	{authn.ErrInvalid, http.StatusBadRequest, "invalid_request"},
	{authn.ErrNotFound, http.StatusNotFound, "not_found"},
	{ids.ErrInvalid, http.StatusBadRequest, "invalid_id"},
}

// MapError lets extensions register their own domain errors.
func MapError(err error, status int, code string) {
	errorMap = append(errorMap, mapping{err, status, code})
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = []rune(strings.ToUpper(string(r[0])))[0]
	if last := r[len(r)-1]; last != '.' && last != '?' && last != '!' {
		r = append(r, '.')
	}
	return string(r)
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func bearer(c huma.Context) string {
	scheme, value, ok := strings.Cut(c.Header("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}

func cookie(header, name string) string {
	for part := range strings.SplitSeq(header, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k == name {
			return v
		}
	}
	return ""
}

// Middleware adds request identity, security headers and panic recovery to
// every response, including the console and static files.
func Middleware(log *slog.Logger, secure bool, next http.Handler) http.Handler {
	const csp = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; " +
		"manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ids.Format("req", ids.New())
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				log.ErrorContext(r.Context(), "request panicked", "request_id", id, "path", r.URL.Path, "panic", fmt.Sprintf("%T", v))
				if sw.status == 0 {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusInternalServerError)
					p := Fail(http.StatusInternalServerError, "internal", "Something went wrong on the server. Give the request ID to your administrator.")
					p.RequestID = id
					_, _ = w.Write(mustJSON(p))
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				// Gateways report every few seconds; their successful calls
				// would bury what people did.
				level := slog.LevelInfo
				if strings.HasPrefix(r.URL.Path, "/api/v1/gateway/") && sw.status < 400 {
					level = slog.LevelDebug
				}
				log.Log(r.Context(), level, "request", "request_id", id, "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), requestIDKey, id)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Page is the common list envelope.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty" doc:"Pass as after to get the next page; absent on the last page"`
}

// PageOf builds a page from limit+1 rows.
func PageOf[T any](rows []T, limit int, cursor func(T) string) Page[T] {
	p := Page[T]{Items: rows}
	if rows == nil {
		p.Items = []T{}
	}
	if len(rows) > limit {
		p.Items = rows[:limit]
		p.Next = cursor(rows[limit-1])
	}
	return p
}

// Limit is the standard page size parameter.
type Limit struct {
	Limit int `query:"limit" minimum:"1" maximum:"500" default:"50" doc:"Page size"`
}

// Digest hashes a request for idempotency.
func Digest(b []byte) []byte { return crypto.HashBytes(b) }
