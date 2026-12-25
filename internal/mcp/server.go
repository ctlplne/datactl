package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ServerOptions configure a Server.
type ServerOptions struct {
	Instructions string
	// Revisions served; default all of Supported.
	Revisions []Revision
	// PageSize is the page length of list methods. Default 50.
	PageSize int
	// MaxConcurrent bounds in-flight requests per connection. Default 64.
	MaxConcurrent int
	// CacheTTLMs and CacheScope fill the 2026-07-28 caching fields of list
	// results. Defaults 0 (do not cache) and "private".
	CacheTTLMs int64
	CacheScope string
}

// Server is a builder for an MCP server: register typed tools, resources and
// prompts, then serve it over any Conn with Serve (it is a Handler).
type Server struct {
	info Implementation
	o    ServerOptions

	mu        sync.RWMutex
	tools     map[string]*regTool
	prompts   map[string]*regPrompt
	resources map[string]*regResource
	templates []*regTemplate
	methods   map[string]RawMethod
	completer func(ctx context.Context, r *Request, p *CompleteParams) (*CompleteResult, error)
	sessions  map[*ServerSession]struct{}
}

type regTool struct {
	tool Tool
	call func(ctx context.Context, r *Request, args json.RawMessage) (*CallToolResult, error)
}

type regPrompt struct {
	p Prompt
	h func(ctx context.Context, r *Request, args map[string]string) (*GetPromptResult, error)
}

type regResource struct {
	r Resource
	h ResourceHandler
}

type regTemplate struct {
	t  ResourceTemplate
	re *regexp.Regexp
	h  ResourceHandler
}

// ResourceHandler reads one resource.
type ResourceHandler func(ctx context.Context, r *Request, uri string) (*ReadResourceResult, error)

// RawMethod handles a method the server has no typed support for.
type RawMethod func(ctx context.Context, r *Request, params json.RawMessage) (any, error)

// NewServer creates a server.
func NewServer(info Implementation, o *ServerOptions) *Server {
	var opts ServerOptions
	if o != nil {
		opts = *o
	}
	if len(opts.Revisions) == 0 {
		opts.Revisions = slices.Clone(Supported)
	}
	if opts.PageSize <= 0 {
		opts.PageSize = 50
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = 64
	}
	if opts.CacheScope == "" {
		opts.CacheScope = "private"
	}
	return &Server{info: info, o: opts, tools: map[string]*regTool{}, prompts: map[string]*regPrompt{}, resources: map[string]*regResource{}, methods: map[string]RawMethod{}, sessions: map[*ServerSession]struct{}{}}
}

// Request is passed to every handler.
type Request struct {
	Session *ServerSession
	Msg     *Message
}

// InputRequiredError, returned from a handler, answers a 2026-07-28 request
// with a multi round-trip InputRequiredResult.
type InputRequiredError struct{ Result InputRequiredResult }

func (e *InputRequiredError) Error() string { return "mcp: input required" }

// Error codes a handler may return as *RPCError.
func rpcErr(code int, msg string, data any) *RPCError {
	e := &RPCError{Code: code, Message: msg}
	if data != nil {
		e.Data, _ = json.Marshal(data)
	}
	return e
}

// InvalidParams builds an error handlers return for bad arguments.
func InvalidParams(msg string) error { return rpcErr(CodeInvalidParams, msg, nil) }

// ---- registration ----

// ToolHandler implements a typed tool. The returned *CallToolResult may be
// nil; Out is encoded into structuredContent (and, when no content is set, a
// text block) if it is not nil.
type ToolHandler[In, Out any] func(ctx context.Context, r *Request, in In) (*CallToolResult, Out, error)

// AddTool registers a typed tool. Missing input and output schemas are derived
// from In and Out. Input is validated against the input schema before the
// handler runs; a violation is a tool execution error the model can see.
func AddTool[In, Out any](s *Server, t Tool, h ToolHandler[In, Out]) error {
	if t.Name == "" {
		return errors.New("mcp: tool needs a name")
	}
	if t.InputSchema == nil {
		sc, err := SchemaFor[In]()
		if err != nil {
			return err
		}
		t.InputSchema = sc
	}
	outT := reflect.TypeOf((*Out)(nil)).Elem()
	hasOut := outT.Kind() == reflect.Struct || outT.Kind() == reflect.Map || (outT.Kind() == reflect.Pointer && outT.Elem().Kind() == reflect.Struct)
	if t.OutputSchema == nil && hasOut {
		sc, err := SchemaFor[Out]()
		if err != nil {
			return err
		}
		t.OutputSchema = sc
	}
	inSchema := t.InputSchema
	call := func(ctx context.Context, r *Request, args json.RawMessage) (*CallToolResult, error) {
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage(`{}`)
		}
		if err := ValidateSchema(inSchema, args); err != nil {
			return argError(strings.TrimPrefix(err.Error(), ErrSchema.Error()+": "))
		}
		var in In
		if err := json.Unmarshal(args, &in); err != nil {
			return argError("")
		}
		res, out, err := h(ctx, r, in)
		if err != nil {
			var ir *InputRequiredError
			var re *RPCError
			if errors.As(err, &ir) || errors.As(err, &re) || ctx.Err() != nil {
				return nil, err
			}
			return &CallToolResult{IsError: true, Content: []Content{TextContent(err.Error())}}, nil
		}
		if res == nil {
			res = &CallToolResult{}
		}
		if hasOut && res.StructuredContent == nil && !res.IsError {
			b, err := json.Marshal(out)
			if err != nil {
				return nil, err
			}
			res.StructuredContent = b
			if len(res.Content) == 0 {
				res.Content = []Content{TextContent(string(b))}
			}
		}
		if res.Content == nil {
			res.Content = []Content{}
		}
		return res, nil
	}
	s.mu.Lock()
	s.tools[t.Name] = &regTool{tool: t, call: call}
	s.mu.Unlock()
	s.notifyAll(NotifToolsChanged)
	return nil
}

// argError is the tool execution error for bad arguments. It is a result, not
// a protocol error, so the model can see it and correct itself.
func argError(detail string) (*CallToolResult, error) {
	msg := "invalid arguments"
	if detail != "" {
		msg += ": " + detail
	}
	return &CallToolResult{IsError: true, Content: []Content{TextContent(msg)}}, nil
}

// AddRawTool registers a tool whose arguments the handler decodes itself.
// The schema is enforced before the handler runs.
func (s *Server) AddRawTool(t Tool, h func(ctx context.Context, r *Request, args json.RawMessage) (*CallToolResult, error)) error {
	if t.Name == "" || t.InputSchema == nil {
		return errors.New("mcp: raw tool needs a name and an input schema")
	}
	schema := t.InputSchema
	s.mu.Lock()
	s.tools[t.Name] = &regTool{tool: t, call: func(ctx context.Context, r *Request, args json.RawMessage) (*CallToolResult, error) {
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		if err := ValidateSchema(schema, args); err != nil {
			return argError("")
		}
		return h(ctx, r, args)
	}}
	s.mu.Unlock()
	s.notifyAll(NotifToolsChanged)
	return nil
}

// RemoveTool unregisters a tool.
func (s *Server) RemoveTool(name string) {
	s.mu.Lock()
	delete(s.tools, name)
	s.mu.Unlock()
	s.notifyAll(NotifToolsChanged)
}

// AddResource registers a fixed resource.
func (s *Server) AddResource(r Resource, h ResourceHandler) {
	s.mu.Lock()
	s.resources[r.URI] = &regResource{r: r, h: h}
	s.mu.Unlock()
	s.notifyAll(NotifResourcesChanged)
}

var tmplVar = regexp.MustCompile(`\{(\+?)[A-Za-z0-9_]+\}`)

// AddResourceTemplate registers a template. Matching supports simple {var}
// and reserved {+var} expansion (RFC 6570 levels 1 and 2).
func (s *Server) AddResourceTemplate(t ResourceTemplate, h ResourceHandler) error {
	var sb strings.Builder
	sb.WriteString("^")
	last := 0
	for _, loc := range tmplVar.FindAllStringSubmatchIndex(t.URITemplate, -1) {
		sb.WriteString(regexp.QuoteMeta(t.URITemplate[last:loc[0]]))
		if loc[3]-loc[2] > 0 {
			sb.WriteString(`.+`)
		} else {
			sb.WriteString(`[^/]+`)
		}
		last = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(t.URITemplate[last:]))
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.templates = append(s.templates, &regTemplate{t: t, re: re, h: h})
	s.mu.Unlock()
	return nil
}

// AddPrompt registers a prompt.
func (s *Server) AddPrompt(p Prompt, h func(ctx context.Context, r *Request, args map[string]string) (*GetPromptResult, error)) {
	s.mu.Lock()
	s.prompts[p.Name] = &regPrompt{p: p, h: h}
	s.mu.Unlock()
	s.notifyAll(NotifPromptsChanged)
}

// SetCompleter enables completion/complete.
func (s *Server) SetCompleter(f func(ctx context.Context, r *Request, p *CompleteParams) (*CompleteResult, error)) {
	s.mu.Lock()
	s.completer = f
	s.mu.Unlock()
}

// HandleMethod serves a method the builder does not know, with raw params.
func (s *Server) HandleMethod(method string, h RawMethod) {
	s.mu.Lock()
	s.methods[method] = h
	s.mu.Unlock()
}

// NotifyResourceUpdated tells subscribed sessions that a resource changed.
func (s *Server) NotifyResourceUpdated(uri string) {
	s.mu.RLock()
	ss := make([]*ServerSession, 0, len(s.sessions))
	for x := range s.sessions {
		ss = append(ss, x)
	}
	s.mu.RUnlock()
	for _, x := range ss {
		x.notifyUpdated(uri)
	}
}

func (s *Server) notifyAll(method string) {
	s.mu.RLock()
	ss := make([]*ServerSession, 0, len(s.sessions))
	for x := range s.sessions {
		ss = append(ss, x)
	}
	s.mu.RUnlock()
	for _, x := range ss {
		x.notifyList(method)
	}
}

func (s *Server) capabilities(rev Revision) ServerCapabilities {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var c ServerCapabilities
	c.Tools = &ToolsCapability{ListChanged: !rev.Modern()}
	if len(s.resources) > 0 || len(s.templates) > 0 {
		c.Resources = &ResourcesCapability{Subscribe: !rev.Modern(), ListChanged: !rev.Modern()}
	}
	if len(s.prompts) > 0 {
		c.Prompts = &PromptsCapability{ListChanged: !rev.Modern()}
	}
	c.Logging = json.RawMessage(`{}`)
	if s.completer != nil {
		c.Completions = json.RawMessage(`{}`)
	}
	return c
}

// ---- sessions ----

// ServerSession is one client connection.
type ServerSession struct {
	s    *Server
	conn Conn
	ctx  context.Context
	stop context.CancelFunc

	mu       sync.Mutex
	rev      Revision
	inited   bool
	cinfo    Implementation
	ccaps    ClientCapabilities
	logLevel string
	inflight map[string]*inflightReq
	calls    map[string]chan *Message
	nextCall int64
	listens  map[string]*listenSub
	resSubs  map[string]bool
}

type inflightReq struct {
	cancel    context.CancelFunc
	cancelled bool
}

type listenSub struct {
	id     ID
	filter SubscriptionFilter
}

// Revision is the negotiated revision (empty before initialize).
func (ss *ServerSession) Revision() Revision {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.rev
}

// ClientInfo is what the client reported in initialize.
func (ss *ServerSession) ClientInfo() Implementation {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.cinfo
}

// ClientCapabilities is what the client declared in initialize.
func (ss *ServerSession) ClientCapabilities() ClientCapabilities {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.ccaps
}

// Info describes the underlying connection.
func (ss *ServerSession) Info() Info { return ss.conn.Info() }

func (ss *ServerSession) send(m *Message, err error) {
	if err != nil {
		return
	}
	_ = ss.conn.Send(ss.ctx, m)
}

func (ss *ServerSession) notifyList(method string) {
	ss.mu.Lock()
	rev, inited := ss.rev, ss.inited
	var targets []*listenSub
	for _, l := range ss.listens {
		targets = append(targets, l)
	}
	ss.mu.Unlock()
	if inited && rev.Legacy() {
		ss.send(NewNotification(method, nil))
	}
	for _, l := range targets {
		ok := (method == NotifToolsChanged && l.filter.ToolsListChanged) || (method == NotifPromptsChanged && l.filter.PromptsListChanged) || (method == NotifResourcesChanged && l.filter.ResourcesListChanged)
		if ok {
			n, err := NewNotification(method, map[string]any{"_meta": map[string]json.RawMessage{MetaSubscriptionID: l.id.Raw()}})
			if err == nil {
				n.Related = l.id
			}
			ss.send(n, err)
		}
	}
}

func (ss *ServerSession) notifyUpdated(uri string) {
	ss.mu.Lock()
	rev, subbed := ss.rev, ss.resSubs[uri]
	var targets []*listenSub
	for _, l := range ss.listens {
		if slices.Contains(l.filter.ResourceSubscriptions, uri) {
			targets = append(targets, l)
		}
	}
	ss.mu.Unlock()
	if subbed && rev.Legacy() {
		ss.send(NewNotification(NotifResourceUpdated, ResourceUpdatedParams{URI: uri}))
	}
	for _, l := range targets {
		n, err := NewNotification(NotifResourceUpdated, map[string]any{"uri": uri, "_meta": map[string]json.RawMessage{MetaSubscriptionID: l.id.Raw()}})
		if err == nil {
			n.Related = l.id
		}
		ss.send(n, err)
	}
}

// Serve implements Handler.
func (s *Server) Serve(ctx context.Context, c Conn) {
	ss := &ServerSession{s: s, conn: c, inflight: map[string]*inflightReq{}, calls: map[string]chan *Message{}, listens: map[string]*listenSub{}, resSubs: map[string]bool{}, logLevel: ""}
	ss.ctx, ss.stop = context.WithCancel(ctx)
	s.mu.Lock()
	s.sessions[ss] = struct{}{}
	s.mu.Unlock()
	var wg sync.WaitGroup
	defer func() {
		ss.stop()
		wg.Wait()
		s.mu.Lock()
		delete(s.sessions, ss)
		s.mu.Unlock()
		_ = c.Close()
	}()
	sem := make(chan struct{}, s.o.MaxConcurrent)
	for {
		m, err := c.Recv(ss.ctx)
		if err != nil {
			if errors.Is(err, ErrBadFrame) {
				code := CodeParseError
				if errors.Is(err, ErrTooLarge) {
					code = CodeInvalidRequest
				}
				ss.send(NewErrorResponse(ID{}, code, "invalid message", nil))
				continue
			}
			return
		}
		switch m.Kind {
		case KindResponse, KindError:
			ss.resolve(m)
		case KindNotification:
			ss.onNotification(m)
		case KindRequest:
			select {
			case sem <- struct{}{}:
			default:
				ss.send(m.ReplyError(-32001, "server busy", nil))
				continue
			}
			rctx, cancel := context.WithCancel(ss.ctx)
			fl := &inflightReq{cancel: cancel}
			ss.mu.Lock()
			ss.inflight[m.ID.Key()] = fl
			ss.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				defer cancel()
				ss.handle(rctx, m, fl)
				ss.mu.Lock()
				delete(ss.inflight, m.ID.Key())
				ss.mu.Unlock()
			}()
		}
	}
}

func (ss *ServerSession) onNotification(m *Message) {
	switch m.Method {
	case NotifCancelled:
		p, err := Unmarshal[CancelledParams](m.Params)
		if err != nil || p.RequestID.IsZero() {
			return
		}
		ss.mu.Lock()
		fl := ss.inflight[p.RequestID.Key()]
		if fl != nil {
			fl.cancelled = true
		}
		ss.mu.Unlock()
		if fl != nil {
			fl.cancel()
		}
	case MethodInitialized:
		ss.mu.Lock()
		ss.inited = true
		ss.mu.Unlock()
	}
}

func (ss *ServerSession) resolve(m *Message) {
	ss.mu.Lock()
	ch := ss.calls[m.ID.Key()]
	delete(ss.calls, m.ID.Key())
	ss.mu.Unlock()
	if ch != nil {
		ch <- m
	}
}

// Call sends a request to the client and waits for its answer. It is the
// legacy server-to-client request (roots, sampling, elicitation); revision
// 2026-07-28 does not allow it.
func (ss *ServerSession) Call(ctx context.Context, related ID, method string, params any, result any) error {
	rev := ss.Revision()
	if rev.Modern() || rev == "" {
		return ErrNoServerRequests
	}
	ss.mu.Lock()
	ss.nextCall++
	id := StringID("s" + strconv.FormatInt(ss.nextCall, 10))
	ch := make(chan *Message, 1)
	ss.calls[id.Key()] = ch
	ss.mu.Unlock()
	cleanup := func() {
		ss.mu.Lock()
		delete(ss.calls, id.Key())
		ss.mu.Unlock()
	}
	req, err := NewRequest(id, method, params)
	if err != nil {
		cleanup()
		return err
	}
	req.Related = related
	if err := ss.conn.Send(ctx, req); err != nil {
		cleanup()
		return err
	}
	select {
	case resp := <-ch:
		if resp.Kind == KindError {
			return resp.Error
		}
		if result != nil {
			return json.Unmarshal(resp.Result, result)
		}
		return nil
	case <-ctx.Done():
		cleanup()
		if n, err := NewNotification(NotifCancelled, CancelledParams{RequestID: id, Reason: "request abandoned"}); err == nil {
			_ = ss.conn.Send(ss.ctx, n)
		}
		return ctx.Err()
	case <-ss.ctx.Done():
		return ErrClosed
	}
}

// Errors from server-to-client calls.
var (
	ErrNoServerRequests = errors.New("mcp: server-initiated requests are not available on this connection or revision")
	ErrNoCapability     = errors.New("mcp: the client did not declare this capability")
)

// Elicit asks the user for input through the client.
func (r *Request) Elicit(ctx context.Context, p ElicitParams) (*ElicitResult, error) {
	if len(r.Session.ClientCapabilities().Elicitation) == 0 {
		return nil, ErrNoCapability
	}
	var out ElicitResult
	if err := r.Session.Call(ctx, r.Msg.ID, MethodElicit, p, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateMessage asks the client's model for a completion.
func (r *Request) CreateMessage(ctx context.Context, p CreateMessageParams) (*CreateMessageResult, error) {
	if len(r.Session.ClientCapabilities().Sampling) == 0 {
		return nil, ErrNoCapability
	}
	var out CreateMessageResult
	if err := r.Session.Call(ctx, r.Msg.ID, MethodSampling, p, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRoots asks the client for its roots.
func (r *Request) ListRoots(ctx context.Context) (*ListRootsResult, error) {
	if r.Session.ClientCapabilities().Roots == nil {
		return nil, ErrNoCapability
	}
	var out ListRootsResult
	if err := r.Session.Call(ctx, r.Msg.ID, MethodRootsList, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Progress reports progress when the caller asked for it with a
// progressToken. It is a no-op otherwise.
func (r *Request) Progress(ctx context.Context, progress float64, total *float64, message string) error {
	tok := r.Msg.ProgressToken()
	if tok == nil {
		return nil
	}
	n, err := NewNotification(NotifProgress, ProgressParams{ProgressToken: tok, Progress: progress, Total: total, Message: message})
	if err != nil {
		return err
	}
	n.Related = r.Msg.ID
	return r.Session.conn.Send(ctx, n)
}

// Log sends a log message when the client's level admits it.
func (r *Request) Log(ctx context.Context, level, logger string, data any) error {
	lvl := r.Session.logLevelFor(r.Msg)
	if lvl == "" || logRank(level) < logRank(lvl) {
		return nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	n, err := NewNotification(NotifMessage, LogMessageParams{Level: level, Logger: logger, Data: b})
	if err != nil {
		return err
	}
	n.Related = r.Msg.ID
	return r.Session.conn.Send(ctx, n)
}

var levels = []string{LevelDebug, LevelInfo, LevelNotice, LevelWarning, LevelError, LevelCritical, LevelAlert, LevelEmergency}

func logRank(l string) int { return slices.Index(levels, l) }

func (ss *ServerSession) logLevelFor(m *Message) string {
	if decl, ok := m.DeclaredRevision(); ok && decl.Modern() {
		var v string
		if raw, ok := m.RequestMeta()[MetaLogLevel]; ok && json.Unmarshal(raw, &v) == nil {
			return v
		}
		return ""
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.logLevel
}

// ---- dispatch ----

func (ss *ServerSession) handle(ctx context.Context, m *Message, fl *inflightReq) {
	s := ss.s
	modern := false
	decl, hasDecl := m.DeclaredRevision()
	if hasDecl {
		modern = true
		if !decl.Modern() || !slices.Contains(s.o.Revisions, decl) {
			ss.send(m.ReplyError(CodeUnsupportedProtocol, "Unsupported protocol version", UnsupportedVersionData{Supported: slices.Clone(s.o.Revisions), Requested: decl}))
			return
		}
	} else {
		ss.mu.Lock()
		inited, rev := ss.inited, ss.rev
		ss.mu.Unlock()
		if m.Method != MethodInitialize && m.Method != MethodPing && rev == "" && !inited {
			ss.send(m.ReplyError(CodeInvalidRequest, "server not initialized", nil))
			return
		}
	}
	r := &Request{Session: ss, Msg: m}
	var res any
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				res, err = nil, rpcErr(CodeInternalError, "internal error", nil)
			}
		}()
		res, err = ss.dispatch(ctx, r, modern)
	}()
	ss.mu.Lock()
	cancelled := fl.cancelled
	ss.mu.Unlock()
	if cancelled || (ctx.Err() != nil && ss.ctx.Err() != nil) {
		return // the peer abandoned the request; it expects no response
	}
	if err != nil {
		var ir *InputRequiredError
		var re *RPCError
		switch {
		case errors.As(err, &ir):
			ir.Result.ResultType = "input_required"
			ss.send(m.Reply(ir.Result))
		case errors.As(err, &re):
			ss.send(m.ReplyError(re.Code, re.Message, re.Data))
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			ss.send(m.ReplyError(CodeInternalError, "request cancelled", nil))
		default:
			ss.send(m.ReplyError(CodeInternalError, "internal error", nil))
		}
		return
	}
	if modern {
		res = s.decorate(m.Method, res)
	}
	ss.send(m.Reply(res))
}

func (s *Server) decorate(method string, res any) any {
	b, err := json.Marshal(res)
	if err != nil {
		return res
	}
	var mp map[string]json.RawMessage
	if json.Unmarshal(b, &mp) != nil || mp == nil {
		return res
	}
	if _, ok := mp["resultType"]; !ok {
		mp["resultType"] = json.RawMessage(`"complete"`)
	}
	switch method {
	case MethodDiscover, MethodToolsList, MethodPromptsList, MethodResourcesList, MethodResourcesRead, MethodResourcesTemplates:
		if _, ok := mp["ttlMs"]; !ok {
			mp["ttlMs"] = json.RawMessage(strconv.FormatInt(s.o.CacheTTLMs, 10))
		}
		if _, ok := mp["cacheScope"]; !ok {
			cs, _ := json.Marshal(s.o.CacheScope)
			mp["cacheScope"] = cs
		}
	}
	meta := map[string]json.RawMessage{}
	if raw, ok := mp["_meta"]; ok {
		_ = json.Unmarshal(raw, &meta)
	}
	if _, ok := meta[MetaServerInfo]; !ok {
		meta[MetaServerInfo], _ = json.Marshal(s.info)
		mp["_meta"], _ = json.Marshal(meta)
	}
	return mp
}

func page[T any](items []T, cursor string, size int) (out []T, next string, err error) {
	off := 0
	if cursor != "" {
		raw, e := base64.RawURLEncoding.DecodeString(cursor)
		if e != nil {
			return nil, "", InvalidParams("invalid cursor")
		}
		n, e := strconv.Atoi(string(raw))
		if e != nil || n < 0 || n > len(items) {
			return nil, "", InvalidParams("invalid cursor")
		}
		off = n
	}
	end := min(off+size, len(items))
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return items[off:end], next, nil
}

func paramsOf[T any](m *Message) (T, error) {
	v, err := Unmarshal[T](m.Params)
	if err != nil {
		return v, InvalidParams("invalid params")
	}
	return v, nil
}

func (ss *ServerSession) dispatch(ctx context.Context, r *Request, modern bool) (any, error) {
	s := ss.s
	m := r.Msg
	switch m.Method {
	case MethodInitialize:
		return ss.initialize(r)
	case MethodDiscover:
		if !modern {
			return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
		}
		return DiscoverResult{ResultType: "complete", SupportedVersions: slices.Clone(s.o.Revisions), Capabilities: s.capabilities(Rev20260728), Instructions: s.o.Instructions, TTLMs: s.o.CacheTTLMs, CacheScope: s.o.CacheScope}, nil
	case MethodPing:
		if modern {
			return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
		}
		return struct{}{}, nil
	case MethodLoggingSetLevel:
		p, err := paramsOf[SetLevelParams](m)
		if err != nil || logRank(p.Level) < 0 {
			return nil, InvalidParams("invalid level")
		}
		ss.mu.Lock()
		ss.logLevel = p.Level
		ss.mu.Unlock()
		return struct{}{}, nil
	case MethodToolsList:
		p, err := paramsOf[PageParams](m)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		items := make([]Tool, 0, len(s.tools))
		for _, t := range s.tools {
			items = append(items, t.tool)
		}
		s.mu.RUnlock()
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		if !ss.revOf(modern).HasStructuredOutput() {
			for i := range items {
				items[i].OutputSchema = nil
				items[i].Title = ""
				items[i].Icons = nil
			}
		}
		pg, next, err := page(items, p.Cursor, s.o.PageSize)
		if err != nil {
			return nil, err
		}
		return ListToolsResult{Tools: orEmpty(pg), NextCursor: next}, nil
	case MethodToolsCall:
		p, err := paramsOf[CallToolParams](m)
		if err != nil || p.Name == "" {
			return nil, InvalidParams("invalid params")
		}
		s.mu.RLock()
		t := s.tools[p.Name]
		s.mu.RUnlock()
		if t == nil {
			return nil, InvalidParams("unknown tool")
		}
		res, err := t.call(ctx, r, p.Arguments)
		if err != nil {
			return nil, err
		}
		if !ss.revOf(modern).HasStructuredOutput() {
			res.StructuredContent = nil
		}
		return res, nil
	case MethodResourcesList:
		p, err := paramsOf[PageParams](m)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		items := make([]Resource, 0, len(s.resources))
		for _, x := range s.resources {
			items = append(items, x.r)
		}
		s.mu.RUnlock()
		sort.Slice(items, func(i, j int) bool { return items[i].URI < items[j].URI })
		pg, next, err := page(items, p.Cursor, s.o.PageSize)
		if err != nil {
			return nil, err
		}
		return ListResourcesResult{Resources: orEmpty(pg), NextCursor: next}, nil
	case MethodResourcesTemplates:
		p, err := paramsOf[PageParams](m)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		items := make([]ResourceTemplate, 0, len(s.templates))
		for _, x := range s.templates {
			items = append(items, x.t)
		}
		s.mu.RUnlock()
		sort.Slice(items, func(i, j int) bool { return items[i].URITemplate < items[j].URITemplate })
		pg, next, err := page(items, p.Cursor, s.o.PageSize)
		if err != nil {
			return nil, err
		}
		return ListResourceTemplatesResult{ResourceTemplates: orEmpty(pg), NextCursor: next}, nil
	case MethodResourcesRead:
		p, err := paramsOf[ReadResourceParams](m)
		if err != nil || p.URI == "" {
			return nil, InvalidParams("invalid params")
		}
		s.mu.RLock()
		var h ResourceHandler
		if x := s.resources[p.URI]; x != nil {
			h = x.h
		} else {
			for _, t := range s.templates {
				if t.re.MatchString(p.URI) {
					h = t.h
					break
				}
			}
		}
		s.mu.RUnlock()
		if h == nil {
			code := CodeResourceNotFoundLegacy
			if modern {
				code = CodeInvalidParams
			}
			return nil, rpcErr(code, "resource not found", map[string]string{"uri": p.URI})
		}
		res, err := h(ctx, r, p.URI)
		if err != nil {
			return nil, err
		}
		if res.Contents == nil {
			res.Contents = []ResourceContents{}
		}
		return res, nil
	case MethodResourcesSubscribe, MethodResourcesUnsubscribe:
		if modern {
			return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
		}
		p, err := paramsOf[SubscribeParams](m)
		if err != nil || p.URI == "" {
			return nil, InvalidParams("invalid params")
		}
		ss.mu.Lock()
		if m.Method == MethodResourcesSubscribe {
			ss.resSubs[p.URI] = true
		} else {
			delete(ss.resSubs, p.URI)
		}
		ss.mu.Unlock()
		return struct{}{}, nil
	case MethodPromptsList:
		p, err := paramsOf[PageParams](m)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		items := make([]Prompt, 0, len(s.prompts))
		for _, x := range s.prompts {
			items = append(items, x.p)
		}
		s.mu.RUnlock()
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		pg, next, err := page(items, p.Cursor, s.o.PageSize)
		if err != nil {
			return nil, err
		}
		return ListPromptsResult{Prompts: orEmpty(pg), NextCursor: next}, nil
	case MethodPromptsGet:
		p, err := paramsOf[GetPromptParams](m)
		if err != nil || p.Name == "" {
			return nil, InvalidParams("invalid params")
		}
		s.mu.RLock()
		x := s.prompts[p.Name]
		s.mu.RUnlock()
		if x == nil {
			return nil, InvalidParams("unknown prompt")
		}
		for _, a := range x.p.Arguments {
			if _, ok := p.Arguments[a.Name]; a.Required && !ok {
				return nil, InvalidParams("missing required argument " + a.Name)
			}
		}
		res, err := x.h(ctx, r, p.Arguments)
		if err != nil {
			return nil, err
		}
		if res.Messages == nil {
			res.Messages = []PromptMessage{}
		}
		return res, nil
	case MethodComplete:
		s.mu.RLock()
		f := s.completer
		s.mu.RUnlock()
		if f == nil {
			return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
		}
		p, err := paramsOf[CompleteParams](m)
		if err != nil {
			return nil, err
		}
		res, err := f(ctx, r, &p)
		if err != nil {
			return nil, err
		}
		if res.Completion.Values == nil {
			res.Completion.Values = []string{}
		}
		return res, nil
	case MethodSubscriptionsListen:
		if !modern {
			return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
		}
		return ss.listen(ctx, r)
	}
	s.mu.RLock()
	h := s.methods[m.Method]
	s.mu.RUnlock()
	if h != nil {
		return h(ctx, r, m.Params)
	}
	return nil, rpcErr(CodeMethodNotFound, "method not found", nil)
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (ss *ServerSession) revOf(modern bool) Revision {
	if modern {
		return Rev20260728
	}
	return ss.Revision()
}

func (ss *ServerSession) initialize(r *Request) (any, error) {
	s := ss.s
	p, err := paramsOf[InitializeParams](r.Msg)
	if err != nil || p.ProtocolVersion == "" {
		return nil, InvalidParams("invalid initialize params")
	}
	rev, ok := Negotiate(p.ProtocolVersion, s.o.Revisions)
	if !ok {
		return nil, rpcErr(CodeInvalidParams, "unsupported protocol version", UnsupportedVersionData{Supported: slices.Clone(s.o.Revisions), Requested: p.ProtocolVersion})
	}
	ss.mu.Lock()
	ss.rev, ss.cinfo, ss.ccaps = rev, p.ClientInfo, p.Capabilities
	ss.mu.Unlock()
	if rs, ok := ss.conn.(RevisionSetter); ok {
		rs.SetRevision(rev)
	}
	return InitializeResult{ProtocolVersion: rev, Capabilities: s.capabilities(rev), ServerInfo: s.info, Instructions: s.o.Instructions}, nil
}

// listen serves subscriptions/listen: a long-lived stream of change
// notifications until the client closes it.
func (ss *ServerSession) listen(ctx context.Context, r *Request) (any, error) {
	var p struct {
		Notifications SubscriptionFilter `json:"notifications"`
	}
	if err := json.Unmarshal(r.Msg.Params, &p); err != nil {
		return nil, InvalidParams("invalid params")
	}
	sub := &listenSub{id: r.Msg.ID, filter: p.Notifications}
	ss.mu.Lock()
	ss.listens[sub.id.Key()] = sub
	ss.mu.Unlock()
	defer func() {
		ss.mu.Lock()
		delete(ss.listens, sub.id.Key())
		ss.mu.Unlock()
	}()
	ack, err := NewNotification(NotifSubscriptionsAck, map[string]any{"_meta": map[string]json.RawMessage{MetaSubscriptionID: sub.id.Raw()}, "notifications": p.Notifications})
	if err != nil {
		return nil, err
	}
	ack.Related = sub.id
	if err := ss.conn.Send(ctx, ack); err != nil {
		return nil, err
	}
	<-ctx.Done()
	if ss.ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return map[string]any{"_meta": map[string]json.RawMessage{MetaSubscriptionID: sub.id.Raw()}}, nil
}
