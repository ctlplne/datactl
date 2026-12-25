package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ClientOptions configure a Client.
type ClientOptions struct {
	Info         Implementation
	Capabilities ClientCapabilities
	// Revisions the client is willing to speak; default all of Supported. The
	// newest modern revision is tried first with server/discover, then the
	// newest legacy revision with initialize.
	Revisions []Revision
	// RequestTimeout bounds every call that has no earlier deadline.
	// Default 60s; negative disables.
	RequestTimeout time.Duration
	// ProbeTimeout bounds the era probe on transports without status codes.
	// Default 5s.
	ProbeTimeout time.Duration
	// MaxPages bounds pagination helpers. Default 100.
	MaxPages int
	// MaxInputRounds bounds 2026-07-28 multi round-trip retries. Default 8.
	MaxInputRounds int
	// Handlers for requests the server sends to the client.
	OnSampling func(ctx context.Context, p *CreateMessageParams) (*CreateMessageResult, error)
	OnElicit   func(ctx context.Context, p *ElicitParams) (*ElicitResult, error)
	OnRoots    func(ctx context.Context) (*ListRootsResult, error)
	// OnNotification receives every server notification that is not progress
	// for a call with a progress handler.
	OnNotification func(m *Message)
}

// Client connects to servers.
type Client struct{ o ClientOptions }

// NewClient creates a client.
func NewClient(o ClientOptions) *Client {
	if len(o.Revisions) == 0 {
		o.Revisions = slices.Clone(Supported)
	}
	slices.SortFunc(o.Revisions, func(a, b Revision) int { return -cmpRev(a, b) })
	if o.RequestTimeout == 0 {
		o.RequestTimeout = 60 * time.Second
	}
	if o.ProbeTimeout <= 0 {
		o.ProbeTimeout = 5 * time.Second
	}
	if o.MaxPages <= 0 {
		o.MaxPages = 100
	}
	if o.MaxInputRounds <= 0 {
		o.MaxInputRounds = 8
	}
	return &Client{o: o}
}

func cmpRev(a, b Revision) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Errors returned by the client.
var (
	ErrNoMutualVersion = errors.New("mcp: no protocol revision in common with the server")
	ErrSessionClosed   = errors.New("mcp: session closed")
)

type pendingCall struct {
	ch       chan *Message
	progress func(ProgressParams)
	notify   func(*Message)
}

// ClientSession is a connected, negotiated client.
type ClientSession struct {
	c    *Client
	conn Conn
	ctx  context.Context
	stop context.CancelFunc

	next atomic.Int64
	mu   sync.Mutex
	pend map[string]*pendingCall
	rev  Revision
	sinf Implementation
	scap ServerCapabilities
	ins  string
	err  error
	wg   sync.WaitGroup
}

// Connect opens a connection and negotiates a revision.
func (c *Client) Connect(ctx context.Context, t Transport) (*ClientSession, error) {
	conn, err := t.Connect(ctx)
	if err != nil {
		return nil, err
	}
	cs := &ClientSession{c: c, conn: conn, pend: map[string]*pendingCall{}}
	cs.ctx, cs.stop = context.WithCancel(context.WithoutCancel(ctx))
	cs.wg.Add(1)
	go cs.readLoop()
	if err := cs.negotiate(ctx); err != nil {
		_ = cs.Close()
		return nil, err
	}
	return cs, nil
}

func (cs *ClientSession) hasEra(modern bool) bool {
	return slices.ContainsFunc(cs.c.o.Revisions, func(r Revision) bool { return r.Known() && r.Modern() == modern })
}

func (cs *ClientSession) bestOf(modern bool, offered []Revision) (Revision, bool) {
	for _, r := range cs.c.o.Revisions { // newest first
		if r.Known() && r.Modern() == modern && (offered == nil || slices.Contains(offered, r)) {
			return r, true
		}
	}
	return "", false
}

func isModernCode(c int) bool {
	return c == CodeUnsupportedProtocol || c == CodeHeaderMismatch || c == CodeMissingClientCap
}

func (cs *ClientSession) negotiate(ctx context.Context) error {
	if cs.hasEra(true) {
		want, _ := cs.bestOf(true, nil)
		pctx, cancel := context.WithTimeout(ctx, cs.c.o.ProbeTimeout)
		var dr DiscoverResult
		err := cs.callAs(pctx, want, MethodDiscover, nil, &dr)
		cancel()
		var re *RPCError
		switch {
		case err == nil:
			if r, ok := cs.bestOf(true, dr.SupportedVersions); ok {
				cs.setModern(r, dr)
				return nil
			}
			if !cs.hasEra(false) {
				return ErrNoMutualVersion
			}
		case errors.As(err, &re) && re.Code == CodeUnsupportedProtocol:
			var d UnsupportedVersionData
			_ = json.Unmarshal(re.Data, &d)
			if r, ok := cs.bestOf(true, d.Supported); ok {
				var dr2 DiscoverResult
				if err := cs.callAs(ctx, r, MethodDiscover, nil, &dr2); err == nil {
					cs.setModern(r, dr2)
					return nil
				}
			}
			if !cs.hasEra(false) {
				return ErrNoMutualVersion
			}
		case errors.As(err, &re) && isModernCode(re.Code):
			return err
		default:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !cs.hasEra(false) {
				return fmt.Errorf("mcp: server did not answer server/discover: %w", err)
			}
		}
	}
	return cs.initialize(ctx)
}

func (cs *ClientSession) setModern(r Revision, dr DiscoverResult) {
	cs.mu.Lock()
	cs.rev, cs.scap, cs.ins = r, dr.Capabilities, dr.Instructions
	var meta map[string]json.RawMessage
	if json.Unmarshal(dr.Meta, &meta) == nil {
		_ = json.Unmarshal(meta[MetaServerInfo], &cs.sinf)
	}
	cs.mu.Unlock()
	if rs, ok := cs.conn.(RevisionSetter); ok {
		rs.SetRevision(r)
	}
}

func (cs *ClientSession) initialize(ctx context.Context) error {
	want, ok := cs.bestOf(false, nil)
	if !ok {
		return ErrNoMutualVersion
	}
	var res InitializeResult
	p := InitializeParams{ProtocolVersion: want, Capabilities: cs.c.o.Capabilities, ClientInfo: cs.c.o.Info}
	if err := cs.callAs(ctx, "", MethodInitialize, p, &res); err != nil {
		return err
	}
	if !slices.Contains(cs.c.o.Revisions, res.ProtocolVersion) || !res.ProtocolVersion.Legacy() {
		return ErrNoMutualVersion
	}
	cs.mu.Lock()
	cs.rev, cs.sinf, cs.scap, cs.ins = res.ProtocolVersion, res.ServerInfo, res.Capabilities, res.Instructions
	cs.mu.Unlock()
	if rs, ok := cs.conn.(RevisionSetter); ok {
		rs.SetRevision(res.ProtocolVersion)
	}
	return cs.Notify(ctx, MethodInitialized, nil)
}

// Revision is the negotiated revision.
func (cs *ClientSession) Revision() Revision { cs.mu.Lock(); defer cs.mu.Unlock(); return cs.rev }

// ServerInfo is the server's self-reported identity. It is not verified.
func (cs *ClientSession) ServerInfo() Implementation {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.sinf
}

// ServerCapabilities is what the server declared.
func (cs *ClientSession) ServerCapabilities() ServerCapabilities {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.scap
}

// Instructions are the server's usage notes.
func (cs *ClientSession) Instructions() string { cs.mu.Lock(); defer cs.mu.Unlock(); return cs.ins }

// SessionID is the transport session id, when the transport has one.
func (cs *ClientSession) SessionID() string { return cs.conn.Info().SessionID }

// Close ends the session.
func (cs *ClientSession) Close() error {
	cs.fail(ErrSessionClosed)
	err := cs.conn.Close()
	cs.stop()
	cs.wg.Wait()
	return err
}

func (cs *ClientSession) fail(err error) {
	cs.mu.Lock()
	if cs.err == nil {
		cs.err = err
	}
	pend := cs.pend
	cs.pend = map[string]*pendingCall{}
	cs.mu.Unlock()
	for _, p := range pend {
		select {
		case p.ch <- nil:
		default:
		}
	}
}

func (cs *ClientSession) closedErr() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.err != nil {
		return cs.err
	}
	return ErrSessionClosed
}

func (cs *ClientSession) readLoop() {
	defer cs.wg.Done()
	for {
		m, err := cs.conn.Recv(cs.ctx)
		if err != nil {
			if errors.Is(err, ErrBadFrame) {
				continue
			}
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				err = ErrSessionClosed
			}
			cs.fail(err)
			return
		}
		switch m.Kind {
		case KindResponse, KindError:
			cs.mu.Lock()
			p := cs.pend[m.ID.Key()]
			delete(cs.pend, m.ID.Key())
			cs.mu.Unlock()
			if p != nil {
				p.ch <- m
			}
		case KindNotification:
			cs.onNotification(m)
		case KindRequest:
			cs.wg.Add(1)
			go func() {
				defer cs.wg.Done()
				cs.serveRequest(m)
			}()
		}
	}
}

func (cs *ClientSession) onNotification(m *Message) {
	if m.Method == NotifProgress {
		if pp, err := Unmarshal[ProgressParams](m.Params); err == nil {
			if id, err := idFromToken(pp.ProgressToken); err == nil {
				cs.mu.Lock()
				p := cs.pend[id.Key()]
				cs.mu.Unlock()
				if p != nil && p.progress != nil {
					p.progress(pp)
					return
				}
			}
		}
	}
	// subscription routing (2026-07-28)
	sub := m.Related
	if raw, ok := m.RequestMeta()[MetaSubscriptionID]; ok {
		_ = sub.UnmarshalJSON(raw)
	}
	if !sub.IsZero() {
		cs.mu.Lock()
		p := cs.pend[sub.Key()]
		cs.mu.Unlock()
		if p != nil && p.notify != nil {
			p.notify(m)
			return
		}
	}
	if f := cs.c.o.OnNotification; f != nil {
		f(m)
	}
}

func idFromToken(tok json.RawMessage) (ID, error) {
	var id ID
	err := id.UnmarshalJSON(tok)
	return id, err
}

func (cs *ClientSession) serveRequest(m *Message) {
	o := cs.c.o
	ctx := cs.ctx
	var res any
	var err error
	switch m.Method {
	case MethodPing:
		res = struct{}{}
	case MethodSampling:
		if o.OnSampling == nil {
			err = rpcErr(CodeMethodNotFound, "sampling not supported", nil)
			break
		}
		var p CreateMessageParams
		if json.Unmarshal(m.Params, &p) != nil {
			err = InvalidParams("invalid params")
			break
		}
		res, err = o.OnSampling(ctx, &p)
	case MethodElicit:
		if o.OnElicit == nil {
			err = rpcErr(CodeMethodNotFound, "elicitation not supported", nil)
			break
		}
		var p ElicitParams
		if json.Unmarshal(m.Params, &p) != nil {
			err = InvalidParams("invalid params")
			break
		}
		res, err = o.OnElicit(ctx, &p)
	case MethodRootsList:
		if o.OnRoots == nil {
			err = rpcErr(CodeMethodNotFound, "roots not supported", nil)
			break
		}
		res, err = o.OnRoots(ctx)
	default:
		err = rpcErr(CodeMethodNotFound, "method not found", nil)
	}
	var out *Message
	var berr error
	if err != nil {
		var re *RPCError
		if errors.As(err, &re) {
			out, berr = m.ReplyError(re.Code, re.Message, re.Data)
		} else {
			out, berr = m.ReplyError(CodeInternalError, "internal error", nil)
		}
	} else {
		out, berr = m.Reply(res)
	}
	if berr == nil {
		_ = cs.conn.Send(ctx, out)
	}
}

// Notify sends a notification.
func (cs *ClientSession) Notify(ctx context.Context, method string, params any) error {
	p, err := paramsRaw(params)
	if err != nil {
		return err
	}
	if rev := cs.Revision(); rev.Modern() {
		if p, err = mergeMeta(p, rev, cs.c.o, ""); err != nil {
			return err
		}
	}
	n, err := NewNotification(method, p)
	if err != nil {
		return err
	}
	return cs.conn.Send(ctx, n)
}

// CallOption tunes one call.
type CallOption func(*callOpts)

type callOpts struct {
	progress func(ProgressParams)
	timeout  time.Duration
}

// WithProgress asks the server for progress and delivers it to f.
func WithProgress(f func(ProgressParams)) CallOption { return func(o *callOpts) { o.progress = f } }

// WithTimeout overrides the default request timeout for one call.
func WithTimeout(d time.Duration) CallOption { return func(o *callOpts) { o.timeout = d } }

func mergeMeta(raw json.RawMessage, rev Revision, o ClientOptions, token string) (json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return nil, errors.New("mcp: params must be an object")
		}
	}
	meta := map[string]json.RawMessage{}
	if m, ok := obj["_meta"]; ok {
		_ = json.Unmarshal(m, &meta)
	}
	meta[MetaProtocolVersion], _ = json.Marshal(rev)
	meta[MetaClientInfo], _ = json.Marshal(o.Info)
	meta[MetaClientCaps], _ = json.Marshal(o.Capabilities)
	if token != "" {
		meta["progressToken"] = json.RawMessage(token)
	}
	obj["_meta"], _ = json.Marshal(meta)
	return json.Marshal(obj)
}

// Call performs one request and decodes the result into result (which may be
// nil). Server errors come back as *RPCError.
func (cs *ClientSession) Call(ctx context.Context, method string, params any, result any, opts ...CallOption) error {
	return cs.callAs(ctx, cs.Revision(), method, params, result, opts...)
}

func (cs *ClientSession) callAs(ctx context.Context, rev Revision, method string, params any, result any, opts ...CallOption) error {
	var co callOpts
	for _, f := range opts {
		f(&co)
	}
	rounds := 0
	for {
		raw, err := cs.once(ctx, rev, method, params, co)
		if err != nil {
			return err
		}
		if rev.Modern() {
			var probe struct {
				ResultType    string                     `json:"resultType"`
				InputRequests map[string]json.RawMessage `json:"inputRequests"`
				RequestState  string                     `json:"requestState"`
			}
			if json.Unmarshal(raw, &probe) == nil && probe.ResultType == "input_required" {
				rounds++
				if rounds > cs.c.o.MaxInputRounds {
					return errors.New("mcp: too many input rounds")
				}
				resp, err := cs.fulfil(ctx, probe.InputRequests)
				if err != nil {
					return err
				}
				pm := map[string]json.RawMessage{}
				pr, _ := paramsRaw(params)
				if len(pr) > 0 {
					_ = json.Unmarshal(pr, &pm)
				}
				pm["inputResponses"], _ = json.Marshal(resp)
				if probe.RequestState != "" {
					pm["requestState"], _ = json.Marshal(probe.RequestState)
				}
				params = pm
				continue
			}
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(raw, result)
	}
}

func (cs *ClientSession) fulfil(ctx context.Context, reqs map[string]json.RawMessage) (map[string]any, error) {
	out := map[string]any{}
	for k, raw := range reqs {
		var r struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		var res any
		var err error
		o := cs.c.o
		switch r.Method {
		case MethodElicit:
			if o.OnElicit == nil {
				return nil, ErrNoCapability
			}
			var p ElicitParams
			_ = json.Unmarshal(r.Params, &p)
			res, err = o.OnElicit(ctx, &p)
		case MethodSampling:
			if o.OnSampling == nil {
				return nil, ErrNoCapability
			}
			var p CreateMessageParams
			_ = json.Unmarshal(r.Params, &p)
			res, err = o.OnSampling(ctx, &p)
		case MethodRootsList:
			if o.OnRoots == nil {
				return nil, ErrNoCapability
			}
			res, err = o.OnRoots(ctx)
		default:
			return nil, fmt.Errorf("mcp: unsupported input request %q", r.Method)
		}
		if err != nil {
			return nil, err
		}
		out[k] = res
	}
	return out, nil
}

func (cs *ClientSession) once(ctx context.Context, rev Revision, method string, params any, co callOpts) (json.RawMessage, error) {
	id := IntID(cs.next.Add(1))
	timeout := co.timeout
	if timeout == 0 {
		timeout = cs.c.o.RequestTimeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	raw, err := paramsRaw(params)
	if err != nil {
		return nil, err
	}
	token := ""
	if co.progress != nil {
		token = id.String()
	}
	if rev.Modern() {
		if raw, err = mergeMeta(raw, rev, cs.c.o, token); err != nil {
			return nil, err
		}
	} else if token != "" {
		if raw, err = mergeProgressToken(raw, token); err != nil {
			return nil, err
		}
	}
	req, err := NewRequest(id, method, raw)
	if err != nil {
		return nil, err
	}
	p := &pendingCall{ch: make(chan *Message, 1), progress: co.progress}
	cs.mu.Lock()
	if cs.err != nil {
		e := cs.err
		cs.mu.Unlock()
		return nil, e
	}
	cs.pend[id.Key()] = p
	cs.mu.Unlock()
	drop := func() {
		cs.mu.Lock()
		delete(cs.pend, id.Key())
		cs.mu.Unlock()
	}
	if err := cs.conn.Send(ctx, req); err != nil {
		drop()
		if ctx.Err() != nil {
			// The transport may have held the call until the response (HTTP
			// without an early stream); tell the server we gave up.
			cs.cancelRemote(id, ctx.Err())
		}
		return nil, err
	}
	select {
	case m := <-p.ch:
		if m == nil {
			return nil, cs.closedErr()
		}
		if m.Kind == KindError {
			return nil, m.Error
		}
		return m.Result, nil
	case <-ctx.Done():
		drop()
		cs.cancelRemote(id, ctx.Err())
		return nil, ctx.Err()
	}
}

func mergeProgressToken(raw json.RawMessage, token string) (json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, errors.New("mcp: params must be an object")
		}
	}
	meta := map[string]json.RawMessage{}
	if m, ok := obj["_meta"]; ok {
		_ = json.Unmarshal(m, &meta)
	}
	meta["progressToken"] = json.RawMessage(token)
	obj["_meta"], _ = json.Marshal(meta)
	return json.Marshal(obj)
}

func (cs *ClientSession) cancelRemote(id ID, cause error) {
	reason := "cancelled"
	if errors.Is(cause, context.DeadlineExceeded) {
		reason = "timeout"
	}
	n, err := NewNotification(NotifCancelled, CancelledParams{RequestID: id, Reason: reason})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(cs.ctx), 5*time.Second)
	defer cancel()
	_ = cs.conn.Send(ctx, n)
}

// ---- typed helpers ----

// Ping checks the server is alive (legacy revisions).
func (cs *ClientSession) Ping(ctx context.Context) error {
	return cs.Call(ctx, MethodPing, nil, nil)
}

// ListTools fetches one page.
func (cs *ClientSession) ListTools(ctx context.Context, cursor string) (*ListToolsResult, error) {
	var r ListToolsResult
	if err := cs.Call(ctx, MethodToolsList, PageParams{Cursor: cursor}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Tools fetches every page, up to MaxPages.
func (cs *ClientSession) Tools(ctx context.Context) ([]Tool, error) {
	return collect(cs, func(c string) ([]Tool, string, error) {
		r, err := cs.ListTools(ctx, c)
		if err != nil {
			return nil, "", err
		}
		return r.Tools, r.NextCursor, nil
	})
}

func collect[T any](cs *ClientSession, f func(string) ([]T, string, error)) ([]T, error) {
	var all []T
	cursor := ""
	for i := 0; i < cs.c.o.MaxPages; i++ {
		items, next, err := f(cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		cursor = next
	}
	return nil, errors.New("mcp: too many pages")
}

// CallTool calls a tool. args may be any value that encodes to an object.
func (cs *ClientSession) CallTool(ctx context.Context, name string, args any, opts ...CallOption) (*CallToolResult, error) {
	a, err := paramsRaw(args)
	if err != nil {
		return nil, err
	}
	var r CallToolResult
	if err := cs.Call(ctx, MethodToolsCall, CallToolParams{Name: name, Arguments: a}, &r, opts...); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListResources fetches one page of resources.
func (cs *ClientSession) ListResources(ctx context.Context, cursor string) (*ListResourcesResult, error) {
	var r ListResourcesResult
	if err := cs.Call(ctx, MethodResourcesList, PageParams{Cursor: cursor}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListResourceTemplates fetches one page of templates.
func (cs *ClientSession) ListResourceTemplates(ctx context.Context, cursor string) (*ListResourceTemplatesResult, error) {
	var r ListResourceTemplatesResult
	if err := cs.Call(ctx, MethodResourcesTemplates, PageParams{Cursor: cursor}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ReadResource reads a resource.
func (cs *ClientSession) ReadResource(ctx context.Context, uri string) (*ReadResourceResult, error) {
	var r ReadResourceResult
	if err := cs.Call(ctx, MethodResourcesRead, ReadResourceParams{URI: uri}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListPrompts fetches one page of prompts.
func (cs *ClientSession) ListPrompts(ctx context.Context, cursor string) (*ListPromptsResult, error) {
	var r ListPromptsResult
	if err := cs.Call(ctx, MethodPromptsList, PageParams{Cursor: cursor}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// GetPrompt renders a prompt.
func (cs *ClientSession) GetPrompt(ctx context.Context, name string, args map[string]string) (*GetPromptResult, error) {
	var r GetPromptResult
	if err := cs.Call(ctx, MethodPromptsGet, GetPromptParams{Name: name, Arguments: args}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Complete asks for argument completions.
func (cs *ClientSession) Complete(ctx context.Context, p CompleteParams) (*CompleteResult, error) {
	var r CompleteResult
	if err := cs.Call(ctx, MethodComplete, p, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// SetLogLevel sets the log level (legacy revisions; on 2026-07-28 the level
// travels in each request's _meta).
func (cs *ClientSession) SetLogLevel(ctx context.Context, level string) error {
	return cs.Call(ctx, MethodLoggingSetLevel, SetLevelParams{Level: level}, nil)
}

// Listen opens a subscriptions/listen stream (2026-07-28). Notifications
// arrive on handler until stop is called. It returns once the request is on
// its way; the server's acknowledgement arrives as a notification.
func (cs *ClientSession) Listen(ctx context.Context, f SubscriptionFilter, handler func(*Message)) (stop func(), err error) {
	if !cs.Revision().Modern() {
		return nil, errors.New("mcp: subscriptions/listen needs revision 2026-07-28")
	}
	id := IntID(cs.next.Add(1))
	raw, err := mergeMeta(nil, cs.Revision(), cs.c.o, "")
	if err != nil {
		return nil, err
	}
	obj := map[string]json.RawMessage{}
	_ = json.Unmarshal(raw, &obj)
	obj["notifications"], _ = json.Marshal(f)
	raw, _ = json.Marshal(obj)
	req, err := NewRequest(id, MethodSubscriptionsListen, raw)
	if err != nil {
		return nil, err
	}
	p := &pendingCall{ch: make(chan *Message, 1), notify: handler}
	cs.mu.Lock()
	cs.pend[id.Key()] = p
	cs.mu.Unlock()
	if err := cs.conn.Send(ctx, req); err != nil {
		cs.mu.Lock()
		delete(cs.pend, id.Key())
		cs.mu.Unlock()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cs.mu.Lock()
			delete(cs.pend, id.Key())
			cs.mu.Unlock()
			cs.cancelRemote(id, context.Canceled)
		})
	}, nil
}

// Subscribe asks for updates of one resource (legacy revisions).
func (cs *ClientSession) Subscribe(ctx context.Context, uri string) error {
	return cs.Call(ctx, MethodResourcesSubscribe, SubscribeParams{URI: uri}, nil)
}
