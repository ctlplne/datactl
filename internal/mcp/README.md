# internal/mcp

The Model Context Protocol library behind the datactl gateway (an inspecting man in the middle between a third-party client and a third-party server) and datactl's own MCP server. Product code has no dependency beyond the standard library. The official Go SDK is used only by `conformance/`, as an independent client and server.

Specification index: <https://modelcontextprotocol.io/specification>. This README summarises what matters to a gateway; it does not restate the specification.

## Supported revisions

| Revision | Era | Transports | Link |
|---|---|---|---|
| 2024-11-05 | legacy | HTTP+SSE (legacy, deprecated), stdio | <https://modelcontextprotocol.io/specification/2024-11-05> |
| 2025-03-26 | legacy | Streamable HTTP (sessions), stdio | <https://modelcontextprotocol.io/specification/2025-03-26> |
| 2025-06-18 | legacy | Streamable HTTP, stdio | <https://modelcontextprotocol.io/specification/2025-06-18> |
| 2025-11-25 | legacy | Streamable HTTP, stdio | <https://modelcontextprotocol.io/specification/2025-11-25> |
| 2026-07-28 (latest when written) | modern, stateless | Streamable HTTP (POST only), stdio | <https://modelcontextprotocol.io/specification/2026-07-28> |

"Legacy" revisions open with an `initialize` handshake and, over HTTP, a session. The modern revision removed both.

## What changed between revisions that a gateway must care about

**2024-11-05 to 2025-03-26.** Streamable HTTP replaced HTTP+SSE: one endpoint, POST with a JSON or SSE answer, optional GET stream, optional `Mcp-Session-Id`, `DELETE` ends a session, SSE resumption with `Last-Event-ID`. JSON-RPC batch arrays became explicit. Added OAuth 2.1 based authorization, tool annotations, audio content, progress `message`, a `completions` capability.

**2025-06-18.** Batching removed (a gateway must refuse arrays). `MCP-Protocol-Version` header required on every request after initialize. Structured tool output (`outputSchema`, `structuredContent`), resource links in tool results, elicitation (form), `title` fields, `_meta` rules. MCP servers became OAuth resource servers (RFC 9728 metadata, RFC 8707 resource indicators).

**2025-11-25.** Icons on tools, resources, templates and prompts. URL-mode elicitation and standards-based enum schemas. Sampling with tools. JSON Schema 2020-12 is the default dialect. Experimental core `tasks` (`tasks/get`, `tasks/result`, `tasks/list`, `tasks/cancel`, status notifications). SSE polling: a server may close a stream and the client resumes with `Last-Event-ID`; event ids should encode the stream. Invalid `Origin` must get 403. Input validation failures are tool errors, not protocol errors. Client ID Metadata Documents for OAuth.

**2026-07-28.** The largest change for gateways:
- No `initialize`, no sessions, no `Mcp-Session-Id`. Every request carries `_meta["io.modelcontextprotocol/protocolVersion"]`, `clientInfo` and `clientCapabilities`; results carry `serverInfo`. Mismatch gives `UnsupportedProtocolVersion` (-32022 with a `supported` list). `server/discover` advertises versions and capabilities.
- HTTP: POST only. `GET` stream and `DELETE` are gone (405). Required headers `Mcp-Method` and `Mcp-Name` (base64 sentinel encoding for unsafe values) mirror the body, and the server must reject mismatches with 400 and -32020 `HeaderMismatch`. `x-mcp-header` in a tool's `inputSchema` mirrors arguments into `Mcp-Param-*` headers. Unknown method is 404 with -32601.
- No resumption: `Last-Event-ID` and SSE event ids are removed; a broken stream loses the request. Closing the response stream is the cancellation on HTTP; stdio still uses `notifications/cancelled`.
- Servers never send JSON-RPC requests. Sampling, elicitation and roots become "multi round-trip requests": a result with `resultType: "input_required"`, `inputRequests` and `requestState`, answered by retrying with `inputResponses`. `requestState` is attacker-controlled input.
- Long-lived notifications use `subscriptions/listen` (a request whose response stream stays open, with `io.modelcontextprotocol/subscriptionId`). `ping`, `logging/setLevel` and `roots/list_changed` are removed; log level travels per request. Roots, sampling and logging are deprecated, as is HTTP+SSE.
- Every result has `resultType`; list and read results carry `ttlMs` and `cacheScope`. Tasks moved to the `io.modelcontextprotocol/tasks` extension. `inputSchema`/`outputSchema` accept any 2020-12 keyword and `structuredContent` may be any JSON value. Resource-not-found is -32602. Extensions are negotiated in `capabilities.extensions`. Error codes -32020 to -32099 are reserved for the specification.

## Feature matrix

| Feature | Message layer | Server builder | Client | Notes |
|---|---|---|---|---|
| JSON-RPC parse, ids kept verbatim, unknown members preserved | yes | | | strict limits, duplicate keys refused |
| Batch arrays | per revision (2024-11-05, 2025-03-26) | answered | not sent | |
| initialize and version negotiation | yes | yes | yes | |
| server/discover, per-request `_meta` | yes | yes | yes | era probe with fallback to initialize |
| tools list (paginated), call, content types, structuredContent, outputSchema | yes | yes | yes | unknown content types round-trip byte for byte |
| resources, templates, read, subscribe | yes | yes | yes | |
| prompts | yes | yes | yes | |
| completion | yes | yes | yes | |
| logging | yes | yes | yes | per-request level on 2026-07-28 |
| roots, sampling, elicitation (server to client) | yes | yes (legacy) | yes | on 2026-07-28 through input_required |
| progress, cancellation | yes | yes | yes | |
| list_changed, resource updated | yes | yes | yes | `subscriptions/listen` on 2026-07-28 |
| ping | yes | yes | yes | removed in 2026-07-28 |
| tasks (2025-11-25 core, 2026-07-28 extension) | typed views only | not implemented | not implemented | `HandleMethod` serves them raw |
| icons, annotations, `_meta` | yes | yes | yes | |
| Authorization (OAuth) | no | no | no | a gateway concern; headers pass through |
| `x-mcp-header` / `Mcp-Param-*` | no | not validated | not emitted | gateway must validate if it relies on them |

Unknown methods stay available as raw messages (`Message`, `Server.HandleMethod`).

## Transports

- **Streamable HTTP server** (`StreamableServer`): POST with JSON or SSE answer, GET stream, DELETE, `Mcp-Session-Id`, `MCP-Protocol-Version` validation, `Last-Event-ID` resumption from bounded per-stream buffers, Origin and Host validation (403), body and event limits, bounded sessions with idle expiry, server-initiated requests over the stream. Requests carrying 2026-07-28 `_meta` are served statelessly on the same endpoint.
- **Streamable HTTP client** (`StreamableClient`): every request goes through the injected `http.RoundTripper`; there is no default. Redirects are never followed. It resumes broken streams with `Last-Event-ID`, opens the standalone GET stream, sends DELETE on close, and closes a stream to cancel on the stateless revision.
- **Legacy HTTP+SSE** (`LegacySSEServer`, `LegacySSEClient`): 2024-11-05, marked deprecated. The client refuses an `endpoint` event that points at another origin.
- **stdio** (`StdioConn`, `ServeStdio`, `LaunchConfig`): newline-delimited. The launcher takes an absolute, clean path and an argument list, runs no shell, passes only the listed environment (plus named `InheritEnv` variables), refuses `LD_*` and `DYLD_*`, runs the child in its own process group, and escalates stdin close, SIGTERM, SIGKILL on `Close`. Child stderr goes only to the sink you give it.

## The hook interface

A `Hook` wraps any `Conn` (`Intercept`, or the `Hook` option on each transport) and sees every message in both directions with an `Event{Dir, Msg, Conn}`. It returns a `Verdict`:

| Verdict | Effect |
|---|---|
| `Pass()` | forward unchanged |
| `Replace(msgs...)` | forward these instead: rewrite (one message), split (several), drop (none) |
| `Reply(msgs...)` | answer toward the origin without forwarding; `ev.Refuse(code, msg, data)` builds the policy refusal |
| error or panic | fail closed: a request gets a generic -32603 error, anything else is dropped |

Contract, enforced on every verdict: replacing a request needs exactly one request with the same id; replacing a response at most one response with the same id; notifications may not turn into requests or responses. A violation is a hook failure. Held messages: `Intercept` may block, and delivery stays in arrival order. For inbound messages the hook runs concurrently so a held request does not hide a later `notifications/cancelled`; a cancellation for a still-held request cancels the hook's context and neither is delivered. Replies are not shown to the hook again. `Message.Related` ties a message to the client request whose stream carries it; `Message.With`/`WithParams`/`WithResult` rebuild a message and keep every other member's bytes and order. `Message.Meta` carries the HTTP headers and remote address of the request.

```go
refuse := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
	if ev.Dir == mcp.ToServer && ev.Msg.Kind == mcp.KindRequest &&
		ev.Msg.Method == mcp.MethodToolsCall && ev.Msg.MethodName() == "delete_all" {
		return ev.Refuse(mcp.CodePolicyRefused, "blocked by policy", map[string]string{"rule": "r17"})
	}
	return mcp.Pass(), nil
})
front := mcp.NewStreamableServer(&mcp.Proxy{Upstream: upstream}, mcp.StreamableServerOptions{Hook: refuse})
```

SSE events carry one message each, so "split an event" is `Replace` with several messages and "hold an event" is blocking in the hook. SSE comments, priming events and keep-alives are transport details a hook does not see.

## Limits (all configurable)

Message, HTTP body, SSE event and stdio line: 4 MiB. JSON depth: 64. Batch: 32. Sessions: 10,000, idle 30 min. Replay buffer per stream: 128 events and 256 KiB (progress notifications are evicted first; requests and responses are kept). Retained streams per session: 8, kept 2 min after finishing. Queued client messages per session: 64. Concurrent requests per connection in `Server`: 64. Client reconnects per stream: 5. Pages in client helpers: 100. Input-required rounds: 8. Measured: 1,000 live sessions cost about 4 KiB of heap each, excluding goroutine stacks.

## Conformance

`conformance/` runs against `github.com/modelcontextprotocol/go-sdk` v1.9.1 (test-only): SDK client to our server (every revision, HTTP, legacy SSE, stdio), our client to SDK server (the same), and an SDK client through a pass-through `Proxy` built from our two halves to an SDK server, including cancellation and a hook refusing a tool. Known SDK behaviour: v1.9.1 serves 2026-07-28 only in its stateless mode, and does not cancel a handler when a 2026-07-28 request stream closes, so the proxy cancellation run for that revision uses our server upstream.

## What a gateway author must still do

Authenticate callers and map them to identities (this package forwards headers in `Message.Meta` and validates nothing about them). Validate `x-mcp-header` mirrors if policy depends on them. Treat `requestState`, tool descriptions, annotations, `serverInfo` and every result as untrusted. Decide what to do with server-initiated requests (sampling, elicitation) which carry user data. Inspect `structuredContent`, embedded resources and resource links, not only text. Pair each downstream session with its own upstream session so ids cannot collide. Supply the egress-restricting `http.RoundTripper`. Handle task methods if tasks are in use. Bound upstream launches (stdio) and sessions. Never log message bodies.
