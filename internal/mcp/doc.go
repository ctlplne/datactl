// Package mcp implements the Model Context Protocol for datactl.
//
// It serves two users: the enforcement gateway, which sits between a
// third-party client and a third-party server and inspects every message, and
// datactl's own MCP server. Both rely on the same layers:
//
//   - Message: a JSON-RPC 2.0 message parsed under strict limits that keeps
//     every unknown field byte for byte, so extensions survive forwarding.
//   - Conn: a message-oriented connection implemented by every transport
//     (Streamable HTTP, legacy HTTP+SSE, stdio) in both client and server roles.
//   - Hook: an interceptor that wraps a Conn and may inspect, rewrite, hold,
//     split, refuse or answer each message in either direction.
//   - Server and Client: typed tools, resources and prompts on top of a Conn.
//
// README.md lists the supported protocol revisions and what differs between
// them. Nothing in this package logs message content, and no code path creates
// an HTTP client with the default transport: callers inject an
// http.RoundTripper.
package mcp
