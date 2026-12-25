package mcp

import "slices"

// Revision is a protocol revision identified by its date.
type Revision string

// Protocol revisions this package understands.
const (
	Rev20241105 Revision = "2024-11-05"
	Rev20250326 Revision = "2025-03-26"
	Rev20250618 Revision = "2025-06-18"
	Rev20251125 Revision = "2025-11-25"
	Rev20260728 Revision = "2026-07-28"
)

// Supported lists every revision, newest first.
var Supported = []Revision{Rev20260728, Rev20251125, Rev20250618, Rev20250326, Rev20241105}

// Known reports whether r is a revision this package implements.
func (r Revision) Known() bool { return slices.Contains(Supported, r) }

// Modern reports whether the revision is stateless: no initialize handshake,
// no sessions, per-request metadata, and no server-initiated requests.
func (r Revision) Modern() bool { return r == Rev20260728 }

// Legacy is the opposite of Modern for known revisions.
func (r Revision) Legacy() bool { return r.Known() && !r.Modern() }

// AllowsBatch reports whether JSON-RPC batch arrays are part of the revision.
// Batching was permitted by 2024-11-05 (through JSON-RPC), made explicit in
// 2025-03-26 and removed in 2025-06-18.
func (r Revision) AllowsBatch() bool { return r == Rev20241105 || r == Rev20250326 }

// HasStructuredOutput reports outputSchema and structuredContent (2025-06-18+).
func (r Revision) HasStructuredOutput() bool { return r.Known() && r >= Rev20250618 }

// HasElicitation reports the elicitation feature (2025-06-18+).
func (r Revision) HasElicitation() bool { return r.Known() && r >= Rev20250618 }

// RequiresVersionHeader reports whether HTTP requests after initialization
// must carry MCP-Protocol-Version (2025-06-18+).
func (r Revision) RequiresVersionHeader() bool { return r.Known() && r >= Rev20250618 }

// HasStreamableHTTP reports whether the revision uses Streamable HTTP. The
// 2024-11-05 revision used the legacy HTTP+SSE transport.
func (r Revision) HasStreamableHTTP() bool { return r.Known() && r >= Rev20250326 }

// HasLegacyTasks reports the experimental tasks utility in the core protocol
// (2025-11-25 only; 2026-07-28 moved tasks to an extension).
func (r Revision) HasLegacyTasks() bool { return r == Rev20251125 }

// Negotiate implements the legacy initialize rule: reply with the requested
// revision when supported, otherwise with the newest legacy revision offered.
// ok is false when the offer contains no legacy revision.
func Negotiate(requested Revision, offered []Revision) (Revision, bool) {
	if slices.Contains(offered, requested) && requested.Legacy() {
		return requested, true
	}
	var best Revision
	for _, r := range offered {
		if r.Legacy() && r > best {
			best = r
		}
	}
	return best, best != ""
}

// Modern _meta keys defined by revision 2026-07-28.
const (
	MetaProtocolVersion = "io.modelcontextprotocol/protocolVersion"
	MetaClientInfo      = "io.modelcontextprotocol/clientInfo"
	MetaClientCaps      = "io.modelcontextprotocol/clientCapabilities"
	MetaServerInfo      = "io.modelcontextprotocol/serverInfo"
	MetaLogLevel        = "io.modelcontextprotocol/logLevel"
	MetaSubscriptionID  = "io.modelcontextprotocol/subscriptionId"
)

// JSON-RPC and MCP error codes.
const (
	CodeParseError             = -32700
	CodeInvalidRequest         = -32600
	CodeMethodNotFound         = -32601
	CodeInvalidParams          = -32602
	CodeInternalError          = -32603
	CodeURLElicitationNeeded   = -32042
	CodeHeaderMismatch         = -32020
	CodeMissingClientCap       = -32021
	CodeUnsupportedProtocol    = -32022
	CodePolicyRefused          = -32010 // implementation-defined range; used by gateways for policy refusals
	CodeResourceNotFoundLegacy = -32002
)
