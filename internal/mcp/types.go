package mcp

import (
	"bytes"
	"encoding/json"
)

// Method names. Methods not listed here stay available as raw messages.
const (
	MethodInitialize           = "initialize"
	MethodInitialized          = "notifications/initialized"
	MethodDiscover             = "server/discover"
	MethodPing                 = "ping"
	MethodToolsList            = "tools/list"
	MethodToolsCall            = "tools/call"
	MethodResourcesList        = "resources/list"
	MethodResourcesRead        = "resources/read"
	MethodResourcesTemplates   = "resources/templates/list"
	MethodResourcesSubscribe   = "resources/subscribe"
	MethodResourcesUnsubscribe = "resources/unsubscribe"
	MethodPromptsList          = "prompts/list"
	MethodPromptsGet           = "prompts/get"
	MethodComplete             = "completion/complete"
	MethodLoggingSetLevel      = "logging/setLevel"
	MethodRootsList            = "roots/list"
	MethodSampling             = "sampling/createMessage"
	MethodElicit               = "elicitation/create"
	MethodTasksGet             = "tasks/get"
	MethodTasksResult          = "tasks/result"
	MethodTasksList            = "tasks/list"
	MethodTasksCancel          = "tasks/cancel"
	MethodTasksUpdate          = "tasks/update"
	MethodSubscriptionsListen  = "subscriptions/listen"

	NotifCancelled        = "notifications/cancelled"
	NotifProgress         = "notifications/progress"
	NotifMessage          = "notifications/message"
	NotifToolsChanged     = "notifications/tools/list_changed"
	NotifResourcesChanged = "notifications/resources/list_changed"
	NotifResourceUpdated  = "notifications/resources/updated"
	NotifPromptsChanged   = "notifications/prompts/list_changed"
	NotifRootsChanged     = "notifications/roots/list_changed"
	NotifElicitComplete   = "notifications/elicitation/complete"
	NotifTaskStatus       = "notifications/tasks/status"
	NotifSubscriptionsAck = "notifications/subscriptions/acknowledged"
)

// Implementation names a client or server.
type Implementation struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	WebsiteURL  string `json:"websiteUrl,omitempty"`
	Icons       []Icon `json:"icons,omitempty"`
}

// Icon is display metadata (2025-11-25+).
type Icon struct {
	Src      string   `json:"src"`
	MIMEType string   `json:"mimeType,omitempty"`
	Sizes    []string `json:"sizes,omitempty"`
	Theme    string   `json:"theme,omitempty"`
}

// ClientCapabilities is what a client declares. Members it does not model are
// kept in Raw.
type ClientCapabilities struct {
	Roots *struct {
		ListChanged bool `json:"listChanged,omitempty"`
	} `json:"roots,omitempty"`
	Sampling     json.RawMessage            `json:"sampling,omitempty"`
	Elicitation  json.RawMessage            `json:"elicitation,omitempty"`
	Tasks        json.RawMessage            `json:"tasks,omitempty"`
	Extensions   map[string]json.RawMessage `json:"extensions,omitempty"`
	Experimental map[string]json.RawMessage `json:"experimental,omitempty"`
}

// ServerCapabilities is what a server declares.
type ServerCapabilities struct {
	Tools        *ToolsCapability           `json:"tools,omitempty"`
	Resources    *ResourcesCapability       `json:"resources,omitempty"`
	Prompts      *PromptsCapability         `json:"prompts,omitempty"`
	Logging      json.RawMessage            `json:"logging,omitempty"`
	Completions  json.RawMessage            `json:"completions,omitempty"`
	Tasks        json.RawMessage            `json:"tasks,omitempty"`
	Extensions   map[string]json.RawMessage `json:"extensions,omitempty"`
	Experimental map[string]json.RawMessage `json:"experimental,omitempty"`
}

// ToolsCapability etc. mirror the capability objects.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

// ResourcesCapability declares resource support.
type ResourcesCapability struct {
	Subscribe   bool `json:"subscribe,omitempty"`
	ListChanged bool `json:"listChanged,omitempty"`
}

// PromptsCapability declares prompt support.
type PromptsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

// InitializeParams is the legacy handshake request.
type InitializeParams struct {
	ProtocolVersion Revision           `json:"protocolVersion"`
	Capabilities    ClientCapabilities `json:"capabilities"`
	ClientInfo      Implementation     `json:"clientInfo"`
	Meta            json.RawMessage    `json:"_meta,omitempty"`
}

// InitializeResult is the legacy handshake response.
type InitializeResult struct {
	ProtocolVersion Revision           `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      Implementation     `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
	Meta            json.RawMessage    `json:"_meta,omitempty"`
}

// DiscoverResult answers server/discover (2026-07-28).
type DiscoverResult struct {
	ResultType        string             `json:"resultType"`
	SupportedVersions []Revision         `json:"supportedVersions"`
	Capabilities      ServerCapabilities `json:"capabilities"`
	Instructions      string             `json:"instructions,omitempty"`
	TTLMs             int64              `json:"ttlMs"`
	CacheScope        string             `json:"cacheScope"`
	Meta              json.RawMessage    `json:"_meta,omitempty"`
}

// UnsupportedVersionData is the data of an UnsupportedProtocolVersion error.
type UnsupportedVersionData struct {
	Supported []Revision `json:"supported"`
	Requested Revision   `json:"requested"`
}

// PageParams carries a pagination cursor.
type PageParams struct {
	Cursor string          `json:"cursor,omitempty"`
	Meta   json.RawMessage `json:"_meta,omitempty"`
}

// Annotations are audience and priority hints. They are untrusted input.
type Annotations struct {
	Audience     []string `json:"audience,omitempty"`
	Priority     *float64 `json:"priority,omitempty"`
	LastModified string   `json:"lastModified,omitempty"`
}

// ToolAnnotations are behaviour hints. They are untrusted unless the server is.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Tool describes a callable tool.
type Tool struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description,omitempty"`
	InputSchema  json.RawMessage  `json:"inputSchema"`
	OutputSchema json.RawMessage  `json:"outputSchema,omitempty"`
	Annotations  *ToolAnnotations `json:"annotations,omitempty"`
	Icons        []Icon           `json:"icons,omitempty"`
	Execution    json.RawMessage  `json:"execution,omitempty"`
	Meta         json.RawMessage  `json:"_meta,omitempty"`
}

// Cacheable carries the 2026-07-28 caching hints on list and read results.
type Cacheable struct {
	TTLMs      *int64 `json:"ttlMs,omitempty"`
	CacheScope string `json:"cacheScope,omitempty"`
}

// ListToolsResult is one page of tools.
type ListToolsResult struct {
	ResultType string          `json:"resultType,omitempty"`
	Tools      []Tool          `json:"tools"`
	NextCursor string          `json:"nextCursor,omitempty"`
	Meta       json.RawMessage `json:"_meta,omitempty"`
	Cacheable
}

// Content is one content block of a tool result or prompt message. The type
// is open: unknown types keep their bytes and round-trip unchanged.
type Content struct {
	Type        string            `json:"type"`
	Text        string            `json:"text,omitempty"`
	Data        string            `json:"data,omitempty"`     // image, audio: base64
	MIMEType    string            `json:"mimeType,omitempty"` // image, audio, resource_link
	URI         string            `json:"uri,omitempty"`      // resource_link
	Name        string            `json:"name,omitempty"`     // resource_link
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Size        *int64            `json:"size,omitempty"`
	Resource    *ResourceContents `json:"resource,omitempty"` // resource (embedded)
	Annotations *Annotations      `json:"annotations,omitempty"`
	Icons       []Icon            `json:"icons,omitempty"`
	Meta        json.RawMessage   `json:"_meta,omitempty"`

	raw json.RawMessage
}

// Content type names.
const (
	ContentText         = "text"
	ContentImage        = "image"
	ContentAudio        = "audio"
	ContentResourceLink = "resource_link"
	ContentResource     = "resource"
)

// UnmarshalJSON keeps the original bytes so unknown members survive.
func (c *Content) UnmarshalJSON(b []byte) error {
	type alias Content
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*c = Content(a)
	c.raw = bytes.Clone(b)
	return nil
}

// MarshalJSON writes the original bytes for an unmodified decoded block.
func (c Content) MarshalJSON() ([]byte, error) {
	if c.raw != nil {
		return c.raw, nil
	}
	type alias Content
	return json.Marshal(alias(c))
}

// Raw returns the exact bytes the block was decoded from, or nil.
func (c Content) Raw() json.RawMessage { return c.raw }

// TextContent builds a text block.
func TextContent(s string) Content { return Content{Type: ContentText, Text: s} }

// CallToolParams is the tools/call request.
type CallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Task      json.RawMessage `json:"task,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
	// 2026-07-28 multi round-trip retry fields.
	InputResponses json.RawMessage `json:"inputResponses,omitempty"`
	RequestState   string          `json:"requestState,omitempty"`
}

// CallToolResult is the tools/call result. StructuredContent may be any JSON
// value from 2026-07-28 on.
type CallToolResult struct {
	ResultType        string          `json:"resultType,omitempty"`
	Content           []Content       `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
	Meta              json.RawMessage `json:"_meta,omitempty"`
}

// Resource describes a readable resource.
type Resource struct {
	URI         string          `json:"uri"`
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	MIMEType    string          `json:"mimeType,omitempty"`
	Size        *int64          `json:"size,omitempty"`
	Annotations *Annotations    `json:"annotations,omitempty"`
	Icons       []Icon          `json:"icons,omitempty"`
	Meta        json.RawMessage `json:"_meta,omitempty"`
}

// ResourceTemplate describes a URI template of resources.
type ResourceTemplate struct {
	URITemplate string          `json:"uriTemplate"`
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	MIMEType    string          `json:"mimeType,omitempty"`
	Annotations *Annotations    `json:"annotations,omitempty"`
	Icons       []Icon          `json:"icons,omitempty"`
	Meta        json.RawMessage `json:"_meta,omitempty"`
}

// ListResourcesResult is one page of resources.
type ListResourcesResult struct {
	ResultType string          `json:"resultType,omitempty"`
	Resources  []Resource      `json:"resources"`
	NextCursor string          `json:"nextCursor,omitempty"`
	Meta       json.RawMessage `json:"_meta,omitempty"`
	Cacheable
}

// ListResourceTemplatesResult is one page of templates.
type ListResourceTemplatesResult struct {
	ResultType        string             `json:"resultType,omitempty"`
	ResourceTemplates []ResourceTemplate `json:"resourceTemplates"`
	NextCursor        string             `json:"nextCursor,omitempty"`
	Meta              json.RawMessage    `json:"_meta,omitempty"`
	Cacheable
}

// ResourceContents is text or binary resource content.
type ResourceContents struct {
	URI      string          `json:"uri"`
	MIMEType string          `json:"mimeType,omitempty"`
	Text     *string         `json:"text,omitempty"`
	Blob     string          `json:"blob,omitempty"`
	Meta     json.RawMessage `json:"_meta,omitempty"`
}

// ReadResourceParams is the resources/read request.
type ReadResourceParams struct {
	URI            string          `json:"uri"`
	Meta           json.RawMessage `json:"_meta,omitempty"`
	InputResponses json.RawMessage `json:"inputResponses,omitempty"`
	RequestState   string          `json:"requestState,omitempty"`
}

// ReadResourceResult is the resources/read result.
type ReadResourceResult struct {
	ResultType string             `json:"resultType,omitempty"`
	Contents   []ResourceContents `json:"contents"`
	Meta       json.RawMessage    `json:"_meta,omitempty"`
	Cacheable
}

// PromptArgument declares a prompt argument.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt describes a prompt template.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
	Icons       []Icon           `json:"icons,omitempty"`
	Meta        json.RawMessage  `json:"_meta,omitempty"`
}

// ListPromptsResult is one page of prompts.
type ListPromptsResult struct {
	ResultType string          `json:"resultType,omitempty"`
	Prompts    []Prompt        `json:"prompts"`
	NextCursor string          `json:"nextCursor,omitempty"`
	Meta       json.RawMessage `json:"_meta,omitempty"`
	Cacheable
}

// GetPromptParams is the prompts/get request.
type GetPromptParams struct {
	Name           string            `json:"name"`
	Arguments      map[string]string `json:"arguments,omitempty"`
	Meta           json.RawMessage   `json:"_meta,omitempty"`
	InputResponses json.RawMessage   `json:"inputResponses,omitempty"`
	RequestState   string            `json:"requestState,omitempty"`
}

// PromptMessage is one message of a prompt.
type PromptMessage struct {
	Role    string  `json:"role"`
	Content Content `json:"content"`
}

// GetPromptResult is the prompts/get result.
type GetPromptResult struct {
	ResultType  string          `json:"resultType,omitempty"`
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
	Meta        json.RawMessage `json:"_meta,omitempty"`
}

// CompleteParams is the completion/complete request.
type CompleteParams struct {
	Ref      json.RawMessage `json:"ref"`
	Argument struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"argument"`
	Context *struct {
		Arguments map[string]string `json:"arguments,omitempty"`
	} `json:"context,omitempty"`
	Meta json.RawMessage `json:"_meta,omitempty"`
}

// CompleteResult is the completion/complete result.
type CompleteResult struct {
	Completion struct {
		Values  []string `json:"values"`
		Total   *int     `json:"total,omitempty"`
		HasMore bool     `json:"hasMore,omitempty"`
	} `json:"completion"`
	ResultType string          `json:"resultType,omitempty"`
	Meta       json.RawMessage `json:"_meta,omitempty"`
}

// Logging levels (RFC 5424).
const (
	LevelDebug     = "debug"
	LevelInfo      = "info"
	LevelNotice    = "notice"
	LevelWarning   = "warning"
	LevelError     = "error"
	LevelCritical  = "critical"
	LevelAlert     = "alert"
	LevelEmergency = "emergency"
)

// SetLevelParams is logging/setLevel.
type SetLevelParams struct {
	Level string `json:"level"`
}

// LogMessageParams is notifications/message.
type LogMessageParams struct {
	Level  string          `json:"level"`
	Logger string          `json:"logger,omitempty"`
	Data   json.RawMessage `json:"data"`
	Meta   json.RawMessage `json:"_meta,omitempty"`
}

// Root is a filesystem root a client exposes.
type Root struct {
	URI  string          `json:"uri"`
	Name string          `json:"name,omitempty"`
	Meta json.RawMessage `json:"_meta,omitempty"`
}

// ListRootsResult is the roots/list result.
type ListRootsResult struct {
	Roots []Root          `json:"roots"`
	Meta  json.RawMessage `json:"_meta,omitempty"`
}

// SamplingMessage is one message of a sampling request or result.
type SamplingMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"` // one content block or, from 2025-11-25, an array
}

// CreateMessageParams is sampling/createMessage.
type CreateMessageParams struct {
	Messages         []SamplingMessage `json:"messages"`
	ModelPreferences json.RawMessage   `json:"modelPreferences,omitempty"`
	SystemPrompt     string            `json:"systemPrompt,omitempty"`
	IncludeContext   string            `json:"includeContext,omitempty"`
	Temperature      *float64          `json:"temperature,omitempty"`
	MaxTokens        int               `json:"maxTokens"`
	StopSequences    []string          `json:"stopSequences,omitempty"`
	Metadata         json.RawMessage   `json:"metadata,omitempty"`
	Tools            json.RawMessage   `json:"tools,omitempty"`
	ToolChoice       json.RawMessage   `json:"toolChoice,omitempty"`
	Meta             json.RawMessage   `json:"_meta,omitempty"`
}

// CreateMessageResult is the sampling result.
type CreateMessageResult struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	Model      string          `json:"model"`
	StopReason string          `json:"stopReason,omitempty"`
	Meta       json.RawMessage `json:"_meta,omitempty"`
}

// ElicitParams is elicitation/create. Mode is "form" (default) or "url"
// (2025-11-25+).
type ElicitParams struct {
	Mode            string          `json:"mode,omitempty"`
	Message         string          `json:"message"`
	RequestedSchema json.RawMessage `json:"requestedSchema,omitempty"`
	URL             string          `json:"url,omitempty"`
	ElicitationID   string          `json:"elicitationId,omitempty"`
	Meta            json.RawMessage `json:"_meta,omitempty"`
}

// ElicitResult is the elicitation result.
type ElicitResult struct {
	Action  string          `json:"action"` // accept, decline, cancel
	Content json.RawMessage `json:"content,omitempty"`
	Meta    json.RawMessage `json:"_meta,omitempty"`
}

// ProgressParams is notifications/progress. The token is a string or number
// and is kept as JSON text.
type ProgressParams struct {
	ProgressToken json.RawMessage `json:"progressToken"`
	Progress      float64         `json:"progress"`
	Total         *float64        `json:"total,omitempty"`
	Message       string          `json:"message,omitempty"`
	Meta          json.RawMessage `json:"_meta,omitempty"`
}

// CancelledParams is notifications/cancelled. RequestID is absent for task
// cancellation in some revisions.
type CancelledParams struct {
	RequestID ID     `json:"requestId"`
	Reason    string `json:"reason,omitempty"`
}

// ResourceUpdatedParams is notifications/resources/updated.
type ResourceUpdatedParams struct {
	URI string `json:"uri"`
}

// SubscribeParams is resources/subscribe and resources/unsubscribe.
type SubscribeParams struct {
	URI string `json:"uri"`
}

// Task is the 2025-11-25 experimental task object.
type Task struct {
	TaskID        string          `json:"taskId"`
	Status        string          `json:"status"`
	StatusMessage string          `json:"statusMessage,omitempty"`
	CreatedAt     string          `json:"createdAt,omitempty"`
	LastUpdatedAt string          `json:"lastUpdatedAt,omitempty"`
	TTL           json.RawMessage `json:"ttl,omitempty"`
	PollInterval  *int64          `json:"pollInterval,omitempty"`
	Meta          json.RawMessage `json:"_meta,omitempty"`
}

// InputRequiredResult is the 2026-07-28 multi round-trip interim result.
type InputRequiredResult struct {
	ResultType    string                     `json:"resultType"` // "input_required"
	InputRequests map[string]json.RawMessage `json:"inputRequests,omitempty"`
	RequestState  string                     `json:"requestState,omitempty"`
	Meta          json.RawMessage            `json:"_meta,omitempty"`
}

// SubscriptionFilter is the notifications member of subscriptions/listen.
type SubscriptionFilter struct {
	ToolsListChanged      bool     `json:"toolsListChanged,omitempty"`
	PromptsListChanged    bool     `json:"promptsListChanged,omitempty"`
	ResourcesListChanged  bool     `json:"resourcesListChanged,omitempty"`
	ResourceSubscriptions []string `json:"resourceSubscriptions,omitempty"`
}

// ModernMeta is the per-request metadata of revision 2026-07-28.
type ModernMeta struct {
	ProtocolVersion Revision            `json:"io.modelcontextprotocol/protocolVersion"`
	ClientInfo      *Implementation     `json:"io.modelcontextprotocol/clientInfo,omitempty"`
	ClientCaps      *ClientCapabilities `json:"io.modelcontextprotocol/clientCapabilities,omitempty"`
	LogLevel        string              `json:"io.modelcontextprotocol/logLevel,omitempty"`
}

// RequestMeta extracts params._meta of a message as a generic map.
func (m *Message) RequestMeta() map[string]json.RawMessage {
	if len(m.Params) == 0 {
		return nil
	}
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return nil
	}
	return p.Meta
}

// DeclaredRevision returns the 2026-07-28 protocolVersion carried in
// params._meta, and whether the message carries one.
func (m *Message) DeclaredRevision() (Revision, bool) {
	raw, ok := m.RequestMeta()[MetaProtocolVersion]
	if !ok {
		return "", false
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return "", true
	}
	return Revision(v), true
}

// ProgressToken returns params._meta.progressToken as JSON text, if any.
func (m *Message) ProgressToken() json.RawMessage {
	return m.RequestMeta()["progressToken"]
}

// MethodName returns params.name or params.uri for the methods whose target a
// gateway routes on (tools/call, prompts/get, resources/read).
func (m *Message) MethodName() string {
	var p struct {
		Name string `json:"name"`
		URI  string `json:"uri"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return ""
	}
	switch m.Method {
	case MethodToolsCall, MethodPromptsGet:
		return p.Name
	case MethodResourcesRead, MethodResourcesSubscribe, MethodResourcesUnsubscribe:
		return p.URI
	}
	return ""
}
