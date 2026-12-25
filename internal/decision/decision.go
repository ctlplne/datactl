// Package decision defines the source-neutral contract between something that
// wants to use data and the policy that governs it. The same types serve the
// gateway, the decision API, endpoint agents, the browser extension and the
// SDKs. The JSON form is a public contract: extend it additively only.
//
// Everything here is safe to store. Requests describe content with classes,
// counts, field names and digests and never carry the content itself.
package decision

import (
	"slices"
	"time"
)

// Schema identifies the JSON contract version.
const Schema = "datactl.decision/v1"

// Outcome is what the enforcement point must do.
type Outcome string

const (
	Allow                Outcome = "allow"
	AllowWithObligations Outcome = "allow_with_obligations"
	RequireJustification Outcome = "require_justification"
	Hold                 Outcome = "hold" // wait for an independent approval
	Quarantine           Outcome = "quarantine"
	Deny                 Outcome = "deny"
)

// restrictiveness orders outcomes. Higher wins when rules of equal standing
// disagree.
var restrictiveness = map[Outcome]int{
	Allow: 0, AllowWithObligations: 1, RequireJustification: 2, Hold: 3, Quarantine: 4, Deny: 5,
}

// Restrictiveness returns the order of o. Unknown outcomes rank as deny.
func (o Outcome) Restrictiveness() int {
	if r, ok := restrictiveness[o]; ok {
		return r
	}
	return restrictiveness[Deny]
}

// Permits reports whether the operation may proceed now, possibly after
// obligations are performed.
func (o Outcome) Permits() bool { return o == Allow || o == AllowWithObligations }

// Mode says whether an outcome was enforced or only recorded.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeCoach   Mode = "coach"
	ModeObserve Mode = "observe"
)

// Action names an operation on data. New actions are additive.
type Action string

const (
	ActionDataQuery       Action = "data.query"        // read from a source on behalf of a subject
	ActionToolCall        Action = "tool.call"         // invoke a tool with arguments
	ActionToolResult      Action = "tool.result"       // release a tool result to its caller
	ActionModelSubmit     Action = "model.submit"      // send content to a model
	ActionModelResponse   Action = "model.response"    // release a model response
	ActionFileUpload      Action = "file.upload"       // send a file to a destination
	ActionFileDownload    Action = "file.download"     // bring a file into scope
	ActionFileTransfer    Action = "file.transfer"     // partner or managed transfer
	ActionFormSubmit      Action = "form.submit"       // submit a web form
	ActionClipboardPaste  Action = "clipboard.paste"   // paste into an application
	ActionMailSend        Action = "mail.send"         // send a message
	ActionShareCreate     Action = "share.create"      // create or widen a share
	ActionRemovableWrite  Action = "removable.write"   // write to removable media
	ActionPrint           Action = "print"             // print a document
	ActionSyncFolderWrite Action = "sync_folder.write" // write into a synchronised folder
	ActionExport          Action = "export.create"     // create a bulk export
	ActionReidentify      Action = "reidentify"        // reverse a token substitution
)

// Actions lists every defined action.
func Actions() []Action {
	return []Action{ActionDataQuery, ActionToolCall, ActionToolResult, ActionModelSubmit, ActionModelResponse,
		ActionFileUpload, ActionFileDownload, ActionFileTransfer, ActionFormSubmit, ActionClipboardPaste, ActionMailSend,
		ActionShareCreate, ActionRemovableWrite, ActionPrint, ActionSyncFolderWrite, ActionExport, ActionReidentify}
}

// Channel names the enforcement surface that asked.
type Channel string

const (
	ChannelGatewayModel Channel = "gateway.model"
	ChannelGatewayMCP   Channel = "gateway.mcp"
	ChannelGatewayFile  Channel = "gateway.file"
	ChannelGatewayICAP  Channel = "gateway.icap" // web traffic handed over by a proxy through ICAP
	ChannelAPI          Channel = "api"
	ChannelSDK          Channel = "sdk"
	ChannelBrowser      Channel = "browser"
	ChannelEndpoint     Channel = "endpoint"
	ChannelEmail        Channel = "email"
	ChannelSaaS         Channel = "saas"
	ChannelMCPHost      Channel = "mcp.host"
)

// Request asks for one decision. Nil or empty fields mean "not supplied" and
// become unknown facts where a rule tests them.
type Request struct {
	Schema      string      `json:"schema"`
	ID          string      `json:"id"`                  // caller-chosen, unique per attempt
	Operation   string      `json:"operation,omitempty"` // stable identity shared by retries of the same effect
	Tenant      string      `json:"tenant"`              // resolved by the enforcement point, never trusted from a payload
	Action      Action      `json:"action"`
	Channel     Channel     `json:"channel"`
	Subject     Subject     `json:"subject"`
	Delegation  *Delegation `json:"delegation,omitempty"`
	Purpose     string      `json:"purpose,omitempty"`
	Resources   []Resource  `json:"resources,omitempty"`
	Destination Destination `json:"destination"`
	Content     *Content    `json:"content,omitempty"`
	Approval    *Approval   `json:"approval,omitempty"`
	Context     Context     `json:"context"`
}

// Subject is the principal executing the operation.
type Subject struct {
	Kind        string   `json:"kind"`               // human, agent, workload or service
	ID          string   `json:"id"`                 // datactl principal or provider reference
	Provider    string   `json:"provider,omitempty"` // identity provider that authenticated it
	Groups      []string `json:"groups,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	DeviceTrust string   `json:"device_trust,omitempty"` // managed, unmanaged or unknown
	AccountType string   `json:"account_type,omitempty"` // business, personal or unknown
	Assurance   string   `json:"assurance,omitempty"`    // how identity was established, for example mtls, oidc, token
}

// Delegation describes authority passed from a person or system to the subject.
type Delegation struct {
	GrantID       string    `json:"grant_id"`
	Status        string    `json:"status"` // valid, expired, revoked, mismatch, missing or unverified
	OnBehalfOf    string    `json:"on_behalf_of,omitempty"`
	Purpose       string    `json:"purpose,omitempty"`
	Audience      string    `json:"audience,omitempty"`
	Actions       []Action  `json:"actions,omitempty"`
	Destinations  []string  `json:"destinations,omitempty"`
	ResourceMatch string    `json:"resource_match,omitempty"` // match, mismatch or unknown
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
	Issuer        string    `json:"issuer,omitempty"`
}

// Resource is something the operation reads or changes.
type Resource struct {
	Ref         string   `json:"ref"`              // datactl object ID or a stable provider reference
	Kind        string   `json:"kind"`             // table, record, file, message, tool, index and so on
	Source      string   `json:"source,omitempty"` // datactl source ID
	Revision    string   `json:"revision,omitempty"`
	Classes     []string `json:"classes,omitempty"` // classes known from the inventory
	Tier        string   `json:"tier,omitempty"`
	Labels      []string `json:"labels,omitempty"`
	TenantMatch *bool    `json:"tenant_match,omitempty"` // false when the resource belongs to another customer or tenant
	Environment string   `json:"environment,omitempty"`  // production, test or unknown
	// Definition of a tool: approved, unapproved, or empty when the enforcement
	// point has not seen it.
	Definition string `json:"definition,omitempty"`
}

// Destination is where the result goes.
type Destination struct {
	ID          string `json:"id,omitempty"` // registered destination, empty when unregistered
	Kind        string `json:"kind"`         // model, tool, partner, person, storage, device or application
	Trust       string `json:"trust"`        // approved, approved_external, unapproved or unknown
	Provider    string `json:"provider,omitempty"`
	Account     string `json:"account,omitempty"`      // provider account or tenant reference
	AccountType string `json:"account_type,omitempty"` // business, personal or unknown
	Region      string `json:"region,omitempty"`
	Locality    string `json:"locality,omitempty"` // local (inside the customer's control) or external
}

// Content summarises what was inspected.
type Content struct {
	Digest         string         `json:"digest,omitempty"` // sha256 of the exact bytes the decision covers
	Bytes          int64          `json:"bytes"`
	MediaType      string         `json:"media_type,omitempty"`
	Inspection     string         `json:"inspection"` // complete, partial, uninspectable or not_inspected
	InspectionNote string         `json:"inspection_note,omitempty"`
	Classes        []ClassSummary `json:"classes,omitempty"`
	Fields         []string       `json:"fields,omitempty"` // field names present, for structured content
	Records        int64          `json:"records,omitempty"`
	Labels         []string       `json:"labels,omitempty"`
	// UniqueSubjects is the number of distinct data subjects, nil when the
	// sender did not count them. A pointer keeps "zero" apart from "unknown".
	UniqueSubjects *int64 `json:"unique_subjects,omitempty"`
}

// ClassSummary counts one data class without values.
type ClassSummary struct {
	Class         string  `json:"class"`
	Tier          string  `json:"tier"`
	Count         int64   `json:"count"`
	MaxConfidence float64 `json:"max_confidence"`
	State         string  `json:"state,omitempty"` // production, test, masked, tokenized, anonymized, unattributed or unknown
}

// Approval is evidence that an independent person approved exactly this
// operation.
type Approval struct {
	ID         string    `json:"id"`
	Status     string    `json:"status"` // pending, approved, refused, expired or mismatch
	ApprovedBy string    `json:"approved_by,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
}

// Context carries conditions around the request.
type Context struct {
	Time          time.Time `json:"time"`
	Justification string    `json:"justification,omitempty"` // presence only is evaluated; text is stored as an attachment to the record
	Region        string    `json:"region,omitempty"`
	Streaming     bool      `json:"streaming,omitempty"`
	SessionID     string    `json:"session_id,omitempty"`
}

// Obligation is a condition the enforcement point must fulfil before release.
type Obligation struct {
	Type        string            `json:"type"`                   // minimize, redact, tokenize, local_only, notify, coach, log_reason
	AllowFields []string          `json:"allow_fields,omitempty"` // minimize: every other field is removed
	Classes     []string          `json:"classes,omitempty"`      // redact or tokenize: classes to transform, patterns allowed
	Strategy    string            `json:"strategy,omitempty"`     // redact: remove, mask or label
	Params      map[string]string `json:"params,omitempty"`
}

// FactTest is one evaluated condition, safe to show.
type FactTest struct {
	Fact     string `json:"fact"`
	Op       string `json:"op"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`        // rendered safely: classes, counts, IDs and enumerations
	Result   string `json:"result"`        // true, false or unknown
	Why      string `json:"why,omitempty"` // reason a fact is unknown
}

// Reason links the outcome to a rule and the facts it tested.
type Reason struct {
	Code    string     `json:"code"`
	RuleID  string     `json:"rule_id,omitempty"`
	Tier    string     `json:"tier,omitempty"`
	Message string     `json:"message"`
	Tests   []FactTest `json:"tests,omitempty"`
}

// Observed is an outcome that a rule in observe or coach mode would have had.
type Observed struct {
	RuleID  string  `json:"rule_id"`
	Mode    Mode    `json:"mode"`
	Outcome Outcome `json:"outcome"`
	Code    string  `json:"code"`
}

// PolicyRef pins the exact policy that decided.
type PolicyRef struct {
	Set      string `json:"set"`
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
	Sequence int64  `json:"sequence"` // bundle sequence at the enforcement point
}

// Decision answers a Request.
type Decision struct {
	Schema        string       `json:"schema"`
	ID            string       `json:"id"`
	RequestID     string       `json:"request_id"`
	RequestDigest string       `json:"request_digest"` // canonical digest of the request the decision covers
	Outcome       Outcome      `json:"outcome"`
	Mode          Mode         `json:"mode"`
	Obligations   []Obligation `json:"obligations,omitempty"`
	Reasons       []Reason     `json:"reasons"`
	Alternative   string       `json:"alternative,omitempty"`
	Observed      []Observed   `json:"observed,omitempty"`
	Policy        PolicyRef    `json:"policy"`
	DecidedAt     time.Time    `json:"decided_at"`
	ExpiresAt     time.Time    `json:"expires_at"`
	Evidence      string       `json:"evidence,omitempty"`
}

// Stable reason codes. Clients may branch on them.
const (
	CodeAllowedByRule         = "allowed_by_rule"
	CodeGuardrail             = "guardrail"
	CodeRuleDenied            = "denied_by_rule"
	CodeException             = "approved_exception"
	CodeNoMatchingRule        = "no_matching_rule"
	CodeUnknownFact           = "unknown_fact"
	CodeDestinationUnapproved = "destination_unapproved"
	CodeDelegationMissing     = "delegation_missing"
	CodeDelegationExpired     = "delegation_expired"
	CodeDelegationRevoked     = "delegation_revoked"
	CodeDelegationMismatch    = "delegation_mismatch"
	CodeResourceMismatch      = "resource_mismatch"
	CodeTenantMismatch        = "tenant_mismatch"
	CodeUninspectable         = "content_uninspectable"
	CodeRestrictedClass       = "restricted_class"
	CodeApprovalRequired      = "approval_required"
	CodeApprovalInvalid       = "approval_invalid"
	CodeJustificationRequired = "justification_required"
	CodePolicyStale           = "policy_stale"
	CodePolicyMissing         = "policy_missing"
	CodeEvidenceUnavailable   = "evidence_unavailable"
	CodeOversized             = "content_oversized"
	CodeObserved              = "observed_only" // the deployment records outcomes without enforcing them
)

// Codes lists every stable reason code.
func Codes() []string {
	c := []string{CodeAllowedByRule, CodeGuardrail, CodeRuleDenied, CodeException, CodeNoMatchingRule, CodeUnknownFact,
		CodeDestinationUnapproved, CodeDelegationMissing, CodeDelegationExpired, CodeDelegationRevoked, CodeDelegationMismatch,
		CodeResourceMismatch, CodeTenantMismatch, CodeUninspectable, CodeRestrictedClass, CodeApprovalRequired,
		CodeApprovalInvalid, CodeJustificationRequired, CodePolicyStale, CodePolicyMissing, CodeEvidenceUnavailable, CodeOversized,
		CodeObserved}
	slices.Sort(c)
	return c
}
