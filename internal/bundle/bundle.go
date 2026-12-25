// Package bundle defines what an enforcement point needs to decide on its own:
// the approved policy, registered destinations, routes, agents, grant keys,
// revocations and the tenant's classification rules, signed as one document.
package bundle

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
)

// Schema identifies the format.
const Schema = "datactl.bundle/v1"

// Bundle is the signed content.
type Bundle struct {
	Schema         string              `json:"schema"`
	Tenant         string              `json:"tenant"`
	Group          string              `json:"group"`
	Sequence       int64               `json:"sequence"`
	IssuedAt       time.Time           `json:"issued_at"`
	NotAfter       time.Time           `json:"not_after"`
	StaleAfter     int64               `json:"stale_after_seconds"`
	OnStale        string              `json:"on_stale"` // deny or continue
	Mode           decision.Mode       `json:"mode"`
	Policy         json.RawMessage     `json:"policy,omitempty"` // canonical policy document; absent before the first deployment
	PolicySet      string              `json:"policy_set,omitempty"`
	PolicyRevision int64               `json:"policy_revision,omitempty"`
	PolicyDigest   string              `json:"policy_digest,omitempty"`
	Destinations   []Destination       `json:"destinations"`
	Routes         []Route             `json:"routes"`
	Agents         []Agent             `json:"agents"`
	GrantKeys      []string            `json:"grant_keys"`
	RevokedGrants  []string            `json:"revoked_grants"`
	Rules          classifiers.RuleSet `json:"rules"`
	// ApprovedTools holds, by route name and tool name, the digests of the tool
	// definitions that somebody approved. A policy can test them with the fact
	// tool.definition; without such a rule they change nothing.
	ApprovedTools map[string]map[string]string `json:"approved_tools,omitempty"`
}

// Destination is a place data may go.
type Destination struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Trust       string `json:"trust"`
	Locality    string `json:"locality"`
	Provider    string `json:"provider,omitempty"`
	Account     string `json:"account,omitempty"`
	AccountType string `json:"account_type,omitempty"`
	Region      string `json:"region,omitempty"`
	Hosts       []Host `json:"hosts"`
}

// Host is one network address of a destination.
type Host struct {
	Host string `json:"host" maxLength:"253"`
	Port int    `json:"port" minimum:"1" maximum:"65535"`
}

// Route is one path through the gateway to an upstream.
type Route struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Kind          string        `json:"kind"`     // model, mcp, file, app, icap or mail
	Protocol      string        `json:"protocol"` // openai, anthropic, ollama, mcp, http, decision, icap or smtp
	Upstream      string        `json:"upstream"`
	DestinationID string        `json:"destination_id"`
	Credential    string        `json:"credential,omitempty"`
	Settings      RouteSettings `json:"settings"`
}

// RouteSettings tune one route.
type RouteSettings struct {
	// CredentialHeader carries the upstream credential; Authorization with a
	// Bearer prefix when empty.
	CredentialHeader string `json:"credential_header,omitempty" maxLength:"100"`
	MaxRequestBytes  int64  `json:"max_request_bytes,omitempty" minimum:"0" maximum:"268435456"`
	MaxResponseBytes int64  `json:"max_response_bytes,omitempty" minimum:"0" maximum:"268435456"`
	// Stream is "window" (hold back enough text to catch a split value) or
	// "hold" (release only after full inspection).
	Stream string `json:"stream,omitempty" enum:"window,hold,"`
	// Models restricts which model names callers may ask for; empty allows any.
	Models []string `json:"models,omitempty" maxItems:"100"`
	// Bindings tie tool arguments to the resource a grant must name.
	Bindings []Binding `json:"bindings,omitempty" maxItems:"200"`
	// Tools pins approved tool definitions by digest. A changed definition is
	// held until someone reviews it.
	Tools map[string]string `json:"tools,omitempty"`
	// Channel tunes the routes of kind app, icap and mail.
	Channel *ChannelSettings `json:"channel,omitempty"`
}

// ChannelSettings are the policy-relevant settings of the application, web
// and mail routes. Where a gateway listens and which certificates it uses is
// local configuration of the gateway, not part of the signed bundle.
type ChannelSettings struct {
	// MaxInlineBytes is the largest content that one synchronous decision takes
	// inline; larger content goes through the asynchronous inspection.
	MaxInlineBytes int64 `json:"max_inline_bytes,omitempty" minimum:"0" maximum:"16777216"`
	// TrustedProxies are the networks (CIDR) from which the identity headers of
	// an ICAP request are believed.
	TrustedProxies []string `json:"trusted_proxies,omitempty" maxItems:"100" doc:"Networks in CIDR form, or single addresses"`
	// UserHeader and AddressHeader name the ICAP headers that identify the
	// person and the client; X-Authenticated-User and X-Client-IP when empty.
	UserHeader    string `json:"user_header,omitempty" maxLength:"100"`
	AddressHeader string `json:"address_header,omitempty" maxLength:"100"`
	// Groups maps a user name, a mail address or "@domain" to groups that
	// policies see as subject.groups.
	Groups map[string][]string `json:"groups,omitempty" maxProperties:"5000"`
	// Recipients maps a mail address or "@domain" to a registered destination
	// ID for the recipients that the destinations' hosts do not name.
	Recipients map[string]string `json:"recipients,omitempty" maxProperties:"5000"`
	// Networks are the clients (CIDR) that may hand mail to a mail route.
	Networks []string `json:"networks,omitempty" maxItems:"100"`
	// ClientNames are subject names of client certificates that may hand mail over.
	ClientNames []string `json:"client_names,omitempty" maxItems:"100"`
	// OwnDomains are the organisation's own mail domains.
	OwnDomains []string `json:"own_domains,omitempty" maxItems:"200" doc:"Your own mail domains. Only senders in them get notices."`
	// SenderHeader and SenderSecrets prove who hands mail over: the operator's
	// own mail system adds the header with the secret; the relay checks it and
	// removes it. Two values may be valid while one is being changed.
	SenderHeader  string   `json:"sender_header,omitempty" maxLength:"100" doc:"A header name that starts with X-"`
	SenderSecrets []string `json:"sender_secrets,omitempty" maxItems:"2" doc:"env:DATACTL_SECRET_… or file:/… references, read on the gateway host"`
	// OnlyOwnSenders refuses envelope senders outside OwnDomains. It is on when
	// not set and a network of the route is not private.
	OnlyOwnSenders *bool `json:"only_own_senders,omitempty"`
	// MaxRecipients, MaxMessageBytes and RatePerMinute bound a mail route.
	MaxRecipients   int   `json:"max_recipients,omitempty" minimum:"0" maximum:"1000"`
	MaxMessageBytes int64 `json:"max_message_bytes,omitempty" minimum:"0" maximum:"268435456"`
	RatePerMinute   int   `json:"rate_per_minute,omitempty" minimum:"0" maximum:"100000"`
	// HoldHours is how long held mail waits for a person; 72 when empty.
	HoldHours int `json:"hold_hours,omitempty" minimum:"0" maximum:"720"`
}

// Binding says which argument of a tool identifies the resource.
type Binding struct {
	Tool         string `json:"tool" maxLength:"200"`
	Argument     string `json:"argument" maxLength:"200"`
	ResourceType string `json:"resource_type" maxLength:"60"`
	Write        bool   `json:"write,omitempty" doc:"The tool changes something"`
	// Fields translate the tool's own result paths into the names policies use.
	Fields map[string]string `json:"fields,omitempty" maxProperties:"500" doc:"Policy field name for each result path of this tool, for example status: order.status. A path without an entry keeps its own name."`
}

// Agent is an identity that may use the gateway.
type Agent struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // agent or application
	TokenHash string   `json:"token_hash"`
	Purpose   string   `json:"purpose"`
	Routes    []string `json:"routes"` // route names; empty allows none
	Owner     string   `json:"owner,omitempty"`
}

// Signed is a bundle with its signature as delivered.
type Signed struct {
	Payload   string `json:"payload"` // exact canonical JSON that was signed
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"` // base64
}

// Lifetime is how long a gateway may keep using a bundle without any contact.
const Lifetime = 30 * 24 * time.Hour

// Sign serialises and signs a bundle.
func Sign(b *Bundle, key crypto.SigningKey) (*Signed, error) {
	payload, err := canon.Marshal(b)
	if err != nil {
		return nil, err
	}
	return &Signed{Payload: string(payload), KeyID: key.Public().ID(), Signature: base64.StdEncoding.EncodeToString(key.Sign(payload))}, nil
}

// ErrUntrusted means a bundle is not signed by a trusted key.
var ErrUntrusted = errors.New("bundle: the signature does not verify with a trusted key")

// Verify checks the signature and decodes the bundle.
func Verify(s *Signed, trusted []crypto.PublicKey) (*Bundle, error) {
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return nil, ErrUntrusted
	}
	for _, k := range trusted {
		if k.Purpose != crypto.PurposeBundle || k.ID() != s.KeyID || !k.Verify([]byte(s.Payload), sig) {
			continue
		}
		var b Bundle
		if err := json.Unmarshal([]byte(s.Payload), &b); err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		if b.Schema != Schema {
			return nil, fmt.Errorf("bundle: this version reads %s, the bundle is %s", Schema, b.Schema)
		}
		return &b, nil
	}
	return nil, ErrUntrusted
}
