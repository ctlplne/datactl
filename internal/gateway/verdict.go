package gateway

import (
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
)

// VerdictLifetime is how long a verdict stays valid. It is short on purpose:
// a verdict is for one transfer that happens now.
const VerdictLifetime = 10 * time.Minute

const verdictType = "datactl.verdict"

// verdictClaims is what a verdict binds. A verdict is valid for exactly these
// bytes, to this destination, for this action by this subject and purpose,
// under this policy revision, until it expires or its grant is revoked.
type verdictClaims struct {
	ID          string `json:"jti"`
	Tenant      string `json:"ten"`
	Decision    string `json:"dcn"`
	Digest      string `json:"dig"`
	Destination string `json:"dst"`
	Action      string `json:"act"`
	Subject     string `json:"sub"`
	OnBehalfOf  string `json:"obo,omitempty"`
	Purpose     string `json:"pur"`
	Grant       string `json:"gnt,omitempty"`
	Revision    int64  `json:"rev"`
	PolicySet   string `json:"pst"`
	PolicyHash  string `json:"pdg"`
	Trust       string `json:"tru"`
	Locality    string `json:"loc"`
	Sequence    int64  `json:"seq"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

// verdictKey derives the key that signs verdicts from the gateway's token, so
// that every running copy of one gateway issues and accepts the same verdicts
// and a different gateway accepts none of them. Rotating the token ends the
// verdicts that are open, which live for minutes.
func (g *Gateway) verdictKey() (crypto.SigningKey, error) {
	return crypto.SigningKeyFromSeed(crypto.PurposeReceipt, g.sealKey().Derive("verdict-signing").Bytes())
}

// issueVerdict signs a verdict for the exact content of a permitted decision.
func (g *Gateway) issueVerdict(s *state, c *caller, o *outcome, to *bundle.Destination, dest, digest string) (string, time.Time, error) {
	now := g.now()
	exp := now.Add(VerdictLifetime)
	if u := c.until(); !u.IsZero() && u.Before(exp) {
		exp = u // a verdict never outlives the task grant behind it
	}
	cl := verdictClaims{ID: ids.Format("vrd", ids.New()), Tenant: s.b.Tenant, Decision: o.dec.ID, Digest: digest, Destination: dest, Action: string(o.req.Action),
		Subject: c.agentID, Purpose: o.req.Purpose, Revision: s.b.PolicyRevision, PolicySet: s.b.PolicySet, PolicyHash: s.b.PolicyDigest, Trust: to.Trust, Locality: to.Locality, Sequence: s.b.Sequence, IssuedAt: now.Unix(), ExpiresAt: exp.Unix()}
	if c.claims != nil && c.delegation.Status == "valid" {
		cl.OnBehalfOf, cl.Grant = c.claims.OnBehalfOf, c.claims.ID
	}
	tok, err := g.vkey.SignToken(verdictType, cl)
	return tok, exp, err
}

// VerdictQuestion asks whether a verdict covers what the caller is about to do.
type VerdictQuestion struct {
	Verdict     string `json:"verdict"`
	Digest      string `json:"digest" doc:"sha256 of the exact bytes about to be sent, as sha256:<hex>"`
	Destination string `json:"destination" doc:"The destination ID or host the bytes go to"`
	Action      string `json:"action"`
	Purpose     string `json:"purpose,omitempty" doc:"Checked when given; always checked against the verdict's purpose when the verdict has one"`
}

// VerdictAnswer says whether a verdict holds, and why not.
type VerdictAnswer struct {
	Valid     bool      `json:"valid"`
	Code      string    `json:"code,omitempty"`
	Message   string    `json:"message,omitempty"`
	Decision  string    `json:"decision_id,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Stable codes of a failed verdict check.
const (
	VerdictMalformed   = "verdict_malformed"
	VerdictExpired     = "verdict_expired"
	VerdictRevoked     = "verdict_revoked"
	VerdictOtherBytes  = "verdict_other_content"
	VerdictOtherDest   = "verdict_other_destination"
	VerdictOtherAction = "verdict_other_action"
	VerdictOtherSubj   = "verdict_other_subject"
	VerdictOtherPurp   = "verdict_other_purpose"
	VerdictPolicy      = "verdict_policy_changed"
	VerdictDestChanged = "verdict_destination_changed"
)

// checkVerdict evaluates a question for the authenticated caller.
func (g *Gateway) checkVerdict(s *state, c *caller, q VerdictQuestion) VerdictAnswer {
	var cl verdictClaims
	if err := crypto.VerifyToken(strings.TrimSpace(q.Verdict), verdictType, []crypto.PublicKey{g.vkey.Public()}, &cl); err != nil || cl.Tenant != s.b.Tenant {
		return VerdictAnswer{Code: VerdictMalformed, Message: "This is not a verdict that this gateway issued."}
	}
	no := func(code, msg string) VerdictAnswer {
		return VerdictAnswer{Code: code, Message: msg, Decision: cl.Decision, ExpiresAt: time.Unix(cl.ExpiresAt, 0).UTC()}
	}
	switch {
	case !g.now().Before(time.Unix(cl.ExpiresAt, 0)):
		return no(VerdictExpired, "The verdict has expired. Ask for a new decision.")
	case cl.Grant != "" && s.revoked[cl.Grant]:
		return no(VerdictRevoked, "The task grant behind this verdict was revoked.")
	case cl.Subject != c.agentID:
		return no(VerdictOtherSubj, "The verdict was issued to another subject.")
	case q.Digest != cl.Digest:
		return no(VerdictOtherBytes, "The bytes are not the bytes that were decided on.")
	case q.Action != cl.Action:
		return no(VerdictOtherAction, "The verdict is for another action.")
	case g.destinationKey(s, q.Destination) != cl.Destination:
		return no(VerdictOtherDest, "The verdict is for another destination.")
	case q.Purpose != "" && q.Purpose != cl.Purpose:
		return no(VerdictOtherPurp, "The verdict is for another purpose.")
	case s.b.PolicyRevision != cl.Revision || s.b.PolicyDigest != cl.PolicyHash || s.b.PolicySet != cl.PolicySet:
		return no(VerdictPolicy, "The policy changed after this decision. Ask for a new decision.")
	}
	// What the organisation says about the destination is part of the decision:
	// one that lost its approval ends the verdicts that are open.
	if d := s.dests[cl.Destination]; d != nil && (d.Trust != cl.Trust || d.Locality != cl.Locality) {
		return no(VerdictDestChanged, "The destination's standing changed after this decision. Ask for a new decision.")
	}
	return VerdictAnswer{Valid: true, Decision: cl.Decision, ExpiresAt: time.Unix(cl.ExpiresAt, 0).UTC()}
}

// destinationKey names a destination the way a verdict binds it: the ID of a
// registered destination, or the lower-case host of an unregistered one.
func (g *Gateway) destinationKey(s *state, ref string) string {
	if d := s.dests[ref]; d != nil {
		return d.ID
	}
	if d, _ := s.matchHost(ref); d != nil {
		return d.ID
	}
	return "host:" + normalizeHost(ref)
}
