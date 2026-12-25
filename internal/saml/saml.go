// Package saml is a SAML 2.0 service provider for web browser single sign-on.
// It does one thing, strictly: a response delivered by the POST binding is
// accepted only when the one assertion in it is covered by a signature from a
// pinned key and every condition holds. Documents that are shaped in any way
// that signature wrapping needs are refused before anything is read from them.
package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	maxResponse   = 512 << 10 // encoded
	maxDocument   = 384 << 10 // decoded
	maxAttributes = 200
	maxValues     = 100
	maxValue      = 2048
	statusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	bindingPOST   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingRedir  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	confirmBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // protocol identifiers, not credentials
	sigRSASHA256  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
)

// Config describes one provider and this side of the relationship.
type Config struct {
	SPEntityID string
	ACSURL     string
	Key        crypto.SPKey
	SPCert     string // PEM, published in the metadata

	IdPEntityID string
	SSOURL      string
	Certs       []crypto.VerifyKey // the pinned signing keys

	AllowIdPInitiated bool
	Skew              time.Duration
	Now               func() time.Time
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) skew() time.Duration {
	if c.Skew > 0 {
		return c.Skew
	}
	return 2 * time.Minute
}

// Metadata is this service provider's metadata document.
func (c *Config) Metadata() []byte {
	var cert string
	if blk := strings.TrimSpace(c.SPCert); blk != "" {
		for _, l := range strings.Split(blk, "\n") {
			if !strings.HasPrefix(l, "-----") {
				cert += strings.TrimSpace(l)
			}
		}
	}
	esc := func(s string) string { var b bytes.Buffer; _ = xml.EscapeText(&b, []byte(s)); return b.String() }
	var b bytes.Buffer
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s">`, nsMD, nsDS, esc(c.SPEntityID))
	fmt.Fprintf(&b, `<md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="%s">`, nsSAMLP)
	if cert != "" {
		fmt.Fprintf(&b, `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, cert)
	}
	fmt.Fprintf(&b, `<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>`)
	fmt.Fprintf(&b, `<md:AssertionConsumerService Binding="%s" Location="%s" index="0" isDefault="true"/>`, bindingPOST, esc(c.ACSURL))
	b.WriteString(`</md:SPSSODescriptor></md:EntityDescriptor>`)
	return b.Bytes()
}

// Request is a sign-in request ready to be sent to the provider.
type Request struct {
	URL string // where to send the browser
	ID  string
}

// AuthnRequest builds a signed request for the HTTP-Redirect binding. A
// request that forces authentication asks the provider to sign the person in
// again, for step-up. id must be a valid XML name, for example "_" and a UUID.
func (c *Config) AuthnRequest(id, relayState string, force bool, contexts []string) (*Request, error) {
	u, err := url.Parse(c.SSOURL)
	if err != nil || u.Host == "" {
		return nil, fail("sso_url", "the provider has no sign-in address")
	}
	esc := func(s string) string { var b bytes.Buffer; _ = xml.EscapeText(&b, []byte(s)); return b.String() }
	var x bytes.Buffer
	fmt.Fprintf(&x, `<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" ProtocolBinding="%s" AssertionConsumerServiceURL="%s"`,
		nsSAMLP, nsSAML, id, c.now().UTC().Format(time.RFC3339), esc(c.SSOURL), bindingPOST, esc(c.ACSURL))
	if force {
		x.WriteString(` ForceAuthn="true"`)
	}
	fmt.Fprintf(&x, `><saml:Issuer>%s</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/>`, esc(c.SPEntityID))
	if len(contexts) > 0 {
		x.WriteString(`<samlp:RequestedAuthnContext Comparison="exact">`)
		for _, cx := range contexts {
			fmt.Fprintf(&x, `<saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>`, esc(cx))
		}
		x.WriteString(`</samlp:RequestedAuthnContext>`)
	}
	x.WriteString(`</samlp:AuthnRequest>`)
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	_, _ = w.Write(x.Bytes())
	_ = w.Close()
	q := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(z.Bytes()))
	if relayState != "" {
		q += "&RelayState=" + url.QueryEscape(relayState)
	}
	q += "&SigAlg=" + url.QueryEscape(sigRSASHA256)
	if c.Key.Valid() {
		if c.Key.XMLSignatureMethod() != sigRSASHA256 {
			return nil, fail("sp_key", "the service provider key is not an RSA key")
		}
		sig, err := c.Key.SignXML([]byte(q))
		if err != nil {
			return nil, err
		}
		q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}
	if u.RawQuery != "" {
		u.RawQuery += "&" + q
	} else {
		u.RawQuery = q
	}
	return &Request{URL: u.String(), ID: id}, nil
}

// Expect says which sign-in the response must belong to.
type Expect struct {
	RequestID string    // empty for an unsolicited response, which is refused unless the provider may start sign-in
	NotBefore time.Time // when set, the person must have authenticated at or after this moment
}

// Result is what a verified response says.
type Result struct {
	Issuer       string
	Subject      string
	NameIDFormat string
	AssertionID  string
	SessionIndex string
	Contexts     []string
	AuthnInstant time.Time
	Expires      time.Time // after this moment the assertion is useless, and its identifier can be forgotten
	Attributes   map[string][]string
}

// Parse validates the SAMLResponse form field.
func (c *Config) Parse(field string, e Expect) (*Result, error) {
	if len(field) > maxResponse {
		return nil, fail("response_too_large", "the response is larger than %d bytes", maxResponse)
	}
	raw, err := base64.StdEncoding.DecodeString(stripWS(field))
	if err != nil {
		return nil, fail("response_invalid", "the response is not base64")
	}
	if len(raw) > maxDocument {
		return nil, fail("response_too_large", "the document is larger than %d bytes", maxDocument)
	}
	root, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if !root.is(nsSAMLP, "Response") {
		return nil, fail("response_invalid", "the document is not a SAML response")
	}
	if err := checkIDs(root); err != nil {
		return nil, err
	}
	var assertions, refused []*node
	root.walk(func(n *node) {
		switch {
		case n.is(nsSAML, "Assertion"):
			assertions = append(assertions, n)
		case n.is(nsSAML, "EncryptedAssertion"), n.is(nsSAML, "Advice"), n.is(nsSAML, "EncryptedID"), n.is(nsSAMLP, "Extensions"):
			refused = append(refused, n)
		}
	})
	if len(refused) > 0 {
		return nil, fail("response_unsupported", "the response uses encryption, advice or extensions, which are not accepted")
	}
	if len(assertions) != 1 || assertions[0].parent != root {
		return nil, fail("assertion_count", "the response must hold exactly one assertion, directly inside it")
	}
	as := assertions[0]
	// Every signature must be one that is checked, and it must sit directly
	// inside the response or the assertion.
	sigs := signatures(root)
	if len(sigs) == 0 {
		return nil, fail("signature_missing", "the response is not signed")
	}
	for _, s := range sigs {
		if s.parent != root && s.parent != as {
			return nil, fail("signature_position", "a signature sits where none is expected")
		}
	}
	covered := false
	for _, el := range []*node{root, as} {
		if el.child(nsDS, "Signature") == nil {
			continue
		}
		if err := verifySignature(el, c.Certs); err != nil {
			return nil, err
		}
		covered = true
	}
	if !covered {
		return nil, fail("signature_missing", "the assertion is not signed")
	}
	// From here on, only the verified assertion and the status are read.
	return c.check(root, as, e)
}

func (c *Config) check(root, as *node, e Expect) (*Result, error) {
	now, skew := c.now(), c.skew()
	if root.attr("Version") != "2.0" || as.attr("Version") != "2.0" {
		return nil, fail("version", "the response is not SAML 2.0")
	}
	if st := root.child(nsSAMLP, "Status"); st == nil || st.child(nsSAMLP, "StatusCode") == nil || st.child(nsSAMLP, "StatusCode").attr("Value") != statusSuccess {
		return nil, fail("idp_status", "the provider did not report success")
	}
	if e.RequestID == "" && !c.AllowIdPInitiated {
		return nil, fail("unsolicited", "the response answers no request of ours, and sign-in started at the provider is switched off")
	}
	for _, el := range []*node{root, as} {
		if iss := el.child(nsSAML, "Issuer"); iss == nil && el == as || iss != nil && iss.text() != c.IdPEntityID {
			return nil, fail("issuer_mismatch", "the response was issued by someone else")
		}
	}
	if d := root.attr("Destination"); d != "" && d != c.ACSURL {
		return nil, fail("destination_mismatch", "the response is addressed to another endpoint")
	}
	if irt := root.attr("InResponseTo"); irt != e.RequestID {
		return nil, fail("in_response_to", "the response answers another request")
	}
	if t, err := instant(as.attr("IssueInstant")); err != nil || t.After(now.Add(skew)) {
		return nil, fail("time", "the assertion was issued at an unusable time")
	}
	sub := as.child(nsSAML, "Subject")
	if sub == nil || len(sub.childrenNamed(nsSAML, "NameID")) != 1 {
		return nil, fail("subject", "the assertion has no single subject")
	}
	nid := sub.child(nsSAML, "NameID")
	name := nid.text()
	if name == "" || name != strings.TrimSpace(name) || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n\t") || len(nid.elements()) > 0 {
		return nil, fail("subject", "the subject identifier is not usable")
	}
	if q := nid.attr("NameQualifier"); q != "" && q != c.IdPEntityID {
		return nil, fail("subject", "the subject belongs to another name space")
	}
	var expires time.Time
	for _, sc := range sub.childrenNamed(nsSAML, "SubjectConfirmation") {
		d := sc.child(nsSAML, "SubjectConfirmationData")
		if sc.attr("Method") != confirmBearer || d == nil || d.attr("Recipient") != c.ACSURL || d.attr("InResponseTo") != e.RequestID {
			continue
		}
		na, err := instant(d.attr("NotOnOrAfter"))
		if err != nil || !na.After(now.Add(-skew)) {
			continue
		}
		if nb := d.attr("NotBefore"); nb != "" {
			if t, err := instant(nb); err != nil || t.After(now.Add(skew)) {
				continue
			}
		}
		expires = na
		break
	}
	if expires.IsZero() {
		return nil, fail("confirmation", "no bearer confirmation fits this endpoint, this request and this moment")
	}
	cond := as.child(nsSAML, "Conditions")
	if cond == nil {
		return nil, fail("conditions", "the assertion has no conditions")
	}
	if nb := cond.attr("NotBefore"); nb != "" {
		if t, err := instant(nb); err != nil || t.After(now.Add(skew)) {
			return nil, fail("time", "the assertion is not valid yet")
		}
	}
	na, err := instant(cond.attr("NotOnOrAfter"))
	if err != nil || !na.After(now.Add(-skew)) {
		return nil, fail("time", "the assertion has expired")
	}
	if na.Before(expires) {
		expires = na
	}
	restrictions := cond.childrenNamed(nsSAML, "AudienceRestriction")
	if len(restrictions) == 0 {
		return nil, fail("audience", "the assertion is not restricted to an audience")
	}
	for _, r := range restrictions {
		ok := false
		for _, a := range r.childrenNamed(nsSAML, "Audience") {
			ok = ok || a.text() == c.SPEntityID
		}
		if !ok {
			return nil, fail("audience", "the assertion is meant for another service provider")
		}
	}
	for _, x := range cond.elements() {
		if !x.is(nsSAML, "AudienceRestriction") && !x.is(nsSAML, "OneTimeUse") && !x.is(nsSAML, "ProxyRestriction") {
			return nil, fail("conditions", "the assertion carries a condition that is not understood")
		}
	}
	res := &Result{Issuer: c.IdPEntityID, Subject: name, NameIDFormat: nid.attr("Format"), AssertionID: as.attr(idAttr), Expires: expires.Add(skew), Attributes: map[string][]string{}}
	st := as.childrenNamed(nsSAML, "AuthnStatement")
	if len(st) == 0 {
		return nil, fail("authn_statement", "the assertion does not say how the person signed in")
	}
	ai, err := instant(st[0].attr("AuthnInstant"))
	if err != nil || ai.After(now.Add(skew)) {
		return nil, fail("time", "the sign-in time is unusable")
	}
	if !e.NotBefore.IsZero() && ai.Before(e.NotBefore.Add(-skew)) {
		return nil, fail("not_fresh", "the person did not sign in again as asked")
	}
	res.AuthnInstant, res.SessionIndex = ai, st[0].attr("SessionIndex")
	if ctx := st[0].child(nsSAML, "AuthnContext"); ctx != nil {
		for _, r := range ctx.childrenNamed(nsSAML, "AuthnContextClassRef") {
			res.Contexts = append(res.Contexts, strings.TrimSpace(r.text()))
		}
	}
	n := 0
	for _, as := range as.childrenNamed(nsSAML, "AttributeStatement") {
		for _, a := range as.childrenNamed(nsSAML, "Attribute") {
			name := a.attr("Name")
			if name == "" || len(name) > 512 {
				continue
			}
			if n++; n > maxAttributes {
				return nil, fail("attributes", "the assertion has too many attributes")
			}
			for _, v := range a.childrenNamed(nsSAML, "AttributeValue") {
				t := v.text()
				if len(t) > maxValue || len(res.Attributes[name]) >= maxValues {
					return nil, fail("attributes", "an attribute value is too large or there are too many")
				}
				res.Attributes[name] = append(res.Attributes[name], t)
			}
		}
	}
	return res, nil
}

func instant(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fail("time", "a time is missing")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fail("time", "a time cannot be read")
	}
	return t, nil
}

// IdP is what the provider's metadata says.
type IdP struct {
	EntityID  string
	SSOURL    string
	Certs     []crypto.VerifyKey
	Info      []crypto.CertInfo
	PEMs      []string // the certificates as base64 text, ready to store
	ValidUtil time.Time
}

// ParseMetadata reads an identity provider's metadata. When the document lists
// several entities, entityID picks one.
func ParseMetadata(data []byte, entityID string, now time.Time) (*IdP, error) {
	if len(data) > 1<<20 {
		return nil, fail("metadata_too_large", "the metadata is larger than 1 MiB")
	}
	root, err := parse(data)
	if err != nil {
		return nil, err
	}
	if err := checkIDs(root); err != nil {
		return nil, err
	}
	var ent *node
	switch {
	case root.is(nsMD, "EntityDescriptor"):
		ent = root
	case root.is(nsMD, "EntitiesDescriptor"):
		for _, e := range root.childrenNamed(nsMD, "EntityDescriptor") {
			if e.attr("entityID") == entityID {
				ent = e
			}
		}
	}
	if ent == nil || entityID != "" && ent.attr("entityID") != entityID {
		return nil, fail("metadata_entity", "the metadata does not describe the configured provider")
	}
	out := &IdP{EntityID: ent.attr("entityID")}
	if v := ent.attr("validUntil"); v != "" {
		if t, err := instant(v); err == nil {
			out.ValidUtil = t
			if !t.After(now) {
				return nil, fail("metadata_expired", "the metadata has expired")
			}
		}
	}
	idp := ent.child(nsMD, "IDPSSODescriptor")
	if idp == nil {
		return nil, fail("metadata_entity", "the metadata has no identity provider role")
	}
	for _, s := range idp.childrenNamed(nsMD, "SingleSignOnService") {
		if s.attr("Binding") == bindingRedir && out.SSOURL == "" {
			out.SSOURL = s.attr("Location")
		}
	}
	for _, kd := range idp.childrenNamed(nsMD, "KeyDescriptor") {
		if u := kd.attr("use"); u != "" && u != "signing" {
			continue
		}
		kd.walk(func(n *node) {
			if n.is(nsDS, "X509Certificate") {
				if k, info, err := crypto.ParseCertificate([]byte(n.text())); err == nil {
					out.Certs, out.Info, out.PEMs = append(out.Certs, k), append(out.Info, info), append(out.PEMs, stripWS(n.text()))
				}
			}
		})
	}
	if out.SSOURL == "" || len(out.Certs) == 0 {
		return nil, fail("metadata_incomplete", "the metadata has no redirect sign-in address or no signing certificate")
	}
	return out, nil
}
