package idp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"html"
	"math/big"
	"sort"
	"strings"
	"time"
)

const (
	nsSAML  = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsDS    = "http://www.w3.org/2000/09/xmldsig#"
)

// SAML builds and signs responses. It writes every element in canonical form
// by construction (namespaces declared where first used, attributes in order,
// no empty-element shorthand), so that it needs no canonicaliser of its own and
// shares none with the product.
type SAML struct {
	Key      *rsa.PrivateKey
	CertPEM  string
	EntityID string
}

// NewSAML creates a signer with a fresh self-signed certificate.
func NewSAML(entityID string) *SAML {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	return &SAML{Key: key, EntityID: entityID, CertPEM: selfSigned(key, entityID)}
}

func selfSigned(key *rsa.PrivateKey, cn string) string {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Metadata is the provider's metadata with its certificate and redirect address.
func (s *SAML) Metadata(ssoURL string) []byte {
	var cert strings.Builder
	for _, l := range strings.Split(s.CertPEM, "\n") {
		if !strings.HasPrefix(l, "-----") {
			cert.WriteString(l)
		}
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="%s" entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
		nsDS, html.EscapeString(s.EntityID), cert.String(), html.EscapeString(ssoURL)))
}

// Params says what a response contains. Zero fields take honest defaults.
type Params struct {
	ResponseID, AssertionID string
	Issuer                  string
	NameID                  string
	NameIDText              string // raw XML for the NameID content, to inject markup; overrides NameID
	Audience                string
	Recipient, Destination  string
	InResponseTo            string
	IssueInstant            time.Time
	NotBefore, NotOnOrAfter time.Time
	ConfirmationExpiry      time.Time
	Attributes              map[string][]string
	Contexts                []string
	Status                  string
	SessionIndex            string
	AuthnInstant            time.Time
}

func (p *Params) fill(s *SAML) {
	now := time.Now().UTC()
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&p.ResponseID, "_resp"+fmt.Sprint(now.UnixNano()))
	def(&p.AssertionID, "_asrt"+fmt.Sprint(now.UnixNano()))
	def(&p.Issuer, s.EntityID)
	def(&p.NameID, "dana-persistent-id")
	def(&p.Status, "urn:oasis:names:tc:SAML:2.0:status:Success")
	def(&p.SessionIndex, "_si1")
	if p.IssueInstant.IsZero() {
		p.IssueInstant = now
	}
	if p.AuthnInstant.IsZero() {
		p.AuthnInstant = now
	}
	if p.NotBefore.IsZero() {
		p.NotBefore = now.Add(-time.Minute)
	}
	if p.NotOnOrAfter.IsZero() {
		p.NotOnOrAfter = now.Add(5 * time.Minute)
	}
	if p.ConfirmationExpiry.IsZero() {
		p.ConfirmationExpiry = now.Add(5 * time.Minute)
	}
	if p.Destination == "" {
		p.Destination = p.Recipient
	}
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
func esc(s string) string   { return html.EscapeString(s) }

// Assertion returns an unsigned assertion, in canonical form for its own root.
func (s *SAML) Assertion(p Params) string {
	p.fill(s)
	nameID := esc(p.NameID)
	if p.NameIDText != "" {
		nameID = p.NameIDText
	}
	var attrs strings.Builder
	if len(p.Attributes) > 0 {
		attrs.WriteString(`<saml:AttributeStatement>`)
		names := make([]string, 0, len(p.Attributes))
		for n := range p.Attributes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(&attrs, `<saml:Attribute Name="%s">`, esc(n))
			for _, v := range p.Attributes[n] {
				fmt.Fprintf(&attrs, `<saml:AttributeValue>%s</saml:AttributeValue>`, esc(v))
			}
			attrs.WriteString(`</saml:Attribute>`)
		}
		attrs.WriteString(`</saml:AttributeStatement>`)
	}
	ctx := "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	if len(p.Contexts) > 0 {
		ctx = p.Contexts[0]
	}
	refs := fmt.Sprintf(`<saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>`, esc(ctx))
	for _, c := range p.Contexts[min(1, len(p.Contexts)):] {
		refs += fmt.Sprintf(`<saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>`, esc(c))
	}
	irt := ""
	if p.InResponseTo != "" {
		irt = fmt.Sprintf(` InResponseTo="%s"`, esc(p.InResponseTo))
	}
	// Attributes of SubjectConfirmationData in canonical order: InResponseTo, NotOnOrAfter, Recipient.
	return fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="%s" IssueInstant="%s" Version="2.0"><saml:Issuer>%s</saml:Issuer>`+
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">%s</saml:NameID>`+
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData%s NotOnOrAfter="%s" Recipient="%s"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`+
		`<saml:AuthnStatement AuthnInstant="%s" SessionIndex="%s"><saml:AuthnContext>%s</saml:AuthnContext></saml:AuthnStatement>%s</saml:Assertion>`,
		nsSAML, esc(p.AssertionID), ts(p.IssueInstant), esc(p.Issuer), nameID, irt, ts(p.ConfirmationExpiry), esc(p.Recipient),
		ts(p.NotBefore), ts(p.NotOnOrAfter), esc(p.Audience), ts(p.AuthnInstant), esc(p.SessionIndex), refs, attrs.String())
}

// SignElement inserts a signature after the first child (the Issuer) of an
// element that is written in canonical form, and covers the element by its ID.
func (s *SAML) SignElement(xml, id string) string {
	return s.sign(xml, id, "")
}

// sign makes the signature; wrongRef lets an attack point the reference elsewhere.
func (s *SAML) sign(xml, id, wrongRef string) string {
	return s.signWith(xml, id, wrongRef, s.Key, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmlenc#sha256")
}

// SignWith is like SignElement with a chosen key and algorithms, for downgrade attacks.
func (s *SAML) SignWith(xml, id string, key *rsa.PrivateKey, sigAlg, digestAlg string) string {
	return s.signWith(xml, id, "", key, sigAlg, digestAlg)
}

func (s *SAML) signWith(xml, id, wrongRef string, key *rsa.PrivateKey, sigAlg, digestAlg string) string {
	digest := sha256Of([]byte(xml)) // the algorithm named may be a lie; the digest is SHA-256
	ref := "#" + id
	if wrongRef != "" {
		ref = wrongRef
	}
	info := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="%s"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>`+
		`<ds:SignatureMethod Algorithm="%s"></ds:SignatureMethod><ds:Reference URI="%s"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>`+
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="%s"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		nsDS, sigAlg, esc(ref), digestAlg, base64.StdEncoding.EncodeToString(digest))
	sum := sha256.Sum256([]byte(info))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	var cert strings.Builder
	for _, l := range strings.Split(s.CertPEM, "\n") {
		if !strings.HasPrefix(l, "-----") {
			cert.WriteString(l)
		}
	}
	// The signature is written with the declaration on the element, as providers do.
	sigXML := fmt.Sprintf(`<ds:Signature xmlns:ds="%s">%s<ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`,
		nsDS, strings.TrimPrefix(info, ""), base64.StdEncoding.EncodeToString(sig), cert.String())
	// Remove the redundant declaration the SignedInfo carries for its own canonical form.
	sigXML = strings.Replace(sigXML, `<ds:SignedInfo xmlns:ds="`+nsDS+`">`, `<ds:SignedInfo>`, 1)
	end := strings.Index(xml, "</saml:Issuer>")
	if end < 0 {
		end = strings.Index(xml, "</samlp:Status>")
		return xml[:end+len("</samlp:Status>")] + sigXML + xml[end+len("</samlp:Status>"):]
	}
	end += len("</saml:Issuer>")
	return xml[:end] + sigXML + xml[end:]
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// Response wraps an assertion in a response. Namespaces are declared on each
// child, so that canonical form needs no inherited declarations.
func (s *SAML) Response(p Params, assertion string) string {
	p.fill(s)
	irt := ""
	if p.InResponseTo != "" {
		irt = fmt.Sprintf(` InResponseTo="%s"`, esc(p.InResponseTo))
	}
	a := ""
	if assertion != "" {
		a = assertion
	}
	return fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" Destination="%s" ID="%s"%s IssueInstant="%s" Version="2.0"><saml:Issuer xmlns:saml="%s">%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"></samlp:StatusCode></samlp:Status>%s</samlp:Response>`,
		nsSAMLP, esc(p.Destination), esc(p.ResponseID), irt, ts(p.IssueInstant), nsSAML, esc(p.Issuer), esc(p.Status), a)
}

// Post encodes a response for the SAMLResponse form field.
func Post(xml string) string { return base64.StdEncoding.EncodeToString([]byte(xml)) }

// ID returns the assertion and response identifiers that fill chose.
func (p *Params) IDs(s *SAML) (response, assertion string) {
	p.fill(s)
	return p.ResponseID, p.AssertionID
}
