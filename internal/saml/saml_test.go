package saml_test

import (
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	dc "github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/saml"
	"github.com/ctlplne/datactl/lab/idp"
)

const (
	spID  = "https://datactl.example/sp"
	acs   = "https://datactl.example/api/v1/sso/saml/idp_x/acs"
	reqID = "_req1"
)

var (
	spOnce sync.Once
	spKey  dc.SPKey
	spCert string
	spErr  error
)

type rig struct {
	s   *idp.SAML
	cfg *saml.Config
	sp  dc.SPKey
}

func newRig(t *testing.T) *rig {
	t.Helper()
	s := idp.NewSAML("https://idp.example/entity")
	k, _, err := dc.ParseCertificate([]byte(s.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	spOnce.Do(func() { spKey, _, spCert, spErr = dc.GenerateSPKey("datactl", 1) })
	sp, spcert, err := spKey, spCert, spErr
	if err != nil {
		t.Fatal(err)
	}
	return &rig{s: s, sp: sp, cfg: &saml.Config{SPEntityID: spID, ACSURL: acs, Key: sp, SPCert: spcert, IdPEntityID: s.EntityID, SSOURL: "https://idp.example/sso", Certs: []dc.VerifyKey{k}}}
}

func (r *rig) params() idp.Params {
	p := idp.Params{Audience: spID, Recipient: acs, InResponseTo: reqID,
		Attributes: map[string][]string{"email": {"dana@halden.example"}, "groups": {"admins", "eng"}}}
	p.IDs(r.s)
	return p
}

// assertionSigned and responseSigned are the two ways providers sign.
func (r *rig) assertionSigned(p idp.Params) string {
	p.IDs(r.s)
	_, aid := p.IDs(r.s)
	return r.s.Response(p, r.s.SignElement(r.s.Assertion(p), aid))
}

func (r *rig) responseSigned(p idp.Params) string {
	rid, _ := p.IDs(r.s)
	return r.s.SignElement(r.s.Response(p, r.s.Assertion(p)), rid)
}

func (r *rig) accept(doc string) (*saml.Result, error) {
	return r.cfg.Parse(idp.Post(doc), saml.Expect{RequestID: reqID})
}

func codeOf(err error) string {
	var e *saml.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return "other: " + err.Error()
	}
	return ""
}

func TestHonestResponsesAreAccepted(t *testing.T) {
	r := newRig(t)
	p := r.params()
	p.Contexts = []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"}
	rid, aid := p.IDs(r.s)
	both := r.s.SignElement(r.s.Response(p, r.s.SignElement(r.s.Assertion(p), aid)), rid)
	for name, doc := range map[string]string{"assertion signed": r.assertionSigned(p), "response signed": r.responseSigned(p), "both signed": both} {
		res, err := r.accept(doc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Subject != "dana-persistent-id" || res.Attributes["email"][0] != "dana@halden.example" || len(res.Attributes["groups"]) != 2 || res.Issuer != r.s.EntityID ||
			len(res.Contexts) != 1 || !strings.HasSuffix(res.Contexts[0], "MobileTwoFactorContract") || res.AssertionID != aid || res.SessionIndex == "" {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// refuse runs an attack and requires that it is refused and, when want is not
// empty, for that reason.
func (r *rig) refuse(t *testing.T, name, doc, want string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		res, err := r.accept(doc)
		if err == nil {
			t.Fatalf("accepted, subject %q", res.Subject)
		}
		if got := codeOf(err); strings.HasPrefix(got, "other") || want != "" && got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestConditionsAreEnforced(t *testing.T) {
	r := newRig(t)
	now := time.Now()
	mod := func(f func(p *idp.Params)) string {
		p := r.params()
		f(&p)
		return r.assertionSigned(p)
	}
	r.refuse(t, "another audience", mod(func(p *idp.Params) { p.Audience = "https://other.example/sp" }), "audience")
	r.refuse(t, "another recipient", mod(func(p *idp.Params) { p.Recipient = "https://evil.example/acs" }), "confirmation")
	r.refuse(t, "another destination", mod(func(p *idp.Params) { p.Destination = "https://evil.example/acs" }), "destination_mismatch")
	r.refuse(t, "answer to another request", mod(func(p *idp.Params) { p.InResponseTo = "_other" }), "in_response_to")
	r.refuse(t, "no request id at all", mod(func(p *idp.Params) { p.InResponseTo = "" }), "in_response_to")
	r.refuse(t, "conditions expired", mod(func(p *idp.Params) { p.NotOnOrAfter = now.Add(-time.Hour) }), "time")
	r.refuse(t, "conditions in the future", mod(func(p *idp.Params) { p.NotBefore = now.Add(time.Hour) }), "time")
	r.refuse(t, "confirmation expired", mod(func(p *idp.Params) { p.ConfirmationExpiry = now.Add(-time.Hour) }), "confirmation")
	r.refuse(t, "issued in the future", mod(func(p *idp.Params) { p.IssueInstant = now.Add(time.Hour) }), "time")
	r.refuse(t, "another issuer", mod(func(p *idp.Params) { p.Issuer = "https://evil.example/entity" }), "issuer_mismatch")
	r.refuse(t, "provider reports failure", mod(func(p *idp.Params) { p.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder" }), "idp_status")
	r.refuse(t, "subject with surrounding space", mod(func(p *idp.Params) { p.NameID = " dana" }), "subject")
	r.refuse(t, "empty subject", mod(func(p *idp.Params) { p.NameIDText = "<![CDATA[]]>" }), "")
	// An unsolicited response is refused unless sign-in from the provider is on.
	p := r.params()
	p.InResponseTo = ""
	doc := r.assertionSigned(p)
	if _, err := r.cfg.Parse(idp.Post(doc), saml.Expect{}); codeOf(err) != "unsolicited" {
		t.Errorf("unsolicited response: %q", codeOf(err))
	}
	r.cfg.AllowIdPInitiated = true
	if _, err := r.cfg.Parse(idp.Post(doc), saml.Expect{}); err != nil {
		t.Errorf("allowed unsolicited response: %v", err)
	}
	// Even then it cannot claim to answer a request of ours when none is open.
	q := r.params()
	if _, err := r.cfg.Parse(idp.Post(r.assertionSigned(q)), saml.Expect{}); err == nil {
		t.Error("a response that answers a request, with no request open, was accepted")
	}
	r.cfg.AllowIdPInitiated = false
	// Authentication must be recent when the request forced it.
	old := r.params()
	old.AuthnInstant = now.Add(-time.Hour)
	if _, err := r.cfg.Parse(idp.Post(r.assertionSigned(old)), saml.Expect{RequestID: reqID, NotBefore: now.Add(-time.Minute)}); codeOf(err) != "not_fresh" {
		t.Errorf("stale authentication: %q", codeOf(err))
	}
}

func TestSignatureAttacks(t *testing.T) {
	r := newRig(t)
	p := r.params()
	rid, aid := p.IDs(r.s)
	good := r.assertionSigned(p)
	r.refuse(t, "content changed after signing", strings.Replace(good, "dana-persistent-id", "admin@evil.example", 1), "digest_mismatch")
	r.refuse(t, "attribute added after signing", strings.Replace(good, "<saml:AttributeStatement>", `<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>root</saml:AttributeValue></saml:Attribute>`, 1), "digest_mismatch")
	r.refuse(t, "no signature", r.s.Response(p, r.s.Assertion(p)), "signature_missing")
	other := newRig(t)
	foreign := other.s.SignElement(r.s.Assertion(p), aid)
	r.refuse(t, "signed with a key that was not pinned", r.s.Response(p, foreign), "signature_invalid")
	// The attacker's certificate travels in KeyInfo; it must be ignored.
	r.refuse(t, "attacker certificate in key info", r.s.Response(p, other.s.SignElement(r.s.Assertion(p), aid)), "signature_invalid")
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	r.refuse(t, "signature of another key", r.s.Response(p, r.s.SignWith(r.s.Assertion(p), aid, small, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmlenc#sha256")), "signature_invalid")
	r.refuse(t, "rsa-sha1 signature method", r.s.Response(p, r.s.SignWith(r.s.Assertion(p), aid, r.s.Key, "http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2001/04/xmlenc#sha256")), "signature_method")
	r.refuse(t, "hmac signature method", r.s.Response(p, r.s.SignWith(r.s.Assertion(p), aid, r.s.Key, "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "http://www.w3.org/2001/04/xmlenc#sha256")), "signature_method")
	r.refuse(t, "sha1 digest", r.s.Response(p, r.s.SignWith(r.s.Assertion(p), aid, r.s.Key, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2000/09/xmldsig#sha1")), "signature_method")
	r.refuse(t, "reference to another element", strings.Replace(good, `URI="#`+aid+`"`, `URI="#`+rid+`"`, 1), "signature_reference")
	r.refuse(t, "reference to the whole document", strings.Replace(good, `URI="#`+aid+`"`, `URI=""`, 1), "signature_reference")
	r.refuse(t, "transform list changed", strings.Replace(good, `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>`, ``, 1), "signature_transform")
	r.refuse(t, "inclusive canonicalisation", strings.Replace(good, `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">`, `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">`, 1), "signature_method")
	r.refuse(t, "second reference", strings.Replace(good, `</ds:SignedInfo>`, `<ds:Reference URI="#`+aid+`"></ds:Reference></ds:SignedInfo>`, 1), "signature_reference")
	sigEnd := strings.Index(good, "</ds:Signature>")
	r.refuse(t, "second signature on the same element", good[:sigEnd+len("</ds:Signature>")]+good[strings.Index(good, "<ds:Signature"):sigEnd+len("</ds:Signature>")]+good[sigEnd+len("</ds:Signature>"):], "")
	r.refuse(t, "signature where none belongs", strings.Replace(good, `<samlp:Status>`, `<samlp:Status><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature>`, 1), "signature_position")
}

// TestSignatureWrappingPositions places a forged assertion around, beside and
// inside a validly signed one, in the eight structural positions that the
// published wrapping attacks use, for both ways of signing.
func TestSignatureWrappingPositions(t *testing.T) {
	r := newRig(t)
	p := r.params()
	rid, aid := p.IDs(r.s)
	evilP := p
	evilP.NameID, evilP.AssertionID = "admin@evil.example", "_evil"
	evil := r.s.Assertion(evilP)
	legitA := r.s.SignElement(r.s.Assertion(p), aid)
	sigOf := func(x string) string {
		return x[strings.Index(x, "<ds:Signature") : strings.Index(x, "</ds:Signature>")+len("</ds:Signature>")]
	}
	withSig := func(a, sig string) string { // puts a signature after the issuer of an assertion
		i := strings.Index(a, "</saml:Issuer>") + len("</saml:Issuer>")
		return a[:i] + sig + a[i:]
	}
	legitR := r.assertionSigned(p)
	respSigned := r.responseSigned(p)
	wrap := func(inner string) string { // another response around whatever it is given
		w := evilP
		w.ResponseID = "_wrapper"
		return r.s.Response(w, inner)
	}
	cases := map[string]string{
		// Signature on the assertion.
		"A1 forged assertion first, signed one second":    r.s.Response(p, evil+legitA),
		"A2 signed assertion first, forged one second":    r.s.Response(p, legitA+evil),
		"A3 forged assertion with copied signature":       r.s.Response(p, withSig(evil, sigOf(legitA))),
		"A4 copied signature, signed assertion after it":  r.s.Response(p, withSig(evil, sigOf(legitA))+legitA),
		"A5 signed assertion nested in the forged one":    r.s.Response(p, strings.Replace(evil, "<saml:Subject>", legitA+"<saml:Subject>", 1)),
		"A6 signed assertion in the signature object":     r.s.Response(p, withSig(evil, strings.Replace(sigOf(legitA), "</ds:Signature>", "<ds:Object>"+legitA+"</ds:Object></ds:Signature>", 1))),
		"A7 signed assertion in extensions":               strings.Replace(r.s.Response(p, withSig(evil, sigOf(legitA))), "</samlp:Status>", `</samlp:Status><samlp:Extensions>`+legitA+`</samlp:Extensions>`, 1),
		"A8 signed assertion in advice of the forged one": r.s.Response(p, withSig(strings.Replace(evil, "<saml:Subject>", "<saml:Advice>"+legitA+"</saml:Advice><saml:Subject>", 1), sigOf(legitA))),
		// Signature on the response.
		"R1 forged assertion added to the signed response":            strings.Replace(respSigned, "</samlp:Response>", evil+"</samlp:Response>", 1),
		"R2 signed response nested in a wrapper":                      wrap(evil + respSigned),
		"R3 signed response in the wrapper's extensions":              strings.Replace(wrap(evil), "</samlp:Response>", "<samlp:Extensions>"+respSigned+"</samlp:Extensions></samlp:Response>", 1),
		"R4 forged response with the copied signature":                strings.Replace(wrap(evil), "</samlp:Status>", "</samlp:Status>", 1)[:0] + withStatusSig(wrap(evil), sigOf(respSigned)),
		"R5 signed response inside the signature object":              withStatusSig(wrap(evil), strings.Replace(sigOf(respSigned), "</ds:Signature>", "<ds:Object>"+respSigned+"</ds:Object></ds:Signature>", 1)),
		"R6 signature copied into the forged assertion":               r.s.Response(p, withSig(evil, sigOf(respSigned))),
		"R7 forged assertion repeats the signed assertion identifier": strings.Replace(respSigned, "<saml:Assertion", evil[:0]+strings.Replace(evil, `ID="_evil"`, `ID="`+aid+`"`, 1)+"<saml:Assertion", 1),
		"R8 forged assertion repeats the response identifier":         strings.Replace(respSigned, "<saml:Assertion", strings.Replace(evil, `ID="_evil"`, `ID="`+rid+`"`, 1)+"<saml:Assertion", 1),
	}
	if len(cases) != 16 {
		t.Fatal("the table lost a case")
	}
	if _, err := r.accept(legitR); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, doc := range cases {
		r.refuse(t, name, doc, "")
	}
}

func withStatusSig(resp, sig string) string {
	i := strings.Index(resp, "</saml:Issuer>") + len("</saml:Issuer>")
	return resp[:i] + sig + resp[i:]
}

func TestMarkupAndSizeAttacks(t *testing.T) {
	r := newRig(t)
	p := r.params()
	// Comment injection in the subject: the identity that two readers see differs.
	p.NameID, p.NameIDText = "", "dana@halden.example<!---->.evil.example"
	r.refuse(t, "comment in the subject", r.assertionSigned(p), "xml_forbidden")
	good := r.assertionSigned(r.params())
	r.refuse(t, "document type declaration", `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]>`+good, "xml_forbidden")
	r.refuse(t, "external entity", `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>`+good, "xml_forbidden")
	bomb := `<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>`
	r.refuse(t, "entity expansion", bomb+good, "xml_forbidden")
	r.refuse(t, "entity reference in content", strings.Replace(good, "dana-persistent-id", "dana&x;", 1), "xml_invalid")
	r.refuse(t, "processing instruction", strings.Replace(good, "<samlp:Status>", `<?x y?><samlp:Status>`, 1), "xml_forbidden")
	r.refuse(t, "encrypted assertion", strings.Replace(good, "</samlp:Response>", `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"></saml:EncryptedAssertion></samlp:Response>`, 1), "response_unsupported")
	r.refuse(t, "undeclared prefix", strings.Replace(good, "<samlp:Status>", "<x:Status>", 1), "xml_invalid")
	r.refuse(t, "mismatched tags", strings.Replace(good, "</samlp:Status>", "</samlp:Statu>", 1), "xml_invalid")
	r.refuse(t, "two root elements", good+good, "xml_invalid")
	r.refuse(t, "duplicated attribute", strings.Replace(good, `Version="2.0">`, `Version="2.0" Version="2.0">`, 1), "xml_invalid")
	deep := strings.Repeat("<a>", 60) + strings.Repeat("</a>", 60)
	r.refuse(t, "deep nesting", strings.Replace(good, "<samlp:Status>", deep+"<samlp:Status>", 1), "xml_too_large")
	many := strings.Repeat("<a/>", 5000)
	r.refuse(t, "many elements", strings.Replace(good, "<samlp:Status>", many+"<samlp:Status>", 1), "xml_too_large")
	if _, err := r.cfg.Parse(strings.Repeat("A", 600<<10), saml.Expect{RequestID: reqID}); codeOf(err) != "response_too_large" {
		t.Errorf("600 KiB form field: %q", codeOf(err))
	}
	huge := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("<a>x</a>", 60<<10)))
	if _, err := r.cfg.Parse(huge, saml.Expect{RequestID: reqID}); codeOf(err) != "response_too_large" {
		t.Errorf("480 KiB document: %q", codeOf(err))
	}
	if _, err := r.cfg.Parse("%%%not base64", saml.Expect{RequestID: reqID}); codeOf(err) != "response_invalid" {
		t.Errorf("not base64: %q", codeOf(err))
	}
	long := strings.Replace(good, "<saml:AttributeStatement>", "<saml:AttributeStatement>"+strings.Repeat(`<saml:Attribute Name="x"><saml:AttributeValue>`+strings.Repeat("v", 3000)+`</saml:AttributeValue></saml:Attribute>`, 1), 1)
	r.refuse(t, "oversized attribute value", long, "")
}

func TestReplayedAndSubstitutedIdentifiers(t *testing.T) {
	// The same assertion twice is for the layer that remembers identifiers; here
	// it must at least come back with the same identifier and an end time.
	r := newRig(t)
	doc := r.assertionSigned(r.params())
	a, err1 := r.accept(doc)
	b, err2 := r.accept(doc)
	if err1 != nil || err2 != nil || a.AssertionID != b.AssertionID || !a.Expires.After(time.Now()) {
		t.Fatalf("%v %v %+v", err1, err2, a)
	}
	dup := r.params()
	_, aid := dup.IDs(r.s)
	rid, _ := dup.IDs(r.s)
	_ = rid
	d := r.s.Response(dup, r.s.SignElement(r.s.Assertion(dup), aid))
	d = strings.Replace(d, `ID="`+dup.ResponseID+`"`, `ID="`+aid+`"`, 1)
	r.refuse(t, "response and assertion share an identifier", d, "duplicate_id")
}

func TestRequestAndMetadata(t *testing.T) {
	r := newRig(t)
	req, err := r.cfg.AuthnRequest("_abc123", "relay-1", true, []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(req.URL)
	raw := u.RawQuery
	q := u.Query()
	signed := raw[:strings.Index(raw, "&Signature=")]
	sig, _ := base64.StdEncoding.DecodeString(q.Get("Signature"))
	// Verify as a provider would, with the public key from the SP's own certificate.
	spk, _, err := dc.ParseCertificate([]byte(r.cfg.SPCert))
	if err != nil {
		t.Fatal(err)
	}
	if err := spk.VerifyXML(q.Get("SigAlg"), []byte(signed), sig); err != nil {
		t.Fatalf("the request signature does not verify against the published certificate: %v", err)
	}
	if q.Get("RelayState") != "relay-1" {
		t.Errorf("relay state %q", q.Get("RelayState"))
	}
	zr, _ := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	xmlText, _ := io.ReadAll(flate.NewReader(strings.NewReader(string(zr))))
	for _, want := range []string{`ID="_abc123"`, `ForceAuthn="true"`, `AssertionConsumerServiceURL="` + acs + `"`, "MobileTwoFactorContract", spID, `Destination="https://idp.example/sso"`} {
		if !strings.Contains(string(xmlText), want) {
			t.Errorf("request lacks %s", want)
		}
	}
	var md struct {
		EntityID string `xml:"entityID,attr"`
		ACS      []struct {
			Location string `xml:"Location,attr"`
			Binding  string `xml:"Binding,attr"`
		} `xml:"SPSSODescriptor>AssertionConsumerService"`
	}
	if err := xml.Unmarshal(r.cfg.Metadata(), &md); err != nil || md.EntityID != spID || len(md.ACS) != 1 || md.ACS[0].Location != acs || !strings.Contains(md.ACS[0].Binding, "HTTP-POST") {
		t.Fatalf("metadata %v %+v", err, md)
	}
	_ = sha256.Sum256
	_ = crypto.SHA256
}

func TestIdentityProviderMetadataAndRotation(t *testing.T) {
	r := newRig(t)
	got, err := saml.ParseMetadata(r.s.Metadata("https://idp.example/sso"), r.s.EntityID, time.Now())
	if err != nil || got.SSOURL != "https://idp.example/sso" || len(got.Certs) != 1 || got.Info[0].Fingerprint == "" {
		t.Fatalf("%v %+v", err, got)
	}
	// A rotated certificate is accepted once the metadata lists it, and the old one stops working.
	next := newRig(t)
	r.cfg.Certs = nil
	nm, _ := saml.ParseMetadata(next.s.Metadata("https://idp.example/sso"), "", time.Now())
	r.cfg.Certs = nm.Certs
	if _, err := r.accept(r.assertionSigned(r.params())); codeOf(err) != "signature_invalid" {
		t.Errorf("old certificate after rotation: %q", codeOf(err))
	}
	p := r.params()
	p.Issuer = r.s.EntityID
	_, aid := p.IDs(next.s)
	if _, err := r.accept(r.s.Response(p, next.s.SignElement(r.s.Assertion(p), aid))); err != nil {
		t.Errorf("new certificate after rotation: %v", err)
	}
	for name, doc := range map[string]string{
		"another entity": string(r.s.Metadata("https://x")),
		"doctype":        `<!DOCTYPE x [<!ENTITY a "b">]>` + string(r.s.Metadata("https://x")),
		"no certificate": `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/entity"><md:IDPSSODescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://x"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
		"expired":        strings.Replace(string(r.s.Metadata("https://x")), `entityID=`, `validUntil="2001-01-01T00:00:00Z" entityID=`, 1),
	} {
		entity := r.s.EntityID
		if name == "another entity" {
			entity = "https://someone.else"
		}
		if _, err := saml.ParseMetadata([]byte(doc), entity, time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
