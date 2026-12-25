package saml

import (
	"encoding/base64"
	"strings"

	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	nsDS    = "http://www.w3.org/2000/09/xmldsig#"
	nsEC    = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algC14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algEnv  = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	nsSAML  = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMD    = "urn:oasis:names:tc:SAML:2.0:metadata"
	idAttr  = "ID"
)

// checkIDs refuses a document in which an identifier occurs twice. Signature
// wrapping needs two elements that the signature and the consumer see
// differently, and the usual way to get them is a duplicated identifier.
func checkIDs(root *node) error {
	seen := map[string]bool{}
	var err error
	root.walk(func(n *node) {
		for _, a := range n.attrs {
			if a.space == "" && (a.local == "ID" || a.local == "Id" || a.local == "id") {
				if seen[a.value] {
					err = fail("duplicate_id", "an identifier occurs twice in the document")
				}
				seen[a.value] = true
			}
		}
	})
	return err
}

// signatures lists every Signature element of the document.
func signatures(root *node) []*node {
	var out []*node
	root.walk(func(n *node) {
		if n.is(nsDS, "Signature") {
			out = append(out, n)
		}
	})
	return out
}

// verifySignature checks the enveloped signature that is a direct child of
// signed. It insists on the one shape that SAML needs: a single reference to
// the parent's own identifier, transformed by the enveloped signature and
// exclusive canonicalisation, and made with a pinned key. Anything that would
// let a signature cover something other than its parent is refused.
func verifySignature(signed *node, keys []crypto.VerifyKey) error {
	sigs := signed.childrenNamed(nsDS, "Signature")
	if len(sigs) != 1 {
		return fail("signature_missing", "the element does not carry exactly one signature")
	}
	sig := sigs[0]
	if len(sig.elements()) < 2 {
		return fail("signature_invalid", "the signature is incomplete")
	}
	info := sig.child(nsDS, "SignedInfo")
	val := sig.child(nsDS, "SignatureValue")
	if info == nil || val == nil || len(sig.childrenNamed(nsDS, "SignedInfo")) != 1 || len(sig.childrenNamed(nsDS, "SignatureValue")) != 1 {
		return fail("signature_invalid", "the signature is incomplete")
	}
	cm := info.child(nsDS, "CanonicalizationMethod")
	sm := info.child(nsDS, "SignatureMethod")
	if cm == nil || sm == nil || cm.attr("Algorithm") != algC14N {
		return fail("signature_method", "the signature does not use exclusive canonicalisation")
	}
	method := sm.attr("Algorithm")
	if !crypto.XMLSignatureMethodSupported(method) {
		return fail("signature_method", "the signature algorithm is not accepted")
	}
	refs := info.childrenNamed(nsDS, "Reference")
	if len(refs) != 1 {
		return fail("signature_reference", "the signature must cover exactly one element")
	}
	ref := refs[0]
	id := signed.attr(idAttr)
	if id == "" || ref.attr("URI") != "#"+id {
		return fail("signature_reference", "the signature does not cover the element that carries it")
	}
	digestMethod := ref.child(nsDS, "DigestMethod")
	digestValue := ref.child(nsDS, "DigestValue")
	tr := ref.child(nsDS, "Transforms")
	if digestMethod == nil || digestValue == nil || tr == nil || !crypto.XMLDigestMethodSupported(digestMethod.attr("Algorithm")) {
		return fail("signature_method", "the digest algorithm is not accepted")
	}
	ts := tr.childrenNamed(nsDS, "Transform")
	if len(ts) != 2 || len(tr.elements()) != 2 || ts[0].attr("Algorithm") != algEnv || ts[1].attr("Algorithm") != algC14N {
		return fail("signature_transform", "the signature uses transforms that are not accepted")
	}
	prefixes, err := prefixList(ts[1])
	if err != nil {
		return err
	}
	infoPrefixes, err := prefixList(cm)
	if err != nil {
		return err
	}
	want, err := base64.StdEncoding.DecodeString(stripWS(digestValue.text()))
	if err != nil {
		return fail("signature_invalid", "the digest cannot be read")
	}
	got, err := crypto.XMLDigest(digestMethod.attr("Algorithm"), canonical(signed, sig, prefixes))
	if err != nil || !crypto.EqualHash(got, want) {
		return fail("digest_mismatch", "the content does not match its signature")
	}
	raw, err := base64.StdEncoding.DecodeString(stripWS(val.text()))
	if err != nil {
		return fail("signature_invalid", "the signature value cannot be read")
	}
	signedInfo := canonical(info, nil, infoPrefixes)
	for _, k := range keys {
		if k.VerifyXML(method, signedInfo, raw) == nil {
			return nil
		}
	}
	return fail("signature_invalid", "the signature was not made by a key that was pinned for this provider")
}

func prefixList(n *node) ([]string, error) {
	var out []string
	for _, e := range n.elements() {
		if !e.is(nsEC, "InclusiveNamespaces") {
			return nil, fail("signature_transform", "the signature uses an extension that is not accepted")
		}
		out = append(out, strings.Fields(e.attr("PrefixList"))...)
	}
	return out, nil
}

func stripWS(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
}
