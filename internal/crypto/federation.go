package crypto

// Signature checks and signing for single sign-on. Identity providers are not
// trusted: every function here names the algorithms it accepts, and a key
// verifies only the algorithm family it belongs to, so that a public key can
// never be used as a shared secret and "none" does not exist.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// ErrSignature means a signature did not verify or its algorithm is refused.
var ErrSignature = errors.New("crypto: the signature is not valid")

// minRSABits is the smallest accepted RSA modulus.
const minRSABits = 2048

// VerifyKey is the public key of an identity provider.
type VerifyKey struct {
	pub any
	kid string
}

// KeyID is the "kid" of a JWK or the thumbprint of a certificate key.
func (k VerifyKey) KeyID() string { return k.kid }

// Valid reports whether the key was parsed.
func (k VerifyKey) Valid() bool { return k.pub != nil }

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64u(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// ParseJWK reads one public key from a JSON Web Key. Symmetric keys, keys for
// encryption and weak RSA keys are refused.
func ParseJWK(raw []byte) (VerifyKey, error) {
	var j jwk
	if err := json.Unmarshal(raw, &j); err != nil {
		return VerifyKey{}, fmt.Errorf("crypto: key document: %w", err)
	}
	if j.Use != "" && j.Use != "sig" {
		return VerifyKey{}, errors.New("crypto: the key is not for signatures")
	}
	switch j.Kty {
	case "RSA":
		n, err1 := b64u(j.N)
		e, err2 := b64u(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return VerifyKey{}, errors.New("crypto: malformed RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {
			return VerifyKey{}, errors.New("crypto: the RSA key is too weak")
		}
		return VerifyKey{pub: pub, kid: j.Kid}, nil
	case "EC":
		var c elliptic.Curve
		switch j.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return VerifyKey{}, errors.New("crypto: unsupported curve")
		}
		x, err1 := b64u(j.X)
		y, err2 := b64u(j.Y)
		size := (c.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) > size || len(y) > size {
			return VerifyKey{}, errors.New("crypto: malformed EC key")
		}
		point := make([]byte, 1+2*size) // 0x04, X, Y
		point[0] = 4
		copy(point[1+size-len(x):], x)
		copy(point[1+2*size-len(y):], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(c, point) // checks that the point is on the curve
		if err != nil {
			return VerifyKey{}, errors.New("crypto: the EC point is not on the curve")
		}
		return VerifyKey{pub: pub, kid: j.Kid}, nil
	case "OKP":
		x, err := b64u(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return VerifyKey{}, errors.New("crypto: unsupported OKP key")
		}
		return VerifyKey{pub: ed25519.PublicKey(x), kid: j.Kid}, nil
	}
	return VerifyKey{}, fmt.Errorf("crypto: key type %q is not accepted", j.Kty)
}

// CertInfo describes a certificate without exposing its key type.
type CertInfo struct {
	Fingerprint string // SHA-256 of the DER form, hex
	Subject     string
	NotBefore   time.Time
	NotAfter    time.Time
}

// ParseCertificate reads a PEM or DER (also base64 DER, as in SAML metadata)
// certificate and returns its key. The certificate chain is not validated: a
// provider's signing certificate is trusted because the operator pinned it.
func ParseCertificate(data []byte) (VerifyKey, CertInfo, error) {
	der := data
	if blk, _ := pem.Decode(data); blk != nil {
		der = blk.Bytes
	} else if dec, err := base64.StdEncoding.DecodeString(string(stripSpace(data))); err == nil && len(dec) > 0 {
		der = dec
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return VerifyKey{}, CertInfo{}, fmt.Errorf("crypto: certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	info := CertInfo{Fingerprint: hex.EncodeToString(sum[:]), Subject: cert.Subject.String(), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < minRSABits {
			return VerifyKey{}, info, errors.New("crypto: the RSA key is too weak")
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return VerifyKey{}, info, errors.New("crypto: unsupported certificate key")
	}
	return VerifyKey{pub: cert.PublicKey, kid: info.Fingerprint}, info, nil
}

func stripSpace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			out = append(out, c)
		}
	}
	return out
}

type algorithm struct {
	family string // rsa, rsapss, ec, ed25519
	hash   crypto.Hash
	curve  elliptic.Curve
}

// jwsAlgorithms is every JOSE algorithm accepted. HS* and "none" are absent on
// purpose.
var jwsAlgorithms = map[string]algorithm{
	"RS256": {"rsa", crypto.SHA256, nil}, "RS384": {"rsa", crypto.SHA384, nil}, "RS512": {"rsa", crypto.SHA512, nil},
	"PS256": {"rsapss", crypto.SHA256, nil}, "PS384": {"rsapss", crypto.SHA384, nil}, "PS512": {"rsapss", crypto.SHA512, nil},
	"ES256": {"ec", crypto.SHA256, elliptic.P256()}, "ES384": {"ec", crypto.SHA384, elliptic.P384()}, "ES512": {"ec", crypto.SHA512, elliptic.P521()},
	"EdDSA": {"ed25519", 0, nil},
}

// xmlAlgorithms are the XML signature method identifiers accepted. SHA-1 is
// refused.
var xmlAlgorithms = map[string]algorithm{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   {"rsa", crypto.SHA256, nil},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   {"rsa", crypto.SHA384, nil},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   {"rsa", crypto.SHA512, nil},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": {"ec", crypto.SHA256, elliptic.P256()},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": {"ec", crypto.SHA384, elliptic.P384()},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": {"ec", crypto.SHA512, elliptic.P521()},
}

// XMLSignatureMethodSupported reports whether a signature method is accepted.
func XMLSignatureMethodSupported(uri string) bool { _, ok := xmlAlgorithms[uri]; return ok }

// XMLDigestMethodSupported reports whether a digest method is accepted.
func XMLDigestMethodSupported(uri string) bool { _, ok := xmlDigests[uri]; return ok }

var xmlDigests = map[string]crypto.Hash{
	"http://www.w3.org/2001/04/xmlenc#sha256":       crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
}

// XMLDigest computes a reference digest.
func XMLDigest(method string, data []byte) ([]byte, error) {
	h, ok := xmlDigests[method]
	if !ok {
		return nil, fmt.Errorf("%w: digest method %q", ErrSignature, method)
	}
	return hashOf(h, data), nil
}

func hashOf(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	}
	s := sha256.Sum256(data)
	return s[:]
}

func (k VerifyKey) verify(a algorithm, signed, sig []byte) error {
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		d := hashOf(a.hash, signed)
		switch a.family {
		case "rsa":
			return wrap(rsa.VerifyPKCS1v15(pub, a.hash, d, sig))
		case "rsapss":
			return wrap(rsa.VerifyPSS(pub, a.hash, d, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}))
		}
	case *ecdsa.PublicKey:
		if a.family != "ec" || pub.Curve != a.curve {
			break
		}
		size := (a.curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return ErrSignature
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, hashOf(a.hash, signed), r, s) {
			return ErrSignature
		}
		return nil
	case ed25519.PublicKey:
		if a.family == "ed25519" && ed25519.Verify(pub, signed, sig) {
			return nil
		}
	}
	return fmt.Errorf("%w: the key does not fit the algorithm", ErrSignature)
}

func wrap(err error) error {
	if err != nil {
		return ErrSignature
	}
	return nil
}

// VerifyJWS checks a JOSE signature over signed (the "header.payload" text).
func (k VerifyKey) VerifyJWS(alg string, signed, sig []byte) error {
	a, ok := jwsAlgorithms[alg]
	if !ok {
		return fmt.Errorf("%w: algorithm %q is not accepted", ErrSignature, alg)
	}
	return k.verify(a, signed, sig)
}

// VerifyXML checks an XML signature over the canonical SignedInfo bytes.
func (k VerifyKey) VerifyXML(method string, signed, sig []byte) error {
	a, ok := xmlAlgorithms[method]
	if !ok {
		return fmt.Errorf("%w: signature method %q is not accepted", ErrSignature, method)
	}
	return k.verify(a, signed, sig)
}

// SPKey is the private key datactl uses to sign requests to a provider (SAML
// authentication requests, client assertions).
type SPKey struct{ private crypto.Signer }

// GenerateSPKey creates an RSA key and a self-signed certificate that lives for
// the given number of years. The PEM key is returned for sealed storage.
func GenerateSPKey(commonName string, years int) (key SPKey, keyPEM, certPEM string, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return SPKey{}, "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return SPKey{}, "", "", err
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(years, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return SPKey{}, "", "", err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return SPKey{}, "", "", err
	}
	return SPKey{priv}, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// ParseSPKey reads a PKCS#8 or PKCS#1 RSA or EC private key in PEM form.
func ParseSPKey(text string) (SPKey, error) {
	blk, _ := pem.Decode([]byte(text))
	if blk == nil {
		return SPKey{}, errors.New("crypto: no PEM private key found")
	}
	var key any
	var err error
	switch blk.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		return SPKey{}, errors.New("crypto: unsupported private key type")
	}
	if err != nil {
		return SPKey{}, errors.New("crypto: the private key cannot be read")
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSABits {
			return SPKey{}, errors.New("crypto: the RSA key is too weak")
		}
		return SPKey{k}, nil
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return SPKey{}, errors.New("crypto: only P-256 signing keys are supported")
		}
		return SPKey{k}, nil
	}
	return SPKey{}, errors.New("crypto: unsupported private key type")
}

// Valid reports whether the key was loaded.
func (k SPKey) Valid() bool { return k.private != nil }

// Thumbprint identifies the public key.
func (k SPKey) Thumbprint() string {
	der, err := x509.MarshalPKIXPublicKey(k.private.Public())
	if err != nil {
		return ""
	}
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:8])
}

// JWSAlgorithm is the algorithm this key signs with.
func (k SPKey) JWSAlgorithm() string {
	if _, ok := k.private.(*ecdsa.PrivateKey); ok {
		return "ES256"
	}
	return "RS256"
}

// SignJWS signs the "header.payload" text of a compact JWS.
func (k SPKey) SignJWS(signed []byte) ([]byte, error) {
	a := jwsAlgorithms[k.JWSAlgorithm()]
	return k.sign(a, signed)
}

// XMLSignatureMethod is the method this key uses for XML signatures.
func (k SPKey) XMLSignatureMethod() string {
	if _, ok := k.private.(*ecdsa.PrivateKey); ok {
		return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	}
	return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
}

// SignXML signs canonical SignedInfo bytes.
func (k SPKey) SignXML(signed []byte) ([]byte, error) {
	return k.sign(xmlAlgorithms[k.XMLSignatureMethod()], signed)
}

func (k SPKey) sign(a algorithm, signed []byte) ([]byte, error) {
	d := hashOf(a.hash, signed)
	if e, ok := k.private.(*ecdsa.PrivateKey); ok {
		r, s, err := ecdsa.Sign(rand.Reader, e, d)
		if err != nil {
			return nil, err
		}
		size := (e.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out, nil
	}
	return k.private.Sign(rand.Reader, d, a.hash)
}

// PublicJWK is the public half as a JWK, for providers that fetch our keys.
func (k SPKey) PublicJWK() map[string]string {
	kid := k.Thumbprint()
	switch p := k.private.Public().(type) {
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
			"n": base64.RawURLEncoding.EncodeToString(p.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes())}
	case *ecdsa.PublicKey:
		point, err := p.Bytes() // 0x04, X, Y
		if err != nil {
			return nil
		}
		size := (len(point) - 1) / 2
		x, y := point[1:1+size], point[1+size:]
		return map[string]string{"kty": "EC", "use": "sig", "alg": k.JWSAlgorithm(), "kid": kid, "crv": p.Curve.Params().Name,
			"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}
	}
	return nil
}
