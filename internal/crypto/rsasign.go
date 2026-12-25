package crypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- Azure identifies a certificate by its SHA-1 thumbprint; it is a label, not a security property.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
)

// RSASigner signs with an RSA private key that a cloud provider issued to the
// operator, for example a Google service account key or an Azure application
// certificate. The key stays in this value and is never printed.
type RSASigner struct{ key *rsa.PrivateKey }

// ParseRSASigner reads a PEM private key in PKCS#8 or PKCS#1 form. Text that
// follows the key block, such as a certificate in the same file, is ignored.
// Errors never include key material.
func ParseRSASigner(pemText []byte) (*RSASigner, error) {
	rest := pemText
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("crypto: no private key block found")
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, errors.New("crypto: private key is not readable")
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("crypto: private key is not an RSA key")
			}
			return &RSASigner{rk}, nil
		case "RSA PRIVATE KEY":
			rk, err := x509.ParsePKCS1PrivateKey(b.Bytes)
			if err != nil {
				return nil, errors.New("crypto: private key is not readable")
			}
			return &RSASigner{rk}, nil
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("crypto: encrypted private keys are not supported; remove the passphrase")
		}
	}
}

// SignRS256 signs the message with RSASSA-PKCS1-v1_5 and SHA-256, the signature
// that JSON web tokens call RS256.
func (s *RSASigner) SignRS256(message []byte) ([]byte, error) {
	sum := sha256.Sum256(message)
	sig, err := rsa.SignPKCS1v15(nil, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, errors.New("crypto: signing failed")
	}
	return sig, nil
}

// SignPS256 signs the message with RSASSA-PSS and SHA-256, the salt as long as
// the hash. Microsoft Entra ID asks for it in client assertions.
func (s *RSASigner) SignPS256(message []byte) ([]byte, error) {
	sum := sha256.Sum256(message)
	sig, err := rsa.SignPSS(rand.Reader, s.key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return nil, errors.New("crypto: signing failed")
	}
	return sig, nil
}

// VerifyPS256 checks a signature of SignPS256 against the public key of the
// first certificate in a PEM text. Stand-ins for token services use it.
func VerifyPS256(pemText, message, sig []byte) error {
	rest := pemText
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return errors.New("crypto: no certificate block found")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return errors.New("crypto: certificate is not readable")
		}
		k, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("crypto: the certificate has no RSA key")
		}
		sum := sha256.Sum256(message)
		return rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
}

// CertificateThumbprints returns the base64url SHA-1 and SHA-256 thumbprints of
// the first certificate in a PEM text, as Microsoft Entra ID expects them in
// the x5t and x5t#S256 headers of a client assertion.
func CertificateThumbprints(pemText []byte) (sha1Thumb, sha256Thumb string, err error) {
	rest := pemText
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return "", "", errors.New("crypto: no certificate block found")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", "", errors.New("crypto: certificate is not readable")
		}
		a := sha1.Sum(b.Bytes) // #nosec G401
		c := sha256.Sum256(b.Bytes)
		enc := base64.RawURLEncoding
		return enc.EncodeToString(a[:]), enc.EncodeToString(c[:]), nil
	}
}

// HMACSHA256 is the keyed hash that Azure shared key signing uses.
func HMACSHA256(key, message []byte) []byte { return MAC(key, message) }

// PublicKeyFingerprint names the public half of the key as Snowflake does:
// "SHA256:" and the base64 of the SHA-256 of its DER encoded
// SubjectPublicKeyInfo. It is a label of the key and holds no secret.
func (s *RSASigner) PublicKeyFingerprint() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	if err != nil {
		return "", errors.New("crypto: the public key cannot be encoded")
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.StdEncoding.EncodeToString(sum[:]), nil
}
