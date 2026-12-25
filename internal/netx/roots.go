package netx

import (
	"crypto/x509"
	"errors"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// RootsWith returns the roots to trust when a process is told about one more
// authority: the roots of the system (if it has any), the built-in public
// roots, and the certificates in pem. A client that gets this pool trusts all
// three. A process that is not given an extra authority does not use this: it
// trusts the system roots, or the built-in ones where the system has none.
func RootsWith(pem []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for r := range bundle.Roots() {
		c, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		if r.Constraint == nil {
			pool.AddCert(c)
		} else {
			pool.AddCertWithConstraint(c, r.Constraint)
		}
	}
	if len(pem) > 0 && !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the file holds no certificate in PEM form")
	}
	return pool, nil
}
