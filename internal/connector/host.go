package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// The ways in which a setting can use the host that runs the connector. The
// people who configure sources are not always the people who run the host, and
// one server can hold several organisations. So the operator of the host
// decides what may be used, and a connector reaches files only through
// Config.File.
const (
	HostFile       = "file"       // a file without secrets, such as a certificate authority
	HostCredential = "credential" // a file that signs datactl in, such as a private key or a token
	HostFolders    = "folders"    // folders to read, one per line
	HostIdentity   = "identity"   // an option that signs in as the host itself
	HostEndpoint   = "endpoint"   // a token service that is not the provider's own
)

// HostUse is one thing of the host that the settings of a source use.
type HostUse struct {
	Key   string // the setting
	Title string
	Kind  string // one of the constants above
	Value string
}

// HostUses lists what the settings of a source use of the host.
func (d Descriptor) HostUses(values map[string]string) []HostUse {
	var out []HostUse
	for _, s := range d.Settings {
		add := func(kind, value string) {
			out = append(out, HostUse{Key: s.Key, Title: s.Title, Kind: kind, Value: value})
		}
		v := Config{Settings: values}.Setting(d, s.Key)
		switch {
		case v == "":
		case s.Host == HostFolders:
			for line := range strings.Lines(v) {
				if line = strings.TrimSpace(line); line != "" {
					add(HostFolders, line)
				}
			}
		case s.Host == HostEndpoint:
			// The provider's own hosts need nobody's permission.
			if !ProviderURL(v, s.ProviderHosts...) {
				add(HostEndpoint, v)
			}
		case s.Host != "":
			add(s.Host, v)
		case slices.Contains(s.HostOptions, v):
			add(HostIdentity, v)
		}
	}
	return out
}

// ProviderURL reports an https URL on the standard port whose host is one of
// the domains, or lies below one of them.
func ProviderURL(v string, domains ...string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
}

// File reads a file of the host that a setting names.
func (c Config) File(ctx context.Context, path string) ([]byte, error) {
	if c.ReadFile == nil {
		return nil, errors.New("files of the server cannot be read here")
	}
	return c.ReadFile(ctx, path)
}

// Authorities reads the certificate authorities in a file that a setting names.
func (c Config) Authorities(ctx context.Context, path string) (*x509.CertPool, error) {
	pem, err := c.File(ctx, path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the file contains no PEM certificate")
	}
	return pool, nil
}

// ClientCertificate reads the certificate and the key that two settings name.
func (c Config) ClientCertificate(ctx context.Context, certPath, keyPath string) (tls.Certificate, error) {
	cert, err := c.File(ctx, certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("the certificate: %w", err)
	}
	key, err := c.File(ctx, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("the key: %w", err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		// The text of the error could quote the files.
		return tls.Certificate{}, errors.New("the certificate and the key are not PEM, or do not belong together")
	}
	return pair, nil
}
