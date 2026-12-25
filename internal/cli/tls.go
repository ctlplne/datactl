package cli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/secretref"
)

// The TLS setup of the gateway's channels. Every certificate and key is read
// through the place for credentials of the host, never from any path.

// serverTLS is the listener's configuration, nil without a certificate.
func serverTLS(place secretref.Place, cert, key string) (*tls.Config, error) {
	if cert == "" && key == "" {
		return nil, nil
	}
	certPEM, err := place.File(cert)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	keyPEM, err := place.File(key)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}

// mailTLS builds the two TLS configurations of the mail relay. Without a
// certificate the relay offers no STARTTLS and accepts mail in the clear, which
// is only for a loopback listener.
func mailTLS(place secretref.Place, cert, key, clientCA, nextCA string) (server, client *tls.Config, err error) {
	client = &tls.Config{MinVersion: tls.VersionTLS12}
	if nextCA != "" {
		pem, err := place.File(nextCA)
		if err != nil {
			return nil, nil, fmt.Errorf("next hop authority: %w", err)
		}
		if client.RootCAs, err = netx.RootsWith(pem); err != nil {
			return nil, nil, fmt.Errorf("next hop authority: %w", err)
		}
	}
	if server, err = serverTLS(place, cert, key); err != nil || server == nil || clientCA == "" {
		return server, client, err
	}
	pem, err := place.File(clientCA)
	if err != nil {
		return nil, nil, fmt.Errorf("client authority: %w", err)
	}
	// Client certificates authorise the relaying of mail: only the given
	// authority counts, never a public one.
	server.ClientCAs = x509.NewCertPool()
	if !server.ClientCAs.AppendCertsFromPEM(pem) {
		return nil, nil, errors.New("client authority: the file holds no certificate")
	}
	server.ClientAuth = tls.VerifyClientCertIfGiven
	return server, client, nil
}
