package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type remoteKey struct{}

// WithRemote stores the client address. Forwarding headers count only when the
// direct peer is a configured proxy; otherwise anyone could choose the address
// that rate limits and session lists show.
func WithRemote(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			addr = host
			if ip, err := netip.ParseAddr(host); err == nil && inAny(trusted, ip) {
				if fwd := lastUntrusted(r.Header.Values("X-Forwarded-For"), trusted); fwd != "" {
					addr = fwd
				}
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), remoteKey{}, addr)))
	})
}

func inAny(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func lastUntrusted(headers []string, trusted []netip.Prefix) string {
	parts := strings.Split(strings.Join(headers, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return ""
		}
		if !inAny(trusted, ip) {
			return ip.String()
		}
	}
	return ""
}

// RemoteAddr returns the client address for sessions and throttling.
func RemoteAddr(ctx context.Context) string {
	s, _ := ctx.Value(remoteKey{}).(string)
	return s
}
