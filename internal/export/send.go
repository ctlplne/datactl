package export

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/netx"
)

// failure is why a batch was not taken, as a code. Replies of receivers are not
// kept: they can echo what was sent.
type failure string

func (f failure) Error() string { return "export: " + string(f) }

func code(err error) string {
	var f failure
	switch {
	case errors.As(err, &f):
		return string(f)
	case errors.Is(err, netx.ErrNotAllowed):
		return "destination_refused"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return "certificate_not_trusted"
	}
	return "unreachable"
}

// policy allows exactly the hosts of one stream. An organisation that does not
// run the host cannot reach the host itself through it.
func (s *Service) policy(j *job, addresses ...string) (*netx.Policy, error) {
	var rules []netx.Rule
	for _, a := range addresses {
		rule := netx.Rule{Purpose: "export stream " + j.id.String()}
		var host, port string
		if strings.HasPrefix(a, "https://") {
			u, err := url.Parse(a)
			if err != nil {
				return nil, failure("bad_address")
			}
			host, port = u.Hostname(), u.Port()
			if port == "" {
				port = "443"
			}
		} else {
			var err error
			if host, port, err = net.SplitHostPort(a); err != nil {
				return nil, failure("bad_address")
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			return nil, failure("bad_address")
		}
		rule.Host, rule.Port = host, n
		rules = append(rules, rule)
	}
	p := netx.NewPolicy(rules...)
	if j.guest {
		p.Shield(netx.OfTheHost)
	}
	if s.Observe != nil {
		p.Observe(s.Observe)
	}
	return p, nil
}

func tlsFor(j *job) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if j.caPEM != "" {
		roots, err := netx.RootsWith([]byte(j.caPEM))
		if err != nil {
			return nil, failure("bad_authority")
		}
		c.RootCAs = roots
	}
	return c, nil
}

// bodies renders the events as the objects that are sent.
func bodies(j *job, events []positioned) []any {
	out := make([]any, len(events))
	for i, e := range events {
		if j.ocsf {
			out[i] = OCSF(e.Event)
		} else {
			out[i] = e.Event
		}
	}
	return out
}

func (s *Service) send(ctx context.Context, j *job, events []positioned) error {
	if j.format == "syslog" {
		return s.syslog(ctx, j, events)
	}
	addresses := []string{j.address}
	token := j.token
	tokenURL := ""
	if j.format == "sentinel" {
		tokenURL = j.settings.TokenURL
		if tokenURL == "" {
			tokenURL = "https://login.microsoftonline.com/" + url.PathEscape(j.settings.EntraID) + "/oauth2/v2.0/token"
		}
		addresses = append(addresses, tokenURL)
	}
	policy, err := s.policy(j, addresses...)
	if err != nil {
		return err
	}
	transport := policy.Transport()
	if transport.TLSClientConfig, err = tlsFor(j); err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	items := bodies(j, events)
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	address, authorization := j.address, ""
	switch j.format {
	case "https":
		if token != "" {
			authorization = "Bearer " + token
		}
		batch := map[string]any{"schema": "datactl.events/v1", "events": items}
		if err := enc.Encode(batch); err != nil {
			return err
		}
	case "splunk_hec":
		// The HTTP Event Collector takes a run of JSON objects in one request.
		authorization = "Splunk " + token
		for i, e := range events {
			x := map[string]any{"time": float64(e.At.UnixMilli()) / 1000, "source": "datactl", "sourcetype": or(j.settings.Sourcetype, "datactl:"+e.Class), "event": items[i]}
			if j.settings.Index != "" {
				x["index"] = j.settings.Index
			}
			if err := enc.Encode(x); err != nil {
				return err
			}
		}
	case "sentinel":
		// The Logs Ingestion API takes an array; TimeGenerated is the column
		// that a data collection rule reads the time from.
		access, err := sentinelToken(ctx, client, tokenURL, j.settings.ClientID, token)
		if err != nil {
			return err
		}
		authorization = "Bearer " + access
		rows := make([]map[string]any, len(events))
		for i, e := range events {
			rows[i] = map[string]any{"TimeGenerated": e.At.Format(time.RFC3339Nano), "EventId": e.ID, "Class": e.Class, "Event": items[i]}
		}
		if err := enc.Encode(rows); err != nil {
			return err
		}
		address = strings.TrimSuffix(j.address, "/") + "/dataCollectionRules/" + url.PathEscape(j.settings.RuleID) + "/streams/" + url.PathEscape(j.settings.Stream) + "?api-version=2023-01-01"
	default:
		return failure("unknown_format")
	}
	if j.format == "sentinel" && body.Len() > 1_000_000 {
		return failure("batch_too_large")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, &body)
	if err != nil {
		return failure("bad_address")
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return failure("http_" + strconv.Itoa(resp.StatusCode))
	}
	if j.format == "splunk_hec" {
		var r struct {
			Code *int `json:"code"`
		}
		if json.Unmarshal(reply, &r) != nil || r.Code == nil || *r.Code != 0 {
			return failure("splunk_did_not_accept")
		}
	}
	return nil
}

func sentinelToken(ctx context.Context, client *http.Client, address, id, secret string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}, "scope": {"https://monitor.azure.com//.default"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return "", failure("bad_address")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || out.Token == "" {
		return "", failure("token_refused")
	}
	return out.Token, nil
}

// hostname is the HOSTNAME field of syslog messages.
const syslogHost = "datactl"

// Priority 110 is facility 13, log audit, and severity 6, informational.
const syslogPriority = "<110>"

// Frame writes one message as RFC 5424 with the octet counting of RFC 5425.
func Frame(w io.Writer, instance string, e Event, body any) error {
	msg, err := json.Marshal(body)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("%s1 %s %s datactl %s %s - ", syslogPriority, e.At.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), syslogHost, clipField(instance, 128), clipField(e.Class, 32))
	full := append(append([]byte(line), 0xEF, 0xBB, 0xBF), msg...)
	_, err = fmt.Fprintf(w, "%d %s", len(full), full)
	return err
}

func clipField(s string, n int) string {
	if s == "" {
		return "-"
	}
	return s[:min(len(s), n)]
}

// syslog sends a batch on a connection of its own. Syslog has no answer that
// says a message was taken. The batch counts as taken when the receiver closed
// the connection in order after it read the end of it.
func (s *Service) syslog(ctx context.Context, j *job, events []positioned) error {
	policy, err := s.policy(j, j.address)
	if err != nil {
		return err
	}
	config, err := tlsFor(j)
	if err != nil {
		return err
	}
	config.ServerName, _, _ = net.SplitHostPort(j.address)
	raw, err := policy.DialContext(ctx, "tcp", j.address)
	if err != nil {
		return err
	}
	conn := tls.Client(raw, config)
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	w := bufio.NewWriter(conn)
	items := bodies(j, events)
	for i, e := range events {
		if err := Frame(w, s.Instance, e.Event, items[i]); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(conn, 4096)); err != nil {
		return failure("receiver_did_not_close")
	}
	return nil
}
