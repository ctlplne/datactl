package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/version"
)

// saved is what survives a restart: the bundle, the trusted keys and the
// highest sequence ever applied, sealed with a key derived from the gateway's
// own token.
type saved struct {
	Trust    []string       `json:"trust"`
	Tenant   string         `json:"tenant"`
	Highest  int64          `json:"highest"`
	Bundle   *bundle.Signed `json:"bundle,omitempty"`
	Received time.Time      `json:"received"`
}

func (g *Gateway) statePath() string { return filepath.Join(g.cfg.StateDir, "bundle.sealed") }

func (g *Gateway) sealKey() crypto.Key {
	k, err := crypto.KeyFromBytes(crypto.HashBytes([]byte("gateway state\x00" + g.cfg.Token)))
	if err != nil {
		panic(err)
	}
	return k.Derive("gateway-state")
}

func (g *Gateway) load() error {
	b, err := os.ReadFile(g.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := g.sealKey().Open(b, "bundle")
	if err != nil {
		return fmt.Errorf("saved gateway state does not belong to this gateway token: %w", err)
	}
	var s saved
	if err := json.Unmarshal(plain, &s); err != nil {
		return err
	}
	g.saved = s
	if s.Bundle != nil {
		st, err := g.open(s.Bundle)
		if err != nil {
			return fmt.Errorf("saved bundle: %w", err)
		}
		g.state.Store(st)
		g.confirmed.Store(s.Received.UnixNano())
	}
	return nil
}

func (g *Gateway) persist() error {
	plain, err := json.Marshal(g.saved)
	if err != nil {
		return err
	}
	sealed, err := g.sealKey().Seal(plain, "bundle")
	if err != nil {
		return err
	}
	tmp := g.statePath() + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.statePath())
}

func (g *Gateway) trusted() ([]crypto.PublicKey, error) {
	var out []crypto.PublicKey
	for _, t := range g.saved.Trust {
		k, err := crypto.ParsePublicKey(t)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func (g *Gateway) open(s *bundle.Signed) (*state, error) {
	keys, err := g.trusted()
	if err != nil {
		return nil, err
	}
	b, err := bundle.Verify(s, keys)
	if err != nil {
		return nil, err
	}
	if g.saved.Tenant != "" && b.Tenant != g.saved.Tenant {
		return nil, fmt.Errorf("the bundle belongs to another tenant")
	}
	return compile(b, g.cfg.Detectors, g.cfg.BundleRule)
}

// apply verifies and activates a new bundle. A bundle with a lower or equal
// sequence is refused, which stops replay of an old policy.
func (g *Gateway) apply(s *bundle.Signed) error {
	st, err := g.open(s)
	if err != nil {
		return err
	}
	if st.b.Sequence <= g.saved.Highest {
		return fmt.Errorf("bundle %d is not newer than %d, which this gateway already applied", st.b.Sequence, g.saved.Highest)
	}
	g.saved.Bundle, g.saved.Highest, g.saved.Received = s, st.b.Sequence, g.now()
	if err := g.persist(); err != nil {
		return fmt.Errorf("store bundle: %w", err)
	}
	g.net.Set(append(st.egress(), g.controlRule()))
	g.state.Store(st)
	g.confirmed.Store(g.now().UnixNano())
	g.log.Info("policy bundle applied", "sequence", st.b.Sequence, "group", st.b.Group, "mode", st.b.Mode, "policy", st.b.PolicySet, "revision", st.b.PolicyRevision)
	return nil
}

func (g *Gateway) call(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.cfg.ServerURL+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.control.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(raw, &p)
		return resp.StatusCode, fmt.Errorf("control plane answered %d %s: %s", resp.StatusCode, p.Code, p.Detail)
	}
	if out != nil && len(raw) > 0 {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

func (g *Gateway) refreshTrust(ctx context.Context) error {
	var t struct {
		Tenant string   `json:"tenant"`
		Keys   []string `json:"bundle_keys"`
	}
	if _, err := g.call(ctx, http.MethodGet, "/api/v1/gateway/trust", nil, &t); err != nil {
		return err
	}
	if g.saved.Tenant != "" && g.saved.Tenant != t.Tenant {
		return fmt.Errorf("the control plane now names tenant %s; this gateway belongs to %s", t.Tenant, g.saved.Tenant)
	}
	if len(g.cfg.TrustedKeys) > 0 {
		g.saved.Tenant, g.saved.Trust = t.Tenant, g.cfg.TrustedKeys
		return nil
	}
	g.saved.Tenant, g.saved.Trust = t.Tenant, t.Keys
	return nil
}

// follow keeps the bundle current. Each request waits at the server until a
// newer bundle exists, so a revocation arrives within a moment.
func (g *Gateway) follow(ctx context.Context) {
	delay := time.Second
	for ctx.Err() == nil {
		err := g.pull(ctx, 25)
		if err == nil {
			delay = time.Second
			continue
		}
		if ctx.Err() != nil {
			return
		}
		g.lastError.Store(err.Error())
		g.log.Warn("control plane contact failed; the gateway keeps its current bundle", "error", err, "retry_in", delay.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func (g *Gateway) pull(ctx context.Context, wait int) error {
	if len(g.saved.Trust) == 0 {
		if err := g.refreshTrust(ctx); err != nil {
			return err
		}
	}
	var s bundle.Signed
	status, err := g.call(ctx, http.MethodGet, "/api/v1/gateway/bundle?after="+strconv.FormatInt(g.saved.Highest, 10)+"&wait="+strconv.Itoa(wait), nil, &s)
	if err != nil {
		return err
	}
	if status == http.StatusNoContent {
		g.confirmed.Store(g.now().UnixNano())
		g.lastError.Store("")
		return nil
	}
	if err := g.apply(&s); err != nil {
		if errors.Is(err, bundle.ErrUntrusted) && len(g.cfg.TrustedKeys) == 0 {
			// The signing key may have been rotated. The channel is
			// authenticated, so ask for the current keys once.
			if terr := g.refreshTrust(ctx); terr != nil {
				return errors.Join(err, terr)
			}
			err = g.apply(&s)
		}
		if err != nil {
			return err
		}
	}
	g.lastError.Store("")
	return nil
}

func (g *Gateway) upload(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.spool.wake:
		case <-t.C:
		}
		for ctx.Err() == nil {
			recs := g.spool.batch(200)
			if len(recs) == 0 {
				break
			}
			var ok gatewayctl.Accepted
			if _, err := g.call(ctx, http.MethodPost, "/api/v1/gateway/records", gatewayctl.Batch{Records: recs}, &ok); err != nil {
				g.log.Warn("decision records wait for the control plane", "records", len(recs), "error", err)
				select {
				case <-ctx.Done():
				case <-time.After(3 * time.Second):
				}
				break
			}
			if err := g.spool.ack(ok.Through); err != nil {
				g.log.Error("record store", "error", err)
				break
			}
		}
	}
}

func (g *Gateway) heartbeat(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		seq := int64(0)
		if s := g.state.Load(); s != nil {
			seq = s.b.Sequence
		}
		report, err := json.Marshal(g.Report())
		if err == nil {
			_, err = g.call(ctx, http.MethodPost, "/api/v1/gateway/heartbeat", gatewayctl.Heartbeat{Sequence: seq, Version: version.Get().Version, Address: g.cfg.PublicURL, Report: report, SpoolDepth: g.spool.depth()}, nil)
		}
		if err != nil && ctx.Err() == nil {
			g.log.Debug("heartbeat not delivered", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-g.beat:
		}
	}
}
