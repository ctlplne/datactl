package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

const siteName = "Rehearsal site"

// runNewWorker adds a site that workers read and an identity for its worker,
// whose token goes into a file.
func runNewWorker(base, ca, tokenFile string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c, err := signedIn(ctx, base, ca)
	if err != nil {
		return err
	}
	var site struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, "POST", "/api/v1/sites", map[string]string{"name": siteName, "region": "de", "read_by": "workers", "detail": "full"}, &site); err != nil {
		return err
	}
	var svc struct {
		Token string `json:"token"`
	}
	if err := c.do(ctx, "POST", "/api/v1/services", map[string]any{"kind": "worker", "name": "rehearsal-worker", "site_id": site.ID}, &svc); err != nil {
		return err
	}
	if err := os.WriteFile(tokenFile, []byte(svc.Token), 0o600); err != nil {
		return err
	}
	fmt.Printf("ok   a site that workers read was added; the token of its worker is in %s\n", tokenFile)
	return nil
}

// runCheckWorker reads a database that only the worker can reach, with a
// password that only the worker's host has.
func runCheckWorker(base, ca, labHost string, wait time.Duration) error {
	if labHost == "" {
		return errors.New("--check-worker needs --lab-host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait+4*time.Minute)
	defer cancel()
	c, err := signedIn(ctx, base, ca)
	if err != nil {
		return err
	}
	step := func(s string, a ...any) { fmt.Printf("ok   "+s+"\n", a...) }
	var workers struct {
		Items []struct {
			State string `json:"state"`
			Host  string `json:"host"`
		} `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/workers", nil, &workers); err != nil {
		return err
	}
	if len(workers.Items) != 1 || workers.Items[0].State != "connected" {
		return fmt.Errorf("the server knows %d worker(s), and one has to be connected: %+v", len(workers.Items), workers.Items)
	}
	step("the worker on %s is connected", workers.Items[0].Host)

	type answer struct {
		OK    bool `json:"ok"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	add := func(name, site, password string) (string, error) {
		var out struct {
			ID string `json:"id"`
		}
		err := c.do(ctx, "POST", "/api/v1/sources", map[string]any{
			"kind": "postgres", "name": name, "description": "Rehearsal lab database with invented customers", "site_id": site, "environment": "test",
			"settings": map[string]string{"hosts": labHost, "database": "labapp", "user": "datactl_scan", "sslmode": "disable"}, "secrets": map[string]string{"password": password},
			"scope": map[string]any{"include": []string{}, "exclude": []string{}}, "budget": map[string]any{"max_concurrency": 2},
			"read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &out)
		return out.ID, err
	}
	var sites struct {
		Items []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			ReadBy string `json:"read_by"`
		} `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/sites", nil, &sites); err != nil {
		return err
	}
	var there, here string
	for _, s := range sites.Items {
		if s.ReadBy == "workers" {
			there = s.ID
		} else {
			here = s.ID
		}
	}

	// The same database, read by the server: nothing gets through to it.
	near, err := add("Out of reach of the server", here, "lab-scan-password-only")
	if err != nil {
		return err
	}
	var no answer
	if err := c.do(ctx, "POST", "/api/v1/sources/"+near+"/check", map[string]any{}, &no); err != nil {
		return err
	}
	if no.OK {
		return errors.New("the server reached the database that only the worker should reach; this check proves nothing")
	}
	step("the server cannot reach the database (%+v)", no.Error)

	far, err := add("Read at the site", there, "file:/etc/datactl/secrets/lab-password")
	if err != nil {
		return err
	}
	var yes answer
	if err := c.do(ctx, "POST", "/api/v1/sources/"+far+"/check", map[string]any{}, &yes); err != nil {
		return err
	}
	if !yes.OK {
		return fmt.Errorf("the worker did not pass the check: %+v", yes.Error)
	}
	step("the worker reaches it, with a password that stays on its host")
	if err := c.do(ctx, "POST", "/api/v1/sources/"+far+"/status", map[string]string{"status": "active", "reason": "rehearsal"}, nil); err != nil {
		return err
	}
	var scan struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := c.do(ctx, "POST", "/api/v1/sources/"+far+"/scans", map[string]string{"kind": "full"}, &scan); err != nil {
		return err
	}
	for deadline := time.Now().Add(wait); scan.Status == "" || scan.Status == "queued" || scan.Status == "running"; {
		if time.Now().After(deadline) {
			return fmt.Errorf("the scan of the worker is still %s after %s", scan.Status, wait)
		}
		time.Sleep(2 * time.Second)
		if err := c.do(ctx, "GET", "/api/v1/scans/"+scan.ID, nil, &scan); err != nil {
			return err
		}
	}
	if scan.Status != "succeeded" && scan.Status != "partial" {
		return fmt.Errorf("the scan of the worker ended as %s", scan.Status)
	}
	var findings struct {
		Items []struct {
			Class string `json:"class"`
		} `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/findings?limit=100&source="+far, nil, &findings); err != nil {
		return err
	}
	if len(findings.Items) == 0 {
		return errors.New("the worker found nothing in a lab table with test card numbers")
	}
	step("the scan of the worker ended as %s with %d finding(s)", scan.Status, len(findings.Items))
	return nil
}

// signedIn signs in as the administrator that an earlier run created.
func signedIn(ctx context.Context, base, ca string) (*client, error) {
	st, err := readState()
	if err != nil {
		return nil, err
	}
	c, err := newClient(base, ca)
	if err != nil {
		return nil, err
	}
	return c, c.signIn(ctx, st.Email, st.Password, st.Totp)
}
