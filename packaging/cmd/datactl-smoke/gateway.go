package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	routeName = "rehearsal-model"
	// gatewayName is the identity that the claim run creates for the gateway under test.
	gatewayName = "rehearsal-gateway"
	template    = "first-gateway"
)

// saved is what one run of the program leaves for the next.
type saved struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Totp     string `json:"totp"`
	Agent    string `json:"agent_token,omitempty"`
}

func readState() (saved, error) {
	var st saved
	b, err := os.ReadFile(statePath)
	if err != nil {
		return st, fmt.Errorf("--state: %w", err)
	}
	return st, json.Unmarshal(b, &st)
}

// signIn signs in with password and authenticator. A code that was used a
// moment ago is refused, so it waits for the next one.
func (c *client) signIn(ctx context.Context, email, password, secret string) error {
	var sess struct {
		CSRF string `json:"csrf"`
	}
	if err := c.do(ctx, "POST", "/api/v1/session", map[string]string{"email": email, "password": password}, &sess); err != nil {
		return err
	}
	c.csrf = sess.CSRF
	deadline := time.Now().Add(75 * time.Second)
	for {
		otp, err := crypto.TOTPCode(secret, time.Now())
		if err != nil {
			return err
		}
		if err = c.do(ctx, "POST", "/api/v1/session/factor", map[string]string{"code": otp}, nil); err == nil {
			break
		} else if time.Now().After(deadline) {
			return err
		}
		time.Sleep(3 * time.Second)
	}
	var me struct {
		CSRF string `json:"csrf"`
	}
	if err := c.do(ctx, "GET", "/api/v1/session", nil, &me); err == nil && me.CSRF != "" {
		c.csrf = me.CSRF
	}
	return nil
}

// invite adds a colleague with one role, the way the console does, and signs
// them in on their own client with a new password and authenticator.
func invite(ctx context.Context, admin *client, base, ca, name, email, role string) (*client, error) {
	var inv struct {
		Token string `json:"token"`
	}
	roles := []map[string]string{{"role": role, "scope_type": "tenant"}}
	if err := admin.do(ctx, "POST", "/api/v1/users", map[string]any{"email": email, "name": name, "roles": roles}, &inv); err != nil {
		return nil, err
	}
	c, err := newClient(base, ca)
	if err != nil {
		return nil, err
	}
	_, k := crypto.GenerateKey()
	var sess struct {
		CSRF string `json:"csrf"`
	}
	if err := c.do(ctx, "POST", "/api/v1/invites/accept", map[string]string{"token": inv.Token, "password": "Smoke-" + k}, &sess); err != nil {
		return nil, err
	}
	c.csrf = sess.CSRF
	var enr struct {
		Secret string `json:"secret"`
	}
	if err := c.do(ctx, "POST", "/api/v1/session/factor/enroll", map[string]any{}, &enr); err != nil {
		return nil, err
	}
	otp, err := crypto.TOTPCode(enr.Secret, time.Now())
	if err != nil {
		return nil, err
	}
	if err := c.do(ctx, "POST", "/api/v1/session/factor/confirm", map[string]string{"code": otp}, nil); err != nil {
		return nil, err
	}
	var me struct {
		CSRF string `json:"csrf"`
	}
	if err := c.do(ctx, "GET", "/api/v1/session", nil, &me); err == nil && me.CSRF != "" {
		c.csrf = me.CSRF
	}
	return c, nil
}

// runFirstPolicy takes an installation through its first policy: two more
// people, the built-in template for a first gateway that one proposes and the
// other approves, deployed to the group default in enforce mode. It also registers
// what the check of the gateway needs: a destination, a model route to it and
// an application with a token.
func runFirstPolicy(base, ca, receiver string) error {
	u, err := url.Parse(receiver)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return errors.New("--receiver must look like http://host:port")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return err
	}
	st, err := readState()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	admin, err := newClient(base, ca)
	if err != nil {
		return err
	}
	if err := admin.signIn(ctx, st.Email, st.Password, st.Totp); err != nil {
		return err
	}
	step := func(s string, a ...any) { fmt.Printf("ok   "+s+"\n", a...) }
	author, err := invite(ctx, admin, base, ca, "Jonas Example", "jonas@example.test", "policy_author")
	if err != nil {
		return err
	}
	approver, err := invite(ctx, admin, base, ca, "Priya Example", "priya@example.test", "approver")
	if err != nil {
		return err
	}
	step("a policy author and an independent approver accepted their invitations and enrolled a second factor")

	var dst struct{ ID string }
	if err := admin.do(ctx, "POST", "/api/v1/destinations", map[string]any{"name": "rehearsal-receiver", "kind": "model", "trust": "approved_external", "locality": "external",
		"provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{map[string]any{"host": u.Hostname(), "port": port}}, "notes": ""}, &dst); err != nil {
		return err
	}
	if err := admin.do(ctx, "POST", "/api/v1/gateway-routes", map[string]any{"name": routeName, "kind": "model", "protocol": "openai", "upstream": receiver,
		"destination_id": dst.ID, "credential": "", "settings": map[string]any{}, "enabled": true}, nil); err != nil {
		return err
	}
	var me struct {
		User struct{ ID string } `json:"user"`
	}
	if err := admin.do(ctx, "GET", "/api/v1/session", nil, &me); err != nil {
		return err
	}
	var app struct{ ID, Token string }
	if err := admin.do(ctx, "POST", "/api/v1/agents", map[string]any{"name": "Rehearsal uploader", "kind": "application", "purpose": "order_support", "description": "",
		"routes": []string{routeName}, "owner_id": me.User.ID}, &app); err != nil {
		return err
	}
	step("registered the destination, the model route %s and an application", routeName)

	var tpls struct {
		Items []struct{ Name, Source string } `json:"items"`
	}
	if err := author.do(ctx, "GET", "/api/v1/policy-templates", nil, &tpls); err != nil {
		return err
	}
	source := ""
	for _, t := range tpls.Items {
		if t.Name == template {
			source = t.Source
		}
	}
	if source == "" {
		return fmt.Errorf("the built-in template %s is missing", template)
	}
	var made struct {
		Policy   struct{ ID string }     `json:"policy"`
		Revision struct{ Digest string } `json:"revision"`
	}
	if err := author.do(ctx, "POST", "/api/v1/policies", map[string]any{"name": "A first policy for a gateway", "source": source, "note": "rehearsal"}, &made); err != nil {
		return err
	}
	rev := "/api/v1/policies/" + made.Policy.ID + "/revisions/1/"
	if err := author.do(ctx, "POST", rev+"propose", map[string]any{}, nil); err != nil {
		return err
	}
	if err := approver.do(ctx, "POST", rev+"decision", map[string]any{"approve": true, "digest": made.Revision.Digest, "note": "reviewed"}, nil); err != nil {
		return err
	}
	if err := author.do(ctx, "POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": made.Policy.ID, "revision": 1, "mode": "enforce", "reason": "first policy", "rollback": false}, nil); err != nil {
		return err
	}
	step("the template %s, unchanged, was written by one person, approved by another and deployed to the group default in enforce mode", template)
	st.Agent = app.Token
	return os.WriteFile(statePath, []byte(mustJSON(st)), 0o600)
}

// runCheckGateway proves from outside that the gateway decides: a file with a
// card number is refused with its reason code, and an ordinary one reaches the
// receiver.
func runCheckGateway(base, ca, gw string, copies int) error {
	st, err := readState()
	if err != nil {
		return err
	}
	if st.Agent == "" {
		return errors.New("the state holds no application token; run --first-policy first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	gw = strings.TrimRight(gw, "/")
	// The documented test number of a card scheme, never a real card.
	withCard := "Please refund card 4111 1111 1111 1111 for order 1001."
	send := func(text string) (int, string, error) {
		body := mustJSON(map[string]any{"model": "rehearsal", "messages": []map[string]string{{"role": "user", "content": text}}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gw+"/model/"+routeName+"/v1/chat/completions", strings.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+st.Agent)
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return resp.StatusCode, string(b), err
	}
	// The gateway polls for its bundle; give it a moment to learn the route and the application.
	var status int
	var answer string
	deadline := time.Now().Add(90 * time.Second)
	for {
		status, answer, err = send("When does order 1001 leave the warehouse?")
		if err == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("the ordinary request was not delivered: %d %s", status, firstLine([]byte(answer))), err)
		}
		time.Sleep(3 * time.Second)
	}
	var reply struct {
		Choices []struct {
			Message struct{ Content string } `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(answer), &reply); err != nil || len(reply.Choices) == 0 || !strings.HasPrefix(reply.Choices[0].Message.Content, "received ") {
		return fmt.Errorf("the answer is not the receiver's: %d %s", status, firstLine([]byte(answer)))
	}
	fmt.Printf("ok   an ordinary request was allowed and reached the receiver, which answered %q\n", reply.Choices[0].Message.Content)
	status, answer, err = send(withCard)
	if err != nil {
		return err
	}
	var refusal struct {
		Datactl struct {
			Code    string `json:"code"`
			Outcome string `json:"outcome"`
		} `json:"datactl"`
	}
	_ = json.Unmarshal([]byte(answer), &refusal)
	if status != http.StatusForbidden || refusal.Datactl.Code != "restricted_class" {
		return fmt.Errorf("a request with a card number must be refused with 403 restricted_class, got %d with code %q", status, refusal.Datactl.Code)
	}
	fmt.Printf("ok   a request with a card number was refused: %d, reason code %s, outcome %s\n", status, refusal.Datactl.Code, refusal.Datactl.Outcome)
	if copies == 0 {
		return nil
	}
	admin, err := newClient(base, ca)
	if err != nil {
		return err
	}
	if err := admin.signIn(ctx, st.Email, st.Password, st.Totp); err != nil {
		return err
	}
	deadline = time.Now().Add(120 * time.Second)
	for {
		var groups struct {
			Items []struct {
				ID       string
				Gateways []struct {
					Name   string
					Copies []struct {
						ID      string `json:"id"`
						Current bool   `json:"current"`
						Gone    bool   `json:"gone"`
					} `json:"copies"`
				} `json:"gateways"`
			} `json:"items"`
		}
		if err := admin.do(ctx, "GET", "/api/v1/gateway-groups", nil, &groups); err != nil {
			return err
		}
		ids := map[string]bool{}
		for _, g := range groups.Items {
			for _, w := range g.Gateways {
				if w.Name != gatewayName {
					continue
				}
				for _, cp := range w.Copies {
					if cp.Current && !cp.Gone {
						ids[cp.ID] = true
					}
				}
			}
		}
		if len(ids) == copies {
			fmt.Printf("ok   the gateway groups view shows %d copies, each with an identity of its own\n", len(ids))
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the gateway groups view shows %d current copies, want %d", len(ids), copies)
		}
		time.Sleep(5 * time.Second)
	}
}
