package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/policy"
)

func firstPolicy(t *testing.T) func(*bundle.Bundle) {
	t.Helper()
	for _, tpl := range policy.Templates() {
		if tpl.Name == "first-gateway" {
			return func(b *bundle.Bundle) {
				b.Policy, b.PolicySet = json.RawMessage(tpl.Source), "first-gateway"
			}
		}
	}
	t.Fatal("the template for a first gateway is gone")
	return nil
}

// TestTheFirstPolicyLeavesTheWebUsable: a proxy sends every page through the
// gateway. People go on browsing, and what may not leave does not.
func TestTheFirstPolicyLeavesTheWebUsable(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	r.publish(firstPolicy(t))
	const site = "weather.example" // registered nowhere
	partner := partnerHost(r.api)  // approved
	get := func(target string) icapAnswer {
		c := r.dial()
		hdr := "GET " + target + " HTTP/1.1\r\nHost: " + site + "\r\n\r\n"
		fmt.Fprintf(c.conn, "REQMOD icap://g/web-upload ICAP/1.0\r\nHost: g\r\nAllow: 204\r\nX-Authenticated-User: alice\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\n%s", len(hdr), hdr)
		return c.read()
	}
	send := func(host, media, body string) icapAnswer {
		return r.dial().reqmod(host, media, "", []byte(body), icapOpts{allow204: true})
	}
	const form = "application/x-www-form-urlencoded"
	passes := func(what string, a icapAnswer) {
		t.Helper()
		if a.code != 204 {
			t.Errorf("%s did not pass: %d %.300s", what, a.code, a.body)
		}
	}
	stops := func(what string, a icapAnswer, code string) {
		t.Helper()
		if !a.blocked() || !strings.Contains(a.http+string(a.body), code) {
			t.Errorf("%s: %d, want %s in %.600s", what, a.code, code, a.http+string(a.body))
		}
	}
	passes("a page", get("http://"+site+"/oslo?days=5"))
	passes("a search form", send(site, form, "q=tents+for+three+seasons&lang=en"))
	passes("a page that comes back", r.dial().reqmod(site, "text/html", "", []byte("<p>Rain until noon.</p>"), icapOpts{method: "RESPMOD", allow204: true}))
	passes("a file for the approved partner", send(partner, "text/csv", "week,parcels\n9,120\n10,131\n"))
	stops("a card number in a form", send(site, form, "note=card+number+"+strings.ReplaceAll(card(), " ", "+")), "restricted_class")
	stops("a card number in an address", get("http://"+site+"/p?card_number="+strings.ReplaceAll(card(), " ", "+")), "restricted_class")
	stops("a token in a form", send(site, form, "token=ghp_"+strings.Repeat("aB3dE5gH7", 4)), "restricted_class")
	stops("a file for a site that nobody approved", send(site, "text/csv", "week,parcels\n9,120\n10,131\n"), "destination_unapproved")
	stops("customers for the approved partner", send(partner, "text/csv", "name,card_number\nNora Lindqvist,"+card()+"\n"), "restricted_class")
}

// TestTheFirstPolicyLeavesMailUsable: mail goes to customers whom nobody
// registered. Their card numbers and locked attachments do not.
func TestTheFirstPolicyLeavesMailUsable(t *testing.T) {
	r := newRelay(t, MailOptions{})
	r.publish(firstPolicy(t))
	c := r.dial()
	const customer = "liv@customer.example"
	if code, a := c.send("nora@corp.example", []string{customer}, msg("Your order", "Dear Liv,\r\n\r\nyour tent leaves the warehouse on Tuesday.\r\n\r\nKind regards\r\nNora")); code != 250 {
		t.Fatalf("an ordinary letter to a customer: %d %s", code, a)
	}
	r.waitMails(1)
	for what, x := range map[string][2]string{
		"a card number":          {msg("Your order", "We charged card_number: "+card()+" today."), "restricted_class"},
		"a token":                {msg("Access", "Use this: ghp_"+strings.Repeat("aB3dE5gH7", 4)), "restricted_class"},
		"a file nobody can read": {msg("Report", "--XX\r\nContent-Type: application/octet-stream; name=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\r\n--XX--\r\n", "MIME-Version: 1.0\r\n", "Content-Type: multipart/mixed; boundary=XX\r\n"), "content_uninspectable"},
	} {
		if code, a := c.send("nora@corp.example", []string{customer}, x[0]); code != 550 || !strings.Contains(a, x[1]) {
			t.Errorf("%s: %d %s, want %s", what, code, a, x[1])
		}
	}
	r.settle()
	if n := len(r.sink.got()); n != 1 {
		t.Errorf("%d messages arrived, want the one letter", n)
	}
}
