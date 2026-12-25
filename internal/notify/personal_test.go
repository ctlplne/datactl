package notify_test

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/notify"
)

// TestPersonalWebhook reaches a person through a gateway, as text message
// services and pagers work. The gateway gets the address, and only after the
// person has proved that it is theirs.
func TestPersonalWebhook(t *testing.T) {
	w := newWorld(t)
	rcv := newRecv(t, nil)
	ch, _ := w.createChannel(notify.ChannelInput{Kind: "webhook", Name: "Pager", Scope: "personal", Settings: notify.Settings{URL: rcv.URL + "/page", AllowCleartext: true, AllowPrivate: true}})
	mira := w.userID("mira@halden.example")
	tell := func(key string) notify.Delivery {
		t.Helper()
		id := w.enqueue(notify.Message{Recipient: mira, Channel: chanUUID(t, ch.ID), Key: key, Subject: "Wake up", Text: "Something is wrong.", Severity: "critical"})
		w.work()
		return w.delivery(id)
	}
	if d := tell("before"); d.State != notify.Failed || d.ErrorCode != "no_verified_contact" {
		t.Fatalf("without an address: %+v", d)
	}
	for _, bad := range []string{"x", "a\r\nb", ""} {
		if st, _ := w.admin.Do("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ch.ID, "address": bad}, nil); st != 400 && st != 422 {
			t.Errorf("the address %q got %d", bad, st)
		}
	}
	var c notify.Contact
	w.admin.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ch.ID, "address": " +49 171 555 0100 "}, &c)
	w.work()
	last := func() notify.WebhookPayload {
		t.Helper()
		hits := rcv.got()
		if len(hits) == 0 {
			t.Fatal("the gateway got nothing")
		}
		var p notify.WebhookPayload
		if err := json.Unmarshal(hits[len(hits)-1].Body, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := last()
	if !slices.Equal(p.To, []string{"+49 171 555 0100"}) {
		t.Fatalf("the code went to %v", p.To)
	}
	if d := tell("unproved"); d.State != notify.Failed {
		t.Errorf("an address nobody confirmed got a message: %+v", d)
	}
	code := regexp.MustCompile(`[0-9]{6}`).FindString(p.Text)
	w.admin.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code}, nil)
	if d := tell("after"); d.State != notify.Accepted || !d.ToPerson() {
		t.Errorf("after the proof: %+v", d)
	}
	if p = last(); p.Subject != "Wake up" || !slices.Equal(p.To, []string{"+49 171 555 0100"}) {
		t.Errorf("the message: %+v", p)
	}
}
