package awsaccount

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func TestTheWaitIsWhatAWSAsksFor(t *testing.T) {
	answer := func(after string) error {
		h := http.Header{}
		if after != "" {
			h.Set("Retry-After", after)
		}
		return &smithyhttp.ResponseError{Response: &smithyhttp.Response{Response: &http.Response{Header: h}}, Err: errors.New("throttled")}
	}
	for after, want := range map[string]time.Duration{"7": 7 * time.Second, "0": 0, "3600": retryMax} {
		if got, err := (backoff{}).BackoffDelay(1, answer(after)); err != nil || got != want {
			t.Errorf("Retry-After %s: wait %s, want %s", after, got, want)
		}
	}
	// Without it the wait grows with the attempts and stays bounded.
	first, _ := (backoff{}).BackoffDelay(1, answer(""))
	late, _ := (backoff{}).BackoffDelay(40, answer("soon"))
	if first <= 0 || first > 2*retryBase || late < retryMax/2 || late > retryMax {
		t.Errorf("waits %s and %s", first, late)
	}
}

func TestOnlyARuleForTheStoresPortAndTheWholeInternetMakesItPublic(t *testing.T) {
	groups := &groupSet{open: map[string][]portRange{"web": {{from: 443, to: 443}}, "all": {{all: true}}, "closed": {}}}
	groups.once.Do(func() {})
	l := &lister{s: &session{groups: map[string]*groupSet{acct + "/" + eu: groups}}, a: &account{id: acct}, region: eu}
	yes, no := true, false
	for name, c := range map[string]struct {
		ids     []string
		address *bool
		want    cloudstore.Answer
	}{
		"another port only":           {[]string{"web"}, &yes, cloudstore.No},
		"every port":                  {[]string{"web", "all"}, &yes, cloudstore.Yes},
		"open but no public address":  {[]string{"all"}, &no, cloudstore.No},
		"a group that was not listed": {[]string{"other"}, &yes, cloudstore.Unknown},
		"no group at all":             {nil, &yes, cloudstore.Unknown},
		"open, address not said":      {[]string{"all"}, nil, cloudstore.Unknown},
		"closed, address not said":    {[]string{"closed"}, nil, cloudstore.No},
	} {
		st := cloudstore.Store{}
		l.network(context.Background(), &st, c.ids, 3306, c.address)
		if st.Public != c.want {
			t.Errorf("%s: %s, want %s", name, st.Public, c.want)
		}
	}
	for cidr, want := range map[string]bool{"0.0.0.0/0": true, "::/0": true, "128.0.0.0/1": true, "203.0.113.0/24": false, "10.0.0.0/8": false, "fc00::/7": false, "broken": false} {
		if wideOpen(cidr) != want {
			t.Errorf("%s: %v", cidr, !want)
		}
	}
}
