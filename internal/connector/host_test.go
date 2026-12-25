package connector_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestSettingsThatUseTheHost(t *testing.T) {
	d := connector.Descriptor{Settings: []connector.Setting{
		{Key: "address", Title: "Address"},
		{Key: "ca", Title: "Authority", Host: connector.HostFile},
		{Key: "key", Title: "Key", Host: connector.HostCredential},
		{Key: "roots", Title: "Folders", Host: connector.HostFolders},
		{Key: "mode", Title: "Mode", Options: []string{"password", "machine"}, HostOptions: []string{"machine"}, Default: "password"},
	}}
	got := d.HostUses(map[string]string{"address": "/etc/passwd", "ca": " /s/ca.pem ", "key": "", "roots": "/srv/a\n\n /srv/b \n", "mode": "machine"})
	want := []connector.HostUse{
		{Key: "ca", Title: "Authority", Kind: connector.HostFile, Value: "/s/ca.pem"},
		{Key: "roots", Title: "Folders", Kind: connector.HostFolders, Value: "/srv/a"},
		{Key: "roots", Title: "Folders", Kind: connector.HostFolders, Value: "/srv/b"},
		{Key: "mode", Title: "Mode", Kind: connector.HostIdentity, Value: "machine"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := d.HostUses(map[string]string{"address": "x"}); len(got) != 0 {
		t.Errorf("an ordinary source uses %+v", got)
	}
	// A default that lends the identity of the host counts as well.
	d.Settings[4].Default = "machine"
	if got := d.HostUses(nil); len(got) != 1 || got[0].Kind != connector.HostIdentity {
		t.Errorf("a default: %+v", got)
	}
}

func TestAConfigurationWithoutAReaderReadsNothing(t *testing.T) {
	if b, err := (connector.Config{}).File(context.Background(), "/etc/hosts"); err == nil || len(b) != 0 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	// What is wrong with a file is said without quoting it.
	c := connector.Config{ReadFile: func(context.Context, string) ([]byte, error) { return []byte("hunter-two"), nil }}
	if _, err := c.Authorities(context.Background(), "/x"); err == nil || strings.Contains(err.Error(), "hunter") {
		t.Errorf("an authority that is none: %v", err)
	}
	if _, err := c.ClientCertificate(context.Background(), "/x", "/y"); err == nil || strings.Contains(err.Error(), "hunter") {
		t.Errorf("a certificate that is none: %v", err)
	}
}
