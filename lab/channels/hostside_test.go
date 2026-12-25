//go:build channels

package channels_test

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// hostSide says where on this machine a listener has to be for a container to
// reach it, and from which addresses the container then arrives.
//
// Docker Desktop forwards host.docker.internal to the loopback interface of the
// machine. On Linux there is no such forwarding: a container reaches the host
// only at the address of its bridge, and arrives with its own address in the
// bridge's subnet. Nothing here ever listens on all interfaces.
type hostSide struct {
	listen  string   // the one address to listen on
	trusted []string // for trusted_proxies and networks
	// run are arguments for docker run that make host.docker.internal name the
	// listening address. Docker Desktop provides the name itself.
	run []string
}

func findHostSide(t *testing.T) hostSide {
	t.Helper()
	if runtime.GOOS != "linux" || strings.Contains(docker(t, "info", "--format", "{{.OperatingSystem}}"), "Docker Desktop") {
		return hostSide{listen: "127.0.0.1", trusted: []string{"127.0.0.1"}}
	}
	out, err := exec.Command("docker", "network", "inspect", "bridge", "--format", "{{json .IPAM.Config}}").Output()
	if err != nil {
		t.Fatalf("the bridge network cannot be inspected: %v", err)
	}
	gateway, subnet, err := bridgeAddress(out)
	if err != nil {
		t.Fatalf("no address for containers to reach this host: %v (%s)", err, out)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatalf("the bridge address %s is not on this host (rootless Docker is not supported): %v", gateway, err)
	}
	_ = ln.Close()
	// The name is bound to the very address that is listened on. Docker's
	// "host-gateway" would usually be the same, but it can add an IPv6
	// address where nothing listens.
	return hostSide{listen: gateway, trusted: []string{"127.0.0.1", subnet}, run: []string{"--add-host", "host.docker.internal:" + gateway}}
}

// bridgeAddress reads the IPv4 gateway and subnet of a network. Some daemons
// leave the gateway out; it is then the first address of the subnet.
func bridgeAddress(ipam []byte) (gateway, subnet string, err error) {
	var configs []struct{ Subnet, Gateway string }
	if err := json.Unmarshal(ipam, &configs); err != nil {
		return "", "", err
	}
	for _, c := range configs {
		p, err := netip.ParsePrefix(c.Subnet)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		g, err := netip.ParseAddr(strings.SplitN(c.Gateway, "/", 2)[0])
		if err != nil {
			g = p.Masked().Addr().Next()
		}
		if g.IsUnspecified() || !p.Contains(g) {
			return "", "", errors.New("the gateway is not in its subnet")
		}
		return g.String(), p.Masked().String(), nil
	}
	return "", "", errors.New("the bridge network has no IPv4 subnet")
}

// listenForContainers opens a port that containers reach as
// host.docker.internal.
func (h hostSide) listenForContainers(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(h.listen, "0"))
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func TestBridgeAddress(t *testing.T) {
	for in, want := range map[string]string{
		`[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]`:                                            "172.17.0.1 172.17.0.0/16",
		`[{"Subnet":"172.18.0.0/16"}]`:                                                                   "172.18.0.1 172.18.0.0/16",
		`[{"Subnet":"fd00::/64","Gateway":"fd00::1"},{"Subnet":"10.200.0.0/24","Gateway":"10.200.0.1"}]`: "10.200.0.1 10.200.0.0/24",
	} {
		g, s, err := bridgeAddress([]byte(in))
		if err != nil || g+" "+s != want {
			t.Errorf("%s: %q %q %v", in, g, s, err)
		}
	}
	for _, in := range []string{`[]`, `[{"Subnet":"172.17.0.0/16","Gateway":"0.0.0.0"}]`, `[{"Subnet":"fd00::/64"}]`, `nonsense`} {
		if g, _, err := bridgeAddress([]byte(in)); err == nil {
			t.Errorf("%s gave %q", in, g)
		}
	}
}
