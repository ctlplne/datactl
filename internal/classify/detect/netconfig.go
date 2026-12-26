package detect

import (
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// A device configuration is a list of statements, so it is judged by the share
// of its lines that begin with a statement of a known configuration language
// and by how many different statements it uses, not by the presence of a word.
// The languages covered are Cisco IOS and NX-OS, Arista EOS, HPE and Aruba
// switches, Juniper (set and brace style), FortiOS, Palo Alto (set style),
// MikroTik RouterOS, OpenBSD pf, iptables and nftables.

type netInfo struct {
	lines    int            // lines that count: not blank, comment or block end
	strong   int            // lines that begin with a distinctive statement
	weak     int            // lines that begin with a statement used in many places
	prose    int            // lines that read like sentences
	distinct map[string]int // distinct strong statement keys
	addrs    int            // dotted quads
	secrets  int            // lines that carry credentials or community strings
}

// first tokens that are statements of a configuration language on their own.
var netFirst = toSet(
	"hostname", "access-list", "snmp-server", "tacacs-server", "radius-server", "spanning-tree", "switchport", "channel-group",
	"crypto", "aaa", "vtp", "lldp", "cdp", "errdisable", "storm-control", "mls", "route-map", "prefix-list", "class-map", "policy-map",
	"passive-interface", "redistribute", "default-information", "dot1x", "mab", "timesync", "sntp", "loop-protect", "vsx", "mlag",
	"iptables", "ip6tables", "iptables-restore", "ebtables", "antispoof", "scrub", "binat",
)

// first tokens that need a second token from the list to count.
var netPair = map[string]map[string]bool{
	"ip":        toSet("address", "route", "routing", "default-gateway", "domain-name", "domain-lookup", "name-server", "access-list", "access-group", "dhcp", "helper-address", "ssh", "http", "nat", "prefix-list", "vrf", "forward-protocol", "classless", "cef", "multicast-routing", "igmp", "verify", "arp", "proxy-arp", "ospf", "bgp-community", "as-path", "community-list", "tftp", "domain", "flow-export", "sla", "directed-broadcast", "redirects", "unreachables", "source-route", "default-network", "local", "policy", "pim", "rip"),
	"ipv6":      toSet("address", "route", "unicast-routing", "access-list", "enable", "nd", "dhcp", "prefix-list", "traffic-filter", "ospf"),
	"interface": toSet(), // any second token counts, see below
	"router":    toSet("ospf", "bgp", "eigrp", "rip", "isis", "ospfv3", "static"),
	"line":      toSet("vty", "con", "console", "aux", "tty"),
	"service":   toSet("password-encryption", "timestamps", "tcp-keepalives-in", "tcp-keepalives-out", "call-home", "sequence-numbers", "pad", "internal"),
	"no":        toSet("ip", "shutdown", "service", "logging", "cdp", "lldp", "spanning-tree", "vtp", "switchport", "ipv6", "mop", "aaa", "banner", "snmp-server", "ntp", "cdp", "routing", "ip-routing", "auto-summary", "synchronization", "login", "exec-timeout"),
	"vlan":      toSet(),
	"set":       toSet("system", "interfaces", "protocols", "security", "routing-options", "policy-options", "firewall", "vlans", "groups", "snmp", "applications", "routing-instances", "class-of-service", "chassis", "forwarding-options", "services", "access", "poe", "ethernet-switching-options", "switch-options", "deviceconfig", "network", "zone", "rulebase", "address", "address-group", "service", "service-group", "vsys", "shared", "mgt-config", "profiles", "import", "tag", "application", "schedule", "external-list", "log-settings", "device-group", "template", "skip", "block-policy", "loginterface", "optimization", "limit", "timeout", "state-policy", "fingerprints", "debug"),
	"delete":    toSet("system", "interfaces", "protocols", "security", "routing-options", "policy-options", "firewall", "vlans"),
	"config":    toSet("system", "router", "firewall", "vpn", "log", "user", "webfilter", "antivirus", "ips", "wireless-controller", "switch-controller", "application", "dnsfilter", "voip", "report", "certificate", "authentication", "endpoint-control", "ftp-proxy", "icap", "waf", "wanopt", "web-proxy", "spamfilter", "emailfilter", "vdom", "global", "sys"),
	"feature":   toSet("bgp", "ospf", "interface-vlan", "lacp", "vpc", "hsrp", "vrrp", "tacacs+", "ssh", "telnet", "nxapi", "bfd", "eigrp", "isis", "pim", "dhcp", "lldp", "udld", "netconf", "restconf"),
	"block":     toSet("in", "out", "all", "drop", "return", "quick", "log"),
	"pass":      toSet("in", "out", "all", "quick", "log"),
	"match":     toSet("in", "out"),
	"nat":       toSet("on", "pass"),
	"rdr":       toSet("on", "pass"),
	"anchor":    toSet(),
	"table":     toSet("inet", "ip", "ip6", "arp", "bridge", "netdev"),
	"chain":     toSet(),
	"type":      toSet("filter", "nat", "route"),
	"policy":    toSet("accept", "drop"),
	"flush":     toSet("ruleset"),
	"ct":        toSet("state"),
	"tcp":       toSet("dport", "sport"),
	"udp":       toSet("dport", "sport"),
	"password":  toSet("manager", "operator"),
	"ntp":       toSet("server", "peer", "authenticate", "master", "source", "authentication-key", "trusted-key", "update-calendar"),
	"logging":   toSet("host", "buffered", "console", "trap", "source-interface", "facility", "server", "monitor", "on", "synchronous", "origin-id"),
	"banner":    toSet("motd", "login", "exec"),
	"clock":     toSet("timezone", "summer-time", "set"),
	"enable":    toSet("secret", "password", "algorithm-type"),
	"vpc":       toSet("domain", "peer-link", "peer-keepalive"),
}

// Juniper brace style statements end in a semicolon or an opening brace.
var netBrace = toSet("host-name", "system", "interfaces", "protocols", "routing-options", "policy-options", "security", "firewall", "vlans", "unit", "family", "root-authentication", "encrypted-password", "name-server", "static", "route", "next-hop", "ospf", "area", "bgp", "peer-as", "neighbor", "term", "from", "then", "security-zone", "host-inbound-traffic", "system-services", "routing-instances", "forwarding-options", "chassis", "snmp", "community", "ntp", "syslog", "login", "services", "ethernet-switching", "port-mode", "vlan", "members", "inet", "inet6", "address", "description", "version", "groups", "apply-groups", "authentication-order", "radius-server", "tacacs-server", "domain-name")

// FortiOS keys that follow "set" inside a config block.
var netFortiSet = toSet("ip", "allowaccess", "vdom", "alias", "status", "role", "type", "srcintf", "dstintf", "srcaddr", "dstaddr", "action", "schedule", "service", "nat", "gateway", "device", "dst", "ssid", "hostname", "timezone", "admintimeout", "password", "interface", "mode", "distance", "priority", "vlanid", "speed", "description", "comment", "logtraffic", "groups", "name", "subnet", "member", "start-ip", "end-ip", "psksecret", "proposal", "remote-gw", "dhgrp", "keylife", "ike-version", "utm-status", "ssl-ssh-profile", "inspection-mode", "protocol", "tcp-portrange", "udp-portrange", "fqdn", "macaddr", "sdwan", "dns-server1", "dns-server2", "trusthost1", "accprofile", "src", "mask")

// MikroTik keys that follow "add" or "set" as key=value.
var netMikrotikKey = toSet("address", "interface", "chain", "action", "name", "comment", "disabled", "gateway", "dst-address", "src-address", "protocol", "dst-port", "in-interface", "out-interface", "list", "ssid", "mac-address", "bridge", "network", "pool", "local-address", "remote-address", "password", "group", "address-pool", "dns-server", "ranges", "connection-state", "src-address-list", "dst-address-list", "to-addresses", "out-interface-list", "in-interface-list", "disabled", "mtu", "vlan-id")

var netMikrotikPath = toSet("ip", "interface", "system", "routing", "user", "snmp", "tool", "queue", "ppp", "certificate", "ipv6", "port", "caps-man", "radius", "mpls", "log", "file", "special-login")

// netStatements classifies the lines of the text once.
func (c *ctx) netStatements() *netInfo {
	if c.net != nil {
		return c.net
	}
	ni := &netInfo{}
	c.net = ni
	t := c.text
	if len(c.s.Lines) < 3 || len(t) < 30 {
		return ni
	}
	low := c.s.Lower
	forti, mikrotik := false, false
	lines := c.s.Lines
	if len(lines) > 600 {
		lines = lines[:600] // statements stand from the first lines on; the share is judged on these
	}
	for i, start := range lines {
		end := len(t)
		if i+1 < len(c.s.Lines) {
			end = c.s.Lines[i+1] - 1
		}
		a, b := trimSpan(t, start, end)
		if a >= b {
			continue
		}
		raw := t[a:b]
		ll := low[a:b]
		switch ll[0] {
		case '!', '#', '/':
			if len(ll) == 1 || ll[0] == '!' || ll[0] == '#' && !strings.HasPrefix(ll, "#!") || strings.HasPrefix(ll, "//") || strings.HasPrefix(ll, "/*") {
				continue // comment or separator
			}
		case '}', '*':
			if len(ll) == 1 {
				continue
			}
		}
		switch ll {
		case "end", "exit", "next", "exit-address-family", "commit", "quit", "!end", "wr", "write memory", "return", "top", "up":
			if ll == "commit" && len(raw) == 6 {
				ni.addKey("commit", 1)
				ni.lines++
			}
			continue
		}
		ni.lines++
		key, w := netStatement(raw, ll, &forti, &mikrotik)
		switch w {
		case 1:
			ni.addKey(key, 1)
		case 2:
			ni.weak++
		default:
			if len(raw) >= 50 && looksSentence(raw) && strings.Count(raw, " ") >= 7 {
				ni.prose++
			}
		}
		if w > 0 && (strings.Contains(ll, "secret") || strings.Contains(ll, "community") || strings.Contains(ll, "password") || strings.Contains(ll, "psksecret") || strings.Contains(ll, "encrypted-password") || strings.Contains(ll, "key-string")) {
			ni.secrets++
		}
	}
	gs := c.s.Groups
	for i := 0; i+3 < len(gs); i++ {
		if gs[i].N <= 3 && gs[i+1].Sep == '.' && gs[i+2].Sep == '.' && gs[i+3].Sep == '.' && gs[i+1].N <= 3 && gs[i+2].N <= 3 && gs[i+3].N <= 3 {
			ni.addrs++
			i += 3
		}
	}
	return ni
}

func (ni *netInfo) addKey(key string, n int) {
	if ni.distinct == nil {
		ni.distinct = make(map[string]int, 8)
	}
	ni.distinct[key] += n
	ni.strong += n
}

// netStatement returns the statement key of a line and its strength: 1 for a
// distinctive statement, 2 for one that other languages use as well, 0 for
// anything else. low is the folded line, raw the original.
func netStatement(raw, low string, forti, mikrotik *bool) (string, int) {
	t1, rest := cutWord(low)
	t2, _ := cutWord(rest)
	if c := raw[0]; c >= 'A' && c <= 'Z' && t1 != "building" && t1 != "current" {
		return "", 0 // configuration statements are written in lower case; prose starts with a capital
	}
	switch {
	case t1 == "building" && strings.HasPrefix(rest, "configuration"), t1 == "current" && strings.HasPrefix(rest, "configuration"):
		return "banner-config", 1
	case t1 == "version" && rest != "" && rest[0] >= '0' && rest[0] <= '9':
		return "", 2
	case strings.HasPrefix(raw, "/"):
		p, after := cutWord(low[1:])
		if netMikrotikPath[p] {
			*mikrotik = true
			sub, _ := cutWord(after)
			if strings.Contains(sub, "=") {
				sub = ""
			}
			return "/" + p + " " + sub, 1
		}
	case strings.HasPrefix(raw, "-A ") || strings.HasPrefix(raw, "-P ") || strings.HasPrefix(raw, "-I ") || strings.HasPrefix(raw, "-N ") || strings.HasPrefix(raw, "-D "):
		if t2 != "" && (strings.Contains(low, " -j ") || strings.Contains(low, " -p ") || len(rest) < 20) {
			return "-" + string(raw[1]), 1
		}
	case strings.HasPrefix(raw, ":") && (strings.HasPrefix(low, ":input") || strings.HasPrefix(low, ":forward") || strings.HasPrefix(low, ":output") || strings.HasPrefix(low, ":prerouting") || strings.HasPrefix(low, ":postrouting")):
		return ":chain", 1
	case raw == "*filter" || raw == "*nat" || raw == "*mangle" || raw == "*raw":
		return "*table", 1
	}
	if t1 == "interface" && t2 != "" {
		return "interface", 1
	}
	if t1 == "vlan" && t2 != "" && t2[0] >= '0' && t2[0] <= '9' {
		return "vlan", 1
	}
	if t1 == "config" && netPair["config"][t2] {
		*forti = true
		return "config", 1
	}
	if t1 == "edit" && rest != "" && (*forti || strings.HasPrefix(rest, "\"")) {
		return "", 2
	}
	if t1 == "set" && *forti && netFortiSet[t2] {
		return "set " + t2, 1
	}
	if (t1 == "add" || t1 == "set") && *mikrotik && strings.Contains(rest, "=") {
		for _, tok := range strings.Fields(rest) {
			if k, _, ok := strings.Cut(tok, "="); ok && netMikrotikKey[k] {
				return t1 + "=" + k, 1
			}
		}
	}
	if pair, ok := netPair[t1]; ok && len(pair) > 0 {
		if pair[t2] {
			if t1 == "ip" || t1 == "no" || t1 == "set" || t1 == "config" || t1 == "ipv6" || t1 == "service" || t1 == "feature" || t1 == "delete" {
				return t1 + " " + t2, 1
			}
			return t1, 1
		}
		if t1 == "set" && *forti {
			return "", 2
		}
	}
	switch t1 {
	case "chain", "anchor":
		if strings.HasSuffix(raw, "{") {
			return t1, 1
		}
	case "table":
		if strings.Contains(raw, "<") && strings.Contains(raw, ">") {
			return "pf-table", 1
		}
	case "description", "shutdown", "network", "neighbor", "area", "name", "address-family", "permit", "deny", "remark", "seq", "login", "transport", "exec-timeout", "speed", "duplex", "mtu", "bandwidth", "encapsulation", "keepalive", "standby", "module", "trunk", "untagged", "tagged", "management", "boot", "voice", "auto":
		return "", 2
	}
	if netFirst[t1] && t1 != "interfaces" && t1 != "username" && t1 != "snmp" && t1 != "tacacs" && t1 != "radius" && t1 != "bgp" && t1 != "ospf" && t1 != "isis" && t1 != "eigrp" {
		return t1, 1
	}
	if (t1 == "username" || t1 == "tacacs" || t1 == "radius") && strings.Contains(low, "password") || t1 == "username" && (strings.Contains(low, "privilege") || strings.Contains(low, "secret")) {
		return t1, 1
	}
	if strings.HasSuffix(raw, ";") || strings.HasSuffix(raw, "{") {
		if netBrace[strings.TrimSuffix(t1, ";")] && !strings.ContainsAny(low[:min(len(low), 12)], "=") {
			return "{" + strings.TrimSuffix(t1, ";"), 1
		}
	}
	return "", 0
}

func cutWord(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i:], " \t")
}

func networkConfigDetector() *detector {
	class := "network.device_config"
	return newDetector(class+"/terms", "structure", "Network device configuration", "Router, switch and firewall configuration: most lines begin with a known statement of a configuration language, and several different statements are used.", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		if c.in.Field != "" {
			for _, v := range c.valueSpans(class) {
				e := newEv(-2.0)
				c.fieldEvInfo(e, class, false, v.f)
				c.testFieldEv(e)
				c.report(emit, class, v.a, v.b, e, 0.9)
			}
		}
		if len(c.text) < 40 || len(c.s.Lines) < 3 {
			return
		}
		ni := c.netStatements()
		n := ni.lines
		if n < 3 || ni.strong < 3 {
			return
		}
		share := (float64(ni.strong) + 0.5*float64(ni.weak)) / float64(n)
		v := len(ni.distinct)
		e := newEv(-3.4)
		kinds := 0
		add := func(detail string, w float64) {
			e.pos("structure", detail, w)
			kinds++
		}
		pct := itoa(int(share*100)) + "%"
		switch {
		case share >= 0.9:
			add(pct+" of the lines begin with a known configuration statement", 2.6)
		case share >= 0.7:
			add(pct+" of the lines begin with a known configuration statement", 2.2)
		case share >= 0.5:
			add(pct+" of the lines begin with a known configuration statement", 1.6)
		case share >= 0.35:
			add(pct+" of the lines begin with a known configuration statement", 0.8)
		default:
			return
		}
		switch {
		case v >= 9:
			add(itoa(v)+" different statements", 2.0)
		case v >= 6:
			add(itoa(v)+" different statements", 1.5)
		case v >= 4:
			add(itoa(v)+" different statements", 1.0)
		case v >= 3:
			add(itoa(v)+" different statements", 0.5)
		default:
			e.neg("structure", "only "+itoa(v)+" different statements", 1.0)
		}
		if share >= 0.7 && v >= 3 {
			e.pos("structure", "statements of one configuration language fill the text", 1.2)
		}
		if ni.strong >= 12 {
			e.pos("structure", itoa(ni.strong)+" statement lines", 1.0)
		} else if ni.strong >= 6 {
			e.pos("structure", itoa(ni.strong)+" statement lines", 0.6)
		}
		if ni.addrs >= 2 {
			e.pos("format", "network addresses in the statements", 0.5)
		}
		if ni.secrets > 0 {
			e.pos("context_term", "credentials or community strings in the statements", 0.4)
		}
		if ni.prose*7 > n {
			e.neg("structure", itoa(ni.prose)+" lines read as sentences, which a configuration does not contain", 2.6)
		}
		if k := len(c.hitsOf("g.public")) + len(c.hitsOf("g.public.weak")); k > 0 {
			e.neg("negative_term", "wording of a tutorial or article around the statements", ramp(k, 1.5, 2.5))
		}
		if kinds < 2 {
			return
		}
		e.labelled = true
		c.testFieldEv(e)
		a, b := trimSpan(c.text, 0, len(c.text))
		c.report(emit, class, a, b, e, 0.97)
	})
}
