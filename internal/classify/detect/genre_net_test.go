package detect

import "testing"

func TestNetworkConfigStatements(t *testing.T) {
	pos := []genreCase{
		{"ios", "hostname edge-rtr1\nenable secret 9 placeholder\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n no shutdown\nip route 0.0.0.0 0.0.0.0 192.0.2.254\nsnmp-server community public RO\nntp server 192.0.2.10"},
		{"ios", "!\nversion 15.2\nservice password-encryption\n!\nhostname access-sw3\n!\nvlan 10\n name users\nvlan 20\n name voice\n!\ninterface FastEthernet0/1\n switchport mode access\n switchport access vlan 10\n spanning-tree portfast\n!\nline vty 0 4\n login local\n transport input ssh\n!\nend"},
		{"ios", "router ospf 1\n network 10.1.0.0 0.0.255.255 area 0\n passive-interface default\n no passive-interface Gi0/1\naccess-list 101 permit tcp any any eq 22\naccess-list 101 deny ip any any log\nip access-group 101 in\nlogging host 10.1.1.9"},
		{"nxos", "feature bgp\nfeature interface-vlan\nvlan 100\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65002\ninterface Ethernet1/1\n no switchport\n ip address 10.0.0.1/30\nvpc domain 10\n peer-keepalive destination 10.0.1.2"},
		{"arista", "hostname leaf1\nmanagement api http-commands\n no shutdown\nvlan 100\ninterface Ethernet1\n switchport mode trunk\nip routing\nrouter bgp 65101\n neighbor 10.0.0.1 remote-as 65100\nmlag configuration\n domain-id leafpair"},
		{"juniper-set", "set system host-name core1\nset system root-authentication encrypted-password \"placeholder\"\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\nset protocols ospf area 0.0.0.0 interface ge-0/0/0.0\nset routing-options static route 0.0.0.0/0 next-hop 192.0.2.254\nset security zones security-zone trust interfaces ge-0/0/0.0"},
		{"juniper-brace", "system {\n    host-name core1;\n    name-server {\n        192.0.2.53;\n    }\n}\ninterfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 192.0.2.1/24;\n            }\n        }\n    }\n}\nprotocols {\n    ospf {\n        area 0.0.0.0 {\n            interface ge-0/0/0.0;\n        }\n    }\n}"},
		{"forti", "config system interface\n    edit \"port1\"\n        set vdom \"root\"\n        set ip 192.0.2.1 255.255.255.0\n        set allowaccess ping https ssh\n        set alias \"wan\"\n    next\nend\nconfig router static\n    edit 1\n        set gateway 192.0.2.254\n        set device \"port1\"\n    next\nend\nconfig firewall policy\n    edit 1\n        set srcintf \"port2\"\n        set dstintf \"port1\"\n        set action accept\n        set schedule \"always\"\n        set service \"ALL\"\n    next\nend"},
		{"paloalto", "set deviceconfig system hostname fw1\nset deviceconfig system ip-address 192.0.2.5 netmask 255.255.255.0\nset network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24\nset zone trust network layer3 ethernet1/2\nset address web1 ip-netmask 192.0.2.80/32\nset rulebase security rules allow-web from trust to untrust application web-browsing action allow"},
		{"mikrotik", "/system identity set name=gw1\n/ip address add address=192.0.2.1/24 interface=ether1\n/ip route add dst-address=0.0.0.0/0 gateway=192.0.2.254\n/ip firewall filter add chain=input action=accept protocol=tcp dst-port=22\n/ip firewall filter add chain=input action=drop\n/ip dns set servers=192.0.2.53"},
		{"hpe", "hostname \"sw-core\"\nmodule 1 type j9534a\nvlan 1\n name \"DEFAULT_VLAN\"\n untagged 1-24\nvlan 20\n name \"servers\"\n tagged 25-26\nip default-gateway 192.0.2.254\nsnmp-server community \"public\" operator\nspanning-tree\nloop-protect 1-24"},
		{"pf", "set skip on lo0\nblock in all\npass out quick on em0 proto tcp to any port { 80 443 }\npass in on em0 proto tcp from any to (em0) port 22\nantispoof for em0\nscrub in all\nnat on em0 from 10.0.0.0/24 to any -> (em0)"},
		{"iptables", "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT"},
		{"nft", "flush ruleset\ntable inet filter {\n    chain input {\n        type filter hook input priority 0; policy drop;\n        ct state established,related accept\n        tcp dport 22 accept\n    }\n}"},
		{"short-ios", "hostname lab-sw\ninterface Vlan1\n ip address 10.9.0.2 255.255.255.0\nip default-gateway 10.9.0.1\nsnmp-server community private RW\nline vty 0 4"},
		{"ios-banner", "Building configuration...\n\nCurrent configuration : 1432 bytes\n!\nhostname r2\n!\nip domain-name corp.example\ncrypto key generate rsa\nusername admin privilege 15 secret 5 placeholder\ninterface Loopback0\n ip address 10.255.0.2 255.255.255.255\nrouter eigrp 10\n network 10.0.0.0"},
	}
	neg := []genreCase{
		{"tutorial", "In this tutorial you will learn how to configure a Cisco router. First, set the hostname. For example, you can type hostname edge-rtr1 in global configuration mode. Then assign an address to an interface, for example ip address 192.0.2.1 255.255.255.0. Finally save the configuration so that it survives a reload."},
		{"blog", "Posted by Sam. Read more about why networks fail. Here is a tip: ip route is the command for static routes, and snmp-server community sets the string. Subscribe to our newsletter to learn more."},
		{"prose", "The network team met on Tuesday to discuss the router upgrade. The new switches arrive next week, and the interface cards will follow in March. Everyone agreed that the hostname scheme needs documentation before the migration starts."},
		{"keyvalue", "host=localhost\nport=8080\nmode=debug\ntimeout=30\nretries=3\nlog_level=info\n"},
		{"ini", "[server]\nlisten = 0.0.0.0\nport = 8443\n[database]\nhost = db.internal\nuser = app\npool = 10\n"},
		{"yaml", "services:\n  web:\n    image: nginx:1.25\n    ports:\n      - \"8080:80\"\n  cache:\n    image: redis:7\n    restart: always\n"},
		{"nginx", "server {\n    listen 80;\n    server_name example.org;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n    }\n    error_page 500 /50x.html;\n}"},
		{"hosts", "127.0.0.1 localhost\n192.0.2.10 build01 build01.example.org\n192.0.2.11 build02 build02.example.org\n::1 localhost ip6-localhost\n"},
		{"shell", "#!/bin/sh\nset -e\ncd /srv/app\ngit pull\nmake build\nsystemctl restart app\necho done\n"},
		{"csv", "id,name,city\n1,Anna,Berlin\n2,Ben,Paris\n3,Cleo,Madrid\n4,Dev,Pune\n"},
		{"sql", "SELECT id, name\nFROM users\nWHERE created_at > '2024-01-01'\nORDER BY id;\nUPDATE users SET active = 1 WHERE id = 7;"},
		{"markdown", "# Router setup notes\n\nWe bought a new router. It has four ports and a small display.\n\nThe manual says to plug in the cable and wait.\n\nCall support if the light stays red.\n"},
		{"changelog", "## 2.4.1\n- fix crash on startup\n- update dependency\n- improve log output\n- add retry for uploads\n"},
		{"lyrics", "Walking down the road tonight\nThe stars are shining bright\nI can see the city lights\nAnd everything feels right\n"},
		{"email", "Hi all,\n\nthe switch in the lab is flaky again. Can someone check the cable and the port before Friday?\n\nThanks,\nSam\n"},
		{"table", "Device,Model,Location\nrouter,RX100,Rack 4\nswitch,SX24,Rack 4\nfirewall,FW9,Rack 5\nap,AP7,Floor 2\n"},
	}
	for i, c := range pos {
		ms := findGenre(inputOf(c.text))
		m, ok := best(ms, "network.device_config")
		if !ok || m.Confidence < DefaultThreshold {
			t.Errorf("config positive %d (%s) not found: %.2f", i, c.lang, m.Confidence)
		}
	}
	for i, c := range neg {
		for _, m := range findAll(inputOf(c.text)) {
			if m.Class == "network.device_config" && m.Confidence >= DefaultThreshold {
				t.Errorf("config negative %d (%s) reported at %.2f %v", i, c.lang, m.Confidence, m.Signals)
			}
		}
	}
	if len(pos) < 15 || len(neg) < 15 {
		t.Fatal("too few cases")
	}
}

// The addresses of a configuration belong to the configuration; they are not
// findings of their own.
func TestNetworkConfigAddressesStayWithConfig(t *testing.T) {
	cfg := "hostname edge-rtr1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\nip route 0.0.0.0 0.0.0.0 10.20.30.254\nsnmp-server community public RO\nntp server 10.20.30.10"
	for _, m := range findAll(inputOf(cfg)) {
		if m.Class == "network.private_ip" && m.Confidence >= DefaultThreshold {
			t.Errorf("address inside a device configuration reported separately at %.2f", m.Confidence)
		}
	}
	if _, ok := best(findAll(inputOf(cfg)), "network.device_config"); !ok {
		t.Error("the configuration itself is not reported")
	}
	if ms := findAll(inputOf("The printer is at 10.20.30.77 and the scanner at 10.20.30.78, please use those.")); func() bool { _, ok := best(ms, "network.private_ip"); return !ok }() {
		t.Error("addresses in ordinary text are still reported")
	}
}
