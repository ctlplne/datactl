package documents

// Source code and device configuration. Credentials sit where people really
// leave them; every file of code is labelled as source code by one line.
func init() {
	code := func(id, ext string, frames ...string) { prPlain(id, "eng", "confidential", ext, 9, "en-US", frames...) }
	code("billing_worker_py", "py", `import os
import requests

# TODO(‹ops|billing›): move to the vault
STRIPE_KEY = "§stripe§"

§!ip.source_code:def reconcile_invoices(batch, dry_run=False):§
    session = requests.Session()
    session.auth = (STRIPE_KEY, "")
    for invoice in batch:
        if dry_run:
            continue
        session.post(os.environ["BILLING_URL"], json={"id": invoice.id})`)
	code("repo_mirror_go", "go", `package mirror

import "net/http"

const token = "§ghtoken§"

§!ip.source_code:func (m *Mirror) SyncRefs(ctx context.Context, repo string) error {§
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.base+repo, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return m.do(req)
}`)
	code("chat_notifier_js", "js", `const fetch = require("node-fetch");

const HOOK = "§slackhook§";

§!ip.source_code:async function announceRelease(version, notes) {§
  await fetch(HOOK, { method: "POST", body: JSON.stringify({ text: "shipped " + version + "\n" + notes }) });
}

module.exports = { announceRelease };`)
	code("auth_client_ts", "ts", `export interface Session { token: string; expires: number }

const fallbackToken = "§jwt§";

§!ip.source_code:export async function refreshSession(base: string): Promise<Session> {§
  const res = await fetch(base + "/token", { headers: { Authorization: "Bearer " + fallbackToken } });
  return (await res.json()) as Session;
}`)
	code("ledger_dao_java", "java", `package org.example.ledger;

public final class LedgerDao {
    private static final String URL = "§connstr§";

    §!ip.source_code:public List<Entry> openEntries(String accountRef) throws SQLException {§
        try (Connection c = DriverManager.getConnection(URL)) {
            return query(c, accountRef);
        }
    }
}`)
	code("backup_script_sh", "sh", `#!/bin/sh
set -eu

export AWS_ACCESS_KEY_ID="§awsid§"
export AWS_SECRET_ACCESS_KEY="§awssecret§"

§!ip.source_code:for db in $(psql -At -c 'select datname from pg_database where not datistemplate'); do§
  pg_dump "$db" | gzip | aws s3 cp - "s3://backups/$db.sql.gz"
done
ssh deploy@§host§ uptime`)
	code("infra_main_tf", "tf", `provider "azurerm" {
  features {}
  client_secret = "§azsecret§"
}

§!ip.source_code:resource "azurerm_storage_account" "archive" {§
  name                     = "archive§num§"
  account_replication_type = "LRS"
}`)
	code("report_query_sql", "sql", `-- monthly retention report
§!ip.source_code:WITH cohort AS (SELECT user_id, min(created_at) AS first_seen FROM events GROUP BY user_id)§
SELECT date_trunc('month', first_seen), count(*)
FROM cohort
GROUP BY 1
ORDER BY 1;`)
	code("summariser_rb", "rb", `require "net/http"

API_KEY = "§aikey§"

§!ip.source_code:def summarise(ticket_bodies, max_tokens: 400)§
  Net::HTTP.post(URI("https://api.example.com/v1/messages"), { input: ticket_bodies }.to_json, "x-api-key" => API_KEY)
end`)
	code("inventory_service_cs", "cs", `namespace Example.Stock;

public class InventoryService
{
    private const string Password = "§passwd§";

    §!ip.source_code:public async Task<int> ReserveAsync(Guid sku, int quantity, CancellationToken ct)§
    {
        await using var conn = await _pool.OpenAsync(Password, ct);
        return await conn.ReserveAsync(sku, quantity, ct);
    }
}`)
	code("signer_rs", "rs", `use std::time::Duration;

const SIGNING_SECRET: &str = "§secret§";

§!ip.source_code:pub fn sign_webhook(body: &[u8], age: Duration) -> Option<String> {§
    if age > Duration::from_secs(300) {
        return None;
    }
    Some(hmac_hex(SIGNING_SECRET.as_bytes(), body))
}`)
	code("firmware_loop_c", "c", `#include <stdint.h>

#define WIFI_PASS "§passwd§"

§!ip.source_code:static int sample_sensor(volatile uint16_t *reg, uint16_t *out, int n) {§
    for (int i = 0; i < n; i++) {
        out[i] = *reg;
    }
    return n;
}`)
	code("cleanup_ps1", "ps1", `$ServicePassword = "§passwd§"

§!ip.source_code:Get-ChildItem -Path D:\Exports -Recurse | Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) | Remove-Item§
Write-Output "cleaned on §host§"`)
	code("portal_php", "php", `<?php
$dsn = "§connstr§";

§!ip.source_code:function find_orders(PDO $db, int $customerId): array {§
    $st = $db->prepare("SELECT * FROM orders WHERE customer_id = ?");
    $st->execute([$customerId]);
    return $st->fetchAll();
}`)
	code("scoring_notebook", "ipynb", `{"nbformat":4,"nbformat_minor":5,"metadata":{},"cells":[
 {"cell_type":"markdown","metadata":{},"source":["# Churn scoring, scratch"]},
 {"cell_type":"code","metadata":{},"execution_count":1,"outputs":[],"source":["§!ip.source_code:scores = model.predict_proba(features)[:, 1]§\n","key = '§aikey§'\n"]},
 {"cell_type":"code","metadata":{},"execution_count":2,"outputs":[{"output_type":"stream","name":"stdout","text":["§email§ 0.81\n§email#2§ 0.12\n"]}],"source":["print(top)"]}]}`)

	prPlain("ci_pipeline_yaml", "eng", "restricted", "yaml", 10, "en-US", `stages: [build, deploy]
variables:
  REGISTRY: registry.example.com
  REGISTRY_PASSWORD: "§passwd§"
  GITLAB_TOKEN: "§gltoken§"
deploy:
  stage: deploy
  script:
    - ssh deploy@§host§ "docker pull $REGISTRY/app@§pr_digest§"`, `name: nightly
on: {schedule: [{cron: "7 2 * * *"}]}
jobs:
  export:
    runs-on: ubuntu-latest
    env:
      AWS_ACCESS_KEY_ID: §awsid§
      SLACK_TOKEN: §slacktoken§
    steps:
      - run: ./export.sh --target §privip§`)
	prPlain("k8s_secret_manifest", "eng", "restricted", "yaml", 9, "en-GB", `apiVersion: v1
kind: Secret
metadata:
  name: ‹api|worker›-secrets
  uid: §uuid§
stringData:
  database-url: "§connstr§"
  model-key: "§aikey§"
  signing: "§secret§"
  payments: "§stripe§"`)
	prPlain("service_env_file", "eng", "restricted", "env", 10, "en-US", `# ‹production|staging› environment, do not commit
APP_VERSION=§ver§
DB_PASSWORD=§passwd§
JWT_FOR_CRON=§jwt§
OPENAI_API_KEY=§aikey§
STORAGE_KEY=§azkey§
GITHUB_TOKEN=§ghtoken§
INTERNAL_API=http://§host§:8080`)
	prPlain("tls_key_file", "eng", "restricted", "pem", 9, "en-US", `§pem§`, `Bag Attributes
    friendlyName: ‹edge|mail›
§pem§`)
	prPlain("gcp_key_file", "eng", "restricted", "json", 8, "en-US", `§gcpsa§`)
	prPlain("app_error_log", "eng", "restricted", "log", 10, "en-GB", `«8-20
2025-07-‹02|11|23› ‹03|14›:‹07|39›:‹12|48› WARN  retry ‹1|2|3› request=§pr_reqid§ pool=‹a|b|c› build=§build§
»
2025-07-23 14:39:50 ERROR pool: cannot connect using §connstr§
2025-07-23 14:39:51 DEBUG headers: Authorization: Bearer §jwt§ X-Forwarded-For: §ip§
«3-8
2025-07-‹23|24› ‹15|16›:‹07|39›:‹12|48› INFO  health ok sum=§pr_hash§
»`)

	cfg := func(id string, frames ...string) {
		prPlain(id, "telecom", "confidential", "txt", 8, "en-US", frames...)
	}
	cfg("router_ios", `!
hostname edge-§num§
!
enable secret 9 §bcrypt§
!
interface GigabitEthernet0/‹0|1›
 ip address §privip§ 255.255.255.0
§!network.device_config: ip access-group OUTSIDE-IN in§
!
line vty 0 4
 transport input ssh
end`)
	cfg("switch_junos", `system {
    host-name agg-§num§;
    root-authentication { encrypted-password "§pr_md5pw§"; }
}
interfaces {
    ge-0/0/‹1|7› { unit 0 { family inet { address §privip§/24; } } }
}
§!network.device_config:set protocols ospf area 0.0.0.0 interface ge-0/0/1.0§`)
	cfg("firewall_fortios", `config system global
    set hostname "fw-§num§"
end
config firewall policy
    edit ‹11|42›
        §!network.device_config:set srcintf "internal"§
        set dstintf "wan1"
        set action accept
    next
end`)
	cfg("router_mikrotik", `# export from RouterOS §ver§
/ip address add address=§privip§/24 interface=ether2
§!network.device_config:/ip firewall filter add chain=forward action=drop connection-state=invalid§
/user add name=netops password="§passwd§" group=full`)
	cfg("iptables_save", `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
§!network.device_config:-A INPUT -p tcp -s 10.0.0.0/8 --dport 22 -j ACCEPT§
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
COMMIT`)
	cfg("vyos_config", `set system host-name branch-§num§
set interfaces ethernet eth0 address §privip§/24
§!network.device_config:set nat source rule 100 translation address masquerade§
set service ssh port 22`)
	cfg("arista_eos", `! EOS §ver§
hostname leaf-§num§
vlan ‹110|220›
   name voice
§!network.device_config:interface Vxlan1§
   vxlan source-interface Loopback1`)
	cfg("huawei_vrp", `sysname core-§num§
#
§!network.device_config:acl number 3001§
 rule 5 permit ip source §privip§ 0
#
return`)
	cfg("aruba_procurve", `hostname "access-§num§"
snmp-server community "§secret§" operator
§!network.device_config:vlan 1 ip address dhcp-bootp§
spanning-tree`)
	cfg("openwrt_uci", `config interface 'lan'
	option proto 'static'
	option ipaddr '§privip§'

config wifi-iface
	§!network.device_config:option encryption 'psk2+ccmp'§
	option key '§passwd§'`)
	cfg("paloalto_set", `set deviceconfig system hostname pa-§num§
§!network.device_config:set rulebase security rules allow-dns from trust to untrust application dns action allow§
set network interface ethernet ethernet1/1 layer3 ip §privip§/24`)
	prPlain("firewall_xml_backup", "telecom", "confidential", "xml", 8, "en-US", `<?xml version="1.0"?>
<pfsense>
  <system><hostname>fw§num§</hostname><password>§bcrypt§</password></system>
  <interfaces><lan><ipaddr>§privip§</ipaddr></lan></interfaces>
  <filter>
    <rule><descr>§!network.device_config:pass LAN to any, block all inbound on WAN§</descr></rule>
  </filter>
</pfsense>`)
}
