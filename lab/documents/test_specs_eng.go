// Test split: engineering documents. Do not read; see test_packs.go.

package documents

import "github.com/ctlplne/datactl/lab/dataset/synth"

func init() {
	const split = "test"
	all := allTags
	reg(textSpec(split, "source_python", "eng", "export-job", "py", "confidential", 10, all, []string{
		`"""Nightly CSV export for finance. Questions: §person§ / §phone§"""
# §!ip.source_code:finance csv export§
import csv, smtplib

SMTP_PASSWORD = "§passwd§"  # %%TODO%%

def run(rows):
    with open("out.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        for r in rows:
            w.writerow(r)
    server = smtplib.SMTP("§host§", 587)
    server.login("export", SMTP_PASSWORD)

APP_VERSION = "§ver§"
`,
		`#!/usr/bin/python3
# §!ip.source_code:warehouse client§
import requests, os
KEY = os.environ.get("KEY", "§stripe§")   # fallback used in CI
HOOK = "§slackhook§"

def notify(text):
    requests.post(HOOK, json={"text": text})

class Warehouse:
    ENDPOINT = "http://§privip§:8000/stock"
    # %%TODO%%
`,
		`# §!ip.source_code:model client§
import anthropic_like_client as llm
client = llm.Client(api_key="§aikey§")
# commit §githash§ - reviewed by §person§
def ask(q):
    return client.complete(q)
`,
		`# users_import.py - one-off script, run by §person§ on §date§
# §!ip.source_code:one-off users import§
USERS = [
    ("§person#1§", "§email#1§", "§gid#1§"),
    ("§person#2§", "§email#2§", "§gid#2§"),
]
for name, mail, nid in USERS:
    print("importing", name)
`,
	}))
	reg(textSpec(split, "source_go", "eng", "gateway", "go", "confidential", 10, all, []string{
		`// Package gateway forwards payments.
// §!ip.source_code:payment forwarder§
package gateway

import "os"

var token = os.Getenv("GW_TOKEN")

const fallback = "§gltoken§" // %%TODO%%

func Dial() string { return "tcp://§privip§:4840" }
`,
		`package store

// §!ip.source_code:connection factory§
import "database/sql"

func Open() (*sql.DB, error) {
	// maintained by §person§ (§email§)
	return sql.Open("postgres", "§connstr§")
}
`,
		`package main

// §!ip.source_code:license check§
const (
	licenseKey = "§secret§"
	vendorIBAN = "§iban§"
)

func main() { println("build", "§build§") }
`,
	}))
	reg(textSpec(split, "source_js", "eng", "api-client", "ts", "confidential", 10, all, []string{
		`// §!ip.source_code:typescript api client§
export const config = {
  baseUrl: "https://§domain§/graphql",
  apiKey: "§aikey§",
  // %%TODO%%
  adminContact: "§email§",
};
`,
		`import jwt from "jsonwebtoken";
// §!ip.source_code:token minting§
const signingSecret = "§secret§";
export const demo = "§jwt§";
export function mint(user: string) { return jwt.sign({ sub: user }, signingSecret); }
`,
		`// §!ip.source_code:ui constants§
export const SUPPORT = { name: "§person§", phone: "§phone§" };
export const VERSION = "§ver§";
export const TEST_CARD = "§fixpan§";
`,
	}))
	reg(textSpec(split, "source_java", "eng", "Config", "java", "confidential", 9, all, []string{
		`// §!ip.source_code:spring configuration§
@Configuration
public class Config {
    @Value("${db.url:jdbc:postgresql://§host§/crm}") String url;
    String password = "§passwd§"; // %%TODO%%
    String awsKey = "§awsid§";
    String awsSecret = "§awssecret§";
}
`,
		`package org.demo;
// §!ip.source_code:crm mapper§
// Owner: §person§ <§email§>
public record Customer(String name, String iban) {
    static Customer sample() { return new Customer("§phname§", "§badiban§"); }
}
`,
	}))
	reg(textSpec(split, "source_shell", "eng", "provision", "sh", "confidential", 9, all, []string{
		`#!/usr/bin/env bash
# §!ip.source_code:provisioning script§
# %%TODO%%
mysql -h §privip§ -u root -p'§passwd§' -e "CREATE DATABASE app"
curl -u deploy:§secret§ https://§host§/hooks/reload
`,
		`#!/bin/bash
# cron job kept by §person§
# §!ip.source_code:cron wrapper§
export GITHUB_TOKEN=§ghtoken§
git clone https://x:$GITHUB_TOKEN@github.com/org/repo.git /srv/app
echo "version §ver§ at §date§"
`,
	}))
	reg(textSpec(split, "env_file", "eng", "config", "env", "restricted", 11, all, []string{
		`# staging overrides
HOST=§host§
MAIL_FROM=§email§
MAIL_PASSWORD=§passwd§
PAYMENTS_KEY=§stripe§
COMMIT=§githash§
`,
		`SECRET_TOKEN=§secret§
AZURE_STORAGE_KEY=§azkey§
AZURE_CLIENT_SECRET=§azsecret§
TZ=UTC
INSTANCE=§uuid§
`,
		`# %%TODO%%
SLACK_WEBHOOK=§slackhook§
AWS_ACCESS_KEY_ID=§awsid§
AWS_SECRET_ACCESS_KEY=§awssecret§
OWNER=§person§
`,
	}))
	reg(textSpec(split, "ini_config", "eng", "app", "ini", "confidential", 10, all, []string{
		`[smtp]
server = mail.§domain§
login = §user§
secret = §passwd§

[backup]
target = §privip§
note = set up by §person§ (§phone§)
`,
		`# written by installer §ver§
[admin]
mail=§email§
token=§secret§

[network]
gateway=§privip§
dns=§privip#2§
`,
	}))
	reg(textSpec(split, "ci_pipeline", "eng", "ci", "yaml", "confidential", 10, all, []string{
		`pipeline:
  build:
    image: golang:1.22
    environment:
      NPM_TOKEN: "§ghtoken§"
    commands:
      - make test
  publish:
    secrets: [ registry_pw ]
    registry_password: "§passwd§"
`,
		`pool:
  vmImage: ubuntu-22.04
variables:
  azureSecret: "§azsecret§"
  agentIp: "§privip§"
steps:
  - script: echo "release §ver§ approved by §person§"
`,
	}))
	reg(textSpec(split, "network_device_config", "eng", "router", "cfg", "confidential", 10, all, []string{
		`!
! §!network.device_config:Cisco edge router, running-config§
hostname edge-rtr-03
enable password §passwd§
snmp-server community §secret§ RW
interface Loopback0
 ip address §privip§ 255.255.255.255
ip route 0.0.0.0 0.0.0.0 §ip§
logging host §privip#2§
end
`,
		`## §!network.device_config:Aruba access switch export§
hostname "sw-access-12"
snmp-server community "§secret§" operator
vlan 20
   ip address §privip§ 255.255.255.0
   exit
radius-server host §privip#2§ key "§passwd§"
`,
		`# §!network.device_config:Fortinet firewall backup§
config system admin
  edit "admin"
    set password ENC §bcrypt§
  next
end
config system interface
  edit "wan1"
    set ip §ip§ 255.255.255.248
`,
	}))
	reg(&Spec{ID: "app_log", Dept: "eng", Slug: "service", Split: split, N: 12, Langs: all, Formats: []string{"log"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "body"
		var sb string
		for i := 0; i < g.R.Range(20, 55); i++ {
			switch g.R.Intn(5) {
			case 0:
				sb += g.S("{\"t\":\"2025-10-01T0" + itoa2(i%9) + ":00:01Z\",\"lvl\":\"info\",\"msg\":\"signin\",\"who\":\"§email§\",\"src\":\"§ip§\"}\n")
			case 1:
				sb += g.S("01/Oct/2025:10:" + itoa2(i%60) + ":13 +0000 WARN payment declined for card §badpan§ order=§order§\n")
			case 2:
				sb += g.S("[2025-10-01 11:" + itoa2(i%60) + ":44] ERROR upstream §host§ (§privip§) timed out, trace §uuid§\n")
			case 3:
				sb += g.S("[2025-10-01 12:" + itoa2(i%60) + ":09] INFO token refreshed for §user§ jwt=§jwt§\n")
			default:
				sb += g.S("2025-10-01 13:" + itoa2(i%60) + ":00 INFO build §build§ healthy; contact §person§\n")
			}
		}
		return g.Text(sb)
	}})
	reg(&Spec{ID: "auth_syslog", Dept: "eng", Slug: "secure", Split: split, N: 10, Langs: all, Formats: []string{"log"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "body"
		var sb string
		for i := 0; i < g.R.Range(15, 35); i++ {
			switch g.R.Intn(3) {
			case 0:
				sb += g.S("Oct  1 03:" + itoa2(i%60) + ":01 §host#1§ sshd[881]: Invalid user §user§ from §ip§\n")
			case 1:
				sb += g.S("Oct  1 04:" + itoa2(i%60) + ":18 §host#1§ su[902]: pam_unix(su:auth): authentication failure; logname=§user#2§ rhost=§privip§\n")
			default:
				sb += g.S("Oct  1 05:" + itoa2(i%60) + ":50 §host#1§ systemd[1]: Started session §num§ of user §user#2§.\n")
			}
		}
		return g.Text(sb)
	}})
	reg(textSpec(split, "terraform_config", "eng", "infra", "tf", "confidential", 9, all, []string{
		`resource "google_sql_user" "app" {
  name     = "app"
  password = "§passwd§"
  host     = "§privip§"
}
# %%TODO%%
output "owner" { value = "§email§" }
`,
		`terraform {
  backend "s3" {
    bucket     = "tfstate-§num§"
    access_key = "§awsid§"
    secret_key = "§awssecret§"
  }
}
`,
	}))
	reg(&Spec{ID: "terraform_state", Dept: "eng", Slug: "state", Split: split, N: 8, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:resources"
		return []byte(g.S(`{"version":4,"serial":7,"outputs":{"db_password":{"value":"§passwd§","sensitive":true}},
"resources":[{"type":"azurerm_storage_account","name":"logs","instances":[{"attributes":{"primary_access_key":"§azkey§","primary_blob_host":"§host§"}}]},
{"type":"random_password","name":"admin","instances":[{"attributes":{"result":"§secret§","id":"§uuid§"}}]}]}
`))
	}})
	reg(textSpec(split, "crash_dump", "eng", "dump", "txt", "confidential", 9, all, []string{
		`Process: orders-api [4412]
Path: /opt/orders/bin/orders-api
Identifier: §sku§   Version: §ver§
Date/Time: §date§
Crashed: signal 11 at address 0x0
Registers/env snapshot:
  DB=§connstr§
  OWNER=§email§
  CLIENT=§ip§
`,
		`Fatal error: runtime: out of memory
goroutine 1 [running]:
main.process(0xc000, 0x8)
	/srv/app/main.go:77 +0x1d2
env: API_TOKEN=§ghtoken§
host: §host§ (§privip§)  user: §user§  build §build§
`,
	}))
	reg(&Spec{ID: "api_response", Dept: "eng", Slug: "payload", Split: split, N: 11, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:payload"
		frames := []string{
			`{"customer":{"fullName":"§person§","dob":"§dob§","contacts":[{"type":"mail","value":"§email§"},{"type":"tel","value":"§phone§"}],"gov":{"id":"§gid§"}}}`,
			`{"data":[{"id":"§uuid§","accountHolder":"§person§","iban":"§iban§","bic":"§bic§"},{"id":"§uuid#2§","accountHolder":"§person#2§","iban":"§iban#2§","bic":"§bic#2§"}],"page":1}`,
			`{"auth":{"idToken":"§jwt§","apiKey":"§aikey§"},"client":{"ip":"§ip§","imei":"§imei§"},"build":"§build§"}`,
			`{"patient":{"name":"§person§","mrn":"§mrn§","dx":"§icd§","dob":"§dob§"},"provider":{"npi":"§npi§"}}`,
		}
		return []byte(g.S(frames[(g.I+g.R.Intn(2))%len(frames)]) + "\n")
	}})
	reg(textSpec(split, "sql_dump_script", "eng", "dump", "sql", "restricted", 9, all, []string{
		`INSERT INTO payroll (emp, tax_id, gross, iban) VALUES
('§person#1§', '§gid#1§', '§salary#1§', '§iban#1§'),
('§person#2§', '§gid#2§', '§salary#2§', '§iban#2§');
-- restored by §person#3§
`,
		`CREATE TABLE cards (holder text, pan text, cvv text, exp text);
INSERT INTO cards VALUES ('§person§', '§pan§', '§cvv§', '§expiry§');
INSERT INTO cards VALUES ('§person#2§', '§pan#2§', '§cvv#2§', '§expiry#2§');
`,
	}))
	reg(&Spec{ID: "jupyter_notebook", Dept: "eng", Slug: "notebook", Split: split, N: 9, Langs: all, Formats: []string{"ipynb"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:cells[].source"
		mk := func(kind, src string) map[string]any {
			m := map[string]any{"cell_type": kind, "metadata": map[string]any{}, "source": []string{g.S(src)}}
			if kind == "code" {
				m["outputs"] = []any{}
				m["execution_count"] = 1
			}
			return m
		}
		nb := map[string]any{"cells": []map[string]any{
			mk("markdown", "Scratch analysis by §person§ - do not share"),
			mk("code", "token = '§ghtoken§'\nwarehouse = '§host§'"),
			mk("code", "df.loc[df.iban == '§iban§']\n# sku §sku§, build §build§"),
		}, "metadata": map[string]any{}, "nbformat": 4, "nbformat_minor": 2}
		return jsonBytes(nb, false)
	}})
	reg(textSpec(split, "k8s_secret_manifest", "eng", "manifest", "yml", "restricted", 9, all, []string{
		`apiVersion: v1
kind: Secret
type: Opaque
metadata: { name: smtp }
stringData:
  username: §user§
  password: "§passwd§"
  webhook: "§slackhook§"
`,
		`kind: ConfigMap
apiVersion: v1
metadata: { name: settings }
data:
  DATABASE: "§connstr§"
  OWNER_PHONE: "§phone§"
  IMAGE_TAG: "§ver§"
`,
	}))
	reg(&Spec{ID: "ssh_private_key_file", Dept: "eng", Slug: "deploy_key", Split: split, N: 7, Langs: all, Formats: []string{"key"}, Gen: func(g *G) []byte {
		g.region = "body"
		return []byte(g.S("# generated for §person§ on §date§\n§pem§"))
	}})
	reg(&Spec{ID: "gcp_service_account_key", Dept: "eng", Slug: "sa-key", Split: split, N: 7, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.region = "key:private_key_id"
		return []byte(g.S("§gcpsa§"))
	}})
	reg(textSpec(split, "docker_compose", "eng", "compose", "yaml", "confidential", 8, all, []string{
		`services:
  cache:
    image: redis:7
    command: redis-server --requirepass §passwd§
  worker:
    environment:
      TOKEN: §secret§
      HOST: §host§
    ports: ["§privip§:9000:9000"]
`,
		`x-common: &c
  environment:
    SENTRY_DSN: https://§secret§@errors.§domain§/4
    ADMIN_MAIL: §email§
services:
  api: { <<: *c, image: "api:§ver§" }
`,
	}))
	reg(textSpec(split, "nginx_config", "eng", "site", "conf", "internal", 8, all, []string{
		`server {
  server_name admin.§domain§;
  satisfy any;
  allow §privip§; allow §privip#2§; deny all;
  location / { proxy_pass http://§host§; }
  # last change by §person§, §date§
}
`,
		`map $http_x_key $ok { default 0; "§secret§" 1; }
# server build §ver§
server { listen 8443; access_log /var/log/nginx/a.log; }
`,
	}))
	reg(&Spec{ID: "events_ndjson", Dept: "eng", Slug: "stream", Split: split, N: 9, Langs: all, Formats: []string{"ndjson"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:attrs"
		var sb string
		for i := 0; i < g.R.Range(15, 40); i++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			switch g.R.Intn(3) {
			case 0:
				sb += g.S(`{"kind":"signup","attrs":{"mail":"§email§","name":"§person§","from":"§ip§"}}`) + "\n"
			case 1:
				sb += g.S(`{"kind":"order","attrs":{"no":"§order§","ean":"§ean§","tracking":"§s10§"}}`) + "\n"
			default:
				sb += g.S(`{"kind":"ping","attrs":{"dev":"§mac§","at":"§geo§","owner":"§user§"}}`) + "\n"
			}
		}
		return []byte(sb)
	}})
	reg(&Spec{ID: "release_notes", Dept: "eng", Slug: "CHANGES", Split: split, N: 9, Langs: []string{"en-US", "en-GB", "de", "fr", "ja", "es"}, Formats: []string{"md", "txt"}, Prose: true, Tier: tierOf("internal"), Gen: func(g *G) []byte {
		fr := []string{
			"# What is new in §ver§\n\n- Search is twice as fast on large mailboxes.\n- The installer no longer asks for a restart.\n- Compatible with agents from §ver#2§ upward; the lab used build §build§.\n\nThanks to everyone who reported problems.",
			"## §ver§ (maintenance)\n\n* Corrected the rounding in the invoice total.\n* Updated the bundled certificates.\n* Removed an unused option.\n\n## Older: §ver#2§\n\n* First release with the new layout.",
		}
		return g.Render(g.Doc(fr[g.I%len(fr)]))
	}})
}
