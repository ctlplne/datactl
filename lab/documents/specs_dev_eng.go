package documents

import "github.com/ctlplne/datactl/lab/dataset/synth"

// Engineering documents of the dev split: source, configuration, logs and
// machine output. Written independently of the test split.
func init() {
	const split = "dev"
	all := allTags
	reg(textSpec(split, "source_python", "eng", "billing-sync", "py", "confidential", 10, all, []string{
		`#!/usr/bin/env python3
# §!ip.source_code:billing nightly sync§
# Author: §person§ <§email§>
import os, sys, json
import requests

# %%TODO%%
API_BASE = "https://api.§domain§/v2"
API_TOKEN = "§ghtoken§"

def fetch_invoices(since):
    r = requests.get(API_BASE + "/invoices", params={"since": since},
                     headers={"Authorization": "Bearer " + API_TOKEN}, timeout=30)
    r.raise_for_status()
    return r.json()["items"]

def main():
    rows = fetch_invoices(sys.argv[1])
    print("fetched", len(rows), "rows, build §build§")

if __name__ == "__main__":
    main()
`,
		`# ledger_export.py - dumps the month end ledger for the auditors
# §!ip.source_code:ledger month end export§
import psycopg2

DSN = "§connstr§"
# %%TODO%%
def export(month):
    with psycopg2.connect(DSN) as conn, conn.cursor() as cur:
        cur.execute("select account, amount from ledger where month = %s", (month,))
        for account, amount in cur:
            yield account, amount

# support contact while this is in test: §person§, §phone§
VERSION = "§ver§"
`,
		`"""Small helper used by the onboarding bot. Maintainer: §email§"""
# §!ip.source_code:onboarding helper§
import boto3

def upload(path, bucket="hr-onboarding"):
    s3 = boto3.client(
        "s3",
        aws_access_key_id="§awsid§",
        aws_secret_access_key="§awssecret§",
        region_name="eu-west-1",
    )
    s3.upload_file(path, bucket, path.split("/")[-1])
    return "uploaded " + path  # %%TODO%%
`,
		`import hashlib, unittest
# §!ip.source_code:checksum tests§
EXPECTED = "§githash§"

class ChecksumTest(unittest.TestCase):
    def test_known_blob(self):
        self.assertEqual(hashlib.sha1(b"fixture").hexdigest(), "§githash§")
        self.assertEqual("§uuid§", "§uuid§")
`,
	}))
	reg(textSpec(split, "source_go", "eng", "notifier", "go", "confidential", 10, all, []string{
		`package notify

// §!ip.source_code:slack notifier package§
// Written by §person§ (§email§).

import (
	"bytes"
	"net/http"
)

// %%TODO%%
const webhook = "§slackhook§"

func Post(msg string) error {
	body := bytes.NewBufferString("{\"text\":\"" + msg + "\"}")
	resp, err := http.Post(webhook, "application/json", body)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
		`package main

import "fmt"

// §!ip.source_code:reconciler entry point§
var dbURL = "§connstr§"

type Account struct {
	Holder string
	IBAN   string
}

func main() {
	a := Account{Holder: "§person§", IBAN: "§iban§"}
	fmt.Println(a.Holder, "build", "§build§") // %%TODO%%
}
`,
		`package cfg

// §!ip.source_code:static key table§
var Keys = map[string]string{
	"stripe":  "§stripe§",
	"mail":    "§secret§",
	"monitor": "§aikey§",
}

// The sandbox host is §host§; do not point production at it.
`,
	}))
	reg(textSpec(split, "source_js", "eng", "checkout-widget", "js", "confidential", 10, all, []string{
		`// §!ip.source_code:checkout widget§
// owner: §person§ - §email§
const express = require('express');
const app = express();

const SESSION_SECRET = '§secret§'; // %%TODO%%
const ENDPOINT = 'https://pay.§domain§/charge';

app.post('/pay', async (req, res) => {
  const resp = await fetch(ENDPOINT, { method: 'POST', body: JSON.stringify(req.body) });
  res.status(resp.status).send(await resp.text());
});

app.listen(3000, () => console.log('listening, version §ver§'));
`,
		`/* §!ip.source_code:token helper§ */
export const demoToken =
  "§jwt§";

export function decode(t) {
  const [, payload] = t.split(".");
  return JSON.parse(atob(payload));
}
// issued to §user§ for the pilot
`,
		`import mysql from "mysql2/promise";
// §!ip.source_code:report job§
// %%TODO%%
export async function pool() {
  return mysql.createPool({ host: "§host§", user: "report", password: "§passwd§", database: "sales" });
}
`,
	}))
	reg(textSpec(split, "source_java", "eng", "PaymentGateway", "java", "confidential", 9, all, []string{
		`package com.example.pay;

// §!ip.source_code:payment gateway client§
/** Maintained by §person§, §email§. */
public class PaymentGateway {
    // %%TODO%%
    private static final String KEY = "§stripe§";
    private static final String TEST_CARD = "§fixpan§";

    public String charge(long cents, String card) {
        return "charged " + cents + " with " + card.substring(card.length() - 4);
    }
}
`,
		`package de.demo.hr;

import java.util.List;

// §!ip.source_code:employee lookup§
public class EmployeeLookup {
    private final String url = "jdbc:postgresql://§host§:5432/hr";
    private final String user = "hr_ro";
    private final String pass = "§passwd§";

    public List<String> byId(String id) { return List.of(id); } // %%TODO%%
}
`,
	}))
	reg(textSpec(split, "source_shell", "eng", "deploy", "sh", "confidential", 9, all, []string{
		`#!/bin/bash
# §!ip.source_code:deploy script§
# %%TODO%%
set -euo pipefail
export AWS_ACCESS_KEY_ID=§awsid§
export AWS_SECRET_ACCESS_KEY=§awssecret§
aws s3 sync ./build s3://static-§domain§ --delete
ssh deploy@§host§ 'sudo systemctl restart web'
echo "released §ver§ to §privip§"
`,
		`#!/bin/sh
# nightly backup, owner §person§
# §!ip.source_code:backup script§
PGPASSWORD='§passwd§' pg_dump -h §privip§ -U backup appdb | gzip > /backup/appdb.sql.gz
curl -s -X POST -d '{"text":"backup done"}' §slackhook§
`,
	}))
	reg(textSpec(split, "env_file", "eng", "app", "env", "restricted", 11, all, []string{
		`# production settings - do not commit
NODE_ENV=production
DATABASE_URL=§connstr§
REDIS_HOST=§host§
SESSION_SECRET=§secret§
STRIPE_SECRET_KEY=§stripe§
OPENAI_API_KEY=§aikey§
LOG_LEVEL=info
`,
		`APP_NAME=intranet
ADMIN_EMAIL=§email§
SMTP_HOST=smtp.§domain§
SMTP_USER=§user§
SMTP_PASSWORD=§passwd§
AWS_ACCESS_KEY_ID=§awsid§
AWS_SECRET_ACCESS_KEY=§awssecret§
BUILD_ID=§build§
`,
		`# %%TODO%%
GITHUB_TOKEN=§ghtoken§
GITLAB_TOKEN=§gltoken§
SLACK_BOT_TOKEN=§slacktoken§
SENTRY_RELEASE=§githash§
TRACE_ID=§uuid§
`,
	}))
	reg(textSpec(split, "ini_config", "eng", "settings", "ini", "confidential", 10, all, []string{
		`[database]
host = §host§
port = 5432
user = app
password = §passwd§

[mail]
; contact for bounces
admin = §email§
server = §privip§

[license]
serial = §sku§
`,
		`; legacy service configuration, last edited by §person§
[ldap]
uri = ldaps://§host§
bind_dn = cn=svc,dc=corp
bind_pw = §passwd§

[client]
api_version = §ver§
`,
	}))
	reg(textSpec(split, "ci_pipeline", "eng", "pipeline", "yml", "confidential", 10, all, []string{
		`stages: [build, test, deploy]
variables:
  REGISTRY: registry.§domain§
  DEPLOY_TOKEN: "§gltoken§"
build:
  stage: build
  script:
    - docker build -t $REGISTRY/app:$CI_COMMIT_SHA .
deploy:
  stage: deploy
  script:
    - curl -H "Authorization: Bearer §ghtoken§" https://api.§domain§/deploy
`,
		`name: release
on: { push: { tags: ["v*"] } }
env:
  AWS_REGION: eu-central-1
  KEY_ID: §awsid§
  KEY_SECRET: §awssecret§
jobs:
  ship:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./ship.sh §ver§
`,
	}))
	reg(textSpec(split, "network_device_config", "eng", "core-sw", "txt", "confidential", 10, all, []string{
		`!
! §!network.device_config:Cisco IOS running configuration, core switch§
version 15.2
service password-encryption
hostname core-sw-01
enable secret 5 §bcrypt§
username netadmin privilege 15 password 0 §passwd§
!
interface Vlan10
 ip address §privip§ 255.255.255.0
!
snmp-server community §secret§ RO
ip name-server §privip#2§
ntp server §host§
line vty 0 4
 login local
!
end
`,
		`# §!network.device_config:edge firewall export§
set system host-name fw-edge-02
set system login user ops authentication encrypted-password "§bcrypt§"
set interfaces ge-0/0/1 unit 0 family inet address §privip§/24
set interfaces ge-0/0/0 unit 0 family inet address §ip§/29
set routing-options static route 0.0.0.0/0 next-hop §ip#2§
set security zones security-zone trust host-inbound-traffic system-services ssh
set system syslog host §host§ any notice
`,
		`hostname dist-rtr-07
! §!network.device_config:distribution router§
interface GigabitEthernet0/1
 description uplink to §host§
 ip address §privip§ 255.255.255.252
router ospf 10
 network §privip#2§ 0.0.0.255 area 0
tacacs-server key §secret§
`,
	}))
	reg(&Spec{ID: "app_log", Dept: "eng", Slug: "application", Split: split, N: 12, Langs: all, Formats: []string{"log"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "body"
		var sb string
		rows := g.R.Range(20, 60)
		for i := 0; i < rows; i++ {
			ts := g.R.Range(10, 23)
			switch g.R.Intn(6) {
			case 0:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":12:07 INFO  [web] login ok user=§user§ ip=§ip§\n")
			case 1:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":14:55 WARN  [mail] retry for §email§ after 421\n")
			case 2:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":15:01 ERROR [db] connect failed host=§host§ order=§order§\n")
			case 3:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":19:44 DEBUG [pay] request_id=§uuid§ build=§build§ status=200\n")
			case 4:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":21:09 INFO  [api] GET /v2/items?page=3 from §privip§ 200 12ms\n")
			default:
				sb += g.S("2025-09-30 " + itoa2(ts) + ":30:02 INFO  [job] export finished for §person§\n")
			}
		}
		return g.Text(sb)
	}})
	reg(&Spec{ID: "auth_syslog", Dept: "eng", Slug: "auth", Split: split, N: 10, Langs: all, Formats: []string{"log"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "body"
		var sb string
		for i := 0; i < g.R.Range(15, 40); i++ {
			switch g.R.Intn(4) {
			case 0:
				sb += g.S("Sep 30 0" + itoa2(i % 10)[1:] + ":11:02 §host#1§ sshd[2113]: Failed password for invalid user §user§ from §ip§ port 52144 ssh2\n")
			case 1:
				sb += g.S("Sep 30 11:02:" + itoa2(i%60) + " §host#1§ sshd[2120]: Accepted publickey for deploy from §privip§ port 40322 ssh2: RSA SHA256:§secret§\n")
			case 2:
				sb += g.S("Sep 30 12:40:" + itoa2(i%60) + " §host#1§ sudo: §user§ : TTY=pts/0 ; PWD=/home ; COMMAND=/usr/bin/less /var/log/syslog\n")
			default:
				sb += g.S("Sep 30 13:05:" + itoa2(i%60) + " §host#1§ CRON[991]: (root) CMD (/usr/local/bin/rotate §uuid§)\n")
			}
		}
		return g.Text(sb)
	}})
	reg(textSpec(split, "terraform_config", "eng", "main", "tf", "confidential", 9, all, []string{
		`provider "aws" {
  region     = "eu-west-1"
  access_key = "§awsid§"
  secret_key = "§awssecret§"
}

resource "aws_db_instance" "orders" {
  identifier = "orders-prod"
  username   = "orders"
  password   = "§passwd§"
  # %%TODO%%
}
`,
		`variable "slack_hook" {
  default = "§slackhook§"
}
resource "azurerm_storage_account" "logs" {
  name                     = "logs§num§"
  primary_access_key       = "§azkey§"
}
`,
	}))
	reg(&Spec{ID: "terraform_state", Dept: "eng", Slug: "terraform.tfstate", Split: split, N: 8, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:resources[].instances[].attributes"
		txt := g.S(`{
  "version": 4,
  "terraform_version": "1.7.§num§",
  "serial": 112,
  "lineage": "§uuid§",
  "resources": [
    {"mode": "managed", "type": "aws_db_instance", "name": "orders",
     "instances": [{"attributes": {"address": "§host§", "username": "orders", "password": "§passwd§", "private_ip": "§privip§"}}]},
    {"mode": "managed", "type": "aws_iam_access_key", "name": "ci",
     "instances": [{"attributes": {"id": "§awsid§", "secret": "§awssecret§"}}]}
  ]
}
`)
		return []byte(txt)
	}})
	reg(textSpec(split, "crash_dump", "eng", "crash", "txt", "confidential", 9, all, []string{
		`Unhandled exception at 0x00007ff7a1c2 in billing.exe: 0xC0000005: Access violation reading location 0x0000000000000018.
Build: §build§  Machine: §host§ (§privip§)
User: §user§
Stack:
  billing!Ledger::Post+0x4f
  billing!Batch::Run+0x132
Environment (excerpt):
  DB_PASSWORD=§passwd§
  SESSION=§jwt§
`,
		`*** Terminating app due to uncaught exception 'NSInvalidArgumentException'
Report-Version: 104
Device: §imei§  Account: §email§
Last location: §geo§
Thread 0 Crashed:
0   App    0x0000000104a1c  -[SyncManager flush] + 212
Release §ver§ / build §build§
`,
	}))
	reg(&Spec{ID: "api_response", Dept: "eng", Slug: "response", Split: split, N: 11, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:data"
		frames := []string{
			`{"status":"ok","data":{"user":{"id":"§uuid§","name":"§person§","contact":{"email":"§email§","phone":"§phone§"},"billing":{"card":"§pan§","exp":"§expiry§"}},"links":{"self":"/v1/users/§num§"}}}`,
			`{"result":[{"order":"§order§","customer":{"name":"§person§","address":"§addr§"},"tracking":"§ups§"},{"order":"§order#2§","customer":{"name":"§person#2§","address":"§addr#2§"},"tracking":"§s10§"}],"next":null}`,
			`{"ok":true,"session":{"access_token":"§jwt§","refresh":"§secret§","device":"§mac§","ip":"§ip§"}}`,
			`{"errors":[{"code":"E4021","detail":"card §badpan§ failed validation"}],"request":"§uuid§","docs":"https://docs.§domain§/errors"}`,
		}
		return []byte(g.S(frames[(g.I+g.R.Intn(2))%len(frames)]) + "\n")
	}})
	reg(textSpec(split, "sql_dump_script", "eng", "backup", "sql", "restricted", 9, all, []string{
		`-- PostgreSQL database dump, restored by §person§
CREATE TABLE members (id int, full_name text, email text, card text, iban text);
INSERT INTO members VALUES (1, '§person§', '§email§', '§pan§', '§iban§');
INSERT INTO members VALUES (2, '§person#2§', '§email#2§', '§pan#2§', '§iban#2§');
INSERT INTO members VALUES (3, '§person#3§', '§email#3§', NULL, '§iban#3§');
`,
		`SET search_path = public;
COPY staff (id, name, tax_id, salary) FROM stdin;
1	§person§	§gid§	§salary§
2	§person#2§	§gid#2§	§salary#2§
3	§person#3§	§gid#3§	§salary#3§
\.
`,
	}))
	reg(&Spec{ID: "jupyter_notebook", Dept: "eng", Slug: "analysis", Split: split, N: 9, Langs: all, Formats: []string{"ipynb"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:cells[].source"
		cell := func(kind, src string) map[string]any {
			m := map[string]any{"cell_type": kind, "metadata": map[string]any{}, "source": []string{g.S(src)}}
			if kind == "code" {
				m["outputs"] = []any{}
				m["execution_count"] = nil
			}
			return m
		}
		cells := []map[string]any{
			cell("markdown", "# Churn analysis\nOwner: §person§ (§email§)"),
			cell("code", "import pandas as pd\ndf = pd.read_csv('s3://bucket/churn.csv')\nconn = '§connstr§'"),
			cell("code", "df[df.email == '§email#2§'].head()  # §ver§"),
		}
		nb := map[string]any{"cells": cells, "metadata": map[string]any{"kernelspec": map[string]any{"name": "python3"}}, "nbformat": 4, "nbformat_minor": 5}
		return jsonBytes(nb, true)
	}})
	reg(textSpec(split, "k8s_secret_manifest", "eng", "secret", "yaml", "restricted", 9, all, []string{
		`apiVersion: v1
kind: Secret
metadata:
  name: app-credentials
  namespace: prod
stringData:
  DB_PASSWORD: "§passwd§"
  API_KEY: "§aikey§"
  TLS_KEY_ID: §uuid§
`,
		`apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      containers:
      - name: web
        image: registry.§domain§/web:§ver§
        env:
        - {name: MONGO_URI, value: "§connstr§"}
        - {name: WEBHOOK, value: "§slackhook§"}
`,
	}))
	reg(&Spec{ID: "ssh_private_key_file", Dept: "eng", Slug: "id_rsa", Split: split, N: 7, Langs: all, Formats: []string{"pem"}, Gen: func(g *G) []byte {
		g.region = "body"
		return []byte(g.S("§pem§") + g.S("# comment: for §user§ on §host§\n"))
	}})
	reg(&Spec{ID: "gcp_service_account_key", Dept: "eng", Slug: "service-account", Split: split, N: 7, Langs: all, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.region = "key:private_key_id"
		return []byte(g.S("§gcpsa§") + "\n")
	}})
	reg(textSpec(split, "docker_compose", "eng", "docker-compose", "yml", "confidential", 8, all, []string{
		`services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: §passwd§
    networks: { backend: { ipv4_address: §privip§ } }
  app:
    image: registry.§domain§/app:§ver§
    environment:
      - SECRET_KEY_BASE=§secret§
      - DATABASE_URL=§connstr§
`,
		`version: "3.8"
services:
  mailer:
    environment:
      SMTP_PASS: "§passwd§"
      ADMIN: §email§
    extra_hosts: ["legacy:§privip§"]
`,
	}))
	reg(textSpec(split, "nginx_config", "eng", "nginx", "conf", "internal", 8, all, []string{
		`server {
    listen 443 ssl;
    server_name portal.§domain§;
    location /admin { allow §privip§; deny all; }
    location /api/ { proxy_pass http://§host§:8080; proxy_set_header X-Api-Key §secret§; }
    # version marker §ver§
}
`,
		`upstream backend { server §privip§:9000; server §privip#2§:9000 backup; }
# editor: §person§
server { listen 80; return 301 https://$host$request_uri; }
`,
	}))
	reg(&Spec{ID: "events_ndjson", Dept: "eng", Slug: "events", Split: split, N: 9, Langs: all, Formats: []string{"ndjson"}, Gen: func(g *G) []byte {
		g.typos = false
		var sb string
		g.region = "key:user"
		for i := 0; i < g.R.Range(15, 40); i++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			switch g.R.Intn(3) {
			case 0:
				sb += g.S(`{"ts":"2025-09-30T10:0`+itoa2(i % 10)[1:]+`:00Z","event":"login","user":{"email":"§email§","ip":"§ip§"}}`) + "\n"
			case 1:
				sb += g.S(`{"ts":"2025-09-30T11:15:00Z","event":"checkout","order":"§order§","sku":"§sku§","build":"§build§"}`) + "\n"
			default:
				sb += g.S(`{"ts":"2025-09-30T12:40:00Z","event":"location","device":"§imei§","pos":"§geo§","who":"§person§"}`) + "\n"
			}
		}
		return []byte(sb)
	}})
	reg(&Spec{ID: "release_notes", Dept: "eng", Slug: "RELEASE_NOTES", Split: split, N: 9, Langs: []string{"en-US", "en-GB", "de", "fr", "ja", "es"}, Formats: []string{"md", "txt"}, Prose: true, Tier: tierOf("internal"), Gen: func(g *G) []byte {
		fr := []string{
			"# Release notes §ver§\n\n- Fixed a crash when the report page was opened from the bookmark list.\n- The importer now accepts files from build §build§ and later.\n- Raised the timeout of the sync job to 90 s.\n\n## Upgrade notes\n\nThe default gateway in the sample config is §ver#2§; change it to your own network before you start.",
			"# Changelog\n\n## §ver§\n\n- Added a dark theme.\n- Removed support for the 2019 file layout.\n- Known issue: the export of more than 10 000 rows is slow (ticket §ref§).\n\n## §ver#2§\n\n- Security fixes, see the advisory.",
		}
		return g.Render(g.Doc(fr[g.I%len(fr)]))
	}})
}
