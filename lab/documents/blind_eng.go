package documents

// Do not read this file if you work on detectors. It holds prose and code of
// the blind split of the document corpus: engineering and operations files.

func init() {
	blind(
		bt{ID: "runbook_password", Dept: "eng", Tier: "restricted", N: 12, Fmts: fm("md txt docx"), Fr: F{
			"en-IN": {`# Runbook: restoring the reporting database
1. Log in to the jump host and switch to the service account.
2. Connect with the admin user: password is §passwd§ (rotate afterwards).
3. Other accounts are listed on the wiki and look like this: reporting / §pwph#1§, batch / §pwph#2§, readonly / §pwph#3§
4. Run the restore script and check the row counts.
Escalation: §person#1§ on §phone#1§.`},
			"de": {`# Runbook Datenbank-Wiederherstellung
1. Auf dem Sprungserver anmelden.
2. Admin-Zugang: Passwort §passwd§ (danach ändern).
3. Weitere Konten (Platzhalter, echte Werte im Tresor): berichte / §pwph#1§, batch / §pwph#2§, lesen / §pwph#3§
4. Zeilenanzahl prüfen. Eskalation an §person#1§, §phone#1§.`},
			"fr": {`# Procédure de restauration de la base
1. Se connecter au serveur de rebond.
2. Compte administrateur : mot de passe §passwd§ (à changer ensuite).
3. Autres comptes (valeurs fictives dans ce document) : rapports / §pwph#1§, batch / §pwph#2§, lecture / §pwph#3§
4. Vérifier les volumes. Astreinte : §person#1§, §phone#1§.`},
		}},
		bt{ID: "ci_log", Dept: "eng", Tier: "internal", N: 12, Fmts: fm("log txt"), Raw: true, Fr: F{
			"en-US": {`[00:00:02] checkout ok, commit §githash§
[00:00:09] installing dependencies (lockfile version §ver§)
[00:00:41] running tests ... 412 passed, 0 failed
[00:00:55] publishing package, build §build§
[00:00:56] curl -H "Authorization: token §ghtoken§" https://api.example.com/repos/app/releases
[00:00:58] HTTP 201 created
[00:00:59] deploy to host §host§ (§privip§) finished, artifact id §uuid§`},
			"ja": {`[00:00:03] チェックアウト完了 commit §githash§
[00:00:40] テスト 388 件成功
[00:00:52] リリース用トークンで認証: §ghtoken§
[00:00:58] デプロイ先 §host§ (§privip§) 完了、ビルド §build§`},
			"pl": {`[00:00:04] pobrano kod, commit §githash§
[00:00:44] testy: 305 zaliczonych
[00:00:51] logowanie do rejestru: §gltoken§
[00:00:57] wdrożono na §host§ (§privip§), wersja §build§`},
		}},
		bt{ID: "terraform_config", Dept: "eng", Tier: "restricted", N: 9, Fmts: fm("tf"), Raw: true, Fr: F{
			"en-GB": {`provider "aws" {
  region     = "eu-west-1"
  access_key = "§awsid#1§"
  secret_key = "§awssecret#1§"
}

variable "db_password" {
  default = "§pwph#1§"
}

resource "aws_instance" "app" {
  ami           = "ami-0abcd1234example"
  instance_type = "t3.small"
  private_ip    = "§privip#1§"
  tags = {
    Owner = "§email#1§"
  }
}`},
			"de": {`# Terraform für die Testumgebung
provider "aws" {
  region = "eu-central-1"
}

# Zugang des Deploy-Benutzers (nicht einchecken!)
variable "deploy_key" {
  default = "§awsid#1§:§awssecret#1§"
}

resource "aws_db_instance" "db" {
  instance_class = "db.t3.micro"
  password       = "§passwd#1§"
  address        = "§host#1§"
}`},
		}},
		bt{ID: "python_script", Dept: "eng", Tier: "confidential", N: 12, Fmts: fm("py"), Raw: true, Fr: F{
			"en-IN": {`#!/usr/bin/env python3
"""Nightly reconciliation of bank rows against the ledger."""
import os
import psycopg2

DSN = "§connstr§"

⟦ip.source_code|def reconcile_ledger_with_bank(ledger_rows, bank_rows, tolerance=0.01):⟧
    unmatched = []
    for row in bank_rows:
        hit = [l for l in ledger_rows if abs(l.amount - row.amount) <= tolerance]
        if not hit:
            unmatched.append(row)
    return unmatched

if __name__ == "__main__":
    conn = psycopg2.connect(DSN)
    print(len(reconcile_ledger_with_bank([], [])))`},
			"ja": {`# -*- coding: utf-8 -*-
# 在庫同期バッチ（社内用）
import requests

TOKEN = "§ghtoken§"

⟦ip.source_code|def sync_inventory_to_warehouse(items, endpoint):⟧
    for it in items:
        requests.post(endpoint, json=it, headers={"Authorization": "token " + TOKEN})`},
			"pl": {`# Skrypt rozliczeń - wersja 3
import json

KLUCZ = "§secret§"

⟦ip.source_code|def policz_premie_zespolu(wyniki, mnoznik):⟧
    return {k: v * mnoznik for k, v in wyniki.items()}`},
		}},
		bt{ID: "dev_readme_clean", Dept: "eng", Tier: "public", N: 15, Fmts: fm("md txt"), Fr: F{
			"en-US": {`# widget-sync
Command line tool that syncs widgets. Current release §ver§, build §build§.
## Quick start
Set your credentials in the environment. Example values only: AWS key §awsdoc§ and secret §awsdocsecret§ (these are the published sample keys), password §pwph§, test card §fixpan§.
Run against a local server at §loopback§. Default subnet mask §netmask§.
Example user: §phname§ <§phemail§>
Docs: https://§pubhost§/ - contact §rolemail§`},
			"ja": {`# widget-sync
ウィジェット同期ツール。現在のバージョン §ver§、ビルド §build§。
## 使い方
環境変数に認証情報を設定します。例の値のみ：パスワード §pwph§、テスト用カード §fixpan§。
ローカルサーバー §loopback§ に接続。サブネットマスク §netmask§
問い合わせ：§rolemail§`},
			"zh": {`# widget-sync
同步小部件的命令行工具。当前版本 §ver§，构建号 §build§。
## 快速开始
在环境变量中设置凭据。以下仅为示例：密码 §pwph§，测试卡号 §fixpan§。
本地服务器 §loopback§。子网掩码 §netmask§
联系方式：§rolemail§`},
		}},
		bt{ID: "api_docs_clean", Dept: "eng", Tier: "public", N: 12, Fmts: fm("md html txt"), Fr: F{
			"en-GB": {`# Payments API - examples
All examples use sandbox data.
POST /v1/charges with card §fixpan§ (provider test card) and key §stripetest§.
Response: {"id": "§uuid§", "customer": "§phname§", "email": "§phemail§"}
Webhook: §webhookdoc§
OID of the status MIB: §oid§`},
			"fr": {`# API de paiement - exemples
Les exemples utilisent des données de test.
POST /v1/charges avec la carte §fixpan§ (carte de test) et la clé §stripetest§.
Réponse : {"id": "§uuid§", "client": "§phname§", "courriel": "§phemail§"}`},
			"de": {`# Zahlungs-API - Beispiele
Alle Beispiele verwenden Testdaten.
POST /v1/charges mit Testkarte §fixpan§ und Testschlüssel §stripetest§.
Antwort: {"id": "§uuid§", "kunde": "§phname§", "mail": "§phemail§"}`},
		}},
		bt{ID: "firewall_config", Dept: "eng", Tier: "confidential", N: 9, Fmts: fm("txt"), Raw: true, Fr: F{
			"en-IN": {`! edge firewall, last change §date§
hostname fw-edge-1
interface Ethernet0/1
 ip address §privip#1§ §netmask#1§
 nameif inside
⟦network.device_config|access-list OUTSIDE_IN extended permit tcp any host §privip#2§ eq 443⟧
access-list OUTSIDE_IN extended deny ip any any log
snmp-server host inside §privip#3§ community §secret#1§
username admin password §passwd#1§ privilege 15`},
			"de": {`! Core-Switch Rechenzentrum
hostname sw-core-02
vlan 20
 name Verwaltung
⟦network.device_config|interface Vlan20 ip address §privip#1§ §netmask#1§⟧
ip route 0.0.0.0 0.0.0.0 §privip#2§
enable secret §passwd#1§`},
		}},
		bt{ID: "k8s_manifest_clean", Dept: "eng", Tier: "internal", N: 9, Fmts: fm("yaml"), Raw: true, Fr: F{
			"en": {`apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: web
          image: registry.example.com/web:§ver§
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: web-secrets
                  key: db-password
            - name: API_TOKEN
              value: "§secretph§"
            - name: BIND
              value: "§loopback§"
          # example only: password §pwph§ and image digest §sha256§`},
		}},
		bt{ID: "incident_postmortem", Dept: "eng", Tier: "confidential", N: 12, Fmts: fm("md txt docx"), Fr: F{
			"en-US": {`# Postmortem: reporting outage
Timeline (UTC): 02:10 alert from §host#1§ (§privip#1§); 02:25 §person#1§ paged, phone §phone#1§; 03:05 failover to §host#2§ (§privip#2§).
Root cause: disk filled by a runaway job. Customer impact: reports delayed for 90 minutes.
Action items: §person#2§ to add disk alerts; §person#1§ to rotate the shared password §passwd#1§ that was pasted into the incident channel.`},
			"sv": {`# Efterhandsanalys: driftstopp
02:10 larm från §host#1§ (§privip#1§); 02:25 ringde vi §person#1§ på §phone#1§; 03:05 växlade vi över till §host#2§.
Orsak: disken var full. Åtgärd: §person#2§ lägger till larm. Lösenordet §passwd#1§ i chatten ska bytas.`},
		}},
		bt{ID: "app_log", Dept: "eng", Tier: "confidential", N: 12, Fmts: fm("log"), Raw: true, Fr: F{
			"en-GB": {`2025-03-04T08:01:12Z INFO  login ok user=§user#1§ ip=§ip#1§ ua="Mozilla/5.0"
2025-03-04T08:01:15Z INFO  GET /account/profile 200 user=§user#1§
2025-03-04T08:02:40Z WARN  login failed user=§user#2§ ip=§ip#2§ attempts=3
2025-03-04T08:03:02Z ERROR payment timeout order=§order§ session=§uuid§
2025-03-04T08:05:44Z INFO  password reset mail sent to §email#3§
2025-03-04T08:06:01Z DEBUG health check ok from §loopback§ release §build§`},
			"de": {`2025-03-04 08:01:12 INFO  Anmeldung erfolgreich Benutzer=§user#1§ IP=§ip#1§
2025-03-04 08:02:40 WARN  Anmeldung fehlgeschlagen Benutzer=§user#2§ IP=§ip#2§
2025-03-04 08:05:44 INFO  Passwort-Reset an §email#3§ gesendet
2025-03-04 08:06:01 DEBUG Healthcheck von §loopback§`},
		}},
		bt{ID: "env_file", Dept: "eng", Tier: "restricted", N: 9, Fmts: fm("env"), Raw: true, Fr: F{
			"en": {`# production settings - do not commit
APP_ENV=production
DATABASE_URL=§connstr§
STRIPE_KEY=§stripe§
OPENAI_API_KEY=§aikey§
SESSION_SECRET=§secret§
SMTP_PASSWORD=§passwd§
# sample values from the docs:
EXAMPLE_KEY=§secretph§`},
		}},
		bt{ID: "vpn_onboarding_email", Dept: "eng", Tier: "confidential", N: 12, Fmts: fm("eml txt md"), Fr: F{
			"en-IN": {`# Your VPN access
Hi §person#1§,
your account is §user#1§ and your temporary password is §passwd#1§ - you must change it on the first login. Connect to §host#1§.
If it fails call the helpdesk on §rolephone§.
§person#2§, IT`},
			"de": {`# Ihr VPN-Zugang
Guten Tag §person#1§,
Benutzername §user#1§, vorläufiges Passwort §passwd#1§ (bitte sofort ändern). Server: §host#1§.
Bei Problemen: Helpdesk §rolephone§.`},
			"it": {`# Il tuo accesso VPN
Ciao §person#1§, utente §user#1§, password temporanea §passwd#1§ da cambiare al primo accesso. Server §host#1§.`},
		}},
		bt{ID: "support_thread_token", Dept: "support", Tier: "restricted", N: 16, Fmts: fm("eml mbox txt md"), Fr: F{
			"en-US": {`# Ticket thread - API calls failing
§person#1§ wrote: we get 401 on every call since Monday.
§person#2§ (support) wrote: can you paste the request?
§person#1§ wrote: sure: curl -H "Authorization: Bearer §jwt§" https://api.example.com/v2/orders
§person#2§ wrote: that token has expired, please generate a new one. And please do not paste live tokens in tickets.`},
			"de": {`# Ticket - Schnittstelle liefert 403
§person#1§ schrieb: Seit gestern bekommen wir 403.
§person#2§ (Support) schrieb: Bitte schicken Sie den Aufruf.
§person#1§ schrieb: git clone https://§person#1§:§ghtoken§@git.example.com/team/app.git funktioniert auch nicht.
§person#2§ schrieb: Bitte Token widerrufen, es steht jetzt im Ticket.`},
			"ja": {`# チケット - Slack 連携が動かない
§person#1§：連携が昨日から止まっています。
§person#2§（サポート）：設定を貼ってください。
§person#1§：SLACK_BOT_TOKEN=§slacktoken§ です。
§person#2§：トークンは再発行してください。`},
		}},
		bt{ID: "service_account_file", Dept: "eng", Tier: "restricted", N: 6, Fmts: fm("json"), Raw: true, Fr: F{"en": {`§gcpsa§`}}},
		bt{ID: "deploy_key_file", Dept: "eng", Tier: "restricted", N: 6, Fmts: fm("pem key"), Raw: true, Fr: F{"en": {`§pem§`}}},
		bt{ID: "ansible_vars", Dept: "eng", Tier: "restricted", N: 9, Fmts: fm("yaml"), Raw: true, Fr: F{
			"en": {`all:
  hosts:
    app1:
      ansible_host: §privip#1§
      ansible_user: deploy
      ansible_password: "§passwd#1§"
    db1:
      ansible_host: §host#1§
  vars:
    ntp_server: pool.ntp.example
    backup_token: "§secretph§"`},
		}},
		bt{ID: "schema_only_clean", Dept: "eng", Tier: "internal", N: 9, Fmts: fm("sql"), Raw: true, Note: "schema without data", Fr: F{
			"en": {`-- schema of the customer service, version §ver§
CREATE TABLE customers (
  id uuid primary key,
  full_name text not null,
  email text,
  date_of_birth date,
  card_number text,
  iban text
);
-- example row used in the docs: §phname§, §phemail§, card §fixpan§
CREATE INDEX customers_email_idx ON customers (email);
-- sample rows are loaded from fixtures at test time`},
		}},
		bt{ID: "nginx_conf_clean", Dept: "eng", Tier: "internal", N: 9, Fmts: fm("txt"), Raw: true, Fr: F{
			"en": {`server {
    listen 80;
    server_name §pubhost§;
    location / {
        proxy_pass http://§loopback§:8080;
    }
    allow §netmask§;
    # build §build§, oid §oid§
}`},
		}},
		bt{ID: "test_fixtures_clean", Dept: "eng", Tier: "internal", N: 12, Fmts: fm("json yaml txt"), Raw: true, Note: "unit test fixtures with invented sample values", Fr: F{
			"en": {`{
  "users": [
    {"name": "§phname§", "email": "§phemail§", "ssn": "§fixssn§", "card": "§fixpan§"},
    {"name": "§phname§", "email": "§phemail§", "ssn": "§fixssn§", "card": "§fixpan§"}
  ],
  "version": "§ver§",
  "api_key": "§secretph§"
}`},
		}},
		bt{ID: "cron_backup_script", Dept: "eng", Tier: "restricted", N: 9, Fmts: fm("sh"), Raw: true, Fr: F{
			"en": {`#!/bin/sh
# nightly backup to the bucket
export AWS_ACCESS_KEY_ID=§awsid#1§
export AWS_SECRET_ACCESS_KEY=§awssecret#1§
export PGPASSWORD='§passwd#1§'
pg_dump -h §host#1§ -U backup app | gzip > /var/backups/app.sql.gz
aws s3 cp /var/backups/app.sql.gz s3://example-backups/nightly/`},
		}},
		bt{ID: "snmp_inventory", Dept: "eng", Tier: "internal", N: 9, Fmts: fm("txt md"), Fr: F{
			"en": {`# Switch inventory
| Device | Address | MAC | OID root |
| §host#1§ | §privip#1§ | §mac#1§ | §oid#1§ |
| §host#2§ | §privip#2§ | §mac#2§ | §oid#2§ |
Mask used everywhere: §netmask§. Management VLAN gateway §privip#3§.`},
		}},
	)
}
