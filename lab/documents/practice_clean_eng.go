package documents

// Files with nothing sensitive in them, from software and infrastructure:
// hashes, identifiers, versions, documented test values and manuals.
func init() {
	prPlain("release_notes", "eng", "public", "md", 13, "en-US", `# Release §ver§

## Fixed

«3-8
- ‹Crash|Leak|Timeout|Wrong total› in the ‹export|sync|scheduler› path (commit §githash§, request §uuid§).
»

## Upgrade

Pull image §pr_digest§ and restart. Build §build§. Thanks to everyone who reported issues.`)

	prPlain("package_lock", "eng", "internal", "json", 13, "en-US", `{
  "name": "‹storefront|gatehouse|ledger-ui›",
  "lockfileVersion": 3,
  "packages": {
«6-18
    "node_modules/‹left|right|date|grid|color|queue›-‹kit|utils|core|lite›-§num§": {
      "version": "§ver§",
      "integrity": "sha512-§pr_hash§",
      "resolved": "https://registry.example.org/p/§githash§"
    },
»
    "node_modules/end": { "version": "1.0.0" }
  }
}`)

	prPlain("build_log", "eng", "internal", "log", 13, "en-GB", `[‹build|ci|release›] agent=runner-‹3|8|12› job §uuid§ commit §githash§
«15-50
[‹00:01|02:44|07:19›] ‹compile|link|test|upload› ‹pkg/ledger|pkg/api|web/table› ‹ok|ok|cached› in ‹0.4|3.1|12.9›s sum §pr_hash§
»
artifact app-§build§.tar.gz digest §pr_digest§
result: ‹SUCCESS|SUCCESS|UNSTABLE›`)

	prPlain("request_log_ids", "eng", "internal", "ndjson", 12, "en-US", `«12-40
{"ts":"2025-0‹2|5|8›-1‹1|4|7›T0‹3|9›:2‹0|4›:11Z","lvl":"info","route":"/v1/‹orders|items|health›","status":‹200|201|404›,"ms":§num§,"request_id":"§pr_reqid§","trace":"§githash§","order":"§pr_order§","client":"mobile/§ver§"}
»`)

	prOne("admin_manual_signin", "eng", "public", "en-US", 13, prWide, `# Signing in to the console

1. Open https://console.example.com.
2. Enter your work address and your ⟦~credential.password~the word password in a manual|password, at least twelve characters long⟧.
3. Approve the prompt on your phone.

⟦~credential.password~instructions about passwords, with a placeholder|To reset a password, choose "Forgot password" and follow the link. Never write it down.⟧

The default in the example file is password: ⟦~credential.password~placeholder in an example|<your-password-here>⟧.`)

	prOne("api_reference", "eng", "public", "en-GB", 13, []string{"md", "html", "pdf", "txt"}, `# Payments sandbox

Use the published test card §pr_testpan§ with any future date. A declined example is §badpan§.

| Field | Example |
| order_id | §pr_order§ |
| idempotency_key | §uuid§ |
| client_ip | §pr_docip§ |
| email | §phemail§ |

Set the key as Authorization: Bearer <API_KEY>. Placeholders such as sk_test_xxxx are not keys.`)

	prPlain("unit_test_fixtures", "eng", "internal", "py", 13, "en-US", `"""Fixtures for the checkout tests. Nothing here is real."""

CARDS = ["§fixpan§", "§fixpan#2§"]
BROKEN_CARD = "§badpan§"
SSN_PLACEHOLDER = "§fixssn§"
BUYER = {"name": "§phname§", "email": "§phemail§", "ip": "§pr_docip§"}
PASSWORD_PLACEHOLDER = "changeme"
API_KEY = "test-key-not-a-secret"
SNAPSHOT = "§pr_hash§"


§!ip.source_code:def order_ids() -> list[str]:§
    return ["§pr_order§", "§pr_order#2§", "§uuid§"]`)

	prPlain("env_example", "eng", "internal", "env", 12, "en-US", `# copy to .env and fill in; real values come from the vault
APP_ENV=development
APP_VERSION=§ver§
DATABASE_URL=⟦~credential.connection_string~connection string with placeholders instead of a secret|postgres://USER:PASSWORD@localhost:5432/app⟧
API_KEY=
AWS_ACCESS_KEY_ID=your-key-id
SECRET_KEY=⟦~credential.generic_secret~placeholder in an example|<generate-one>⟧
IMAGE=§pr_digest§
SUPPORT_EMAIL=§rolemail§`)

	prPlain("helm_values_public", "eng", "internal", "yaml", 12, "en-GB", `image:
  repository: registry.example.com/‹shop|ledger›
  digest: "§pr_digest§"
  tag: "§build§"
replicaCount: ‹2|3|5›
existingSecret: ‹shop-credentials|db-auth›
passwordKey: password
ingress:
  host: ‹shop|www›.example.com
annotations:
  checksum/config: "§pr_hash§"
  release-id: "§uuid§"`)

	prPlain("sbom_export", "security", "internal", "json", 12, "en-US", `{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:§uuid§","components":[
«5-15
 {"name":"‹zlib|openssl|libxml|curl|sqlite›","version":"§ver§","hashes":[{"alg":"SHA-256","content":"§pr_hash§"}]},
»
 {"name":"app","version":"§build§"}]}`)

	prPlain("git_log_export", "eng", "internal", "txt", 12, "en-GB", `«6-20
§githash§ (‹tag|HEAD|origin›) ‹Bump|Fix|Refactor|Document› ‹parser|cache|retry|schema› (§num§)
»`)

	prPlain("hardware_inventory_dump", "eng", "internal", "txt", 12, "en-US", `Rack ‹R04|R11› inventory, scanned §date§

«4-14
U‹02|09|17|31›  model PX-‹440|920›  serial §pr_serial§  asset §pr_asset§  bios §ver§  part §pr_partno§
»

All service tags verified against the purchase record §pr_order§.`)

	prPlain("openapi_spec_excerpt", "eng", "public", "yaml", 12, "en-US", `openapi: 3.1.0
info:
  title: ‹Catalogue|Booking|Dispatch› API
  version: "§ver§"
  contact:
    email: §rolemail§
paths:
  /login:
    post:
      summary: Exchange a username and password for a session
      requestBody:
        content:
          application/json:
            example: {username: "⟦~personal.username~example account in documentation|jdoe⟧", password: "⟦~credential.password~placeholder in an example|<password>⟧"}
  /items/{id}:
    parameters:
      - name: id
        example: "§uuid§"`)

	prOne("architecture_overview_public", "eng", "public", "en-GB", 12, prSlide, `# How the ‹ordering|booking› service fits together

- Edge: two load balancers, documentation address §pr_docip§ in this diagram.
- Core: services written in Go, version §ver§.
- Storage: one database, nightly backups.

## Names we use

The new scheduler is called §pr_team§; the queue is §pr_team#2§.

## Security notes

Secrets live in the vault. Nobody types a ⟦~credential.password~passwords mentioned as a topic|password or private key into chat⟧.`)

	prOne("support_macro_library", "support", "internal", "en-US", 13, prNotes, `# Reply macros

## Order status

Hi [FIRST NAME], your order [ORDER] shipped with tracking [TRACKING]. Orders look like §pr_order§; tracking like §ups§.

## Card trouble

Please do not send us the full number. We only need the last four digits, shown as §pr_masked§.

## Sign-off

The team at §org§, §pr_rolebox§, §pr_hotline§`)

	prOne("device_user_manual", "telecom", "public", "de", 12, prWide, `# Router ‹FX|NT›-‹400|900›, Kurzanleitung

Seriennummer auf dem Gehäuse (Beispiel: §pr_serial§). Aktuelle Firmware §build§.

Öffnen Sie die Weboberfläche und vergeben Sie ein neues ⟦~credential.password~the word password in a manual|Kennwort mit mindestens zehn Zeichen⟧.

Hotline: §pr_hotline§ · §rolemail§`)

	prPlain("vulnerability_scan_summary", "security", "internal", "csv", 12, "en-US", `cve,package,installed,fixed,digest
«6-18
CVE-20‹23|24|25›-‹1188|20417|33901|4410›,‹openssl|glibc|expat|nginx›,§ver§,§ver#2§,§pr_digest§
»`)

	prOne("translation_strings", "eng", "internal", "ja", 11, []string{"txt", "md"}, `# 画面の文言（翻訳用）

- ログイン画面：「メールアドレスと⟦~credential.password~the word password as interface text|パスワードを入力してください⟧」
- 例の利用者：§phemail§
- 注文番号の例：§pr_order§
- バージョン §ver§`)

	prOne("warehouse_manual_zh", "logistics", "internal", "zh", 11, prNotes, `# 仓库操作说明

扫描货位条码后扫描商品条码（示例：§pr_gtin§）。序列号示例 §pr_serial§。

系统版本 §ver§。问题请发送至 §pr_rolebox§。`)

	prOne("energy_tariff_sheet", "energy", "public", "pt", 11, prWide, `# Tarifário ‹2025|2026›

| Plano | Código | Preço mensal |
| Casa | §sku§ | §money§ |
| Comércio | §sku#2§ | §money§ |

Loja: §pr_shopaddr§. Linha de apoio: §pr_hotline§. E-mail: §rolemail§`)

	prOne("meter_reading_route", "energy", "internal", "en-GB", 12, prSheet, `# Meter reading round ‹North|East|Harbour›

| Stop | MPRN-style reference | Meter serial | Read |
«4-12
| §num§ | §pr_meter§ | §pr_serial§ | §num§§num§ |
»

Round starts at the depot, §pr_shopaddr§. Commercial premises only; report locked cupboards to §pr_rolebox§.`)
}
