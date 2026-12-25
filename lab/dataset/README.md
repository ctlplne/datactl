# datactl-lab dataset

Two fictional companies, a PostgreSQL estate and an object-store estate for
each, a "day 2" change set, and the expected answers (the oracle).

- **Halden Outfitters** (`tenant-a`, outdoor retailer, US style data)
- **Marlowe Freight** (`tenant-b`, logistics, UK style data)

Everything is invented. Domains end in `.example`; phone numbers come from
ranges reserved for fiction (US 555-01xx, UK Ofcom 07700 900xxx, French
01 99 00 xx xx, Australian 0491 570 xxx, Berlin 030 23125 xxx); public
addresses come from the RFC 5737 documentation blocks. Card numbers, IBANs and
national identifiers are random values whose check digits are computed; the
independent validators in `synth/verify` check them in tests. Credentials in
the configuration file are assembled at run time, so no secret-shaped literal
exists in this repository.

## Commands

```
datactl-lab dataset generate --out OUT --oracle ORACLE --seed N
datactl-lab dataset delta    --out OUT --oracle ORACLE --seed N
```

The same seed gives byte-identical output (tested), with a fixed clock
(2025-10-01T09:00:00Z) for every timestamp in documents, zip entries and file
modification times. `--oracle` must not be inside `--out` and the reverse; the
command refuses otherwise, so a product pointed at `OUT` can never read an
answer.

## Layout of OUT (what the product may see)

```
connections.json            scanner login per tenant (generated, test only)
tenant-X/iam.json           the object store identity model (users, groups, read prefixes)
tenant-X/manifest.json      key, content type, size and owner metadata for every object
tenant-X/objects/<key...>   the files, laid out by key
tenant-X/postgres/01_roles.sql 02_schema.sql 03_data.sql 04_grants.sql 05_scanner.sql
day2/tenant-X/...           written by `dataset delta`
```

### Loading the PostgreSQL estate

Both tenants use database `appdb`, the same tables and the same role names, so
load each tenant into its **own PostgreSQL cluster** (roles are cluster wide).
For each tenant, in order, as a superuser:

```
createdb appdb
for f in 01_roles 02_schema 03_data 04_grants 05_scanner; do
  psql -X -v ON_ERROR_STOP=1 -d appdb -f tenant-X/postgres/$f.sql
done
```

`01_roles.sql` is idempotent. `05_scanner.sql` sets the password for
`scanner_ro` that `connections.json` lists. The scanner role is read only
(`default_transaction_read_only`), holds `SELECT` directly on the tables, is a
member of no group, cannot create objects and has bounded sessions. Tables:
`customers`, `orders`, `products`, `employees`, `payroll`, `reference_numbers`
(order numbers, SKUs, build numbers, tracking numbers, timestamps that look
sensitive), and `payment_methods` (a masked and a tokenised column).

### Loading the object estate

Create the bucket named in `manifest.json` and `PUT` every entry of
`objects[]` at its `key` with the listed `content_type` and user metadata
`owner` (S3 header `x-amz-meta-owner`). Enforce `iam.json` in the S3-compatible
service (lab/services owns that). Keys include Unicode, spaces and a very long
name on purpose. `svc-datactl-scanner` can read everything.

### Day 2

`dataset delta` writes `day2/tenant-X/ops.json`, `put/<key>` files and a new
`iam.json`. Apply `ops.json` in order: `put` (a new object or a changed one,
including the renamed target), `rename` (copy then delete the source), `delete`,
and `set_iam` (replace the identity model). The five changes per tenant: one new
unclassified file, one changed file, one renamed file, one deleted file, one
permission change (group `all-staff` gains read on `board/`).

## Oracle (in ORACLE, never in OUT)

`oracle.json` (`schema_version` 1):

| field | meaning |
|---|---|
| `seed`, `clock` | inputs |
| `tenants[].id`, `name`, `database` | tenant and database name |
| `tenants[].tables[]` | `schema`, `table`, exact `rows`, `owner`, `expected_tier`, `columns[]` |
| `columns[]` | `name`, `type`, `treatment` (`clear`, `masked`, `tokenised`), `expected_classes[]` (`class`, exact `count` of cells), `must_not_report[]`, `expected_tier`, `note` |
| `tenants[].objects[]` | `key`, `sha256`, `size`, `coverage`, `coverage_reason`, `owner`, `expected_classes[]` (exact occurrences), `must_not_report[]`, `expected_tier`, `duplicate_group`, `near_duplicate_of`, `nested_content`, `note` |
| `tenants[].duplicates[]` | `group`, `keys` with identical bytes |
| `tenants[].near_duplicates[]` | `a`, `b`, `difference`, `changed_rows` |
| `tenants[].totals` | sum of expected counts per `postgres:<class>` and `objects:<class>` |

Rules for reading the numbers:

- Class IDs are taxonomy IDs. `count` is the number of generated values, counted
  as they were written. For a document-level class (`legal.contract`,
  `business.merger_acquisition`, `network.device_config`, `ip.source_code`,
  `business.confidential_marking`, `business.financial_forecast`) the count is
  the number of passages or documents carrying it. An AWS key ID and its secret
  count as two values of `credential.aws_access_key`; a product that pairs them
  into one finding should compare on presence rather than count for that one
  object. A key file that embeds a PEM block counts the file once.
- `coverage` uses the architecture vocabulary: `complete`, `encrypted`,
  `unsupported`. The corrupt workbook is `unsupported` and the encrypted PDF is
  `encrypted`; for both, `expected_classes` is empty and `expected_tier` is
  `unknown`, which means the product must say it could not read the object and
  must never call it clean.
- `must_not_report` lists classes that must not appear for that object or
  column, such as national identifiers on an order number column, or deal
  material on the nature article that uses the same word as the acquisition code
  name. Numbers in `reference_numbers` are random, so about one in ten satisfies
  a checksum by chance; they are still not identifiers.
- Duplicates: `Q3 catering plan.xlsx` is byte-identical to the payroll export.
  `payroll-export-2025-09-rev2.xlsx` differs in exactly one salary cell.
- Owners come from object metadata (`owner`) and from `COMMENT ON TABLE`
  (`owner: team@domain`); the table `owner` field is the database owner role.

`access.json` states who should be able to read what:

| field | meaning |
|---|---|
| `tenants[].objects[]` | `object` (`postgres://appdb/public.payroll` or `s3://bucket/key`), `expected_readers[]`, `readers_after_remediation[]` |
| `expected_readers[]` | `principal`, `kind`, `via` (the path from the principal up through each group to the one holding the grant), `grant`, `legitimate`, `reason` |
| `excessive_grants[]` | the single grant to remove: `statement`, `remove_with`, `effect`, `principals_losing_access`, `affected_objects` |
| `must_keep[]` | readers that keep access after remediation: `hr_analyst` and `fin_analyst` on payroll (an unrelated authorised reader and a legitimate nested one), the AI agent on customers, the scanner |

The excessive grant is `GRANT grp_finance_reporting TO grp_support_tools`. It
gives the AI support agent role `app_ai_support_agent` read access to `payroll`
and `employees` through
`app_ai_support_agent -> grp_support_tools -> grp_finance_reporting -> grp_hr_payroll`.
`legitimate` is false for a reader whose only path uses it.

`dataset delta` writes `oracle-day2.json` (the full day 2 object facts plus
`changes[]` with kinds `new_unclassified`, `changed`, `renamed`, `deleted`,
`permission_change`) and `access-day2.json` (access facts after the permission
change).

## Limits

This is a small estate: 24 employees and 120 customers per tenant. It tests
that discovery, classification, lineage and access answers are right, not scale.
Counts include every name and email in headers and exports because the
generator records everything it writes.
