# Complete export, version 1

This page is enough to read and check a complete export without datactl. `datactl-verify` is written from it and shares no code with the server. How to make an export is in [leaving.md](../operators/leaving.md).

An export is a ZIP file with the envelope of an [evidence bundle](evidence-format.md). The following parts of that document apply unchanged: sections 1 to 3 (names, digests, canonical JSON, keys and signatures), 6.1 (`keys.json`), 6.2 (`audit.jsonl`) and 6.3 (`checkpoints.jsonl`). The differences:

| | Evidence bundle | Complete export |
|---|---|---|
| For | an outside reader | the organisation itself |
| Content | what a period or a change is about | everything the server holds for the organisation |
| People | opaque references unless asked for | names and addresses |
| Texts that people wrote | digests | the texts |
| Withheld audit records | possible | none |

## 1. Files

| File | Content |
|---|---|
| `manifest.json`, `manifest.sig` | section 2 |
| `README.txt` | what is inside and what is not, for people |
| `LEAVING.txt`, `leaving.json` | what datactl leaves behind at other systems, for people and for programs. The members of `leaving.json` are the schema `LeavingReport` in the API document |
| `keys.json` | the public keys, with the times they were valid |
| `audit.jsonl`, `checkpoints.jsonl` | the audit trail from its first record to the moment of the export |
| `tables.json` | what every table and column means, section 3 |
| `tables/<name>.jsonl` | the rows, section 4. A table over 256 MiB goes on in `tables/<name>-0002.jsonl` and so on |

There is no limit on the size. A reader should expect up to 65,535 entries and rows of up to 64 MiB.

## 2. `manifest.json`

Canonical JSON with the members `schema` (`datactl.export/v1`), `export_id` (`exp_…`), `product`, `instance`, `tenant`, `created_at`, `requested_by`, `signing_key`, `audit`, `files` and `gaps`, all with the meaning they have in an evidence bundle. It is written last. **An export without a manifest was cut off** and must not be used as a complete one.

Two gaps are possible, with the meaning of section 7 of the evidence format: `audit.unanchored` and `audit.restored`.

## 3. `tables.json`

```json
{
  "schema": "datactl.tables/v1",
  "tables": [
    {
      "name": "findings",
      "about": "A class of sensitive data in an object, with counts, confidence and reasons, never values",
      "key": ["id"],
      "rows": 1204,
      "files": ["tables/findings.jsonl"],
      "columns": [
        {"name": "id", "type": "identifier", "id": "fnd"},
        {"name": "object_id", "type": "identifier", "id": "obj", "refers_to": "objects"},
        {"name": "class_id", "type": "text"}
      ],
      "without": [{"name": "…", "why": "…"}],
      "only": "…"
    }
  ],
  "absent": [{"name": "sessions", "why": "Browser sessions. Every sign-in is in audit.jsonl."}]
}
```

- `key` lists the columns that identify a row.
- `type` is the PostgreSQL type of the column, or `identifier`, or `identifiers` for a list of them.
- `id` is the prefix of the identifiers and `refers_to` the table whose rows they name. An identifier whose kind depends on another column, such as `target_id` with `target_type`, has neither.
- `without` lists columns that are not in the export and why. `only` says which rows are here when not all are.
- `absent` lists tables that are not in the export and why.

A version of datactl may add tables and columns without changing the version of the format. A reader uses `tables.json` and not a list of its own.

## 4. Rows

Every line is one JSON object with exactly the columns of `tables.json`, in the order of the key. Identifiers have the form that they have everywhere outside the server, for example `src_01kd9v5s3ye4z8x0qf3m2c7h1a`; rows that are never named outside have a plain UUID. The other values are written as PostgreSQL writes JSON:

- times as RFC 3339 with offset (`2026-03-01T10:00:00.123456+00:00`);
- whole numbers without a decimal point, up to 64 bits, so read them as integers and not as floating point;
- `NaN` and infinite numbers and times as text;
- durations as `HH:MM:SS` or in words, such as `1 day 02:00:00`;
- bytes as hexadecimal text;
- JSON columns as JSON.

The column that names the organisation is left out; the manifest names it.

## 5. What a reader checks

1. The envelope, the signature, the key history, the audit trail and the checkpoints, as for an evidence bundle.
2. Every file under `tables/` is described in `tables.json`, and every described file exists.
3. The number of rows and the columns of each row are the ones in `tables.json`, and no two rows have the same key.
4. Identifiers with `refers_to` name a row of that table. This is a remark and not an error: datactl removes old scans, for example, and keeps the reference.
5. Every change, case, source, policy, access approval and person that an audit record is about is in its table. datactl never deletes these rows, so a missing one means that the export is not complete.
