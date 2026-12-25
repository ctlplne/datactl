# Evidence bundle format `datactl.evidence/v1`

An evidence bundle is a ZIP file that lets an auditor reconstruct what datactl recorded and check it without the datactl server, its database or its code. This document is the whole contract. A verifier written from it alone, in any language, must reach the same verdict as `datactl-verify`. The reference verifier in `cmd/datactl-verify` uses only the Go standard library and was written from this text, not from the server code.

Words in capitals have their usual meaning: MUST, MUST NOT, MAY.

## 1. What is trusted

A reader trusts exactly one thing: an Ed25519 public key that the reader obtained **outside the bundle** (section 3). Everything else is checked against it.

- The manifest is signed with the key of purpose `evidence-manifest`. The manifest lists the SHA-256 digest of every other file, so a valid manifest signature covers the whole bundle.
- `keys.json` is one of those files. The signer therefore vouches for the key history in it, including the key of purpose `audit-checkpoint`. A reader MAY also be given the audit key directly; that is stronger.
- A key found inside a bundle never makes that bundle valid. A bundle signed by a key the reader does not hold has an **unknown signer**, and the verdict is never "valid".

## 2. Conventions

**Text.** Every JSON file is UTF-8 without a byte order mark. `README.txt` is UTF-8 text.

**Canonical JSON.** Records and the manifest are written in the canonical form of RFC 8785 with the following exact rules, so that equal values give equal bytes:

1. No white space outside strings.
2. Object members are sorted by name, comparing the names as sequences of UTF-16 code units. A name MUST NOT occur twice in one object; a document with a duplicate name is invalid.
3. Arrays keep their order.
4. Strings are written as UTF-8. Only these escapes are used: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` with lower-case hexadecimal for the other code points below U+0020. Every other code point, including `/`, U+007F and U+2028, is written as itself.
5. `true`, `false` and `null` are written in lower case.
6. A number that is an integer with an absolute value below 2^53 is written as decimal digits with no sign for zero, no leading zeros and no exponent. Every other number is converted to an IEEE 754 double and written as the ECMAScript `Number::toString` of that double (shortest digits that round-trip; exponent form below 1e-6 and from 1e21). A number that is not finite is invalid. Records in this format use integers below 2^53 and strings for everything else, so only integers occur in practice.
7. Nesting deeper than 128 levels is invalid.

To canonicalise a document a reader parses it, rejects duplicates, and writes it again by these rules.

**JSON Lines (`*.jsonl`).** Each line is one canonical JSON object followed by a single `\n` (U+000A). There are no empty lines, no `\r` and no trailing data after the last `\n`. An empty file has zero lines. A line is at most 4 MiB.

**Digests.** A file digest is the text `sha256:` followed by 64 lower-case hexadecimal digits of the SHA-256 of the file's exact bytes. A chain hash is the same 64 digits without the prefix.

**Times.** RFC 3339 in UTC with a `Z` suffix. Event, checkpoint, manifest and key times have exactly six fractional digits (`2026-03-14T09:30:15.123456Z`). A reader parses any RFC 3339 time.

**Identifiers.** Opaque text with a type prefix: `ten_` tenant, `usr_` person, `svc_` service, `aud_` audit event, `chg_` change, `src_` source, `evd_` export, `mem_` and `agr_` permissions. Readers MUST treat them as opaque strings.

## 3. Keys

**Public key text.** `ed25519:<purpose>:<base64>` where `<base64>` is the standard alphabet with padding of the 32-byte raw public key. Surrounding white space is ignored. The purpose is one of:

| Purpose | Signs |
|---|---|
| `evidence-manifest` | `manifest.json` |
| `audit-checkpoint` | audit checkpoint statements |

A key is never used for two purposes.

**Key ID.** The first 8 bytes of SHA-256 over (the purpose text, one `0x00` byte, the 32 raw key bytes), as 16 lower-case hexadecimal digits.

**Signature input.** Ed25519 (RFC 8032, pure) over the bytes: the ASCII text `datactl/<purpose>/v1`, one `0x00` byte, then the message. The purpose prefix keeps a signature made for one purpose from verifying for another.

**Key files for readers.** `datactl-verify --key` reads a file with one key text per line; empty lines and lines that start with `#` are ignored. A key may also be given directly as text.

**Validity.** `keys.json` (section 6.1) records, for each key, `created_at`, optionally `retired_at` (a newer key replaced it) and optionally `revoked_at` (the key must not be trusted from then on). A key was valid to sign at time *t* when all of these hold, with a tolerance of 5 minutes for clock differences between the signing server and its database:

- *t* is not earlier than `created_at` minus 5 minutes;
- there is no `retired_at`, or *t* is not later than `retired_at` plus 5 minutes;
- there is no `revoked_at`, or *t* is earlier than `revoked_at`.

The time *t* is `created_at` of the manifest for the manifest signature, and `at` of the statement for a checkpoint. The key history lives inside the bundle, so the validity check catches misuse and mistakes by an honest server. It cannot stop the holder of a stolen old key, who can write any history; a revoked key must therefore be removed from the reader's key list.

## 4. Archive

A standard ZIP file (store or deflate, no encryption, no multi-disk). Entry names:

- are relative, use `/` only, contain no empty, `.` or `..` segment, no `\`, no control character and no leading `/`;
- consist of the characters `A-Z a-z 0-9 . _ -` and at most one `/`; each segment starts with a letter or digit;
- are unique, also when compared without regard to case;
- are not directories.

Allowed entries: `manifest.json`, `manifest.sig`, and every file listed in the manifest. Nothing else. Entries MAY come in any order.

**Limits a reader enforces.** A bundle that exceeds one is invalid. At most 1,024 entries; each entry at most 1 GiB uncompressed and the total at most 4 GiB; when an entry is larger than 1 MiB uncompressed, its uncompressed size is at most 100 times its compressed size; the manifest is at most 16 MiB. The server stays well below these (section 9). A reader reads at most the declared size of an entry plus one byte, so a header that understates the size cannot cause unbounded reading.

## 5. `manifest.json` and `manifest.sig`

`manifest.json` is canonical JSON:

| Member | Meaning |
|---|---|
| `schema` | `datactl.evidence/v1`. A reader refuses other values as unsupported. |
| `export_id` | `evd_…` |
| `product` | `{"name":"datactl","version":"…"}` of the server that built it |
| `instance` | Identifier of the installation |
| `tenant` | `ten_…` The only tenant whose data may appear; every record names it or is tied to it |
| `created_at` | When the manifest was signed |
| `requested_by` | Opaque reference of the person or service that asked |
| `scope` | `{"kind":"range","from":<time or null>,"to":<time>}` or `{"kind":"changes","changes":["chg_…"],"related":["chg_…"]}` where `related` lists changes added because they reverse or are reversed by a requested one |
| `restricted` | `true` when the requester could see only some sources or sites; records outside that scope are withheld and gaps say so |
| `people` | `{"names_included":false}`. `true` only when the requester asked for names; then `people.json` exists and change plans are included in full |
| `signing_key` | Key ID of the signature |
| `audit` | `{"events":N,"first_seq":N,"last_seq":N,"first_prev":"<64 hex>"}`. `events` counts lines of `audit.jsonl` (events and withheld stubs). With no events all numbers are 0 and `first_prev` is `""` |
| `files` | List of files, sorted by `name`, see below |
| `gaps` | List of declared gaps, see section 7 |
| `limits` | The numeric limits the server applied (informative) |

Each member of `files`:

| Member | Meaning |
|---|---|
| `name` | Entry name |
| `digest` | File digest (section 2) |
| `size` | Size in bytes |
| `records` | Number of lines (`*.jsonl`), keys (`keys.json`), people (`people.json`), 1 (`policies/*.json`), 0 (`README.txt`) |
| `schema` | Record schema, or `text/plain` for `README.txt` |

`manifest.json` and `manifest.sig` are not listed. `README.txt`, `keys.json`, `audit.jsonl`, `checkpoints.jsonl`, `changes.jsonl` and `decisions.jsonl` are always listed, even when empty. Other packages add files; a reader reports a file whose schema it does not know and checks its digest, size and line count only.

`manifest.sig` is canonical JSON:

```json
{"algorithm":"ed25519","key_id":"<16 hex>","purpose":"evidence-manifest","schema":"datactl.signature/v1","signature":"<base64>"}
```

The signature is over the exact bytes of `manifest.json` (section 3). `key_id` must be the ID of the key that signed.

## 6. Files

### 6.1 `keys.json` (`datactl.keys/v1`)

One canonical JSON document, not lines:

```json
{"keys":[{"created_at":"…","id":"<16 hex>","public_key":"ed25519:<purpose>:<base64>","purpose":"audit-checkpoint","retired_at":"…","revoked_at":"…"}],"schema":"datactl.keys/v1"}
```

`retired_at` and `revoked_at` are absent when not set. Keys are sorted by `created_at`, then `id`. Only purposes `audit-checkpoint` and `evidence-manifest` appear. For each key `id` and `purpose` must agree with `public_key`. `records` is the number of keys. The key that signed the manifest and the key of every checkpoint must be listed.

### 6.2 `audit.jsonl`

The audit chain of the tenant, a contiguous run of sequence numbers `first_seq` to `last_seq`, one line per sequence number, in order. A line is one of two things.

**An event** (`datactl.audit/v1`), the exact canonical text that the server hashed:

| Member | Meaning |
|---|---|
| `schema` | `datactl.audit/v1` |
| `tenant` | Must equal the manifest's `tenant` |
| `seq` | Sequence number, 1 for the first event of the tenant |
| `id` | `aud_…` |
| `at` | Time |
| `actor` | `{"type":"user|service|agent|system|anonymous","id":"<opaque>"}` |
| `on_behalf_of` | Optional opaque reference |
| `action` | Dotted lower-case name, for example `change.approve` |
| `target` | `{"type":…,"id":…}` with either member absent when empty |
| `outcome` | `success`, `denied`, `failed` or `pending` |
| `reason` | Optional stable code |
| `request_id` | Optional |
| `detail` | Object of safe facts: identifiers, counts, codes |
| `prev` | 64 hex digits: the hash of the event before this one; 64 zeros for sequence number 1 |

The **hash of an event** is the SHA-256 of the line's bytes without the final `\n`. The next event's `prev` equals it. Because every hash covers `prev`, the hash of one event binds every event before it.

**A withheld record** (`datactl.audit-withheld/v1`) stands in for an event whose content is not in the bundle but whose place in the chain is:

```json
{"hash":"<64 hex>","prev":"<64 hex>","reason":"scope|unrelated|personal","schema":"datactl.audit-withheld/v1","seq":N}
```

`hash` is the hash of the original event and `prev` is its `prev`. `scope`: outside what the requester may see. `unrelated`: not part of the requested changes. `personal`: the event contains something that looks like an email address, which a minimised bundle never carries. A withheld record's own hash cannot be recomputed; the line after it must carry `prev` equal to it, and a later checkpoint ties the chain together.

**Chain rule.** Walking the lines in order, with *previous* being the hash of the preceding line (for a withheld record, its `hash` member):

1. `seq` of the first line equals `manifest.audit.first_seq`; each next line has `seq` one higher; the last equals `last_seq`; the count equals `events`.
2. `prev` of the first line equals `manifest.audit.first_prev`. When `first_seq` is 1 it is 64 zeros. Otherwise it is a claim about an event that is not in the bundle (a gap, section 7).
3. `prev` of every later line equals *previous*.
4. Every event has the manifest's `tenant` and the schema above, and is canonical.

### 6.3 `checkpoints.jsonl`

Signed statements that the head of the chain had a certain hash. One line each, sorted by `seq`, all with `seq` between `first_seq` and `last_seq`:

```json
{"schema":"datactl.checkpoint-record/v1","seq":N,"signature":"<base64>","statement":"<text>"}
```

`statement` is a string that holds canonical JSON of:

```json
{"at":"…","hash":"<64 hex>","instance":"…","key_id":"<16 hex>","schema":"datactl.checkpoint/v1","seq":N,"tenant":"ten_…"}
```

The signature is by the key `key_id` of purpose `audit-checkpoint` over the exact bytes of `statement`. The record's `seq` equals the statement's. The statement's `tenant` equals the manifest's. A checkpoint is **matched** when the hash of line `seq` of `audit.jsonl` (for a withheld record, its `hash`) equals the statement's `hash`.

The same statement and signature can be kept outside datactl as a text file of two lines: the statement, then the base64 signature. `datactl-verify --checkpoint` reads that form. An external checkpoint with `seq` beyond `last_seq` shows that the bundle stops too early; one with `seq` between the bounds must match; one before `first_seq` cannot be compared.

**After a restore** the trail goes on from the last record of the backup, so numbers that the lost installation had used are used again. An event with the action `installation.restore` and the target type `installation` marks the place; its `detail.last_seq` is the last number of the backup and equals its own `seq` minus one. It is never withheld. An external checkpoint whose `seq` is not below that of such an event, and whose `at` is before the event's `at`, belongs to the lost part. It cannot match and is no sign of tampering: it proves that at least the records from there to its `seq` existed and are missing. A checkpoint that was signed after the restore, or for a number before it, is compared as usual.

### 6.4 `changes.jsonl` (`datactl.change/v1`)

One line per change, ordered by `id`. Free text typed by people (titles, reasons, notes) is never included; `title_digest` and `reason_digest` are `sha256:` digests of that text so that someone who is shown the text elsewhere can match it.

| Member | Meaning |
|---|---|
| `schema`, `id`, `source`, `source_kind`, `kind`, `state` | identity and state, `kind` is `remove_access` or `restore_access` |
| `title_digest`, `reason_digest` | see above |
| `reverses`, `reversed_by` | optional `chg_…` |
| `proposed_by`, `proposed_at` | |
| `decision` | `null` or `{"by":…,"at":…,"result":"approved|refused","note_digest":…}` |
| `execute_by`, `executed_by`, `executed_at`, `applied_at`, `verified_at`, `closed_at`, `closed_by` | optional |
| `plan_digest` | `sha256:` digest of the plan the approver saw; empty before planning |
| `plan_form` | `full` or `summary` |
| `plan` | when `full`, the complete plan object; the digest of its canonical text is `plan_digest`. When `summary`, an object of counts: `{"items":N,"losses":N,"keeps":N,"kind":…}` and the plan itself is withheld |
| `steps`, `steps_done` | number of items, and of items in state `done` or `already` |
| `items` | per-step results ordered by `seq` starting at 1: `{"seq","type":"membership|grant","id","state","observed","attempts","sent_at","finished_at"}`, where `state` is `waiting`, `sent`, `done`, `already`, `conflict`, `refused`, `failed`, `uncertain` or `cancelled` and `observed` is `""`, `confirmed` or `contradicted` |
| `observation` | `null`, or `{"at","goal_state","ended","kept","still_there","lost"}` where `still_there` and `lost` are counts in a `summary` bundle and lists of text in a `full` one |
| `events` | the history: `{"at","by","event"}` |

**Checks.** A change appears once. Every audit event in the bundle whose target is a change names a change that is in this file; for a range scope this applies to events before the range end (`scope.to`), because the run may go past it to reach a checkpoint, and it does not apply when `changes.truncated` is declared. Without this check a line could be removed from this file, which has no chain of its own. When `plan_form` is `full`, the SHA-256 of the canonical form of `plan` equals `plan_digest`. `steps` equals the number of `items`, `steps_done` the number in state `done` or `already`, and `seq` runs 1, 2, 3 and so on. A full plan is only included together with names (`people.names_included`), because plans name the accounts they touch.

### 6.5 `decisions.jsonl` (`datactl.decision/v1`)

Gateway decisions in time order (`at`, then `id`). Safe facts only, never content: `{"schema","id","at","gateway","channel","action","outcome","mode","subject","on_behalf_of","grant","destination","rule","code","classes","tier","policy_set","policy_revision","policy_digest","bundle_sequence","observed","purpose_digest"}`. Empty text members may be absent. A reader checks that the lines are ordered by `at` and then `id`, that ids are unique, and that when `policies/<policy_set>-r<policy_revision>.json` exists its `digest` equals `policy_digest`. A missing policy file is only noted, because a decision may have been made under a policy that is not stored as a revision.

### 6.6 `policies/<set>-r<revision>.json` (`datactl.policy/v1`)

The exact policy revisions that decisions in the bundle were made under, and revisions that went into force during the range:

```json
{"canonical":"<text>","digest":"sha256:…","revision":N,"schema":"datactl.policy/v1","set":"<slug>","status":"approved"}
```

`digest` equals the SHA-256 digest of the bytes of `canonical`. The file name is `policies/` plus `set`, `-r`, the decimal `revision` and `.json`.

### 6.7 `people.json` (`datactl.people/v1`)

Present only when the requester asked for names: `{"people":[{"name":"…","ref":"usr_…"}],"schema":"datactl.people/v1"}` sorted by `ref`. It maps opaque references used in the other files to display names. It contains no email addresses.

### 6.8 `cases.jsonl` (`datactl.case/v1`)

One line per case, ordered by `id`, as it was when the bundle was built. A case is a problem that somebody had to deal with. A server without cases leaves the file out. Titles, summaries, notes and the names of channels can name people and things, so there are only digests or counts of them.

| Member | Meaning |
|---|---|
| `schema`, `id`, `name` | `cas_…` and the short name that people use, for example `C-12` |
| `kind`, `severity`, `rule`, `source` | what it is about; `rule` is absent when a person opened it |
| `title_digest`, `summary_digest`, `close_note_digest` | see section 6.4 |
| `state` | `open`, `taken`, `fixed` (a person says so), `verified` (a fresh look showed that it is gone), `accepted` (an approved exception) or `closed` |
| `present` | whether the problem was there at the last look, whatever the state says |
| `facts` | `{"objects","restricted","identities","classes","at_least"}`: counts, and identifiers of data classes |
| `goal` | optional, the access that has to end: `{"principal","object","action"}` |
| `first_seen_at`, `last_seen_at`, `checked_at`, `opened_at`, `opened_by`, `closed_at`, `closed_by`, `reopened` | `reopened` is a count; `opened_by` and `closed_by` are absent when datactl did it |
| `assignee`, `asked_as`, `answer_by`, `fix_by`, `taken_by`, `taken_at`, `fixed_by`, `fixed_at` | who is expected to act, in which role, until when |
| `exception` | optional: `{"asked_by","approved_by","until","reason_digest"}` |
| `asked` | everybody who was asked: `{"user","role","step","round","at","channels","failed"}`, where `round` counts the times the case came back, `channels` is the number of channels used besides the inbox and `failed` the number of those that did not work |
| `links` | `{"type","ref","by","at"}`; a reference outside datactl appears as `ref_digest` |
| `events` | the history in the order of time: `{"at","by","event","note_digest","detail"}`. `detail` holds identifiers, codes, counts and times only. The newest 2,000 are kept; `events_omitted` says how many older ones are not |

**Checks.** A case appears once. Every audit event in the bundle whose target is a case names a case in this file, with the same exceptions as for changes. `closed_at` is present exactly in the states `verified` and `closed`. A `verified` case has an event `verified`. An exception is approved by somebody else than the person who asked, and an `accepted` case has an approved exception.

### 6.9 `ownership.jsonl` (`datactl.ownership/v1`)

Who was asked to be responsible, for what, and what they answered. One line per request, ordered by `id`: `{"schema","id","target_type","target","role","user","status","evidence_digest","note_digest","proposed_by","proposed_at","answer_by","answered_at","confirm_by","confirmed_at","ended_at","ended_by","end_reason"}`. `role` is `owner`, `deputy`, `custodian` or `responder`; `status` is `proposed`, `accepted`, `declined` or `ended`. Empty members are absent. A reader checks that `answered_at` is present when the status is `accepted` or `declined`: nobody is responsible who has not said so.

### 6.10 `approvals.jsonl` (`datactl.access-approval/v1`)

Accesses that somebody responsible wants. One line each, ordered by `id`: `{"schema","id","source","principal","object","action","state","until","reason_digest","asked_by","asked_at","decided_by","decided_at","decision_note_digest","ended_by","ended_at","end_note_digest"}`. `state` is `asked`, `approved`, `refused`, `ended` or `expired`. A reader checks that every audit event whose target is an `access_approval` names a line of this file, that `decided_by` is present when the state is `approved` or `refused`, and that it is not `asked_by`.

**What belongs to a scope.** For a range: records that were open at some time in it, with one minute more at both ends, because records and audit events are dated by two clocks. For a set of changes: the cases that link to one of them, the responsibilities for their sources and for the data they are about, and the approvals for that data and for every account that a change touched, directly or through a group.

### 6.11 `README.txt`

Plain language: what the bundle contains, what is missing, and what a valid signature does and does not prove. It is listed and digested like any file and carries no machine-readable claims.

## 7. Declared gaps

`gaps` in the manifest is a list of objects with `code` and `detail` (plain language) and the members below. Every gap is something that is not in the bundle. A reader checks each gap against the bundle, and treats a missing thing that is **not** declared as an error.

| Code | Members | Meaning and check |
|---|---|---|
| `audit.before_range` | `count` | Events before `first_seq` are not included. `count` equals `first_seq - 1`. Required when `first_seq > 1`. |
| `audit.outside_range` | `count` | The requested scope matched no audit event; `count` events exist and none is included. Only for a bundle whose `audit.events` is 0. |
| `audit.after_range` | `from_seq` | Events exist after `last_seq`. `from_seq` equals `last_seq + 1`. |
| `audit.withheld` | `reason`, `count` | `count` withheld records with that `reason`. Equal to the number of such lines. Required for every reason that occurs. |
| `audit.restored` | `seq`, `restored_at`, `snapshot_at`, `known_seq` | The installation was restored from a backup. Whatever was recorded between the backup (`snapshot_at`) and the restore (`restored_at`) was lost with the old installation. The event at `seq` has the action `installation.restore`, `restored_at` equals its `at` and `snapshot_at` its `detail.snapshot_at`. `known_seq` is optional: a checkpoint outside datactl proved that the lost trail reached at least this number. Required for every such event in the run. |
| `audit.truncated` | `limit`, `after_seq` | The run was cut after `limit` events at `after_seq`. `events` equals `limit`. |
| `audit.unanchored` | `from_seq`, `count` | Events from `from_seq` to `last_seq` are not covered by an included checkpoint. Let *C* be the greatest checkpoint `seq` in the bundle. Required when there is no checkpoint (then `from_seq` is `first_seq`) or *C* is below `last_seq` (then `from_seq` is *C*+1). `count` is `last_seq - from_seq + 1`. |
| `checkpoints.truncated`, `changes.truncated`, `decisions.truncated`, `policies.truncated`, `cases.truncated`, `ownership.truncated`, `approvals.truncated` | `limit` | The section stopped at `limit` records; `records` of that file equals `limit`. |
| `changes.outside_scope`, `decisions.outside_scope`, `cases.outside_scope`, `ownership.outside_scope`, `approvals.outside_scope` | `count` | Records the requester may not see were left out. Not checkable. |
| `changes.plan_summarised` | `count` | Changes with `plan_form` `summary`. Equal to their number. Required when any exists. |
| `changes.unobserved` | `changes` | Changes with `executed_at` and no `observation`: the effect at the provider was never checked. The list equals that set. Required when the set is not empty. |
| `section.denied` | `section` | The requester lacks the authority for a section (`audit`, `decisions`). The file is present and empty. |
| `section.failed` | `section` | Contributions stopped with an error. What was written is in the file. |

A reader reports gap codes it does not know as declared gaps without checking them.

## 8. Verification procedure and verdicts

A reader performs these steps and records every failure, not only the first:

1. **Archive.** Section 4: names, duplicates, limits. Exactly the listed files are present, plus `manifest.json` and `manifest.sig`.
2. **Manifest.** Parse; schema is `datactl.evidence/v1`; the manifest is canonical; every file's digest, size and record count match; `audit` agrees with `audit.jsonl`.
3. **Signature.** `manifest.sig` names a key; the reader holds a key with that ID; the signature verifies over the manifest bytes; the key is listed in `keys.json` and was valid at `created_at`. With no key supplied there is nothing to check against: the verdict is "could not check". With keys supplied and none matches, the verdict is "invalid: unknown signer".
4. **Chain.** Section 6.2.
5. **Checkpoints.** Section 6.3. The checkpoint key is the one supplied by the reader, or else the `audit-checkpoint` key of `keys.json` (endorsed by the signed manifest). Its ID matches `key_id`, the signature verifies, the key was valid at `at`, and the checkpoint is matched. A supplied external checkpoint is checked in the same way.
6. **Records.** Sections 6.4 to 6.10.
7. **Gaps.** Section 7.

**Verdicts and exit codes of `datactl-verify`:**

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | valid | Every check passed and no gaps are declared |
| 1 | invalid | A check failed: the bundle was changed, damaged or is not what it claims |
| 2 | valid with declared gaps | Every check passed; the manifest lists things that are not in the bundle |
| 3 | could not check | The file could not be read, the format version is unsupported, or no key was supplied |

## 9. Limits applied by the server

| Limit | Value |
|---|---|
| Audit events (and withheld records) | 200,000 |
| Checkpoints | 20,000 |
| Changes | 1,000 |
| Decisions | 100,000 |
| Policy revisions | 500 |
| Cases | 20,000 |
| Responsibilities | 100,000 |
| Approved accesses | 20,000 |
| One file | 256 MiB |
| One bundle | 1 GiB |
| Retention of a built bundle | configurable, 7 days by default |

A limit that cuts a section is declared as a gap and never fails silently. The run of audit events may extend beyond the requested range by up to 5,000 events so that it ends on a signed checkpoint.

## 10. What a valid result does not prove

- It does not prove that nothing else happened. An action that was never recorded, or was recorded in an event the bundle does not include, is not shown.
- It does not prove the recorded facts are true. It proves the server recorded them, unchanged, in this order. A change that datactl records as done was done as far as datactl observed.
- Events after the last checkpoint are protected by the chain only, not by a signature; `audit.unanchored` says how many.
- A withheld record shows that something happened at that place, not what.
- The key history is vouched for by the signer. Someone who holds a stolen signing key can write a bundle that the key itself will verify. Keep the key list of a reader short and remove revoked keys.
- The reader's own result is only as good as the machine it runs on.
