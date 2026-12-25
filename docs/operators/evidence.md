# Evidence for auditors

An evidence bundle is a ZIP file that shows an auditor what datactl recorded: the audit log, the changes made at providers with their plans, approvals and results, the decisions of gateways, the cases with everybody who was asked and what a fresh look showed, who accepted which responsibility, and which accesses were approved as intended. The auditor checks it on their own computer with `datactl-verify`. They need no access to your datactl server or database, and they do not have to trust either.

Two things make that possible. datactl signs the bundle, and the auditor gets the matching public key from you over a separate path. Anything that was changed, removed, added or reordered after signing shows up as a failed check.

## Ask for a bundle

You need the permission `evidence.export`. The **Auditor** and **Incident responder** roles have it. The permission can be limited to a source or a site. A person with a limited permission gets only what they may see, and the bundle says what was left out.

Through the API:

```
POST /api/v1/evidence/exports
{"scope": {"kind": "range", "from": "2026-01-01T00:00:00Z", "to": "2026-04-01T00:00:00Z"}}
```

or, for particular changes and everything related to them (changes that reverse them or that they reverse, the cases that link to them, the owners of the data, and approvals for the same data and accounts):

```
{"scope": {"kind": "changes", "changes": ["chg_01k..."]}}
```

Leave out `from` to start at the beginning and `to` to end now. The request returns at once with the state `queued`. The bundle is built in the background, in one consistent view of the database, and stored in chunks. Read it with `GET /api/v1/evidence/exports/{id}` until `state` is `ready`, then download it:

```
GET /api/v1/evidence/exports/{id}/download
```

The answer carries the SHA-256 of the file in the `X-Evidence-Digest` header, so that a cut transfer is noticed. Asking twice for the same scope gives two bundles. Requests, builds, downloads and deletions are audit records of their own (`evidence.request`, `evidence.build`, `evidence.download`, `evidence.expire`).

A bundle is deleted after seven days. Change that with `evidence.retention` in the server configuration, for example `168h` or `720h`. The record of the request stays.

**Limits.** A bundle holds at most 200,000 audit records, 1,000 changes, 100,000 decisions and 20,000 cases, and no file is larger than 256 MiB. When a section is cut, the bundle says so in its declared gaps. For a larger range, ask for several shorter ones. Up to five bundles can wait or be built at once.

## What a bundle contains and does not contain

By default people appear only as opaque references such as `usr_01k...`. There are no names, no email addresses, no matched values and no credentials. Free text that people typed, such as the reason for a change, is replaced by a digest.

If the auditor needs to know who is behind a reference, ask with `"include_names": true`. That needs the permission to read users, which the Auditor role has and the Incident responder role does not. The bundle then holds `people.json`, which maps references to display names, and the complete plans of changes, which name the accounts they touched. Handle such a bundle as personal data. The manifest says that names are included.

Whatever is not in the bundle is declared in its manifest and in `README.txt`: audit records before or after the range, records the requester may not see, changes that were carried out and never observed afterwards, sections that were cut by a limit. Records that are not shown keep their place in the audit chain, so an auditor can see that something exists without seeing it.

## Give the auditor the key

The signature is only worth something when the auditor holds the right key. Hand it over by a different path from the bundle: in person, by a call, or by a message that the auditor can check. If the bundle and the key come from the same place, an attacker who can change one can change the other.

List the public keys:

```
GET /api/v1/audit/keys
```

Give the auditor the values of `public_key` for the purposes `evidence-manifest` (signs the bundle) and, for the strongest check, `audit-checkpoint` (signs the checkpoints of the audit chain). Keep **every** key, including retired ones, because old bundles stay checkable with the keys that signed them. Put the keys in a text file, one per line:

```
ed25519:evidence-manifest:...
ed25519:audit-checkpoint:...
```

If you [replace a signing key](keys.md) or one is lost, give the auditor the new list. Remove a key from the list only when it was revoked because it was stolen.

For the strongest assurance, copy signed checkpoints to a place datactl cannot write to. Set `checkpoints.dir` and copy the files to another system. An auditor who keeps such a file can pass it with `--checkpoint`, and the check then fails when the bundle's chain stops short of it or differs from it.

## Check a bundle

```
datactl-verify bundle.zip --key keys.txt
datactl-verify bundle.zip --key keys.txt --checkpoint kept.checkpoint
datactl-verify bundle.zip --key keys.txt --json
```

`--key` takes a file or the key text itself and can be repeated. `--checkpoint` takes a file of two lines (the statement and its signature) that was kept outside datactl and can also be repeated. `--json` prints the result for other programs. The program reads only the file and the keys. It does not connect to anything.

It prints a short verdict, then the details, then what a valid result does not prove.

| Exit | Verdict | What it means | What to do |
|---|---|---|---|
| 0 | VALID | Every check passed and the bundle declares nothing missing | Nothing. Read what a valid result does not prove. |
| 2 | VALID, WITH DECLARED GAPS | Every check passed. The bundle lists things that are not in it | Read the list. Is each gap acceptable for your purpose? Ask for another bundle if not. Most bundles end up here, for example because they cover a range. |
| 1 | INVALID | A check failed | Do not rely on it. Ask for a new bundle and keep the old one for the investigation. The findings say which file and what is wrong. |
| 3 | COULD NOT CHECK | The file is not a readable ZIP, the format is newer than the program, or no key was given | Fix the cause. Nothing is proven either way. |

### The findings

Each finding has a stable code. These are the ones you are likely to see.

| Code | Meaning |
|---|---|
| `signature.no_key` | You gave no key. The program checked what it could, and says the signer is unknown. A key inside the bundle is never trusted by itself. |
| `signature.unknown_signer` | The bundle is signed by a key that you did not give. You may hold the wrong key list, or the bundle did not come from your datactl. |
| `signature.bad` | The key is right and the signature does not match the manifest. The manifest was changed. |
| `signature.key_validity`, `checkpoint.key_validity` | A key signed at a time when it was not valid: before it existed, after it was retired or after it was revoked. |
| `file.digest`, `file.size`, `file.records` | A file does not match the manifest. It was changed, damaged or cut after signing. |
| `archive.*` | The ZIP is not what the format allows: unexpected or missing files, duplicate names, names that climb out of the folder, or an entry that expands far too much (a compression bomb, which is never expanded). |
| `chain.seq`, `chain.link`, `chain.not_canonical` | The audit chain has a missing, repeated, reordered or changed record. |
| `chain.tenant` | A record belongs to another tenant than the bundle. |
| `checkpoint.mismatch` | A signed checkpoint says the chain had another hash at that point. Records changed after the checkpoint was signed. |
| `checkpoint.not_reached` | A checkpoint you kept is further along than the end of the bundle. Records at the end are missing. |
| `checkpoint.lost_in_restore` | No error. The installation was restored from a backup, and the checkpoint you kept is from the time that was lost. The text says how many records are missing at least. |
| `change.digest` | The plan in the bundle is not the plan whose digest the approver saw. |
| `change.missing` | The audit log mentions a change that is not in the bundle's list of changes. |
| `gap.undeclared`, `gap.mismatch` | Something is missing, or a declared gap does not match what is in the bundle. |

## What a valid result does not prove

A valid result means that the records are exactly what datactl wrote and signed, in that order, with nothing changed since. It does not mean:

- that nothing else happened. Something that was never recorded, or that is not in this bundle, is not shown;
- that the recorded facts are true. datactl records that a change was done and, where it could, what the provider showed afterwards;
- that events after the last checkpoint are signed. They are protected by the hash chain, and the bundle says how many there are;
- that the key was never stolen. Someone holding a stolen signing key can make a bundle that the key verifies.

## When the verifier and the server disagree

The verifier is written from the format in `docs/reference/evidence-format.md`, not from the server's code. When the two disagree, the format document decides. A bundle that the verifier calls invalid although nothing was changed is a bug in one of them; keep the bundle and report it.
