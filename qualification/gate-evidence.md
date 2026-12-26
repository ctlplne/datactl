# Checking enterprise evidence offline

Use a verifier built from reviewed source. Obtain the approved scope, release key,
report keys, identity assignments and ledger digests from the evaluator through
an independently authenticated channel. Save the evaluator's trust file outside
the checkout. Work in a read-only copy of the frozen tree with its qualification
ledgers and private evidence. Keep private files and original records out of Git.

```sh
go run ./cmd/datactl-qual check qualification
go run ./cmd/datactl-qual gates --trust "$EVALUATOR_TRUST" -v qualification
```

The second command evaluates all ten gates on the current UTC day. It exits
nonzero for missing or inconsistent evidence and for any open gate. Before a
freeze, `gates` needs no trust file and reports every gate open. `check` checks
ledger structure and references. `gates --page` generates the public
[requirements](gates.md). Neither command issues an acceptance decision.
A passing enterprise decision confers no publication authority and establishes
no comparative advantage.

## Freeze the inputs

1. Review the mandatory inventory, open findings and [policy](gates.yaml).
   Policy version 1 pins the ordered requirements, including measurement
   bounds and required roles. Its digest covers the JSON encoding of
   `[]Gate` in `internal/qual/gates.go`. A change of scope requires an explicit
   owner decision and a reviewed policy revision. There is no skip list.
2. Enter the release `version`, source `epoch` in Unix seconds, `trust_root`,
   full lowercase 40-character `commit`, UTC `frozen` date and `packages` map
   in `candidate`. Each map entry binds one release filename to `sha256:`
   followed by 64 lowercase hexadecimal digits. Put the complete staged release
   in `qualification/private/candidate/`. This includes the four native
   archives and release verifiers, Linux packages and images, multi-platform
   image, installer, Compose, chart, SBOM, public key, checksums, offline
   bundle and both signed manifests. The verifier streams the files, rebuilds
   both manifests and checks the signatures using the independently pinned
   release key. Each file must be regular, nonempty and at most 32 GiB.
3. Retain historical runs. Candidate runs use the full commit, a unique
   `report` filename ending in `.yaml`, a source, a UTC date and exactly one
   kind of result. CI runs give suite conclusions. Trial runs give explicit
   steps from a continuous exercise. Measurements give finite totals in the
   units specified in the policy. Every run for the frozen commit needs a
   fresh signed report, including failed attempts. Archive evidence before
   moving to a new candidate. Preserve results in the history and remove
   obsolete candidate-only report pointers in the new snapshot.
4. Name the actual candidate run on each proof and replay. Supply roles,
   documentation, a real verified outcome and `unproven: none` only after all
   remaining gaps have been resolved. Stand-ins and emulators can supplement
   qualifying evidence. They cannot establish a real-system outcome. Record
   regression coverage for every defect. Only low-severity accepted
   limitations with `blocking: false`, a documented `mitigation`, residual
   impact and a passing replay may remain.
5. Enter the complete human decisions in [verdicts.yaml](verdicts.yaml).
   Each record needs `need`, `reviewer`, `role`, `method`, `scope`,
   `candidate` (the full commit), `verdict`, `date`, `expires` and `evidence`
   (a unique report filename ending in `.yaml`). Dates are inclusive UTC days
   in `YYYY-MM-DD` format. Evidence must be on or after freeze and at most
   30 days old. Only `ready` counts. A later or earlier refusal,
   `ready_within_scope` or `unverified` keeps the requirement open.

## Independent approval of the record

The evaluator controls the trust file. Its YAML fields are `version: 1`,
`release_key` in `ed25519:release-manifest:<base64>` format, `ledgers` and
`signers`. The `ledgers` map binds each of `gates.yaml`, `capabilities.yaml`,
`findings.yaml`, `runs.yaml` and `verdicts.yaml` to the SHA-256 digest of its
exact bytes, in the package digest format. Each `signers` list item contains
`id`, `role` and `key`. Give each identity one role and a distinct
`ed25519:qualification-report:<base64>` public key. Use `runner` for
independent run reports and the exact requested role for each human decision.
Identities are stable lowercase ASCII aliases. The evaluator checks real
identities, the implementer roster and separation of duties before approving
the record. Only the owner role can overlap with implementers.

Each signer reviews the complete snapshot, then signs their own report.
Place the reports and detached signatures in `qualification/private/reports/`.
A report is one YAML document of at most 4 MiB. Include these fields.

| Field | Required contents |
|---|---|
| `version` and `signer` | `1` and the approved signer's ID |
| `candidate` and `ledgers` | Entire frozen candidate object and five independently approved ledger digests |
| `run` or `verdict` | Exactly one full record matching the corresponding ledger entry |
| `method` and `result` | Procedure and concrete observed result, including relevant limits and references to retained originals |
| `observations` | Map of each required check name to its recorded observation with no extra entries |

For a run, include every proof named by that run. Join capability ID, evidence
kind, test or spec or trial or workflow step, and any spec title with single
spaces. For each regression replay, join the finding ID and regression reference
with one space. For an unreferenced suite or measurement consumed directly by
a gate, the explicit results in `run` suffice and `observations` may be `{}`.
For a verdict, use the single requirement ID as the observation key.
Keep report prose free of sensitive values.

Sign the exact report bytes with Ed25519 using the `internal/crypto` purpose
`qualification-report`. The signed message is the ASCII prefix
`datactl/qualification-report/v1`, one NUL byte and the original report bytes.
Store the standard base64 signature beside the report as `<filename>.sig`.
A changed ledger requires a new independent review and signatures.

The verifier performs no network requests. A signature authenticates a
statement. It cannot establish the truth of a free-text observation, the
identity behind a key, complete collection of runs, actual attendance or a
human decision. Independent assessors must check originals, replay outcomes,
confirm the scope of every signed report and reject missing or conflicting
evidence before approving any snapshot.
