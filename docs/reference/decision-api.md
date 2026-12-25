# Decision API, version 1

The gateway answers whether an application may send some content to a destination, and says exactly which bytes the answer covers. It decides from its signed policy bundle, on its own: a control plane that is away changes nothing.

Everything is under `/v1/` on the gateway's address. Except for `GET /v1/keys`, authenticate with the application's token (`Authorization: Bearer dctl_svc_…`). An application that acts for a person for one task also sends the task grant in `Datactl-Grant`. Errors are `application/problem+json` with a stable `code`.

The policy, the classifier, the destinations, the reason codes and the decision records are those of the model, MCP and file routes. This API has no policy language or record format of its own.

## Decide

`POST /v1/decisions`

```json
{
  "action": "file.transfer",
  "destination": {"id": "dst_…"},
  "purpose": "partner_exchange",
  "resource": {"type": "export", "id": "q3"},
  "acting_for": "usr_…",
  "justification": "",
  "content": {"text": "…"}
}
```

`destination` is a registered destination (`id`) or a host (`host`, optionally `host:port`) that the gateway matches to the hosts of a registered destination. A host that no destination lists is an unregistered destination, which policies normally refuse. A host that two destinations list is refused with `destination_ambiguous`: name the ID. An application may send to a registered destination only when one of its approved routes of kind `app` or `file` leads there (`route_not_allowed` otherwise).

`content` holds exactly one of `text`, `record` (JSON that the policy may minimise) and `file` (`{name, data}` with base64 data). `records` and `unique_subjects` let the application state counts of what it is about to send, for extracts that the gateway sees only in part; they raise what the gateway counts and never lower it (the decision lists a `declared:` label).

Streaming: `POST /v1/decisions/stream` takes the request without `content` as base64url JSON in the `Datactl-Request` header, an optional `Datactl-Filename`, and the content as the body. Up to 32 MiB; larger files use an inspection. `Datactl-Filename` is percent-encoded UTF-8.

`Idempotency-Key` (up to 200 characters) makes a repeated request return the same decision (`Idempotent-Replay: true`), also after the same copy of the gateway restarted, for 24 hours. The gateway keeps the decision and the digest, never the content: when the answer held minimised content, a replay makes it again from the request and answers `idempotency_conflict` if it is no longer exactly what was decided. The same key with other content or parameters is refused with 422 `idempotency_conflict`; a request that is still being decided answers 409 `request_in_progress`.

### Answer

```json
{
  "schema": "datactl.decision-api/v1",
  "decision_id": "dcn_…", "request_id": "req_…",
  "outcome": "allow", "mode": "enforce", "enforced": true,
  "reason": {"code": "allowed_by_rule", "rule": "partner", "message": "…"},
  "reasons": [], "alternative": "", "observed": [],
  "policy": {"set": "pol_…", "revision": 4, "digest": "sha256:…", "sequence": 17},
  "inspection": "complete", "inspection_note": "",
  "classes": [{"class": "personal.email", "tier": "internal", "count": 2, "max_confidence": 0.8}],
  "obligations": [],
  "content": {"text": "…"},
  "removed": [],
  "digest": "sha256:…",
  "verdict": "…", "expires_at": "…"
}
```

* `enforced` is false when the deployment only observes. The application then proceeds whatever the outcome; the SDKs do. An answer without the field is enforced.
* `outcome` is one of `allow`, `allow_with_obligations`, `require_justification`, `hold`, `quarantine`, `deny`. Only the first two permit a transfer.
* `classes` carry counts and confidence, never values.
* `content` appears when the policy changed the content (minimisation, redaction). Send exactly these bytes. `digest` is the SHA-256 of the exact bytes that may be sent: the original bytes of a file, the text as sent back for text, the JSON text of a record.
* `verdict` is present only when the outcome permits.
* In `observe` mode the outcome records what the policy would have done separately (`observed`); nothing is recorded as prevented that was not.
* What cannot be inspected (`inspection` is `partial` or `uninspectable`: encrypted files, unknown binary data, parser failures, text longer than the limit) is decided by the policy through the `content.inspection` fact. It is never reported as clean.

### Verdict

A signed statement (Ed25519, key purpose `decision-receipt`) that binds the SHA-256 of the exact bytes, the destination and its trust and locality, the action, the subject, the purpose, the policy set, revision and digest, and an expiry. The expiry is ten minutes, or the end of the task grant if that comes first. The signing key is derived from the gateway's token: a verdict from one copy of a gateway holds at every other copy of it and at no other gateway, and rotating the token ends open verdicts.

`POST /v1/verdicts/check` with `{verdict, digest, destination, action, purpose}` answers `{valid, code, message}`. It fails with `verdict_other_content`, `verdict_other_destination`, `verdict_other_action`, `verdict_other_subject`, `verdict_other_purpose`, `verdict_expired`, `verdict_revoked` (the task grant was revoked, which a gateway learns within moments of the bundle that carries the revocation), `verdict_policy_changed` (the active policy differs), `verdict_destination_changed` (the destination's trust or locality differs) or `verdict_malformed`.

## Receipt

`POST /v1/receipts` `{decision_id, status, digest, receiver_status}`; `status` is `sent`, `refused_by_receiver` or `failed`. The gateway cannot see what the application does; a receipt is the application's report, kept as a record of its own, so that the decision, the acceptance by the receiver and the delivery stay apart. A `sent` receipt for other bytes is recorded as `sent_other_content`, for a refused decision as `sent_without_permission`. The same receipt twice is one receipt. Records of the decision itself say `advised` (allowed) or `withheld`; they never say `forwarded`, because the application sends.

## Asynchronous inspection

For files that are too large to send inline.

1. `POST /v1/inspections` with the decision request fields (without `content`), `file: {name, size, sha256}` and optionally `callback: {url}`. The callback host must belong to a registered destination. 201 answers `{id, state: "receiving", part_max_bytes}`.
2. `PUT /v1/inspections/{id}/parts/{n}` with up to 8 MiB and `X-Part-Sha256: sha256:<hex>`; parts are numbered from 1. The same part again is accepted; another part under the same number is 409.
3. `POST /v1/inspections/{id}/complete` with `{parts: N}`. 202.
4. `GET /v1/inspections/{id}` gives `state` (`receiving`, `queued`, `inspecting`, `done`, `failed`, `cancelled`), the parts received (so that an upload can resume, also after the gateway restarted) and, when done, `result`, which is the same answer as a decision with `digest` of the whole file and a verdict.
5. `DELETE /v1/inspections/{id}` cancels and wipes.

A callback is a POST of the same JSON with a `Datactl-Signature` header. It is tried three times; `callback` in the state says `delivered` or `failed` (with `callback_error`; a body over 256 KiB is not sent) and never changes the result. A callback that was still pending when the gateway stopped is sent after the next start.

### Checking `Datactl-Signature`

The header is a compact signed token `header.claims.signature`, each part base64url without padding. The header is `{"alg":"EdDSA","typ":"datactl.callback","kid":"…"}`, the claims `{"jti":"<inspection id>","dig":"sha256:<hex of the body>","iat":<unix seconds>}`.

1. Fetch the public key once from `GET /v1/keys` (no token needed), over TLS, from the address of your gateway. `verdict_key` has the form `ed25519:decision-receipt:<base64 of the 32-byte key>`; `key_id` must equal `kid`.
2. Verify the Ed25519 signature over these bytes: `datactl/decision-receipt/v1`, one zero byte, then the ASCII text `header.claims`.
3. Check `typ`, that `dig` is the SHA-256 of the body you received, and that `iat` is recent (a few minutes). Accept an inspection ID once.

Honest limits: at most 32 open inspections (429 `queue_full`, `Retry-After`), 1 GiB of parts on disk in total (507 `storage_full`), 256 MiB per file unless the route sets `max_request_bytes`. Parts are sealed on disk with a key that never leaves the gateway and removed when the result exists, when the inspection is cancelled, or after an hour without a part. Results are kept 24 hours. An inspection of another application does not exist (404).

## Limits

| What | Limit |
|---|---|
| Inline content (text, record, file as base64) | 1 MiB; a route of kind `app` may raise it to 16 MiB with `max_inline_bytes` (413 `content_oversized`) |
| Streamed content | 32 MiB |
| Idempotency key | 200 characters; entries live 24 hours |
| Issued decisions that a receipt can refer to | 7 days |
| Verdict lifetime | 10 minutes |

## Reason codes

`allowed_by_rule`, `guardrail`, `denied_by_rule`, `approved_exception`, `no_matching_rule`, `unknown_fact`, `destination_unapproved`, `delegation_missing`, `delegation_expired`, `delegation_revoked`, `delegation_mismatch`, `resource_mismatch`, `tenant_mismatch`, `content_uninspectable`, `restricted_class`, `approval_required`, `approval_invalid`, `justification_required`, `policy_stale`, `policy_missing`, `evidence_unavailable`, `content_oversized`, `observed_only`. These are the codes of `internal/decision`; they are the same on every channel. `evidence_unavailable` (503) means that the gateway cannot record its decision and so gives none; enforced operations do not proceed without evidence.

Problems that are not decisions: `agent_unknown` (401), `route_not_allowed` (403), `destination_unknown` (400), `destination_ambiguous` (409), `invalid_request` (400), `idempotency_conflict` (422), `request_in_progress` (409), `digest_mismatch` (422), `part_oversized` (413), `queue_full` (429), `storage_full` (507), `decision_unknown` (404), `inspection_unknown` (404), `callback_unregistered` (400).

## Versioning and compatibility

The schema is `datactl.decision-api/v1` and the path starts with `/v1/`. Within version 1 fields, outcomes, reason codes and problem codes are only added: a client ignores what it does not know. Removing or re-typing a field, or changing what a field means, needs `/v2/`, which a gateway serves beside `/v1/` for at least one release. The older `POST /decide` stays for existing callers and receives no new features.

Clients: `sdk/go` and `sdk/typescript` have no dependencies and wrap decide, verdict check, receipt and the whole transfer.
