# Applications and partner transfers

Applications that move data themselves (uploads, exports, database extracts, transfers to partners, vendor gateways) ask the gateway first and send only what it allows. The contract is in [the decision API reference](../../reference/decision-api.md).

## Set up

1. Register the destination (the partner, the vendor) with its hosts, trust and locality.
2. Add a route of kind `app` (protocol `decision`) to it. Its address must be a host of the destination. Settings: `channel.max_inline_bytes` for larger inline content, `max_request_bytes` for the largest asynchronous inspection.
3. Register the application (kind `application`) and approve the route for it. Give the token to the application. For a task on behalf of a person, issue a task grant and let the application send it as `Datactl-Grant`.
4. Write the policy with the actions `file.transfer`, `file.upload`, `export.create` and the facts of the destination and the content. Templates: partner transfers with approved destinations, bulk personal data export approval.

## In the application

Use `sdk/go` or `sdk/typescript`: `Transfer` asks, checks the verdict for the bytes about to leave, sends them only then, and reports what the receiver answered. `lab/channels/partner_app.go` is a complete example against the lab's partner recorder.

## What it does and does not cover

The gateway sees what the application sends to it, inline, streamed or in parts, and knows the destination, purpose, task grant and person. It does not see what the application then does: a receipt says what the application reports, and the records keep decision (`advised`, `withheld`), receipt (`sent`, `refused_by_receiver`, `failed`) and mismatches (`sent_other_content`, `sent_without_permission`) apart. An application that skips the call is not covered; the receiver can ask for a verdict (`POST /v1/verdicts/check` by the sending application, or a check of the signed token with `GET /v1/keys`). Policy outcomes that need a person (`hold`) are answered to the application; the approval flow for the API is not part of this version.

When the control plane is away the gateway decides from its last bundle and keeps recording; records wait on disk. Observation mode records what the policy would have done and permits the transfer; records never say that something was prevented that was not.
