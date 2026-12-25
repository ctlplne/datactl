# Working on datactl

datactl is a self-hosted data security platform: it finds sensitive data, explains who and what can reach it, and enforces policy where data is used, including by AI agents. This file holds the durable engineering rules. Current state and next steps live in the local handoff, not here.

## Architecture in one page

- One Go binary, `datactl`, runs every role: `server` (control plane, API and console), `worker` (connector reads, parsing, classification), `gateway` (enforcement point for models, MCP tools and transfers), plus operator commands. `datactl-verify` is a separate, standard-library-only evidence verifier. `datactl-lab` is the evaluation kit and is never shipped inside a product package.
- PostgreSQL is the only required datastore. Every tenant table has forced row-level security and is reached through `internal/db` in a transaction bound to one tenant. The runtime role owns nothing and cannot bypass row security.
- The control plane owns policy, approval, inventory and audit. Workers and gateways evaluate signed policy bundles locally and keep working when the control plane is away. Nothing on a hot path calls the control plane synchronously.
- Policy, decisions, taxonomy IDs, reason codes, evidence formats and the REST API are public contracts. Change them additively and version them.
- The TypeScript console in `web/` is embedded in the binary. Every operator feature is reachable there and through the API.

Read `docs/architecture/overview.md` and the decision records in `docs/architecture/decisions/` before changing a boundary.

## Hard rules

1. **No sensitive values in logs, errors, metrics, traces, audit events, jobs, issue text or test output.** Findings carry class, counts, confidence and safe explanations. Raw spans stay in process memory. Reviewed source reads are separate, audited and just in time.
2. **Cryptography goes through `internal/crypto`.** No other product package imports `crypto/...` primitives directly, except `crypto/tls` for configuration, `crypto/subtle`, and `crypto/rand` for identifiers. An architecture test enforces this.
3. **Every tenant query runs inside `db.InTenant`.** Cross-tenant lookups exist only as named `SECURITY DEFINER` functions with a narrow purpose, listed in `docs/architecture/tenancy.md`.
4. **Outbound connections use `internal/netx`,** which allows only configured destinations. No telemetry, update check or model call happens unless an operator turned it on.
5. **Unknown is never clean.** Missing permission, unsupported format, stale data, unreachable source and failed parsing are distinct states that reach the operator. Fail closed for restricted data.
6. **External changes follow the change contract:** propose, simulate, review, authorize, execute, observe, reconcile. No connector writes outside it.
7. **Product packages never import `lab/`.** The lab's expected answers are never visible to the product.
8. **No dependency on another ctlplne product.** Integrations are optional adapters behind interfaces and have an open alternative.

## Code

- Go 1.26 language level, toolchain pinned in `go.mod`. TypeScript in strict mode for the console.
- Package names describe the domain, not the pattern. Keep `cmd/` thin.
- Errors wrap with context and never include data values. API errors are `application/problem+json` with a stable `code`.
- Times are UTC in storage and RFC 3339 in APIs. Show local time only in the console.
- IDs are UUIDv7 with a type prefix in APIs, for example `src_…`, `fnd_…`, `cas_…`.
- Bound everything: request size, page size, queue age, retries, workers, recursion.
- Add a dependency only with a clear need. Record it in `docs/architecture/dependencies.md` with licence and reason. Permissive or MPL-2.0 licences only.
- Comments explain why, limits and invariants. No commented-out code.

## Tests

- Write the test with the change. Reproduce a defect with a failing test before fixing it.
- Database tests use real PostgreSQL through `internal/testpg`. A missing prerequisite fails the test with an explanation; it never skips silently. `testpg` needs `initdb` on `PATH` or `DATACTL_TEST_PG_DSN`.
- Assert on outcomes at the boundary: what the receiver got, what the database allows, what the other tenant sees. A refusal message alone is not proof.
- No sleeps to wait for asynchronous work. Poll a condition with a deadline or inject a clock.
- Fixtures use invented people and documented test numbers only. Never put a real credential, card or identifier in the repository, even a revoked one. Build values that look like live secrets at run time so that secret scanners stay meaningful.
- `make check` is the pre-push gate.

## Git

- Commit as the configured repository identity. Plain imperative subjects that describe the engineering change, no trailers and no tool attribution.
- Work lands on `main` by fast-forward. Never force push.
- Keep local planning files, evaluation runs and machine paths out of commits. They are ignored; do not force-add them.
