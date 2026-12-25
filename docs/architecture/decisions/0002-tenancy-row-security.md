# 0002. Tenant isolation with forced row-level security

Status: accepted, 2026-12-25

## Decision

Every tenant table carries `tenant_id`, enables and forces row-level security, and has one policy that compares `tenant_id` with the transaction setting `datactl.tenant_id`. The server connects as a role that owns nothing and has neither `SUPERUSER` nor `BYPASSRLS`. Migrations run as a separate owner role.

`internal/db.InTenant` opens a transaction, sets the tenant with `set_config(..., true)` and runs the caller's function. There is no other way to query tenant tables. A missing setting yields no rows and rejects writes.

Lookups that must happen before a tenant is known, such as finding a session or claiming a job, are individual `SECURITY DEFINER` functions with a fixed search path. Each returns the minimum needed to continue inside a tenant transaction. They are listed in [`tenancy.md`](../tenancy.md) and covered by tests that try to misuse them.

## Why

Isolation in application code fails when one query forgets a filter. The database refuses instead. Tests run as the runtime role against real PostgreSQL, including queries that deliberately omit the tenant filter.

## Consequences

- Per-tenant unique constraints include `tenant_id`.
- Cross-tenant platform views (for example, a list of tenants for a platform administrator) contain only platform metadata.
- Export, backup tooling, search and caches carry the tenant in their keys and are tested separately; row security does not protect files.
