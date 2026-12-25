# Tenancy rules

- Every tenant table has `tenant_id uuid NOT NULL`, `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, with the policy `tenant_id = NULLIF(current_setting('datactl.tenant_id', true), '')::uuid` for reads and writes.
- The server connects as `datactl_app`. The role is `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` and owns no object. Migrations run as `datactl_owner`.
- Application code reaches tenant tables only through `db.InTenant`.
- Unique constraints on tenant tables include `tenant_id`.
- Audit tables allow the runtime role `SELECT` and `INSERT` only.

## Functions that run before a tenant is known

Each entry is a `SECURITY DEFINER` function with `SET search_path = pg_catalog, datactl`. Its callers and tests are named here so that a reviewer can check each one.

| Function | Purpose | Returns |
|---|---|---|

The table is filled as functions are added. A test compares this list with the functions in the database.
