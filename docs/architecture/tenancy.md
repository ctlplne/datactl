# Tenancy rules

- Every tenant table has `tenant_id uuid NOT NULL`, `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, with the policy `tenant_id = NULLIF(current_setting('datactl.tenant_id', true), '')::uuid` for reads and writes.
- The server connects as `datactl_app`. The role is `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` and owns no object. Migrations run as `datactl_owner`.
- Application code reaches tenant tables only through `db.InTenant`.
- Unique constraints on tenant tables include `tenant_id`.
- Audit tables allow the runtime role `SELECT` and `INSERT` only.

## The backup role

`datactl_backup` can read every row of every table and change nothing. It exists so that a backup needs neither the owner nor a superuser. It cannot sign in until an operator gives it a password or a certificate, and the server never uses it: a host that writes backups runs `datactl backup` with it. Treat its credentials like the backups themselves.

## Functions that run with other rights

All but the last run before a tenant is known. `search_objects` runs inside a tenant transaction, because row security would keep the runtime role from using the index of the search; [the migration](../../internal/db/migrations/0002_inventory.sql) tells why, and tests hold that it returns only the tenant's own objects and that what it reads does not grow with what other tenants store.

Each entry is a `SECURITY DEFINER` function with `SET search_path = pg_catalog, datactl`. Its callers and tests are named here so that a reviewer can check each one.

| Function | Purpose | Returns |
|---|---|---|
| `installation_state` | Tells the sign-in page whether the first administrator still has to be created, and the server whether it was restored from a backup | Instance ID, flags and what the restore recorded |
| `installation_release` | Ends the hold after a restore, once an administrator has confirmed what the backup does not know | Whether there was a hold |
| `installation_open_claim` | Stores the hash of the one-time setup code stored in the private host file | Whether it was stored |
| `installation_claim` | Creates the first tenant when the setup code is right and unused | True or false |
| `tenant_create` | Creates a tenant for a platform administrator; the caller is authorised first | Nothing |
| `tenant_list` | Platform administration and schedulers list tenants | Platform metadata only |
| `find_sign_in` | Finds which tenants an active account with this email belongs to | Tenant and user IDs |
| `find_session` | Resolves a session token hash | Tenant and session IDs |
| `find_api_token` | Resolves an API token hash | Tenant and token IDs |
| `find_service` | Resolves a worker, gateway or agent token hash | Tenant and service IDs |
| `find_invite` | Resolves an invitation token hash | Tenant and invitation IDs |
| `find_identity_providers` | Offers the sign-in page the active providers whose verified mail domain matches an address | Tenant, provider, kind and name |
| `find_identity_provider` | Finds the tenant of a provider that a browser or provider names in a callback address | Tenant, kind and status |
| `find_privacy_form` | Finds the organisation of the public request form at an address | Tenant ID, only while the form is on |
| `find_privacy_package` | Resolves the hash of a one-time download link | Tenant and package ID |
| `find_scim_credential` | Resolves a provisioning bearer credential hash | Tenant and credential IDs |
| `identity_domain_verify` | A platform administrator confirms that a tenant controls a mail domain | Number of claims confirmed |
| `throttle_record` | Counts failed sign-ins for a hashed key and computes the lockout | Lock end time |
| `throttle_check` | Reads the lockout for a hashed key | Lock end time |
| `jobs_claim` | Leases ready jobs fairly across tenants with a fencing token | Tenant, job and fence |
| `jobs_expire` | Returns expired leases to the queue | Count |
| `jobs_resume` | Returns the jobs a restarted node held when it was killed | Count |
| `backup_note` | Records the start and end of a backup, a check of one or a restore drill | Nothing |
| `backup_list` | Shows platform administrators what became of backups | Times, sizes and problems |
| `partition_ensure` | Makes the monthly partition of `activity` or `decisions` and moves that month's rows out of the default partition. Table names and months come from fixed lists | Whether it made one |
| `partition_drop_empty` | Removes monthly partitions that hold no row and lie before a date | How many |
| `search_objects` | Finds objects by a part of their path. It runs inside a tenant transaction, takes no tenant of its own and reads the one of the transaction | At most 10,001 object IDs of that tenant |

Every function is owned by `datactl_lookup`, a role that cannot sign in and holds column-level grants on the tables above only. The two partition functions are the exception: only the owner of a table can add a partition to it, so they run as the schema owner. They read no row for the caller, and every partition gets the same forced row security as its table. A test compares this list with the functions in the database.

## What organisations share on a host

Organisations of one installation share the host that runs the server: its files, its variables, its place in the network and the identity that a cloud provider gave it. The organisation that holds the platform administrators runs the host. For every other one, a guest, these rules keep the host and its neighbours out of reach:

- `secretref.Place` holds what the operator of the host lends: directories for secrets and folders to scan, a guest only below its short name; no variables; no identity of the machine.
- Settings of a connector that use the host are marked in its descriptor (`Host`, `HostOptions`). `scan.Lent` checks them when a source is saved and whenever it is opened. Connectors read files only through `connector.Config.File`; an architecture test refuses any other way.
- Connections of a guest cannot reach loopback, link-local addresses or the metadata services of cloud providers. The address is checked after the name was resolved, at the moment of connecting (`netx.Policy.Shield`).
- No source of any organisation reads the files of datactl itself.

What remains shared is the network around the host. A guest can name any other address that the server reaches. Where organisations do not trust each other, put the server into a segment that reaches only what all of them may see, or run one installation for each.
