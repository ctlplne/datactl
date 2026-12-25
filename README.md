# datactl

datactl is a self-hosted data security platform from ctlplne studio. It connects to databases, object stores, file folders, Microsoft 365, Google Workspace and directories, finds sensitive data in them, and explains which people, workloads and AI agents can reach it and why. A finding says what class of data was seen, how often, how sure datactl is and where. It never holds the value.

It also controls where data goes. A gateway sits between applications or agents and their models, tools (over MCP, the Model Context Protocol) and file receivers, and applies signed policy to each request. It can also judge web traffic for a proxy and hold outgoing mail for a reviewer. For PostgreSQL, a permission can be removed through a proposed, approved, observed and reversible change. PostgreSQL is the only datastore it needs, and it makes no connection that you did not configure.

## Status

No release exists. Licence terms are not decided and no licence is granted: see [licensing](docs/legal/licensing.md). Nobody outside the development has installed or used it. No security reporting address is published yet.

## What works

The [support matrix](docs/reference/support-matrix.md) lists each source and channel with what it was tried against. In short, from the source tree:

- Discovery and classification of PostgreSQL, MySQL, MariaDB, MongoDB, Valkey, MinIO (the S3 interface), local folders, OpenLDAP and Samba AD, tested against those servers.
- Discovery, classification and access for Microsoft 365 (SharePoint, OneDrive, Teams, Exchange) and Google Workspace (Drive, Gmail), tested against stand-ins that follow the vendors' documentation, never against a real tenant.
- Access explanation and reviewed permission changes for PostgreSQL, in the console.
- An inventory of AI systems from evidence, with what each one can reach.
- Who used data, read from audit logs, as a timeline that shows its gaps, with alerts for unusual use.
- Policy writing, simulation, approval and rollout in the console, and a gateway that enforces it, tested with test models and tools, with Squid as the web proxy and with Postfix as the mail server.
- Sign-in with a second factor, or with an identity provider (OpenID Connect and SAML, tested with Keycloak) and provisioning over SCIM, separate roles, tenant separation in the database, an audit trail, encrypted backup and restore, and signed evidence with a separate verifier.
- One lab walkthrough takes an installation from its first start to its removal: scan, classify, enforce, an incident that reaches the deputy, a reviewed repair, a restore on another host and an offline check of the evidence. CI runs all 44 steps on every push, on one machine with synthetic data.
- The Helm chart installs on a Kubernetes cluster in CI, with a gateway in two copies.

## What does not work yet

- Classification is not accurate enough to block on: precision 0.909 and recall 0.804 on 1,664 documents nobody tuned against (commit b0c7505).
- The console has no screens for cases, ownership, notifications, evidence, backups, export, the AI inventory, held mail or activity. Those are API or command line only.
- No Slack, Salesforce, warehouse, SQL Server or Oracle connector. No browser or endpoint controls. No privacy workflows.
- AWS, Azure, Google Cloud, Microsoft 365, Google Workspace, mail, chat and paging providers were never used with a real account.
- No seven-day run, no failover between hosts, no human trial, no independent security review.

Details are in [findings](qualification/findings.yaml) and the [roadmap](ROADMAP.md).

## Build and start from source

You need Go 1.26.10 or newer (the build selects the toolchain in `go.mod`), Node.js 22.13, 24 or 26 with npm 10 or newer, make, and the PostgreSQL 16 server programs (`initdb`, `postgres`). Linux or macOS.

```sh
make console build
./bin/datactl start --data "$HOME/datactl-trial" --postgres-bin "$(dirname "$(command -v initdb)")"
```

On Debian and Ubuntu `initdb` is not on `PATH`: use `--postgres-bin /usr/lib/postgresql/16/bin`. The console and API listen on `127.0.0.1:8470`. The built-in gateway starts on `127.0.0.1:8480` once the first administrator exists. Stop with Ctrl-C. To remove the trial, delete the data directory and the checkout.

## First result

Without a server, classify a file. The values below are documented test numbers and an invented person.

```sh
printf 'name,card,email\nNora Lindqvist,4111 1111 1111 1111,nora@example.com\n' > customers.csv
./bin/datactl scan customers.csv
```

It prints the classes, counts and places found, and no values.

With the server running:

1. Open `http://127.0.0.1:8470/setup` and enter the setup code that `datactl start` printed.
2. Create the first administrator and add the code of an authenticator app.
3. Under **Sources**, add a PostgreSQL database with a read-only role ([how](docs/operators/sources/postgresql.md)), check it, activate it and start a scan.
4. Open **Explorer** to see the findings and why each was made.

## How it is built

One Go binary runs the control plane (API, console, scans) and the gateway. The console is TypeScript, embedded in the binary. Every tenant table has forced row-level security. A second program, `datactl-verify`, checks exported evidence using only the standard library. See the [architecture overview](docs/architecture/overview.md), [data flows](docs/architecture/data-flows.md) and the [documentation index](docs/README.md).
