# Leaving datactl

You can stop using datactl at any time and take everything along. Nothing in it needs a server of ctlplne, and no step below asks one for permission.

This page is for the administrator of an organisation in datactl (role **Tenant administrator**) and the people who run the connected systems. Plan half an hour for a small installation.

## What happens to your systems when datactl goes

- **Your data stores keep working.** datactl reads them with accounts of its own and is not in their way.
- **Permissions that datactl took away stay away.** The report below lists each of them with the statement that brings it back.
- **Applications and agents that go through a gateway stop** until you point them at their destinations directly. After that, nothing checks what they send. This is the one step to plan with the teams that run them.
- **Nobody is told about new problems any more.** Open cases stay open in the export.

## 1. Get the report

Open **Settings → Leave datactl**, or ask for it:

```
curl -H "Authorization: Bearer $TOKEN" https://datactl.example/api/v1/leaving
```

It lists, in the order in which to work through it:

1. work that is under way: changes, cases, exceptions, scans and tasks of agents;
2. every way through a gateway: what clients use now, where they have to go, which agents use it, and where the gateway took the credential from;
3. permissions that datactl took away and that are still away, with the statement that gives back exactly that one. A permission that would have ended by itself meanwhile is marked, and has no statement;
4. for each source, the accounts and helpers that were set up for datactl, with the statements that remove them;
5. credentials at other systems: mail accounts, webhooks, paging services, tokens;
6. what to keep.

datactl never runs these statements. An administrator of the other system reads and runs them. They use the settings of the source and what the last check saw, so they work even when datactl no longer has access.

## 2. Take everything along

**Download everything** on the same page gives a signed ZIP file with all that datactl holds for your organisation, made at one moment. It asks for your second factor, because the file has the names of people and the texts they wrote in it. Over the API it is `GET /api/v1/leaving/export` with the session of a person; a token cannot take it.

What is in it:

- every table as JSON Lines, with the same identifiers as in the API and in evidence bundles, so that references hold;
- the whole audit trail with its signed checkpoints;
- the report from step 1 as `LEAVING.txt`, for the people who work at the other systems.

What is not in it, and `README.txt` in the file says so again: credentials, passwords, hashes of tokens, private keys and work queues. datactl never stores values from your data, so none are in the file.

Also keep what is outside the file: evidence bundles that you downloaded, audit checkpoints that the server wrote to another system, the public keys of datactl, and the last [backup](backup.md) with its recovery key if you may want to come back.

## 3. Check the file before you go on

`datactl-verify` is one program without a server, for Linux, macOS and Windows. Get the public key first (**Settings → Signing keys**, purpose `evidence-manifest`) and keep it apart from the file.

```
datactl-verify datactl-export-20260301-101500.zip --key datactl.pub
```

It checks the signature, every file, the whole audit trail, that every row has the columns it should have, that references lead somewhere, and that no change, case, source or person that the trail speaks of is missing. A download that broke off has no manifest and does not pass.

Read a table with it, or with any tool that knows JSON Lines:

```
datactl-verify export.zip --key datactl.pub --table cases --csv > cases.csv
unzip -p export.zip tables/cases.jsonl | jq 'select(.state != "verified") | .title'
```

`tables.json` in the file describes every table and column. The format is in [export-format.md](../reference/export-format.md).

## 4. Work through the report

Take the steps in their order. For a PostgreSQL source with an account for changes, the statements look like this:

```sql
-- In the database appdb, as a superuser
DROP SCHEMA IF EXISTS datactl_change CASCADE;
DROP OWNED BY "datactl_change";
DROP ROLE "datactl_change";
-- then
DROP OWNED BY "datactl_scan";
DROP ROLE "datactl_scan";
```

`DROP OWNED` takes away every right that the account holds in the database, default privileges included. The accounts own nothing, so nothing of yours goes.

## 5. Stop datactl and remove it

Stop the server, the workers and the gateways, in this order: applications first, then gateways, then workers and the server. Remove the program the way you installed it.

The data directory, or the PostgreSQL database that you gave datactl, holds everything that datactl knew. The credentials in it can be opened with the root key, so delete the root key and the backups that contain it once the accounts at your sources are gone.

## Coming back

A [restore](backup.md) of the last backup brings the installation back as it was, held until an administrator releases it. The export is for reading and for other systems; it has no credentials, so it cannot be started.
