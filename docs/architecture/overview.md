# Architecture overview

datactl answers one question about a business process: can this person, workload or agent use this data for this purpose and send the result to that destination, and what actually happened? This document describes the parts that answer it, what each one may see, and how they behave when something fails.

## Components

```mermaid
flowchart LR
  subgraph site["Customer network"]
    subgraph cp["datactl server"]
      api["API + console"]
      sched["Scheduler and job queue"]
      polsvc["Policy authoring, simulation, signing"]
      pg[("PostgreSQL\nforced RLS")]
      api --- pg
      sched --- pg
      polsvc --- pg
    end
    worker["datactl worker\nconnector reads, bounded parsing,\nlocal classification"]
    gw["datactl gateway\nlocal policy evaluation,\nmodel, MCP and transfer enforcement"]
    parser["parser child process\nno network, resource limits"]
    worker --- parser
    worker -- "outbound HTTPS: asks for steps,\nreports findings and coverage" --> api
    gw -- "outbound HTTPS: fetches signed bundles,\nuploads decision records" --> api
    apps["Applications and agents"] --> gw
    worker -- "read-only" --> stores[("Data stores, files,\nSaaS, identity systems")]
  end
  gw --> models["Approved models and tools"]
  gw --> dest["Approved destinations"]
  admin["Operators"] --> api
```

One binary provides every role. A small site runs all of them in one process with a bundled PostgreSQL. A larger installation uses an external PostgreSQL and runs gateways next to the applications.

A site is read by the server itself or by workers that run at the site ([decision 0015](decisions/0015-workers.md)). The server reads customer content only for sources that it reads itself. Several servers on separate hosts have not been run. [Data flows](data-flows.md) describes what the code does now.

| Component | Owns | Never does |
|---|---|---|
| Server | Administration, inventory, orchestration of scans and changes, policy authoring and approval, cases, privacy workflows, audit, evidence signing requests | Read content of a site that has workers, sit on the path of an individual gateway decision |
| Worker | Steps at the sources of its site: authorised reads, parsing, classification, permission collection, approved provider changes through a separate privileged identity | Accept inbound connections, send or keep customer content |
| Parser child | Turning untrusted bytes into bounded text | Use the network, read other files, run longer than its budget |
| Gateway | Deciding and enforcing for each request with a signed local bundle | Call the server to decide, release content it could not inspect when policy requires inspection |
| Verifier | Checking exported evidence with a separately supplied key | Contact the server or the database |

## The path of a decision

1. An application or agent sends a request to the gateway with its own identity and, for delegated work, a task grant.
2. The gateway resolves facts: who is asking, for whom, for which purpose and resource, what the data contains, where it is going and how trustworthy that place is. Each fact is known, unknown or not applicable.
3. The local evaluator applies the active signed policy bundle. Unknown facts can restrict and never permit. The result names the rule, the facts and the policy revision.
4. The gateway performs the obligations (minimise, redact, hold and so on), then releases only what was decided. For streamed output it holds back enough text that a sensitive value cannot leave in pieces.
5. A decision record with safe facts and digests goes to a bounded local spool, then to the server. If the spool cannot accept records, policy decides whether affected requests stop.

Observation, coaching and enforcement are recorded as different things. An observed event is never reported as a prevention.

## The path of a scan

A source is registered with a credential reference, a permission manifest, a scope and a load budget. The scheduler creates jobs, and a job reads the source through a session of its connector: in the server, or in a worker of the source's site. It reads metadata first, then only the content the scope allows, parses it in a restricted child process (small texts of one scan may share one, and JSON in a database value is read without one, see [decision 0005](decisions/0005-untrusted-content.md)), classifies it where it was read, and reports findings with counts, confidence, coverage and safe explanations. Matched values never leave the process that read them. Coverage states keep absent, empty, denied, excluded, unsupported, encrypted, throttled, partial, sampled and stale apart.

A permission read that is refused one container or one group does not give up on the rest. It records a gap: the facts under it stay, every answer that rests on them says since when they could not be confirmed, a case or a change does not count them as confirmed, and what was removed elsewhere still ends. Only a read that breaks off ends nothing. A gap can say that the source itself turned the service off there. Such a gap is listed and counted apart and does not make a scan partial, unless something was seen below it before: then there is something that nobody can see any more. `GET /api/v1/sources/{id}/access-gaps` lists what is closed, since when, why and how much lies under it.

Some providers keep a feed of changes. A complete listing remembers its place in the feed before it begins, so what changes while it runs is read again. Scheduled scans then go on from the last place and touch only what changed: they store the new state of these objects, read their permissions where the provider tells them one by one, and inspect new content. The place moves in the same transaction that stores the end of the feed, so an interrupted scan reads the same changes again and nothing twice. datactl lists everything once a week, after an edit of the scope, when the provider forgot the place, and when a feed claims that most of a source is gone. The last case is held for a person if the listing says the same, because a lost right looks just like a clean-up. What a feed no longer shows without calling it deleted is marked missing until a complete listing confirms it. A source shows both times: when it was listed completely, and until when its changes are known. Everything about access that belongs to no single object, such as groups, is read by the complete scan.

## The path of a change

A person names a permission that should go. datactl reads its live state, works out who loses what and who must keep access, and shows the exact statements. Another person approves that plan. A separate account at the provider carries it out step by step and touches nothing that changed since the review. Then the scanning account looks again and confirms the effect. A lost answer is looked up before anything is sent again. [Decision 0009](decisions/0009-change-contract.md) has the details.

## Who deals with a problem

People accept responsibility for sources, folders, agents and destinations, and only they can accept. Rules look at a source after every reading and open a case when something is wrong. The plan for its severity says who is asked, how long they have and who is next. Taking a case or calling it fixed does not close it. A fresh look at the source does. [Decision 0010](decisions/0010-cases.md) has the details.

## Trust boundaries

| Boundary | Untrusted side | Protection |
|---|---|---|
| Browser to server | Any browser | Server-side sessions, CSRF tokens, step-up for sensitive actions, strict content security policy |
| Tenant to tenant | Any authenticated user | Forced row-level security, tenant-bound transactions, per-tenant keys |
| Worker to server | A compromised worker | An identity bound to one site, steps given away once, bounds and checks on every result, credentials only for the step at hand |
| Server to worker | A compromised server | The worker's operator decides where sources lead, which files they use and whether changes are made; no step returns content |
| Document to parser | Any file | Separate process with no network, memory, time and size limits |
| Agent to gateway | Prompts, tool output, model output | Treated as data only; they never grant authority; facts come from verified sources |
| Provider to connector | API responses | Schema checks, bounds, no trust in names as identity |
| Evidence to auditor | Our own storage | Hash chain, signed checkpoints, independent verifier |

## Data flow of the product itself

datactl has no telemetry, licence check, update check or remote asset. The complete list of outbound connections for each component, with how to disable each, is in [data flows](data-flows.md).

## Records and decisions

Architecture decisions are in [`decisions/`](decisions/). Tenancy rules are in [`tenancy.md`](tenancy.md). Dependencies with licences are in [`dependencies.md`](dependencies.md).
