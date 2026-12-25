# Roadmap

Open work, in order. An item leaves this list only when its rows in [the capability ledger](qualification/capabilities.yaml) are verified. The ledger and [the findings](qualification/findings.yaml) hold the detail. No dates are given.

## 1. Make what exists trustworthy

| Work | Needs |
|---|---|
| A lab walkthrough that passes: the backup key folder, the scan kind it asks for, the correction step, the first agent call, the revoked record | Reproduction on an idle machine |
| The Helm gateway on kind | The chart workflow |
| Operator pages that describe only what exists | Nothing |

## 2. Finish the first protected workflow (stages D0 and D1)

| Work | Needs |
|---|---|
| Console screens for cases, ownership, notifications, evidence, backup and restore, export, access approvals and gateway groups, each with browser tests | Nothing |
| Classification accurate enough to block for named classes | Detector work, then a new labelled set that nobody has seen |
| Release rehearsal run to the end: archive, packages, Compose, offline install | A runner; no publication |
| First-hour trials with fresh evaluators | People who did not build datactl |

## 3. Next stages

| Stage | Work |
|---|---|
| D2 | SQL Server, Oracle, Elasticsearch, DynamoDB, warehouses, collaboration and business applications, cloud identity and Okta, labels, incremental refresh, single sign-on and SCIM |
| D3 | AI inventory, retrieval and vector stores, agent delegation, the datactl MCP server |
| D4 | Browser, endpoint, email and file exchange controls; ticketing; exchange with existing controls |
| D5 | Privacy requests, records, assessments, consent, retention, access reviews, the optional assistant |
| D6 | Terraform provider, SDKs, optional integrations with other ctlplne products and open alternatives |
| D7, D8 | A separate worker role, redundant control plane, endurance, scale, latency, recovery between hosts, upgrades, independent trials, independent security review, comparison with the [dated baseline](qualification/baseline.md) |

## Decisions and resources that wait for the owner

| Decision or resource | Why it matters | Until then |
|---|---|---|
| Licence terms for the core and the client libraries | Needed before any distribution | No licence granted, see [licensing](docs/legal/licensing.md) |
| Release signing identity and publication target | Needed for a public release | Rehearsals sign with a throwaway key and publish nothing |
| Test accounts: AWS, Azure and Entra ID, Google Cloud and Workspace, Okta, Microsoft 365, Slack, PagerDuty, mail | Needed to verify connectors and channels | Emulators and stand-ins, marked as such |
| Separate hosts | Needed for failover and disaster recovery | Single-machine rehearsals |
| Independent evaluators and a security reviewer | Needed for usability and security verdicts | Verdicts stay open |
| A security reporting address | Operators need a place to report | None published |
