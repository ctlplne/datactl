# Roadmap

Open work, in order. An item leaves this list only when its rows in [the capability ledger](qualification/capabilities.yaml) are verified. The ledger and [the findings](qualification/findings.yaml) hold the detail. No dates are given.

## 1. Make what exists trustworthy

| Work | Needs |
|---|---|
| Operator pages that describe only what exists | Nothing |
| Limits for the load profile of a small site that a build must not exceed | Recorded runs on the same kind of machine |

## 2. Finish the first protected workflow (stages D0 and D1)

| Work | Needs |
|---|---|
| Console screens for the exposure rank, access reviews, privacy requests, SIEM export, cloud accounts, and sites with their workers, each with browser tests | Nothing |
| Classification accurate enough to block for named classes | Detector work, then a new labelled set that nobody has seen |
| Release rehearsal run to the end: archive, packages, Compose, offline install | A runner; no publication |
| First-hour trials with fresh evaluators | People who did not build datactl |

## 3. Next stages

| Stage | Work |
|---|---|
| D2 | SQL Server, Oracle, DynamoDB, Kafka, Salesforce, ServiceNow, writing labels; more kinds of sources at sites whose names stay there |
| D3 | Retrieval and vector stores, more agent platforms in the inventory, the datactl MCP server |
| D4 | Browser, endpoint and file exchange controls; ticketing; exchange with existing controls |
| D5 | Records of processing, assessments, consent, retention, reports, the optional assistant |
| D6 | Terraform provider, SDKs, optional integrations with other ctlplne products and open alternatives |
| D7, D8 | Redundant control plane, endurance, scale, latency, recovery between hosts, upgrades, independent trials, independent security review, comparison with the [dated baseline](qualification/baseline.md) |

## Decisions and resources that wait for the owner

| Decision or resource | Why it matters | Until then |
|---|---|---|
| Licence terms for the core and the client libraries | Needed before any distribution | No licence granted, see [licensing](docs/legal/licensing.md) |
| Release signing identity and publication target | Needed for a public release | Rehearsals sign with a throwaway key and publish nothing |
| Test accounts: AWS, Azure and Entra ID, Google Cloud and Workspace, Okta, Microsoft 365, Slack, Snowflake, Databricks, Atlassian, PagerDuty, mail | Needed to verify connectors and channels | Emulators and stand-ins, marked as such |
| The reference pages of Salesforce and ServiceNow, or test accounts there | Both vendors refuse programs that read their pages, and nothing is built from memory | No connector |
| Terms of the server images of SQL Server and Oracle | Needed to test against the real servers | Stand-ins at the level of statements |
| Separate hosts | Needed for failover and disaster recovery | Single-machine rehearsals |
| Independent evaluators and a security reviewer | Needed for usability and security verdicts | Verdicts stay open |
| A security reporting address | Operators need a place to report | None published |
