# Cyera public capability baseline

Dated ledger of Cyera capabilities as publicly documented, retrieved 2026-12-25. It defines the functional-parity scope for datactl. The machine-readable source of truth is `baseline.yaml`; this summary is generated from it.

Method: public vendor pages, release notes, blog posts, press releases, and marketplace or community listings. No access to the competitor product was used, so every entry is a vendor claim, not an observation. Availability follows the source wording; `unknown` means the source did not state it. Pages seen only through search results are marked partial in the source list.

Totals: 382 outcomes, 42 sources.

## P01 Platform (83 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 6 | 5 | 0 | 0 | 0 | 1 |
| integrate | 64 | 60 | 0 | 2 | 0 | 2 |
| remediate | 7 | 4 | 0 | 0 | 0 | 3 |
| report | 5 | 4 | 0 | 0 | 0 | 1 |

Providers and areas: akamai (1), alation (1), anecdotes (1), armorcode (1), atlan (1), axonius (1), blinkops (1), breeze (1), cato (1), cohesity (1), collibra (1), cribl (1), crowdstrike (1), dazz (1), elastic (1), email (1), euno (1), eve (1), foundational (1), gambit (1), grip (1), impac (1), informatica (1), island (1), jira (1), lucidum (1), mate (1), mave (1), nagomi (1), native_security (1), panorays (1), pentera (1), platform (23), reco (1), secoda (1), security_hub (1), seemplicity (1), sentinel (1), sentinelone (1), servicenow (2), seven_ai (1), shift (1), slack (1), snowflake (1), sola (1), splunk (1), stream_security (1), surf (1), swimlane (1), tamnoon (1), teams (1), tines (1), torq (1), upwind (1), valence (1), vega (1), wiz (1), x_analytics (1), zafran (1), zapier (1).

Preview, announced or service items:

- `P01.INFORMATICA.catalog.classification.sync` (announced)
- `P01.ARMORCODE.vulnerability.context.sync` (announced)

## P02 Data discovery (80 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 37 | 26 | 0 | 0 | 0 | 11 |
| deploy | 1 | 1 | 0 | 0 | 0 | 0 |
| discover | 35 | 20 | 1 | 0 | 0 | 14 |
| govern | 1 | 0 | 1 | 0 | 0 | 0 |
| read | 2 | 2 | 0 | 0 | 0 | 0 |
| remediate | 1 | 0 | 1 | 0 | 0 | 0 |
| report | 1 | 1 | 0 | 0 | 0 | 0 |
| verify | 2 | 0 | 0 | 0 | 0 | 2 |

Providers and areas: ai_workload (1), azure_blob (2), box (2), cockroachdb (2), collab (1), databricks (2), db2_ibm_i (2), ec2 (2), exchange_online (2), gcp_storage (2), google_workspace (2), hyperv (1), m365 (1), mariadb (2), mongodb (2), mssql (2), mysql (2), netapp (2), onedrive (2), oracle (2), oracle_rac (2), platform (22), powerscale (2), rds (2), s3 (2), salesforce (2), servicenow (2), sharepoint (2), smb (2), snowflake (2), teams (2), yugabyte (2).

Preview, announced or service items:

- `P02.PLATFORM.retention.govern` (preview)
- `P02.PLATFORM.retention.remediate` (preview)
- `P02.PLATFORM.data_lineage.discover` (preview)

## P03 Access (46 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 1 | 0 | 0 | 0 | 0 | 1 |
| discover | 6 | 3 | 0 | 0 | 0 | 3 |
| enforce | 2 | 0 | 0 | 0 | 0 | 2 |
| govern | 7 | 0 | 0 | 0 | 0 | 7 |
| integrate | 11 | 8 | 0 | 3 | 0 | 0 |
| read | 3 | 1 | 0 | 0 | 0 | 2 |
| remediate | 15 | 6 | 0 | 0 | 0 | 9 |
| report | 1 | 0 | 0 | 0 | 0 | 1 |

Providers and areas: ad (1), aws_secrets_manager (1), azure_key_vault (1), clutch (1), cyberark (1), delinea (1), entra (1), gcp_secret_manager (1), google_workspace (1), hashicorp_vault (1), linx (1), m365 (8), oasis (1), okta (1), platform (18), rig (1), s3 (2), sailpoint (1), saviynt (1), twine (1), veza (1).

Preview, announced or service items:

- `P03.SAILPOINT.identity.context.sync` (announced)
- `P03.VEZA.identity.context.sync` (announced)
- `P03.LINX.identity.context.sync` (announced)

## P04 AI posture (29 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 2 | 0 | 0 | 0 | 0 | 2 |
| classify | 2 | 0 | 0 | 0 | 0 | 2 |
| discover | 18 | 2 | 0 | 2 | 0 | 14 |
| enforce | 1 | 0 | 0 | 0 | 0 | 1 |
| govern | 1 | 0 | 0 | 0 | 0 | 1 |
| read | 1 | 0 | 1 | 0 | 0 | 0 |
| report | 1 | 0 | 0 | 0 | 0 | 1 |
| verify | 3 | 0 | 0 | 0 | 0 | 3 |

Providers and areas: agentforce (1), azure_ai_foundry (1), bedrock_agentcore (1), bedrock_agents (1), chatgpt_enterprise (1), claude_enterprise (1), copilot_studio (1), databricks (1), gemini (1), ms_agent365 (1), platform (17), snowflake (1), vertex (1).

Preview, announced or service items:

- `P04.VERTEX.agent.discover` (announced)
- `P04.COPILOT_STUDIO.agent.discover` (announced)
- `P04.PLATFORM.agent_graph.read` (preview)

## P05 Runtime (23 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 2 | 0 | 0 | 0 | 0 | 2 |
| deploy | 1 | 0 | 1 | 0 | 0 | 0 |
| discover | 2 | 0 | 1 | 0 | 0 | 1 |
| enforce | 9 | 0 | 1 | 0 | 0 | 8 |
| govern | 1 | 0 | 0 | 0 | 0 | 1 |
| integrate | 4 | 0 | 0 | 0 | 0 | 4 |
| read | 1 | 0 | 0 | 0 | 0 | 1 |
| report | 1 | 0 | 0 | 0 | 0 | 1 |
| verify | 2 | 0 | 1 | 0 | 0 | 1 |

Providers and areas: azure_ai_foundry (1), bedrock (1), browser (5), claude_enterprise (1), endpoint (2), platform (12), snowflake (1).

Preview, announced or service items:

- `P05.BROWSER.ai_tool.discover` (preview)
- `P05.BROWSER.prompt.enforce.block` (preview)
- `P05.BROWSER.account_type.verify` (preview)
- `P05.BROWSER.deploy.deploy` (preview)

## P06 Data movement and DLP (32 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 2 | 1 | 0 | 0 | 0 | 1 |
| deploy | 1 | 0 | 0 | 0 | 0 | 1 |
| enforce | 4 | 0 | 0 | 0 | 0 | 4 |
| govern | 5 | 2 | 0 | 0 | 0 | 3 |
| integrate | 13 | 6 | 0 | 1 | 0 | 6 |
| read | 6 | 4 | 1 | 0 | 0 | 1 |
| report | 1 | 1 | 0 | 0 | 0 | 0 |

Providers and areas: abnormal (1), browser (1), cyphlens (1), daylight (1), endpoint (6), eshare (1), google_workspace (1), kiteworks (1), netskope (1), palo_alto (1), platform (12), proofpoint (1), purview (1), reliaquest (1), workday (1), zscaler (1).

Preview, announced or service items:

- `P06.WORKDAY.employee.context.sync` (announced)
- `P06.PLATFORM.lineage.read` (preview)

## P07 Detection and response (20 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 9 | 4 | 0 | 0 | 1 | 4 |
| integrate | 1 | 0 | 0 | 0 | 0 | 1 |
| read | 6 | 2 | 0 | 0 | 0 | 4 |
| remediate | 1 | 1 | 0 | 0 | 0 | 0 |
| report | 3 | 1 | 0 | 0 | 2 | 0 |

Providers and areas: exchange_online (1), google_workspace (1), m365 (1), netapp (1), platform (15), sentinel (1).

Preview, announced or service items:

- `P07.PLATFORM.threat_intel.activity` (service)
- `P07.PLATFORM.breach_readiness.report` (service)
- `P07.PLATFORM.incident_impact.report` (service)

## P08 Privacy (36 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| discover | 14 | 1 | 0 | 0 | 0 | 13 |
| govern | 7 | 5 | 0 | 0 | 0 | 2 |
| integrate | 6 | 3 | 0 | 2 | 0 | 1 |
| read | 3 | 1 | 0 | 0 | 0 | 2 |
| remediate | 2 | 2 | 0 | 0 | 0 | 0 |
| report | 3 | 3 | 0 | 0 | 0 | 0 |
| verify | 1 | 0 | 0 | 0 | 0 | 1 |

Providers and areas: azure (1), box (1), chatgpt (1), docusign (1), dropbox (1), gtm (1), intercom (1), platform (17), postgres (1), s3 (1), salesforce (2), shopify (1), slack (1), snowflake (1), stripe (1), twilio (1), workday (1), zendesk (1), zoom (1).

Preview, announced or service items:

- `P08.BOX.dsr.connect` (announced)
- `P08.SALESFORCE.dsr.connect` (announced)

## P09 Security operations AI (16 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| discover | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 6 | 6 | 0 | 0 | 0 | 0 |
| integrate | 1 | 1 | 0 | 0 | 0 | 0 |
| read | 5 | 4 | 0 | 0 | 0 | 1 |
| remediate | 1 | 0 | 0 | 0 | 0 | 1 |
| report | 2 | 2 | 0 | 0 | 0 | 0 |

Providers and areas: platform (16).

## P10 Deployment and service (17 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| deploy | 9 | 8 | 0 | 0 | 0 | 1 |
| discover | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 2 | 1 | 0 | 0 | 0 | 1 |
| report | 2 | 1 | 0 | 0 | 1 | 0 |
| verify | 3 | 0 | 0 | 0 | 0 | 3 |

Providers and areas: aws (2), azure (1), cohesity (1), platform (13).

Preview, announced or service items:

- `P10.PLATFORM.risk_assessment.service` (service)

## Caveats

- Release notes and blogs carry dates that postdate others in the same set; dates are recorded as published.
- Status `ga` applies only where a source presents the item as available. Preview, beta and early-access labels map to `preview`.
- Managed-human services (DataWatcher, assessments, breach readiness) are `service`; marketplace and commercial channels are `excluded_candidate`.
- Vendor performance and precision figures are claims without published methodology.
