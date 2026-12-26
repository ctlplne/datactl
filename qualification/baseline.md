# Cyera public capability baseline

The [dated comparison ledger](baseline.yaml) contains **441 outcomes from 63 sources** as of 2026-12-26. All 441 comparison decisions remain pending. No one has run the competitor product for this assessment. Source documents describe vendor claims. They leave efficacy, licensing, regional availability and current versions to be verified.

## Changes on 2026-12-26

The first 382 outcomes and 42 sources retain the 2026-12-25 record. This review adds 59 more specific outcomes and 21 sources. Some new rows split earlier claims by operation or platform. Counts describe the work to test and overlap across rows. The review covers selected claims and leaves the full source refresh open.

- [Snowflake](https://www.cyera.com/blog/cyera-snowflake-move-at-the-speed-of-ai) has separate claims for assigning a column tag, observing native masking, querying risk in Cortex Analyst and producing an executive report. The vendor labeled these generally available. It described Cortex agent visibility as a private preview. The [datactl Snowflake connector](../docs/operators/sources/snowflake.md) has stand-in coverage for privilege changes. Masking needs separate source observations from two roles.
- [Databricks](https://www.cyera.com/blog/cyera-agent-guardian-databricks-visibility-and-governance-for-enterprise-ai-agents) and [Microsoft 365](https://www.cyera.com/blog/microsoft-365-copilot-oversharing-which-permissions-should-you-review-first) now have direct sources for earlier title-only leads. Test Unity Gateway input and output independently of catalog discovery. Confirm Graph label changes at the provider. Verify retrieval separately from a Copilot readiness score.
- [Claude Enterprise inference hooks](https://www.cyera.com/blog/detect-and-block-sensitive-prompts-through-claudes-inference-hooks-with-cyera-agent-guardian) run on the [provider side](https://platform.claude.com/docs/en/manage-claude/inference-hooks). A blocked inference can still leave a stored message. Record client egress, provider retention and model execution separately. [Bedrock invocation logs](https://www.cyera.com/latest-releases/amazon-bedrock-agentcore-coverage) give activity evidence only where enabled. [Endpoint](https://www.cyera.com/platform/endpoint) offline behavior needs per-channel native tests.
- [Model log classification](https://www.cyera.com/blog/your-llm-logs-are-sensitive-data-treat-them-like-it), [historical access](https://www.cyera.com/platform/access-trail) and [Sentinel ingestion](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors-reference) need independent manifests. A retention setting alone leaves gaps untested. A successful push of an event leaves inventory and identity queries untested.
- [DSR Automation](https://www.cyera.com/blog/a-new-era-for-data-privacy-introducing-data-subject-request-dsr-automation) is an [optional add-on](https://www.cyera.com/pricing). Its [product page](https://www.cyera.com/platform/dsr) claims over 2,400 integrations without a per-operation list. Obtain that list and verify each claimed action. The [illustrated request states](https://www.cyera.com/platform/privacy) are insufficient to establish availability for the five original provider rows with IDs ending in `.dsr.connect`. Their historical grades need review.

## Reading the counts

The tables group rows by documented availability. The original `ga` labels include features presented as available in vendor materials. This update uses `ga` only for explicit general-availability claims at publication. The new rows include five such claims, two previews and 52 whose exact availability remains unknown. Each new entry links related [datactl capabilities](capabilities.yaml) and names what to observe. None has a completed comparative test.

Applicability is a separate field. The ledger retains 418 required rows, 11 previews, seven services and five proposed exclusions. The five proposals remain open. A service may already be on sale and still require a separate staffing assessment.

## P01 Platform (88 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 7 | 5 | 0 | 0 | 0 | 2 |
| integrate | 66 | 60 | 0 | 2 | 0 | 4 |
| read | 2 | 0 | 0 | 0 | 0 | 2 |
| remediate | 7 | 4 | 0 | 0 | 0 | 3 |
| report | 5 | 4 | 0 | 0 | 0 | 1 |

Providers and areas include akamai (1), alation (1), anecdotes (1), armorcode (1), atlan (1), axonius (1), blinkops (1), breeze (1), cato (1), cohesity (1), collibra (1), cribl (1), crowdstrike (1), dazz (1), elastic (1), email (1), euno (1), eve (1), foundational (1), gambit (1), grip (1), impac (1), informatica (1), island (1), jira (1), lucidum (1), mate (1), mave (1), nagomi (1), native_security (1), panorays (1), pentera (1), platform (26), reco (1), secoda (1), security_hub (1), seemplicity (1), sentinel (1), sentinelone (1), servicenow (4), seven_ai (1), shift (1), slack (1), snowflake (1), sola (1), splunk (1), stream_security (1), surf (1), swimlane (1), tamnoon (1), teams (1), tines (1), torq (1), upwind (1), valence (1), vega (1), wiz (1), x_analytics (1), zafran (1), zapier (1).

### Preview, announced or service claims

- `P01.INFORMATICA.catalog.classification.sync` (announced)
- `P01.ARMORCODE.vulnerability.context.sync` (announced)

## P02 Data discovery (82 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 38 | 26 | 0 | 0 | 0 | 12 |
| deploy | 1 | 1 | 0 | 0 | 0 | 0 |
| discover | 36 | 20 | 1 | 0 | 0 | 15 |
| govern | 1 | 0 | 1 | 0 | 0 | 0 |
| read | 2 | 2 | 0 | 0 | 0 | 0 |
| remediate | 1 | 0 | 1 | 0 | 0 | 0 |
| report | 1 | 1 | 0 | 0 | 0 | 0 |
| verify | 2 | 0 | 0 | 0 | 0 | 2 |

Providers and areas include ai_workload (1), azure_blob (2), box (2), cockroachdb (2), collab (1), databricks (2), db2_ibm_i (2), ec2 (2), exchange_online (2), gcp_storage (2), google_workspace (2), hyperv (1), m365 (1), mariadb (2), mongodb (2), mssql (2), mysql (2), netapp (2), onedrive (2), oracle (2), oracle_rac (2), platform (24), powerscale (2), rds (2), s3 (2), salesforce (2), servicenow (2), sharepoint (2), smb (2), snowflake (2), teams (2), yugabyte (2).

### Preview, announced or service claims

- `P02.PLATFORM.retention.govern` (preview)
- `P02.PLATFORM.retention.remediate` (preview)
- `P02.PLATFORM.data_lineage.discover` (preview)

## P03 Access (51 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 1 | 0 | 0 | 0 | 0 | 1 |
| discover | 6 | 3 | 0 | 0 | 0 | 3 |
| enforce | 3 | 1 | 0 | 0 | 0 | 2 |
| govern | 7 | 0 | 0 | 0 | 0 | 7 |
| integrate | 11 | 8 | 0 | 3 | 0 | 0 |
| read | 4 | 1 | 0 | 0 | 0 | 3 |
| remediate | 17 | 7 | 0 | 0 | 0 | 10 |
| report | 2 | 0 | 0 | 0 | 0 | 2 |

Providers and areas include ad (1), aws_secrets_manager (1), azure_key_vault (1), clutch (1), cyberark (1), delinea (1), entra (1), gcp_secret_manager (1), google_workspace (1), hashicorp_vault (1), linx (1), m365 (11), oasis (1), okta (1), platform (18), rig (1), s3 (2), sailpoint (1), saviynt (1), snowflake (2), twine (1), veza (1).

### Preview, announced or service claims

- `P03.SAILPOINT.identity.context.sync` (announced)
- `P03.VEZA.identity.context.sync` (announced)
- `P03.LINX.identity.context.sync` (announced)

## P04 AI posture (40 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 2 | 0 | 0 | 0 | 0 | 2 |
| classify | 2 | 0 | 0 | 0 | 0 | 2 |
| discover | 19 | 2 | 0 | 2 | 0 | 15 |
| enforce | 1 | 0 | 0 | 0 | 0 | 1 |
| govern | 1 | 0 | 0 | 0 | 0 | 1 |
| integrate | 1 | 0 | 1 | 0 | 0 | 0 |
| read | 9 | 0 | 2 | 0 | 0 | 7 |
| report | 1 | 0 | 0 | 0 | 0 | 1 |
| verify | 4 | 0 | 0 | 0 | 0 | 4 |

Providers and areas include agentforce (1), azure_ai_foundry (1), bedrock_agentcore (4), bedrock_agents (1), chatgpt_enterprise (1), claude_enterprise (1), copilot_studio (1), databricks (6), gemini (1), ms_agent365 (2), platform (18), snowflake (2), vertex (1).

### Preview, announced or service claims

- `P04.VERTEX.agent.discover` (announced)
- `P04.COPILOT_STUDIO.agent.discover` (announced)
- `P04.PLATFORM.agent_graph.read` (preview)
- `P04.SNOWFLAKE.cortex.identity.read` (preview)
- `P04.MS_AGENT365.risk.export` (preview)

## P05 Runtime (35 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 4 | 0 | 0 | 0 | 0 | 4 |
| deploy | 1 | 0 | 1 | 0 | 0 | 0 |
| discover | 2 | 0 | 1 | 0 | 0 | 1 |
| enforce | 16 | 1 | 1 | 0 | 0 | 14 |
| govern | 3 | 0 | 0 | 0 | 0 | 3 |
| integrate | 4 | 0 | 0 | 0 | 0 | 4 |
| read | 1 | 0 | 0 | 0 | 0 | 1 |
| report | 1 | 0 | 0 | 0 | 0 | 1 |
| verify | 3 | 0 | 1 | 0 | 0 | 2 |

Providers and areas include azure_ai_foundry (1), bedrock (2), browser (5), claude_code (1), claude_enterprise (4), codex (1), databricks (2), endpoint (2), m365 (1), platform (15), snowflake (1).

### Preview, announced or service claims

- `P05.BROWSER.ai_tool.discover` (preview)
- `P05.BROWSER.prompt.enforce.block` (preview)
- `P05.BROWSER.account_type.verify` (preview)
- `P05.BROWSER.deploy.deploy` (preview)

## P06 Data movement and DLP (37 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 2 | 1 | 0 | 0 | 0 | 1 |
| deploy | 1 | 0 | 0 | 0 | 0 | 1 |
| enforce | 7 | 0 | 0 | 0 | 0 | 7 |
| govern | 5 | 2 | 0 | 0 | 0 | 3 |
| integrate | 13 | 6 | 0 | 1 | 0 | 6 |
| read | 7 | 4 | 1 | 0 | 0 | 2 |
| report | 1 | 1 | 0 | 0 | 0 | 0 |
| verify | 1 | 0 | 0 | 0 | 0 | 1 |

Providers and areas include abnormal (1), browser (1), cyphlens (1), daylight (1), endpoint (11), eshare (1), google_workspace (1), kiteworks (1), netskope (1), palo_alto (1), platform (12), proofpoint (1), purview (1), reliaquest (1), workday (1), zscaler (1).

### Preview, announced or service claims

- `P06.WORKDAY.employee.context.sync` (announced)
- `P06.PLATFORM.lineage.read` (preview)

## P07 Detection and response (26 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| activity | 10 | 4 | 0 | 0 | 1 | 5 |
| integrate | 5 | 0 | 0 | 0 | 0 | 5 |
| read | 6 | 2 | 0 | 0 | 0 | 4 |
| remediate | 1 | 1 | 0 | 0 | 0 | 0 |
| report | 3 | 1 | 0 | 0 | 2 | 0 |
| verify | 1 | 0 | 0 | 0 | 0 | 1 |

Providers and areas include exchange_online (1), google_workspace (1), m365 (1), netapp (1), platform (17), sentinel (5).

### Preview, announced or service claims

- `P07.PLATFORM.threat_intel.activity` (service)
- `P07.PLATFORM.breach_readiness.report` (service)
- `P07.PLATFORM.incident_impact.report` (service)

## P08 Privacy (44 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| discover | 14 | 1 | 0 | 0 | 0 | 13 |
| govern | 9 | 5 | 0 | 0 | 0 | 4 |
| integrate | 6 | 3 | 0 | 2 | 0 | 1 |
| read | 5 | 1 | 0 | 0 | 0 | 4 |
| remediate | 5 | 2 | 0 | 0 | 0 | 3 |
| report | 3 | 3 | 0 | 0 | 0 | 0 |
| verify | 2 | 0 | 0 | 0 | 0 | 2 |

Providers and areas include azure (1), box (1), chatgpt (1), docusign (1), dropbox (1), gtm (1), intercom (1), platform (25), postgres (1), s3 (1), salesforce (2), shopify (1), slack (1), snowflake (1), stripe (1), twilio (1), workday (1), zendesk (1), zoom (1).

### Preview, announced or service claims

- `P08.BOX.dsr.connect` (announced)
- `P08.SALESFORCE.dsr.connect` (announced)

## P09 Security operations AI (20 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| classify | 1 | 0 | 0 | 0 | 0 | 1 |
| discover | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 7 | 6 | 0 | 0 | 0 | 1 |
| integrate | 1 | 1 | 0 | 0 | 0 | 0 |
| read | 6 | 5 | 0 | 0 | 0 | 1 |
| remediate | 1 | 0 | 0 | 0 | 0 | 1 |
| report | 3 | 3 | 0 | 0 | 0 | 0 |

Providers and areas include platform (18), snowflake (2).

## P10 Deployment and service (18 outcomes)

| Operation | Outcomes | ga | preview | announced | service | unknown |
|---|---|---|---|---|---|---|
| deploy | 9 | 8 | 0 | 0 | 0 | 1 |
| discover | 1 | 1 | 0 | 0 | 0 | 0 |
| govern | 2 | 1 | 0 | 0 | 0 | 1 |
| report | 2 | 1 | 0 | 0 | 1 | 0 |
| verify | 4 | 0 | 0 | 0 | 0 | 4 |

Providers and areas include aws (2), azure (1), cohesity (1), platform (14).

### Preview, announced or service claims

- `P10.PLATFORM.risk_assessment.service` (service)

## Evidence limits

- Separate vendor targets, reported measurements and buyer trials. For example, [Cyera's decision model article](https://www.cyera.com/blog/cyera-decisions-api-llm-judgement-at-classifier-speed) reports a median of about 100 ms for inference alone. Measure inference, added gateway time and end-to-end latency separately. Compare false alarms on the same legitimate workload with confidence intervals.
- Resolve conflicts before grading. The [deployment FAQ](https://www.cyera.com/contact-us) describes metadata sent to a hosted service, while the [DSPM page](https://www.cyera.com/platform/dspm) describes local deployment. Verify the exact topology and disconnected operation. The [Cy Agents launch](https://www.cyera.com/blog/introducing-cy-agents-protect-at-the-speed-of-ai-with-agents-that-know-what-matters-to-your-business) described Cy Remediate as forthcoming despite its inclusion in the [product FAQ](https://www.cyera.com/platform/cy-agents).
- The original source history retains partial fetches. A later reading of the [AWS listing](https://aws.amazon.com/marketplace/pp/prodview-bl5kqoymrgajm) on 2026-12-26 did not corroborate the FedRAMP reference in `P10.PLATFORM.compliance_cert.verify`. Confirm scope and status from current authoritative records before drawing any conclusion.
