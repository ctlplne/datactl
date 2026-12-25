# Roadmap

Open delivery work in order. An item leaves this list only when it is verified in the capability inventory with a test and evidence. Items that need a decision from the project owner are marked.

## Now: first protected workflow (stages D0 and D1)

1. Tenant isolation, sign-in with a second factor, audit chain and backup.
2. Read-only discovery of PostgreSQL, S3-compatible storage and files, with honest coverage states.
3. Local classification with explanations, corrections and customer terms.
4. Policy evaluation, signed bundles and the gateway for models and MCP tools.
5. Ownership, access explanation, reversible sharing changes and escalation.
6. The evaluation lab with a fictional company, an independent receiver and an expected-result oracle.
7. Evidence export and offline verification.

## Next

- D2: the remaining data stores, collaboration and business applications, identity systems, labels, lineage and incremental refresh.
- D3: AI inventory, retrieval and vector stores, agent delegation, the datactl MCP server.
- D4: browser, endpoint, email and file exchange controls.
- D5: privacy operations, assessments, access reviews and the optional assistant.
- D6: integrations with other ctlplne products and the open alternatives, Terraform provider, SDKs.
- D7 and D8: endurance, scale, recovery, upgrades, independent trials and the comparison with the dated baseline.

## Decisions for the owner

| Decision | Why it matters | Default until decided |
|---|---|---|
| Final licence terms for the core and the client libraries | Needed before any distribution | No licence granted, see `docs/legal/licensing.md` |
| Release signing identity and publication target | Needed for a public release | Rehearsals use a local trust root and are not published |
| Test accounts for commercial providers | Needed to verify connectors against real services | Connectors are tested against documented contracts and stand-ins and marked as such |
