# 0013. An AI inventory built from evidence

Status: accepted, 2026-12-25

## Decision

`internal/ai` keeps one inventory per tenant of the AI systems that run. It reads; it changes nothing outside datactl.

**Identity is evidence.** An entry is recognised by identity keys such as the address of an MCP server, the address of a model service with the name of a model, the digest of a model file or the identity of a registered agent. A name alone never joins two observations. A person can merge two entries; the keys move with them, so the next look finds the same one. Entries with the same kind and name are listed as possible duplicates until somebody merges them or says that they differ.

**Three kinds of statement.** Every fact is declared, observed or inferred and carries its origin. Facts from different origins stay side by side, and attributes that should have one value are reported as conflicts.

**Sources of observation.** Gateway decision records (counted again over 30 days on every run, so a repeated or interrupted run changes nothing), the registry of agents and routes, and places that an administrator named: MCP servers (initialise and list, never call, read or render), OpenAI-compatible and Ollama model services, and existing `files` sources, read through the same connector session as a scan.

**A run writes once.** Discovery reads without a transaction and stores everything in one, with the audit events and outbox entries. A run that is stopped leaves nothing. A run that did not see everything says `partial`, `failed` or `refused`, removes nothing and keeps the entries it had.

**Drift.** A change after the first sight of an entry opens a review: a changed definition or model version, a new tool of a server that was listed before, a new route, destination or data class. One open review exists per change.

**Policy.** The signed bundle lists the digests of approved tool definitions per MCP route. A new fact, `tool.definition` (approved, unapproved or unknown), lets a policy hold a tool whose definition is not the approved one. Policies that do not test it behave as before. Older gateways ignore the list and refuse a bundle whose policy uses the fact they do not know, as for any new fact. `internal/tooldef` computes the digest for discovery and gateway alike: canonical JSON (RFC 8785) of name, title, URI, description, media type, schemas, annotations and arguments.

**Reach** joins the accounts of a system (its own identity, declared accounts, accounts declared for the tool servers and stores it uses) with the access graph. Without an account the answer is "unknown", never "nothing".

## Why

An inventory that is filled in by hand is wrong from the first week. One that trusts names merges a sanctioned tool with a look-alike. One that shows a failed read as an empty result tells an organisation that it has no AI where it cannot see.

## Consequences

- The gateway compares what it saw in the server's own listing. After a restart of the gateway, and before a client listed the tools, `tool.definition` is unknown; a restricting rule then applies.
- A server that shows one definition to the discovery account and another to an agent is caught by the gateway, which digests what passes it, but the review opens only when discovery sees the change.
- Discovery does not start programs. MCP servers that run over standard input and output are known from configuration files only.
