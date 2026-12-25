# AI inventory

The AI inventory lists the AI systems of your organisation: applications and assistants, agents, models, model services, MCP servers with their tools, resources and prompts, vector stores, datasets, frameworks and model files. For each it shows how datactl knows, who answers for it, what it can reach and what changed.

datactl only reads. It never calls a tool, reads a resource, renders a prompt or starts a program.

## Where entries come from

| Origin | What it shows | What you do |
|---|---|---|
| Gateway | Agents, models, tools and destinations that were used in the last 30 days, with volume and last use | Nothing; it runs every five minutes |
| Registry | Registered agents, applications and gateway routes | Nothing |
| MCP server | The tools, resources and prompts a server lists, with a digest of each definition | Name the server |
| Model service | The models of an OpenAI-compatible service (vLLM, LiteLLM and others) or of Ollama | Name the service |
| Files | MCP client configurations, compose and Kubernetes manifests, `Modelfile`, model files (GGUF, safetensors, ONNX) and dependency files with AI libraries | Name a `files` source |
| Import or a person | What you declare | Register or import |

Every fact is marked **declared**, **observed** or **inferred**. When two origins disagree, both values are shown under **conflicts**.

## Name a place to look at

You need the permission `ai.discover` (tenant administrators have it) and a recent second factor. For a `files` source you also need the right to manage that source.

```
POST /api/v1/ai/discovery
{"name": "Orders tools", "kind": "mcp", "url": "https://tools.internal/mcp",
 "credential": "file:/etc/datactl/secrets/tools-token", "environment": "production",
 "schedule": "daily", "enabled": true}
```

- `kind` is `mcp`, `openai_models`, `ollama` or `files`. For `files` give `source_id` and no address.
- `credential` is a [reference to a secret](secrets.md). datactl sends it as a bearer token to the host and port of `url` and nowhere else. Redirects are not followed.
- Organisations that do not run the server cannot name addresses of the server itself.

Start a run with `POST /api/v1/ai/discovery/{id}/run`. The list shows the state of the last run:

| State | Meaning |
|---|---|
| `ok` | Everything that was listed was read |
| `partial` | Something is missing; the problem says what. Nothing was removed |
| `failed` | No usable answer |
| `refused` | The credential, the address or the source was refused |

Anything but `ok` means that there may be AI systems that the inventory does not have.

## Review an entry

An entry is **discovered**, **under review**, **approved**, **restricted**, **prohibited** or **retired**. Approving, restricting, prohibiting and retiring need `ai.approve` (approvers and tenant administrators) and a recent second factor. Approve with the `definitions_digest` that the entry shows: datactl refuses when a definition changed after you looked.

Approving can name the `approved_tiers` and `approved_destinations` at the same time.

Prohibiting an entry raises a case when it is seen. It does not block traffic by itself: write a [policy](#hold-tools-whose-definition-nobody-approved) or turn the gateway route off.

Edit an entry to record its purpose, environment, approved data tiers and destinations, and the accounts it reads data with. To name an owner, propose a [responsibility](ownership.md) with `target_type` `ai`; only the person can accept it.

## Reconcile

`GET /api/v1/ai/reconciliation` lists unapproved systems in use, approved systems that nobody uses, entries without an owner and possible duplicates. Merge duplicates (`/assets/{id}/merge`) or keep them apart (`/assets/{id}/distinct`). datactl never merges by name.

## Changes

A review opens when, after the first sight of an entry, a tool definition or model version changes, a server offers a new tool, an agent gets a new route, sends data somewhere new or a new class of data comes within reach. Descriptions come from the server: treat them as untrusted text. Accept a change to make it the approved state, or reject it with a reason.

## Hold tools whose definition nobody approved

Add a rule to your policy and deploy it:

```yaml
  - id: only-approved-tools
    title: Only tools whose definition was approved
    tier: guardrail
    effect: deny
    code: guardrail
    owner: platform-security
    reason: The definition of this tool is not the approved one.
    match:
      all:
        - {fact: channel, op: eq, value: gateway.mcp}
        - {fact: action, op: eq, value: tool.call}
        - {fact: tool.definition, op: ne, value: approved}
```

Before you deploy, discover and approve the servers behind your routes. Test in `observe` mode first. The server is matched by the address of the route's upstream, so name the same address in discovery. A gateway that restarted treats a definition as unknown until a client listed the tools, and this rule holds the call until then.

## What can a system reach

`GET /api/v1/ai/assets/{id}/reach` joins the system's accounts with the access graph. It needs `access.read`. `?overshared=true` shows only what everybody or anybody can read too. `changes` in the answer lists grants and memberships in the form of a [change proposal](changes.md); another person approves it.

`unknown` lists what the answer cannot say. An empty list of objects with unknowns does not mean that the system reaches nothing.

## Import a registry

`POST /api/v1/ai/import` with `format` `csv` or `json`, the `content` and `apply` false shows what would happen. Send the same content with `apply` true and the `preview_digest`. Columns: `kind`, `name`, `description`, `purpose`, `environment`, `url`, `digest`, `service_id`, `account_ids` (separated by `;`). At most 1 MiB and 2,000 rows. An import never approves anything.

## Cases

Five rules open [cases](cases.md): an unapproved system in use (last 7 days), a prohibited system seen, an approved application, assistant or agent without an accepted owner, a changed definition of a tool in use, and a system that reaches restricted data without approval. Switch them off or set their severity with the other rules.

## What datactl cannot see

- Traffic that does not pass a datactl gateway. An agent that calls a model directly is invisible unless a file or a server shows it.
- What a tool does, which data an MCP server or index reads (declare the account), and what a model was trained on.
- MCP servers over standard input and output, or the older SSE transport.
- Model services with other listing interfaces, and cloud AI services of providers (no connector yet).
- Files that a `files` source does not read, sources in `metadata` mode, configuration files over 1 MiB and digests of model files over 8 GiB.
- A container manifest shows what is written down, not what runs.
- Secrets in files are found by the same detectors as in scans; they can miss some.

Limits of one run: 1,000 tools, resources or prompts per server, 50 pages, 4 MiB per answer, 60 seconds (10 minutes for files), 200,000 files and 2,000 configuration files.
