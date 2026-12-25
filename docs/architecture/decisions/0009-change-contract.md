# 0009. One contract for every change at a provider

Status: accepted, 2026-12-25

## Decision

`internal/changes` is the only code that writes to a customer's system. The console, API, CLI, automation and assistant all go through it.

1. **Propose.** A person names permissions and, if they want, the access that should end. A set of removals that would leave another way to that access open is refused at once.
2. **Plan.** In the background datactl refreshes the permissions when they are older than 15 minutes, reads the live state of every target with the account for changes, and evaluates who loses what and who must keep access. The plan contains the exact statements, the exact earlier state and a digest over everything.
3. **Approve.** Another person decides about the plan with that digest. The decision is refused when the plan would by now end more accesses than it says. It holds for 72 hours.
4. **Execute.** At the moment of use the digest, the time limit, the settings of the source, the account at the provider and the present authority of both people are checked again. Every step is written down before it is sent. The connector compares the live state with the reviewed state inside the provider's own transaction and changes nothing that differs.
5. **Observe.** The identity that scans, which cannot change anything, reads the permissions again. datactl compares three things: the permissions at planning time without the removed ones, the accesses the approver was shown, and what the source says now.
6. **Close or recover.** A confirmed change closes itself. A partial, failed or unverified one stays open until a person accepts what is left or takes it back.

A reversal is a change of its own with its own plan and approval. It restores only what datactl removed, with the same options, and never a permission that would have expired, that somebody created again, or that a later change removed again.

| State of a step | Meaning |
|---|---|
| waiting | Not started |
| sent | Handed to the provider. After an interruption the next attempt looks first and sends again only if nothing happened. |
| done, already | In effect, by datactl or by somebody else |
| conflict | Somebody changed the target after the review. Nothing was sent, or nothing more. |
| refused, failed | The provider said no, or can never do it |
| uncertain | It was sent, and nobody could find out whether it happened. The next observation settles it. |
| cancelled | Withdrawn before it started |

An outage pauses a change. It does not fail it, because the approval is still good and nothing is lost by waiting for a person.

## Why

A tool that removes access can lock people out, undo a colleague's decision or repeat an old one. Those failures come from acting on an old picture, from trusting an answer that never arrived, and from calling a request a result. Each step above exists to make one of them impossible or visible.

## Consequences

- Connectors that can change a provider implement `connector.ChangeOpener` with an identity of its own. The account that scans is refused.
- A connector must be able to tell whether a target is still exactly as reviewed. Where a provider has no version for a permission, the connector builds one from every option it can read.
- Side effects of a provider's own commands belong in the plan. For example, PostgreSQL drops grants on columns together with one on the table, so the same transaction gives them back and the reviewer sees it.
- datactl cannot fence a provider. A worker that is frozen after it wrote a step down and wakes up after somebody took over still meets the version check at the provider. It could repeat a removal only if, during its sleep, two people had also approved and carried out the exact restoration.
- `internal/changes` is tested with the worker dying at every call, with lost answers, and with colleagues who edit at any moment. A randomised test compares every record with what the provider saw. `internal/access` carries out proposed repairs on real PostgreSQL servers and compares the outcome for every login with the prediction.
