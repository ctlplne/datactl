# Privacy requests and legal holds

datactl helps you answer people who ask about their own data: access, correction, portable export, objection, restriction, deletion and appeal. It finds what your sources hold about one person, has a second person approve what will happen, gives each system a task, and looks again afterwards.

datactl gives no legal advice and claims no certification. Whether a request is valid, which term applies, what you may refuse and what a hold has to cover are your decisions. Deadlines, notices and retention times are settings of your organisation.

## Who does what

| Role | Does | Cannot |
|---|---|---|
| Privacy reviewer (`privacy_reviewer`) | Takes in requests, enters identifiers, checks identity, searches, decides about records, blacks out, submits, proposes holds | Approve |
| Legal approver (`legal_approver`) | Approves or returns requests, refuses them, approves and ends holds | Work on requests, see tasks' records before approval |
| Privacy fulfilment (`privacy_fulfiller`) | Does the tasks, builds the package, sees approved records | See who asked, search, decide |
| Privacy officer (`privacy_officer`) | All of the above except fulfilment, and changes settings and deadline rules | Approve a request that they worked on |
| Auditor | Reads the queue, states and dates | See who asked or what a record says |

Security roles and the tenant administrator do not see requests. Whoever added an identifier, searched, decided, checked identity, redacted or submitted a request cannot approve it, whatever roles they have. A hold needs a second person in the same way.

Permissions: `privacy.read` (queue without persons), `privacy.work`, `privacy.approve`, `privacy.fulfil`, `privacy.manage` (settings and rules).

## Before the first request

1. Set the time zone, holidays and times: `PUT /api/v1/privacy/settings`.

| Field | Meaning | Default |
|---|---|---|
| `time_zone` | Deadlines are counted in it; times are stored in UTC | `UTC` |
| `holidays` | Dates that are no business days | none |
| `keep_days` | What a requester told you is deleted this long after a request ended | 30 |
| `watch_days` | How long after a completed deletion datactl looks for the data to come back | 180 |
| `download_hours` | How long a download link works | 72 |
| `require_identity` | A request cannot be submitted before an identity check passed | true |
| `intake_enabled`, `intake_notice` | The public form and the text above it | off |

2. Set your deadline rules, one per kind: `PUT /api/v1/privacy/rules` with `kind`, `amount`, `unit` (`days` or `business_days`) and `extension_amount`. datactl ships no rule. A request of a kind without a rule has no deadline and shows `no_rule`.
3. Make sure your sources are active and have been listed at least once. A source that was never listed is reported as not searched.

## A request, step by step

1. **Take it in.** `POST /api/v1/privacy/requests` with `kind`, `identifiers` and optionally `message`, `received_at` and `appeals_id`. Identifier kinds: `name`, `former_name`, `email`, `phone`, `customer_number`, `birth_date`. A request from the public form arrives in the state `received`; look at it and `POST …/open`.
2. **Search.** `POST …/search`. datactl asks every active source directly, with its reading account. Each source then shows one state:

| Source state | Meaning |
|---|---|
| `pending` | Being searched |
| `searched` | Every object that can hold identifiers was read |
| `partial` | Some objects were not read (denied, unsupported, too large) |
| `unavailable`, `denied` | The source did not answer or refused. datactl asks again every 15 minutes |
| `not_searched` | The source is not active, was never listed, or is read by workers of another site, whose content never comes to the server (`content_stays_at_site`). Somebody at the site searches it by hand |
| `by_hand` | A person searched it and recorded that |

   A source that is `unavailable`, `denied` or `not_searched` has a task of the kind `search`. It closes by itself when datactl can read the source. To search by hand, complete the task with your proof.

3. **Decide.** `GET …/records` lists what was found, without values. Each record has the evidence for and against:

   - `same_email`, `same_customer_number`, `same_phone`, `same_name`, `same_birth_date`
   - `different_email`, `different_customer_number`, `different_phone`, `different_name`, `different_birth_date`
   - `claimed_by_another_request`

   A record is `matched` only when the address or customer number is the same and nothing but a phone number speaks against it. A name alone never matches. Everything else is `undecided` until a person looks: `GET …/records/{record}` reads it from the source. Of an undecided record it shows only what identifies, with other people's contact details shortened. Then `POST …/records/{record}/decide` with `confirm` or `reject`.

4. **Check identity.** `POST …/checks`:

   - `contact_code` with `record_id` and `delivery: by_hand`. The record has to be matched or confirmed. You get the address that the source has and a code, once. Send the code there, and enter what the person quotes with `POST …/checks/{check}/confirm`. Five wrong tries or 24 hours end it.
   - `document_seen` with `document`. Look, do not copy. datactl stores the kind of document and who looked.
   - `representative` with `proof`.

5. **Submit.** `POST …/submit`. Undecided records stop it. So does a source that was not searched completely, unless you send `accept_incomplete: true`; the gaps are then part of what is approved.
6. **Approve.** The approver reads `GET …/review`: the records, the gaps and, for access and export, exactly what will be handed over. `POST …/approve` with its `digest`. If anything changed in between, the answer is `content_changed`; look again. `POST …/return` sends it back.
7. **Fulfil.** `GET /api/v1/privacy/tasks` lists one task for each system. A fulfiller reads the approved records, does the work in the system, and reports with `POST /api/v1/privacy/tasks/{id}/complete`: `result` for all records or `records` for single ones, and `proof`.

| Task | Results |
|---|---|
| `delete` | `deleted`, `pending_expiry` with `expiry_at` (for example until a backup runs out), `unverified` |
| `restrict` | `restricted`, `unverified` |
| `correct`, `stop_processing` | `done`, `unverified` |
| `disclose` | `done`, or downloading the package closes it |
| `search` | `done` |

datactl does not delete or correct anything itself. No connector can yet remove or change a single record under the [change contract](../architecture/decisions/0009-change-contract.md), so these are tasks for people.

8. **Confirmation.** After a `delete` task datactl reads the source again. A record that is still there reopens the task with `still_present`. A record that is gone is `deleted` with `verified_at`. If you removed it where datactl cannot read it back, send `checked_by_hand: true`. The request is `completed` when every record is deleted and seen to be gone, restricted, or held.

## States

| Request | Meaning |
|---|---|
| `received` | From the public form, nobody has looked |
| `open` | Being worked on |
| `awaiting_approval` | Submitted |
| `fulfilling` | Approved; tasks or a missing source remain, or new records wait for approval |
| `verifying` | The tasks are done; a look at the sources is outstanding |
| `completed`, `refused`, `withdrawn` | Ended |

Records found after the approval, for example in a source that answered late, are not covered by it. Decide them and submit again; the tasks that were approved go on.

| Record disposition | Meaning |
|---|---|
| `deleted` | Reported as deleted; with `verified_at`, seen to be gone |
| `restricted` | Kept and no longer used, as reported |
| `held` | A legal hold covers it |
| `pending_expiry` | A copy remains until `expiry_at` |
| `reappeared` | It was gone and is there again |
| `unverified` | Reported done; nobody could confirm it |

## Data that comes back

For `watch_days` after a completed deletion, every new scan of a source makes datactl search it again. If a restore brings the record back, the request is `fulfilling` again, the task says `data_came_back` and `reopened` counts up. datactl keeps only keyed hashes for this. After `watch_days` they are deleted.

Records that return with a changed address and number are not recognised. A source that is not scanned is not noticed.

## Deadlines

The term ends at the end of the last day in your time zone; the day of receipt does not count. `pause` stops the clock while you wait for the person, and `resume` adds the days that passed. `extend` works once, with a reason, by the `extension_amount` of the rule. The rule and calendar are fixed on the day of receipt. `overdue` is true after the deadline; `GET …/requests?overdue=true` lists these.

datactl sends no reminder about a privacy deadline. Watch the queue.

## Legal holds

`POST /api/v1/privacy/holds` with `title`, `reason`, `scopes`, `begins_at` and `ends_at`. A scope is a `source`, an `object` (with everything inside it) or an `identifier` (`email`, `phone`, `customer_number` or `name`, stored as a keyed hash). It covers nothing until another person approves it: `POST …/holds/{id}/approve`. End it with `…/end`.

A hold wins over deletion and correction. Held records show the hold, their task is `blocked` when all of its records are held, and reporting one as deleted answers `on_hold`. A request can be completed with held records; it says how many. When the hold ends, the task opens again with `hold_released`, also on a completed request.

A hold acts inside datactl. It does not stop anybody, and no retention job of a source system, from deleting there. Tell the people who run these systems.

An identifier hold covers privacy requests that use that identifier. It does not cover records of people who have made no request.

## Access and export: handing over

`POST …/package` (after approval) returns a `link` and a `code`, once. Send them by two different ways. The package is a ZIP with `data.json` and `index.html`. It is stored sealed with a key that follows from the link and the code, so datactl cannot open it on its own. It works for one download and for `download_hours`; five wrong codes end it. You can build a new one; the old link stops working.

Other people in the found records are blacked out: addresses and numbers that are not the requester's, and names that datactl recognises. **This recognition is not complete.** Names in running text or in unusual columns can stay. Read the content in the review, and add or remove marks with `PUT …/records/{record}/redactions` (`field`, byte range, `hide`). The archive itself is not password-protected; it travels over TLS.

## The public form

With `intake_enabled`, `intake_path` in the settings is the address of a plain page without scripts. It takes the kind of request, a name, an address, a customer number and a message. It answers the same to everybody and searches nothing. One address can send five times an hour, and at most 200 requests can wait for somebody to look. A request from it proves nothing about who sent it.

If the server is behind a proxy, set the trusted proxies, or everybody shares one limit.

## What datactl keeps about requesters

What a requester wrote, the identifiers, notes, reasons and proofs are sealed with your organisation's key and deleted `keep_days` after a request ends. Logs, audit records and jobs carry identifiers such as `prq_…`, codes and counts. Values read from sources are never stored, except in the sealed package until it is downloaded or expires. Keyed hashes stay as long as datactl watches for the data to come back.

An export of your whole organisation leaves all sealed values out. Take packages out before you leave. After a restore of datactl itself, open download links and codes are ended, and what was deleted after the backup is there again until its time passes once more.

## Limits

- One search reads at most 2,000 objects of a source, 200,000 rows or lines of an object, 16 MiB of a file and keeps 500 records of a source. Beyond that the source is `partial`.
- Matching reads columns by their names (`email`, `phone`, `customer_no`, `birth_date`, `name`, `first_name`, `last_name` and similar). A column with an unusual name is matched only by e-mail addresses in it and by an exact customer number.
- Phone numbers are compared by their last nine digits.
- Objects that were inspected completely and hold nothing personal, and have no such column, are not read.
- Connectors that report metadata only cannot be searched. Their sources show as `partial`.
- Codes are not mailed by datactl; you send them.
- There is no console screen yet.
