# Access reviews

A campaign asks named people, about one access at a time, whether it should stay.

## Start a campaign

`POST /api/v1/reviews` (permission `reviews.manage`, after a second factor):

- a name;
- a scope: sources, levels (confidential and restricted when none is named), accounts or identities, outside accounts only;
- a fallback reviewer;
- a deadline and how often to remind, in hours.

datactl finds every access in the scope in the background. A campaign holds at most 20,000 accesses. A larger scope fails and says so. Narrow it. datactl does not review a part of a scope and present it as the whole.

The campaign lists what it could not look at: sources whose permissions cannot be read, and objects that were never read, so nobody knows their level.

"Unused access only" uses the [activity feeds](activity.md). An access is taken only when the feeds cover the whole number of days without a break and no use in that time could have been this account's. A missing feed, lost records or a young feed give an empty scope, never a list of "unused" access.

When the source did not let datactl read some permissions, the items there show since when (`unconfirmed_since`) and the campaign lists it. datactl never says there that an access is gone or that a removal worked.

## Who is asked

The accepted [owner](ownership.md) of the object, its folder or its source. Then the deputy. Then the fallback. An owner who is away is passed over.

Nobody reviews their own access. datactl recognises an own account by the email address or by the identity that the account is linked to. Link accounts to identities: without a link or an address, datactl cannot know that an account is yours.

When nobody may decide, the item shows `no_reviewer` in the counts.

## What a reviewer sees

Open **Access reviews** (`/reviews`) to work through the requests you can still answer. The personal queue uses `GET /api/v1/review-items?state=open`. When a campaign closes or its deadline passes, unanswered items leave this queue immediately. Campaign managers can still count and inspect them under `/reviews/campaigns`. A missed deadline keeps the original grant in place.

`GET /api/v1/review-items` lists only the reviewer's own items: who, which object, through what, since when, last use when it is known, who approved it. `GET /api/v1/review-items/{id}` adds what a removal takes away, worked out from the permissions as they are now.

## Decide

`POST /api/v1/review-items/{id}/decision`:

- **keep**, with a reason and an end date of at most a year. If the reviewer may approve changes at the source and did not start the campaign, datactl also records an [approval](cases.md#when-an-access-is-intended), so that the access does not count as excess until that date.
- **remove**.
- **not_mine**: the fallback is asked. The fallback cannot pass it on.

The first answer counts. A second answer is refused. After the deadline nothing can be decided. What was not decided stays as it is and is reported.

## In the middle of a campaign

- A reviewer whose account ends is replaced by the fallback.
- An access that disappears needs no decision.
- An access that appears is not added. The closed campaign says how many appeared and were not reviewed.
- datactl looks again at open items once an hour.
- What goes away, comes back or is removed is written to the audit record.
- Reminders go to the inbox and to every channel on which the reviewer confirmed an address.

## Removals

`POST /api/v1/reviews/{id}/changes` creates one [reviewed change](changes.md) for each source. Nothing changes at a source before another person approves the change.

A removal is left out, with the reason on the item, when:

- it would also end an access that was kept or is not decided;
- every way to end it also ends the access of others, for example a shared grant;
- datactl cannot make this change at the provider;
- the source has no account for changes, or another open change touches the same permission.

One change holds at most 200 removals. Call the operation again for the rest.

A removal counts as `removed` only when permissions that were read after the change show that the access is gone. Otherwise it shows `still_there`, or `not_verified` when the place could not be read.

## Evidence

[Export evidence](evidence.md) for a time range that covers the campaign. `reviews.jsonl` holds the campaign, every access with the decision, who decided, what was not decided, and what was removed and seen to be gone. It holds identifiers and digests, not names or reasons. `datactl-verify` checks the bundle.
