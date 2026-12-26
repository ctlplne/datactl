# Exposure

The exposure list shows every data object that datactl knows, the most exposed first. Use it to decide what to do first.

## How a rank is made

There is no hidden formula. Every object shows its factors. Each factor has a value from 0 to 1, a weight and points.

    rank = data multiplier × (sum of weight × value of the other factors)

The data multiplier is `(sensitivity weight × sensitivity + volume weight × volume) / (sensitivity weight + volume weight)`. A counted value grows with the logarithm: the step from nobody to one person counts more than the step from 100 to 101.

| Factor | What it says | Value is 1 when | Default weight |
|---|---|---|---|
| sensitivity | Highest level of data found: public 0, internal 0.2, confidential 0.7, restricted 1 | restricted | 80 |
| volume | How many sensitive items were found | 1,000,000 | 20 |
| base | The object exists | always | 100 |
| public | Anybody can read it without signing in | yes | 300 |
| everybody | Everybody at the source can read it | yes | 200 |
| outside | Identities of other organisations | 50 | 150 |
| agents | AI agents | 5 | 80 |
| unapproved | Readers without an [approval](cases.md#when-an-access-is-intended) | 100 | 80 |
| people | People | 1,000 | 60 |
| machines | Services and applications | 20 | 40 |
| coverage | The content was not read (1), or only in part or before it changed (0.5) | not read | 50 |
| unowned | Nobody accepted responsibility | yes | 50 |
| unused | Readers who did not use it for 90 days | 100 | 30 |

A person with accounts counts once. Readers are identities that can read the object now, or after a step of their own.

## What is not known

datactl never treats unknown as clean.

- A factor that datactl cannot tell shows as **unknown**. It counts as 1 in the rank. The object shows as uncertain. It also shows the rank from known facts alone.
- Sensitivity and volume are unknown when the content was not read completely or changed since it was read. A sample can show that restricted data exists, which settles sensitivity at its highest level. Counts from a sample or an earlier read are observations. The total remains unknown and the coverage factor counts the inspection as partial.
- Who can read is unknown when the permissions were never read, the source cannot be read, the permissions are older than 8 days (31 days for a manual source), the source is too large to evaluate, or a group or role does not reveal its members.
- Some providers have permissions that datactl does not read, for example IAM policies for S3. The access view of the object names them. The rank does not include them.
- Use comes from the [activity feeds](activity.md). `unused` is known only when the feeds cover the last 90 days without a break, up to at most 48 hours ago, and every use in that time names an object and an account. A missing feed, lost records, a young feed or an unnamed use make it unknown. It then counts as 1. A missing activity feed alone does not add the uncertainty badge. The **Only ranks without unknowns** filter (`certain=true`) requires evidence for every factor, including usage. With no activity coverage the filtered list is empty. New activity changes a rank at the next daily ranking.
- A place that the source did not let datactl read again (an access gap) makes who can read unknown. The counts are what was last known.

## Change the weights

Only a tenant administrator can change weights, after a second factor.

1. Save the new weights with a reason (`POST /api/v1/exposure-weights`). datactl shows how many objects go up or down and the new first twenty. Nothing changes yet.
2. Activate the version (`POST /api/v1/exposure-weights/{version}/activate`). It is refused if other weights were activated since your preview.

Every version stays, with who saved it and who activated it. The history of each object says which factor changed its rank.

## Challenge a factor

Sometimes a factor is right and does not matter: a handbook that everybody reads.

1. A security analyst, data owner or data steward says why, with an end date of at most a year.
2. An independent approver confirms or refuses. Nobody confirms their own request. The person who sets the weights does not confirm challenges.
3. The factor then counts for nothing until the date. It counts again earlier if it grows, for example when more people get access. A factor that is unknown cannot be challenged.

## From the list to work

- `POST /api/v1/exposure-cases` opens a case for each chosen object that has none open.
- `POST /api/v1/exposure/{object}/change` proposes to remove access of chosen accounts. It creates a [reviewed change](changes.md). Another person approves it. If every way to end an access also ends the access of others, you have to say that you accept this.

## How current it is

datactl ranks the objects of a source again after each scan, after a change, after an approval, after an owner accepts, after a finding review and at least once a day. `GET /api/v1/exposure-status` shows for each source when it was ranked and whether something changed since.
