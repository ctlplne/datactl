# Cases

A case makes sure that somebody deals with a problem. It has a number, a named person and a deadline, and it stays until the problem is really gone.

## What opens a case

| Rule | Opens a case when | Closes when |
|---|---|---|
| Somebody outside can read sensitive data | An account, role or group of another organisation has a permission of its own that reaches confidential or restricted data | They cannot read it any more, or somebody responsible approved it |
| Everybody can read sensitive data | Confidential or restricted data can be read by everybody at the source or by anybody on the network | Nobody unnamed can read it any more |
| An AI agent can read restricted data | An account that belongs to an agent reads the source directly, past the gateway | The agent cannot read it any more |
| More people can read restricted data | Permissions that appeared since the last look give somebody new access | A person says it was intended, or the access is gone and a person closes it |
| Sensitive data has no owner | Nobody has accepted a source with sensitive data | Somebody accepts it |
| datactl can no longer see a source | Reading fails, many objects vanished at once, or the source was not looked at for three times its schedule | It is read again |
| A change did not end as planned | A change is partial, failed or unconfirmed | It is taken back, or somebody accepts what is left |
| An agent keeps trying something that is blocked | The gateway refused the same agent for the same reason ten times within an hour | A person decides what it was |
| An unapproved AI system is in use | A gateway reported a use of something that nobody approved, within 7 days | It is approved, or no use is reported for 7 days |
| A prohibited AI system was seen | It was observed after it was prohibited | It is not observed for 7 days |
| An approved AI system has no owner | Nobody has accepted an approved application, assistant or agent | Somebody accepts it |
| The definition of a tool in use changed | A tool used in the last 30 days changed its approved definition | A person accepts or rejects the change |
| An AI system reaches restricted data without approval | Its accounts can read restricted data that is not approved for it | The access is removed or restricted data is approved |
| Unusual use (nine rules) | [Activity](activity.md#unusual-use) shows something unusual | A person decides what it was |
| datactl cannot see activity | An activity feed is quiet, blind or lost records | The feed is read again |

The five AI rules belong to the [AI inventory](ai-inventory.md).

You can switch rules off and set their severity. Switching one off leaves its open cases open. People can open cases too, for example about one access that should end.

## Who is asked

The escalation plan for each severity says who is asked and how long they have. datactl brings one along:

| Severity | First | Then | Then | Fixed within |
|---|---|---|---|---|
| Critical | Responder and owner, 30 minutes | Deputy, 30 minutes | Managers of the queue, every hour | 1 day |
| High | Owner and responder, 4 hours | Deputy, 4 hours | Managers, every 8 hours | 3 days |
| Medium | Owner and custodian, 2 days | Deputy, 2 days | Managers, every 2 days | 2 weeks |
| Low | Owner and custodian, 7 days | Deputy and managers, every 7 days | | 30 days |

If a role is not filled or the person is away, the next step starts at once. You can add working hours, a time zone and holidays, so that a deadline does not run at night. A plan that gives people less time starts a day after you save it, and they are told. Only while nobody has accepted a responsibility yet does it start at once. Cases that are already open keep their plan.

## Working on a case

1. **Take it.** The escalation stops. The case still counts as open. If somebody else was faster, you see who.
2. **Look at the evidence**: what was found, how somebody gets to the data, and the smallest removals that end it.
3. **Repair it**, for example with a [reviewed change](changes.md). Link the change to the case.
4. datactl looks at the source again and closes the case when the problem is gone. **Fixed** starts that look at once. If the problem is still there, the case comes back to you.

You can hand a case to somebody else, who then has to take it. If you cannot fix it now, ask for an **exception** with a date and a reason. Somebody else who may approve changes to that data decides, and the case returns on that date.

## When an access is intended

Some identities need sensitive data to do their job. A support agent may have to read the customer table and has no business with payroll. Say so, and the case is about the rest:

1. Ask to approve the access for one identity, one object or container, and one action, with a reason and an end date of at most a year (`POST /api/v1/access-approvals`).
2. Somebody else who may approve changes to that source decides, usually the data owner.
3. Rules for excess access leave it alone from then on. Lists of readers show who approved it, why and until when.

An approval gives nobody a right. When it ends or is taken back, the access counts as excess again and the case returns.

## What the states mean

| State | Meaning |
|---|---|
| open | Nobody has taken it yet |
| taken | Somebody promised to deal with it. The problem is still there. |
| fixed | Somebody says it is fixed. Nobody has confirmed that yet. |
| verified | A fresh look showed that the problem is gone |
| accepted | An approved exception, until its date |
| closed | A person judged it, with a reason |

`present` says whether the problem was there at the last look, whatever the state is.

## When messages do not arrive

Every message and how far it got is listed in the case: accepted by the mail server is not the same as read by the person. If the only channel of a person fails for good, the next person is asked at once. Add a second channel for everybody who is on call: datactl tells the next person on a channel that the first one did not use. [Notifications](notifications.md) explains how to set up channels.

## Telling a team

A shared channel, such as a Slack room or a paging service, can hear about cases from a severity on (`PUT /api/v1/case-rooms/{channel}`). That is extra. It never counts as having asked a person, and nobody can take a case there. A paging service sees the incident as triggered when the case opens, acknowledged when somebody takes it, and resolved when it is solved.
