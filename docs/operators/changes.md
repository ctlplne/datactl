# Changing permissions from datactl

datactl can remove a permission that gives somebody too much access, and put it back. It does that only with a plan that one person proposed and another approved. Scanning never changes anything.

## Before the first change

Every source needs a second account for changes. The account that scans is refused, so nobody who steals the scanning password can change a permission.

1. Open the source and look at **Account for changes**, or call `GET /api/v1/sources/{id}/change-account`. It lists what the connector can change and the script that creates an account with no more rights than that.
2. Review and run the script on your server. It asks you to list the groups and schemas datactl may touch. Everything else stays out of reach.
3. Enter the account in the settings of the source and check again. The check signs in and changes nothing.

## Who does what

| Step | Roles that can do it |
|---|---|
| Propose | Security analyst, data steward, incident responder, change operator |
| Approve or refuse | Data owner of that source, independent approver. Never the person who proposed it. |
| Run, pause, continue | Change operator, incident responder |
| Accept what is left | Data owner, independent approver |

Roles can be limited to one source or site. Approving and running need a second factor.

## From a finding to a removed permission

1. Open the data and the person who should not reach it. **Why** shows every way to it. **How to end it** lists the smallest sets of removals, the least disruptive first, with everybody else each one would affect.
2. Choose one and give a reason. datactl reads the live permissions and makes the plan. This takes seconds, or longer when it has to read the permissions of a large source again first.
3. The approver sees the exact statements, who loses what, who keeps access and how it can be taken back.
4. Run it within 72 hours. For many steps, set a canary: datactl then stops after the first few, checks their effect and waits for you.
5. datactl looks at the source again with the scanning account. **Verified** means that the access is gone and everybody on the plan's list still has theirs.

## What the states mean and what to do

| State | What happened | What to do |
|---|---|---|
| planning | The live state is being read | Wait. The problem is shown if the source does not answer. |
| proposed | The plan waits for a second person | Approve or refuse within two weeks |
| approved | Ready to run | Run it within 72 hours |
| executing | Steps are being sent | Pause it if you need to stop |
| paused | A person or a problem stopped it. Nothing more happens by itself. | Read the reason, then continue or cancel the rest |
| applied | The provider confirmed every step | Wait for the check |
| verified | The effect was observed | Nothing |
| unverified | It was done, and the effect is not what the plan says or could not be seen | Read what is still there or missing. Take it back, propose another change or accept it. |
| partial | Some steps were done | Take them back, propose the rest again or accept it |
| failed | Nothing was changed | Read why and propose it again |
| reversed | It was taken back | Nothing |

Partial, unverified and failed changes stay on the list of open changes until a person accepts them with a reason.

## When somebody else changes the same thing

datactl compares every permission with the reviewed state in the same transaction that changes it. If a colleague edited it, that step ends as a conflict and nothing is sent. If the colleague removed it first, the step counts as already done, and a reversal will not put it back.

## When the connection breaks

If the answer to a step is lost, datactl looks at the source before it does anything else. It sends the step again only when nothing happened and nobody touched the permission. When the source stays away, the change pauses and shows the step as **sent**, not as done.

## Limits

- One change covers one source and at most 200 permissions.
- The effect is worked out from the permissions datactl can read. Access through another system, such as a copy or an application with its own accounts, is not part of it.
- Sessions that are already open can outlast a removed permission at some providers. PostgreSQL checks memberships and grants for every statement, so the removal works at once there.
