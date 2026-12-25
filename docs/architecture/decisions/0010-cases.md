# 0010. A case closes on evidence, not on a click

Status: accepted, 2026-12-25

## Decision

A case is a problem with a named person, a deadline and a plan for what happens when nobody answers.

- **Taking a case is a personal promise.** Only a signed-in person can do it, not a token, a group or a service. It stops the escalation. The case still shows that the problem is there.
- **"Fixed" is a claim.** datactl reads the source again. If the problem is gone, the case is verified and closed. If it is still there, the case goes back to the person who made the claim. If the source cannot be read, the case stays open and says why.
- **Only a look at the facts verifies.** Every rule that opens a case can say later whether it still sees the problem. A case about one particular access is checked against that access. Nobody can close such a case while the problem is there. Living with it needs an exception with an end date and a second person, and the case comes back when it ends.
- **A right and an intention are two things.** The permissions say what an identity can do. An approval says that somebody responsible wants it to, why, and until when. Rules for excess access report what is left. Without this, every legitimate access would keep a case open, and people would learn to ignore cases.
- **Some questions only people can answer**, for example whether new access was intended. Those cases are closed by a person, with a reason. For critical and high ones, somebody other than the person who fixed it has to agree.

Escalation rests on rows, not on timers. Each open case stores when its next step is due, and a scheduler moves everything that is due. A restart loses nothing. A step that finds nobody is passed over at once with the reason in the history. The last step repeats. A case for which nobody can be asked is shown to everybody who keeps the queue.

The second person is told on a channel that the first one did not use, when there is one. When a message can never arrive, the next step starts immediately.

An open case keeps the plan it started with. A new plan that gives people less time starts a day later at the earliest, and the people concerned are told. While nobody has accepted a responsibility, there is nobody to warn and it starts at once.

Messages that leave datactl name the kind of problem, the case number and the deadline in the reader's time zone. They never name objects, people or values. The link leads to those.

## Why

Alerts disappear when somebody presses a button, when a person is on holiday, or when a mail server is down. Each of those has to leave the problem visible and find the next person. An organisation that sees "resolved" must be able to trust that something was really looked at.

## Consequences

- A rule needs a stable key for each problem it finds, so that the same problem is one case and comes back as the same case.
- Rules that report events, such as new access, open a case once per look and join one that is still open.
- When a source cannot be read, its exposure cases stay open and a coverage case is added. A blind spot never looks like an improvement.
- Calendars count working time in a named zone, day by day, so a clock change or a holiday moves a deadline by the right amount.
