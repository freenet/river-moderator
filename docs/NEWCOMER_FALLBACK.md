# Newcomer fallback (no model verdict)

When a model call for a message has no verdict (a spent budget, a request-rate
cap, a timeout, a 5xx, a 429), the service applies a few zero-cost rules to a
PROVISIONAL (proof-of-work) author. Full members, deputies, protected and
service ids are never touched.

A spam report on a message the model was already asked about never runs these
rules. If the model fails on it, the usual alarm is raised, the report is recorded
as not reviewed, and the earlier decision on the message stands.

## Rules

- **Burst:** 4 messages in 10 seconds when the budget is spent; 6 when the model
  failed or a request-rate cap was hit during failures. Counted from the
  service's own observation times and unique message ids.
- **Repeated text:** 2 earlier copies of the same text within 5 minutes, the text
  at least 12 characters, and at least 3 messages from the author in the last
  minute.
- **Protected name:** the author's name equals a protected identity's after
  Unicode normalisation and confusable folding (equality only; a name that
  contains a protected name is not matched). Only when the model could not be
  asked.

There is no one-minute rule (the stored context cannot hold enough messages per
author to evaluate it against several keys at once), and claimed message times
are never used (River puts no bound on them). Known cost: if a reader catch-up
delivers four or more messages from one provisional author at once while the
model has no verdict, they look like a burst.

## Limits

- Removals go through the provisional ban path, so `provisional_bans_per_hour`
  and `_per_day` apply.
- While the model is FAILING at most `[limits.newcomer] fallback_bans_per_hour`
  (10) authors are removed an hour. Past that, the fallback removes nobody until
  the hour passes and raises `fallback_ban_cap_reached` every time.
- Nothing here ever changes the room's settings.

## Finding a fallback ban

The decision audit has one record per outcome with
`classifier_model = "newcomer-fallback"`. Its `classifier.reason` says what
happened: read it, do not infer from `decided_action`. A `ban` record is a
removal attempt (one per author removal; in shadow mode `mode = "shadow"` and
nobody was removed). An `allow` record means the message went unscreened and
either no rule applied, the author is not a provisional member, or a rule
matched but the hourly cap was reached; or, with `second_look_for` set, that a
report was not reviewed. `ban-audit.jsonl` has the matching ban
attempt and its outcome, which is the proof that someone was removed.

## A misclassified newcomer

A ban removes that key and deletes the messages it posted. River has no unban
(freenet/river#754), and the deleted messages do not come back. A room owner or
member with invite rights can send the person a fresh invitation
(`riverctl invite create <room_owner_key>`); an invitation carries a new
invitee key, so it works. If the room still admits by proof of work a new
identity can also join; whether the web client lets a banned proof-of-work
identity solve again has not been verified. The moderator cannot reverse a
fallback ban.

## Sponsorship and the fallback

A message the fallback handles has no model judgment. Automatic sponsorship
(see `THREAT_MODEL.md`, "Automatic sponsorship") counts a message with no
judgment of its current content as UNJUDGED, which blocks that member's
sponsorship until it is judged; a fallback "allow" never counts as clean.

## Alarms

`model_call_failing` (first non-budget failure, before any ban),
`model_call_recovered`, `newcomer_budget_exhausted`, `fallback_ban_cap_reached`,
`newcomer_fallback_ban`, `decision_audit_write_failed`. See
`[policy] alarm_hook` for running a command on alarms. `model_call_failing` is
written once per outage (until a call works again); the budget and rate-limit
kinds once a day per refusal kind, counted on every repeat.

## Known gap, not changed here

The fallback only runs when a model call was attempted. A provisional key that
has reached the regular tier (1 day and 10 messages with the example thresholds) is not routed to the model
once 70% of the day's general budget is spent, so it gets neither a verdict nor
the fallback. That predates this change.
