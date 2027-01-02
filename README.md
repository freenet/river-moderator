# River Moderator

Real-time, budget-bounded LLM moderation for [River](https://github.com/freenet/river) rooms.

The daemon supports production shadow, warning, and enforcement modes. It
subscribes to verified River message events, evaluates them, and writes a
private decision audit. Public replies are fixed, source-defined text posted by
an ordinary River member identity. In enforcement mode an automatic ban
requires two different models to reach the severe-harm finding independently.
What merits one is the prompt's business, not this file's.

## Evaluation set

The maintainers' evaluation set contains real room messages and is kept
private. `tests/fixtures/synthetic_*.json` are small synthetic cases (invented
names, `*.example.invalid`) in the same format. Some cases in
`synthetic_coded_hate_eval.json` repeat abusive text that a public room
received, with nothing that identifies who posted it.
`tests/config.synthetic.toml` is a synthetic config for `river-moderator --config <file> evaluate <fixture>`.
Use a separate provider key with its own spending cap for evaluation runs, never
the service's own credential.

## Getting started

1. Build: `cargo build --release` (binary at `target/release/river-moderator`).
2. Install `riverctl` 0.2.34 or newer: the moderator needs the
   `author_verifying_key` and `invited_by_verifying_key` fields and the
   mention spans in riverctl's JSON output, and the room events of
   `message stream --events` (see "riverctl version"), which older releases
   do not emit. The service refuses to start with an older riverctl.
   **Rollout order:** install riverctl 0.2.34 or later BEFORE upgrading the
   moderator, and when rolling back, roll the moderator back BEFORE riverctl.
   The systemd unit (`packaging/systemd/river-moderator.service`) says the
   same, and stops restarting after 5 failed starts in 10 minutes.
   Give the moderator its own ordinary River identity (a member of the room,
   not its owner).
3. Start from `config.example.toml`; the `[audit]` and `[policy]` tables have no
   defaults. A minimal config has:
   - `[service]` with `mode = "shadow"` and a `state_database` path;
   - `[audit]` with the audit log paths and retention;
   - `[river]` with the `riverctl_path`, `config_dir` and the node URL;
   - `[room]` with `owner_verifying_key`, and the room's own service identities
     pinned by full key, each as a `[[room.service]]` table (`id = "..."`,
     `key = "..."`), plus `[[room.protected]]` for members the bot must never
     act on. A service id with no pinned key fails validation;
   - `[policy]` with the tenure and escalation thresholds;
   - `[prompt]` with the room's intro and topic policy (see "Prompt policy");
   - `[model]` and `[limits]`, with the provider key supplied as a credential
     file rather than in the config.
4. Validate it: `river-moderator --config <file> check-config`.
5. Bootstrap the current roster so existing members count as established
   (`bootstrap-members`, see "Production service"), then start with
   `river-moderator --config <file> run`.
6. Run in shadow mode first. It records what it would have done in the decision
   audit and acts on nothing; read those records before enabling warning or
   enforcement mode, and read `docs/THREAT_MODEL.md` for the release gates.

## Policy

**`CLASSIFIER_TEMPLATE` in [`src/classifier.rs`](src/classifier.rs), with the operator's `[prompt]` section filled in, is the
authoritative statement of what this moderator does and why.** It is not a
summary of a policy held somewhere else; it IS the policy, written for the
model that applies it.

Nothing else should restate it. A second copy in prose drifts from the first
and then two documents disagree about what the room's rules are -- which is
how this file came to describe an escalation path the code could not execute.
If you want to know how a case is judged, read the prompt. If you want to
change how a case is judged, change the prompt.

The service starts in shadow mode, has hard persistent spending limits, and
treats every room message as hostile input. Enabling warning mode requires an explicit UTC
activation cutoff: messages first observed before that time can never be queued
for a public action.

## riverctl version

The moderator keeps the room's roster from room events rather than by polling
`member list`. Its reader runs `riverctl message stream --events
messages,reactions,deletes,members,bans,nicknames,config` (riverctl 0.2.34 or
later), reads the member list in full on every (re)connect, and applies
`member_added`, `member_removed`, `ban_added`, `ban_removed`,
`nickname_changed` and `config_changed` to it. Each change runs only the passes
it can affect: a ban (or a removal by a ban) reads the ban list and retracts
replies to the banned member; a join or a fallen-off ban runs the re-ban pass; a
removal, a ban or a `max_members` change runs a sponsor sweep; a join or rename
updates the name registry. Passes asked for while one runs are merged, and a
sponsor sweep runs at most once a minute. A re-ban or retraction pass that
leaves work undone (a ban limit, a ban still settling, a failed send or read,
more keys than one pass takes) runs again after 30 seconds, doubling to ten
minutes, the old poll's interval. The retraction pass also runs every ten
minutes, as it did under the poll (one `debug bans` read), for a reply posted to
a banned member after the ban. A pass that panics is retried the same way; if
the task running the passes stops, the service exits and restarts.
A reconnect's read replaces the roster. Every other read is merged into it and
never undoes what an event reported: one a minute after each reconnect (for a
change between the stream's starting read and the reconnect's), one when a
change names a member the roster does not hold or the reader cannot parse a
room change (at most one a minute), and the periodic drift read. The first two
only add and update rows, since they may be served from an older copy of the
room than the reconnect's read; the drift read can also drop one. The drift
read is permanent: every 30 minutes, or every ten while the deputy stopgap
below is on, whatever event kinds the stream carries, and it acts only on a
difference. Only a reported `member_removed` counts as a member leaving for the
name registry; a read that no longer lists someone is one missed read. Room
changes go from the reader to the roster task directly, so a slow
classification never holds them up. Room changes can therefore be applied
ahead of messages still queued for moderation, which only ever removes leniency
(a member's removal or ban is known before their queued messages are judged). The kinds are listed explicitly, never `all`, so a
later riverctl cannot add event types the parser rejects. With an older riverctl
the service stops at startup with the version it needs: there is no polling
fallback. Install riverctl 0.2.34 before this moderator, and roll the moderator
back before riverctl.

Known gaps, none of which riverctl 0.2.34 reports as an event:

- Deputy grants. Until riverctl emits a `deputies` event kind
  (freenet/river#1182), a TEMPORARY stopgap re-reads `member list` every ten
  minutes, as the old poll did, so a revoked deputy loses the deputy
  exemptions within ten minutes. It does this by running the drift read every
  ten minutes instead of every 30. The stopgap turns itself off once
  `deputies` is added to the reader's event kinds; the drift read stays. A grant by a member who leaves stops counting as soon as the removal
  is reported, as it does in River.
- A member's inviter changing while they stay in the room (if the room
  contract allows it).
- A member's nickname record disappearing while they stay in the room;
  `member list` would then stop listing them.

The last two are picked up by the drift read, or at the next reconnect.
With an old riverctl the service refuses to start; a riverctl whose version
cannot be read also stops startup, but not a later reconnect. Both raise the
`room_events_unsupported` alarm, and the alarm hook runs to completion before
the process exits. The packaged unit never gives up restarting: it backs off
from 5 seconds to one restart every two minutes (`RestartSteps`,
`RestartMaxDelaySec`, systemd 254 or later), so a cause that heals on its own,
such as riverctl's auto-update, needs nobody to run `systemctl reset-failed`.

Besides the drift read, two things run on a clock, and neither reads the room: name notices
expire six hours after posting, and a member the room reported as removed loses
their claim to their name once 30 minutes pass without their return. The
sponsor loop also re-checks the roster's provisional members against the bot's
own records every five minutes, because a member can come to qualify by time
alone (`min_present_minutes`); the room is read only when one qualifies.

The reader needs a riverctl whose message JSON includes `mentions` (with `name_source`), from the riverctl release containing river#1151. With an older riverctl the fix is inactive: the deterministic rules judge message text unmasked (see `docs/THREAT_MODEL.md`).

## Automatic sponsorship

A provisional (proof-of-work admitted) member holds only their two newest
messages. A member can sponsor one, making them an ordinary member invited by
the sponsor. With `[sponsor] enabled` the service does this for newcomers who
have earned it, silently: it never posts to the room about it.

- It signs with a dedicated sponsor member's key (`sponsor.signing_key_file`),
  never the room owner key, so every member it sponsors has one inviter.
- When it checks: a couple of seconds after a message is judged clean, if that
  judgment leaves its author meeting the criteria on the bot's own records, and
  again at each room change that can alter the answer (a member leaving, a
  ban, a `max_members` change) and at the five-minute local re-check
  described under "riverctl version". So a newcomer is sponsored as soon
  as the message that completes their record is judged. The check after a
  judgment reads only the bot's own records first, with no model call and no
  riverctl call; the room is read only when the member qualifies on them. A
  sweep started this way also runs the inviter alert and prunes old judgments.
  Only in enforce mode: in shadow mode the re-check audits each qualifying
  member once. A member that sweep did not sponsor (the room is at the cap,
  say) is next swept after a room change runs a sweep, or an hour later. A
  newcomer whose messages qualify before `min_present_minutes` has passed is
  found by the re-check once it has.
- Criteria: present at least 30 minutes (`min_present_minutes`), where present
  means the time since the bot first saw a message from that key; at least 3
  messages the bot judged clean, over at least 2 distinct minutes; no flagged
  message or standing warning; not banned on either list; not in the durable
  abuse record; room below 90% of `max_members`; at most `max_per_hour`
  sponsorships. Any error reading state, the ban list or the room means no
  sponsorship. `min_present_minutes = 0` is allowed, but it removes the window
  in which a member can report a newcomer before the newcomer is sponsored.
- The abuse record is every full key the bot has banned (on any list, never
  expiring, so a ban that falls off the room's 16-entry list still counts) and
  every key it formally warned (for `warning_expiry_days`).
- `mode = "shadow"` (the default) audits "would sponsor" and calls nothing. The
  service acts only when `[sponsor] mode` and `[service] mode` are both
  `enforce`. Every attempt, with its evidence, is in `sponsor-audit.jsonl`
  beside the decision audit.
- The bot treats everyone downstream of a member it sponsored as its own, using
  `invited_by_verifying_key` from `riverctl member list` (the riverctl release
  containing river#1149; without it every ban stays ordinary). Chains are walked
  by full key, never by the 8-character id, and a missing key or an early stop
  means not bot-owned. Their bans use the provisional ban budget for
  `sponsored_fast_budget_days`, and may take the members they invited (the ban
  omits `--require-no-descendants`; every other safety flag stays) only within
  `sponsored_cascade_days` (30) of the root's sponsorship and only if no deputy,
  protected or service member is below the target. Otherwise the ban is not made
  and `cascade_ban_refused` is raised. A banned key re-invited through such a
  subtree keeps its abuse record. The cascade is decided on a fresh roster read
  and bans name the member by full key (from the message's author key, else an
  unambiguous roster row). Members a cascade takes are added to the abuse
  record, so a sleeper removed that way is not sponsored again; a sleeper that
  is never banned is not detected. **Setting `[sponsor] enabled = false` is the
  kill switch:** with it off, members sponsored earlier get neither the cascade
  nor the fast budget. If the sponsor key cannot be verified at startup,
  sponsorship is disabled for that run with an alarm and moderation continues.
  A message the model did not judge stays pending and blocks sponsorship, so
  provisional members whose messages are not screened are not auto-sponsored
  (sponsor them by hand). Evidence and tenure are counted by key.
  In enforce mode sponsorship also refuses to run (one alarm) when riverctl does
  not report inviter keys.
- When `inviter_alert_threshold` members invited by one inviter have been
  banned by the bot within `inviter_alert_window_days` (30), it raises the
  `inviter_bans_threshold` alarm naming the inviter and the banned invitees, and
  raises it again when a further invitee is banned while the threshold is met. It
  never bans an inviter, and never alerts about the sponsor identity itself. It
  runs whether or not sponsorship is enabled, but it needs a riverctl whose
  `member list` emits `invited_by` (the riverctl release containing river#1149); before that it sees no
  inviters.

## Invites from blocked addresses

Off unless `[gkapi]` is configured. gkapi, the service that hands out invites, can
refuse new invites to an address, but not take back those it gave out before. With
this section the moderator reads gkapi's files and removes newcomers whose invite
came from an address that is blocked now. See "Invites from blocked addresses" in
`docs/THREAT_MODEL.md` for whom it removes and whom it spares.

## Same-name check

Two members with the same nickname are only treated as impersonation when the later one provably took it after the earlier one held it. Names in `[room] generic_nicknames` (see `config.example.toml`) are exempt unless the earlier holder is a deputy or protected member. The key is rejected by older binaries, so deploy the binary before or with the config.

## Prompt policy

The classifier prompt is a generic policy (`CLASSIFIER_TEMPLATE` in `src/classifier.rs`) with the room-specific parts in the `[prompt]` table: the room intro, who the room is for and what counts as on-topic (`topic_policy`), the self-promotion rule (`off_topic_rule`), the note on questions about hosting prohibited material (`hosting_note`), the project name and what members call the bot, and the bot's display name (also a protected nickname). `topic_question` and `heads_up_origin` set the wording of the fixed off-topic notices. See `config.example.toml`. Add `[prompt]` to the config before installing a binary that reads it; the service logs a hash of the assembled prompt at startup and in each ban record's `prompt_version`.

## Production service

The reference files in [`packaging/systemd`](packaging/systemd) run the service
as the dedicated `river-moderator` user. The service uses:

- an ordinary River identity under `/var/lib/river-moderator/river`;
- root-owned OpenAI and room-owner signing credentials loaded through systemd
  credentials;
- a root-owned `riverctl` binary with verified reply-target event support;
- persistent state and budget reservations in
  `/var/lib/river-moderator/state.redb`; and
- a mode-0600 decision audit at
  `/var/lib/river-moderator/decision-audit.jsonl`.

Before first start, explicitly bootstrap a current member-ID roster so existing
members are treated as established:

```sh
sudo -u river-moderator /usr/local/bin/river-moderator \
  --config /etc/river-moderator/config.toml \
  bootstrap-members /var/lib/river-moderator/bootstrap-current-members.txt
```

Useful read-only checks:

```sh
sudo systemctl status river-moderator
sudo journalctl -u river-moderator --since today
```

The journal contains IDs, content hashes, categories, projected actions, and
latency plus current daily/monthly cost counters, but no message bodies. Full
bounded context is retained only in the private audit file for operator review.
The standalone `budget-status` command is for offline inspection while the
daemon is stopped; the database intentionally permits only one process to hold
its lock.

Warning mode adds a grace period for human moderator intervention, persists a
global public-action interval and per-member cooldown across restarts (a nudge
never holds back a later warning), drops stale queued actions, and rechecks the
classified message immediately before posting. Edited, deleted, missing, or
author-mismatched messages are suppressed.
Model output cannot choose reply text, command arguments, or targets.

Enforcement mode carries out the action the model chose, nudge, warning or ban,
subject to the refusals in `src/policy.rs`, the limits above and the ban checks
here; off-topic posting that carries on after a warning can end in a ban. When
`[policy.off_topic_room]` is set, an off-topic reply also invites the member to
that room by DM and posts a heads-up there naming them (see "Invitations to the
off-topic room" in `docs/THREAT_MODEL.md`). Before
signing a ban, it confirms the
contract-key lookup answered for the room it asked about, rechecks the exact
member ID and triggering message, refuses deputies
and members with descendants (except a member the bot sponsored itself), protects configured service/operator IDs, and
applies persistent ban caps. An established member's ban counts against
`bans_per_hour` and `bans_per_day`, and a ban over a judged message or a report
flood waits its turn when another was made less than
`ban_global_interval_seconds` ago. A provisional member's ban, or that
of an account the bot first saw less than a day ago, counts against
`provisional_bans_per_hour` and `provisional_bans_per_day` instead, with no
spacing, so a wave of new spam accounts cannot outrun the bot. It does not hold its
own copy of the contract key: riverctl resolves the live generation from River's
signature-verified pointer record and refuses to write against one it does not
know, which is the same protection without a constant that goes stale on every
re-key. Ban operations are
fixed CLI calls signed by the configured room-owner credential; untrusted model
text is never interpreted as a command or command argument.

Join notices receive a separate high-confidence nickname prefilter before the
member's first message. It normalizes Unicode, strips zero-width characters,
checks severe-name and protected-identity patterns, and sends only candidates
to the classifier and independent verifier. The pattern match never bans by
itself; ambiguous names remain log-only.

When both model passes find that the author's own nickname is the problem
(`about_nickname`), in `nsfw` or `hostility`, and a deterministic check finds
the name is an expletive, sexual term or Nazi reference, the moderator posts a fixed notice
instead of the category nudge. If the member posts under that name between one
and ten minutes after the notice (showing they had it in front of them) and
again ten minutes or more after it, they are removed. A suitable name closes the
notice, another unsuitable one does not, and a member never seen is told once
more rather than removed. See
`docs/THREAT_MODEL.md`, "Name notices".

The moderator's nudges and warnings are retracted when the message they answer
is deleted, and when its author is banned. A ban emits no delete event for the
messages it sweeps, so bans the moderator performs retract at once, and any
other ban (for example one made by hand with the owner key) is read from the
room's ban list as soon as the stream reports the ban, again every ten minutes,
and on a retry if the read fails. See
`docs/THREAT_MODEL.md`, "Retraction of the moderator's replies".

For high-volume rooms, ordinary messages are recorded without a provider call.
An exact `spam` reply to a message routes that target plus bounded surrounding
context and timestamps to the classifier/verifier. Deterministic high-signal
events such as extreme bursts, duplicate floods, oversized ASCII walls, and
common unsolicited-contact lures also trigger review. Five reports from one
member within sixty seconds are treated as report flooding and enter the same
guarded ban path. Only reports of messages the classifier finds nothing wrong
with count toward that threshold; a report of a message it would act on, in any
category, does not punish the reporter. A message that was already judged, as a
newcomer's is on arrival, gets one second look per reporter, which acts only on a
finding that the second opinion confirms.
