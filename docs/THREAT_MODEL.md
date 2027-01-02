# Threat model

## Status

This document is normative. The daemon runs in `shadow`, `warn` or `enforce`
mode (`service.mode`). In shadow mode it reads messages, calls the configured
model provider and records projected decisions without acting. Enforcement
needs a River signing key under the operator's control. Run in shadow mode
first, and do not enable enforcement until every release gate below is covered
by a test or a documented operator procedure.

The design assumes an attacker knows the complete source code, prompts, model names, thresholds, rate limits, service layout, and moderation policy. Confidential signing keys and provider credentials are the only secrets.

## Protected assets

1. Room membership and the integrity of moderation actions.
2. The Room Owner and moderator signing keys.
3. Availability of the room and its moderation capacity.
4. The operator's provider account and bounded financial exposure.
5. Members' message content and moderation history.
6. An audit trail sufficient to explain each warning or ban.

## Trust boundaries

- Message content, nicknames, claimed timestamps, links, edits, and quoted text are hostile input.
- A cryptographically verified River author identity and message ID may be trusted only after verification by River code.
- A message's author-supplied timestamp is not a rate-limit clock. It can be in the past or future.
- River's automatic "joined the room" notice is written by the joining client
  and carries that client's clock, so a newcomer with a fast clock posts a
  future-dated one through no act of their own. It is exempt from the
  self-delete rules, but only as the member's first observed message and
  dated no more than a day ahead; nothing in the message proves River wrote
  it, so a typed copy later, or one dated further ahead, is judged like any
  other post. Residual: a newcomer whose first message is a typed "joined the
  room" dated up to a day ahead is not warned for that one message. "First"
  is by observation time, so a spam report on the join notice, or a later
  post processed first, does not disqualify it. A member pruned for
  inactivity who rejoins writes a second join notice, which is not their
  first message and is judged; River offers no way to delete a join notice,
  so with a clock more than `future_timestamp_seconds` (default five minutes)
  fast that ends in removal. River reserves a
  leave event that will carry the client's clock the same way; when it ships,
  it needs the same treatment or a fast-clocked leaver is warned and removed.
- The first local observation time is the rate-limit clock and must be persisted so reconnects and restarts cannot reset it.
- Model output is untrusted data. It never selects a target, supplies warning text, names a River operation, or becomes a command.
- Provider errors, timeouts, malformed output, and refusals are normal failure modes, not permission to retry or enforce. The one exception is bounded: the second opinion on a warning or ban is asked for again a few times (see "Every public action is re-decided" below).
- Configuration is trusted only when owned by root and not writable by the service accounts.

## Policy taxonomy

**The prompt (`CLASSIFIER_TEMPLATE` in `src/classifier.rs`, filled in from the `[prompt]` configuration) is authoritative
on what this moderator polices.** This section describes the mechanism only. It
deliberately does not restate the policy: the version of this document that did
so went stale, and named "persistently harmful misinformation" as something the
moderator enforced long after nobody had asked it to.

The model chooses the ACTION -- `allow`, `nudge`, `warn` or `ban` -- together
with a category and a short audit reason. It is not a severity that code then
re-adjudicates. The previous design had the model return a severity
(`nudge_conduct`, `warn_disruptive`, `ban_severe_harm`) which `policy.rs` mapped
onto an action through trust tiers, observation counters, confidence bars and a
warning ladder; that ladder's own escalation could not execute, so "warn, then
ban if it continues" had never once removed anyone. The model is given what it
needs to make the judgement instead -- what the member was warned for and when,
their prior findings, their tenure -- and decides.

There are five categories, and they are the clauses of the prompt's own
paragraph about what damages the room: `off_topic`, `nsfw`, `hostility`,
`abuse`, `sexual_exploitation`, plus `none` for a message that is fine. They
exist to do three jobs -- bound which actions are available, select the public
reply, and group a member's warnings so a repeat is recognisable.

The list lives once, in `verdict::CATEGORIES`. The JSON schema the model answers
against is generated from it, the reply texts match on it exhaustively so the
compiler refuses a category with nothing to say, and a test fails if the prompt
does not mention one. these were four separate hand-maintained
lists -- a 22-variant enum, a schema literal, a 13-value warning-group map and
three reply texts -- and they had drifted: seven of the 21 actionable
categories appeared nowhere in the prompt, and eighteen had no NUDGE text and
fell through a wildcard into "Easy. Attack the idea, not the person."

`policy::permitted` bounds WHO may be acted on, and nothing else: neither the
service's own identity nor a member on the room's immunity list can be actioned
publicly. Both are facts rather than judgements.

It does NOT bound what a ban may carry. A third refusal used to throw out any
ban categorised `off_topic` or `nsfw`; it was removed because it
was code re-deciding a question the model had already answered. Nothing replaced
it as a bound. The prompt does not forbid such a ban either: a flat "Never a
ban" sentence briefly stood in for the deleted refusal and was itself removed,
because relocating an override into the prompt is not removing it. What the
prompt gives the model is the reason to hesitate -- these are matters of tone
rather than harm -- and the judgement is the model's.

Since the off-topic rule change the off_topic paragraph also says what
persistence deserves: a clear tangent a warning, and carrying on after an
off_topic warning a ban. The first rung is a warning, not a nudge, because a
nudge is recorded nowhere, so carrying on after one is not carrying on after a
warning. That makes an off_topic ban an expected
outcome rather than a rare one, which is why the off-topic warning text states
the consequence. Code keeps the "after a warning" condition honest:

- the model is shown the warning's own category rather than its group, so an
  nsfw warning, a nickname one included, does not read as off_topic;
- a warning is not shown when judging the message it answered (an edit, a spam
  report) or anything first observed before it. An older warning that does bear
  on the message is still shown;
- an off_topic warning is also not shown for a message observed within five
  minutes of it, before the member could have seen it. The author's claimed
  time is never consulted, so a backdated clock cannot hide a warning;
- an off_topic warning whose message was deleted while it was being sent, or
  observed deleted within those five minutes, is cleared, since the member most
  likely deleted it before seeing the warning. The time is the deletion's
  stored observation time. A later deletion is not: the member saw the warning.

Both five-minute rules are off_topic only. No other category has a ban step
resting on the warning, and for hostility they would be a regression: a grace
would let a repeat insult earn only a warning the live one holds back, and
clearing on deletion would let a member insult, delete and repeat.

`member_action_cooldown_hours` holds back a nudge after any reply to the member,
but a warning only after an earlier warning that is still in force, so whenever
the cooldown withholds a warning there is one on record. A nudge already sent
does not hold back a warning, and none waits beside one: a queued nudge is
dropped when a warning for the same member is queued, and a nudge is refused
while a warning waits. Nudges once held warnings for a day, and a member who
drew seven warning verdicts got none of them, had none recorded, and so could
not reach the ban step. Nor does a warning that was claimed but never posted
hold back the next. Replies of either kind are still at most one per
`global_action_interval_seconds` across the room, so
`max_pending_action_age_seconds` should be several times that: a reply that waits
longer is dropped.

Standing is decided by full verifying key, and the two directions fail
differently.

- **Grants** (skipping moderation for the service identities, leaving the bot's
  own messages out of the classifier's context, the classifier's `is_moderator`
  flag, a moderator reply cancelling a pending action, deputy standing for the
  trust tier) require a positively known key: the message's key must be one of
  a key pinned in `[[room.protected]]` / `[[room.service]]`, or a listed deputy
  key. A message with no key, or a different key under the same label, gets
  none. These need no room listing, so an empty roster at startup does not
  change them.
- **Protections against the bot** (refusing a ban or a public action, cascade
  blockers, deputy and protected immunity at a deadline, the reaction path)
  hold on the pinned key. An author whose key is known and differs from the key
  pinned for the label is not protected by the label; an author with no key, or
  an id with no pinned key (the older list form), is protected by the label.
  When the key is unknown, the member is protected.
- `configured_identity_mismatch` is raised at startup and on each roster
  refresh for a configured id with no row in the room, a label listed under
  more than one key, a pinned key the room does not list, or a key listed
  under a pinned label that is not the pinned key (and when a message arrives
  that way). A service id with no pinned key fails config validation.
  Each mismatch is a standing condition, so it is raised once when it first
  appears, not on every refresh; the conditions in force are kept in the state
  database, so a restart does not raise them again, and one that clears and
  returns is raised again. A condition counts as raised only once the alarm
  hook succeeded, so a broken hook is retried on the next refresh. Before the
  roster has been read in full (startup before the node answers) nothing is
  checked; a read that succeeds and lists nobody raises every configured id.
  `author_key_missing` is raised when a message arrives without an author key,
  at most once a day; `roster_snapshot_empty` once until the snapshot is taken.
  A startup error lists configured ids that have no pinned key.
- The same-name check tells members apart by key, and treats a different key
  listed under the author's own label as a collision.
- Names in `[room] generic_nicknames` ("Anon" and similar, compared in the same
  normalized form, so case and look-alike variants match) are exempt like
  River's assigned handles: a newcomer wearing one is a collision only when the
  earlier holder is a deputy or protected member. A name that is also in
  `protected_nicknames` is not treated as generic. Residual: a newcomer who
  takes a generic name already worn by an ordinary member is not warned.
  `RoomConfig` rejects unknown keys, so install a binary that knows the key
  before (or with) the config, and revert both together.

Residuals in the strict direction, where a member could be banned after a
warning they did not see:

- a deletion the moderator never observes (made during a reader stall, or
  dropped when the reader queue is full; riverctl does not replay deletions
  on reconnect) leaves the off_topic warning standing;
- a follow-up written before the warning arrived, but first observed more than
  five minutes later because a reader stall delayed it until a reconnect
  replayed it, is judged against the warning. The reader cannot tell a
  replayed message from a live one. The reconnect-backlog flag
  (`counts_may_be_inflated`) is per message and rests on the author's claimed
  time, so it cannot stand in. It needs a follow-up typed in the
  seconds before the warning arrived and a stall of more than five minutes at
  that moment; the model still sees both messages' claimed times side by side.

Residuals in the lenient direction:

- a reader stall that recovers by itself, with no reconnect, is marked only
  when messages from at least three different verified author keys arrive
  more than 120 s after their claimed send time within a 30 s window; those
  messages, and any other late message in the window, get
  `counts_may_be_inflated`. The marking lasts while three keys keep posting
  backdated messages inside the window. A stall that affects only one or two
  members is not marked, and neither is a message with no key. One member
  backdating any number of their own messages cannot reach the three-key
  threshold, but three colluding members can mark a window; that only tells
  the model the rate counts are doubtful and never suppresses a finding. A
  late message waits up to 30 s on the reader's clock, and until the main loop
  has observed everything received in that window, before classification, so a
  member who backdates a message delays their own moderation by that long;
  held messages do not occupy classification slots. The tests replay the
  shape with illustrative figures, since the incident's real counts
  are not on record;
- a reconnect asks for the room's last 1000 messages, which is more than the
  rooms it runs in retain. Messages that left the room during a longer gap are
  never judged. If none of the ten oldest messages replayed was seen before, the
  `messages_maybe_missed` alarm says so. A replayed message that a model request
  cap refuses is not tried again; the cap's own alarm reports it. For two minutes
  after a reconnect that followed a reader failure the newcomer fallback does not
  count bursts or repeats, because a replay delivers hours of messages at once;
  a provisional member can use that only while the model is also unavailable. The
  first connection after a start
  replays nothing, so messages posted while the service was stopped are judged
  only if a later reconnect still finds them in the room;
- the reconnect trigger applies only after a reader failure: riverctl exiting or a node or transport error.
  The idle refresh, at a time anyone can predict, is not a reconnect for this
  purpose, and neither is an oversized or unparsable event, which a member can
  cause: the reader skips and logs it and carries on, so one member cannot
  force a reconnect and gain the discount alone by timing backdated messages
  into its replay. A skipped event goes unmoderated. Each one is written to the alarm
  record as a dropped event, with its message id and author where the start of
  the line could be read, so an operator finds them by searching that record
  for "event skipped". Note `river.max_event_bytes` (65536 in the example
  config) is far above `audit.max_message_bytes` (4096): an event between the
  two is read and judged but cannot be stored, while one above
  `max_event_bytes` is skipped here. A stall that ends in an idle refresh is marked
  only through the late-burst trigger, so it needs three affected authors;
- the payload carries one warning, the newest that bears on the message, so a
  newer warning of another category would hide an off_topic one. Unreachable
  while `member_action_cooldown_hours` is at least `warning_window_hours` (both
  24 live), since no second warning is sent while the first is live;
- the converse of that: a member under a live warning for one thing gets no
  warning for another until it expires, so carrying on off topic under a
  hostility warning never becomes carrying on after an off_topic one. The model
  is shown the live warning and can still ban on it;
- deleting an off_topic post within five minutes of its warning clears the
  warning even if the member did see it, so their next off-topic post earns a
  fresh warning rather than a ban. A member who keeps doing this draws a public
  reply each time, taken down with the post, at most one per
  `global_action_interval_seconds`. The opposite error, banning someone who
  never saw the warning, is the one this avoids;
- each message gets at most one queued reply, so a message that was nudged and
  then edited into something worse is judged again but not warned about. A ban
  still goes through;
- edits keep a message's original observation time, so a message posted
  before a warning and edited into off-topic content after it is judged
  without the warning. Using the edit time instead would judge a typo fix to an
  old post against a warning it predates;
- a warning held back by a live one, or dropped as stale, is never recorded, so
  the model is not shown it, only the live one if there is one;
- a warning that reached the room but was reported as failed, or whose process
  died before recording it, is not recorded either. The member's next offence
  can draw another public warning rather than a ban, at most one per
  `global_action_interval_seconds` while the fault lasts;
- established members are rarely screened at all.

The ladder is still prompt text: nothing in code requires a warning before a
ban, and the second pass can harden a first-offence warning into one. A ban
riverctl refuses on a safety precondition (the member has invitees of their
own, or is a deputy), and a cascade the bot may not take, change nothing in the
room, so the bot releases the member's ban claim and refunds the rate slot. A
refusal that leaves the outcome unknown (a timeout, a failure after sending)
keeps the claim. A transient failure before anything was sent releases the
claim and starts no cooldown. The bot cannot ban such a member, so it raises
`ban_refused_precondition` (at most once per member per day, recorded in the
state) for a human to act, and does not try to ban that member again for an
hour (keyed by full key when the key is known, else short id). The cooldown
suppresses only the ban: every message is still classified and its other
actions (warning, nudge) still run. Residual: such a member, who can only be
removed by hand, keeps costing one classification per message, and a repeat
ban is attempted at most once an hour per member. When the message carries no
key the repeat is stopped at the send, after the claim, so each suppressed
attempt still writes a claim and release.

So a ban carrying `off_topic` or `nsfw` is possible, and the checks against it
are the model's own judgement plus a second, stronger model re-deciding every
public action. Those two are not independent: the second-opinion instructions
embed the classifier instructions verbatim, so a policy error in the shared text
is an error both models read. What is independent is
`each_category_gives_the_model_what_it_needs_to_weigh_severity`, which fails if
a category loses that reason or reacquires a flat verdict.

Every public action is re-decided by a second, stronger model, and that second
decision is the one carried out. For a warning or a ban it is asked for again when
it fails: up to twice, a few seconds apart, after a server error, a timeout or a
broken connection, and once with more output room after an unusable answer. A
timeout that follows another failure is the last attempt, and a 4xx or a refusal
by the bot's own budget is not retried. If it still fails, the first
decision stands, recorded as unconfirmed, except that an unconfirmed ban of a full
member becomes a warning and an unconfirmed second look at a reported message does
nothing. The operator is told of both kinds of unconfirmed ban: a newcomer's, which
stands (`unconfirmed_ban`), and a full member's (`full_member_ban_reduced`).

Low-severity nudges and warnings have a configurable grace period (60 seconds by
default). If the Room Owner or a current deputy sends an authenticated reply to
the exact target message during that period, trusted code cancels the automated
action and records `handled_by_moderator`. Nicknames and reply preview text are
not sufficient; cancellation requires River's verified reply target message ID
and responder member ID.

### Name notices

A display name is attached to every message its owner posts, so a one-off nudge
cannot fix it, and a nudge is recorded nowhere, so nothing follows if it is
ignored. A member whose whole name was an insult was nudged, kept
the name, and the repeat nudge was dropped by the per-member cooldown.

When a finding is about the author's own name, the moderator posts a fixed
notice instead of the category nudge: change the name, or posting again under
it after 10 minutes means permanent removal. This is the one path where a model
judgement below `ban` can end in a ban, so the notice is posted only when all
of these hold:

- both model passes ran and set `about_nickname`, which the prompt defines as the
  author's own nickname. The two passes read the same prompt and payload, so
  this is two draws, not two independent judges;
- the category is `nsfw` or `hostility`;
- a deterministic check (`name_guard::names_an_unsuitable_term`) finds that
  the author's OWN name is an expletive, a sexual term or a Nazi reference:
  the whole name is nothing but listed words; it is a single word (camel case
  counts as several) containing an unambiguous term; one of its words is on a
  short list with hardly any ordinary reading in a name ("trump penis"); or it
  names Hitler or carries a Nazi salute, which "Hitler Sucks" does too, so there
  the models decide. Other names of several words, two-word
  insults ("Fuck Off") among them, are left to the model and the ordinary
  nudge; terms that sit inside ordinary names and surnames are not listed; and
  the slur patterns are not used (several of their entries are also names; a
  slur name is the model's to answer, and it can ban outright).

Deputies and protected members never get a notice. Notices are only posted, and
only acted on, in enforce mode. Before posting, the moderator re-reads the room
to confirm the member still holds the name and is not a deputy, and checks the
message still stands. Notices are limited to one per minute room-wide; a member
refused a slot gets the ordinary reply. (Any ordinary nudge or warn that both
model passes say is about the nickname uses a text that names the nickname
rather than the generic "in messages and in nicknames", because the reply is
attached to the message and the generic text read as a verdict on it.) When a
notice is posted, nothing is recorded against the member for a name-driven
`warn`; an ordinary warn posted instead is recorded as usual. A notice does not shield the member from ordinary
moderation: a model ban for anything they post, or for the name itself, still
goes through during the wait. The models are told removal over a name alone is
a heavy answer, and holding such a ban back was found to risk erasing bans for
real conduct.

There is no deadline timer. The member's own messages decide it, measured from
when the notice was posted, and only by messages whose receive time AND claimed
time clear each threshold (an edit, a join notice or another room event riverctl
renders as text never counts):

- under a name the deterministic check passes: the notice is retracted and
  closed. That is compliance, however the name was respelled or spaced
  (so "Dumb Shithead" or "DumbShitHead" for "dumbshithead" counts,
  and neither spelling gets a notice of its own; the model's ordinary nudge
  still applies to them);
- under another name the check flags: the models judge the message. If it meets
  every condition above for a notice, the standing notice carries over to the
  new name and keeps its clock, since it said that another unsuitable name does
  not help; the rules below then apply to the new name. A name taken only after
  the 10 minutes counts as not yet `seen`, so the member is told once more
  before any removal. This message may be an edit or a join notice, since only a
  later post can remove anyone. Otherwise nothing
  changes, and a member who took a flagged but acceptable name ("Hitler Sucks")
  sees the old notice until it expires;
- under the warned name, written at least a minute after the notice was posted
  and before the 10-minute wait is over: the member had it in front of them,
  and that is recorded as `seen`. A message within the first minute is not
  evidence, since it was very likely written before the notice was on screen;
- under the warned name, written after the wait, by a member recorded as
  `seen`: the member is removed, once the room itself confirms they still hold
  that name and are not a deputy, and that the notice is still in the room.
  The removal goes through the same audited, capped, claimed path as other
  model-backed bans, with a decision record of its own that names the notice's
  original decision. A refused or failed ban removes no one, and the message is
  then moderated as usual;
- the same, from a member never recorded as `seen` (they posted once and left),
  or with the notice no longer in the room: they are told once more under their
  new message, subject to the same room-wide limit, and the wait restarts. A
  second time, the notice is dropped without removing anyone;
- a member who never posts again is never removed; an unanswered notice is
  taken down after 6 hours, inside the time River takes to prune it.

One residual can remove a member who complied. The nickname riverctl attaches
to a message, and the member list, are both read from this node's copy of the
room's member info, which can lag a rename by as long as it takes the rename to
reach the node (a dropped update is repaired by anti-entropy, minutes later). A
member who renames and then posts after the wait, while their rename has not
yet arrived here, is read as still holding the flagged name. They will have
seen the notice and had at least 10 minutes, and the window is the propagation
delay.

Two more residuals can shorten the wait the notice promises, though not remove
a member who changed their name:

- the wait and the one-minute margin run from when this node posted the
  notice. If the notice itself reaches the member's node late, they have that
  much less time, and a message counted as `seen` may predate their seeing it;
- a message is timed by its receive time and its claimed time together. A
  sender clock running fast, combined with a message delayed in transit, can
  clear both thresholds a few minutes early.

Deleting the noticed message closes the notice and takes it down: if they post
again under the name it is judged afresh. A ban, by the moderator or by hand,
closes the member's notice too. Notices live in their own table, which an older
binary never opens.

Known ways the notice does not reach removal, all of them failing toward not
removing anyone: the model answering `allow` for the name; deleting the
noticed message, or changing to a name the check passes (each closes the
notice, and the next finding starts over); a different unsuitable name on every
post, since removal needs a second post under the same one; a member who stays
away, or posts only rarely; a
refused or failed removal (the notice is already closed by then, so the cycle
restarts); a renewal refused the room-wide slot (the notice is dropped).

Known ways a notice is left in the room with no record of it: a send that timed
out but did post (the ordinary nudge then goes out as well), and a crash between
sending and recording it. A notice dropped after its renewal cap can also be
followed by a new notice if the model flags the name again, which is a fresh
finding rather than a renewal.

### The author's own text

Message text reaches the moderator with each mention already rendered as a
name. The rules that act (the self-delete rules: embedded image, leaked
invitation, flagged-site links; the fixed escalation) and the term and lure
routing checks judge `VerifiedMessage::author_text`: `content` with the spans
that riverctl reports (`mentions`, byte offsets into `content`) replaced by a
fixed placeholder. The flood and compression routing checks read the rendered
`content`. The classifier receives the original text.

A span is masked only when riverctl says its `name_source` is `"nickname"`
(the rendered name is the member's current public nickname) and the mentioned
member is not the message's author. A span names the author when both verifying
keys are known and equal; if the author's key is unknown, or both keys are
unknown, the member ids are compared; a span with no key is a member who is not
the author when the author's key is known. A `"snapshot"` span is text the author
wrote into the mention, an author's own nickname is judged as theirs, and a
span with no `name_source` is treated as not a nickname. Nickname strings are
never searched for.

The spans are stored in their own table (`message_mentions_v1`), keyed like the
message, so the stored message and history records keep the format older
binaries read and a rollback does not affect them. A message recorded before
spans were kept has none and is judged unmasked.

Residuals:

- A riverctl that reports no `mentions` leaves text unmasked; the moderator logs
  that once per process. Run a riverctl that reports spans.
- A span that does not fit the text (out of range, inside a character,
  overlapping an earlier one) is left unmasked and logged.
- A member can mention a second identity they control; that identity's
  nickname is masked, so text placed in it is not judged by the acting rules.
  When masked text would trip one of them (the self-delete rules including
  flagged-site links, or the escalation list), the message is routed to the
  model, within the tier-screening budget, and no automatic action is taken on
  the masked text itself. The name guard only inspects the poster's own
  nickname.
- A term or lure that appears only in the rendered text (in a mentioned name, or
  split between the author's words and one) is routed to the model behind the
  tier-screening budget gate, like the masked route; the acting rules read the
  author's text only, so none of it is acted on.
- The flagged-link rule's masked route matters only where a nickname can hold a
  full link form: every form is at least 51 characters, so a room whose
  `max_nickname_size` is 51 or more can have a flagged link in a nickname. The
  route sends such a message to the model; it never acts on it.
- Replayed events (a restart's catch-up) carry spans only when riverctl reports
  them; a stored message keeps the spans it was first recorded with.
- Spans are stored per message, up to 512 of them, for as long as the message
  record is, and are not pruned separately; if message records are ever pruned,
  prune them too. A stored row is used only if its content hash matches the
  message; a row that does not decode is ignored (logged once).

### Nobody is removed without a delivered notice

The self-delete rules (future-dated message, embedded image, leaked invitation,
non-emoji reaction, flagged link) remove a member only if a notice to them is
known to have reached the room: the record holds the ID riverctl returned for
it. If the first notice could not be sent, the deadline sends it again and
starts the member's whole window over instead of removing them. After three
repeats, each a full window apart, the offence is dropped, nobody is removed,
and `first_notice_undelivered` is raised for a human (the member's other
messages may need a look too: one offence is tracked at a time). A flagged link
is stricter: its notices are never repeated (next section).

Whether an offence still stands is read fresh from the room at every deadline,
never from local state, which misses deletions and edits made during a reader
stall or restart. Editing an image or invitation out of the message resolves it;
an edit that keeps it does not. If the room cannot be read, nobody is removed:
the deadline is tried again every five minutes, until a day past the offence's
last deadline (past when it was recorded, for a rule with one deadline), and
then the notice is withdrawn.

- A send that timed out may still have posted, so a member can see the same
  notice more than once (up to four times per tracked offence), and only the
  last is retracted.
- One notice at a time: while a member has one of these offences pending (flagged
  links apart, see the next section), another gets no notice of its own. When
  the first is resolved by the member, the whole room is read and their oldest
  offending message still standing, or else a non-emoji reaction of theirs, gets
  its own notice and whole window. Messages first seen more than an hour before
  the resolved one (for a reaction, before its notice) are not taken up, nor is
  a future-dated message that is no longer dated ahead of the clock by more than
  `future_timestamp_seconds`: it has stopped holding the bottom of the room. The
  room is read a second time to look for them; if that read fails, it is logged
  at ERROR and not retried, and what was waiting stands until the member's next
  offence resolves, or a human acts. Nor is anything looked for when an offence
  is dropped rather than resolved.
- Offences recorded in shadow mode carry no notice. After a switch to enforce
  mode, those still standing each get a notice first, however old they are,
  except flagged links, which are dropped and logged at ERROR for a human.

### Links to flagged sites

`[[policy.flagged_sites]]` lists sites, by full contract ID, that lack adequate
protection against abusive material. A message that links one gets a gentle
notice asking the author to delete it. If it still stands at
`flagged_site_grace_seconds` (30 minutes) the author gets a second and final
notice, and if it still stands the final window after that notice plus five
unannounced minutes (so no earlier than 65 minutes in all) the author is
removed. The extra minutes are for a deletion made at the last moment to reach
the moderator's own node, whose copy of the room the removal read uses.
Neither notice names the site; the journal line `message links a flagged
site` carries its name, for triage. The message still goes on to the model,
which can act on its text independently, so a second, unrelated reply is
possible.

- What is matched: the contract ID preceded by one of the link forms River
  makes clickable or a gateway serves (`freenet:`, `freenet://`,
  `freenet.org/open#`, `freenet.org/open/#`, `contract/web/`; the prefix
  compared case-insensitively, the ID exactly). Bare IDs are not matched. The text
  is judged after the mention spans River reports are masked (see "The
  author's own text"). The match is on the text, not on what River
  renders as clickable: a link form inside a code span or another URL still
  counts, deliberately, since it hands readers the site's address all the
  same.
- Who is asked: only the author of a fresh message. Deputies and protected
  members are not (they discuss flagged sites by ID while moderating them),
  and neither is the target of a spam report, which can be an old post whose
  author is gone. Deputy standing is re-read before the final notice and
  before removal, so a deputy warned while the roster was briefly empty
  after a restart, or promoted mid-cycle, has the notice withdrawn.
- What resolves it: deleting the message, editing the link out, or the
  operator taking the site off the list (a config change, so a restart). A
  deletion retracts the notice at once; an edit or delisting is noticed at the
  next deadline. An edit that keeps the link does not resolve it.
- How presence is judged: before the final notice and before removal, the
  whole room is read fresh, never local state, which misses deletions made
  during a reader stall or restart. A failed read is retried five minutes
  later rather than acted on or dropped, until a day past the offence's last
  deadline; after that the notice is withdrawn.
- Two notices or none: if the gentle notice never reached the room, or the
  final notice cannot be sent, or a crash or restart came between reserving
  the final notice and sending it (`final_notice_sent` stays false), the
  offence is dropped without removal and any notice taken down, logged at
  ERROR for a human. The same happens, final notice included, if the final
  notice was sent but recording that failed. A notice sent while its message
  was being deleted is taken down at once. Notices are never retried:
  a send that timed out may still have posted, and a retry could stack
  notices nobody can retract. On removal, every notice still standing against
  the member is retracted.
- One cycle per member: when any of a member's self-delete offences resolves,
  their standing flagged links first seen no more than an hour before the
  resolved message are looked for, and the oldest is taken up. This covers a
  member who posted several, and a link left in a message first tracked for
  another reason. It never reaches a deputy or protected member, runs only in
  enforce mode, and one runs at a time.

Residuals:

- a deliberately broken-up ID, or a link written some other way, is not
  caught: an HTML entity inside a markdown link target, a relative markdown
  link (`../<id>/`), or a raw mention token placed directly before
  `freenet:` (River's link scanner sees a placeholder there, the moderator
  sees the mention's name). The rule is aimed at innocent posting; a
  deliberate evader is the model's to judge;
- a few strings River does not render as links are still flagged, harming
  only their own poster: an ID followed by `-`, `@` or a non-ASCII letter,
  `contract/web/<id>` on an unrelated host, and an upper-case `/OPEN#` path;
- a poster away for the whole hour is removed without having read either
  notice, and removal sweeps all of their messages. That is the price of
  getting the link out of the room: only the author can delete it;
- the removal is refused for a member with invitees of their own
  (`--require-no-descendants`, except a member this bot sponsored) or a deputy. The record is then cleared with
  the notices left up and the link standing (journal: `timestamp enforcement
  ban failed`); a human has to act;
- a message posted before its site was listed is not checked unless its author
  edits it, or resolves another offence within the hour. A link edited into an
  old message during another flagged cycle is not followed up either. Links
  already in the room are handled by hand;
- a follow-up whose room read fails is not retried; the link waits until the
  member's next offence resolves, or a human;
- there is no memory across cycles: a member who deletes and re-posts gets a
  fresh gentle cycle each time, so a deliberate re-poster can keep a link up
  for most of half an hour at a time. That is the model's to judge;
- a crash after the final notice is sent but before that is recorded leaves
  the final notice up, and the offence is later withdrawn without removal;
- the removal read is the moderator's own node's copy of the room. A deletion
  that takes longer than the five minutes of slack to reach that node is not
  seen;
- a member removed by other means (the model, or by hand) during a cycle has
  the flagged record resolve as complied at its next deadline, up to an hour
  later, which is when its notice comes down;
- a message over `audit.max_message_bytes` is never recorded, so a link in it
  is not seen;
- an author's pending record holds its message's key, so a second offence of
  theirs on the same message is not scheduled while it stands. Reactions are
  keyed per reactor and neither hold that key nor wait for it. An image or
  invitation on a message tracked for a flagged link, there from the start or
  edited in, is deliberately not re-judged when the link's record resolves: by
  then the member may be gone, and the other reasons' single short deadline
  would remove them unseen;
- between the last presence read and the ban call there are up to two
  riverctl round trips (the ban preflight and the ban), so a deletion in that
  window is not seen;
- rollback: a binary older than `SelfDeleteReason::FlaggedSiteLink` cannot
  decode a pending record carrying it, and while one exists it neither
  schedules nor enforces ANY self-delete offence. It also refuses a config
  carrying the new keys. Empty `flagged_sites` on the new binary, wait for
  pending flagged records to resolve, then revert config and binary together;
- rollback: a binary from before reactions had their own key looks for a
  pending reaction under the reacted-to message's key. Unless it bans the
  reactor, it never clears the record: it acts on it again every sweep,
  schedules no other offence of that member except a flagged link, and clears
  the message author's own record instead. Roll back when no non-emoji reaction
  is pending (each normally resolves within `bad_reaction_grace_seconds`); if
  one was, running the newer binary again clears it. Going forward, old
  records are re-keyed when the database is opened.

### Invitations to the off-topic room

When `policy.off_topic_room` is set, an off-topic nudge or warning also invites
the member to that room, so an unrelated conversation has somewhere to go
(requested in the room). In order:

1. a heads-up naming the member is posted in the off-topic room;
2. an invitation card is sent to them by DM in the moderated room
   (`riverctl dm invite`);
3. the gate is asked again, because steps 1-2 can take a minute or more;
4. the reply says an invitation is in their DMs.

The heads-up goes first because it is also what keeps the inviting identity a
member of the off-topic room: River prunes a member whose last message has
scrolled out, a pruned identity cannot mint an invitation, and sending a
message re-adds it. An invitation is only acceptable while its inviter is
still a member, so an invitation confirmed more than 20 hours ago is replaced
by a fresh one (with a fresh heads-up) rather than referred back to. The floor
sits below the 24-hour member cooldown because a nudge's cooldown runs from when
the last reply was claimed, and the invitation time is stamped only after it is
sent. A warning soon after a nudge refers back to the invitation sent with the
nudge, if that one was confirmed and is under the floor.

Failures are told apart by what riverctl prints, because a non-zero exit can
also come AFTER the DM was submitted (the node reporting a forwarding error
once it has committed locally, or the socket dropping), when a card may exist:

- refused for the inviter (riverctl's pre-send "not a current member of the
  target room", the target or carrier room missing or unreadable, no
  credentials to rejoin, or the DM dropped in
  riverctl's local pre-flight, which checks the recipient first and so most
  likely means the sender is not a member): retried once after
  five seconds, in case it raced the heads-up's re-add. Refused again, the
  heads-up is deleted, the reply uses the ordinary text, and invitations pause
  for an hour, for every member, so a room the bot cannot invite to is not
  posted to and deleted from on every reply;
- refused for the recipient (no longer a member of the moderated room, which
  riverctl reports as "No member matched" for the 8-character ID the moderator
  passes): not retried and no pause; the heads-up is deleted;
- anything else (a timeout, unreadable output, an unexplained exit) leaves it
  unknown whether a card was delivered. Nothing is retried, deleted or paused,
  the reply claims nothing, and the heads-up is kept on the record. A riverctl
  that rewords its refusals falls into this case, which is the safe one.

`dm invite` gets 75 seconds, past riverctl's own 60-second wait for the update,
so riverctl rather than the moderator usually reports the outcome.

When the member is removed from the moderated room (by the moderator or by
hand, read from the ban list as for replies), every heads-up naming them is
deleted. The invitation record (`off_topic_invites_v1`) is kept.

The heads-up is the one moderator text carrying member-chosen content: the
member's nickname, reduced to letters, digits, spaces and `-'_`. Removed:
markdown, links, mentions, dots, control and direction characters, styled copies
of ASCII (mathematical, letterlike, fullwidth, enclosed) and blank Hangul
fillers. It is cut to 32 characters and replaced by "someone" if nothing is
left, if the name guard calls it unsuitable, or if the full name contains one
of `protected_nicknames`. The reply
and the card's note are fixed texts and call the room "Off Topic" whatever it is
named; pointing the setting at a room of another kind needs new texts.

Deploying: install the binary first, then add `[policy.off_topic_room]`; older
binaries refuse unknown keys. On rollback, remove the table before reinstalling
an older binary. The two new tables are ignored by older binaries.

Residuals:

- the heads-up tells the off-topic room that a named member was redirected from
  the moderated room, including for a nudge, which may be a misfire;
- a name that is unsuitable in a way the name guard does not recognise, or that
  imitates someone not in `protected_nicknames`, or imitates a protected name
  with look-alike letters the name guard's confusable table does not fold
  (Greek or accented letters), is repeated in the heads-up;
  the containment check also errs the other way, so with "Ivan Foster"
  protected a "Rivan Foster" is announced as "someone";
- getting an off-topic reply is a way to obtain an invitation, at the cost of a
  recorded warning that brings a ban on a repeat;
- River drops a banned member's DMs from the moderated room on the next merge,
  but a card the member accepted, or copied out, before the ban took effect
  still works while the inviter is a member of the off-topic room. Invitees sit
  under the inviting identity, which can ban them there, but the moderator does
  not watch that room today;
- a member already in the off-topic room (under another identity, which cannot
  be told from here) is still announced and sent a card they cannot use;
- if the reply fails, or the gate suppresses it after the invitation was sent
  (the member edited or deleted the message meanwhile), the member has a card
  and a heads-up with no reply explaining them;
- `warning_loop` is serial, so an invitation that hits every timeout holds up
  the next queued nudge or warning by up to about three minutes;
- a heads-up whose deletion fails, on refusal or on removal, is logged and
  stays; each is attempted once;
- each invitation is a DM in the moderated room, which counts toward River's
  room-wide DM cap (newest 300) and keeps the member from inactivity pruning
  while it survives;
- a heads-up whose post returned no ID (an older riverctl) cannot be deleted,
  on refusal or on removal;
- a passing network error reading the off-topic room, failing twice five
  seconds apart, pauses invitations for an hour;
- if recording an invitation fails, the next reply sends another card and
  heads-up, and removing the member cannot take that heads-up down.

### Retraction of the moderator's replies

A reply left behind after its target is gone renders as "Original message
unavailable", which reads as an accusation with nothing behind it. The
moderator retracts:

- a nudge or warning when the message it answers is deleted;
- every nudge and warning to a member, and any standing same-name notice, once
  that member is banned, and closes a still-queued reply to them unposted. A
  ban emits no delete event for the messages it sweeps, so bans the moderator
  performs retract immediately, and other bans (for example one made by hand
  with the owner key) are read from the room's ban list (`riverctl debug
  bans`) when the stream reports a ban (`ban_added`, or `member_removed`
  with reason `banned`), every ten minutes whatever the room does, and after
  every reader (re)connect; a failed read is retried after 30 seconds,
  doubling to ten minutes. Only bans riverctl reports as
  `enforcing` or `undetermined`, on members the member list no longer shows,
  count; `inert`, missing or unknown values never do. Absence
  from the member list alone is deliberately NOT used: a partial or stale
  listing omits members who are still present.

A retracted formal warning stays recorded against the member for its window;
only the public text is removed. The one exception is an off_topic warning
whose message was observed deleted within five minutes of it (see the
tone-category section above). The self-delete and same-name notices keep
their own retraction rules (on compliance, at the deadline, and after a ban).

Limits. None of them removes a reply that should stay:

- each retraction is attempted once; a failed `riverctl` delete is logged and
  not retried;
- replies sent before this tracking existed, or through a riverctl too old to
  return the reply's ID, have no stored ID and are not retracted;
- riverctl does not replay deletions after a reconnect, so a target deleted
  while the reader was stalled is never seen as deleted;
- a ban made while the reader was disconnected is seen only by the ban-list
  read that follows the reconnect. The stream reads its starting state at
  about the time of the reconnect's member-list read; a ban landing between
  the two is acted on at the merged read a minute later, and only if that
  read shows the roster changed; the ten-minute retraction pass also reads the
  ban list, whatever the roster shows;
- a reply posted to a member after their ban (still being classified or sent
  when the ban landed) is retracted by the next ten-minute pass;
- a same-name notice can be sent for deletion twice when a ban sweep and that
  notice's own deadline step overlap; the second call acts on a notice that is
  already gone, and nothing is restored.

## Context and temporal behavior

Each classification request contains a bounded, speaker-labelled structure with:

- the current message and whether it is an edit;
- the previous messages from the same verified author;
- nearby room messages and authenticated reply relationships when available
  (other members' automatic join notices are left out unless the message
  replies to one, so an ordinary burst of joins does not push the conversation
  out of view; they are still stored, so about 200 in a row would);
- the author-claimed River timestamp and the persisted first-observed timestamp for every entry;
- derived counts for the author over short time windows;
- inter-arrival gaps based only on first-observed times;
- duplicate and near-duplicate signals;
- active warning state; and
- the fixed room topic and policy.

The model must not recommend a ban based solely on hostile context supplied by other users. Except for behavior that inherently spans messages, such as flooding, the target's own authenticated content must establish the violation.

## Durable tenure and role-aware policy

River's retained room state is not used as a long-term tenure database. The moderator maintains a local persistent member registry containing first and last observed time, observation count, active-day count, bootstrap provenance, and warning history. All durations use local observation time.

An operator performs an explicit one-time bootstrap of the current room roster. Those members are marked pre-existing and established so installing or restarting the moderator does not nag long-time members. Members first observed after bootstrap begin probation. The daemon refuses to infer or repeat a bootstrap automatically: loss of the registry is an operational alert and blocks off-topic enforcement until the operator restores a backup or explicitly bootstraps again.

Tenure, trust tier, nickname history and the same-name warning records are kept per full verifying key, not per 8-character member-id label. A key that shares an established member's label starts as a newcomer and inherits nothing. A message with no key, or any message before the first full roster read after upgrade, gets the lowest tier and nothing is stored for it. Leniency needs a known key, but the protections against the bot do not: for a message with no key the full-member protections (an unconfirmed ban becomes a warning, the fixed term rule does not ban) also count the label's own record.

Records written before this change are keyed by label alone, and the bootstrap still writes them that way. Once the room is bootstrapped, the first full roster read that lists at least one label under exactly one key stores a snapshot of those `(label, key)` pairs. A roster that lists no such pair (an older riverctl that reports no keys, or every label shared) stores nothing and raises the `RosterSnapshotEmpty` alarm; until a snapshot exists, a message that carries a key gets the lowest tier and nothing is stored for it, and a message with no key keeps the label's protections. `river-moderator extend-snapshot` (daemon stopped) adds the labels the snapshot lacks from the current roster and never changes an existing pair. Only a pair in the snapshot may adopt the label's tenure record and nickname holding, once and by one key only (recorded in the `member_tenure_adopted_v1` and `nickname_holders_adopted_v1` tables; the snapshot is in `member_adoption_snapshot_v1`). A label that was shared, unlisted or without a key at the snapshot adopts nothing, so a member who shares a label with another listed key is treated as a newcomer for tenure purposes until the operator resolves it. Label nickname rows waiting to be adopted are not swept as absent. Same-name deadlines and warnings written before this change are filed under the label: the first keyed message under the label takes the record (it is re-filed under that key), and after that only that key matches it; a message with no key only reads it. At snapshot time each bootstrapped label that got no pair is logged at error level. `extend-snapshot` prints the pairs it would add and writes only with `--yes`. Deploying: the snapshot must exist before relying on enforce mode (check the log for the alarm and the per-label errors, and run `extend-snapshot` if needed), because until then members are tracked as newcomers.

Rollback: keyed records are stored under new keys in the existing tables, with unchanged record formats except an optional added field on pending same-name deadlines, so an older binary opens the state and reads the label records. It does not see keyed records: after a rollback members are tracked by label again from the label records' last state, tenure earned under keys since the upgrade is not carried back, nickname-history changes since the upgrade are not carried back (the older binary also sweeps label rows it no longer sees refreshed as absent over time), and a same-name deadline pending at rollback is filed under a key the older binary does not look up.

Trusted code assigns one of these policy tiers:

- `probationary` and `regular`: every message is screened by the model;
- `established`: a message reaches the model only through a high-signal
  trigger or a spam report, so off-topic posting by an established member is
  usually never judged at all; and
- `deputy`: read from the room's own deputy records, not from configuration. Deputies are not automatically warned or banned for off-topic discussion. This leniency does not extend to rudeness or personal attacks.

  NOTE: the `BanAsOwnerEmergency` and `BanAsOwnerPolicyEscalation` paths this section used to describe are produced by `policy.rs` and dispatched by nothing -- `runtime.rs` only executes `BanAsModerator`, and `riverctl` is invoked with `--require-not-deputy`, so a deputy cannot be banned automatically by any route. Do not rely on them.

Deputy status is refreshed from authenticated room state and is not granted by
the model or by a locally stored nickname. Tenure never exempts severe harm,
but the current guarded automatic-ban operation refuses deputies. A severe
deputy incident is recorded for operator action.

## Enforcement architecture

Shadow mode does not perform River writes. In warning and enforcement modes the
daemon can use systemd credentials to invoke a fixed, root-owned River CLI. The
classifier and action executor currently share one unprivileged service
process; separating them across a permission-restricted local interface remains
desirable defense in depth.

The trusted action path:

1. accepts only the closed actions `warn` and `ban`;
2. derives the target from the stored, verified event rather than model output;
3. rejects protected identities, the Room Owner, its own identities, and ambiguous short IDs;
4. fetches fresh room state before acting;
5. recomputes authorization and the complete ban removal set;
6. enforces independent warning and ban rate limits (a ban of an account the bot first saw less than 24 hours ago uses the larger provisional budget: a wave of new spam accounts is removed quickly, at the cost that up to that budget of newcomers could be removed by mistake before the limit stops it; age is counted by full key from the first message the bot recorded, so a member who was silent until then counts as new, and an account with no record keeps the stricter limits);
7. uses fixed, operator-reviewed warning text; and
8. records an idempotency key before submitting an action.

Before any ban submission, the service durably appends a structured pending-decision record. It stores the target's canonical River `MemberId` plus the full Ed25519 verifying key from fresh membership state, and includes the trigger and bounded context, claimed and observed timestamps, temporal signals, normalized and model reasons, warning history, model/prompt versions, usage and reserved cost, inviter and ancestor IDs, the full descendant removal set, and the content hash that was classified. A second record captures the River submission outcome. This supports later correlation with invite-issuance logs by canonical member ID or verifying key.

Raw audit context is stored in a mode-0600 local audit file with bounded size and retention. Ordinary service logs contain member IDs, content hashes, categories, and outcomes but no complete message bodies.

Warnings are posted by the configured moderator identity. Bans are signed by
the configured Room Owner credential because a deputy cannot necessarily ban a
target outside its invitation subtree. The owner credential materially raises
the impact of a host or service compromise and must be separately protected.

River bans remove the target and their transitive invite descendants. Automatic enforcement therefore defaults to `max_ban_descendants = 0`, and `config.rs` refuses a nonzero value in enforce mode. The bound that actually protects descendants is `riverctl --require-no-descendants` in `river_action.rs`; the `max_ban_descendants` comparisons in `policy.rs` are defence-in-depth against a hardcoded `0` and never fire.

One exception: the invite subtree of a member this bot itself sponsored (see "Automatic sponsorship"). A ban of a member whose invite chain passes through a bot-sponsored member omits `--require-no-descendants`, so a sponsored member who invites others cannot make themselves unbannable, but only within `sponsored_cascade_days` (30) of that sponsorship and only when no deputy, protected or service member is below the target. `--require-exact-member-id` and `--require-not-deputy` always apply.

## Invites from blocked addresses

Off unless `[gkapi]` is configured. gkapi, the service that hands out this room's invites, refuses new ones to the addresses on its blocklist. An attacker can collect invites first and use them after the block. Every five seconds the moderator compares the member list with gkapi's files (`src/invite_block.rs` and `src/runtime/invite_sweep.rs`) and bans a member whose invite came from a blocked place, without asking a model, if one of these holds:

- **They joined after the block**, on an invite from before it, however old that invite is. An invite from after the block was first seen shows that the address was not blocked then, as when a VPN gets new ranges.
- **The block names one address** (an IPv4 address or an IPv6 /64) and they were invited from it in the last 48 hours.
- **The block names a range or a VPN**, they were invited from it in the last 2 hours, and they have posted nothing but the join notice. A range has many other users, so a member who has spoken is left to the ordinary rules. The moderator remembers who has said anything, and reads the room itself just before the ban, because it may have been down when they posted; if the room cannot be read, they stay.

Protected, service and deputy members, keys with an override, and Regular and Established members are never removed this way. Nor is a member whose short ID belongs to two keys, because gkapi records only the short ID. A block that has expired counts for nothing, and neither does a line that cannot be read or a range wider than an IPv4 /16 or an IPv6 /32.

"Joined" means first listed by the moderator. It keeps those times in its database. Members who were there when the feature was first turned on have no time and cannot fall under the first rule, and nor can anyone who was heard from before the block, since River drops quiet members and lists them again when they post.

The files are trusted to name newcomers for removal, which widens what a compromised gkapi, or a mistake in its blocklist, can do. It is bounded: `max_bans_per_hour` (10) limits these bans on top of the ordinary ban limits, is counted from the durable records of confirmed bans, and raises the `invite_ban_cap_reached` alarm. If a file cannot be read nobody is banned by these rules, and after a minute there is an alarm. gkapi itself still can only invite. Every ban goes through the action path above and into the ban audit, with the model named `invite-blocklist` and the blocklist entry in the reason.

gkapi also reads the room's bans and blocks more addresses when moderators ban accounts from them. It must not count the bans made here, or a blocked range would widen itself: two silent members at one address would get that address blocked for good, and a few more the whole VPN. Before `[gkapi]` is enabled, install a gkapi that leaves out bans of accounts whose address was already blocked.

Accepted: when the limits hold bans back, a member can pass the 2 or 48 hours and stay. An innocent member who shares a blocked range or VPN can be removed if they use an older invite while the block lasts, or have joined within 2 hours and said nothing. A post counts as nothing if it left the room again before the moderator could see it: while it was down, or before `[gkapi]` was first set. The same goes for a member who used an older invite during a VPN's block from an address that is added to the ranges of that VPN only later.

## Automatic sponsorship

With `[sponsor] enabled` the service turns a provisional (proof-of-work
admitted) member into an ordinary member, silently, through a dedicated sponsor
identity. A language model's judgment of a stranger's messages therefore grants
membership, which is a state-authorization decision and gets the same care as a
ban.

What it relies on:

- **The sponsor key.** An ordinary owner-invited member, never the room owner
  key. Startup refuses to run if the key is the owner's, or is not the member
  named by `sponsor.member_id`; `config.rs` requires that member in
  `room.protected_member_ids` (a ban decision against it would remove every
  member it sponsored, since they all share it as inviter) and refuses a key
  file equal to the ban key. The key is a systemd credential like the others.
- **Evidence.** At least 3 messages positively judged clean over at least 2
  distinct minutes, none flagged (a deleted flagged message stays flagged;
  deleting a clean one only removes it from the count), no standing warning, no
  message without a judgment of its current content (an edit after judging, an
  over-length message, a budget or provider failure all count as unjudged and
  block), present at least 30 minutes, and nothing of the bot's in flight
  against them (claimed ban, deadline, impersonation, name notice, queued
  warning). Any error reading state, the ban list, the member count or the
  audit means no sponsorship.
- **The abuse record.** Every full key the bot banned, on any list, never
  expires, so a ban that falls off the room's capped provisional list still
  refuses. Warnings expire after `sponsor.warning_expiry_days`. It is a record
  of the bot's own decisions: a human ban the bot never saw is not in it.
- **Bounds.** At most `max_per_hour` a pass-independent hourly cap, one attempt
  per key per hour, and the room's member count (invited members, which is
  what riverctl's own 90% check counts; provisional members are held
  separately) is re-read before each sponsorship.

Residual risks, stated plainly:

- **A false sponsorship is possible and not reversible by the bot.** A patient
  attacker who behaves for 30 minutes is sponsored; the bot can ban them
  afterwards. A sponsored member can invite others who skip proof of work, the
  two-message cap and this evidence. The bot therefore treats everyone
  downstream of a member it sponsored as its own, using the `invited_by` field
  of `riverctl member list` (the riverctl release containing river#1149), walked by FULL VERIFYING KEY (`invited_by_verifying_key` against members' `verifying_key` and the bot's sponsored-key records), never by the 40-bit member id, which can be ground to collide: their bans may take the
  members they invited, and use the provisional ban budget for
  `sponsored_fast_budget_days`. The cascade is bounded: only within
  `sponsored_cascade_days` of the sponsorship of the bot-sponsored root of that
  subtree, and only if no deputy, protected or service member is below the
  target. Otherwise the bot does not ban a member who has invitees: it raises
  `cascade_ban_refused` with the evidence, records the refusal in the ban audit
  and leaves the member bannable. With an older riverctl (no `invited_by_verifying_key`) the
  subtree is unknown and every ban keeps `--require-no-descendants`; a missing
  key, a broken, cyclic or too long chain, or a walk that stops before reaching a
  sponsored member is treated as not bot-owned. A cascade is
  decided on a fresh roster read, never on a label, and refused when the target's
  label is shared by two keys or a row below it reports no inviter key. A member
  is bot-owned only if the room reports that the sponsored member's inviter KEY
  is the sponsor identity's key, so an owner's re-invite of a once-sponsored key
  does not count. Setting `[sponsor] enabled = false` removes the cascade and the
  fast budget for everyone sponsored earlier. Members a cascade ban takes are
  recorded in the abuse record so they are not sponsored again; a sleeper that is
  never banned remains a residual risk. A banned key that
  reappears as a full member through a bot-sponsored subtree keeps its abuse
  record (`banned_key_reinvited_by_sponsored`), where an owner's re-invite still
  clears it.
- **A banned full member who is in the room again.** The room's ban list is
  capped, and River has no command that takes a ban back. When such a member is
  up for a ban again and the room no longer lists the earlier one (a ban on the
  provisional list does not keep a full member out, so it does not count), the
  bot bans them again only if they are on the membership it banned: they have
  the same inviter, by full key, as when they were banned as a full member. They
  are not banned on sight, and a return through a bot-sponsored inviter on that
  membership raises no `banned_key_reinvited_by_sponsored`. In every other case (another inviter, sponsored since, no
  inviter key known, `banned_key_overrides`) someone may have let them in on
  purpose, so the bot does not ban them and raises `returned_member_not_banned`,
  once a day per member, for a human to decide. (The flagged-link deadline keeps
  no claims and bans regardless.) The same inviter admitting the same key once
  more cannot be told from the old membership: list the key in
  `banned_key_overrides` to keep the bot from banning it again.
- **The inviter alert is an alarm only.** The bot never bans an inviter. It
  also depends on knowing inviters, which it reads from `invited_by` in
  `riverctl member list` (absent before the riverctl release containing
  river#1149, when the alert sees no inviters; display only, the alert makes no
  trust decision). The sponsor identity is excluded by design.
- **Bans of sponsored members use the provisional ban budget for
  `sponsored_fast_budget_days`, as do bans of full members in their first 24
  hours, and both land on the room's capped member ban list.**
  A farm of sockpuppets banned at that rate could push older bans off
  the list. Headroom for member bans is not part of this change.
- **A sponsorship whose outcome is unknown** (timeout, unparseable reply) keeps
  its record; if the member is still provisional an hour later the record is
  dropped with an alarm (`sponsor_not_applied`).
- **Ids are 40 bits.** Evidence is keyed by short id; sponsorship names the full
  key and only members listed solely as provisional are candidates. A descendant blocks a
  cascade on its key or its label.

Operations: every attempt is in `sponsor-audit.jsonl` beside the decision audit
(`would_sponsor`, `attempting`, `sponsored`, `refused`, `unknown_outcome`,
`not_applied`, `inviter_alert`). Alarms: `inviter_bans_threshold`,
`sponsor_failing` (consecutive failures), `sponsor_not_applied`,
`judgment_write_failed`.

Evidence and tenure are counted by KEY (each judgment carries the signing key), so
a key that later takes a departed newcomer's label inherits nothing. The history
scan is by label, so such a reused label stays blocked by the old key's
messages until they scroll out of the retained history (it fails closed). A
message the model did not judge (a tier that is not screened, a budget or
per-author limit refusal, a failure) stays PENDING and blocks sponsorship, so
provisional members whose messages are not screened are not auto-sponsored: sponsor
them by hand (`riverctl member sponsor`). The same holds for a member who posted
before sponsorship was enabled: those messages have no judgment and block until
they scroll out of the history. The proper fix, a re-judge queue with its own
budget and no fallback bans, is not built. Rolling back to a binary
without this feature turns cascade records into ordinary bans (they are read as
plain banned keys).

Residuals: a sleeper that is never banned is not detected. A model failure (or an
unreadable provider) leaves that message pending for the 30-day retention, which
blocks the author's sponsorship (it fails closed). The deadline bans (flagged
link, impersonation) act on the key that signed the warned message; when the
reader supplies none and the label is shared by two keys they refuse and alarm
(`ban_target_ambiguous`). Members removed only by another member's cascade are
recorded as cascade removals: never sponsored, not banned on sight if they
return, not counted by the inviter alert.

Release gate for enabling it: run in `shadow` for at least a week of real
traffic and have the room owner read every `would_sponsor` record with its
evidence; enable `enforce` only if none of them is someone they would not have
sponsored. Both `[sponsor] mode` and `[service] mode` must be `enforce` for it
to act.

## Prompt-injection and false-ban resistance

- Messages are serialized as data, never interpolated into instructions.
- The model has no tools and cannot fetch URLs found in messages.
- A strict response schema rejects unknown verdicts, categories, and fields.
  Enforced on BOTH sides: the provider is sent `strict: true` with the schema,
  and `decode_decision` independently refuses any category the schema does not
  offer. The second half was added, because `Category` carries
  serde aliases for retired names so that stored records still load, and those
  aliases were also widening what a model reply could say -- a reply of `hate`
  decoded to `Hostility` and was actionable.
- Target identifiers in provider output are ignored even if the provider returns them.
- Proposed bans require a separate verification pass, by a different model, with a minimal evidence view. Disagreement withholds the ban. A failed verifier call leaves the first decision standing, unconfirmed (see "Every public action is re-decided" above).
- Protected-identity and descendant checks happen after classification in trusted code.
- Model reasons are for audit only and are never displayed verbatim or executed.
- Rapid edits are debounced. Enforcement uses the content hash that was actually classified and aborts if the current message changed.
- Replayed events and reconnect duplicates are suppressed with persistent message-ID and content-hash state.

Structured output reduces parser ambiguity; it does not make prompt injection impossible. The trusted enforcement checks remain necessary even if the classifier is replaced by a perfect model.

## Financial denial-of-service resistance

Every paid request must pass one transactional, persistent budget gate before network I/O. No other code path may call a paid provider.

The gate reserves the worst-case configured cost before a request, using an integer micro-dollar ledger. It checks all of these independent limits:

- daily and calendar-month cost;
- requests per minute, hour, and day;
- requests per author;
- maximum input bytes/tokens and maximum output tokens;
- maximum concurrent requests and bounded queue depth; and
- circuit-breaker state.

Provider-reported usage reconciles a reservation downward or upward, but a missing usage record retains the full reservation. A timeout after request submission is not automatically retried, because the first request may already have been billed, with one exception: the second opinion on a warning or ban is asked for once more, because a wrong ban cannot be undone. The ledger does not count what the provider may bill for the attempt that timed out; the request limits, which count every attempt, bound that. Persistent reservations survive crashes and restarts.

Additional controls:

- exact message and normalized-content deduplication;
- a verdict cache for repeated spam;
- edit debounce;
- immediate local suppression once an identity is pending ban;
- no calls for joins, reactions, deletions, protected service identities, or the moderator's own messages;
- per-author fairness so one identity cannot consume the queue;
- a reserved incident budget that ordinary traffic cannot consume;
- deterministic high-signal flood and duplicate rules when the provider is unavailable; and
- a separate provider project/key with a provider-side budget limit.

Budget exhaustion fails open for ambiguous content: it logs and alerts but does not make an unreviewed punitive decision. High-signal deterministic rules may still act if separately enabled and tested.

Hard spending limits convert an unbounded financial attack into a bounded moderation-availability attack; they do not solve that attack. A distributed adversary with many identities can exhaust all remote-classifier capacity. Operational alerts, protected reserve capacity, signup controls, and an optional local no-marginal-cost fallback are needed to reduce that residual risk.

## Key and host compromise resistance

- The service runs as a dedicated unprivileged user with systemd hardening and
  local resource limits.
- A future split executor should ensure only the executor can read River keys
  and only the classifier can reach the model provider.
- Credentials are supplied by systemd credentials or root-owned files, never environment values visible to unrelated processes or command-line arguments.
- The Room Owner key is not copied into the repository, database, logs, crash reports, or model context.
- Executables and configuration are absolute paths owned by root. No shell is used for River operations.
- The initial River reader invokes the absolute root-owned `riverctl` binary directly with an argument array and its JSONL subscription format. It never invokes a shell, inherits no credential-bearing environment, caps each line before parsing, and accepts only the closed event schema. The reader is localhost-only and the internet-facing classifier receives verified events over a Unix socket.
- Logs escape control characters and do not store complete message bodies by default.

## Other evasion and abuse cases

- Unicode confusables, zero-width characters, URL shorteners, encoded links, image-only spam, and attachments require normalization or explicit unsupported-content handling.
- Coordinated accounts can frame another member with hostile context. Context authorship and reply relationships must remain explicit.
- Attackers can alternate categories to evade category-specific warning counters. A bounded aggregate disruption score is also required.
- Warning messages can themselves flood the room. The enforcer has a warning cooldown and action budget.
- A provider can drift without a model-name change. Prompt/model versions and evaluation results are recorded with each verdict.
- State corruption must fail closed for spending and fail open for punishment: no provider call and no enforcement until the ledger is readable.
- URLs in messages are never fetched by the moderator, preventing SSRF and tracking callbacks.
- Content deleted after classification and content edited after classification invalidate pending enforcement.

## Release gates

Automatic warnings require gates 1–5 and 7–10 below. Automatic bans additionally
require gate 6, independent model agreement, a fresh guarded River preflight,
and persistent ban-rate limits. A separately isolated executor remains a
recommended hardening step rather than a description of the current process.

1. Persistent budget tests cover process restart, concurrent reservation, day/month boundaries, missing usage, provider timeout (no retry, except the bounded ones of a second opinion), price overflow, and state corruption.
2. Deduplication tests cover reconnects, edits, duplicate content, and pending-ban suppression.
3. Adversarial prompt tests prove that message text cannot select a target, action, warning text, executable, endpoint, model, or budget.
4. Context tests prove burst signals use first-observed time, not author-claimed timestamps.
5. Enforcement tests cover protected identities, ambiguous IDs, authorization changes, stale room state, changed/deleted messages, action rate limits, and idempotency.
6. Ban tests cover zero, one, and many invite descendants and refuse collateral beyond the configured threshold.
7. Shadow-mode evaluation includes real benign traffic, known spam, prompt injection, discussion of prohibited topics in a legitimate moderation context, quoted abuse, and adversarially split spam.
8. The classifier runs in production shadow mode long enough for an owner to review its proposed actions and false-positive rate.
9. The service has a tested kill switch that revokes the Moderator identity and stops both units.
10. Provider and local hard budgets are confirmed independently.

## Explicit non-goals and residual risk

- No classifier can guarantee correct judgments about nuanced speech.
- Open source permits attackers to tune content near thresholds; secrecy of prompts is not a defense.
- A remote provider outage or exhausted budget can leave ambiguous abuse unclassified.
- A Room Owner warning helper necessarily places the owner key on the host. Operators unwilling to accept that risk should speak as the dedicated Moderator identity instead.
- Image, audio, and file moderation are not covered by the initial text-only release and must not be silently treated as safe.
