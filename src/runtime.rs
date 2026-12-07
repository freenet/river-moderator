use std::{sync::Arc, time::Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use redb::Database;
use tokio::sync::{mpsc, Semaphore};

use crate::{
    audit::{
        AuditLog, AuditOutcome, BanAuditRecord, DecisionAuditLog, DecisionAuditRecord,
        MembershipEvidence, ModelEvidence, AUDIT_SCHEMA_VERSION, DECISION_AUDIT_SCHEMA_VERSION,
    },
    budget::{BudgetLane, BudgetLedger},
    classifier::{build_payload, PayloadInput, POLICY_VERSION},
    config::{Config, FlaggedSite, Mode, ModelProvider, ModelRole},
    event::{temporal_signals, TemporalSignals, VerifiedMessage},
    impersonation::{comparable, deadline_outcome, retry_after_failure, DeadlineOutcome, Retry},
    membership::{MemberRegistry, TrustTier},
    model::{ModelPass, ModelResult},
    name_guard::{self, NameFlag, NameGuardAction},
    openai_model::OpenAiModelClient,
    river_action::{
        delete_own_message, fetch_banned_ids, fetch_roster, list_room_messages_live,
        message_is_present_live, reaction_is_present, refusal, send_dm_invite, send_fixed_reply,
        send_room_message, LiveMessage, Refusal, RoomRoster,
    },
    river_stream::{spawn_reader, RoomEvent},
    state::{
        counts_may_be_inflated_by_reconnect, BacklogFlag, BanClaim, EventDisposition,
        LateBurstDetector, LowSeverityAction, LowSeverityOutcome, ModerationState, NameNotice,
        NicknameObservation, PendingBan, PendingImpersonation, PendingLowSeverity,
        PendingTimestampEnforcement, SelfDeleteReason, WarningRecord,
    },
    verdict::{Action, Category},
    warnings::{impersonation_warning, nudge_text},
};

const MODEL_REQUEST_OVERHEAD_BYTES: u64 = 6_000;
const HISTORY_MESSAGES: usize = 200;

#[derive(Clone)]
struct RuntimeAudits {
    decisions: Arc<DecisionAuditLog>,
    bans: Arc<AuditLog>,
    /// Bounds the zero-cost fallback's removals per hour.
    fallback_bans: Arc<crate::newcomer_fallback::FallbackBanLimiter>,
}

pub async fn run_moderator(config: Config) -> Result<()> {
    anyhow::ensure!(
        config.model.provider == ModelProvider::OpenAi,
        "live runtime currently requires the OpenAI provider"
    );
    // Alarms first, so the checks below reach the alarm sink and hook, not
    // only the journal.
    crate::alarm::configure(
        std::time::Duration::from_secs(config.policy.alarm_interval_seconds),
        Some(config.audit.path.with_file_name("alarms.jsonl")),
    );
    crate::alarm::set_hook(config.policy.alarm_hook.clone());
    // The roster is kept from room events, so a riverctl that cannot stream
    // them must stop the service here rather than leave it running on a
    // roster that never changes. It exits non-zero, and systemd's start limit
    // (packaging/systemd) ends the restarts if riverctl stays too old.
    crate::river_stream::ensure_stream_events_supported(&config.river, false).await?;
    // Warn only: bans of invited members work with any riverctl, so a missing
    // provisional capability must never stop the service or a ban.
    if config.service.mode == Mode::Enforce {
        crate::river_action::warn_if_provisional_unsupported(
            &config.river,
            &config.room.owner_verifying_key,
            config.room.public_admission,
            false,
        )
        .await;
    }
    let database = Arc::new(Database::create(&config.service.state_database)?);
    let state = Arc::new(ModerationState::from_database(database.clone())?);
    let members = Arc::new(MemberRegistry::from_database(database.clone())?);
    let budgets = Arc::new(BudgetLedger::from_database(database)?);
    anyhow::ensure!(
        members.is_bootstrapped(&config.room.owner_verifying_key)?,
        "member tenure registry is not bootstrapped"
    );
    let audits = RuntimeAudits {
        decisions: Arc::new(DecisionAuditLog::open(&config.audit.decision_path)?),
        bans: Arc::new(AuditLog::open(&config.audit.path)?),
        fallback_bans: Arc::default(),
    };
    let model = Arc::new(OpenAiModelClient::new(&config.model)?);
    // A sponsor identity or audit problem disables sponsorship with an alarm and
    // never stops moderation. Always built: the inviter alert reads the bot's
    // own ban records whether or not sponsorship is enabled.
    let mut config = config;
    let sponsor = Some(Arc::new(crate::sponsor::init(&mut config).await));
    let config = Arc::new(config);
    if matches!(config.service.mode, Mode::Warn | Mode::Enforce) {
        let action_config = config.clone();
        let action_state = state.clone();
        tokio::spawn(async move { warning_loop(action_config, action_state).await });
    }
    // Deputy standing comes from the ROOM, not from config. Fail startup if it
    // cannot be read: an empty set would silently strip every deputy of their
    // standing, which is a permission change disguised as a transient error.
    // Start with an empty set rather than refusing to boot. `After=` on the
    // gateway unit is start ordering, not readiness, so on a host reboot this
    // call fails until the node's websocket answers -- and `?` here turned
    // that into a restart loop presenting as a silently unmoderated room.
    // The reader's resync on connect fills it in, retrying until a read
    // succeeds; until then nobody holds
    // deputy standing, which is the safe direction (less leniency, never a
    // wrongly-granted exemption).
    let snapshot = match crate::river_action::fetch_roster_snapshot(
        &config.river,
        &config.room.owner_verifying_key,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "could not read deputy standing at startup; continuing with none \
                 until the reader's resync succeeds"
            );
            crate::river_action::RosterSnapshot::default()
        }
    };
    let roster = snapshot.roster();
    warn_unpinned_identities(&config);
    check_configured_identities(&config, &roster);
    tracing::info!(
        deputy_count = roster.deputies.len(),
        member_count = roster.nicknames.len(),
        "deputy standing and nicknames loaded from room state"
    );
    // The first full read bootstraps the nickname registry. Until it has run,
    // same-name impersonation is not judged at all (see `check_impersonation`).
    if !roster.nicknames.is_empty() {
        if let Err(error) =
            record_roster_nicknames(&state, &members, &config.room.owner_verifying_key, &roster)
        {
            tracing::warn!(
                error = %format!("{error:#}"),
                "could not record nicknames from the startup roster"
            );
        }
    }
    let roster = Arc::new(tokio::sync::RwLock::new(roster));
    if matches!(config.service.mode, Mode::Warn | Mode::Enforce) {
        let timestamp_config = config.clone();
        let timestamp_state = state.clone();
        let timestamp_roster = roster.clone();
        tokio::spawn(async move {
            timestamp_enforcement_loop(timestamp_config, timestamp_state, timestamp_roster).await
        });
    }
    // Room changes reach the roster from the reader through this channel, in
    // stream order, with a resync on every (re)connect. Unbounded so the
    // reader never waits on it (see `RosterInput`).
    let (roster_inputs, roster_receiver) = mpsc::unbounded_channel::<RosterInput>();
    let mut roster_task = {
        let roster_task = RosterEvents {
            config: config.clone(),
            roster: roster.clone(),
            state: state.clone(),
            members: members.clone(),
            sponsor: sponsor.clone(),
            settle: ROOM_CHANGE_SETTLE,
            retry_min: RESYNC_RETRY_MIN,
            retry_max: RESYNC_RETRY_MAX,
            confirm_after: RESYNC_CONFIRM_AFTER,
            repair_min_interval: REPAIR_MIN_INTERVAL,
            passes: PassTiming::PRODUCTION,
            counters: Arc::default(),
            // TEMPORARY STOPGAP: see `DEPUTY_REREAD_STOPGAP`.
            deputy_reread: (!crate::river_stream::streams_deputies())
                .then_some(DEPUTY_REREAD_STOPGAP),
        };
        let feedback = roster_inputs.downgrade();
        tokio::spawn(async move { roster_task.run(roster_receiver, feedback, snapshot).await })
    };
    {
        let expiry_config = config.clone();
        let expiry_state = state.clone();
        tokio::spawn(async move {
            local_expiry_loop(expiry_config, expiry_state, LOCAL_EXPIRY_TICK).await
        });
    }
    // A message judged clean asks for a sweep at once, so a newcomer who has
    // met the criteria is sponsored within seconds of their deciding message.
    let sponsor_trigger = crate::sponsor::SweepTrigger::default();
    if let Some(sponsor) = sponsor.clone() {
        let trigger_config = config.clone();
        let trigger_roster = roster.clone();
        let trigger_state = state.clone();
        let trigger_members = members.clone();
        let trigger = sponsor_trigger.clone();
        let task = tokio::spawn(async move {
            sponsor_trigger_loop(
                trigger_config,
                trigger_roster,
                trigger_state,
                trigger_members,
                sponsor,
                trigger,
                SPONSOR_TRIGGER_SETTLE,
                SPONSOR_RECHECK,
            )
            .await
        });
        // The loop never returns. If it ends anyway, say so: sponsorship then
        // happens only on room changes, which is otherwise silent.
        tokio::spawn(async move {
            match task.await {
                Ok(()) => tracing::warn!(
                    "the sponsor trigger loop exited; sponsorship now waits for a room change"
                ),
                Err(error) => tracing::warn!(
                    error = %error,
                    "the sponsor trigger loop panicked; sponsorship now waits for a room change"
                ),
            }
        });
    }
    // Spawned in every mode, unlike the loops above: outside enforce mode it is
    // what clears a deadline left over from an earlier enforce-mode run, which
    // would otherwise withhold that member's model replies indefinitely.
    {
        let impersonation_config = config.clone();
        let impersonation_state = state.clone();
        let impersonation_members = members.clone();
        tokio::spawn(async move {
            impersonation_enforcement_loop(
                impersonation_config,
                impersonation_state,
                impersonation_members,
            )
            .await
        });
    }

    let (sender, mut receiver) = mpsc::channel::<Queued>(config.limits.queue_depth);
    let queue = sender.downgrade();
    let reader_config = config.clone();
    let reader_roster_inputs = roster_inputs.clone();
    tokio::spawn(async move { reader_loop(reader_config, sender, reader_roster_inputs).await });
    // Held only so the channel stays open while the reader reconnects.
    let _roster_inputs = roster_inputs;
    let concurrency = Arc::new(Semaphore::new(config.limits.concurrency));
    let late_bursts = LateBurstDetector::default();

    tracing::info!(
        mode = ?config.service.mode,
        classifier = %config.model.classifier_name,
        verifier = %config.model.verifier_name,
        queue_depth = config.limits.queue_depth,
        concurrency = config.limits.concurrency,
        "moderator started"
    );

    let dispatch = Dispatch {
        config: config.clone(),
        state: state.clone(),
        members: members.clone(),
        roster: roster.clone(),
        budgets: budgets.clone(),
        audits: audits.clone(),
        model: model.clone(),
        concurrency: concurrency.clone(),
        late_bursts: Arc::new(late_bursts),
        queue,
        wait_until: real_clock(),
        barriers: BarrierCoalescer::new(),
        logged_reconnect: Default::default(),
        sponsor_trigger,
    };

    loop {
        let queued = tokio::select! {
            queued = receiver.recv() => match queued {
                Some(queued) => queued,
                None => break,
            },
            // The roster task keeps the roster, the deputy stopgap and every
            // room-change pass. Moderating on with it gone would be on a
            // frozen roster with nothing retracted or re-banned: stop, so
            // systemd restarts the service with a fresh one.
            ended = &mut roster_task => {
                return Err(roster_task_ended(ended));
            }
        };
        let received = match queued {
            Queued::Barrier(ack) => {
                let _ = ack.send(());
                continue;
            }
            Queued::Event(received) => received,
        };
        let ReaderEvent {
            event,
            received_at,
            reconnected_at,
        } = *received;
        match event {
            // The reader sends room changes to the roster task directly.
            RoomEvent::Change(_) => continue,
            RoomEvent::Message(message) => {
                if message.room_owner != config.room.owner_verifying_key {
                    tracing::error!("discarded event for unexpected room");
                    continue;
                }
                alarm_if_pin_contradicted(
                    &config,
                    &message.author_id,
                    message.author_verifying_key.as_deref(),
                );
                if message.author_verifying_key.is_none() {
                    crate::alarm::raise(
                        crate::alarm::AlarmKind::AuthorKeyMissing,
                        "a room message arrived with no author key; standing is granted by key, \
                         so it is granted none (riverctl older than 0.2.14?)",
                    );
                }
                if let (Some(reply_message), Some(_)) = (
                    message.reply_to_message_id.as_deref(),
                    message.reply_to_author_id.as_deref(),
                ) {
                    // Only a reply signed by a pinned moderator key cancels it.
                    let responders: &[String] = if config
                        .room
                        .protected_grant(message.author_verifying_key.as_deref())
                    {
                        &config.room.protected_member_ids
                    } else {
                        &[]
                    };
                    if state.cancel_if_handled_by_moderator(
                        &message.room_owner,
                        reply_message,
                        &message.author_id,
                        responders,
                    )? {
                        tracing::info!(
                            responder_member_id = %message.author_id,
                            reply_target_hash = %short_hash(reply_message),
                            "moderator reply cancelled pending low-severity action"
                        );
                    }
                }
                // NOT `?`. `record_message` rejects any content over
                // `audit.max_message_bytes` (4096), while `river.max_event_bytes`
                // admits events 16x larger -- so a long but entirely ordinary
                // message reaches here, and propagating the error would leave
                // this loop, leave `run_moderator`, and exit the process.
                // One member's message must never be able to stop moderation
                // for the whole room.
                // Noted BEFORE it is stored: a message too large to store, or one
                // that scrolls out of the history before it is judged, must still
                // block its author's sponsorship until it is judged.
                note_for_sponsorship(&config, &state, &message);
                let recorded =
                    state.record_message(message, HISTORY_MESSAGES, config.audit.max_message_bytes);
                let (disposition, message) = match recorded {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(
                            error = %format!("{error:#}"),
                            "message could not be recorded and is going unmoderated; \
                             the service continues"
                        );
                        continue;
                    }
                };
                if disposition == EventDisposition::Duplicate {
                    continue;
                }
                dispatch
                    .dispatch_recorded(disposition, message, received_at, reconnected_at)
                    .await?;
            }
            RoomEvent::Delete {
                room_owner,
                message_id,
                author_id,
                first_observed_at,
                ..
            } => {
                state.record_deletion(&room_owner, &message_id, first_observed_at)?;
                // Before anything is spawned, so no message is judged against
                // an off_topic warning that a prompt deletion has made unseen
                // Measured from the stored observation time.
                if let Err(error) = state.clear_unseen_warning(
                    &room_owner,
                    &author_id,
                    &message_id,
                    WARNING_PROPAGATION_GRACE,
                ) {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        "could not clear the warning a promptly deleted message earned"
                    );
                }
                // A nudge or warning answering the deleted message comes down
                // with it. Spawned, like the notice retraction below, so a slow
                // riverctl call cannot hold up the event loop.
                {
                    let retract_config = config.clone();
                    let retract_state = state.clone();
                    let owner = room_owner.clone();
                    let target = message_id.clone();
                    let author = author_id.clone();
                    tokio::spawn(async move {
                        retract_reply_to_deleted(
                            &retract_config,
                            &retract_state,
                            &owner,
                            &target,
                            &author,
                        )
                        .await;
                    });
                }
                // Retract the notice the INSTANT its target is gone, rather
                // than waiting for the deadline sweep. The sweep only evaluates
                // at `enforce_after`, so a member who complied at second 10 was
                // left staring at a live "delete this or be removed" notice for
                // the remaining ~110 seconds -- and once their message went, it
                // rendered as "Original message unavailable", which reads as an
                // unexplained accusation.
                //
                // Taking the record removes it, so the sweep cannot also act on
                // this offence and ban someone who already complied.
                if let Some(pending) = state.take_timestamp_enforcement(&room_owner, &message_id)? {
                    // The member may have a further flagged link waiting behind
                    // this one (see `follow_up_flagged_links`).
                    if follows_up(pending.reason) && !config.policy.flagged_sites.is_empty() {
                        let follow_config = config.clone();
                        let follow_state = state.clone();
                        let follow_roster = roster.clone();
                        let owner = room_owner.clone();
                        let member = pending.member_id.clone();
                        let target = pending.target_message_id.clone();
                        let warned_at = pending.warned_at;
                        tokio::spawn(async move {
                            follow_up_flagged_links(
                                &follow_config,
                                &follow_state,
                                &follow_roster,
                                &owner,
                                &member,
                                (&target, warned_at),
                            )
                            .await;
                        });
                    }
                    if let Some(warning_id) = pending.warning_message_id.as_deref() {
                        let retract_config = config.clone();
                        let owner = room_owner.clone();
                        let warning = warning_id.to_owned();
                        let member = pending.member_id.clone();
                        tokio::spawn(async move {
                            match delete_own_message(&retract_config.river, &owner, &warning).await
                            {
                                Ok(()) => tracing::info!(
                                    member_id = %member,
                                    "target deleted by its author; notice retracted immediately"
                                ),
                                Err(error) => tracing::error!(
                                    error = %format!("{error:#}"),
                                    "could not retract the notice after compliance"
                                ),
                            }
                        });
                    }
                }
            }
            RoomEvent::Reaction {
                room_owner,
                message_id,
                reactors,
            } => {
                if room_owner != config.room.owner_verifying_key {
                    tracing::error!("discarded reaction for unexpected room");
                    continue;
                }
                // The event carries the message's FULL current reactions map,
                // not a delta, so every reaction on that message is re-checked
                // on each change. That is deliberately self-healing: an
                // offending reaction is caught even if its own event was
                // missed, and the per-member reservation stops re-warning.
                //
                // Validation is pure string inspection. A text model could not
                // judge codepoints better than arithmetic, and reactions are
                // far too frequent to spend a model call on.
                for (emoji, members) in &reactors {
                    if crate::emoji::reaction_problem(emoji).is_none() {
                        continue;
                    }
                    for member_id in members {
                        // Never act on a protected identity, and never on the
                        // moderator itself. A reaction names its author by
                        // label only, so a label listed under more than one
                        // key is not exempt.
                        if config.room.protected_block(member_id, None) {
                            continue;
                        }
                        if let Err(error) = begin_reaction_enforcement(
                            &config,
                            &state,
                            &room_owner,
                            &message_id,
                            emoji,
                            member_id,
                        )
                        .await
                        {
                            tracing::error!(
                                error = %format!("{error:#}"),
                                member_id,
                                "failed to start reaction enforcement"
                            );
                        }
                    }
                }
            }
        }
    }
    anyhow::bail!("River event channel closed")
}

/// If no event arrives for this long, the subscription is presumed dead and
/// the reader forces a reconnect rather than waiting indefinitely.
///
/// the underlying node hit real transport congestion (cwnd/ACK
/// stalls, "peer not found", WebSocket resets -- all node-side, confirmed in
/// its own logs) and the riverctl subscription went silent for ~40 minutes,
/// TWICE, with no error on either end: the subprocess never exited, so the
/// existing `Ok(None)`/`Err` reconnect paths never fired. `next_event` has no
/// timeout of its own, so the reader just waited.
///
/// This does not fix the underlying network congestion -- that's an external
/// condition, not a bug here. It bounds how long a stall can silently persist
/// before the reader takes matters into its own hands.
///
/// It was 3 minutes, on the reasoning that this was "well above ordinary
/// quiet-room gaps observed today". It is not. Measured across seven days of
/// the decision audit (1384 gaps): p50 1.3 min, p90 15.2 min, p95 32.9 min, p99
/// 74.1 min, longest 252 min. Three minutes is roughly the 65th percentile, so
/// it fired 149 times in 12 hours -- most often in the hours when the room was
/// completely dead. The original figure came from watching a busy afternoon and
/// was generalised to every hour of the day.
///
/// 30 minutes sits between p90 and p95, which is the point of the trade: long
/// enough that an ordinary lull does not trigger it, short enough that a real
/// stall is caught in a bounded time. It does not need to be tighter than that,
/// because a reconnect now backfills (see `spawn_reader`), so anything posted
/// during the stall is recovered rather than lost.
const READER_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);

/// How many recent messages a RECONNECT replays. The initial connection
/// replays none.
///
/// Sized against measured traffic -- about 200 messages a day, so roughly 8 an
/// hour -- which makes 50 generous cover for a 30-minute gap and for a stall
/// somewhat longer than that. Replays are deduplicated before any model call,
/// so overshooting costs nothing and undershooting loses messages.
const RECONNECT_BACKFILL_MESSAGES: u32 = 50;

type WaitUntil = Arc<
    dyn Fn(DateTime<Utc>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Sleeps until a wall-clock time. Injected so tests need no real sleeps.
fn real_clock() -> WaitUntil {
    Arc::new(|until| {
        Box::pin(async move {
            let wait = until.signed_duration_since(Utc::now());
            if let Ok(wait) = wait.to_std() {
                tokio::time::sleep(wait).await;
            }
        })
    })
}

/// What the reader puts on the queue. A barrier is acknowledged by the main
/// loop when every event queued before it has been observed.
enum Queued {
    Event(Box<ReaderEvent>),
    Barrier(tokio::sync::oneshot::Sender<()>),
}

/// Everything the main loop needs to decide, hold and start classification of
/// one recorded New or edited message. The loop and the tests both go through
/// `dispatch_recorded`, so the order of the reconnect check, the late-burst
/// observation, the hold and the permit is one piece of code.
struct Dispatch {
    config: Arc<Config>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
    budgets: Arc<BudgetLedger>,
    audits: RuntimeAudits,
    model: Arc<OpenAiModelClient>,
    concurrency: Arc<Semaphore>,
    late_bursts: Arc<LateBurstDetector>,
    /// Weak, so held messages do not keep the queue open after the reader ends.
    queue: mpsc::WeakSender<Queued>,
    wait_until: WaitUntil,
    barriers: Arc<BarrierCoalescer>,
    /// The reconnect whose backlog trigger was last logged, so the trigger is
    /// logged once per connection and not once per replayed message.
    logged_reconnect: std::sync::Mutex<Option<DateTime<Utc>>>,
    /// Asks for a sponsor sweep when a message is judged clean.
    sponsor_trigger: crate::sponsor::SweepTrigger,
}

/// Shares queue barriers between held messages. One barrier orders every
/// message waiting when it is requested, so a flood of held messages (one
/// key's backdated messages never set the flag, so each is held) costs a
/// bounded number of queue slots rather than one each, and cannot push real
/// events out of the bounded queue.
struct BarrierCoalescer {
    state: std::sync::Mutex<CoalescerState>,
    done: tokio::sync::watch::Sender<u64>,
}

struct CoalescerState {
    /// Number of the barrier the runner will send next.
    next: u64,
    /// Someone is waiting for the barrier numbered `next`.
    wanted: bool,
    running: bool,
}

impl BarrierCoalescer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(CoalescerState {
                next: 1,
                wanted: false,
                running: false,
            }),
            done: tokio::sync::watch::channel(0).0,
        })
    }

    /// Returns once every event queued before this call has been observed by
    /// the main loop.
    async fn wait(self: &Arc<Self>, queue: &mpsc::WeakSender<Queued>) {
        let mut done = self.done.subscribe();
        let generation = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.wanted = true;
            if !state.running {
                state.running = true;
                let runner = self.clone();
                let queue = queue.clone();
                tokio::spawn(async move { runner.run(queue).await });
            }
            state.next
        };
        let _ = done.wait_for(|d| *d >= generation).await;
    }

    async fn run(self: Arc<Self>, queue: mpsc::WeakSender<Queued>) {
        loop {
            let generation = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !state.wanted {
                    state.running = false;
                    return;
                }
                state.wanted = false;
                state.next += 1;
                state.next - 1
            };
            if let Some(queue) = queue.upgrade() {
                let (ack, acked) = tokio::sync::oneshot::channel();
                if queue.send(Queued::Barrier(ack)).await.is_ok() {
                    let _ = acked.await;
                }
            }
            self.done.send_replace(generation);
        }
    }
}

impl Dispatch {
    /// Decide the message's flag, and start its classification. The reconnect
    /// decision is per message at receipt. A late message that nothing has
    /// flagged yet is HELD until the main loop has observed every event the
    /// reader received up to the end of the detector's window, because a
    /// later one can still complete a burst that includes it. The hold waits
    /// for the window's end on the reader's clock and then for a barrier
    /// through the queue, so a loop blocked on a permit cannot let it settle
    /// early. Held messages wait OUTSIDE the semaphore so a member's
    /// backdated messages cannot occupy the classification slots.
    async fn dispatch_recorded(
        &self,
        disposition: EventDisposition,
        message: VerifiedMessage,
        received_at: DateTime<Utc>,
        reconnected_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let reconnect_flagged = counts_may_be_inflated_by_reconnect(
            disposition,
            message.author_claimed_at,
            received_at,
            reconnected_at,
        );
        if reconnect_flagged {
            let mut logged = self
                .logged_reconnect
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *logged != reconnected_at {
                *logged = reconnected_at;
                tracing::info!(
                    trigger = "reconnect_backlog",
                    reconnected_at = ?reconnected_at,
                    "counts marked possibly inflated for this connection's backlog"
                );
            }
        }
        let late = self.late_bursts.observe(
            disposition,
            message.author_claimed_at,
            received_at,
            message.author_verifying_key.as_deref(),
        );
        let hold_until = match &late {
            Some(flag) if !reconnect_flagged && !flag.is_set() => {
                Some(received_at + self.late_bursts.window())
            }
            _ => None,
        };
        let permit = if hold_until.is_some() {
            None
        } else {
            Some(self.concurrency.clone().acquire_owned().await?)
        };
        let (config, state, members, roster, budgets, audits, model) = (
            self.config.clone(),
            self.state.clone(),
            self.members.clone(),
            self.roster.clone(),
            self.budgets.clone(),
            self.audits.clone(),
            self.model.clone(),
        );
        let semaphore = self.concurrency.clone();
        let queue = self.queue.clone();
        let wait_until = self.wait_until.clone();
        let sponsor_trigger = self.sponsor_trigger.clone();
        let barriers = self.barriers.clone();
        tokio::spawn(async move {
            if let Some(deadline) = hold_until {
                (wait_until)(deadline).await;
                barriers.wait(&queue).await;
            }
            let counts_may_be_inflated =
                reconnect_flagged || late.as_ref().is_some_and(BacklogFlag::is_set);
            let _permit = match permit {
                Some(permit) => permit,
                None => match semaphore.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        tracing::error!("classification slots closed; a held message was dropped");
                        return;
                    }
                },
            };
            if let Err(error) = process_message(
                config,
                state,
                members,
                roster,
                budgets,
                audits,
                model,
                counts_may_be_inflated,
                message,
                sponsor_trigger,
            )
            .await
            {
                tracing::error!(error = %format!("{error:#}"), "message processing failed");
            }
        });
        Ok(())
    }
}

/// The reconnect time to stamp on the next connection's events. Only a reader
/// failure counts. The idle refresh happens at a time anyone can predict (30
/// minutes after the room goes quiet), so treating its replay as backlog would
/// let one member time backdated messages into it and gain the discount alone.
/// A stall that ends in an idle refresh is still caught by the late-burst
/// trigger when several authors are affected. The first connection has no
/// reconnect, so the loop starts with `None`.
fn next_reconnected_at(ended_in_failure: bool, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    ended_in_failure.then_some(now)
}

/// One event from the reader, stamped when the reader received it.
struct ReaderEvent {
    event: RoomEvent,
    received_at: DateTime<Utc>,
    /// When the connection that delivered it was made, if it was a reconnect.
    reconnected_at: Option<DateTime<Utc>>,
}

/// The roster task ended while the service runs: alarm, and give the error
/// `run_moderator` exits with.
fn roster_task_ended(ended: std::result::Result<(), tokio::task::JoinError>) -> anyhow::Error {
    let reason = match ended {
        Ok(()) => "it returned".to_owned(),
        Err(error) => format!("{error}"),
    };
    let message = format!(
        "the roster task stopped ({reason}); the service is exiting so it restarts with a fresh \
         roster"
    );
    tracing::error!("{message}");
    crate::alarm::record(crate::alarm::AlarmKind::RosterTaskStopped, &message);
    anyhow::anyhow!(message)
}

/// How one reader connection ended (`pump_connection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionEnd {
    /// riverctl exited or failed: reconnect, replaying the backlog.
    Failed,
    /// No events for `READER_IDLE_TIMEOUT`: refresh the subscription.
    Idle,
    /// The main loop or the roster task is gone: stop reading.
    Closed,
}

/// Deliver one connection's events until it ends.
///
/// Room changes go straight to the roster task, never through the moderation
/// queue: they are never dropped (the roster is kept from them, and one lost
/// would leave it wrong until the next reconnect), and the reader never waits
/// behind a slow classification for them. The connection starts with a
/// `Resync`, since the stream reports changes from its start only, and a room
/// change that cannot be parsed asks for another. Messages go to the
/// moderation queue as before, dropped with an alarm when it is full.
#[allow(clippy::too_many_arguments)]
async fn pump_connection<R: tokio::io::AsyncBufRead + Unpin>(
    stream: &mut R,
    max_event_bytes: usize,
    idle_timeout: std::time::Duration,
    room_owner: &str,
    sender: &mpsc::Sender<Queued>,
    roster_inputs: &mpsc::UnboundedSender<RosterInput>,
    reconnected_at: Option<DateTime<Utc>>,
) -> ConnectionEnd {
    if roster_inputs.send(RosterInput::Resync).is_err() {
        return ConnectionEnd::Closed;
    }
    loop {
        match tokio::time::timeout(
            idle_timeout,
            crate::river_stream::read_event(stream, max_event_bytes),
        )
        .await
        {
            Ok(Ok(Some(RoomEvent::Change(change)))) => {
                if change.room() != room_owner {
                    tracing::error!("discarded room change for unexpected room");
                    continue;
                }
                if roster_inputs.send(RosterInput::Change(change)).is_err() {
                    return ConnectionEnd::Closed;
                }
            }
            Ok(Ok(Some(event))) => {
                match sender.try_send(Queued::Event(Box::new(ReaderEvent {
                    event,
                    received_at: Utc::now(),
                    reconnected_at,
                }))) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::error!("moderation queue full; event dropped");
                        crate::alarm::raise(
                            crate::alarm::AlarmKind::DroppedEvent,
                            "the moderation queue is full; an event was dropped unmoderated",
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return ConnectionEnd::Closed,
                }
            }
            Ok(Ok(None)) => {
                tracing::warn!("River reader exited; reconnecting");
                return ConnectionEnd::Failed;
            }
            Ok(Err(error)) if !crate::river_stream::is_reader_failure(&error) => {
                // One bad event, caused by room content: skip it. Ending the
                // reader would let a member force a reconnect.
                tracing::error!(
                    error = %format!("{error:#}"),
                    "an unusable event was skipped and goes unmoderated"
                );
                // `record`, not the rate-limited `raise`: every skipped event
                // must be in the audit record, with the message it was where
                // that could be read.
                crate::alarm::record(
                    crate::alarm::AlarmKind::DroppedEvent,
                    &format!("{error:#}; it went unmoderated"),
                );
                // A room change that could not be read: the roster is
                // reloaded rather than left missing it.
                if crate::river_stream::skipped_room_change(&error)
                    && roster_inputs.send(RosterInput::Resync).is_err()
                {
                    return ConnectionEnd::Closed;
                }
            }
            Ok(Err(error)) => {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "River reader failed; reconnecting"
                );
                return ConnectionEnd::Failed;
            }
            Err(_elapsed) => {
                // INFO, not ERROR. On this room a long quiet spell is ordinary
                // -- the longest measured gap between messages is over four
                // hours -- so this line usually means nothing is happening
                // rather than that something is wrong. Claiming otherwise a
                // few times an hour is how the signal that WOULD matter gets
                // ignored.
                tracing::info!(
                    idle_seconds = idle_timeout.as_secs(),
                    backfill = RECONNECT_BACKFILL_MESSAGES,
                    "no events for the idle window; refreshing the subscription"
                );
                return ConnectionEnd::Idle;
            }
        }
    }
}

async fn reader_loop(
    config: Arc<Config>,
    sender: mpsc::Sender<Queued>,
    roster_inputs: mpsc::UnboundedSender<RosterInput>,
) {
    // The first connection judges what happens from now on. Every reconnect
    // after it has a hole behind it, so it asks for the recent messages back.
    let mut backfill = 0;
    // When this connection was made, if it is a reconnect. Stamped on every
    // event the connection delivers.
    let mut reconnected_at = None;
    // Whether the last connection ended in a failure rather than the idle
    // refresh. Only a failure makes the next connection's replay backlog: the
    // idle refresh happens at a time anyone can predict, so a replay after it
    // would hand a single member the discount for backdated messages.
    let mut after_failure;
    loop {
        // riverctl can be replaced while the service runs. One that no longer
        // takes `--events` would exit on every connect and leave the roster
        // unmaintained, so stop (with the `RoomEventsUnsupported` alarm): the
        // reader returning closes the moderation queue, `run_moderator` exits
        // non-zero, and the restart then fails at the startup check with the
        // reason.
        if let Err(error) =
            crate::river_stream::ensure_stream_events_supported(&config.river, true).await
        {
            tracing::error!(error = %format!("{error:#}"), "River reader stopped");
            return;
        }
        match spawn_reader(
            &config.river,
            &config.room.owner_verifying_key,
            std::mem::replace(&mut backfill, RECONNECT_BACKFILL_MESSAGES),
        ) {
            Ok(mut reader) => {
                tracing::info!(riverctl_pid = reader.process_id(), "River reader connected");
                match pump_connection(
                    reader.stream(),
                    config.river.max_event_bytes,
                    READER_IDLE_TIMEOUT,
                    &config.room.owner_verifying_key,
                    &sender,
                    &roster_inputs,
                    reconnected_at,
                )
                .await
                {
                    ConnectionEnd::Closed => return,
                    ConnectionEnd::Failed => after_failure = true,
                    ConnectionEnd::Idle => after_failure = false,
                }
            }
            Err(error) => {
                after_failure = true;
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not start River reader"
                );
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        // Whatever comes next is a reconnect, and its replay is the backlog.
        reconnected_at = next_reconnected_at(after_failure, Utc::now());
    }
}

/// How long a triggered sponsor sweep waits before it runs, so the judgments
/// of a burst of messages are all recorded and fold into one sweep.
const SPONSOR_TRIGGER_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// How often the sponsor trigger loop re-checks the room's provisional
/// members against the bot's own records (`sponsor_trigger_loop`).
const SPONSOR_RECHECK: std::time::Duration = std::time::Duration::from_secs(300);

/// How long a key a triggered sweep looked at and did not sponsor waits before
/// a re-check may sweep for it again (unless a sweep this loop did not start
/// clears it first).
const NOT_SPONSORED_HOLD: chrono::Duration = chrono::Duration::hours(1);

/// Answer the requests clean judgments make (see `sponsorable_key`). First a
/// check of the members named against LOCAL state only
/// (`crate::sponsor::worth_a_sweep`: no riverctl call, no model call), so a
/// request for someone who does not yet qualify costs nothing. Only if one may
/// qualify does it run a sweep, which is `Sponsor::sweep`, with every check it
/// makes (a fresh roster read, the ban lists, the abuse record,
/// `max_per_hour`, the member cap, the enforce-mode gates, the audit);
/// `Sponsor::sweep` holds a lock, so this sweep and one the roster task starts
/// never run at once. Requests made while one is settling or running are
/// folded into a single further sweep.
///
/// Every `recheck` it also re-checks, the same local way, every provisional
/// member of the roster kept from room events. This is the part of the old
/// periodic sweep that is about TIME, not the room: a member can come to
/// qualify with nothing happening in the room (`min_present_minutes`
/// passing, a failed attempt's hour or `max_per_hour` freeing, a warning
/// expiring), and a sponsorship that did not apply is due for
/// `Sponsor::reconcile` an hour after it was made. The re-check reads the
/// roster in memory and the bot's records; the room is read only by a sweep
/// that a member qualifying (or a due reconcile) starts. In shadow mode it
/// sweeps for a qualifying key not yet audited, so each is audited once.
///
/// It does not run the passes the roster task runs before its sweeps. The
/// re-ban pass only re-bans keys already in the bot's durable banned-key
/// record, which the sweep reads as the abuse record, so such a key is refused
/// either way. That pass also CLEARS the record of a key that is overridden by
/// hand or has come back as a full member; skipping it can only leave a record
/// the next pass would have cleared, which makes this path stricter, never
/// looser. The retraction pass (`retract_for_recorded_bans`) does not touch
/// anything sponsorship reads.
#[allow(clippy::too_many_arguments)]
async fn sponsor_trigger_loop(
    config: Arc<Config>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    sponsor: Arc<crate::sponsor::Sponsor>,
    trigger: crate::sponsor::SweepTrigger,
    settle: std::time::Duration,
    recheck: std::time::Duration,
) {
    // Never a model call: this loop holds no model client, and nothing it
    // calls takes one. It reads only judgments already recorded.
    //
    // Keys a sweep this loop started looked at and did not sponsor, with when.
    // A refusal the sweep makes after reading the room (the member cap, a
    // missing invite tree, an ambiguous label, a riverctl error) writes nothing
    // the local check reads, so without this a qualified member posting again
    // would get sweep after sweep. Such a key waits for a sweep this loop did
    // not start (one the roster task runs on a room change), which clears the
    // set, or for `NOT_SPONSORED_HOLD` to pass.
    let room_owner = &config.room.owner_verifying_key;
    let mut not_sponsored: std::collections::HashMap<String, DateTime<Utc>> = Default::default();
    let mut sweeps_seen = sponsor.sweeps_completed();
    let mut next_recheck = tokio::time::Instant::now() + recheck;
    // A due reconcile asks for at most one sweep an hour: the sweep resolves
    // it, and if it cannot (the room unreadable), it must not ask again at
    // every re-check.
    let mut last_reconcile: Option<DateTime<Utc>> = None;
    loop {
        let rechecking = tokio::select! {
            () = trigger.wait() => false,
            () = tokio::time::sleep_until(next_recheck) => true,
        };
        let now = Utc::now();
        if sponsor.sweeps_completed() > sweeps_seen {
            not_sponsored.clear();
        }
        not_sponsored.retain(|_, at| now - *at < NOT_SPONSORED_HOLD);
        let (mut candidates, run) = if rechecking {
            next_recheck = tokio::time::Instant::now() + recheck;
            let listed = roster.read().await.clone();
            let mut candidates: Vec<(String, String)> = listed
                .provisional_ids
                .iter()
                .filter(|id| !listed.ambiguous_labels.contains(*id))
                .filter_map(|id| Some((id.clone(), listed.verifying_keys.get(id)?.clone())))
                .collect();
            candidates.retain(|(_, key)| !not_sponsored.contains_key(key));
            let reconcile = last_reconcile.is_none_or(|at| now - at >= NOT_SPONSORED_HOLD)
                && crate::sponsor::Sponsor::reconcile_due(&config, &state, &listed, now);
            if reconcile {
                last_reconcile = Some(now);
            }
            let run = reconcile
                || if crate::sponsor::Sponsor::enforcing(&config) {
                    crate::sponsor::worth_a_sweep(&config, &state, &candidates, now)
                } else {
                    // Shadow mode: only for a key not yet audited, so each
                    // would-sponsor record is written once.
                    let unaudited: Vec<(String, String)> = candidates
                        .iter()
                        .filter(|(_, key)| !sponsor.shadow_audited(key))
                        .cloned()
                        .collect();
                    crate::sponsor::qualifies_locally(&config, &state, &unaudited, now)
                };
            (candidates, run)
        } else {
            tokio::time::sleep(settle).await;
            // Requests made during the settle are answered by this check.
            let mut candidates = trigger.take();
            candidates.retain(|(_, key)| !not_sponsored.contains_key(key));
            let run = crate::sponsor::worth_a_sweep(&config, &state, &candidates, Utc::now());
            (candidates, run)
        };
        if run {
            let hint = roster.read().await.clone();
            sponsor.sweep(&config, &state, &members, &hint).await;
            let at = Utc::now();
            for (_, key) in candidates.drain(..) {
                // An unreadable record counts as not sponsored: skip the key.
                if !matches!(state.sponsored_key(room_owner, &key), Ok(Some(_))) {
                    not_sponsored.insert(key, at);
                }
            }
        }
        sweeps_seen = sponsor.sweeps_completed();
        if !rechecking {
            trigger.mark_handled();
        }
    }
}

/// The author's key, when a clean judgment of this message should ask for a
/// sponsor check: sponsorship is enabled and the author, by key, is not a full
/// member of the roster kept from room events. A roster that does not list the
/// author at all (a newcomer whose join is still settling) does ask; the sweep
/// reads a fresh roster and decides. This only saves checks for members who cannot be
/// candidates.
fn sponsorable_key(
    config: &Config,
    roster: &RoomRoster,
    message: &VerifiedMessage,
) -> Option<String> {
    if !config.sponsor.enabled {
        return None;
    }
    // Evidence is counted by key: a message without one never counts clean.
    let key = message.author_verifying_key.as_deref()?;
    let listed_full =
        roster.label_of_key.contains_key(key) && !roster.provisional_keys.contains(key);
    (!listed_full).then(|| key.to_owned())
}

/// How long a batch of room changes settles before it is acted on, so the
/// events of one room update (a ban arrives as `ban_added` then
/// `member_removed`) are handled together, and a reconnect's resync usually
/// runs after the new stream has read its starting state.
const ROOM_CHANGE_SETTLE: std::time::Duration = std::time::Duration::from_secs(3);

/// The first retry of a failed resync, doubling to `RESYNC_RETRY_MAX`.
const RESYNC_RETRY_MIN: std::time::Duration = std::time::Duration::from_secs(30);
const RESYNC_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(600);

/// How long after a successful resync the roster is read once more.
///
/// The stream reports changes from the state it reads when it starts, and the
/// resync reads the member list separately, a settle after the connect. Nothing
/// says which read is later: on a slow node the stream's can be, and a change
/// between the two is then in neither. A second read once the stream has long
/// been running catches that. It runs once per connect, never on a cycle, and
/// is MERGED (`RosterSnapshot::merged_with`): it cannot undo a change an event
/// reported, so a read served from an older copy of the room does no harm.
const RESYNC_CONFIRM_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// The least time between two repair reads (a room change naming a member the
/// roster does not hold asks for one), so a stream of such changes costs one
/// read a minute, not one each.
const REPAIR_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// The least time between two sponsor sweeps the roster task starts. In a full
/// public room every proof-of-work join prunes someone, so `member_removed`
/// can arrive every few seconds; a sweep reads the room, so it must not follow
/// each one. Requests in between fold into one sweep at the end of the wait.
const SWEEP_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// A re-ban or retraction pass that left work undone (a ban limit, a claim
/// still settling, a send or ban-list read that failed, more keys than one pass
/// takes) runs again after this, doubling to `PASS_RETRY_MAX`. The maximum is
/// the old roster poll's interval, so no failure waits longer than it did.
const PASS_RETRY_MIN: std::time::Duration = std::time::Duration::from_secs(30);
const PASS_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(600);

/// A retraction pass a ban asked for runs once more this long after it
/// finishes, for a reply that was still being classified or sent when the ban
/// landed. This bounds that case inside the old poll's ten minutes.
const RETRACT_FOLLOW_UP: std::time::Duration = std::time::Duration::from_secs(300);

/// What the roster task is given, in stream order.
///
/// The channel is unbounded so no sender waits on it. The reader sends room
/// changes and resyncs straight to it; the task's own reads send their results
/// back on it (`Read`).
#[derive(Debug)]
enum RosterInput {
    /// Reload the roster with `member list`, replacing it: the reader
    /// (re)connected, or a room change could not be read.
    Resync,
    Change(crate::river_stream::RoomChange),
    /// A read the task started and ran outside its loop, to be merged in
    /// (`RosterSnapshot::merged_with`). `epoch` is the resync count when it
    /// started: a resync since makes it older than the roster, and it is
    /// dropped.
    Read {
        kind: ReadKind,
        epoch: u64,
        result: std::result::Result<crate::river_action::RosterSnapshot, String>,
    },
}

/// Why the roster task read the room outside a resync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadKind {
    /// Once, `RESYNC_CONFIRM_AFTER` after a resync.
    Confirm,
    /// A room change named a member the roster does not hold.
    Repair,
    /// The deputy re-read stopgap (`DEPUTY_REREAD_STOPGAP`). Also detects
    /// drift: a read that differs beyond deputy grants is acted on in full.
    Deputies,
}

/// What one settled batch of room changes asks for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct RosterWork {
    /// The roster was reloaded from a full `member list` read.
    resynced: bool,
    /// The roster changed and is published to the shared copy.
    publish: bool,
    /// Keys whose nickname was reported, for the name registry.
    nicknames: Vec<NicknameReport>,
    /// Keys the room reported as removed, for the name registry.
    departed: Vec<String>,
    /// Keys the room reported as added, which are not departed after all.
    returned: Vec<String>,
    /// Read the ban list and retract replies to banned members.
    retract: bool,
    /// Re-ban recorded keys that are listed again, and clear records of keys
    /// back as full members.
    reban: bool,
    /// Run a sponsor sweep (which also runs the inviter alert).
    sweep: bool,
    /// The room's admission setting changed: re-check riverctl's provisional
    /// support.
    admission_changed: bool,
}

/// A nickname a room event reported for a key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NicknameReport {
    member_id: String,
    key: String,
    previous: Option<String>,
}

impl RosterWork {
    /// Everything: after a full read nothing is known about what changed
    /// while the stream was not running.
    fn after_resync() -> Self {
        Self {
            resynced: true,
            publish: true,
            retract: true,
            reban: true,
            sweep: true,
            admission_changed: true,
            ..Self::default()
        }
    }

    /// Fold in one room change and what applying it did to the roster.
    ///
    /// - a ban added, or a member removed by a ban: retract replies to them;
    /// - a member added (invited, admitted or sponsored), or a ban removed
    ///   (usually one that fell off the capped list): the re-ban pass, which
    ///   re-bans a recorded key that is listed again and clears the record of
    ///   one back as a full member;
    /// - a member removed, a ban added, or `max_members` changed: a sponsor
    ///   sweep, since the member cap or the inviter alert may now say
    ///   otherwise;
    /// - a join, a nickname change or a removal: the name registry.
    /// - a member held back for want of a nickname record is listed at last:
    ///   the re-ban pass again, since it could not see them at their join.
    fn note(
        &mut self,
        change: &crate::river_stream::RoomChange,
        applied: crate::river_action::RosterApplied,
    ) {
        use crate::river_stream::{RemovalReason, RoomChange};
        self.publish |= applied.changed;
        self.reban |= applied.listed;
        match change {
            RoomChange::MemberAdded {
                member,
                member_verifying_key,
                nickname,
                ..
            } => {
                self.reban = true;
                self.returned.push(member_verifying_key.clone());
                if nickname.is_some() {
                    self.nicknames.push(NicknameReport {
                        member_id: member.clone(),
                        key: member_verifying_key.clone(),
                        previous: None,
                    });
                }
            }
            RoomChange::MemberRemoved {
                reason,
                member_verifying_key,
                ..
            } => {
                self.departed.push(member_verifying_key.clone());
                if *reason == RemovalReason::Banned {
                    self.retract = true;
                }
                self.sweep = true;
            }
            RoomChange::BanAdded(_) => {
                self.retract = true;
                self.sweep = true;
            }
            RoomChange::BanRemoved(_) => self.reban = true,
            RoomChange::NicknameChanged {
                member,
                member_verifying_key: Some(key),
                previous_nickname,
                ..
            } => self.nicknames.push(NicknameReport {
                member_id: member.clone(),
                key: key.clone(),
                previous: previous_nickname.clone(),
            }),
            RoomChange::NicknameChanged { .. } => {}
            RoomChange::ConfigChanged { changed, .. } => {
                if changed.iter().any(|field| field == "max_members") {
                    self.sweep = true;
                }
                if changed.iter().any(|field| field == "public_admission") {
                    self.admission_changed = true;
                }
            }
        }
    }
}

/// How a batch went, for the task's timers.
#[derive(Debug, Default)]
struct BatchOutcome {
    work: RosterWork,
    /// Whether the batch's last resync succeeded, if it held one.
    read: Option<bool>,
    /// A resync succeeded: confirm it later.
    confirm: bool,
    /// A change named a member the roster never held: it missed something,
    /// so read the room again soon.
    read_wanted: bool,
    /// A merged read failed: try it again later.
    merge_failed: bool,
}

/// The passes waiting to run, handed from the roster task to `run_passes`.
#[derive(Default)]
struct PendingPasses {
    retract: bool,
    reban: bool,
    sweep: bool,
    /// The newest roster, which every pass reads.
    roster: Option<RoomRoster>,
}

/// How many passes `run_passes` has finished running (whatever they found),
/// for the log and for tests to wait on.
#[derive(Debug, Default)]
struct PassCounters {
    retract: std::sync::atomic::AtomicUsize,
    reban: std::sync::atomic::AtomicUsize,
    sweep: std::sync::atomic::AtomicUsize,
}

/// How `run_passes` spaces its passes.
#[derive(Clone, Copy, Debug)]
struct PassTiming {
    /// The least time between two sponsor sweeps.
    sweep_min_interval: std::time::Duration,
    /// Retry of a pass that left work undone, doubling to `retry_max`.
    retry_min: std::time::Duration,
    retry_max: std::time::Duration,
    /// The second retraction pass after one a ban asked for.
    retract_follow_up: std::time::Duration,
}

impl PassTiming {
    const PRODUCTION: Self = Self {
        sweep_min_interval: SWEEP_MIN_INTERVAL,
        retry_min: PASS_RETRY_MIN,
        retry_max: PASS_RETRY_MAX,
        retract_follow_up: RETRACT_FOLLOW_UP,
    };
}

/// Keeps the shared roster from room events and runs the passes that depend
/// on it, replacing the ten-minute `member list` poll. It is the only writer
/// of the shared roster.
///
/// The roster is read in full, replacing it, when the reader (re)connects
/// (`Resync`), because the stream reports changes from its start and nothing
/// about the room before it. Every change after that is applied to the rows of
/// that read (`RosterSnapshot::apply`), and each settled batch asks only for
/// the passes its changes call for (`RosterWork::note`), which one runner
/// merges, runs and retries (`run_passes`). Other reads are merged in, never
/// replacing what events reported: one `RESYNC_CONFIRM_AFTER` after each
/// resync, one when a change names a member the roster does not hold, and the
/// deputy re-read stopgap. Those reads run outside the loop and come back as
/// `RosterInput::Read`.
struct RosterEvents {
    config: Arc<Config>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    sponsor: Option<Arc<crate::sponsor::Sponsor>>,
    settle: std::time::Duration,
    /// First retry of a failed resync, doubling up to `retry_max`.
    retry_min: std::time::Duration,
    retry_max: std::time::Duration,
    confirm_after: std::time::Duration,
    repair_min_interval: std::time::Duration,
    passes: PassTiming,
    counters: Arc<PassCounters>,
    /// The deputy re-read stopgap's interval, or `None` when the stream
    /// reports deputy grants (see `DEPUTY_REREAD_STOPGAP`).
    deputy_reread: Option<std::time::Duration>,
}

/// A timer the roster task is waiting on.
enum RosterTimer {
    Retry,
    Read(ReadKind),
}

/// TEMPORARY STOPGAP, remove once riverctl emits a `deputies` event kind
/// (freenet/river#1182) and it is added to `river_stream::STREAM_EVENT_KINDS`,
/// which stops this timer.
///
/// No room event reports a deputy grant made or revoked, so without this a
/// revoked deputy would keep the deputy exemptions until the reader next
/// reconnects, which in a busy room can be days. The old roster poll re-read
/// grants every ten minutes; this re-reads them at the same interval, so
/// nothing is worse than before. The read is merged (`merged_with`): it takes
/// deputy grants for every member, and for members no event has touched since
/// the last resync, the rest of the row too. A deputy change publishes the
/// roster and runs a sponsor sweep (the inviter alert reads deputy standing);
/// a difference beyond deputy grants means the roster drifted from the room,
/// and is acted on in full.
const DEPUTY_REREAD_STOPGAP: std::time::Duration = std::time::Duration::from_secs(600);

impl RosterEvents {
    async fn run(
        self,
        mut inputs: mpsc::UnboundedReceiver<RosterInput>,
        feedback: mpsc::WeakUnboundedSender<RosterInput>,
        mut snapshot: crate::river_action::RosterSnapshot,
    ) {
        let pending = Arc::new(std::sync::Mutex::new(PendingPasses::default()));
        // Capacity one: a wake-up already queued covers any number more.
        let spawn_runner = || {
            let (wake, woken) = mpsc::channel::<()>(1);
            let runner = tokio::spawn(run_passes(
                self.config.clone(),
                self.state.clone(),
                self.members.clone(),
                self.sponsor.clone(),
                pending.clone(),
                woken,
                self.passes,
                self.counters.clone(),
            ));
            (wake, runner)
        };
        let (mut wake, mut runner) = spawn_runner();
        // A failed resync is retried, with backoff, until one succeeds.
        // Changes keep being applied to the last good roster meanwhile.
        let mut retry: Option<(tokio::time::Instant, std::time::Duration)> = None;
        let mut confirm_at: Option<tokio::time::Instant> = None;
        let mut repair_at: Option<tokio::time::Instant> = None;
        let mut last_repair: Option<tokio::time::Instant> = None;
        let mut deputies_at = self
            .deputy_reread
            .map(|every| tokio::time::Instant::now() + every);
        // Bumped by every resync; a merged read started before one is stale.
        let mut epoch: u64 = 0;
        // Merged reads running now, so a timer never starts a second.
        let mut in_flight: Vec<ReadKind> = Vec::new();
        loop {
            let timer = [
                retry.map(|(at, _)| (at, RosterTimer::Retry)),
                confirm_at.map(|at| (at, RosterTimer::Read(ReadKind::Confirm))),
                repair_at.map(|at| (at, RosterTimer::Read(ReadKind::Repair))),
                deputies_at.map(|at| (at, RosterTimer::Read(ReadKind::Deputies))),
            ]
            .into_iter()
            .flatten()
            .min_by_key(|(at, _)| *at);
            let first = match timer {
                Some((at, kind)) => tokio::select! {
                    input = inputs.recv() => input.map(Ok),
                    () = tokio::time::sleep_until(at) => Some(Err(kind)),
                },
                None => inputs.recv().await.map(Ok),
            };
            let Some(first) = first else { break };
            let mut batch = Vec::new();
            match first {
                Ok(input) => batch.push(input),
                Err(RosterTimer::Retry) => batch.push(RosterInput::Resync),
                Err(RosterTimer::Read(kind)) => {
                    match kind {
                        ReadKind::Confirm => confirm_at = None,
                        ReadKind::Repair => {
                            repair_at = None;
                            last_repair = Some(tokio::time::Instant::now());
                        }
                        ReadKind::Deputies => {
                            deputies_at = self
                                .deputy_reread
                                .map(|every| tokio::time::Instant::now() + every)
                        }
                    }
                    if !in_flight.contains(&kind) {
                        if let Some(feedback) = feedback.upgrade() {
                            in_flight.push(kind);
                            self.start_read(kind, epoch, feedback);
                        }
                    }
                    continue;
                }
            }
            let deadline = tokio::time::Instant::now() + self.settle;
            let mut closed = false;
            loop {
                match tokio::time::timeout_at(deadline, inputs.recv()).await {
                    Ok(Some(input)) => batch.push(input),
                    Ok(None) => {
                        closed = true;
                        break;
                    }
                    Err(_settled) => break,
                }
            }
            for input in &batch {
                if let RosterInput::Read { kind, .. } = input {
                    in_flight.retain(|running| running != kind);
                }
            }
            let outcome = self.apply_batch(&mut snapshot, &mut epoch, batch).await;
            if outcome.read == Some(true) && retry.is_some() {
                tracing::info!("roster read recovered");
            }
            // A batch with no resync in it leaves a pending retry pending.
            retry = match (outcome.read, retry) {
                (None, retry) => retry,
                (Some(true), _) => None,
                (Some(false), None) => {
                    Some((tokio::time::Instant::now() + self.retry_min, self.retry_min))
                }
                (Some(false), Some((_, wait))) => {
                    let wait = (wait * 2).min(self.retry_max);
                    Some((tokio::time::Instant::now() + wait, wait))
                }
            };
            if outcome.confirm {
                confirm_at = Some(tokio::time::Instant::now() + self.confirm_after);
            }
            // A repair read at most once per `repair_min_interval`; a failed
            // merged read is retried the same way.
            if (outcome.read_wanted || outcome.merge_failed) && repair_at.is_none() {
                let earliest = last_repair
                    .map(|at| at + self.repair_min_interval)
                    .unwrap_or_else(tokio::time::Instant::now);
                repair_at = Some(earliest.max(tokio::time::Instant::now()));
            }
            // One long-lived task runs every pass, so if it stopped (a panic
            // in a pass), nothing would run again: say so, start another, and
            // give it every pass, since what the dead one held is lost.
            if runner.is_finished() {
                let reason = match (&mut runner).await {
                    Err(error) => format!("{error}"),
                    Ok(()) => "it returned".to_owned(),
                };
                tracing::error!(%reason, "the room-change passes stopped; restarting them");
                crate::alarm::record(
                    crate::alarm::AlarmKind::RosterPassesStopped,
                    &format!("the room-change passes stopped ({reason}); restarted"),
                );
                (wake, runner) = spawn_runner();
                {
                    let mut pending = pending.lock().unwrap_or_else(|e| e.into_inner());
                    pending.retract = true;
                    pending.reban = true;
                    pending.sweep = true;
                    pending.roster = Some(snapshot.roster());
                }
                let _ = wake.try_send(());
            }
            self.act(&snapshot, outcome.work, &pending, &wake).await;
            if closed {
                break;
            }
        }
        // Let the passes already asked for finish.
        drop(wake);
        let _ = runner.await;
    }

    /// Read the member list outside the loop and send it back as a `Read`.
    fn start_read(&self, kind: ReadKind, epoch: u64, feedback: mpsc::UnboundedSender<RosterInput>) {
        let config = self.config.clone();
        tokio::spawn(async move {
            let result = crate::river_action::fetch_roster_snapshot(
                &config.river,
                &config.room.owner_verifying_key,
            )
            .await
            .map_err(|error| format!("{error:#}"));
            let _ = feedback.send(RosterInput::Read {
                kind,
                epoch,
                result,
            });
        });
    }

    /// Apply a batch in order. A resync replaces the rows with a fresh read,
    /// so changes queued before it are superseded and changes after it are
    /// applied on top. A merged read (`Read`) keeps what events reported and
    /// asks for work only if it changes the roster.
    async fn apply_batch(
        &self,
        snapshot: &mut crate::river_action::RosterSnapshot,
        epoch: &mut u64,
        batch: Vec<RosterInput>,
    ) -> BatchOutcome {
        let mut outcome = BatchOutcome::default();
        // Only the last resync matters: it supersedes everything before it,
        // except the departures earlier removals reported.
        let mut batch = batch;
        if let Some(last) = batch
            .iter()
            .rposition(|input| matches!(input, RosterInput::Resync))
        {
            for input in batch.drain(..last) {
                if let RosterInput::Change(crate::river_stream::RoomChange::MemberRemoved {
                    member_verifying_key,
                    ..
                }) = input
                {
                    outcome.work.departed.push(member_verifying_key);
                }
            }
        }
        for input in batch {
            match input {
                RosterInput::Resync => {
                    match crate::river_action::fetch_roster_snapshot(
                        &self.config.river,
                        &self.config.room.owner_verifying_key,
                    )
                    .await
                    {
                        Ok(fresh) => {
                            let gone = departed_between(snapshot, &fresh);
                            let earlier = std::mem::take(&mut outcome.work.departed);
                            *snapshot = fresh;
                            *epoch += 1;
                            // Whatever came before is in the read.
                            outcome.work = RosterWork::after_resync();
                            outcome.work.departed = earlier;
                            outcome.work.departed.extend(gone);
                            outcome.read = Some(true);
                            outcome.confirm = true;
                        }
                        Err(error) => {
                            outcome.read = Some(false);
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "roster read failed; keeping the last known-good roster \
                                 and retrying"
                            );
                            crate::alarm::raise(
                                crate::alarm::AlarmKind::RosterResyncFailed,
                                &format!("{error:#}"),
                            );
                        }
                    }
                }
                RosterInput::Read {
                    kind,
                    epoch: read_epoch,
                    result,
                } => {
                    if read_epoch != *epoch {
                        tracing::debug!(?kind, "dropped a read older than the last resync");
                        continue;
                    }
                    let fresh = match result {
                        Ok(fresh) => fresh,
                        Err(error) => {
                            tracing::warn!(?kind, %error, "roster read failed");
                            // The deputy re-read has its own next tick.
                            outcome.merge_failed |= kind != ReadKind::Deputies;
                            continue;
                        }
                    };
                    let merged = snapshot.merged_with(&fresh);
                    if merged.same_rows(snapshot) {
                        continue;
                    }
                    let drift = !merged.same_rows_except_deputies(snapshot);
                    let gone = departed_between(snapshot, &merged);
                    *snapshot = merged;
                    if drift {
                        tracing::info!(
                            ?kind,
                            "a roster read differed from the roster kept from events beyond \
                             deputy grants; acting on it in full"
                        );
                        let earlier = std::mem::take(&mut outcome.work);
                        outcome.work = RosterWork::after_resync();
                        outcome.work.departed = earlier.departed;
                        outcome.work.departed.extend(gone);
                    } else {
                        tracing::info!(?kind, "deputy standing changed");
                        // The inviter alert in a sweep reads deputy standing,
                        // and published identities are checked against it.
                        outcome.work.publish = true;
                        outcome.work.sweep = true;
                    }
                }
                RosterInput::Change(change) => {
                    let applied = snapshot.apply(&change);
                    tracing::info!(
                        event = change.kind(),
                        changed = applied.changed,
                        "room change"
                    );
                    if applied.unknown_member {
                        tracing::info!(
                            event = change.kind(),
                            "a room change named a member the roster does not hold; \
                             reading the room"
                        );
                        outcome.read_wanted = true;
                    }
                    outcome.work.note(&change, applied);
                }
            }
        }
        outcome
    }

    async fn act(
        &self,
        snapshot: &crate::river_action::RosterSnapshot,
        work: RosterWork,
        pending: &std::sync::Mutex<PendingPasses>,
        wake: &mpsc::Sender<()>,
    ) {
        let config = &self.config;
        let room_owner = &config.room.owner_verifying_key;
        let fresh = snapshot.roster();
        if work.resynced || work.admission_changed {
            // riverctl can be replaced while running, and the flag is set by
            // hand: re-checked on every resync, not only at startup.
            if config.service.mode == Mode::Enforce {
                crate::river_action::warn_if_provisional_unsupported(
                    &config.river,
                    room_owner,
                    config.room.public_admission,
                    false,
                )
                .await;
            }
        }
        let recorded = if work.resynced {
            record_roster_nicknames(&self.state, &self.members, room_owner, &fresh)
        } else {
            record_reported_nicknames(
                &self.state,
                &self.members,
                room_owner,
                &fresh,
                &work.nicknames,
            )
        };
        if let Err(error) = recorded {
            tracing::warn!(
                error = %format!("{error:#}"),
                "could not record nicknames from the roster"
            );
        }
        let now = Utc::now();
        for key in &work.departed {
            // Back by the end of the batch (listed, or held back for want of
            // a nickname record): not a departure.
            if snapshot.holds_key(key) {
                continue;
            }
            if let Err(error) = self.state.note_member_departed(room_owner, key, now) {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "could not record a member's departure"
                );
            }
        }
        for key in &work.returned {
            if work.departed.contains(key) {
                continue;
            }
            if let Err(error) = self.state.note_member_returned(room_owner, key) {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "could not record a member's return"
                );
            }
        }
        if work.resynced || work.publish {
            // The short-lived roster cache the ban path reuses may predate
            // this roster: drop it, so the next decision reads the room.
            crate::river_action::forget_cached_roster(&config.river, room_owner);
            check_configured_identities(config, &fresh);
            let mut guard = self.roster.write().await;
            if guard.deputies != fresh.deputies {
                tracing::info!(
                    was = guard.deputies.len(),
                    now = fresh.deputies.len(),
                    "deputy standing changed"
                );
            }
            *guard = fresh.clone();
        }
        if !(work.retract || work.reban || work.sweep) {
            return;
        }
        {
            let mut pending = pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.retract |= work.retract;
            pending.reban |= work.reban;
            pending.sweep |= work.sweep;
            pending.roster = Some(fresh);
        }
        // Full means a wake-up is already queued: nothing is lost.
        let _ = wake.try_send(());
    }
}

/// Keys `before` held that `after` does not: members a full read no longer
/// lists, for the name registry's departure clock.
fn departed_between(
    before: &crate::river_action::RosterSnapshot,
    after: &crate::river_action::RosterSnapshot,
) -> Vec<String> {
    let after = after.keys();
    before
        .keys()
        .into_iter()
        .filter(|key| !after.contains(key))
        .collect()
}

/// When one pass runs next, and how long its retry waits.
#[derive(Debug, Default)]
struct PassSchedule {
    due: Option<tokio::time::Instant>,
    backoff: Option<std::time::Duration>,
    /// Run once more, `retract_follow_up` after the next success.
    follow_up: bool,
}

impl PassSchedule {
    fn request(&mut self, now: tokio::time::Instant, follow_up: bool) {
        self.due = Some(now);
        self.follow_up |= follow_up;
    }

    fn is_due(&self, now: tokio::time::Instant) -> bool {
        self.due.is_some_and(|at| at <= now)
    }

    /// Record a run. `finished` is false when the pass left work undone: it
    /// runs again after a backoff.
    fn ran(&mut self, finished: bool, now: tokio::time::Instant, timing: &PassTiming) {
        if finished {
            self.backoff = None;
            self.due = None;
            if std::mem::take(&mut self.follow_up) {
                self.due = Some(now + timing.retract_follow_up);
            }
        } else {
            let wait = self
                .backoff
                .map(|wait| (wait * 2).min(timing.retry_max))
                .unwrap_or(timing.retry_min);
            self.backoff = Some(wait);
            self.due = Some(now + wait);
        }
    }
}

/// Run the passes room changes ask for, one at a time, in a fixed order:
/// retraction, then the re-ban pass, then the sponsor sweep (after the re-ban
/// pass, so a key it just banned is in the abuse record before sponsorship
/// reads it).
///
/// Requests made while a pass runs are merged, so a burst of batches costs one
/// pass of each kind, and a sweep runs at most once per `sweep_min_interval`.
/// A retraction or re-ban pass that leaves work undone stays pending and runs
/// again after a backoff (`PassSchedule::ran`), on the roster it last had: the
/// old roster poll was also the retry of these passes, and this replaces that.
/// A retraction a ban asked for runs once more `retract_follow_up` later, for
/// replies that were in flight when the ban landed.
#[allow(clippy::too_many_arguments)]
async fn run_passes(
    config: Arc<Config>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    sponsor: Option<Arc<crate::sponsor::Sponsor>>,
    pending: Arc<std::sync::Mutex<PendingPasses>>,
    mut woken: mpsc::Receiver<()>,
    timing: PassTiming,
    counters: Arc<PassCounters>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let mut swept_roster = RoomRoster::default();
    let mut retract = PassSchedule::default();
    let mut reban = PassSchedule::default();
    let mut sweep_waiting = false;
    let mut last_sweep: Option<tokio::time::Instant> = None;
    let mut open = true;
    loop {
        if open {
            let sweep_due = last_sweep
                .map(|at| at + timing.sweep_min_interval)
                .filter(|_| sweep_waiting);
            let next = [retract.due, reban.due, sweep_due]
                .into_iter()
                .flatten()
                .min();
            open = match next {
                Some(at) => tokio::select! {
                    woke = woken.recv() => woke.is_some(),
                    () = tokio::time::sleep_until(at) => true,
                },
                None => woken.recv().await.is_some(),
            };
        }
        let taken = std::mem::take(&mut *pending.lock().unwrap_or_else(|e| e.into_inner()));
        // The roster task is gone and nothing new came: stop. What is still
        // only scheduled (a retry, a follow-up) ends with the process.
        if !open && !(taken.retract || taken.reban || taken.sweep) {
            return;
        }
        if let Some(roster) = taken.roster {
            swept_roster = roster;
        }
        let now = tokio::time::Instant::now();
        if taken.retract {
            retract.request(now, true);
        }
        if taken.reban {
            reban.request(now, false);
        }
        // A member banned by anyone, including by hand with the owner key, is
        // learned about here: River emits no delete event for the messages a
        // ban sweeps away.
        if retract.is_due(now) {
            // Who the room lists right now, so a member it still lists is
            // never treated as banned (see `retract_for_recorded_bans`).
            let present: std::collections::HashSet<String> = swept_roster
                .nicknames
                .iter()
                .map(|(id, _)| id.clone())
                .collect();
            let finished = retract_for_recorded_bans(&config, &state, &present).await;
            retract.ran(finished, tokio::time::Instant::now(), &timing);
            counters.retract.fetch_add(1, SeqCst);
        }
        if reban.is_due(now) {
            let finished = reban_fallen_off(&config, &state, &swept_roster).await;
            reban.ran(finished, tokio::time::Instant::now(), &timing);
            counters.reban.fetch_add(1, SeqCst);
        }
        sweep_waiting |= taken.sweep;
        let allowed =
            !open || last_sweep.is_none_or(|at| at.elapsed() >= timing.sweep_min_interval);
        if sweep_waiting && allowed {
            sweep_waiting = false;
            last_sweep = Some(tokio::time::Instant::now());
            // Silent.
            if let Some(sponsor) = &sponsor {
                sponsor
                    .sweep(&config, &state, &members, &swept_roster)
                    .await;
            }
            counters.sweep.fetch_add(1, SeqCst);
        }
    }
}

/// How often the clock-driven passes run (`local_expiry_loop`).
const LOCAL_EXPIRY_TICK: std::time::Duration = std::time::Duration::from_secs(600);

/// The two passes the old roster poll ran that are about TIME, not the room,
/// so no room event can drive them:
///
/// - a name notice expires `NAME_NOTICE_EXPIRY` after it was posted, whatever
///   the room does (`expire_name_notices`);
/// - a member the room reported as removed loses their claim to their name
///   only once `ABSENCE_CONFIRM_SECONDS` pass without their coming back
///   (`ModerationState::confirm_departures`).
///
/// Both read only the bot's own records and delete only the bot's own
/// messages. Neither reads the room.
async fn local_expiry_loop(
    config: Arc<Config>,
    state: Arc<ModerationState>,
    tick: std::time::Duration,
) {
    loop {
        tokio::time::sleep(tick).await;
        expire_name_notices(&config, &state).await;
        match state.confirm_departures(&config.room.owner_verifying_key, Utc::now()) {
            Ok(0) => {}
            Ok(ended) => tracing::info!(ended, "name claims of departed members ended"),
            Err(error) => tracing::warn!(
                error = %format!("{error:#}"),
                "could not confirm departed members"
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_message(
    config: Arc<Config>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
    budgets: Arc<BudgetLedger>,
    audits: RuntimeAudits,
    model: Arc<OpenAiModelClient>,
    counts_may_be_inflated: bool,
    incoming_message: VerifiedMessage,
    sponsor_trigger: crate::sponsor::SweepTrigger,
) -> Result<()> {
    let incoming_context = state.context(
        &incoming_message.room_owner,
        &incoming_message.message_id,
        config
            .audit
            .max_context_messages
            .saturating_sub(crate::config::AUTHOR_CONTEXT_MESSAGES),
        crate::config::AUTHOR_CONTEXT_MESSAGES,
    )?;
    let is_report = is_spam_report(&incoming_message);
    let report_target = if is_report {
        let target_id = incoming_message
            .reply_to_message_id
            .as_deref()
            .expect("spam report requires a reply target");
        let Some(target) = incoming_context
            .iter()
            .find(|candidate| candidate.message_id == target_id)
            .cloned()
        else {
            tracing::warn!(
                reporter_id = %incoming_message.author_id,
                target_message_id = %target_id,
                "spam report target is outside retained context"
            );
            return Ok(());
        };
        tracing::info!(
            reporter_id = %incoming_message.author_id,
            target_member_id = %target.author_id,
            target_message_hash = %short_hash(&target.content_hash()),
            "spam report accepted for moderation review"
        );
        Some(target)
    } else {
        None
    };
    let message = report_target.unwrap_or_else(|| incoming_message.clone());
    let context = if is_report {
        state.context(
            &message.room_owner,
            &message.message_id,
            config
                .audit
                .max_context_messages
                .saturating_sub(crate::config::AUTHOR_CONTEXT_MESSAGES),
            crate::config::AUTHOR_CONTEXT_MESSAGES,
        )?
    } else {
        incoming_context.clone()
    };
    // The moderator's own automated replies must never become evidence against
    // the member they were sent to. A nudge asking the room to stay
    // on topic landed in the context window, and the classifier then justified
    // later verdicts with "continues unrelated discussion AFTER
    // MODERATOR REDIRECTED ROOM" -- including for a message about another subject that had
    // nothing to do with the original subject. One nudge poisoned every
    // subsequent message from that member, escalating nudge -> warn -> ban. Only
    // the 24h per-member cooldown stopped it becoming a ban.
    //
    // Service identities are the automated ones (`service_member_ids`), and
    // their messages are already refused as classification TRIGGERS a few lines
    // below. Feeding them back as CONTEXT is the same mistake in the other
    // direction: it lets the moderator manufacture the evidence for its own
    // escalation. Human moderators are deliberately NOT filtered -- a real
    // person asking the room to drop a subject is genuine context, and ignoring
    // a human redirect is exactly the repeat behaviour that should escalate.
    let context = strip_service_messages(context, &config.room.service_keys());
    let mut signals = temporal_signals(&message, &context);
    // The rate counts are by OBSERVATION time, so a reader stall followed by a
    // catch-up burst compresses unrelated messages together and spikes them for
    // reasons unrelated to how they were typed. Two members were falsely
    // flagged this way and one got a public warning that had to
    // be retracted by hand.
    //
    // The model is TOLD this rather than being overruled after the fact. The
    // old code let the model decide on numbers it knew were wrong and then
    // discarded the answer if the category looked like flooding -- which
    // stopped working the moment flooding folded into `abuse`, because the
    // filter then swallowed scam, malware and injection findings too. Handing
    // over the doubt along with the numbers is both more honest and narrower:
    // it bears on flooding, which is the only finding these counts drive, and
    // nothing else.
    let author_key = message.author_verifying_key.as_deref();
    signals.counts_may_be_inflated = counts_may_be_inflated;
    let tenure = members.observe(
        &message.room_owner,
        &message.author_id,
        author_key,
        message.first_observed_at,
    )?;

    // Deputy standing is read from the room, not asserted by config. The
    // config list used to supply this, which meant a hardcoded claim about
    // room state -- and it had drifted: one listed member had left the room,
    // and two of the five were not deputies at all.
    //
    // Standing that is GRANTED (deputy, protected, service) is decided by the
    // author's full verifying key and needs a pinned or listed key: a message
    // with no key, or a key that is not one of those, is granted none. A
    // PROTECTION against the bot (the bounds below) holds on a key match or a
    // configured label match, so an unlisted, shared or keyless id stays
    // protected.
    let is_deputy = roster.read().await.deputy_grant(author_key);
    let is_protected = config.room.protected_grant(author_key);
    let is_service = config.room.service_grant(author_key);
    let protected_block = config.room.protected_block(&message.author_id, author_key);
    let service_block = config.room.service_block(&message.author_id, author_key);
    let trust_tier = tenure.trust_tier(message.first_observed_at, is_deputy, &config.policy);
    let protection_tier = protection_tier(&members, &message, trust_tier, &config.policy);

    if is_service {
        tracing::info!(member_id = %message.author_id, "service-authored message ignored");
        return Ok(());
    }

    // A member with a name notice standing is answered by this message.
    // Checked before every routing gate, because an established member's
    // ordinary messages are not otherwise looked at. Not for a spam report,
    // whose `message` is the reported target rather than the author's own post.
    if !is_report
        && !is_deputy
        && !is_protected
        && follow_up_name_notice(&config, &state, &audits, &message, &context, &tenure).await
    {
        return Ok(());
    }

    // Same-name impersonation, decided from the room's member list rather than
    // a configured list of names (see `crate::impersonation`). It is free and
    // deterministic, so it runs on every message rather than only on the ones
    // routed to the model: the name is on every message the member posts, and
    // a rename after joining has to be caught wherever it first appears.
    //
    // Processing continues afterwards. The message can be a scam as well as an
    // impersonation, and the model can still ban for that; what it can no
    // longer do is answer the name with a nudge (see below, after the policy
    // bounds).
    //
    // A deputy or protected member is never the impersonator. Deputy standing
    // was granted to that member ID, so the ID is the real one, and this path
    // must not be able to remove a moderator.
    if !is_deputy && !is_protected {
        if let Err(error) =
            check_impersonation(&config, &state, &members, &roster, &message, &tenure).await
        {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %message.author_id,
                "impersonation check failed"
            );
        }
    }

    // A message dated far enough ahead pins itself to the bottom of the room:
    // River orders AND prunes by the sender-supplied time, so it outlives every
    // legitimate message instead of scrolling away. Detection is deterministic
    // and needs no model call -- the skew is arithmetic on two timestamps we
    // already hold, and the classifier is explicitly told not to trust
    // `author_claimed_at` for anything.
    //
    // Processing then CONTINUES rather than returning early. A future-dated
    // message can also be abusive on its content, and short-circuiting here
    // would downgrade an immediate severe-harm ban into a two-minute grace
    // period. Whichever path acts first wins; if the content ban lands, the
    // member's messages are swept and the pending enforcement finds its target
    // already gone.
    // Protected members are warned like anyone else. What immunity means is
    // that the DEADLINE never removes them -- see the enforcement loop, which
    // re-reads the list before acting.
    //
    // A flagged-site link is the exception: it is asked only of a member's own
    // fresh message. Deputies and protected members discuss flagged sites by
    // their ID as part of moderating them. A spam report's target can be an
    // old post whose author is long gone, who would then be removed without
    // ever seeing a notice.
    let check_flagged = asks_for_flagged_links(is_report, is_deputy, is_protected);
    // Whether this is the member's first observed message, where River's join
    // notice is. Decided by the message's own observation time, not a count:
    // reports and concurrently-handled messages both move the count.
    // Only a join notice can use the exemption, so only one is checked. A read
    // failure falls back to the tenure alone, which can only exempt, never warn.
    let earlier_in_history = is_routine_join_notice(&message)
        && state
            .has_earlier_message_from(
                &message.room_owner,
                &message.author_id,
                &message.message_id,
                message.first_observed_at,
            )
            .unwrap_or_else(|error| {
                tracing::error!(
                    error = %format!("{error:#}"),
                    member_id = %message.author_id,
                    message_id = %message.message_id,
                    "could not read history for the join-notice check; tenure alone decides"
                );
                false
            });
    let first_message = is_first_message(&message, &tenure, earlier_in_history);
    // A provisional member's message dated ahead of the clock holds a slot in
    // the room's small provisional pool for as long as the date lasts. Dated
    // days or more ahead (`provisional_future_ban_seconds`, 24 h) it is banned
    // at once, with no grace period and no model call. Between the skew bound
    // (5 min) and that, it may be an honest wrong clock: the event is alarmed
    // and audit-recorded and the member is NOT banned; the existing
    // wrong-clock notice handling applies. Full members keep the warn-then-ban
    // handling; they are logged here only. (The room contract will clamp
    // future timestamps in the coming re-key; this is a stopgap.)
    if !is_report
        && !is_deputy
        && !is_protected
        && signals.claimed_clock_skew_seconds > config.policy.provisional_future_skew_seconds
        && !is_routine_join_notice(&message)
    {
        let target = crate::river_action::resolve_ban_target(
            &config.river,
            &message.room_owner,
            &message.author_id,
        )
        .await;
        if target.class == crate::river_action::BanTargetClass::Provisional {
            if config.service.mode == Mode::Enforce
                && future_dated_provisional(
                    &config,
                    &state,
                    &message,
                    &target,
                    signals.claimed_clock_skew_seconds,
                )
                .await
            {
                return Ok(());
            }
        } else {
            tracing::warn!(
                member_id = %message.author_id,
                skew_seconds = signals.claimed_clock_skew_seconds,
                "future-dated message from a full member; warn-then-ban handling applies, no immediate ban"
            );
        }
    }
    let self_delete_reason = self_delete_reason_of(
        &message,
        signals.claimed_clock_skew_seconds,
        &config.policy,
        check_flagged,
        first_message,
    );
    if let Some(reason) = self_delete_reason {
        if let Err(error) = begin_self_delete_enforcement(
            &config,
            &state,
            &message,
            signals.claimed_clock_skew_seconds,
            reason,
        )
        .await
        {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %message.author_id,
                ?reason,
                "failed to start self-delete enforcement"
            );
        }
        // An embedded image ends processing here: detection is pure string
        // matching, and the classifier is a TEXT model that cannot see the image
        // at all, so a model call could only judge the caption. Spending budget
        // to do that on a message already scheduled for removal is waste.
        //
        // A future-dated message deliberately continues to classification. Its
        // text IS visible to the model, and short-circuiting would downgrade an
        // immediate severe-harm ban into a grace period.
        // Same reasoning as the image case: a leaked invitation is detected by
        // exact string match, and there is nothing for a text classifier to add
        // by reading the surrounding sentence -- the link itself is the entire
        // problem regardless of what the poster says about it.
        // A flagged-site link continues to classification too, like a
        // future-dated message: its text can be a problem in its own right.
        if matches!(
            reason,
            SelfDeleteReason::EmbeddedImage | SelfDeleteReason::LeakedInvitation
        ) {
            return Ok(());
        }
    }
    // The room's norms are safe-for-work and on-topic, and both are broken
    // almost entirely by members who have not yet earned tenure. Screening their
    // ordinary messages is the only routing path that catches a first offence
    // that nobody reports and that trips no deterministic trigger. Established
    // members and deputies are deliberately exempt, which is what "more tolerant
    // with established users" means at the routing layer; they are still reached
    // by high-signal triggers and by an explicit `spam` report.
    //
    // A newcomer's messages are charged to their OWN budget lane, which only
    // newcomers can spend, so a report flood cannot leave them unscreened and
    // they cannot use up what reports need. A newcomer message is always
    // routed to the model; when that lane is spent the call is refused and
    // `newcomer_budget_fallback` takes over (it fails closed, see there).
    let tier_screened = match trust_tier {
        TrustTier::Probationary => true,
        TrustTier::Regular => tier_screening_within_budget(&budgets, &config)?,
        TrustTier::Established | TrustTier::Deputy => false,
    };
    // A nickname the guard flags cannot be left to the tier gate. The guard runs
    // on the join notice, so it only ever sees the name a member ARRIVED with,
    // and an established member is exempt from ordinary-message screening -- so
    // renaming after joining would never be looked at again. A name is attached
    // to every message its owner posts, which is the whole reason it is judged
    // at all, so it has to be re-checked wherever it appears.
    //
    // Stateless on purpose: this asks what the name IS, not whether it changed,
    // so it needs no stored last-seen nickname and cannot go stale. Protected
    // identities are excluded for the same reason the join path excludes them:
    // their real nicknames are what the guard matches on.
    //
    // It carries the SAME budget gate as tier screening, and must keep it. A
    // member controls their own display name, so an unbudgeted route keyed on
    // the name is one an attacker opens at will by renaming and then posting:
    // it would be the only screening path still spending once the budget was
    // gone, which is precisely when the service can least afford it. Losing the
    // name check when the budget is exhausted is the same trade tier screening
    // already makes, and the join-notice path is unaffected either way.
    //
    // Inspected ONCE and reused by both the gate below and the join-notice arm.
    // Calling it twice would compile the same patterns twice per join.
    let name_review = name_guard::inspect(&message.nickname, &config.room.protected_nicknames);
    // What the model is TOLD, on whichever path the message arrived by. The
    // budget gate belongs to routing alone: a message that reaches the model
    // for some other reason must still carry the flag, or the nickname rules
    // are withheld from exactly the call that needed them.
    // WHICH check matched, not merely that one did. The guard's three tiers mean
    // different things and need different answers, so collapsing them to a
    // boolean left the rules describing only the noisiest one and steered the
    // model to allow an impersonated moderator.
    let nickname_flag = match &name_review {
        NameGuardAction::Review { kind, .. } if !is_protected => Some(kind.wire()),
        _ => None,
    };
    let flagged_nickname =
        nickname_flag.is_some() && tier_screening_within_budget(&budgets, &config)?;
    // Text that is not the author's own (other members' nicknames, as rendered)
    // is never acted on, but when it looks like something a rule would act on,
    // or trips the term or lure checks only in the rendered text, the message
    // goes to the model. Behind the same budget gate as tier screening: the
    // route is keyed on text a member controls.
    let high_signal = is_high_signal_message(&message, &signals)
        || ((masked_text_looks_actionable(&message.masked_text(), &config.policy.flagged_sites)
            || rendered_only_term_hit(&message))
            && tier_screening_within_budget(&budgets, &config)?);
    let model_lane = choose_model_lane(
        trust_tier,
        is_report,
        is_routine_join_notice(&message),
        high_signal,
        nickname_flag.is_some(),
    );
    if !is_routine_join_notice(&message)
        && !high_signal
        && !is_report
        && !tier_screened
        && !flagged_nickname
    {
        // INFO, not DEBUG, because this is the only LOG trace that the moderator
        // received a message it deliberately does not classify (the message is
        // also recorded in state.redb, which an external check cannot read while
        // the daemon holds the lock): an established
        // member's, a protected member's, anything not tier-screened. At DEBUG it
        // is invisible under the service's `river_moderator=info` filter, so an
        // external liveness check comparing the room's newest message with the
        // moderator's activity cannot tell "handled, no model call needed" from
        // "never arrived", and reports a stall whenever such a member is the last
        // to speak. That fired for a message from the project lead.
        //
        // Volume is one line per ordinary message: roughly 200 a day at the
        // room's measured traffic (see RECONNECT_BACKFILL_MESSAGES). That is a
        // normal day, NOT a ceiling. A member posting just under the high-signal
        // threshold could reach tens of thousands a day, still far below
        // journald's default rate limit; if that limit were ever hit, dropped
        // receipt lines would bring back the false "behind the room" alarm during
        // exactly the flood someone is watching.
        tracing::info!(
            member_id = %message.author_id,
            content_hash = %short_hash(&message.content_hash()),
            "ordinary message recorded without model call"
        );
        return Ok(());
    }
    let join_name_candidate = if is_routine_join_notice(&message) {
        match name_review {
            NameGuardAction::Observe => {
                tracing::info!(
                    member_id = %message.author_id,
                    nickname = %message.nickname,
                    content_hash = %short_hash(&message.content_hash()),
                    "routine join notice recorded; nickname guard allowed"
                );
                false
            }
            NameGuardAction::Review { reason, .. } if is_protected => {
                tracing::warn!(
                    member_id = %message.author_id,
                    nickname = %message.nickname,
                    reason = %reason,
                    "nickname guard refused protected identity target"
                );
                false
            }
            NameGuardAction::Review { reason, .. } => {
                tracing::warn!(
                    member_id = %message.author_id,
                    nickname = %message.nickname,
                    reason = %reason,
                    "nickname guard triggered model verification before any action"
                );
                true
            }
        }
    } else {
        false
    };
    if is_routine_join_notice(&message) && !join_name_candidate {
        return Ok(());
    }
    let payload_limit = config
        .model
        .max_input_bytes
        .checked_sub(MODEL_REQUEST_OVERHEAD_BYTES)
        .context("model input limit is smaller than fixed request overhead")?;
    let ambiguous_labels = roster.read().await.ambiguous_labels.clone();
    let payload = build_payload(
        PayloadInput {
            room_topic: &config.room.topic,
            target: &message,
            context: &context,
            signals: signals.clone(),
            tenure: &tenure,
            is_deputy,
            active_warning: state
                .latest_active_warning(
                    &message.room_owner,
                    &message.author_id,
                    Utc::now(),
                    |warning| warning_bears_on(warning, &message),
                )?
                .as_ref(),
            moderator_member_ids: &config.room.protected_member_ids,
            service_member_ids: &config.room.service_member_ids,
            moderator_member_keys: &config.room.protected_keys(),
            service_member_keys: &config.room.service_keys(),
            ambiguous_labels: &ambiguous_labels,
            join_name_candidate,
            nickname_flag,
        },
        payload_limit as usize,
    )?;
    let classifier_request_id = request_id("classifier", &message);
    let budget_report = budgets.status_all(Utc::now())?;
    let fallback = NewcomerFallback {
        config: &config,
        state: &state,
        audits: &audits,
        message: &message,
        context: &context,
        tenure: &tenure,
        signals: &signals,
        counts: crate::newcomer_fallback::count_author_messages(&message, &context),
        budget: budget_report,
        name_is_protected_identity: nickname_flag == Some(NameFlag::ProtectedIdentity.wire()),
        first_opinion: None,
    };
    let classifier_call = match metered_classify(
        &config,
        &budgets,
        &model,
        ModelCallSpec {
            payload: &payload,
            author_id: &message.author_id,
            request_id: &classifier_request_id,
            pass: ModelPass::Classifier,
            role: ModelRole::Classifier,
            lane: model_lane,
            max_output_tokens: config.model.max_output_tokens,
        },
    )
    .await
    {
        Ok(call) => call,
        // The newcomer could not be classified (budget spent, or any other
        // failure of the call): not silence, see `NewcomerFallback`.
        Err(error) => {
            on_model_failure(&fallback, &error, true).await;
            if model_lane == BudgetLane::Newcomer && is_cap_denial(&error) {
                return Ok(());
            }
            return Err(error);
        }
    };
    let classifier_latency_ms = classifier_call.latency_ms;
    let classifier = classifier_call.result;
    let classifier_cost_microusd = classifier_call.cost_microusd;
    let classifier_reserved_microusd = classifier_call.reserved_microusd;

    // A SECOND OPINION on anything that reaches the room, from the smarter
    // model, and its answer is the one we act on.
    //
    // Previously this ran only when the first model said "severe harm", and
    // only to veto. Two problems. A nudge is public and cannot be unsent, so
    // it deserves the same check as a ban. And a veto can only suppress --
    // which is how this service ended up with five independent suppressors and
    // nothing that could correct a finding upward.
    let first = classifier.decision.clone();
    // What a severe first pass is worth when its second opinion cannot be
    // obtained: see `is_severe_first_pass` and the retry below.
    let severe_first_pass = is_severe_first_pass(&first);
    let mut second_opinion_note: Option<String> = None;
    let mut keep_first_pass = false;
    let mut full_member_ban_reduced = false;
    let (verifier, verifier_latency_ms, verifier_cost_microusd) = if first.action.is_public() {
        let verifier_request_id = request_id("verifier", &message);
        let mut attempt = metered_classify(
            &config,
            &budgets,
            &model,
            ModelCallSpec {
                payload: &payload,
                author_id: &message.author_id,
                request_id: &verifier_request_id,
                pass: ModelPass::SecondOpinion,
                role: ModelRole::Verifier,
                lane: model_lane,
                max_output_tokens: config.model.max_output_tokens,
            },
        )
        .await;
        // A second opinion that ran but gave no usable final answer (it ran out
        // of output budget, or came back unparseable) must never turn a severe
        // first pass into "allow". Ask once more with a larger output budget,
        // reserved in the ledger like any call; if that also fails the first
        // pass stands (below). A failure to GET an answer at all (transport,
        // HTTP, budget) is not retried here and keeps its old handling.
        let mut unusable_answer = None;
        if let Err(error) = &attempt {
            if crate::openai_model::is_result_flaw(error) {
                unusable_answer = Some(format!("{error:#}"));
            }
        }
        // Only a severe first pass is retried; a nudge whose answer was
        // unusable keeps the nudge without another call.
        if let Some(first_failure) = unusable_answer.as_ref().filter(|_| severe_first_pass) {
            let retry_tokens = config.model.retry_output_tokens();
            tracing::warn!(
                member_id = %message.author_id,
                error = %first_failure,
                retry_output_tokens = retry_tokens,
                "second opinion on a severe first pass was unusable; retrying once with a larger output budget"
            );
            let retry_request_id = request_id("verifier-retry", &message);
            attempt = metered_classify(
                &config,
                &budgets,
                &model,
                ModelCallSpec {
                    payload: &payload,
                    author_id: &message.author_id,
                    request_id: &retry_request_id,
                    pass: ModelPass::SecondOpinion,
                    role: ModelRole::Verifier,
                    lane: model_lane,
                    max_output_tokens: retry_tokens,
                },
            )
            .await;
            second_opinion_note = Some(match &attempt {
                Ok(_) => format!(
                    "Second opinion was unusable ({first_failure}); retried with {retry_tokens} output tokens and used the retry."
                ),
                Err(error) => format!(
                    "Second opinion was unusable ({first_failure}); the retry with {retry_tokens} output tokens also failed ({error:#}). The first pass stands, unconfirmed."
                ),
            });
        }
        match attempt {
            Ok(call) => (
                Some(call.result),
                Some(call.latency_ms),
                Some(call.cost_microusd),
            ),
            // Do NOT propagate. `?` here would abandon the whole message --
            // including its audit record -- on a transient provider error,
            // and the second opinion now runs on every public action rather
            // than only on severe bans, so that is a routine occurrence
            // rather than a rare one. Without a second opinion there is no
            // confirmed decision for a nudge, so nothing is done; a severe
            // first pass whose second opinion was UNUSABLE keeps its own
            // decision instead (see `keep_first_pass`). The record still says
            // what was seen and why.
            Err(error) => {
                // The reservation is already released by `metered_classify`.
                // A failed newcomer call still gets the zero-cost rule.
                // A removal here ends the message: it must not also get an
                // "allowed, no second opinion" record that contradicts it.
                let with_first_opinion = NewcomerFallback {
                    first_opinion: Some(FirstOpinion {
                        decision: first.clone(),
                        prompt_tokens: classifier.usage.prompt_tokens,
                        completion_tokens: classifier.usage.completion_tokens,
                        cost_microusd: classifier_cost_microusd,
                        latency_ms: classifier_latency_ms,
                    }),
                    ..fallback.clone()
                };
                if on_model_failure(&with_first_opinion, &error, false)
                    .await
                    .recorded
                {
                    return Ok(());
                }
                // A second-opinion failure never relaxes a decision: every kind
                // of failure (unusable answer, transport, HTTP, timeout, budget
                // or rate-limit refusal) keeps the first pass, a nudge included.
                keep_first_pass = true;
                if second_opinion_note.is_none() {
                    second_opinion_note = Some(format!(
                        "Second opinion could not be obtained ({error:#}); the first pass stands, unconfirmed."
                    ));
                }
                if severe_first_pass {
                    crate::alarm::raise(
                        crate::alarm::AlarmKind::SecondOpinionUnconfirmed,
                        &format!(
                            "a {:?} decision for member {} stands without its second opinion",
                            first.action, message.author_id
                        ),
                    );
                }
                tracing::error!(
                    member_id = %message.author_id,
                    error = %format!("{error:#}"),
                    action = ?first.action,
                    "second opinion not obtained; the first pass stands"
                );
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };

    let budget_report = budgets.status_all(Utc::now())?;
    let budget_status = budget_report.general.clone();

    // The second opinion replaces the first. Where there is none, the message
    // was allowed and there is nothing to confirm.
    // The second opinion IS the decision. Where the first model chose to act
    // and no second opinion could be obtained, nothing happens -- falling back
    // to `first` would be exactly the single-model public action this design
    // exists to prevent.
    //
    // ONE exception, for a severe first pass (a warning or a ban) whose second
    // opinion ran but was unusable twice (`keep_first_pass`): there a failure of
    // the checking step must not decide the outcome in the offender's favour,
    // so the first pass stands and the record and an alarm say it is
    // unconfirmed.
    let mut decided = match verifier.as_ref() {
        Some(result) => result.decision.clone(),
        None if first.action.is_public() && keep_first_pass => first.clone(),
        None if first.action.is_public() => crate::verdict::Decision {
            action: crate::verdict::Action::Allow,
            category: Category::None,
            reason: "no second opinion available".into(),
            about_nickname: false,
        },
        None => first.clone(),
    };

    // A full (non-probationary) member is never banned without a confirmed
    // second opinion: an unconfirmed ban of one becomes a warning.
    if keep_first_pass && decided.action == Action::Ban && is_full_member(protection_tier) {
        let note = "An unconfirmed ban of a full member is a warning instead.";
        second_opinion_note = Some(match second_opinion_note.take() {
            Some(existing) => format!("{existing} {note}"),
            None => note.to_owned(),
        });
        decided = crate::verdict::Decision {
            action: Action::Warn,
            category: decided.category,
            reason: decided.reason.clone(),
            about_nickname: decided.about_nickname,
        };
        full_member_ban_reduced = true;
    }

    // A fixed escalation for a small set of unambiguous terms: when the first
    // pass already flagged the message as sexual, a listed term makes the
    // decision at least a ban, without depending on one model sample. It never
    // acts without that first-pass flag. The bounds below still apply to it.
    if let Some(escalated) = crate::escalation::escalate(
        &first,
        &decided,
        &message.author_text(),
        !is_full_member(protection_tier),
    ) {
        tracing::warn!(
            member_id = %message.author_id,
            was = ?decided.action,
            "fixed escalation applied to a first-pass sexual flag"
        );
        let note = format!(
            "Fixed escalation: decision raised from {:?} to a ban.",
            decided.action
        );
        second_opinion_note = Some(match second_opinion_note.take() {
            Some(existing) => format!("{existing} {note}"),
            None => note,
        });
        decided = escalated;
    }

    // Bounds, not judgement: the model may have decided to act on someone this
    // service must never act on.
    if let Err(refusal) = crate::policy::permitted(decided.action, service_block, protected_block) {
        tracing::info!(
            member_id = %message.author_id,
            action = ?decided.action,
            ?refusal,
            "action refused by policy bounds"
        );
        decided = crate::verdict::Decision {
            action: crate::verdict::Action::Allow,
            category: Category::None,
            reason: format!("refused: {refusal:?}"),
            about_nickname: false,
        };
    }

    // A member with an impersonation warning standing has already been told,
    // in a fixed text, what is wrong and what to do about it. The model sees
    // the same collision and, lacking a category for it, answers with the
    // `abuse` nudge, "That doesn't belong in this room". That
    // names no offence and reads as a second, contradictory complaint about
    // the message. So an `abuse` NUDGE is withheld here, and only that. A
    // warning is kept even in `abuse`, because that category also covers
    // scams, spam and doxxing, and a warning is what a later decision reads to
    // escalate them; a finding in any other category is about something else
    // the member did; and a ban always goes through.
    if decided.action == Action::Nudge
        && decided.category == Category::Abuse
        && state
            .pending_for(&message.room_owner, &message)?
            .is_some_and(|pending| pending.warning_active())
    {
        tracing::info!(
            member_id = %message.author_id,
            action = ?decided.action,
            "model reply withheld; an impersonation warning is already pending"
        );
        decided = crate::verdict::Decision {
            action: Action::Allow,
            category: Category::None,
            reason: "withheld: impersonation warning already pending".into(),
            about_nickname: false,
        };
    }

    let decision_id = short_hash(&format!(
        "{}:{}:{}",
        message.room_owner,
        message.message_id,
        message.content_hash()
    ));
    if full_member_ban_reduced {
        // The one case a human should hear about: batched, at most one hook
        // call an hour (see `alarm::full_member_ban_reduced`).
        crate::alarm::full_member_ban_reduced(&decision_id);
    }
    let record = DecisionAuditRecord {
        schema_version: DECISION_AUDIT_SCHEMA_VERSION,
        decision_id: decision_id.clone(),
        recorded_at: Utc::now(),
        mode: config.service.mode,
        room_owner: message.room_owner.clone(),
        trigger: message.clone(),
        context,
        temporal_signals: signals,
        tenure,
        classifier_model: config.model.classifier_name.clone(),
        verifier_model: verifier
            .as_ref()
            .map(|_| config.model.verifier_name.clone()),
        classifier: first.clone(),
        verifier: verifier.as_ref().map(|result| result.decision.clone()),
        classifier_prompt_tokens: classifier.usage.prompt_tokens,
        classifier_completion_tokens: classifier.usage.completion_tokens,
        classifier_cost_microusd,
        verifier_prompt_tokens: verifier.as_ref().map(|result| result.usage.prompt_tokens),
        verifier_completion_tokens: verifier
            .as_ref()
            .map(|result| result.usage.completion_tokens),
        verifier_cost_microusd,
        classifier_latency_ms,
        verifier_latency_ms,
        day_cost_microusd: budget_status.day_reserved_microusd,
        month_cost_microusd: budget_status.month_reserved_microusd,
        newcomer_day_cost_microusd: budget_report.newcomer.day_reserved_microusd,
        newcomer_month_cost_microusd: budget_report.newcomer.month_reserved_microusd,
        total_day_cost_microusd: budget_report.total_day_microusd(),
        total_month_cost_microusd: budget_report.total_month_microusd(),
        decided_action: decided.action,
        classified_content_hash: message.content_hash(),
        second_opinion_note,
    };
    audits.decisions.append(
        &record,
        config.audit.max_context_messages,
        config.audit.max_message_bytes,
    )?;
    if is_report {
        // The CLASSIFIER's finding, not the post-refusal one. `decided.category`
        // is zeroed to `None` by the stall suppressor and by the immunity
        // refusal, so using it charges a code-level refusal to the reporter --
        // and five negative reports in 60s bans them. Whether a report was
        // well-founded is about what the reported message was, not about
        // whether we were permitted to act on it.
        // `Abuse` is the collapsed category covering what these four used to
        // name separately (spam, scam, phishing, flooding), so the test is now
        // a single comparison rather than a list that had to be kept in step
        // with the enum.
        let target_is_spam = first.category == Category::Abuse;
        let negative_before = state.recent_negative_reports(
            &incoming_message.room_owner,
            &incoming_message.author_id,
            incoming_message.first_observed_at - Duration::seconds(60),
            incoming_message.first_observed_at,
        )?;
        state.record_report_outcome(&incoming_message, target_is_spam)?;
        let negative_reports = negative_before + usize::from(!target_is_spam);
        if negative_reports >= 5 {
            let reporter_key = incoming_message.author_verifying_key.as_deref();
            let reporter_tenure = members.observe(
                &incoming_message.room_owner,
                &incoming_message.author_id,
                reporter_key,
                incoming_message.first_observed_at,
            )?;
            let decision = report_abuse_decision(
                &config,
                &incoming_message,
                incoming_context.clone(),
                reporter_tenure,
                negative_reports,
            );
            audits.decisions.append(
                &decision,
                config.audit.max_context_messages,
                config.audit.max_message_bytes,
            )?;
            tracing::error!(
                decision_id = %decision.decision_id,
                member_id = %incoming_message.author_id,
                negative_reports,
                "report flooding classified as severe abuse"
            );
            if config.service.mode == Mode::Enforce {
                enforce_severe_ban(&config, &state, &audits.bans, &decision).await?;
            }
        }
    }
    // "Clean" means a model positively judged the message so. A message whose
    // second opinion failed was not judged at all (`Judgment::Unjudged`), and
    // messages that never got this far (queue overflow, a refused budget, a
    // provider error) have no judgment either.
    let judgment =
        crate::verdict::Judgment::of(&first, verifier.as_ref().map(|result| &result.decision));
    tracing::info!(
        decision_id = %decision_id,
        member_id = %message.author_id,
        judgment = ?judgment,
        content_hash = %short_hash(&message.content_hash()),
        first_action = ?first.action,
        decided_action = ?decided.action,
        category = ?decided.category,
        classifier_latency_ms,
        reserved_microusd = classifier_reserved_microusd,
        actual_microusd = classifier_cost_microusd
            .saturating_add(verifier_cost_microusd.unwrap_or(0)),
        day_cost_microusd = budget_status.day_reserved_microusd,
        month_cost_microusd = budget_status.month_reserved_microusd,
        requests_today = budget_status.requests_today,
        alarm_counts = ?crate::alarm::snapshot(),
        "moderation decision"
    );
    // What the model judged of this message, for sponsorship. Clean means a
    // positive judgment AND no action taken. A join notice is never judged. A
    // spam report's target is somebody else's message reached by a report, so
    // it can only ever be recorded as NOT clean.
    if !is_routine_join_notice(&message) {
        // Anything not positively clean with no action taken is flagged, or
        // unjudged (no verdict): a positively clean yet acted-on message is
        // never clean. A report's target is someone else's message: only a
        // non-clean finding is recorded for them, never a clean one.
        let judged_as = match judgment {
            crate::verdict::Judgment::Unjudged => JudgedAs::Unjudged,
            crate::verdict::Judgment::PositivelyClean if decided.action == Action::Allow => {
                JudgedAs::Clean
            }
            _ => JudgedAs::Flagged,
        };
        if !is_report || judged_as != JudgedAs::Clean {
            record_message_judgment(&state, &message, &decision_id, judged_as);
            if judged_as == JudgedAs::Clean {
                if let Some(key) = sponsorable_key(&config, &*roster.read().await, &message) {
                    // Only when the author now qualifies on the bot's own
                    // records, so most clean messages cost no sweep and no
                    // riverctl call. No time cooldown: this is meant to react.
                    let candidate = [(message.author_id.clone(), key)];
                    if crate::sponsor::worth_a_sweep(&config, &state, &candidate, Utc::now()) {
                        // Synchronous and coalescing: never blocks this task.
                        sponsor_trigger.fire(&candidate[0].0, &candidate[0].1);
                    }
                }
            }
        }
    }
    // The action reaching here has already been confirmed by the stronger
    // model upstream, so there is no second confirmation and no observation
    // counter. What the member was warned for is shown to the model in the
    // payload; it decides what repetition means, rather than a counter
    // deciding on its behalf.
    //
    // A finding about the member's own NAME is answered with a name notice
    // instead, when `name_notice_applies` (three signals agree; see there).
    let name_notice_answers =
        if name_notice_applies(&first, &decided, is_deputy, is_protected, &message.nickname) {
            match begin_name_notice(
                &config,
                &state,
                &members,
                &message,
                &decision_id,
                decided.category,
            )
            .await
            {
                Ok(answers) => answers,
                Err(error) => {
                    // Fall back to the ordinary reply rather than saying nothing.
                    tracing::error!(
                        error = %format!("{error:#}"),
                        member_id = %message.author_id,
                        "could not post the name notice"
                    );
                    false
                }
            }
        } else {
            false
        };
    if matches!(config.service.mode, Mode::Warn | Mode::Enforce) && !name_notice_answers {
        schedule_warning_if_eligible(
            &config,
            &state,
            &message,
            &decision_id,
            decided.category,
            decided.action,
            first.about_nickname && decided.about_nickname,
        )?;
    }

    // Dispatch on the ACTION, not on the verdict that produced it. The old
    // condition also required `verdict == BanSevereHarm`, which a ban arising
    // from the repeat-offence path never satisfies -- so the top rung of
    // "warn, then ban if it continues" could not execute, and had removed
    // nobody in 19,411 decisions.
    if config.service.mode == Mode::Enforce && decided.action == crate::verdict::Action::Ban {
        enforce_severe_ban(&config, &state, &audits.bans, &record).await?;
    }
    Ok(())
}

/// Note a message as seen, pending a judgment, for sponsorship. Only while
/// sponsorship is enabled, and not for the messages that are never judged (a
/// join notice, a spam report), which would otherwise stay pending for good.
fn note_for_sponsorship(config: &Config, state: &ModerationState, message: &VerifiedMessage) {
    if !config.sponsor.enabled || is_routine_join_notice(message) || is_spam_report(message) {
        return;
    }
    if let Err(error) = state.note_message_seen(message) {
        crate::alarm::raise(
            crate::alarm::AlarmKind::JudgmentWriteFailed,
            &format!(
                "could not note a message by {} as seen: {error:#}",
                message.author_id
            ),
        );
    }
}

/// What was found of a message, for sponsorship.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JudgedAs {
    /// Positively judged clean, with no action taken.
    Clean,
    /// A model (or a deterministic rule) flagged it.
    Flagged,
    /// No verdict was reached (no second opinion, a failed call): not a flag,
    /// and not clean. The message stays pending.
    Unjudged,
}

/// Record what was judged of a message. A failed write is alarmed; the message
/// then stays pending (it was noted as seen before it was processed), which
/// blocks the author's sponsorship.
fn record_message_judgment(
    state: &ModerationState,
    message: &VerifiedMessage,
    decision_id: &str,
    judged: JudgedAs,
) {
    let outcome = match judged {
        JudgedAs::Unjudged => state.mark_judgment_pending(message),
        JudgedAs::Clean | JudgedAs::Flagged => {
            state.record_judgment(&crate::state::JudgmentRecord {
                room_owner: message.room_owner.clone(),
                member_id: message.author_id.clone(),
                message_id: message.message_id.clone(),
                message_at: message.first_observed_at,
                judged_at: Utc::now(),
                decision_id: decision_id.to_string(),
                clean: judged == JudgedAs::Clean,
                content_hash: message.content_hash(),
                pending: false,
                author_key: message.author_verifying_key.clone(),
            })
        }
    };
    if let Err(error) = outcome {
        crate::alarm::raise(
            crate::alarm::AlarmKind::JudgmentWriteFailed,
            &format!(
                "could not record the judgment of a message by {}: {error:#}",
                message.author_id
            ),
        );
    }
}

/// Claim the one-shot ban for `pending.member_id` against the right budget:
/// the provisional budget (no spacing) for a proof-of-work admitted member, the
/// full-member limits otherwise. Which one comes from the room's roster, reused
/// for a few seconds during a burst. Also returns how the target was classified,
/// so a caller can tell a real refusal from one caused by an unreadable roster.
async fn claim_ban_for_member(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
) -> Result<(BanClaim, crate::river_action::BanTarget, PendingBan)> {
    // Class and inviter by the target's KEY when it is known (the message's
    // author), by the label only otherwise.
    let target = crate::river_action::resolve_ban_target_by(
        &config.river,
        &pending.room_owner,
        &pending.member_id,
        pending.verifying_key.as_deref(),
    )
    .await;
    // A label listed under two keys, with no key given, names no one. Refused
    // here so that EVERY ban path refuses it, not just the deadline ones.
    if pending.verifying_key.is_none()
        && refuse_ambiguous_target(state, &pending.room_owner, &pending.member_id, &target)
    {
        return Err(anyhow::Error::new(AmbiguousTarget(format!(
            "not banning {}: the label is shared by two keys and no author key is known",
            pending.member_id
        ))));
    }
    // The marker is keyed by the full key when the roster gave one.
    let mut pending = pending.clone();
    if pending.verifying_key.is_none() {
        pending.verifying_key = target.verifying_key.clone();
    }
    // After the read, so a roster that just showed provisional members counts.
    // Warns once per riverctl binary and never refuses: this must not be able to
    // stop a ban.
    crate::river_action::warn_if_provisional_unsupported(
        &config.river,
        &pending.room_owner,
        config.room.public_admission,
        true,
    )
    .await;
    let root = bot_owned_root_of(config, state, &pending, target.class).await;
    let mut claim = claim_for_target(
        config,
        state,
        &pending,
        target.class,
        root.as_ref(),
        Utc::now(),
    )?;
    if claim == BanClaim::AlreadyPending
        && release_stale_claim(config, state, &pending, target.class).await
    {
        // A new SEND, so a new budget row: the earlier ban spent its slot and
        // keeps it.
        pending.decision_id = format!("{}-reban{}", pending.decision_id, Utc::now().timestamp());
        claim = claim_for_target(
            config,
            state,
            &pending,
            target.class,
            root.as_ref(),
            Utc::now(),
        )?;
    }
    Ok((claim, target, pending))
}

fn claim_for_target(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    class: crate::river_action::BanTargetClass,
    bot_owned_root: Option<&crate::state::SponsoredRecord>,
    now: DateTime<Utc>,
) -> Result<BanClaim> {
    // A member the bot sponsored keeps the provisional budget for a while: the
    // bot's own sponsorship is its bet, and a bad one must be removable at the
    // rate newcomers are. Everyone else is unchanged.
    let fast_sponsored = class == crate::river_action::BanTargetClass::Full
        && bot_owned_root.is_some_and(|root| {
            now - root.sponsored_at
                < Duration::days(config.sponsor.sponsored_fast_budget_days as i64)
        });
    Ok(
        if class == crate::river_action::BanTargetClass::Provisional || fast_sponsored {
            state.claim_provisional_ban(
                pending,
                Utc::now(),
                config.policy.provisional_bans_per_hour,
                config.policy.provisional_bans_per_day,
            )?
        } else {
            state.claim_ban(
                pending,
                Utc::now(),
                Duration::seconds(config.policy.ban_global_interval_seconds as i64),
                config.policy.bans_per_hour,
                config.policy.bans_per_day,
            )?
        },
    )
}

/// The bot's sponsorship record for the ban target, by full key else short id.
/// A read error is logged and answers "not sponsored": the ban then behaves
/// exactly as it did before sponsorship existed, which is the cautious side.
fn sponsored_record_of(
    state: &ModerationState,
    pending: &PendingBan,
) -> Option<crate::state::SponsoredRecord> {
    match state.sponsored_key(&pending.room_owner, pending.marker_id()) {
        Ok(record) => record,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "could not read the sponsored-member record; treating the target as not sponsored"
            );
            None
        }
    }
}

/// The bot-sponsored member at the root of the target's invite chain (the
/// target itself included), proven from the room's roster by full key, or `None`.
/// With sponsorship DISABLED this is always `None`: turning it off ends the
/// fast budget and the cascade for members it sponsored earlier.
async fn bot_owned_root_of(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    class: crate::river_action::BanTargetClass,
) -> Option<crate::state::SponsoredRecord> {
    if !config.sponsor.enabled {
        return None;
    }
    // An unreadable roster was just seen failing; do not read it again.
    if class == crate::river_action::BanTargetClass::Unknown {
        return None;
    }
    let roster = crate::river_action::current_roster(&config.river, &pending.room_owner).await?;
    match crate::sponsor::bot_owned_root(
        state,
        &roster,
        &pending.room_owner,
        pending.verifying_key.as_deref(),
    ) {
        Ok(root) => root,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "could not read sponsorship records; treating the target as not bot-owned"
            );
            None
        }
    }
}

/// Raise `kind` once per `condition` (stored in the state), not on every sweep.
/// With a `ttl` it is raised again once that long has passed; without one it is
/// permanent for the condition.
fn alarm_once(
    state: &ModerationState,
    room_owner: &str,
    condition: &str,
    kind: crate::alarm::AlarmKind,
    detail: &str,
    ttl: Option<Duration>,
) {
    let now = Utc::now().timestamp().max(1) as u64;
    let due = match state.inviter_alerted_count(room_owner, condition) {
        Ok(0) => true,
        Ok(last) => {
            ttl.is_some_and(|ttl| now.saturating_sub(last) >= ttl.num_seconds().max(0) as u64)
        }
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "could not read the alarm record");
            true
        }
    };
    if !due {
        tracing::warn!(%condition, "{detail}");
        return;
    }
    crate::alarm::record(kind, detail);
    if let Err(error) = state.set_inviter_alerted_count(room_owner, condition, now) {
        tracing::error!(error = %format!("{error:#}"), "could not record that an alarm was raised");
    }
}

/// The ban's target cannot be named: no key was given and the label is listed
/// under two keys. Nothing is banned.
#[derive(Debug)]
struct AmbiguousTarget(String);

impl std::fmt::Display for AmbiguousTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for AmbiguousTarget {}

/// The members a cascade ban takes with it, and the roster it was decided on.
#[derive(Debug)]
struct CascadeTaken {
    keys: Vec<String>,
    roster: crate::river_action::RoomRoster,
}

/// The full keys of the members this ban may take with it, or `None` for an
/// ordinary ban (`--require-no-descendants` kept). A cascade needs: sponsorship
/// enabled, the target's full KEY (from the message author or an unambiguous
/// roster row, never a label lookup), and a FRESH roster read that still allows
/// it. A refusal (a bot-owned target whose subtree the bot may not take) raises
/// an alarm once and returns a `BanNotApplied` error, which releases the claim.
/// Any doubt is the ordinary ban.
async fn cascade_for_ban(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    class: crate::river_action::BanTargetClass,
) -> Result<Option<CascadeTaken>> {
    use crate::sponsor::Cascade;
    if !config.sponsor.enabled
        || class == crate::river_action::BanTargetClass::Unknown
        || pending.verifying_key.is_none()
    {
        return Ok(None);
    }
    let decide = |roster: &crate::river_action::RoomRoster| {
        crate::sponsor::cascade_decision(
            config,
            state,
            roster,
            pending.verifying_key.as_deref(),
            Utc::now(),
        )
    };
    let Some(cached) =
        crate::river_action::current_roster(&config.river, &pending.room_owner).await
    else {
        return Ok(None);
    };
    let first = match decide(&cached) {
        Ok(decision) => decision,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), member_id = %pending.member_id,
                "could not decide the ban's cascade; banning only if it has no descendants");
            return Ok(None);
        }
    };
    let mut roster_used = cached;
    let decision = match first {
        Cascade::Ordinary => return Ok(None),
        // Only a fresh read may ALLOW a cascade.
        Cascade::Allowed(..) => {
            let Some(fresh) =
                crate::river_action::fresh_roster(&config.river, &pending.room_owner).await
            else {
                return Ok(None);
            };
            let decision = match decide(&fresh) {
                Ok(decision) => decision,
                Err(_) => return Ok(None),
            };
            roster_used = fresh;
            decision
        }
        refused @ Cascade::Refused(_) => refused,
    };
    match decision {
        Cascade::Allowed(_, keys) => Ok(Some(CascadeTaken {
            keys,
            roster: roster_used,
        })),
        Cascade::Ordinary => Ok(None),
        Cascade::Refused(evidence) => {
            alarm_once(
                state,
                &pending.room_owner,
                &format!("cascade:{}", pending.marker_id()),
                crate::alarm::AlarmKind::CascadeBanRefused,
                &evidence,
                None,
            );
            Err(
                anyhow::Error::new(crate::river_action::BanNotApplied(evidence))
                    .context(crate::river_action::BanPreconditionRefused),
            )
        }
    }
}

/// Record every member a cascade ban took with it in the durable abuse record,
/// marked as cascade removals: never sponsored again, not auto-banned if they
/// return, and not counted by the inviter alert. Each carries its REAL inviter
/// (from the roster the cascade was decided on).
fn record_cascaded(state: &ModerationState, pending: &PendingBan, taken: &CascadeTaken) {
    for key in &taken.keys {
        // A key the bot already has a record for (a ban made on its own account)
        // keeps that record: the abuse record is never downgraded.
        match state.banned_key(&pending.room_owner, key) {
            Ok(Some(_)) => continue,
            Ok(None) => {}
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "could not read the banned-key record; not recording a cascaded member");
                continue;
            }
        }
        let inviter_key = taken.roster.invited_by_key.get(key).cloned();
        let record = crate::state::BannedKeyRecord {
            room_owner: pending.room_owner.clone(),
            member_id: taken
                .roster
                .label_of_key
                .get(key)
                .cloned()
                .unwrap_or_else(|| key.clone()),
            verifying_key: Some(key.clone()),
            decision_id: format!("cascade-of-{}", pending.decision_id),
            banned_at: Utc::now(),
            provisional: false,
            invited_by: inviter_key
                .as_ref()
                .and_then(|k| taken.roster.label_of_key.get(k))
                .cloned(),
            invited_by_key: inviter_key,
            cascade: true,
        };
        if let Err(error) = state.record_banned_key(&record) {
            tracing::error!(error = %format!("{error:#}"), "could not record a cascaded member");
        }
    }
}

/// How long after a ban was claimed before a member still in the room counts as
/// proof that the ban did not hold. Longer than a ban's own timeout plus the
/// time the room takes to apply it.
const REBAN_SETTLE_SECONDS: i64 = 180;

/// The marker says this member was banned, and they are being moderated again.
/// A claim records an ATTEMPT, so before honouring it for a PROVISIONAL target,
/// ask the room twice: is the member still listed on a fresh roster, and is the
/// ban absent from the room's ban list? Only then did the ban not hold (the
/// capped provisional list dropped it), and the marker is released so the ban
/// can be made again. The earlier send keeps its budget slot.
///
/// A full member's claim is NEVER released on "still listed": someone the owner
/// unbanned, re-invited or sponsored is the owner's decision, and a full
/// member's ban is not subject to the provisional list's eviction.
/// Returns whether a claim was released. An unreadable roster or ban list, or
/// an absent member, keeps the claim.
async fn release_stale_claim(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    class: crate::river_action::BanTargetClass,
) -> bool {
    if class != crate::river_action::BanTargetClass::Provisional {
        return false;
    }
    let present = match crate::river_action::target_is_present(
        &config.river,
        &pending.room_owner,
        &pending.member_id,
        pending.verifying_key.as_deref(),
    )
    .await
    {
        Ok(present) => present,
        Err(error) => {
            tracing::warn!(
                member_id = %pending.member_id,
                error = %format!("{error:#}"),
                "could not read the roster to check whether an earlier ban held; keeping the claim"
            );
            return false;
        }
    };
    if !present {
        return false;
    }
    match crate::river_action::fetch_banned_ids(&config.river, &pending.room_owner).await {
        Ok(banned) if banned.contains(&pending.member_id) => return false,
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(
                member_id = %pending.member_id,
                error = %format!("{error:#}"),
                "could not read the ban list to check whether an earlier ban held; keeping the claim"
            );
            return false;
        }
    }
    match state.release_stale_claim(pending, Utc::now(), Duration::seconds(REBAN_SETTLE_SECONDS)) {
        Ok(Some(old)) => {
            tracing::error!(
                member_id = %pending.member_id,
                earlier_decision = %old.decision_id,
                "a banned provisional member is back in the room and its ban is not on the list: the earlier ban did not hold; releasing the stale claim to ban again"
            );
            true
        }
        Ok(None) => false,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "could not release a stale ban claim");
            false
        }
    }
}

/// Ban, and handle "the room did not keep the ban" as the definite non-event it
/// is: release the claim, record it, wait briefly, claim and ban once more, and
/// alarm if that fails too. On success the banned key is recorded durably.
/// Every other error is returned untouched for the caller's existing handling.
async fn send_ban(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    target: &crate::river_action::BanTarget,
) -> Result<String> {
    // A member whose ban was just refused on a precondition is not tried again
    // until the cooldown ends: nothing in the room changed, so the same attempt
    // would be refused the same way and cost a riverctl call each time.
    if ban_cooldown_active(state, &pending.room_owner, pending.marker_id()) {
        return Err(anyhow::Error::new(crate::river_action::BanNotApplied(
            format!(
                "member {} was refused a ban on a safety precondition less than {} minutes ago; not retrying yet",
                pending.member_id,
                BAN_REFUSAL_COOLDOWN.num_minutes()
            ),
        )));
    }
    let result = send_ban_inner(config, state, pending, target).await;
    if let Err(error) = &result {
        if error
            .downcast_ref::<crate::river_action::BanPreconditionRefused>()
            .is_some()
        {
            note_ban_refused(state, pending, error);
        }
    }
    result
}

/// How long a member whose ban was refused on a safety precondition is left
/// alone before the next attempt. Each attempt costs a model call (for a ban
/// decided from a message) plus riverctl calls, and the outcome cannot change
/// until the room does, so one attempt an hour bounds a member who keeps
/// posting to a single paid call an hour, while a member whose invitees leave
/// is bannable again within the hour.
const BAN_REFUSAL_COOLDOWN: Duration = Duration::hours(1);

fn cooldown_condition(marker: &str) -> String {
    format!("ban-cooldown:{marker}")
}

/// Is this member (full key when known, else short id) inside its ban cooldown?
fn ban_cooldown_active(state: &ModerationState, room_owner: &str, marker: &str) -> bool {
    let now = Utc::now().timestamp().max(1) as u64;
    match state.inviter_alerted_count(room_owner, &cooldown_condition(marker)) {
        Ok(0) => false,
        Ok(last) => now.saturating_sub(last) < BAN_REFUSAL_COOLDOWN.num_seconds() as u64,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "could not read the ban cooldown");
            false
        }
    }
}

/// A ban was refused on a safety precondition: start the member's cooldown
/// (keyed by full key when known, else short id) and raise one alarm per member
/// per day.
fn note_ban_refused(state: &ModerationState, pending: &PendingBan, error: &anyhow::Error) {
    let now = Utc::now().timestamp().max(1) as u64;
    if let Err(write) = state.set_inviter_alerted_count(
        &pending.room_owner,
        &cooldown_condition(pending.marker_id()),
        now,
    ) {
        tracing::error!(error = %format!("{write:#}"), "could not record the ban cooldown");
    }
    alarm_once(
        state,
        &pending.room_owner,
        &format!("ban-refused:{}", pending.marker_id()),
        crate::alarm::AlarmKind::BanRefusedPrecondition,
        &format!(
            "member {} cannot be banned automatically (nothing changed in the room; the claim was released): {error:#}. A human must ban them or their invitees.",
            pending.member_id
        ),
        Some(Duration::hours(24)),
    );
}

async fn send_ban_inner(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
    target: &crate::river_action::BanTarget,
) -> Result<String> {
    use crate::river_action::{BanNotRetained, BanTargetClass};
    let expect = match target.class {
        BanTargetClass::Provisional => Some(true),
        BanTargetClass::Full => Some(false),
        BanTargetClass::Unknown => None,
    };
    // Banned by FULL KEY when it is known (from the message's author, or an
    // unambiguous roster row), so the member the cascade was decided for is the
    // member removed. A bot-owned member inside the cascade window may be banned
    // together with the members they invited; for anyone else a ban still
    // refuses a target with descendants.
    let sponsored = sponsored_record_of(state, pending);
    let ban_arg = pending
        .verifying_key
        .clone()
        .unwrap_or_else(|| pending.member_id.clone());
    let cascade = cascade_for_ban(config, state, pending, target.class).await?;
    let attempt = |arg: String, expect, allow_descendants: bool| {
        let (river, room_owner) = (&config.river, &pending.room_owner);
        async move {
            crate::river_action::ban_member_expecting(
                river,
                room_owner,
                &arg,
                expect,
                allow_descendants,
            )
            .await
        }
    };
    let mut final_target = target.clone();
    let mut final_pending = pending.clone();
    let mut used_cascade = cascade.as_ref().map(|t| CascadeTaken {
        keys: t.keys.clone(),
        roster: t.roster.clone(),
    });
    let result = match attempt(ban_arg.clone(), expect, cascade.is_some()).await {
        Err(error) if error.downcast_ref::<BanNotRetained>().is_some() => {
            tracing::warn!(
                member_id = %pending.member_id,
                error = %format!("{error:#}"),
                "the room did not keep the ban; claim released, retrying once"
            );
            // The ban was SENT, so its budget slot stays spent; only the
            // no-retry marker goes. The retry is a new send with its own row.
            if let Err(release) = state.release_claim_marker(pending) {
                tracing::error!(error = %format!("{release:#}"), "could not release the ban claim");
                return Err(error);
            }
            tokio::time::sleep(reban_retry_delay()).await;
            let mut retry = pending.clone();
            retry.decision_id = format!("{}-retry", pending.decision_id);
            let (claim, retry_target, retry_pending) =
                claim_ban_for_member(config, state, &retry).await?;
            if claim != BanClaim::Claimed {
                crate::alarm::raise(
                    crate::alarm::AlarmKind::BanNotRetained,
                    &format!(
                        "member {}: the room did not keep the ban and the retry could not be claimed ({claim:?})",
                        pending.member_id
                    ),
                );
                return Err(error);
            }
            final_target = retry_target.clone();
            final_pending = retry_pending.clone();
            let retry_expect = match retry_target.class {
                BanTargetClass::Provisional => Some(true),
                BanTargetClass::Full => Some(false),
                BanTargetClass::Unknown => None,
            };
            // The retry decides its cascade again, on a fresh roster.
            let retry_cascade =
                match cascade_for_ban(config, state, &retry_pending, retry_target.class).await {
                    Ok(decision) => decision,
                    Err(refusal) => {
                        // Nothing was sent: free this claim so the member stays
                        // bannable.
                        release_if_not_applied(state, &retry_pending, &refusal);
                        return Err(refusal);
                    }
                };
            used_cascade = retry_cascade.as_ref().map(|t| CascadeTaken {
                keys: t.keys.clone(),
                roster: t.roster.clone(),
            });
            // The retry bans the member its OWN claim names, by that key.
            let retry_arg = retry_pending
                .verifying_key
                .clone()
                .unwrap_or_else(|| retry_pending.member_id.clone());
            let second = attempt(retry_arg, retry_expect, retry_cascade.is_some()).await;
            if let Err(second_error) = &second {
                // The retry's OWN claim is the one still held; the caller only
                // knows the first.
                release_if_not_applied(state, &retry_pending, second_error);
                if second_error.downcast_ref::<BanNotRetained>().is_some() {
                    let _ = state.release_claim_marker(&retry_pending);
                    crate::alarm::raise(
                        crate::alarm::AlarmKind::BanNotRetained,
                        &format!(
                            "member {}: the room did not keep the ban on the retry either: {second_error:#}",
                            pending.member_id
                        ),
                    );
                }
            }
            second
        }
        other => other,
    };
    if result.is_ok() {
        // Recorded with what the ban that LANDED resolved (a retry's own claim
        // and class), not the first attempt's.
        let invited_by = final_target
            .invited_by
            .clone()
            .or_else(|| sponsored.map(|record| record.sponsor_member_id));
        record_banned(
            state,
            &final_pending,
            final_target.class == BanTargetClass::Provisional,
            invited_by,
            final_target.invited_by_key.clone(),
        );
        if let Some(taken) = &used_cascade {
            record_cascaded(state, &final_pending, taken);
        }
    }
    result
}

fn reban_retry_delay() -> std::time::Duration {
    if cfg!(test) {
        std::time::Duration::from_millis(5)
    } else {
        std::time::Duration::from_secs(5)
    }
}

/// Decide a provisional member's future-dated message (see the call site):
/// returns whether the member was banned. Every case is audit-recorded.
async fn future_dated_provisional(
    config: &Config,
    state: &ModerationState,
    message: &VerifiedMessage,
    target: &crate::river_action::BanTarget,
    skew_seconds: i64,
) -> bool {
    use crate::alarm::{record, AlarmKind};
    let far = skew_seconds > config.policy.provisional_future_ban_seconds;
    if !far {
        record(
            AlarmKind::FutureDatedNewcomer,
            &format!(
                "provisional member {} sent a message dated {skew_seconds}s ahead; not banned (possible wrong clock), the wrong-clock notice handling applies",
                message.author_id
            ),
        );
        return false;
    }
    record(
        AlarmKind::FutureDatedNewcomer,
        &format!(
            "provisional member {} sent a message dated {skew_seconds}s ahead, beyond the immediate-ban bound; banning",
            message.author_id
        ),
    );
    ban_provisional_without_model(config, state, message, target, "future-dated").await
}

/// Ban a provisional member at once, for `why` (a future-dated message, or the
/// newcomer fallback rule). No grace period and no model call; the same claim, budget, retry and recording as
/// every other ban. Returns whether the member was removed. Anything short of
/// that returns false and the ordinary self-delete handling goes on.
async fn ban_provisional_without_model(
    config: &Config,
    state: &ModerationState,
    message: &VerifiedMessage,
    target: &crate::river_action::BanTarget,
    why: &str,
) -> bool {
    let member_id = &message.author_id;
    let author_key = message.author_verifying_key.as_deref();
    if config.room.protected_block(member_id, author_key)
        || config.room.service_block(member_id, author_key)
    {
        return false;
    }
    if let Err(error) = crate::river_action::ban_preflight(&config.river, &message.room_owner).await
    {
        tracing::error!(
            member_id,
            error = %format!("{error:#}"),
            "ban preflight failed for a deterministic provisional ban; nothing was done"
        );
        return false;
    }
    let pending = PendingBan {
        room_owner: message.room_owner.clone(),
        member_id: member_id.clone(),
        // The message's own author key first; a roster label lookup only
        // when the reader did not supply one.
        verifying_key: message
            .author_verifying_key
            .clone()
            .or_else(|| target.verifying_key.clone()),
        decision_id: format!("{why}-{}", short_hash(&message.message_id)),
        created_at: Utc::now(),
    };
    let (claim, target, pending) = match claim_ban_with_retry(config, state, &pending).await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), why, "could not claim the deterministic provisional ban");
            return false;
        }
    };
    match claim {
        BanClaim::Claimed => {}
        BanClaim::RateLimited => {
            crate::alarm::raise(
                crate::alarm::AlarmKind::BanBudgetExhausted,
                &format!("a {why} ban of provisional member {member_id} was refused by the ban rate limit"),
            );
            return false;
        }
        BanClaim::AlreadyPending => return false,
    }
    match send_ban(config, state, &pending, &target).await {
        Ok(evidence) => {
            tracing::error!(
                member_id,
                skew_seconds = (message.author_claimed_at - message.first_observed_at).num_seconds(),
                evidence = %evidence,
                why,
                "banned a provisional member immediately, without a model call"
            );
            retract_replies_to_removed(config, state, &message.room_owner, |member| {
                member == member_id
            })
            .await;
            true
        }
        Err(error) => {
            release_if_not_applied(state, &pending, &error);
            tracing::error!(
                member_id,
                error = %format!("{error:#}"),
                "immediate deterministic ban of a provisional member failed"
            );
            false
        }
    }
}

/// Is this member already claimed for a ban? Looked up by full key (from the
/// roster) and by short id, so a claim of either form is seen.
async fn member_has_ban_claim(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    member_id: &str,
) -> Result<bool> {
    let target =
        crate::river_action::resolve_ban_target(&config.river, room_owner, member_id).await;
    state.has_pending_ban(room_owner, member_id, target.verifying_key.as_deref())
}

/// At most this many members are re-banned per pass.
const MAX_REBANS_PER_SWEEP: usize = 10;

/// A PROVISIONAL key the bot banned is listed in the room again: its ban fell
/// off the capped list. Ban it again, within the ban budget and the per-key
/// send cap, without waiting for it to offend; until then it is immune.
///
/// Never touches a full member: someone the owner unbanned, re-invited or
/// sponsored is the owner's decision, and the record of the key is cleared when
/// the key shows up as a full member. `policy.banned_key_overrides` clears a
/// key by hand. The stale marker is released only after `REBAN_SETTLE_SECONDS`,
/// and only when a fresh roster still lists the member and the room's ban list
/// does not hold the ban (`release_stale_claim`).
///
/// Returns false when it left a key undone (a ban limit, a claim still
/// settling, a failed send or read, or more keys than `MAX_REBANS_PER_SWEEP`),
/// so the caller runs it again after a backoff.
async fn reban_fallen_off(config: &Config, state: &ModerationState, roster: &RoomRoster) -> bool {
    if config.service.mode != Mode::Enforce {
        return true;
    }
    let room_owner = &config.room.owner_verifying_key;
    let mut attempted = 0usize;
    let mut finished = true;
    for (member_id, key) in &roster.verifying_keys {
        let recorded = match state.banned_key(room_owner, key) {
            Ok(Some(recorded)) => recorded,
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "could not read the banned-key record");
                finished = false;
                continue;
            }
        };
        // Removed only because of another member's cascade ban: no decision was
        // made about this key, so it is not banned on sight, only never
        // sponsored.
        if recorded.cascade {
            continue;
        }
        let overridden = config.policy.banned_key_overrides.iter().any(|k| k == key);
        // A banned key back as a full member is normally the owner's decision.
        // Not when the walk from its INVITER passes through a member the bot
        // sponsored: that is a sponsored member re-inviting a banned key, and
        // the abuse record stays. Starts at the inviter, not the key, so an
        // owner's re-invite of a once-sponsored key does not count. Off when
        // sponsorship is disabled.
        if config.sponsor.enabled && !overridden && !roster.provisional_ids.contains(member_id) {
            let inviter = roster.invited_by_key.get(key).map(String::as_str);
            match crate::sponsor::bot_owned_root(state, roster, room_owner, inviter) {
                Ok(Some(root)) => {
                    alarm_once(
                        state,
                        room_owner,
                        &format!("reinvite:{key}"),
                        crate::alarm::AlarmKind::BannedKeyReinvitedBySponsored,
                        &format!(
                            "banned key {key} (member {member_id}) is back as a full member invited through {}, a member the bot sponsored; the abuse record is kept",
                            root.member_id
                        ),
                        None,
                    );
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    // Cannot tell: keep the record, which is the safe side.
                    tracing::error!(error = %format!("{error:#}"), "could not read sponsorship records; keeping the banned-key record");
                    finished = false;
                    continue;
                }
            }
        }
        if overridden || !roster.provisional_ids.contains(member_id) {
            // Overridden by the operator, or now a full member: the owner's
            // decision stands, and the record no longer applies.
            match state.clear_banned_key(room_owner, key) {
                Ok(_) => tracing::info!(
                    member_id = %member_id,
                    overridden,
                    "banned-key record cleared; the bot will not re-ban this key"
                ),
                Err(error) => {
                    tracing::error!(error = %format!("{error:#}"), "could not clear the banned-key record")
                }
            }
            continue;
        }
        if config.room.protected_block(member_id, Some(key))
            || config.room.service_block(member_id, Some(key))
        {
            continue;
        }
        let _ = recorded;
        // The cap counts sends. A key past it is left for the retry.
        if attempted >= MAX_REBANS_PER_SWEEP {
            finished = false;
            break;
        }
        let pending = PendingBan {
            room_owner: room_owner.clone(),
            member_id: member_id.clone(),
            verifying_key: Some(key.clone()),
            decision_id: format!("reban-{}-{}", short_hash(key), Utc::now().timestamp()),
            created_at: Utc::now(),
        };
        let (claim, target, pending) = match claim_ban_for_member(config, state, &pending).await {
            Ok(result) => result,
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "could not claim a re-ban");
                finished = false;
                continue;
            }
        };
        match claim {
            BanClaim::Claimed => {}
            BanClaim::RateLimited => {
                crate::alarm::raise(
                    crate::alarm::AlarmKind::BanBudgetExhausted,
                    &format!("a re-ban of {member_id} was refused by a ban limit"),
                );
                finished = false;
                continue;
            }
            // Another ban of the key is in flight, or a stale one is still
            // settling (`REBAN_SETTLE_SECONDS`): look again later.
            BanClaim::AlreadyPending => {
                finished = false;
                continue;
            }
        }
        attempted += 1;
        match send_ban(config, state, &pending, &target).await {
            Ok(evidence) => tracing::error!(
                member_id = %member_id,
                evidence = %evidence,
                "re-banned a provisional member whose earlier ban did not hold"
            ),
            Err(error) => {
                release_if_not_applied(state, &pending, &error);
                tracing::error!(
                    member_id = %member_id,
                    error = %format!("{error:#}"),
                    "re-ban failed"
                );
                finished = false;
            }
        }
    }
    finished
}

/// Remember, under the member's full key, that the bot formally warned them.
/// It expires (`policy.warned_key_expiry_days`): a warning is not a permanent
/// mark. Automatic sponsorship reads it with its own expiry.
async fn record_warned_member(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    member_id: &str,
) {
    let target =
        crate::river_action::resolve_ban_target(&config.river, room_owner, member_id).await;
    let now = Utc::now();
    let record = crate::state::WarnedKeyRecord {
        room_owner: room_owner.to_string(),
        member_id: member_id.to_string(),
        verifying_key: target.verifying_key,
        warned_at: now,
        expires_at: now + Duration::days(config.policy.warned_key_expiry_days as i64),
    };
    match state.record_warned_key(&record) {
        Ok(()) => tracing::info!(
            member_id,
            verifying_key = record.verifying_key.as_deref().unwrap_or("unknown"),
            expires_at = %record.expires_at,
            "warned key recorded"
        ),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "could not record the warned key")
        }
    }
}

/// A ban made outside the claim path (the flagged-link deadline): the same
/// treatment of a sponsored member as `send_ban`, and the same durable abuse
/// record. The target is resolved BEFORE the ban, because afterwards the
/// roster no longer lists the member and their full key is lost.
async fn ban_unclaimed(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    member_id: &str,
    author_key: Option<&str>,
) -> Result<String> {
    let target = crate::river_action::resolve_ban_target_by(
        &config.river,
        room_owner,
        member_id,
        author_key,
    )
    .await;
    if refuse_ambiguous_target(state, room_owner, member_id, &target) {
        return Err(anyhow::Error::new(AmbiguousTarget(format!(
            "not banning {member_id}: the label is shared by two keys and the message carries no author key"
        ))));
    }
    let pending = PendingBan {
        room_owner: room_owner.to_string(),
        member_id: member_id.to_string(),
        verifying_key: target.verifying_key.clone(),
        decision_id: format!("deadline-{}", short_hash(member_id)),
        created_at: Utc::now(),
    };
    let sponsored = sponsored_record_of(state, &pending);
    let cascade = cascade_for_ban(config, state, &pending, target.class).await?;
    let result = crate::river_action::ban_member_expecting(
        &config.river,
        room_owner,
        pending.verifying_key.as_deref().unwrap_or(member_id),
        None,
        cascade.is_some(),
    )
    .await;
    if let Err(error) = &result {
        if error
            .downcast_ref::<crate::river_action::BanPreconditionRefused>()
            .is_some()
        {
            note_ban_refused(state, &pending, error);
        }
    }
    if result.is_ok() {
        if let Some(taken) = &cascade {
            record_cascaded(state, &pending, taken);
        }
        let invited_by = target
            .invited_by
            .clone()
            .or_else(|| sponsored.map(|record| record.sponsor_member_id));
        record_banned(
            state,
            &pending,
            target.class == crate::river_action::BanTargetClass::Provisional,
            invited_by,
            target.invited_by_key.clone(),
        );
    }
    result
}

/// A ban whose target the roster cannot name: no key was given and the label is
/// listed under two keys. Refused, with an alarm once per label, rather than
/// banning whichever row the label resolves to. Returns whether it refused.
fn refuse_ambiguous_target(
    state: &ModerationState,
    room_owner: &str,
    member_id: &str,
    target: &crate::river_action::BanTarget,
) -> bool {
    if !target.ambiguous {
        return false;
    }
    alarm_once(
        state,
        room_owner,
        &format!("ambiguous:{member_id}"),
        crate::alarm::AlarmKind::BanTargetAmbiguous,
        &format!("a ban of {member_id} was refused: its label is shared by two keys and the triggering message carries no author key"),
        // Raised again each day it keeps happening, not once for ever.
        Some(Duration::hours(24)),
    );
    true
}

/// Persist the full key of a member the bot banned: the durable abuse record
/// that automatic sponsorship consults, and the inviter-alert evidence.
fn record_banned(
    state: &ModerationState,
    pending: &PendingBan,
    provisional: bool,
    invited_by: Option<String>,
    invited_by_key: Option<String>,
) {
    if pending.verifying_key.is_none() {
        tracing::warn!(
            member_id = %pending.member_id,
            "banned a member whose full key the roster did not supply; recorded by short id"
        );
    }
    let record = crate::state::BannedKeyRecord {
        room_owner: pending.room_owner.clone(),
        member_id: pending.member_id.clone(),
        verifying_key: pending.verifying_key.clone(),
        decision_id: pending.decision_id.clone(),
        banned_at: Utc::now(),
        provisional,
        invited_by,
        invited_by_key,
        cascade: false,
    };
    match state.record_banned_key(&record) {
        Ok(()) => tracing::info!(
            member_id = %pending.member_id,
            verifying_key = pending.verifying_key.as_deref().unwrap_or("unknown"),
            provisional,
            "banned key recorded"
        ),
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not record the banned key"
        ),
    }
}

/// Pauses between attempts to claim a severe ban that was rate limited while the
/// roster could not be read. Each attempt reads the roster again, so a transient
/// failure that put a provisional spammer on the strict full-member limits does
/// not drop the ban.
const CLASSIFY_RETRIES: usize = 3;

fn classify_retry_delays() -> [std::time::Duration; CLASSIFY_RETRIES] {
    // The macro and not a cfg attribute: other tests cut this file's
    // production section at the first such attribute.
    if cfg!(test) {
        [std::time::Duration::from_millis(5); CLASSIFY_RETRIES]
    } else {
        [
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(15),
        ]
    }
}

/// `claim_ban_for_member`, retrying a rate-limited claim whose limits came from
/// an unreadable roster (`BanTargetClass::Unknown`). A rate limit on a target the
/// roster classified is a real limit and is returned as is.
async fn claim_ban_with_retry(
    config: &Config,
    state: &ModerationState,
    pending: &PendingBan,
) -> Result<(BanClaim, crate::river_action::BanTarget, PendingBan)> {
    let delays = classify_retry_delays();
    let mut delays = delays.iter();
    loop {
        let (claim, target, keyed) = claim_ban_for_member(config, state, pending).await?;
        if claim == BanClaim::RateLimited
            && target.class == crate::river_action::BanTargetClass::Unknown
        {
            if let Some(delay) = delays.next() {
                tracing::warn!(
                    member_id = %pending.member_id,
                    "ban rate limited under full-member limits because the roster was unreadable; retrying"
                );
                tokio::time::sleep(*delay).await;
                continue;
            }
        }
        return Ok((claim, target, keyed));
    }
}

/// Free the one-shot claim when the ban provably changed nothing in the room,
/// so one early lookup failure cannot disable moderation of that member for good.
fn release_if_not_applied(state: &ModerationState, pending: &PendingBan, error: &anyhow::Error) {
    if error
        .downcast_ref::<crate::river_action::BanNotApplied>()
        .is_none()
    {
        return;
    }
    match state.release_ban(pending) {
        Ok(()) => tracing::warn!(
            member_id = %pending.member_id,
            "ban changed nothing in the room; claim released, member remains bannable"
        ),
        Err(release) => tracing::error!(
            member_id = %pending.member_id,
            error = %format!("{release:#}"),
            "could not release the ban claim"
        ),
    }
}

/// Returns whether the member was actually removed. `Ok(false)` covers every
/// refusal (protected member, changed or deleted trigger, failed preflight, a
/// ban already claimed, the rate limits) as well as a failed ban.
async fn enforce_severe_ban(
    config: &Config,
    state: &ModerationState,
    audit: &AuditLog,
    decision: &DecisionAuditRecord,
) -> Result<bool> {
    let member_id = &decision.trigger.author_id;
    // A protection: holds on a pinned key or a configured label, even when
    // the label is shared or the key is unknown.
    let protected = config
        .room
        .protected_block(member_id, decision.trigger.author_verifying_key.as_deref());
    if protected {
        tracing::error!(
            decision_id = %decision.decision_id,
            member_id,
            "automatic ban refused for protected identity"
        );
        return Ok(false);
    }

    if !state.message_is_current(
        &decision.room_owner,
        &decision.trigger.message_id,
        member_id,
        &decision.classified_content_hash,
    )? {
        let record = ban_record(decision, AuditOutcome::RefusedChangedOrDeletedMessage, None);
        audit.append_ban(
            &record,
            config.audit.max_context_messages,
            config.audit.max_message_bytes,
        )?;
        tracing::warn!(
            decision_id = %decision.decision_id,
            member_id,
            "automatic ban refused because trigger changed or was deleted"
        );
        return Ok(false);
    }

    let pending = PendingBan {
        // The ban targets the key that signed the triggering message, never a
        // key looked up from its 40-bit label.
        verifying_key: decision.trigger.author_verifying_key.clone(),
        room_owner: decision.room_owner.clone(),
        member_id: member_id.clone(),
        decision_id: decision.decision_id.clone(),
        created_at: Utc::now(),
    };
    // BEFORE the claim, not after. `claim_ban` writes a marker that is kept
    // unless the ban provably changed nothing (`release_if_not_applied`), so a
    // failure after it can disable automatic moderation for that member for
    // good. The preflight is read-only, so failing here costs nothing and the
    // next finding retries.
    if let Err(error) =
        crate::river_action::ban_preflight(&config.river, &decision.room_owner).await
    {
        let error_text = format!("{error:#}");
        let record = ban_record(decision, AuditOutcome::Failed, Some(error_text.clone()));
        audit.append_ban(
            &record,
            config.audit.max_context_messages,
            config.audit.max_message_bytes,
        )?;
        tracing::error!(
            decision_id = %decision.decision_id,
            member_id,
            error = %error_text,
            "ban preflight failed; no claim consumed, this member remains bannable"
        );
        return Ok(false);
    }

    // A member whose ban was just refused on a safety precondition is not
    // claimed or sent again until the cooldown ends: the outcome cannot change
    // and each attempt would write Pending and Failed audit rows. The message was
    // still classified and its other actions (warning, nudge) are unaffected.
    if ban_cooldown_active(state, &decision.room_owner, pending.marker_id()) {
        tracing::warn!(
            decision_id = %decision.decision_id,
            member_id,
            "ban not attempted: this member's last ban was refused on a precondition and is cooling down"
        );
        return Ok(false);
    }
    let (claim, ban_target, keyed) = match claim_ban_with_retry(config, state, &pending).await {
        Ok(claimed) => claimed,
        // The label names two keys and the message carries none: nothing is
        // banned. Alarmed once a day; audited as failed.
        Err(error) if error.downcast_ref::<AmbiguousTarget>().is_some() => {
            let record = ban_record(decision, AuditOutcome::Failed, Some(format!("{error:#}")));
            audit.append_ban(
                &record,
                config.audit.max_context_messages,
                config.audit.max_message_bytes,
            )?;
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    // From here on the marker is the one keyed by the full key.
    let pending = keyed;
    match claim {
        BanClaim::AlreadyPending => {
            tracing::warn!(
                decision_id = %decision.decision_id,
                member_id,
                "automatic ban suppressed because this member was already claimed"
            );
            return Ok(false);
        }
        BanClaim::RateLimited => {
            crate::alarm::raise(
                crate::alarm::AlarmKind::BanBudgetExhausted,
                &format!(
                    "a ban of member {member_id} was refused by the ban rate limit; the member stays in the room"
                ),
            );
            let record = ban_record(decision, AuditOutcome::RateLimited, None);
            audit.append_ban(
                &record,
                config.audit.max_context_messages,
                config.audit.max_message_bytes,
            )?;
            tracing::error!(
                decision_id = %decision.decision_id,
                member_id,
                "automatic ban rate limited; human action required"
            );
            return Ok(false);
        }
        BanClaim::Claimed => {}
    }

    // Sync the complete reason, trigger, context, member ID and model evidence
    // before the first external write. A crash or ambiguous timeout is never
    // retried automatically because the persistent claim already exists. Only a
    // ban that provably sent nothing releases it.
    let pending_record = ban_record(decision, AuditOutcome::Pending, None);
    audit.append_ban(
        &pending_record,
        config.audit.max_context_messages,
        config.audit.max_message_bytes,
    )?;

    let mut executed = false;
    match send_ban(config, state, &pending, &ban_target).await {
        Ok(result) => {
            let record = ban_record(decision, AuditOutcome::Executed, Some(result));
            audit.append_ban(
                &record,
                config.audit.max_context_messages,
                config.audit.max_message_bytes,
            )?;
            tracing::error!(
                decision_id = %decision.decision_id,
                member_id,
                category = ?decision.verifier.as_ref().unwrap_or(&decision.classifier).category,
                "automatic severe-harm ban executed"
            );
            retract_replies_to_removed(config, state, &decision.room_owner, |member| {
                member == member_id
            })
            .await;
            executed = true;
        }
        Err(error) => {
            let error_text = format!("{error:#}");
            // BEFORE the audit write: if that write fails its `?` returns, and a
            // claim spent by a ban that changed nothing would stay spent.
            release_if_not_applied(state, &pending, &error);
            let record = ban_record(decision, AuditOutcome::Failed, Some(error_text.clone()));
            audit.append_ban(
                &record,
                config.audit.max_context_messages,
                config.audit.max_message_bytes,
            )?;
            tracing::error!(
                decision_id = %decision.decision_id,
                member_id,
                error = %error_text,
                "automatic ban failed or was refused; it is not retried unless it changed nothing"
            );
        }
    }
    Ok(executed)
}

fn ban_record(
    decision: &DecisionAuditRecord,
    outcome: AuditOutcome,
    river_result: Option<String>,
) -> BanAuditRecord {
    let verifier_cost = decision.verifier_cost_microusd.unwrap_or(0);
    BanAuditRecord {
        schema_version: AUDIT_SCHEMA_VERSION,
        decision_id: decision.decision_id.clone(),
        recorded_at: Utc::now(),
        room_owner: decision.room_owner.clone(),
        outcome,
        normalized_reason: format!(
            "{:?}: {}",
            decision.classifier.category, decision.classifier.reason
        ),
        trigger: decision.trigger.clone(),
        context: decision.context.clone(),
        temporal_signals: decision.temporal_signals.clone(),
        warning_history: Vec::new(),
        model: ModelEvidence {
            model: format!(
                "{} + {}",
                decision.classifier_model,
                decision
                    .verifier_model
                    .as_deref()
                    .unwrap_or("missing-verifier")
            ),
            prompt_version: format!("{POLICY_VERSION}+{}", crate::room_policy::prompt_hash()),
            classifier_request_id: request_id("classifier", &decision.trigger),
            classifier: decision.classifier.clone(),
            verifier_request_id: decision
                .verifier
                .as_ref()
                .map(|_| request_id("verifier", &decision.trigger)),
            verifier: decision.verifier.clone(),
            reserved_microusd: decision
                .classifier_cost_microusd
                .saturating_add(verifier_cost),
            actual_microusd: Some(
                decision
                    .classifier_cost_microusd
                    .saturating_add(verifier_cost),
            ),
        },
        membership: MembershipEvidence {
            target_member_id: decision.trigger.author_id.clone(),
            target_verifying_key: None,
            target_nickname: decision.trigger.nickname.clone(),
            first_observed_at: decision.tenure.first_observed_at,
            observation_count: decision.tenure.observation_count,
            active_days: decision.tenure.active_days,
            bootstrapped_as_existing: decision.tenure.bootstrapped_as_existing,
            invited_by_member_id: None,
            ancestor_member_ids: Vec::new(),
            // `riverctl --require-no-descendants` independently verifies this
            // from fresh state before signing. Its success/refusal is retained
            // verbatim in river_result.
            descendant_member_ids: Vec::new(),
        },
        classified_content_hash: decision.classified_content_hash.clone(),
        river_result,
    }
}

fn report_abuse_decision(
    config: &Config,
    message: &VerifiedMessage,
    context: Vec<VerifiedMessage>,
    tenure: crate::membership::MemberTenure,
    recent_reports: usize,
) -> DecisionAuditRecord {
    let decision = crate::verdict::Decision {
        action: Action::Ban,
        category: Category::Abuse,
        reason: format!("Report flooding: {recent_reports} negative reports in one minute."),
        about_nickname: false,
    };
    DecisionAuditRecord {
        schema_version: DECISION_AUDIT_SCHEMA_VERSION,
        decision_id: short_hash(&format!(
            "report-abuse:{}:{}",
            message.room_owner, message.author_id
        )),
        recorded_at: Utc::now(),
        mode: config.service.mode,
        room_owner: message.room_owner.clone(),
        trigger: message.clone(),
        context,
        temporal_signals: temporal_signals(message, &[]),
        tenure,
        classifier_model: "report-abuse-guard".into(),
        verifier_model: None,
        classifier: decision,
        verifier: None,
        classifier_prompt_tokens: 0,
        classifier_completion_tokens: 0,
        classifier_cost_microusd: 0,
        verifier_prompt_tokens: None,
        verifier_completion_tokens: None,
        verifier_cost_microusd: None,
        classifier_latency_ms: 0,
        verifier_latency_ms: None,
        day_cost_microusd: 0,
        month_cost_microusd: 0,
        newcomer_day_cost_microusd: 0,
        newcomer_month_cost_microusd: 0,
        total_day_cost_microusd: 0,
        total_month_cost_microusd: 0,
        decided_action: Action::Ban,
        classified_content_hash: message.content_hash(),
        second_opinion_note: None,
    }
}

fn schedule_warning_if_eligible(
    config: &Config,
    state: &ModerationState,
    message: &VerifiedMessage,
    decision_id: &str,
    category: Category,
    action: Action,
    about_nickname: bool,
) -> Result<()> {
    if let Some(activation_at) = config.service.activation_at {
        if message.first_observed_at < activation_at {
            return Ok(());
        }
    }
    let action = match action {
        Action::Nudge => LowSeverityAction::Nudge,
        Action::Warn => LowSeverityAction::FormalWarning,
        // A ban is delivered by `enforce_severe_ban`, not queued here.
        Action::Allow | Action::Ban => return Ok(()),
    };
    let pending = PendingLowSeverity {
        policy_version: POLICY_VERSION.to_owned(),
        decision_id: decision_id.to_owned(),
        room_owner: message.room_owner.clone(),
        target_message_id: message.message_id.clone(),
        target_member_id: message.author_id.clone(),
        classified_content_hash: message.content_hash(),
        classified_nickname: crate::impersonation::comparable(&message.nickname),
        display_nickname: message.nickname.clone(),
        about_nickname,
        action,
        category,
        created_at: message.first_observed_at,
        execute_after: if config.service.mode == Mode::Enforce {
            message.first_observed_at
        } else {
            message.first_observed_at
                + Duration::seconds(config.policy.low_severity_grace_seconds as i64)
        },
        cancelled_by_member_id: None,
        completed_at: None,
        outcome: None,
        reply_message_id: None,
        reply_retracted_at: None,
    };
    let scheduled = state.schedule_low_severity(&pending)?;
    tracing::info!(
        decision_id,
        member_id = %message.author_id,
        message_hash = %short_hash(&message.message_id),
        scheduled,
        execute_after = %pending.execute_after,
        "low-severity public action considered"
    );
    Ok(())
}

/// Detect a markdown image embed.
///
/// River renders message text as GFM markdown with raw HTML escaped
/// (`allow_dangerous_html = false`), so `<img>` cannot be injected directly and
/// the only route to a rendered image is markdown syntax: `![alt](url)` inline,
/// or `![alt][ref]` reference style. `url` may be a `data:` URI, so matching on
/// the syntax rather than on any host list is what actually covers the vector.
///
/// Deliberately slightly broad. A false positive costs the author a one-minute
/// deletion window, not an instant ban, whereas a miss puts arbitrary imagery in
/// front of the whole room.
fn contains_embedded_image(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut index = 0;
    while let Some(offset) = content[index..].find("![") {
        let start = index + offset + 2;
        if let Some(close) = content[start..].find(']') {
            let after = start + close + 1;
            if matches!(bytes.get(after), Some(b'(') | Some(b'[')) {
                return true;
            }
            index = after;
        } else {
            break;
        }
    }
    false
}

/// Detect a leaked River invitation link.
///
/// River invitation links (`freenet:<owner-key>/?invitation=<code>`) embed a
/// real, usable member keypair, generated one-time and meant for exactly one
/// person -- see the Invite Member modal's own notice: "Each invitation
/// creates a unique identity and is good for exactly one person." Posting one
/// publicly hands that identity to anyone reading the room. Each claimant CAN
/// use it -- it keeps working for all of them -- but they all share the one
/// identity, appear as the same member, and a ban on that identity removes
/// everyone who claimed it (a posted invitation link invites exactly this).
///
/// Matched on the literal query parameter rather than a full URL parser: the
/// parameter is the entire signal (an ordinary message could not otherwise
/// contain it by coincidence), and the invitation CODE itself is exactly the
/// secret that must never be logged or echoed back, so this deliberately does
/// not parse or capture it.
fn contains_leaked_invitation(content: &str) -> bool {
    content.contains("?invitation=")
}

/// The flagged site a message links to, if any.
///
/// Matched on the link forms in `LINK_PREFIXES`, so a markdown link, a share
/// link, a local or public gateway URL and a deep link to one thread are all
/// caught. The ID must be followed by a non-alphanumeric character or the end
/// of the text, since a 43-character ID prefixes other valid 44-character ones.
///
/// A bare ID is deliberately NOT matched. The text passed in is the author's
/// own (`VerifiedMessage::author_text`): reported mention spans are masked.
fn flagged_site_link<'a>(content: &str, sites: &'a [FlaggedSite]) -> Option<&'a FlaggedSite> {
    sites
        .iter()
        .find(|site| links_contract(content, &site.contract_id))
}

/// End an offence without removal: take its notice down and clear the record,
/// if it is still the same offence.
async fn withdraw_offence(
    config: &Config,
    state: &ModerationState,
    pending: &PendingTimestampEnforcement,
) {
    if let Some(warning_id) = pending.warning_message_id.as_deref() {
        if let Err(error) = delete_own_message(&config.river, &pending.room_owner, warning_id).await
        {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not retract a withdrawn offence's notice"
            );
        }
    }
    if let Err(error) = state.clear_timestamp_enforcement_if_same(pending) {
        tracing::error!(
            error = %format!("{error:#}"),
            "could not clear a withdrawn offence's record"
        );
    }
}

/// What precedes a contract ID in every form of link River makes clickable
/// (river `ui/src/util/share_link.rs`) or a gateway serves: `freenet:<id>`,
/// `freenet://<id>`, `https://freenet.org/open#<id>` (or `/open/#`), and
/// `.../contract/web/<id>`. Compared case-insensitively, as River does for
/// the scheme. Each, with a 43-character ID, is at least 51 characters.
const LINK_PREFIXES: [&str; 5] = [
    "freenet:",
    "freenet://",
    "freenet.org/open#",
    "freenet.org/open/#",
    "contract/web/",
];

/// Whether `content` links the contract `id` in one of the `LINK_PREFIXES`
/// forms. The ID itself is compared exactly: base58 is case-sensitive.
fn links_contract(content: &str, id: &str) -> bool {
    content.match_indices(id).any(|(at, _)| {
        let before = content[..at].to_ascii_lowercase();
        // The ID must end there too: a 43-character ID is a prefix of some
        // other, valid 44-character one.
        let ends = content[at + id.len()..]
            .chars()
            .next()
            .is_none_or(|next| !next.is_ascii_alphanumeric());
        // And the prefix must start one. River's own link scanner accepts a
        // scheme anywhere not glued to a letter or digit (so `_freenet:<id>_`
        // in italics is a working link), and the same is required here; a
        // hostname must also not be part of a longer one (`notfreenet.org`,
        // `sub.freenet.org`).
        let starts = |prefix: &str| {
            before.ends_with(prefix)
                && before[..before.len() - prefix.len()]
                    .chars()
                    .next_back()
                    .is_none_or(|c| {
                        !(c.is_ascii_alphanumeric()
                            || (prefix.starts_with("freenet.org") && matches!(c, '.' | '-' | '_')))
                    })
        };
        ends && LINK_PREFIXES.iter().any(|prefix| starts(prefix))
    })
}

/// Whether `message` is the earliest message observed from its author, which is
/// where River's join notice sits. By observation time rather than by count, so
/// a spam report on the join notice (which observes its author again) or a later
/// post handled first does not make the join notice look like a later message.
/// A member already present when the registry was bootstrapped has no join
/// notice in view.
///
/// The tenure alone is not enough while messages are processed concurrently: a
/// later message handled first is, for that moment, the earliest the tenure has
/// seen. `earlier_in_history` (an earlier message from the author in the room
/// history, which is recorded in observation order before anything is
/// processed) settles it; a message old enough to have left the history is
/// long since in the tenure.
fn is_first_message(
    message: &VerifiedMessage,
    tenure: &crate::membership::MemberTenure,
    earlier_in_history: bool,
) -> bool {
    !tenure.bootstrapped_as_existing
        && !earlier_in_history
        && message.first_observed_at <= tenure.first_observed_at
}

/// How far ahead River's automatic join notice may be dated and still be
/// exempt: a device clock or time zone that is wrong by up to a day.
const MAX_JOIN_NOTICE_SKEW_SECONDS: i64 = 24 * 3600;

/// Which self-delete rule a message trips, if any, or `None` for River's
/// automatic join notice.
///
/// The join notice is written by the joining client, not by the member, and is
/// stamped with that client's clock. A newcomer whose device clock runs a minute
/// or two fast produced a future-dated one, and the future-timestamp rule then
/// warned, warned again, and removed them about four minutes after joining
/// (USERAP22 USERAQ22 USERAN22). Removal
/// after warnings is justified for a message the member posts, which sticks to
/// the bottom of the room; it is not for a notice they did not write. Their own
/// posts are still judged, clock included.
///
/// Nothing in the message proves River wrote it: any member can type "joined
/// the room". So the exemption is bounded to where a real notice can be: the
/// member's FIRST observed message (River writes it once, on joining), dated
/// no more than `MAX_JOIN_NOTICE_SKEW_SECONDS` ahead (a wrong time zone, not a
/// pin meant to last). A typed copy later on, or one dated further ahead, is
/// judged like any other post.
fn self_delete_reason_of(
    message: &VerifiedMessage,
    claimed_skew_seconds: i64,
    policy: &crate::config::PolicyConfig,
    check_flagged: bool,
    first_message: bool,
) -> Option<SelfDeleteReason> {
    if first_message
        && is_routine_join_notice(message)
        && claimed_skew_seconds <= MAX_JOIN_NOTICE_SKEW_SECONDS
    {
        return None;
    }
    self_delete_reason(
        &message.author_text(),
        claimed_skew_seconds,
        policy,
        check_flagged,
    )
}

/// Which self-delete rule a message trips, if any. First match wins, so a
/// message is tracked under one reason at a time; a flagged link behind an
/// earlier reason is picked up once that reason resolves
/// (`follow_up_flagged_links`).
fn self_delete_reason(
    content: &str,
    claimed_skew_seconds: i64,
    policy: &crate::config::PolicyConfig,
    check_flagged: bool,
) -> Option<SelfDeleteReason> {
    if claimed_skew_seconds > policy.future_timestamp_seconds {
        Some(SelfDeleteReason::FutureTimestamp)
    } else if contains_embedded_image(content) {
        Some(SelfDeleteReason::EmbeddedImage)
    } else if contains_leaked_invitation(content) {
        Some(SelfDeleteReason::LeakedInvitation)
    } else if check_flagged && flagged_site_link(content, &policy.flagged_sites).is_some() {
        Some(SelfDeleteReason::FlaggedSiteLink)
    } else {
        None
    }
}

/// Whether a flagged-site offence still needs its author to act, judged from
/// the room as it is now: the message is listed, is still the member's, and
/// its current text still links a site on the list as it stands now.
///
/// Deliberately not local state. A deletion made during a reader stall or a
/// restart never reaches local state, and the rule's posters are presumed
/// innocent; a missed deletion must never become a removal (see `message_is_present_live`). The list is the whole room,
/// not the newest 100, so a message missing from it is gone from view.
fn flagged_link_standing_live(
    listed: &[LiveMessage],
    message_id: &str,
    member_id: &str,
    sites: &[FlaggedSite],
) -> bool {
    listed
        .iter()
        .find(|message| message.message_id == message_id)
        .is_some_and(|message| {
            message.author == member_id
                && flagged_site_link(&message.author_text(), sites).is_some()
        })
}

/// `member_id`'s messages still in the room that link a flagged site, oldest
/// first.
fn flagged_messages_of<'a>(
    listed: &'a [LiveMessage],
    member_id: &'a str,
    sites: &'a [FlaggedSite],
) -> impl Iterator<Item = &'a str> + 'a {
    listed
        .iter()
        .filter(move |message| {
            message.author == member_id
                && flagged_site_link(&message.author_text(), sites).is_some()
        })
        .map(|message| message.message_id.as_str())
}

/// Whether the flagged-link rule asks this message's author at all: only an
/// ordinary member's own fresh message (see `process_message`).
fn asks_for_flagged_links(is_report: bool, is_deputy: bool, is_protected: bool) -> bool {
    !is_report && !is_deputy && !is_protected
}

/// Whether a resolved offence should be followed by a look for the member's
/// next flagged link. Every message-based reason can hide one (a message is
/// tracked under its first matching reason only). A reaction is not followed
/// up: its record shares the reacted-to message's key, which can delay a
/// flagged record on that message, a residual the threat model records.
fn follows_up(reason: SelfDeleteReason) -> bool {
    reason != SelfDeleteReason::BadReaction
}

/// Whether a deadline may end in removal. A flagged link is presumed innocent,
/// so it needs proof that both notices reached the room: a notice whose send
/// failed leaves no ID (riverctl returns one for every successful send since
/// 0.2.8), and `final_notice_sent` is set only once the final one is sent.
fn removal_permitted(pending: &PendingTimestampEnforcement) -> bool {
    pending.reason != SelfDeleteReason::FlaggedSiteLink
        || (pending.warning_message_id.is_some() && pending.final_notice_sent)
}

/// Every notice to take down when a member is removed: the one for the offence
/// that removed them, and any other still standing against them.
fn notices_to_retract(
    standing: &[PendingTimestampEnforcement],
    own: &PendingTimestampEnforcement,
) -> std::collections::BTreeSet<String> {
    standing
        .iter()
        .chain(std::iter::once(own))
        .filter_map(|record| record.warning_message_id.clone())
        .collect()
}

/// The record a new message-based offence starts with, and its first notice.
/// `None` for a reaction, which `begin_reaction_enforcement` answers.
fn build_pending(
    reason: SelfDeleteReason,
    message: &VerifiedMessage,
    warned_at: DateTime<Utc>,
    claimed_skew_seconds: i64,
    policy: &crate::config::PolicyConfig,
) -> Option<(PendingTimestampEnforcement, &'static str)> {
    let (grace_seconds, ban_grace_seconds, warning_text) = self_delete_stage(reason, policy)?;
    let pending = PendingTimestampEnforcement {
        reason,
        room_owner: message.room_owner.clone(),
        member_id: message.author_id.clone(),
        target_message_id: message.message_id.clone(),
        target_content_hash: message.content_hash(),
        warning_message_id: None,
        claimed_skew_seconds,
        reaction_emoji: None,
        warned_at,
        enforce_after: warned_at + Duration::seconds(grace_seconds as i64),
        escalated: false,
        ban_after: ban_grace_seconds.map(|secs| warned_at + Duration::seconds(secs as i64)),
        final_notice_sent: false,
    };
    Some((pending, warning_text))
}

/// How far before a resolved offence a further flagged link may have been
/// posted and still be followed up. Bounds the follow-up to what the member
/// posted around the offence they just answered, rather than reaching back
/// through the whole room to a post from before the site was listed.
const FOLLOW_UP_LOOKBACK: Duration = Duration::hours(1);

/// How soon a flagged-link deadline is tried again when the room could not be
/// read. Only reading is retried; a notice never is.
const FLAGGED_RETRY_DELAY: Duration = Duration::minutes(5);

/// How long past its last deadline a flagged-link offence is retried while the
/// room cannot be read, before it is withdrawn.
const FLAGGED_MAX_AGE: Duration = Duration::days(1);

/// Unannounced time added to a flagged link's final window before the removal
/// read. The read is the moderator's own node's copy of the room, and a
/// deletion made at the last minute can take this long to reach it.
const FLAGGED_REMOVAL_SLACK: Duration = Duration::minutes(5);

/// After one of a member's self-delete offences resolves, start a notice for
/// the next flagged-site link they still have standing, if any.
///
/// A member gets one flagged-link notice cycle at a time (see
/// `schedule_timestamp_enforcement`), and a message carrying an earlier
/// reason as well is tracked under that reason only. Without this, deleting
/// the first link, or editing only the image out of a message that also links
/// a flagged site, would leave a link standing with nothing tracking it.
///
/// Only links first seen no earlier than `FOLLOW_UP_LOOKBACK` before the
/// resolved offence's message are taken up, and never a deputy's or protected
/// member's, matching who the rule asks in the first place.
async fn follow_up_flagged_links(
    config: &Config,
    state: &ModerationState,
    roster: &tokio::sync::RwLock<RoomRoster>,
    room_owner: &str,
    member_id: &str,
    resolved: (&str, DateTime<Utc>),
) {
    // Each follow-up lists the whole room, and the delete handler spawns them
    // per deletion, so they are serialized rather than allowed to pile up.
    static FOLLOW_UPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    if config.service.mode != Mode::Enforce || config.policy.flagged_sites.is_empty() || {
        let roster = roster.read().await;
        config.room.protected_block(member_id, None) || roster.deputies.contains(member_id)
    } {
        return;
    }
    let Ok(_permit) = FOLLOW_UPS.acquire().await else {
        return;
    };
    // Anchored on when the resolved offence's message was first seen, not on
    // when its notice went out: a follow-up's notice is always "now", so
    // anchoring on it would let the window drift past links a member posted
    // in one burst.
    let (resolved_message_id, resolved_warned_at) = resolved;
    let anchor = state
        .first_observed_at(room_owner, resolved_message_id)
        .ok()
        .flatten()
        .unwrap_or(resolved_warned_at)
        .min(resolved_warned_at);
    let listed = match list_room_messages_live(&config.river, room_owner).await {
        Ok(listed) => listed,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id,
                "could not read the room to look for further flagged links"
            );
            return;
        }
    };
    let since = anchor - FOLLOW_UP_LOOKBACK;
    for message_id in flagged_messages_of(&listed, member_id, &config.policy.flagged_sites) {
        let message = match state.current_message(room_owner, message_id, member_id) {
            Ok(Some(message)) => message,
            // Not in local state (deleted a moment ago, or never recorded):
            // try the member's next one.
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "could not read a further flagged link");
                return;
            }
        };
        if message.first_observed_at < since {
            continue;
        }
        // At most one is taken up: the per-member reservation refuses the
        // rest, without posting anything, until this one resolves.
        if let Err(error) = begin_self_delete_enforcement(
            config,
            state,
            &message,
            0,
            SelfDeleteReason::FlaggedSiteLink,
        )
        .await
        {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id,
                "failed to start enforcement for a further flagged link"
            );
        }
    }
}

/// The first deadline, the ban deadline if the reason has a second notice,
/// and the first notice's text, for a message-based reason. `None` for
/// `BadReaction`, which is answered by `begin_reaction_enforcement`.
fn self_delete_stage(
    reason: SelfDeleteReason,
    policy: &crate::config::PolicyConfig,
) -> Option<(u64, Option<u64>, &'static str)> {
    match reason {
        SelfDeleteReason::FutureTimestamp => Some((
            policy.future_timestamp_grace_seconds,
            Some(policy.future_timestamp_ban_grace_seconds),
            crate::warnings::FUTURE_TIMESTAMP_WARNING,
        )),
        SelfDeleteReason::EmbeddedImage => Some((
            policy.embedded_image_grace_seconds,
            None,
            crate::warnings::EMBEDDED_IMAGE_WARNING,
        )),
        SelfDeleteReason::LeakedInvitation => Some((
            policy.leaked_invitation_grace_seconds,
            None,
            crate::warnings::LEAKED_INVITATION_WARNING,
        )),
        SelfDeleteReason::FlaggedSiteLink => Some((
            policy.flagged_site_grace_seconds,
            Some(policy.flagged_site_ban_grace_seconds),
            crate::warnings::flagged_site_warning(window_minutes(
                policy.flagged_site_grace_seconds,
            )),
        )),
        SelfDeleteReason::BadReaction => None,
    }
}

/// The final notice for a reason with a second notice, and the least time it
/// must leave before removal: the window that notice states, plus
/// `FLAGGED_REMOVAL_SLACK` for a flagged link. `None` for a
/// reason with a single deadline.
fn escalation_stage(
    reason: SelfDeleteReason,
    policy: &crate::config::PolicyConfig,
) -> Option<(Duration, &'static str)> {
    let (window, text) = match reason {
        SelfDeleteReason::FutureTimestamp => (
            policy
                .future_timestamp_ban_grace_seconds
                .saturating_sub(policy.future_timestamp_grace_seconds),
            crate::warnings::FUTURE_TIMESTAMP_STERN_WARNING,
        ),
        SelfDeleteReason::FlaggedSiteLink => {
            let window = policy
                .flagged_site_ban_grace_seconds
                .saturating_sub(policy.flagged_site_grace_seconds);
            (
                window,
                crate::warnings::flagged_site_final_warning(window_minutes(window)),
            )
        }
        SelfDeleteReason::EmbeddedImage
        | SelfDeleteReason::LeakedInvitation
        | SelfDeleteReason::BadReaction => return None,
    };
    let slack = if reason == SelfDeleteReason::FlaggedSiteLink {
        FLAGGED_REMOVAL_SLACK
    } else {
        Duration::zero()
    };
    Some((Duration::seconds(window as i64) + slack, text))
}

/// Whole minutes in the window between two deadlines, for a notice that
/// states it. `Config::validate` makes both flagged-site windows whole minutes.
fn window_minutes(seconds: u64) -> u64 {
    seconds / 60
}

/// Warn the author of a message that must be self-deleted, and queue the
/// deadline.
///
/// Only the author can delete a message, so asking is the only remedy available
/// short of removing the account.
async fn begin_self_delete_enforcement(
    config: &Config,
    state: &ModerationState,
    message: &VerifiedMessage,
    claimed_skew_seconds: i64,
    reason: SelfDeleteReason,
) -> Result<()> {
    // A message the deterministic rules flag is not clean, whatever a model
    // later says of it (sponsorship reads this).
    record_message_judgment(
        state,
        message,
        &format!("self-delete-{}", short_hash(&message.message_id)),
        JudgedAs::Flagged,
    );
    // `ban_grace_seconds` is `Some` for a reason that gets a final notice
    // before enforcement (see `timestamp_enforcement_loop`). For every other
    // reason `enforce_after` IS the ban deadline and `ban_after` stays `None`.
    //
    // Reactions take `begin_reaction_enforcement`: the notice is a top-level
    // mention rather than a reply, because a reaction has no message of its
    // own. Reaching here means a caller routed the wrong way; refuse rather
    // than post a reply naming the wrong person.
    let Some((pending, warning_text)) = build_pending(
        reason,
        message,
        Utc::now(),
        claimed_skew_seconds,
        &config.policy,
    ) else {
        anyhow::bail!("reaction offences must use begin_reaction_enforcement")
    };
    // Reserve BEFORE sending, so a redelivery cannot warn the same message
    // twice, and so a crash between send and store cannot re-warn on restart.
    if !state.schedule_timestamp_enforcement(&pending)? {
        return Ok(());
    }
    if reason == SelfDeleteReason::FlaggedSiteLink {
        // The site's name goes to the log only; the notice never names it.
        // Logged once per offence, after the reservation, not per redelivery.
        tracing::warn!(
            member_id = %message.author_id,
            message_id = %message.message_id,
            site = flagged_site_link(&message.author_text(), &config.policy.flagged_sites)
                .map_or("", |site| site.name.as_str()),
            "message links a flagged site"
        );
    }
    if config.service.mode != Mode::Enforce {
        tracing::info!(
            member_id = %message.author_id,
            ?reason,
            "self-delete offence observed; no action outside enforce mode"
        );
        return Ok(());
    }
    let warning_message_id = send_fixed_reply(
        &config.river,
        &message.room_owner,
        &message.message_id,
        warning_text,
    )
    .await?;
    // Re-store with the warning's own ID so it can be retracted later. An older
    // riverctl returns None, in which case the warning simply stays put.
    let stored = PendingTimestampEnforcement {
        warning_message_id,
        ..pending
    };
    // One transaction, checked against the offence this call reserved, so a
    // concurrent reservation cannot slip in between a clear and a re-store and
    // send a second notice that would then be orphaned.
    let stored_ok = match state.advance_timestamp_enforcement(&stored) {
        Ok(stored_ok) => stored_ok,
        Err(error) => {
            // The notice is in the room but its ID could not be recorded, so
            // nothing could ever take it down. For a flagged link, whose
            // deadline is then withdrawn rather than enforced, take it down
            // now. Not for other reasons: their deadline still removes the
            // member, who must at least have the notice in front of them.
            if let Some(warning_id) = stored
                .warning_message_id
                .as_deref()
                .filter(|_| stored.reason == SelfDeleteReason::FlaggedSiteLink)
            {
                if let Err(retract_error) =
                    delete_own_message(&config.river, &stored.room_owner, warning_id).await
                {
                    tracing::error!(
                        error = %format!("{retract_error:#}"),
                        "could not retract a notice whose ID could not be stored"
                    );
                }
            }
            return Err(error);
        }
    };
    if !stored_ok {
        // The author deleted the message while the notice was being sent: the
        // delete handler took the record before it knew the notice's ID. Take
        // the notice down here, or it stays forever replying to nothing.
        if let Some(warning_id) = stored.warning_message_id.as_deref() {
            if let Err(error) =
                delete_own_message(&config.river, &stored.room_owner, warning_id).await
            {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not retract a notice whose offence resolved during the send"
                );
            }
        }
        tracing::info!(
            member_id = %stored.member_id,
            "offence resolved while its notice was being sent; notice retracted"
        );
        return Ok(());
    }
    tracing::warn!(
        member_id = %stored.member_id,
        reason = ?stored.reason,
        skew_seconds = stored.claimed_skew_seconds,
        enforce_after = %stored.enforce_after,
        retractable = stored.warning_message_id.is_some(),
        "warned a message that must be self-deleted; deadline started"
    );
    Ok(())
}

/// Warn the members who set a non-emoji reaction, and queue the deadline.
///
/// The notice is a TOP-LEVEL message that `@`-mentions the offender, not a
/// reply. A reaction has no message of its own, and replying to the reacted-to
/// message would render the notice under an innocent party's post -- the same
/// wrong-person attribution that makes the reaction event's `author` field a
/// trap (it names the message author, never the reactor).
async fn begin_reaction_enforcement(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    message_id: &str,
    emoji: &str,
    member_id: &str,
) -> Result<()> {
    let pending = PendingTimestampEnforcement {
        reason: SelfDeleteReason::BadReaction,
        room_owner: room_owner.to_owned(),
        member_id: member_id.to_owned(),
        target_message_id: message_id.to_owned(),
        target_content_hash: String::new(),
        warning_message_id: None,
        claimed_skew_seconds: 0,
        reaction_emoji: Some(emoji.to_owned()),
        warned_at: Utc::now(),
        enforce_after: Utc::now()
            + Duration::seconds(config.policy.bad_reaction_grace_seconds as i64),
        escalated: false,
        ban_after: None,
        final_notice_sent: false,
    };
    // Reserve before posting, so a redelivered event cannot warn twice. The
    // stream re-sends the FULL reactions map on every change to a message, so
    // the same offending reaction is seen again on each subsequent reaction.
    if !state.schedule_timestamp_enforcement(&pending)? {
        return Ok(());
    }
    if config.service.mode != Mode::Enforce {
        tracing::info!(
            member_id,
            "non-emoji reaction observed; no action outside enforce mode"
        );
        return Ok(());
    }
    // `@[name](rv:id)` binds the mention to the member ID. A bare `@nickname`
    // resolves by NAME, and nicknames are not unique in River, so an ambiguous
    // one degrades to plain text and the person is never notified.
    let notice = format!(
        "@[{member_id}](rv:{member_id}){}",
        crate::warnings::BAD_REACTION_NOTICE
    );
    let warning_message_id = send_room_message(&config.river, room_owner, &notice).await?;
    let stored = PendingTimestampEnforcement {
        warning_message_id,
        ..pending
    };
    state.clear_timestamp_enforcement(&stored.room_owner, &stored.target_message_id)?;
    state.schedule_timestamp_enforcement(&stored)?;
    tracing::warn!(
        member_id = %stored.member_id,
        enforce_after = %stored.enforce_after,
        retractable = stored.warning_message_id.is_some(),
        "warned a non-emoji reaction; deadline started"
    );
    Ok(())
}

/// Never let a stale `ban_after` collapse the escalation window to nothing.
/// `ban_after` is an ABSOLUTE deadline computed at `warned_at` (and moved to
/// the re-anchored deadline once escalated); if the
/// sweep loop resumes after it has already elapsed (a stalled service, a
/// deploy, a slow earlier call in the same loop), a bare `ban_after` would
/// arm a ban for the very next sweep tick -- the member reads "you have 2
/// minutes" and is banned five seconds later. Re-anchoring to at least
/// `min_notice` seconds from `now` (evaluated just before the send is
/// attempted, so the member's real window is `min_notice` minus however long
/// that `riverctl` call takes -- typically small, bounded by its own
/// timeout) guarantees close to the full window regardless of how stale the
/// precomputed deadline had become. A pure function so the stale-sweep case
/// (`ban_after` already in the past) has a direct numeric test, not just a
/// source-pin checking the expression is present.
fn reanchor_ban_deadline(
    ban_after: DateTime<Utc>,
    now: DateTime<Utc>,
    min_notice: Duration,
) -> DateTime<Utc> {
    ban_after.max(now + min_notice)
}

/// Resolve future-dated (and other self-delete) offences once their next
/// deadline passes.
///
/// A reason with an escalation stage (`ban_after: Some`: `FutureTimestamp`
/// and `FlaggedSiteLink`, see `escalation_stage`) gets two notices: deleted before `enforce_after` ->
/// retract; still present -> a sterner second warning, then re-armed for
/// `ban_after`. Every other reason keeps the original single deadline:
/// deleted in time -> retract the moderator's own warning, since a public
/// notice pointing at nothing is just litter; still present -> remove the
/// account, because nothing else can clear the message.
async fn timestamp_enforcement_loop(
    config: Arc<Config>,
    state: Arc<ModerationState>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let due = match state.due_timestamp_enforcements(Utc::now()) {
            Ok(due) => due,
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "timestamp enforcement scan failed");
                continue;
            }
        };
        for pending in due {
            handle_due(&config, &state, &roster, pending).await;
        }
    }
}

/// Resolve one due self-delete offence; the body of `timestamp_enforcement_loop`.
///
/// Split out so the decision for a single record can be driven directly by
/// tests, without waiting on the 5-second sweep.
async fn handle_due(
    config: &Config,
    state: &ModerationState,
    roster: &tokio::sync::RwLock<RoomRoster>,
    pending: PendingTimestampEnforcement,
) {
    // Neither escalation nor the ban call further down may run
    // outside enforce mode -- mirrors the check
    // `begin_self_delete_enforcement` already applies to the FIRST
    // warning's send. Checked FIRST, before the presence preflight
    // below, and CLEARS the record rather than just skipping: both
    // `begin_self_delete_enforcement` and `begin_reaction_enforcement`
    // reserve regardless of mode, so shadow/warn mode does persist
    // records here. A `return` without clearing would leave this
    // exact record "due" again on every subsequent 5-second tick
    // forever -- unbounded growth in `PENDING_TIMESTAMP`, a wasted
    // `riverctl` presence-check subprocess every tick per stuck
    // record, and (via the per-member dedup in
    // `schedule_timestamp_enforcement`) that member permanently
    // blocked from ever being flagged again. Shadow mode is
    // `config.example.toml`'s shipped default, so this is not an
    // edge case.
    if config.service.mode != Mode::Enforce {
        // Retract any already-posted warning before clearing, the
        // same way the compliance-retract branch below does. Without
        // this, an operator downgrading from enforce mode mid-flight
        // (the natural "calm things down" move, exactly when live
        // warnings are outstanding) leaves every posted "delete this
        // within 2 minutes or your access is removed" notice
        // permanently un-retracted once its record is cleared here --
        // the same "reads as an unexplained accusation" failure this
        // file already treats as real elsewhere (see the delete-event
        // handler's and the post-ban retraction's own comments).
        if let Some(warning_id) = pending.warning_message_id.as_deref() {
            if let Err(error) =
                delete_own_message(&config.river, &pending.room_owner, warning_id).await
            {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not retract the timestamp warning before a mode downgrade"
                );
            }
        }
        tracing::info!(
            member_id = %pending.member_id,
            escalated = pending.escalated,
            "timestamp enforcement due; no action outside enforce mode"
        );
        let _ = state.clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id);
        return;
    }

    // A reaction and a FutureTimestamp offence are both answered
    // fresh from the room, never from local state (see
    // `message_is_present_live` for why: the reader stalls
    // routinely, and a reconnect never backfills what
    // happened during the gap, so local state can say "still there"
    // for a message that was deleted minutes ago). A reaction is
    // identified by (message, emoji, member) rather than by an ID of
    // its own, hence the separate call.
    //
    // EmbeddedImage and LeakedInvitation stay on the LOCAL-state
    // check deliberately -- do NOT widen this to a blanket `_` arm.
    // `message_is_present_live` lists only the newest `--limit 100`
    // messages by claimed timestamp (river/cli's `message list` sorts
    // on `message.time` and truncates). A FutureTimestamp offence's
    // claimed time is itself set artificially ahead, so it always
    // sorts newest and can never scroll past that limit -- the
    // precondition the live check's safety argument depends on. An
    // EmbeddedImage/LeakedInvitation offence carries an ORDINARY
    // timestamp: in a busy room it can genuinely scroll past 100
    // messages within its grace window, which would make the live
    // check report "not present" for a violation that is very much
    // still there, silently clearing enforcement and letting a real
    // offender (e.g. someone who leaked a real invitation keypair)
    // off without a ban. Local state has no such truncation.
    let presence = match (&pending.reason, pending.reaction_emoji.as_deref()) {
        (SelfDeleteReason::BadReaction, Some(emoji)) => reaction_is_present(
            &config.river,
            &pending.room_owner,
            &pending.target_message_id,
            emoji,
            &pending.member_id,
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error:#}")),
        // A flagged-site link is judged from the whole room as it is
        // now, never local state: see `flagged_link_standing_live`. An
        // edit that keeps the link is not compliance; one that removes
        // it is, and so is the site coming off the list.
        (SelfDeleteReason::FlaggedSiteLink, _) => {
            list_room_messages_live(&config.river, &pending.room_owner)
                .await
                .map(|listed| {
                    flagged_link_standing_live(
                        &listed,
                        &pending.target_message_id,
                        &pending.member_id,
                        &config.policy.flagged_sites,
                    )
                })
        }
        (SelfDeleteReason::FutureTimestamp, _) => message_is_present_live(
            &config.river,
            &pending.room_owner,
            &pending.target_message_id,
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error:#}")),
        _ => state.message_is_current(
            &pending.room_owner,
            &pending.target_message_id,
            &pending.member_id,
            &pending.target_content_hash,
        ),
    };
    let still_present = match presence {
        Ok(present) => present,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                "timestamp enforcement preflight failed; refusing to act"
            );
            // A flagged link is retried rather than dropped. Presence
            // is re-read on every attempt, so a retry never acts on a
            // stale answer, while dropping would leave the link up and
            // its notice orphaned with nothing tracking either.
            if pending.reason == SelfDeleteReason::FlaggedSiteLink {
                // Not forever: a read that keeps failing for a day past the
                // last deadline means it is no longer being moderated, so the
                // notice is withdrawn rather than left standing indefinitely.
                // Anchored on `ban_after`, which a retry never moves; the
                // retry below rewrites `enforce_after`, so anchoring on that
                // would push the limit forward with every failure.
                let last_deadline = pending.ban_after.unwrap_or(pending.warned_at);
                if Utc::now() > last_deadline + FLAGGED_MAX_AGE {
                    tracing::error!(
                        member_id = %pending.member_id,
                        "room unreadable for a flagged link's whole lifetime; withdrawn"
                    );
                    withdraw_offence(config, state, &pending).await;
                    return;
                }
                let retry = PendingTimestampEnforcement {
                    enforce_after: Utc::now() + FLAGGED_RETRY_DELAY,
                    ..pending.clone()
                };
                // `Ok(false)`: resolved or replaced meanwhile, so the key is
                // left alone. `Err`: the record is kept and retried next tick.
                if let Err(error) = state.advance_timestamp_enforcement(&retry) {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        "could not re-arm a flagged link after a failed read"
                    );
                }
                return;
            }
            let _ =
                state.clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id);
            return;
        }
    };

    if !still_present {
        // They complied. For BadReaction and for EmbeddedImage/
        // LeakedInvitation (still on the local-state check above),
        // this also covers "edited it away" -- an edit changes the
        // stored content hash, which reads as no-longer-current. For
        // FlaggedSiteLink, an edit counts only if it removed the link
        // (see `flagged_link_standing_live`). NOT
        // true for FutureTimestamp: `message_is_present_live` matches
        // by message ID only, so only deletion clears it -- correct,
        // since an edit that leaves the claimed timestamp untouched
        // does not cure a clock-skew offence. Retract our own notice.
        if let Some(warning_id) = pending.warning_message_id.as_deref() {
            if let Err(error) =
                delete_own_message(&config.river, &pending.room_owner, warning_id).await
            {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not retract the timestamp warning"
                );
            }
        }
        tracing::info!(
            member_id = %pending.member_id,
            reason = ?pending.reason,
            "offending message deleted or fixed by its author; warning retracted"
        );
        let _ = state.clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id);
        // An edit can resolve this offence and leave a flagged link in
        // the same message, and a member's further links wait behind
        // their first. Either way, look for the next one now.
        if follows_up(pending.reason) {
            follow_up_flagged_links(
                config,
                state,
                roster,
                &pending.room_owner,
                &pending.member_id,
                (&pending.target_message_id, pending.warned_at),
            )
            .await;
        }
        return;
    }

    if pending.reason == SelfDeleteReason::FlaggedSiteLink {
        // Re-read who may be asked: a member promoted to deputy during
        // the cycle, or one who was a deputy while the roster was still
        // empty after a restart, is not to be warned or removed.
        let exempt = {
            let roster = roster.read().await;
            config.room.protected_block(&pending.member_id, None)
                || roster.deputies.contains(&pending.member_id)
        };
        if exempt {
            tracing::info!(
                member_id = %pending.member_id,
                "flagged link by a deputy or protected member; notice withdrawn"
            );
            withdraw_offence(config, state, &pending).await;
            return;
        }
        // The gentle notice never reached the room. Sending the one
        // that calls itself "second and final" instead would break the
        // promise the rule makes, so the offence is dropped for a human.
        if pending.warning_message_id.is_none() {
            tracing::error!(
                member_id = %pending.member_id,
                message_id = %pending.target_message_id,
                "flagged link whose first notice was never delivered; dropped, \
                 the link needs a human"
            );
            withdraw_offence(config, state, &pending).await;
            return;
        }
    }

    // Not yet escalated, and this reason has an escalation stage: send
    // the sterner second warning and re-arm for the ban deadline,
    // rather than banning on the first missed notice. A reason with no
    // escalation stage (`ban_after: None`) always has `escalated ==
    // false` and falls straight through to the ban below, unchanged.
    if !pending.escalated {
        if let Some(ban_after) = pending.ban_after {
            // Reserve the escalated stage BEFORE sending, mirroring
            // `begin_self_delete_enforcement`'s "reserve before
            // sending" rule (see its comment). Without this, a crash
            // or error between the send below and persisting here
            // would leave `escalated: false` with an `enforce_after`
            // already in the past -- every 5-second sweep after that
            // would re-enter this branch and re-send the stern
            // warning, forever.
            //
            // Deliberately NOT clearing `warning_message_id` here
            // (via `..pending.clone()` it carries the FIRST warning's
            // ID through unchanged): if `send_fixed_reply` below then
            // fails, this reservation is what's left standing --
            // `escalated: true` is not retried (matching this same
            // function's crash-before-send tradeoff elsewhere), so
            // the member proceeds toward a ban having received only
            // the first warning. If the first warning's ID were
            // nulled here regardless of send outcome, that failure
            // would ALSO leave nothing retractable at ban time --
            // orphaning the one warning that was actually sent. The
            // ID is only replaced with the stern warning's real ID
            // once send_fixed_reply has actually confirmed one below.
            // `ban_after` is an ABSOLUTE deadline computed once at
            // `warned_at`. If the sweep itself was stalled past it --
            // a service restart or deploy, a slow riverctl call
            // earlier in this same loop, the node hanging -- it can
            // already be in the past by the time we get here, which
            // would arm a ban for the very next 5-second tick: the
            // member reads "you have 2 minutes" and is banned before
            // they could act on it. Re-anchoring to at least
            // `ban_grace - grace` seconds from NOW (the moment the
            // stern warning is actually sent, below) guarantees the
            // full second window regardless of how stale the
            // precomputed deadlines had become. The window, and the
            // final notice that states it, belong to the reason.
            let Some((min_notice, stern_warning)) =
                escalation_stage(pending.reason, &config.policy)
            else {
                // A record with a ban deadline for a reason that has no
                // final notice cannot be produced by this binary.
                // Never remove anyone on it.
                tracing::error!(
                    member_id = %pending.member_id,
                    reason = ?pending.reason,
                    "ban deadline on a reason with no final notice; dropped"
                );
                let _ = state
                    .clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id);
                return;
            };
            let final_deadline = reanchor_ban_deadline(ban_after, Utc::now(), min_notice);
            // `ban_after` follows the re-anchored deadline, so it stays the
            // last deadline the flagged-link age limit counts from; nothing
            // else reads it once escalated.
            let reserved = PendingTimestampEnforcement {
                escalated: true,
                enforce_after: final_deadline,
                ban_after: Some(final_deadline),
                ..pending.clone()
            };
            match state.advance_timestamp_enforcement(&reserved) {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        member_id = %pending.member_id,
                        "offence resolved concurrently before escalating; nothing sent"
                    );
                    return;
                }
                Err(error) => {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        member_id = %pending.member_id,
                        "could not reserve the escalation stage; will retry next sweep"
                    );
                    return;
                }
            }
            let stern_warning_id = match send_fixed_reply(
                &config.river,
                &pending.room_owner,
                &pending.target_message_id,
                stern_warning,
            )
            .await
            {
                Ok(id) => id,
                Err(error) => {
                    // The first notice to a flagged link promises one
                    // more reminder before removal, so without it there
                    // is no removal: the offence is dropped and the
                    // first notice taken down. Not retried, because a
                    // send that timed out may still have posted, and a
                    // retry would stack final notices nobody can
                    // retract. The link is left for a human.
                    if pending.reason == SelfDeleteReason::FlaggedSiteLink {
                        tracing::error!(
                            error = %format!("{error:#}"),
                            member_id = %pending.member_id,
                            message_id = %pending.target_message_id,
                            "could not send the final notice for a flagged link; \
                             dropped without removal, the link needs a human"
                        );
                        withdraw_offence(config, state, &pending).await;
                        return;
                    }
                    tracing::error!(
                        error = %format!("{error:#}"),
                        member_id = %pending.member_id,
                        "reserved the escalation stage but could not send the stern \
                         warning; ban deadline stays armed with no stern warning sent"
                    );
                    return;
                }
            };
            // Best-effort: retract the first notice now that the
            // sterner one is posted. Only when the stern warning
            // actually got a trackable ID back: an older riverctl
            // returns `None`, and trading the first notice (still
            // retractable in the DB, per the reserve above) for an
            // untrackable second one would leave NOTHING retractable
            // -- keep the one notice we can still clean up later.
            if stern_warning_id.is_some() {
                if let Some(old_warning_id) = pending.warning_message_id.as_deref() {
                    if let Err(error) =
                        delete_own_message(&config.river, &pending.room_owner, old_warning_id).await
                    {
                        tracing::error!(
                            error = %format!("{error:#}"),
                            "could not retract the first warning after escalating"
                        );
                    }
                }
            }
            // `.or(reserved.warning_message_id)`: when the stern
            // warning got no trackable ID back, the guard above just
            // left the FIRST notice deliberately un-retracted and
            // still in the room -- persisting `None` here regardless
            // would still orphan it, discarding the one ID that
            // stays valid (`reserved.warning_message_id`, unchanged
            // from `pending.warning_message_id`) for exactly the
            // record this branch just chose to keep.
            let with_new_warning = PendingTimestampEnforcement {
                warning_message_id: stern_warning_id
                    .clone()
                    .or(reserved.warning_message_id.clone()),
                final_notice_sent: true,
                ..reserved
            };
            match state.advance_timestamp_enforcement(&with_new_warning) {
                Ok(true) => tracing::warn!(
                    member_id = %with_new_warning.member_id,
                    reason = ?with_new_warning.reason,
                    skew_seconds = with_new_warning.claimed_skew_seconds,
                    // The actual persisted deadline, not the
                    // pre-re-anchor `ban_after` -- the sweep interval
                    // plus send time means these routinely differ,
                    // and in the stale-sweep case `ban_after` is the
                    // exact value the re-anchor exists to override.
                    ban_after = %with_new_warning.enforce_after,
                    "sent stern second warning; ban deadline armed"
                ),
                Ok(false) => {
                    // The author complied while we were sending. The
                    // delete-event handler only knew the FIRST
                    // warning's ID when it took the record, so it
                    // could not have retracted the stern one -- we
                    // must, or it sits in the room forever replying
                    // to a now-deleted message.
                    tracing::info!(
                        member_id = %with_new_warning.member_id,
                        "offence resolved concurrently while sending the stern warning; \
                         retracting it"
                    );
                    if let Some(warning_id) = stern_warning_id.as_deref() {
                        if let Err(error) =
                            delete_own_message(&config.river, &pending.room_owner, warning_id).await
                        {
                            tracing::error!(
                                error = %format!("{error:#}"),
                                "could not retract the stern warning after concurrent compliance"
                            );
                        }
                    }
                }
                Err(error) => {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        member_id = %with_new_warning.member_id,
                        "could not persist the stern warning's ID to the ban stage"
                    );
                    // A flagged link's record now cannot show the final notice
                    // was sent, so it would only ever be withdrawn, leaving that
                    // notice threatening a removal that never comes. Withdraw
                    // now, final notice included.
                    if pending.reason == SelfDeleteReason::FlaggedSiteLink {
                        withdraw_offence(config, state, &with_new_warning).await;
                    }
                }
            }
            return;
        }
    }

    // Re-read immunity HERE, not only at enqueue. A member added to
    // the protected list inside the grace window was previously banned
    // anyway, because the decision had been made 300 seconds earlier.
    // Immunity means the removal does not happen, whenever the list
    // changed. Pinned by `escalation_retraction_and_persistence_are_correct`.
    if config.room.protected_block(&pending.member_id, None) {
        tracing::info!(
            member_id = %pending.member_id,
            reason = ?pending.reason,
            "deadline passed but the member is immune; the warning stands, no removal"
        );
        if let Err(error) =
            state.clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id)
        {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not clear the enforcement entry for an immune member"
            );
        }
        return;
    }
    // A flagged link is presumed innocent, so removal needs proof that
    // at least one notice reached the room. A notice whose send failed
    // leaves no ID behind (riverctl returns one for every successful
    // send since 0.2.8).
    if !removal_permitted(&pending) {
        // Reached when the final notice was reserved but a crash or restart
        // came before it was sent: the member has seen only the first notice.
        tracing::error!(
            member_id = %pending.member_id,
            "flagged-link deadline passed but both notices are not known to have \
             been delivered; withdrawn without removal, the link needs a human"
        );
        withdraw_offence(config, state, &pending).await;
        return;
    }
    // A read error is not "no key": nothing is banned this tick, and the record
    // stays for the next sweep.
    let author_key = match state.message_author_key(
        &pending.room_owner,
        &pending.target_message_id,
        &pending.member_id,
    ) {
        Ok(key) => key,
        Err(error) => {
            // Not banning on a key it cannot read. Retried each sweep for an
            // hour past the deadline, then the offence is withdrawn: a read
            // error that persists must not leave a notice standing for good.
            let overdue = Utc::now() - pending.ban_after.unwrap_or(pending.enforce_after)
                > Duration::hours(1);
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                overdue,
                "could not read the signing key of the flagged message; not banning this tick"
            );
            if overdue {
                crate::alarm::record(
                    crate::alarm::AlarmKind::DeadlineKeyUnreadable,
                    &format!(
                        "gave up on member {}: the signing key of the flagged message stayed unreadable for over an hour past the deadline; the notice was withdrawn, nobody was banned",
                        pending.member_id
                    ),
                );
                withdraw_offence(config, state, &pending).await;
            }
            return;
        }
    };
    match ban_unclaimed(
        config,
        state,
        &config.room.owner_verifying_key,
        &pending.member_id,
        author_key.as_deref(),
    )
    .await
    {
        // No decision-audit record: this path is deterministic and makes
        // no model call, so there is no `DecisionAuditRecord` to attach.
        // The ERROR line below is the durable record in journald.
        Ok(evidence) => {
            tracing::error!(
                member_id = %pending.member_id,
                reason = ?pending.reason,
                skew_seconds = pending.claimed_skew_seconds,
                evidence = %evidence,
                "banned: message not deleted before the deadline"
            );
            // Retract the warnings on THIS path too: this one, and any
            // other offence still pending against the member. The ban
            // sweeps the member's messages and River emits no delete
            // event for them, so a surviving warning replies to
            // something that no longer exists and renders as "Original
            // message unavailable" -- which reads to everyone else as a
            // ban with no warning, the exact opposite of what happened.
            let standing = state
                .take_timestamp_enforcements_for_member(&pending.room_owner, &pending.member_id)
                .unwrap_or_else(|error| {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        "could not collect the member's other pending offences"
                    );
                    vec![pending.clone()]
                });
            for warning_id in notices_to_retract(&standing, &pending) {
                if let Err(error) =
                    delete_own_message(&config.river, &pending.room_owner, &warning_id).await
                {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        "could not retract the warning after banning"
                    );
                }
            }
            retract_replies_to_removed(config, state, &pending.room_owner, |member| {
                member == pending.member_id
            })
            .await;
        }
        // The label names two keys and the message carries none: nothing is
        // banned, and the notice that threatened it comes down.
        Err(error) if error.downcast_ref::<AmbiguousTarget>().is_some() => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "flagged-link ban refused: ambiguous target; notice withdrawn"
            );
            withdraw_offence(config, state, &pending).await;
        }
        Err(error) => {
            if error
                .downcast_ref::<crate::river_action::BanNotRetained>()
                .is_some()
            {
                crate::alarm::raise(
                    crate::alarm::AlarmKind::BanNotRetained,
                    &format!(
                        "member {}: the room did not keep a timestamp-enforcement ban",
                        pending.member_id
                    ),
                );
            }
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "timestamp enforcement ban failed and was not retried"
            )
        }
    }
    let _ = state.clear_timestamp_enforcement(&pending.room_owner, &pending.target_message_id);
}

/// Check the configured protected and service identities against the room
/// listing and raise an alarm for each that is unlisted, listed under more than
/// one key, or pinned by a key the room does not list. Such an identity stays
/// protected (a protection holds on a key OR a label match), but the operator
/// needs to know the config no longer matches the room.
fn check_configured_identities(config: &Config, roster: &RoomRoster) {
    let listed_labels: std::collections::HashSet<&str> = roster
        .nicknames
        .iter()
        .map(|(label, _)| label.as_str())
        .collect();
    let listed_keys: std::collections::HashSet<&str> = roster
        .label_of_key
        .keys()
        .chain(roster.provisional_keys.iter())
        .map(String::as_str)
        .collect();
    for label in config.room.configured_labels() {
        if roster.ambiguous_labels.contains(label) {
            crate::alarm::raise(
                crate::alarm::AlarmKind::ConfiguredIdentityMismatch,
                &format!(
                    "configured member id {label} is listed in the room under more than one key"
                ),
            );
        } else if !listed_labels.contains(label) {
            crate::alarm::raise(
                crate::alarm::AlarmKind::ConfiguredIdentityMismatch,
                &format!("configured member id {label} has no row in the room; it stays protected by label"),
            );
        }
    }
    // A key the room lists under a pinned label that is not the pinned key: a
    // look-alike, or the member re-keyed. It gets no standing from the label.
    for (id, pinned_key) in config.room.pinned_pairs() {
        for (key, label) in &roster.label_of_key {
            if label == id && key != pinned_key {
                crate::alarm::raise(
                    crate::alarm::AlarmKind::ConfiguredIdentityMismatch,
                    &format!(
                        "key {key} is listed under configured id {id} but the pinned key is {pinned_key}; it is granted no standing"
                    ),
                );
            }
        }
    }
    for (_, key) in config.room.pinned_pairs() {
        if !listed_keys.contains(key) {
            crate::alarm::raise(
                crate::alarm::AlarmKind::ConfiguredIdentityMismatch,
                &format!("configured member key {key} has no row in the room"),
            );
        }
    }
}

/// A message under a pinned id signed by another key. Its own alarm kind.
fn alarm_if_pin_contradicted(config: &Config, label: &str, key: Option<&str>) {
    if config.room.key_contradicts_pin(label, key) {
        crate::alarm::raise(
            crate::alarm::AlarmKind::PinnedKeyContradicted,
            &format!(
                "a message under configured id {label} was signed by a key that is not the pinned one"
            ),
        );
    }
}

/// At startup: ids that are configured as labels only.
fn warn_unpinned_identities(config: &Config) {
    let unpinned = config.room.unpinned_ids();
    if unpinned > 0 {
        tracing::error!(
            unpinned,
            "{unpinned} configured protected or service id(s) have no key in \
             [[room.protected]] or [[room.service]]; they are protected by label \
             but none of them is granted standing (the bot's own messages are not \
             skipped, moderators are not flagged to the model). Pin their full keys."
        );
    }
}

/// The lower bound on when `member_id` can have taken any name in the room.
///
/// With a tenure record, it is their first observation less the join margin.
/// Every member present when the tenure registry was bootstrapped has a
/// record, and a later joiner gets one from their join notice, so once the
/// nickname registry exists a member with no record is new and is bounded
/// from this sighting. During the nickname bootstrap itself nothing is known
/// about such a member, so it is `MIN_UTC`.
fn joined_after_for(
    members: &MemberRegistry,
    room_owner: &str,
    label: &str,
    key: Option<&str>,
    bootstrapping: bool,
) -> DateTime<Utc> {
    tenure_lower_bound(
        members.get(room_owner, label, key).ok().flatten().as_ref(),
        bootstrapping,
    )
}

/// `joined_after_for` given the tenure record itself.
fn tenure_lower_bound(
    tenure: Option<&crate::membership::MemberTenure>,
    bootstrapping: bool,
) -> DateTime<Utc> {
    match tenure {
        // A founding member's first observation is when the tenure registry
        // was created, not when they joined, so it bounds nothing.
        Some(tenure) if tenure.bootstrapped_as_existing => DateTime::<Utc>::MIN_UTC,
        Some(tenure) => crate::impersonation::joined_after(Some(tenure.first_observed_at)),
        None if bootstrapping => DateTime::<Utc>::MIN_UTC,
        None => crate::impersonation::joined_after(Some(Utc::now())),
    }
}

/// For each `(member, comparable nickname)` in the retained room history, the
/// first time the moderator observed a message from that member under that
/// name. Stored messages carry the author's nickname as it was delivered, so
/// this is evidence the member was using the name by then.
fn earliest_nickname_evidence(
    history: &[VerifiedMessage],
) -> std::collections::HashMap<(String, String), DateTime<Utc>> {
    let mut earliest: std::collections::HashMap<(String, String), DateTime<Utc>> =
        std::collections::HashMap::new();
    for message in history {
        // An edited message keeps its original receive time but carries the
        // author's nickname at the time of the edit, so it is no evidence of
        // when that name was taken.
        if message.edited {
            continue;
        }
        let name = comparable(&message.nickname);
        if name.is_empty() {
            continue;
        }
        earliest
            .entry((message.author_id.clone(), name))
            .and_modify(|seen| *seen = (*seen).min(message.first_observed_at))
            .or_insert(message.first_observed_at);
    }
    earliest
}

/// Record every member's nickname from a full roster read. The first such read
/// bootstraps the registry, and only that read consults the retained history
/// for evidence of how long each name has been held.
fn record_roster_nicknames(
    state: &ModerationState,
    members: &MemberRegistry,
    room_owner: &str,
    roster: &RoomRoster,
) -> Result<()> {
    // The first full read after keys began to be tracked, once the room is
    // bootstrapped, fixes which (label, key) pairs may adopt a label record;
    // see `MemberRegistry::observe`. A roster that lists no usable pair does
    // not fix an empty snapshot: it alarms, and `extend-snapshot` fills it in.
    if !roster.nicknames.is_empty()
        && members.is_bootstrapped(room_owner)?
        && !members.is_snapshotted(room_owner)?
    {
        let pairs = roster.snapshot_pairs();
        if pairs.is_empty() {
            crate::alarm::raise(
                crate::alarm::AlarmKind::RosterSnapshotEmpty,
                "the room roster lists no label under exactly one key; established members \
                 are tracked as newcomers until `extend-snapshot` runs against a roster \
                 that lists keys",
            );
        } else if members.snapshot_roster(room_owner, pairs)? {
            for label in members.bootstrapped_labels_without_pair(room_owner)? {
                tracing::error!(
                    member_id = %label,
                    "a bootstrapped member has no (label, key) snapshot pair, so it is tracked \
                     as a newcomer; run `extend-snapshot` once the label is unambiguous"
                );
            }
        }
    }
    let bootstrapping = !state.nickname_registry_bootstrapped(room_owner)?;
    let evidence = if bootstrapping {
        earliest_nickname_evidence(&state.room_history(room_owner)?)
    } else {
        std::collections::HashMap::new()
    };
    // Name history is kept per full key where the room lists one. A label
    // listed under several keys gets one observation per key; a row with no
    // listed key is kept by label.
    let mut observations: Vec<NicknameObservation> = Vec::new();
    for (label, nickname) in &roster.nicknames {
        let rows: Vec<(Option<&String>, String)> = if roster.ambiguous_labels.contains(label) {
            roster
                .label_of_key
                .iter()
                .filter(|(_, listed)| *listed == label)
                .map(|(key, _)| {
                    (
                        Some(key),
                        roster
                            .nickname_of_key
                            .get(key)
                            .cloned()
                            .unwrap_or_else(|| nickname.clone()),
                    )
                })
                .collect()
        } else {
            vec![(roster.verifying_keys.get(label), nickname.clone())]
        };
        for (key, nickname) in rows {
            let subject = key.cloned().unwrap_or_else(|| label.clone());
            let adopt = key.is_some_and(|k| {
                members
                    .adoption_allowed(room_owner, label, k)
                    .unwrap_or(false)
            });
            let name = comparable(&nickname);
            observations.push(NicknameObservation {
                evidence_since: evidence.get(&(label.clone(), name.clone())).copied(),
                joined_after: joined_after_for(
                    members,
                    room_owner,
                    label,
                    key.map(String::as_str),
                    bootstrapping,
                ),
                legacy_label: adopt.then(|| label.clone()),
                member_id: subject,
                comparable: name,
            });
        }
    }
    state.observe_nicknames(room_owner, &observations, Utc::now(), true)?;
    if bootstrapping {
        log_unordered_pairs(state, room_owner, roster);
    }
    Ok(())
}

/// Record the nicknames room events reported (`member_added`,
/// `nickname_changed`), between full reads.
///
/// Before the registry is bootstrapped nothing is recorded: only a full read
/// may do that (see `ModerationState::observe_nicknames`). A rename records the
/// previous name as seen until now first, when it is the name the registry
/// holds, so the new spell's lower bound is the moment of the rename rather
/// than the last full read. A key the roster no longer lists (it left again in
/// the same batch) is skipped. Never counts anyone absent: that is for full
/// reads and reported removals.
fn record_reported_nicknames(
    state: &ModerationState,
    members: &MemberRegistry,
    room_owner: &str,
    roster: &RoomRoster,
    reports: &[NicknameReport],
) -> Result<()> {
    if reports.is_empty() || !state.nickname_registry_bootstrapped(room_owner)? {
        return Ok(());
    }
    let now = Utc::now();
    for report in reports {
        let Some(nickname) = roster.nickname_of_key.get(&report.key) else {
            continue;
        };
        let label = &report.member_id;
        let observation = |name: &str| NicknameObservation {
            evidence_since: None,
            joined_after: joined_after_for(members, room_owner, label, Some(&report.key), false),
            legacy_label: members
                .adoption_allowed(room_owner, label, &report.key)
                .unwrap_or(false)
                .then(|| label.clone()),
            member_id: report.key.clone(),
            comparable: comparable(name),
        };
        if let Some(previous) = report.previous.as_deref() {
            let held = state.nickname_holding(room_owner, &report.key)?;
            if held.is_some_and(|held| held.comparable == comparable(previous)) {
                state.observe_nicknames(room_owner, &[observation(previous)], now, false)?;
            }
        }
        state.observe_nicknames(room_owner, &[observation(nickname)], now, false)?;
    }
    Ok(())
}

/// After the one-time bootstrap, report every pair of members sharing a name
/// whose order the evidence could not prove. This path will never act on such
/// a pair, so a human has to. Member IDs only: nicknames are member-controlled
/// text and stay out of the log.
fn log_unordered_pairs(state: &ModerationState, room_owner: &str, roster: &RoomRoster) {
    let mut by_name: std::collections::HashMap<String, Vec<&str>> =
        std::collections::HashMap::new();
    for (member_id, nickname) in &roster.nicknames {
        let name = comparable(nickname);
        if !name.is_empty() {
            by_name.entry(name).or_default().push(member_id);
        }
    }
    for holders in by_name.values().filter(|holders| holders.len() > 1) {
        let holdings: Vec<_> = holders
            .iter()
            .map(|id| {
                let subject = roster.verifying_keys.get(*id).map_or(*id, String::as_str);
                (
                    *id,
                    state.nickname_holding(room_owner, subject).ok().flatten(),
                )
            })
            .collect();
        for (index, (first_id, first)) in holdings.iter().enumerate() {
            for (second_id, second) in holdings.iter().skip(index + 1) {
                let ordered =
                    crate::impersonation::holds_name_before(first.as_ref(), second.as_ref())
                        || crate::impersonation::holds_name_before(second.as_ref(), first.as_ref());
                if !ordered {
                    tracing::warn!(
                        first_member_id = %first_id,
                        second_member_id = %second_id,
                        "two members share a name whose order the bootstrap could not prove; \
                         neither will be acted on"
                    );
                }
            }
        }
    }
}

/// A member among `roster`'s who provably held the author's current name
/// before the author could have taken it.
///
/// Uses `crate::impersonation::holds_name_before`: an order that the recorded
/// observations do not prove is treated as unknown, and unknown never makes
/// the author the impersonator.
fn find_collision(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    roster: &RoomRoster,
    author_id: &str,
    author_nickname: &str,
    author_key: Option<&str>,
) -> Option<String> {
    // Rows are told apart by full key where the room lists one. Telling them
    // apart by label would drop every row that shares the author's label from
    // the comparison, so a key that shares another member's label could take
    // that member's name without being flagged, and a privileged holder's
    // standing would be read off the label.
    struct Row {
        id: String,
        label: String,
        nickname: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    for (label, nickname) in &roster.nicknames {
        if roster.ambiguous_labels.contains(label) {
            for (key, listed) in &roster.label_of_key {
                if listed == label {
                    rows.push(Row {
                        id: key.clone(),
                        label: label.clone(),
                        nickname: roster
                            .nickname_of_key
                            .get(key)
                            .cloned()
                            .unwrap_or_else(|| nickname.clone()),
                    });
                }
            }
        } else {
            rows.push(Row {
                id: roster
                    .verifying_keys
                    .get(label)
                    .cloned()
                    .unwrap_or_else(|| label.clone()),
                label: label.clone(),
                nickname: nickname.clone(),
            });
        }
    }
    let author_row_id = author_key
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            (!roster.ambiguous_labels.contains(author_id))
                .then(|| roster.verifying_keys.get(author_id).cloned())
                .flatten()
        })
        .unwrap_or_else(|| author_id.to_owned());
    let label_of = |id: &str| {
        rows.iter()
            .find(|row| row.id == id)
            .map(|row| row.label.as_str())
    };
    let holding = |id: &str| state.nickname_holding(room_owner, id).ok().flatten();
    let author = holding(&author_row_id);
    crate::impersonation::impersonated(
        &author_row_id,
        author_nickname,
        rows.iter()
            .map(|row| (row.id.as_str(), row.nickname.as_str())),
        |other| {
            // A different key listed under the author's own label cannot be
            // ordered by the label-keyed record, and is not a member who held
            // the name first by any evidence; it is treated as a collision.
            label_of(other) == Some(author_id)
                || crate::impersonation::holds_name_before(holding(other).as_ref(), author.as_ref())
        },
        |other| {
            let Some(label) = label_of(other) else {
                return false;
            };
            // A protection: a row counts as privileged on a key or label
            // match, whether or not the label is shared.
            let key = (other != label).then_some(other);
            roster.deputy_block(label, key) || config.room.protected_block(label, key)
        },
        &config.room.effective_generic_nicknames(),
    )
    .and_then(label_of)
    .map(str::to_owned)
}

/// Reads of per-member impersonation records for a message's author: filed
/// under the key, or, for a record written before keys were tracked, under the
/// label alone.
trait ImpersonationLookup {
    fn pending_for(
        &self,
        room_owner: &str,
        message: &VerifiedMessage,
    ) -> Result<Option<PendingImpersonation>>;
    fn last_warning_for(
        &self,
        room_owner: &str,
        message: &VerifiedMessage,
    ) -> Result<Option<crate::state::ImpersonationWarning>>;
}

impl ImpersonationLookup for ModerationState {
    fn pending_for(
        &self,
        room_owner: &str,
        message: &VerifiedMessage,
    ) -> Result<Option<PendingImpersonation>> {
        if let Some(pending) = self.pending_impersonation(room_owner, message_subject(message))? {
            return Ok(Some(pending));
        }
        // A record from before keys were tracked has no key of its own. The
        // first keyed message under its label takes it; from then on it is
        // matched by that key only. A keyless message only reads it.
        match message
            .author_verifying_key
            .as_deref()
            .filter(|k| !k.is_empty())
        {
            Some(key) => self.stamp_legacy_impersonation(room_owner, &message.author_id, key),
            None => Ok(self
                .pending_impersonation(room_owner, &message.author_id)?
                .filter(|pending| pending.member_key.is_empty())),
        }
    }

    fn last_warning_for(
        &self,
        room_owner: &str,
        message: &VerifiedMessage,
    ) -> Result<Option<crate::state::ImpersonationWarning>> {
        match self.last_impersonation_warning(room_owner, message_subject(message))? {
            Some(warning) => Ok(Some(warning)),
            None => match message
                .author_verifying_key
                .as_deref()
                .filter(|k| !k.is_empty())
            {
                Some(key) => self.stamp_legacy_warning(room_owner, &message.author_id, key),
                None => self.last_impersonation_warning(room_owner, &message.author_id),
            },
        }
    }
}

/// What per-member records are filed under: the signing key, or the label for
/// a message that carries none.
fn message_subject(message: &VerifiedMessage) -> &str {
    message
        .author_verifying_key
        .as_deref()
        .filter(|k| !k.is_empty())
        .unwrap_or(&message.author_id)
}

/// Warn the author if their nickname is one an earlier holder still uses, and
/// start the deadline for changing it.
///
/// The cached roster is only a cheap first filter, run on every message. A hit
/// is confirmed against a fresh read of the room before anyone is accused in
/// public: the roster kept from room events can miss a change made while the
/// stream was down, and the earlier holder may have left or renamed since.
async fn check_impersonation(
    config: &Config,
    state: &ModerationState,
    members: &MemberRegistry,
    roster: &tokio::sync::RwLock<RoomRoster>,
    message: &VerifiedMessage,
    tenure: &crate::membership::MemberTenure,
) -> Result<()> {
    let room_owner = &message.room_owner;
    // Name ownership cannot be judged until the registry holds every member's
    // name, which the first full roster read provides.
    if !state.nickname_registry_bootstrapped(room_owner)? {
        return Ok(());
    }
    let author_name = comparable(&message.nickname);
    // A message counts as a sighting only when its receive time is known to
    // belong to THIS delivery: a fresh, unedited message. The reader's receive
    // time follows the order events reached the moderator; this task's own
    // clock does not (concurrent tasks, a queued backlog). An edit, or a
    // message whose stored receive time is older than
    // `impersonation::SIGHTING_MAX_AGE_SECONDS`, can carry a restored original
    // time next to
    // the author's CURRENT name, which would backdate that name. Such messages
    // record nothing; full roster reads (on every reader connect) and the
    // room's join and rename events record members regardless. Any backdating that remains is under the ordering slack.
    let now = Utc::now();
    // See `impersonation::is_sighting`: a message without a nickname, an edit,
    // or one whose stored receive time is stale records nothing.
    if crate::impersonation::is_sighting(
        &message.nickname,
        message.edited,
        message.first_observed_at,
        now,
    ) {
        // A nickname that folds to nothing ("🙂") is recorded like any
        // other: it is still a sighting without the next name.
        // Kept by the message's key. A keyless message records nothing: it
        // cannot be tied to any member's history.
        if let Some(key) = message
            .author_verifying_key
            .as_deref()
            .filter(|k| !k.is_empty())
        {
            let adopt = members
                .adoption_allowed(room_owner, &message.author_id, key)
                .unwrap_or(false);
            state.observe_nicknames(
                room_owner,
                &[NicknameObservation {
                    member_id: key.to_owned(),
                    comparable: author_name.clone(),
                    joined_after: tenure_lower_bound(Some(tenure), false),
                    evidence_since: None,
                    legacy_label: adopt.then(|| message.author_id.clone()),
                }],
                message.first_observed_at.min(now),
                false,
            )?;
        }
    }
    if author_name.is_empty() {
        return Ok(());
    }
    // A member with a deadline running is left to the deadline, which reads
    // the room fresh. Deciding here that they complied would rest on the
    // cached roster, which can miss a collision with a newer holder.
    if state.pending_for(room_owner, message)?.is_some() {
        return Ok(());
    }
    let cached_hit = {
        let roster = roster.read().await;
        find_collision(
            config,
            state,
            room_owner,
            &roster,
            &message.author_id,
            &message.nickname,
            message.author_verifying_key.as_deref(),
        )
    };
    if cached_hit.is_none() {
        return Ok(());
    }
    // Nothing is reserved outside enforce mode. The reservation is what
    // withholds the model's own reply, and in warn mode that reply is the
    // only thing the room would hear.
    if config.service.mode != Mode::Enforce {
        tracing::info!(
            member_id = %message.author_id,
            "same-name impersonation observed; no action outside enforce mode"
        );
        return Ok(());
    }
    // A member already claimed for a ban (by this path, or a model ban whose
    // removal failed) cannot be claimed again, so a warning here would promise
    // a removal that cannot happen, and would repeat on every deadline.
    if member_has_ban_claim(config, state, room_owner, &message.author_id).await? {
        tracing::warn!(
            member_id = %message.author_id,
            "same-name impersonation by a member already claimed for a ban; not warning"
        );
        return Ok(());
    }
    let fresh = fetch_roster(&config.river, &config.room.owner_verifying_key).await?;
    record_roster_nicknames(state, members, room_owner, &fresh)?;
    // Deputy standing from the FRESH read: a member deputized since the cache
    // was loaded passed the gate in `process_message`, and a public accusation
    // is not undone by the deadline's later immunity check.
    if fresh.deputy_block(&message.author_id, message.author_verifying_key.as_deref()) {
        return Ok(());
    }
    let confirmed = find_collision(
        config,
        state,
        room_owner,
        &fresh,
        &message.author_id,
        &message.nickname,
        message.author_verifying_key.as_deref(),
    );
    // The fresh read is used for this decision only. The shared roster has
    // one writer, the roster task (`RosterEvents`): a read made here can
    // predate an event it already applied (a deputy revoked, say), and
    // writing it back would undo that.
    let Some(impersonated_member_id) = confirmed else {
        return Ok(());
    };
    let now = Utc::now();
    // Warned recently for THIS name and colliding on it again (a rename away
    // and back): the new warning gets the short repeat grace instead of the
    // full one, which is what stops a rename cycle from holding a name
    // indefinitely. It is still a posted warning: nobody is removed without
    // one. A different name gets the full grace.
    let repeat = crate::impersonation::is_repeat(
        state.last_warning_for(room_owner, message)?.as_ref(),
        &author_name,
        &impersonated_member_id,
        now,
    );
    let grace = if repeat {
        crate::impersonation::REPEAT_GRACE_SECONDS
    } else {
        config.policy.impersonation_grace_seconds
    };
    let deadline = now + Duration::seconds(grace as i64);
    let pending = PendingImpersonation {
        room_owner: room_owner.clone(),
        member_id: message.author_id.clone(),
        member_key: message_subject(message).to_owned(),
        impersonated_member_id,
        warned_name: author_name,
        target_message_id: message.message_id.clone(),
        warning_message_id: None,
        warned_at: now,
        enforce_after: deadline,
        first_deadline: deadline,
        warning_sent: false,
        dormant: false,
    };
    // Reserve BEFORE sending, so the member's other messages in the same batch
    // cannot each post a warning. `warning_sent` stays false until the send
    // succeeds, so a crash in between can never end in a ban.
    if !state.schedule_impersonation(&pending)? {
        return Ok(());
    }
    let warning_message_id = match send_fixed_reply(
        &config.river,
        room_owner,
        &message.message_id,
        impersonation_warning(grace),
    )
    .await
    {
        Ok(id) => id,
        Err(error) => {
            // Release the reservation so the member's next message tries again.
            state.clear_impersonation(room_owner, pending.subject(), pending.warned_at)?;
            return Err(error.context("could not post the impersonation warning"));
        }
    };
    let stored = PendingImpersonation {
        warning_message_id,
        warning_sent: true,
        ..pending
    };
    match state.update_impersonation(&stored) {
        Ok(true) => {}
        outcome => {
            // The deadline only enforces a record marked sent, so this warning
            // would stand with nothing behind it: take it down now.
            retract_impersonation_warning(config, &stored).await;
            outcome.context("could not record the posted impersonation warning")?;
            tracing::warn!(
                member_id = %stored.member_id,
                "impersonation record changed while warning; warning retracted"
            );
            return Ok(());
        }
    }
    // Written after the record says the warning was sent, and a failure here
    // only costs the repeat rule its history: it never leaves a posted warning
    // that cannot be retracted.
    if let Err(error) = state.record_impersonation_warning(
        room_owner,
        stored.subject(),
        &crate::state::ImpersonationWarning {
            warned_at: now,
            name: stored.warned_name.clone(),
            impersonated_member_id: stored.impersonated_member_id.clone(),
            renamed_away: false,
        },
    ) {
        tracing::error!(
            error = %format!("{error:#}"),
            member_id = %stored.member_id,
            "could not record the impersonation warning history"
        );
    }
    tracing::warn!(
        member_id = %stored.member_id,
        impersonated_member_id = %stored.impersonated_member_id,
        target_message_id = %stored.target_message_id,
        enforce_after = %stored.enforce_after,
        retractable = stored.warning_message_id.is_some(),
        "warned a same-name impersonator; deadline started"
    );
    Ok(())
}

/// How long past the ORIGINAL deadline a failing step (room unreadable, ban
/// rate-limited, preflight failing) is retried, and how far apart the retries
/// are, so a node outage costs a few dozen `riverctl` calls, not one per tick.
const IMPERSONATION_GIVE_UP: std::time::Duration = std::time::Duration::from_secs(1800);
const IMPERSONATION_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
/// After a deadline could not be enforced, how long the member is left alone
/// before a new warning is possible. Without it a member whose ban keeps
/// failing would be re-warned every deadline.
const IMPERSONATION_QUIET: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

async fn impersonation_enforcement_loop(
    config: Arc<Config>,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let due = match state.due_impersonations(Utc::now()) {
            Ok(due) => due,
            Err(error) => {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "impersonation enforcement scan failed"
                );
                continue;
            }
        };
        for pending in due {
            enforce_impersonation_deadline(&config, &state, &members, pending).await;
        }
    }
}

/// Act on one impersonation deadline.
///
/// The member list is read FRESH from the room here, never from the cached
/// roster: the question is whether the member has changed their name, and the
/// roster kept from room events is only as current as the last event. Renamed (to anything other than the name they
/// were warned about), gone from the room, or no earlier holder left ->
/// retract the warning. Still using the warned name, which an earlier holder
/// still uses -> ban, then retract the warning, which would otherwise reply to
/// a message the ban has swept and read as a ban with no warning.
async fn enforce_impersonation_deadline(
    config: &Config,
    state: &ModerationState,
    members: &MemberRegistry,
    pending: PendingImpersonation,
) {
    let finish = |outcome: &str| {
        tracing::info!(member_id = %pending.member_id, outcome, "impersonation deadline closed");
        // Only THIS offence: a newer one for the same member can have been
        // scheduled while this deadline was waiting on the room.
        if let Err(error) =
            state.clear_impersonation(&pending.room_owner, pending.subject(), pending.warned_at)
        {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not clear the impersonation deadline"
            );
        }
    };
    if pending.dormant {
        finish("quiet period over");
        return;
    }
    if config.service.mode != Mode::Enforce {
        retract_impersonation_warning(config, &pending).await;
        finish("no action outside enforce mode");
        return;
    }
    if !pending.warning_sent {
        finish("the warning was never posted; no removal");
        return;
    }
    let roster = match fetch_roster(&config.river, &config.room.owner_verifying_key).await {
        Ok(roster) => roster,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "room unreadable at the impersonation deadline"
            );
            retry_or_give_up(config, state, &pending).await;
            return;
        }
    };
    if let Err(error) = record_roster_nicknames(state, members, &pending.room_owner, &roster) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "could not record nicknames at the impersonation deadline"
        );
    }
    // The key that signed the warned message, never a label lookup. A read
    // error is not "no key": the step is retried.
    let author_key = match state.message_author_key(
        &pending.room_owner,
        &pending.target_message_id,
        &pending.member_id,
    ) {
        Ok(key) => key,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "could not read the signing key of the warned message"
            );
            retry_or_give_up(config, state, &pending).await;
            return;
        }
    };
    // When that key is listed, its OWN row decides deputy standing and the
    // current nickname; a row that merely shares its label does not.
    let listed_key = author_key
        .as_deref()
        .filter(|k| roster.label_of_key.contains_key(*k) || roster.provisional_keys.contains(*k));
    let deputy = match listed_key {
        Some(key) => roster.deputy_keys.contains(key),
        None => roster.deputies.contains(&pending.member_id),
    };
    let immune = deputy
        || config
            .room
            .protected_block(&pending.member_id, author_key.as_deref())
        || config
            .room
            .service_block(&pending.member_id, author_key.as_deref());
    let current_nickname = match listed_key {
        Some(key) => roster.nickname_of_key.get(key).map(String::as_str),
        None => roster
            .nicknames
            .iter()
            .find(|(member_id, _)| member_id == &pending.member_id)
            .map(|(_, nickname)| nickname.as_str()),
    };
    let impersonated_member_id =
        match deadline_outcome(immune, current_nickname, &pending.warned_name, |nickname| {
            find_collision(
                config,
                state,
                &pending.room_owner,
                &roster,
                &pending.member_id,
                nickname,
                author_key.as_deref(),
            )
        }) {
            DeadlineOutcome::Ban { impersonated } => impersonated,
            outcome => {
                // Recorded so that taking this name back soon is a repeat.
                // Only a rename counts: `Left` can come from one bad roster
                // read, or from River pruning the member together with the
                // messages that carried their warning.
                if outcome == DeadlineOutcome::Renamed {
                    if let Err(error) = state.mark_impersonation_renamed(
                        &pending.room_owner,
                        pending.subject(),
                        pending.warned_at,
                    ) {
                        tracing::error!(
                            error = %format!("{error:#}"),
                            "could not record that the member renamed away"
                        );
                    }
                }
                retract_impersonation_warning(config, &pending).await;
                finish(match outcome {
                    DeadlineOutcome::Immune => "member is immune; no removal",
                    DeadlineOutcome::Left => "member no longer in the room",
                    DeadlineOutcome::Renamed => "member renamed; warning retracted",
                    _ => "no earlier holder left; warning retracted",
                });
                return;
            }
        };
    // The read-only preflight runs BEFORE the claim, as in `enforce_severe_ban`:
    // `claim_ban` writes a marker kept unless the ban provably changed nothing,
    // so a failure after it is usually final.
    if let Err(error) = crate::river_action::ban_preflight(&config.river, &pending.room_owner).await
    {
        tracing::warn!(
            error = %format!("{error:#}"),
            member_id = %pending.member_id,
            "ban preflight failed at the impersonation deadline"
        );
        retry_or_give_up(config, state, &pending).await;
        return;
    }
    // The same ban rate limits as a model ban, chosen by the target's class
    // (full-member limits, or the provisional budget for a proof-of-work
    // admitted member). A burst of collisions, real or not, cannot turn into an
    // unbounded burst of permanent removals.
    let looked_up = crate::river_action::resolve_ban_target_by(
        &config.river,
        &pending.room_owner,
        &pending.member_id,
        author_key.as_deref(),
    )
    .await;
    if refuse_ambiguous_target(state, &pending.room_owner, &pending.member_id, &looked_up) {
        retract_impersonation_warning(config, &pending).await;
        go_quiet(state, &pending);
        return;
    }
    let claim = PendingBan {
        verifying_key: author_key,
        room_owner: pending.room_owner.clone(),
        member_id: pending.member_id.clone(),
        decision_id: format!(
            "impersonation-{}-{}",
            pending.member_id,
            pending.warned_at.timestamp()
        ),
        created_at: Utc::now(),
    };
    let (claim_result, ban_target, claim) = match claim_ban_for_member(config, state, &claim).await
    {
        Ok((claimed, target, keyed)) => (Ok(claimed), target, keyed),
        Err(error) => (
            Err(error),
            crate::river_action::BanTarget {
                invited_by_key: None,
                ambiguous: false,
                invited_by: None,
                class: crate::river_action::BanTargetClass::Unknown,
                verifying_key: None,
            },
            claim,
        ),
    };
    match claim_result {
        Ok(BanClaim::Claimed) => {}
        Ok(BanClaim::RateLimited) => {
            crate::alarm::raise(
                crate::alarm::AlarmKind::BanBudgetExhausted,
                &format!(
                    "an impersonation ban of member {} was refused by the ban rate limit",
                    pending.member_id
                ),
            );
            tracing::warn!(
                member_id = %pending.member_id,
                "impersonation ban rate limited"
            );
            retry_or_give_up(config, state, &pending).await;
            return;
        }
        // The marker is permanent, so no later deadline can ban this member
        // either. Going quiet rather than clearing is what stops the next
        // message from starting another warning that cannot be carried out.
        Ok(BanClaim::AlreadyPending) => {
            tracing::warn!(
                member_id = %pending.member_id,
                "a ban on this member was already claimed; impersonation deadline going quiet"
            );
            retract_impersonation_warning(config, &pending).await;
            go_quiet(state, &pending);
            return;
        }
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "could not claim the impersonation ban"
            );
            retry_or_give_up(config, state, &pending).await;
            return;
        }
    }
    match send_ban(config, state, &claim, &ban_target).await {
        // No decision-audit record: this path is deterministic and makes no
        // model call, as for the self-delete deadlines. The ERROR line is the
        // durable record in journald.
        Ok(evidence) => {
            tracing::error!(
                member_id = %pending.member_id,
                impersonated_member_id = %impersonated_member_id,
                evidence = %evidence,
                "banned: nickname still an earlier holder's at the deadline"
            );
            retract_impersonation_warning(config, &pending).await;
            // Cleared BEFORE the sweep below, which also takes a removed
            // member's same-name deadlines and would otherwise retract this
            // notice a second time.
            finish("banned");
            retract_replies_to_removed(config, state, &pending.room_owner, |member| {
                member == pending.member_id
            })
            .await;
        }
        Err(error)
            if error
                .downcast_ref::<crate::river_action::BanNotApplied>()
                .is_some() =>
        {
            release_if_not_applied(state, &claim, &error);
            retry_or_give_up(config, state, &pending).await;
        }
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %pending.member_id,
                "impersonation ban failed after its claim; a human needs to look"
            );
            retract_impersonation_warning(config, &pending).await;
            go_quiet(state, &pending);
        }
    }
}

/// A deadline step failed. Try again shortly, or, past the retry window, take
/// the warning down and leave the member alone for `IMPERSONATION_QUIET`.
async fn retry_or_give_up(
    config: &Config,
    state: &ModerationState,
    pending: &PendingImpersonation,
) {
    match retry_after_failure(
        Utc::now(),
        pending.first_deadline,
        Duration::from_std(IMPERSONATION_GIVE_UP).expect("constant fits"),
        Duration::from_std(IMPERSONATION_RETRY).expect("constant fits"),
    ) {
        Retry::At(at) => {
            let retry = PendingImpersonation {
                enforce_after: at,
                ..pending.clone()
            };
            if let Err(error) = state.update_impersonation(&retry) {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not re-arm the impersonation deadline"
                );
            }
        }
        Retry::GiveUp => {
            tracing::error!(
                member_id = %pending.member_id,
                "impersonation deadline could not be enforced within the retry window"
            );
            retract_impersonation_warning(config, pending).await;
            go_quiet(state, pending);
        }
    }
}

fn go_quiet(state: &ModerationState, pending: &PendingImpersonation) {
    let quiet = PendingImpersonation {
        dormant: true,
        enforce_after: Utc::now() + Duration::from_std(IMPERSONATION_QUIET).expect("constant fits"),
        ..pending.clone()
    };
    if let Err(error) = state.update_impersonation(&quiet) {
        tracing::error!(
            error = %format!("{error:#}"),
            "could not record the impersonation quiet period"
        );
    }
}

async fn retract_impersonation_warning(config: &Config, pending: &PendingImpersonation) {
    let Some(warning_id) = pending.warning_message_id.as_deref() else {
        return;
    };
    if let Err(error) = delete_own_message(&config.river, &pending.room_owner, warning_id).await {
        tracing::error!(
            error = %format!("{error:#}"),
            "could not retract the impersonation warning"
        );
    }
}

/// Retract replies to every member the room records as banned.
///
/// Runs when a room event reports a ban (`ban_added`, or `member_removed` with
/// reason `banned`) and after every reader (re)connect, and is the only way
/// the moderator learns of
/// a ban it did not perform itself (one made by hand with the owner key, say):
/// River emits no delete event for the messages a ban sweeps away. It reads the
/// room's ban list rather than inferring removal from absence in the member
/// list, because a stale or partial member listing omits members who are still
/// present, and acting on that would delete replies they should still see.
///
/// Returns false when it could not read the ban list, so the caller retries.
async fn retract_for_recorded_bans(
    config: &Config,
    state: &ModerationState,
    present: &std::collections::HashSet<String>,
) -> bool {
    let room_owner = &config.room.owner_verifying_key;
    let banned = match fetch_banned_ids(&config.river, room_owner).await {
        Ok(banned) => banned,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "could not read the room's bans; replies to banned members not checked yet"
            );
            return false;
        }
    };
    // Logged every time, so a sweep that ran and found nothing is told apart
    // from one that never ran.
    tracing::info!(
        recorded_bans = banned.len(),
        listed_members = present.len(),
        "checked the room's bans for replies to retract"
    );
    // A recorded ban whose target the room still lists is not keeping them
    // out, whatever riverctl could determine about it.
    retract_replies_to_removed(config, state, room_owner, |member| {
        removed_by_recorded_ban(&banned, present, member)
    })
    .await;
    true
}

/// A member counts as removed by a recorded ban only while the fresh member
/// list no longer shows them. `banned_ids` already excludes bans riverctl
/// judges inert; this guards the rest, so a member still in the room never has
/// their replies taken down.
fn removed_by_recorded_ban(
    banned: &std::collections::HashSet<String>,
    present: &std::collections::HashSet<String>,
    member: &str,
) -> bool {
    banned.contains(member) && !present.contains(member)
}

/// Take down the moderator's nudge or warning to a message its author deleted.
///
/// Without this the reply stays, answering a message that no longer exists, and
/// renders as "Original message unavailable": a correction with nothing visible
/// behind it.
async fn retract_reply_to_deleted(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    target_message_id: &str,
    target_author_id: &str,
) {
    close_name_notice_on(
        config,
        state,
        room_owner,
        target_message_id,
        target_author_id,
    )
    .await;
    let reply_id = match state.take_low_severity_reply(
        room_owner,
        target_message_id,
        target_author_id,
        Utc::now(),
    ) {
        Ok(Some(reply_id)) => reply_id,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not look up the reply to a deleted message"
            );
            return;
        }
    };
    match delete_own_message(&config.river, room_owner, &reply_id).await {
        Ok(()) => tracing::info!(
            target_message_hash = %short_hash(target_message_id),
            "target deleted by its author; moderation reply retracted"
        ),
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not retract the moderation reply to a deleted message"
        ),
    }
}

/// Take down the moderator's replies to members `is_removed` says were banned:
/// their nudges and warnings, and any same-name notice still standing, whose
/// deadline is closed with them since there is no one left to enforce it on.
///
/// A ban sweeps the member's messages, so a reply that survives it answers a
/// message that no longer exists and renders as "Original message unavailable",
/// which reads to everyone else as an accusation with nothing behind it.
/// Best-effort: a failed delete is logged and not retried, as for the other
/// retractions in this file.
async fn retract_replies_to_removed(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    is_removed: impl Fn(&str) -> bool,
) {
    retract_off_topic_heads_ups(config, state, room_owner, &is_removed).await;
    let mut taken = match state.take_low_severity_replies_for(room_owner, &is_removed, Utc::now()) {
        Ok(taken) => taken,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not look up replies to retract for removed members"
            );
            Vec::new()
        }
    };
    match state.take_name_notices_where(room_owner, |notice| is_removed(&notice.member_id)) {
        Ok(notices) => taken.extend(notices.into_iter().filter_map(|notice| {
            notice
                .notice_message_id
                .map(|notice_id| (notice.member_id, notice_id))
        })),
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not look up name notices for removed members"
        ),
    }
    match state.take_name_deadlines_for(room_owner, &is_removed) {
        // A dormant record's notice was already retracted when it went quiet.
        Ok(deadlines) => taken.extend(
            deadlines
                .into_iter()
                .filter(|pending| !pending.dormant)
                .filter_map(|pending| {
                    pending
                        .warning_message_id
                        .map(|notice_id| (pending.member_id, notice_id))
                }),
        ),
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not look up same-name deadlines for removed members"
        ),
    }
    for (member_id, reply_id) in taken {
        match delete_own_message(&config.river, room_owner, &reply_id).await {
            Ok(()) => tracing::info!(
                member_id = %member_id,
                "member removed from the room; moderation reply retracted"
            ),
            Err(error) => tracing::error!(
                error = %format!("{error:#}"),
                member_id = %member_id,
                "could not retract a moderation reply to a removed member"
            ),
        }
    }
}

/// How long after a name notice a member has before posting again under the
/// same name removes them. Stated in `warnings::UNSUITABLE_NAME_NOTICE`.
pub(crate) const NAME_NOTICE_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// A notice nobody answered is dropped (and taken down) after this long. Kept
/// well inside the time River takes to prune a reply out of a room of this
/// traffic (about 100 retained messages at roughly 200 a day).
const NAME_NOTICE_EXPIRY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
/// At most one name notice per this interval, room-wide. A notice threatens
/// removal, so a wave of joiners with bad names must not become a wave of
/// threats; a member refused a slot gets the ordinary reply instead.
const NAME_NOTICE_INTERVAL_SECONDS: i64 = 60;
/// A notice reserved but never marked posted (a crash between the two) is
/// treated as abandoned after this long, so it cannot silence the member's
/// later findings for the whole expiry.
const NAME_NOTICE_ABANDONED_SECONDS: i64 = 120;
/// A message counts as written after the notice only from this long after the
/// notice was posted, both by receive time and by claimed time: a message sent
/// a few seconds after the noticed one was very likely written before the
/// notice was on the member's screen.
const NAME_NOTICE_SEEN_MARGIN_SECONDS: i64 = 60;
/// How many times a notice is renewed for a member never seen while it was
/// fresh, before it is dropped without removing anyone.
const NAME_NOTICE_MAX_RENEWALS: u8 = 1;

/// Whether a finding about the member's NAME is answered with a name notice
/// rather than the reply the model chose.
///
/// The notice can end in a permanent ban, so three signals must agree:
///
/// - BOTH model passes said the finding is about the author's own nickname.
///   The second opinion replaces the first everywhere else; here the first must
///   agree, so a single draw cannot start one (nickname verdicts
///   vary between runs). The two passes read the same prompt and payload,
///   so they share mistakes, which is why the third signal is deterministic.
/// - The category is `nsfw` or `hostility`, the only two whose rules describe an
///   unsuitable name. An `off_topic` name (a political slogan, say) never gets
///   one.
/// - `name_guard::names_an_unsuitable_term` finds that the author's OWN name is
///   an expletive or sexual term. The models also see other members' names;
///   this reads only the author's.
///
/// Deputies and protected members never get one.
fn name_notice_applies(
    first: &crate::verdict::Decision,
    decided: &crate::verdict::Decision,
    is_deputy: bool,
    is_protected: bool,
    nickname: &str,
) -> bool {
    first.about_nickname
        && decided.about_nickname
        && matches!(decided.action, Action::Nudge | Action::Warn)
        && matches!(decided.category, Category::Nsfw | Category::Hostility)
        && !is_deputy
        && !is_protected
        && name_guard::names_an_unsuitable_term(nickname)
}

/// Post a name notice in answer to a name-driven finding.
///
/// Only called when `name_notice_applies`. Returns `true` when the notice now
/// answers the finding (posted, already standing, or a fresh read shows there
/// is nothing to answer), so the caller must NOT also queue the model's reply;
/// `false` when the ordinary reply should go out instead.
///
/// The notice is posted at once rather than through the low-severity queue, so
/// the checks that queue makes before posting are made here: the activation
/// cutoff, that the message still stands, that the member still holds the name
/// and is not a deputy (from a FRESH roster read, because a public notice is
/// not undone by a later immunity check), and a room-wide rate limit. Nothing
/// is recorded against the member for a name-driven `warn`: a recorded warning
/// is shown to the model, which could then escalate the name to a ban inside
/// the notice's own wait, before the member has had the chance it describes.
async fn begin_name_notice(
    config: &Config,
    state: &ModerationState,
    members: &MemberRegistry,
    message: &VerifiedMessage,
    decision_id: &str,
    category: Category,
) -> Result<bool> {
    let room_owner = &message.room_owner;
    // Outside enforce mode the ordinary reply path applies its own mode rules,
    // and a notice that can never be carried out would only be a threat.
    if config.service.mode != Mode::Enforce {
        return Ok(false);
    }
    // Same cutoff as `schedule_warning_if_eligible`.
    if config
        .service
        .activation_at
        .is_some_and(|activation_at| message.first_observed_at < activation_at)
    {
        return Ok(true);
    }
    let now = Utc::now();
    if let Some(existing) = state.name_notice(room_owner, &message.author_id)? {
        let abandoned = !existing.sent
            && now - existing.noticed_at > Duration::seconds(NAME_NOTICE_ABANDONED_SECONDS);
        if !abandoned {
            // A standing notice says what a second would. This also covers a
            // concurrent message from the same member whose notice is being
            // posted.
            tracing::info!(
                member_id = %message.author_id,
                "name finding withheld; a name notice is already standing"
            );
            return Ok(true);
        }
        state.take_name_notice(room_owner, &existing.member_id, existing.noticed_at)?;
    }
    // A member already claimed for a ban cannot be claimed again, so a notice
    // here would promise a removal that cannot happen.
    if member_has_ban_claim(config, state, room_owner, &message.author_id).await? {
        return Ok(false);
    }
    let warned_name = comparable(&message.nickname);
    if warned_name.is_empty() {
        return Ok(false);
    }
    // The ordinary reply is suppressed by these conditions in its own
    // preflight (`low_severity_gate`), so it is left to do so.
    if !state.message_is_current(
        room_owner,
        &message.message_id,
        &message.author_id,
        &message.content_hash(),
    )? {
        return Ok(false);
    }
    let fresh = fetch_roster(&config.river, &config.room.owner_verifying_key).await?;
    record_roster_nicknames(state, members, room_owner, &fresh)?;
    let is_deputy = fresh.deputy_block(&message.author_id, message.author_verifying_key.as_deref());
    let current_name = fresh
        .nicknames
        .iter()
        .find(|(member_id, _)| member_id == &message.author_id)
        .map(|(_, nickname)| comparable(nickname));
    // Used for this decision only: the roster task is the shared roster's
    // one writer (see `check_impersonation`).
    if is_deputy {
        return Ok(false);
    }
    match current_name {
        Some(name) if name == warned_name => {}
        // Already renamed, or gone: there is nothing to tell them.
        _ => {
            tracing::info!(
                member_id = %message.author_id,
                "name finding withheld; the member no longer holds the judged name"
            );
            return Ok(true);
        }
    }
    let now = Utc::now();
    let reserved = NameNotice {
        room_owner: room_owner.clone(),
        member_id: message.author_id.clone(),
        warned_name,
        target_message_id: message.message_id.clone(),
        notice_message_id: None,
        noticed_at: now,
        decision_id: decision_id.to_owned(),
        sent: false,
        seen: false,
        posted_at: None,
        renewals: 0,
        category: Some(category),
    };
    // Reserved BEFORE the rate slot, so a concurrent message from this member
    // finds the reservation and withholds, rather than losing the slot and
    // queueing the ordinary nudge as well.
    if !state.reserve_name_notice(&reserved)? {
        return Ok(true);
    }
    let slot = state.claim_name_notice_slot(
        room_owner,
        now,
        Duration::seconds(NAME_NOTICE_INTERVAL_SECONDS),
    );
    if !matches!(slot, Ok(true)) {
        state.take_name_notice(room_owner, &reserved.member_id, reserved.noticed_at)?;
        slot?;
        tracing::info!(
            member_id = %message.author_id,
            "name notice rate limited; ordinary reply instead"
        );
        return Ok(false);
    }
    post_name_notice(config, state, reserved, &message.message_id).await
}

/// Send a reserved notice as a reply to `reply_to`, and record it as posted.
/// Returns `true` when it is standing, or was closed meanwhile and taken down.
async fn post_name_notice(
    config: &Config,
    state: &ModerationState,
    reserved: NameNotice,
    reply_to: &str,
) -> Result<bool> {
    let room_owner = reserved.room_owner.clone();
    let notice_message_id = match send_fixed_reply(
        &config.river,
        &room_owner,
        reply_to,
        crate::warnings::UNSUITABLE_NAME_NOTICE,
    )
    .await
    {
        Ok(id) => id,
        Err(error) => {
            state.take_name_notice(&room_owner, &reserved.member_id, reserved.noticed_at)?;
            return Err(error.context("could not post the name notice"));
        }
    };
    let posted = NameNotice {
        notice_message_id,
        sent: true,
        posted_at: Some(Utc::now()),
        ..reserved
    };
    match state.update_name_notice(&posted) {
        Ok(true) => {}
        outcome => {
            // Closed while posting (the message was deleted, or the member
            // banned): take the notice down again.
            retract_name_notices(config, vec![posted], "closed while posting").await;
            outcome.context("could not record the posted name notice")?;
            return Ok(true);
        }
    }
    // Deleted while the notice was being sent: the delete event found no
    // notice ID to retract. Checked after the ID is stored, as `warning_loop`
    // does, so whichever side runs second sees the other.
    if matches!(state.message_is_deleted(&room_owner, reply_to), Ok(true)) {
        if let Some(closed) =
            state.take_name_notice(&room_owner, &posted.member_id, posted.noticed_at)?
        {
            retract_name_notices(config, vec![closed], "message deleted while posting").await;
        }
        return Ok(true);
    }
    tracing::warn!(
        decision_id = %posted.decision_id,
        member_id = %posted.member_id,
        target_message_id = %posted.target_message_id,
        retractable = posted.notice_message_id.is_some(),
        "posted a name notice"
    );
    Ok(true)
}

/// What a member's new message means for their standing name notice.
#[derive(Debug, PartialEq, Eq)]
enum NoticeFollowUp {
    /// Not something the notice can be decided on: an edit (it carries an old
    /// message's timing), a join notice (River posts one when a member joins
    /// or rejoins; it is not the member writing anything), a message with no
    /// nickname yet, or a notice that was never posted.
    Ignore,
    /// Posted under any name other than the warned one. A name the check
    /// passes is compliance, however it was respelled or spaced; another
    /// flagged name was never judged and the notice never named it, so it goes
    /// back to the ordinary path.
    Renamed,
    /// Still the unsuitable name, before the wait is over, but not clearly
    /// written after the notice was on screen.
    NotYet,
    /// Still the unsuitable name, before the wait is over, and written well
    /// after the notice was posted: the evidence they had it in front of them.
    NotYetSeen,
    /// Still the unsuitable name, after the wait, from a member already seen.
    KeptName,
    /// Still the unsuitable name, after the wait, but nothing shows the member
    /// saw the notice (they posted once and left). They are told again, once.
    KeptNameUnseen,
}

/// Decide a name notice from the member's own new message.
///
/// "Kept the name" means the name on the message is still the warned one AND
/// still fails `name_guard::names_an_unsuitable_term`. A respelling that folds
/// to the same comparable form but passes the check ("Fucking Great Coder" for
/// "fuckinggreatcoder") is compliance; so is any other name, including another
/// flagged one, which is left to the ordinary path.
///
/// Times are measured from when the notice was POSTED. Both the message's
/// receive time and its author-claimed time must clear each threshold: a
/// message that arrives late after a reconnect carries an old claimed time and
/// so cannot count, and a member who backdates their clock only ever avoids
/// removal, never causes it.
///
/// The nickname on a message is NOT carried by the message: riverctl fills it
/// in from the room's member info when it emits the event, so it can lag a
/// rename. Removal confirms against a fresh roster read
/// (`remove_for_kept_name`), which shares that lag; see THREAT_MODEL.
fn notice_follow_up(
    notice: &NameNotice,
    message: &VerifiedMessage,
    wait: Duration,
    seen_margin: Duration,
) -> NoticeFollowUp {
    if !notice.sent
        || message.edited
        || message.author_id != notice.member_id
        || is_routine_join_notice(message)
        || is_room_event_rendering(message)
    {
        return NoticeFollowUp::Ignore;
    }
    let Some(posted_at) = notice.posted_at else {
        return NoticeFollowUp::Ignore;
    };
    if comparable(&message.nickname).is_empty() {
        return NoticeFollowUp::Ignore;
    }
    // Any change from the warned name closes the notice. A change to a name the
    // check passes is compliance; a change to another flagged name is a new
    // name no model has judged and that the notice never named, so it is left
    // to the ordinary path (which can post a notice of its own) rather than
    // carried into a removal.
    if !name_guard::names_an_unsuitable_term(&message.nickname)
        || comparable(&message.nickname) != notice.warned_name
    {
        return NoticeFollowUp::Renamed;
    }
    let clears = |threshold: DateTime<Utc>| {
        message.first_observed_at >= threshold && message.author_claimed_at >= threshold
    };
    if !clears(posted_at + wait) {
        return if clears(posted_at + seen_margin) {
            NoticeFollowUp::NotYetSeen
        } else {
            NoticeFollowUp::NotYet
        };
    }
    if notice.seen {
        NoticeFollowUp::KeptName
    } else {
        NoticeFollowUp::KeptNameUnseen
    }
}

/// Act on a standing name notice when its member posts. Returns `true` when
/// the member was removed, so nothing else is done with the message.
///
/// Errors are logged and swallowed: one unreadable notice must not stop this
/// member's messages from being moderated at all.
async fn follow_up_name_notice(
    config: &Config,
    state: &ModerationState,
    audits: &RuntimeAudits,
    message: &VerifiedMessage,
    context: &[VerifiedMessage],
    tenure: &crate::membership::MemberTenure,
) -> bool {
    // A notice is only ever carried out in enforce mode. One left over from an
    // earlier run in enforce mode waits, untouched, until enforcement is back.
    if config.service.mode != Mode::Enforce {
        return false;
    }
    match follow_up_name_notice_inner(config, state, audits, message, context, tenure).await {
        Ok(removed) => removed,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %message.author_id,
                "name notice follow-up failed; message processed as usual"
            );
            false
        }
    }
}

async fn follow_up_name_notice_inner(
    config: &Config,
    state: &ModerationState,
    audits: &RuntimeAudits,
    message: &VerifiedMessage,
    context: &[VerifiedMessage],
    tenure: &crate::membership::MemberTenure,
) -> Result<bool> {
    let Some(notice) = state.name_notice(&message.room_owner, &message.author_id)? else {
        return Ok(false);
    };
    if Utc::now() - notice.noticed_at
        >= Duration::from_std(NAME_NOTICE_EXPIRY).expect("constant fits")
    {
        if let Some(expired) =
            state.take_name_notice(&notice.room_owner, &notice.member_id, notice.noticed_at)?
        {
            retract_name_notices(config, vec![expired], "notice expired").await;
        }
        return Ok(false);
    }
    match notice_follow_up(
        &notice,
        message,
        Duration::from_std(NAME_NOTICE_WAIT).expect("constant fits"),
        Duration::seconds(NAME_NOTICE_SEEN_MARGIN_SECONDS),
    ) {
        NoticeFollowUp::Ignore | NoticeFollowUp::NotYet => Ok(false),
        NoticeFollowUp::NotYetSeen => {
            if !notice.seen {
                let seen = NameNotice {
                    seen: true,
                    ..notice
                };
                state.update_name_notice(&seen)?;
            }
            Ok(false)
        }
        NoticeFollowUp::Renamed => {
            close_name_notice(config, state, &notice, "member renamed").await?;
            Ok(false)
        }
        NoticeFollowUp::KeptNameUnseen if notice.renewals >= NAME_NOTICE_MAX_RENEWALS => {
            close_name_notice(config, state, &notice, "not seen after renewal").await?;
            Ok(false)
        }
        NoticeFollowUp::KeptNameUnseen => {
            renew_name_notice(config, state, &notice, message).await?;
            Ok(false)
        }
        NoticeFollowUp::KeptName => {
            remove_for_kept_name(config, state, audits, &notice, message, context, tenure).await
        }
    }
}

async fn close_name_notice(
    config: &Config,
    state: &ModerationState,
    notice: &NameNotice,
    why: &'static str,
) -> Result<()> {
    if let Some(closed) =
        state.take_name_notice(&notice.room_owner, &notice.member_id, notice.noticed_at)?
    {
        retract_name_notices(config, vec![closed], why).await;
    }
    Ok(())
}

/// Tell the member again, under the message they just posted, and restart the
/// wait. Used when nothing shows they saw the first notice: they posted once
/// and left, or the first notice has scrolled out of the room.
async fn renew_name_notice(
    config: &Config,
    state: &ModerationState,
    notice: &NameNotice,
    message: &VerifiedMessage,
) -> Result<()> {
    let Some(old) =
        state.take_name_notice(&notice.room_owner, &notice.member_id, notice.noticed_at)?
    else {
        return Ok(());
    };
    retract_name_notices(config, vec![old.clone()], "renewed under a later message").await;
    let now = Utc::now();
    // A renewal is a new threat in the room, so it takes the same room-wide
    // slot as a first notice; refused, the notice is simply dropped.
    if !state.claim_name_notice_slot(
        &old.room_owner,
        now,
        Duration::seconds(NAME_NOTICE_INTERVAL_SECONDS),
    )? {
        return Ok(());
    }
    let renewed = NameNotice {
        target_message_id: message.message_id.clone(),
        notice_message_id: None,
        noticed_at: now,
        sent: false,
        seen: false,
        posted_at: None,
        renewals: old.renewals.saturating_add(1),
        ..old
    };
    if !state.reserve_name_notice(&renewed)? {
        return Ok(());
    }
    post_name_notice(config, state, renewed, &message.message_id).await?;
    Ok(())
}

/// Remove a member who posted under a name they were told to change, after the
/// wait, having been active while the notice was fresh.
///
/// Before removal it confirms from the room itself, not from the message, that
/// the member still holds the name and is not a deputy, and that the notice is
/// still in the room; a notice that has gone (scrolled out) is renewed instead,
/// within the renewal cap, and dropped after it.
/// Taking the notice record is this path's claim: a notice closed meanwhile
/// (renamed, deleted, banned by hand, expired) is not there to take, and no one
/// is removed. The removal itself goes through `enforce_severe_ban` with an
/// audited decision of its own, so it is capped, claimed and recorded in the
/// ban audit like every other model-backed removal.
#[allow(clippy::too_many_arguments)]
async fn remove_for_kept_name(
    config: &Config,
    state: &ModerationState,
    audits: &RuntimeAudits,
    notice: &NameNotice,
    message: &VerifiedMessage,
    context: &[VerifiedMessage],
    tenure: &crate::membership::MemberTenure,
) -> Result<bool> {
    let fresh = fetch_roster(&config.river, &config.room.owner_verifying_key).await?;
    if fresh.deputies.contains(&notice.member_id) {
        close_name_notice(config, state, notice, "member is a deputy").await?;
        return Ok(false);
    }
    let still_unsuitable = fresh
        .nicknames
        .iter()
        .find(|(member_id, _)| member_id == &notice.member_id)
        .is_some_and(|(_, nickname)| {
            name_guard::names_an_unsuitable_term(nickname)
                && comparable(nickname) == notice.warned_name
        });
    if !still_unsuitable {
        close_name_notice(config, state, notice, "member renamed or left").await?;
        return Ok(false);
    }
    let notice_present = match notice.notice_message_id.as_deref() {
        Some(notice_id) => {
            message_is_present_live(&config.river, &notice.room_owner, notice_id).await?
        }
        None => false,
    };
    if !notice_present {
        // The member cannot be shown to have the notice in front of them now:
        // tell them again, within the same cap as an unseen member.
        if notice.renewals >= NAME_NOTICE_MAX_RENEWALS {
            close_name_notice(config, state, notice, "notice gone after renewal").await?;
        } else {
            renew_name_notice(config, state, notice, message).await?;
        }
        return Ok(false);
    }
    let Some(claimed) =
        state.take_name_notice(&notice.room_owner, &notice.member_id, notice.noticed_at)?
    else {
        return Ok(false);
    };
    let record = kept_name_decision(config, message, context, tenure, &claimed);
    if let Err(error) = audits.decisions.append(
        &record,
        config.audit.max_context_messages,
        config.audit.max_message_bytes,
    ) {
        // Nothing is removed without its record; the notice, already taken,
        // comes down rather than standing with nothing behind it.
        retract_name_notices(config, vec![claimed], "audit write failed").await;
        return Err(error);
    }
    tracing::error!(
        decision_id = %record.decision_id,
        notice_decision_id = %claimed.decision_id,
        member_id = %claimed.member_id,
        "posted again under a nickname the notice asked to change; removing"
    );
    let outcome = enforce_severe_ban(config, state, &audits.bans, &record).await;
    // Whatever the outcome, the notice has done its job or can no longer be
    // carried out (its record is already taken), so it comes down.
    retract_name_notices(config, vec![claimed], "member removed or removal refused").await;
    // Only an executed ban stops the message from being moderated as usual.
    outcome
}

/// The audited decision behind a kept-name removal, in the same shape as
/// `report_abuse_decision`: deterministic, no model call, triggered by the
/// member's own message, and naming the notice's original decision.
fn kept_name_decision(
    config: &Config,
    message: &VerifiedMessage,
    context: &[VerifiedMessage],
    tenure: &crate::membership::MemberTenure,
    notice: &NameNotice,
) -> DecisionAuditRecord {
    let decision = crate::verdict::Decision {
        action: Action::Ban,
        category: notice.category.unwrap_or(Category::Nsfw),
        reason: format!(
            "Posted again under a nickname a notice asked to change; notice decision {}.",
            notice.decision_id
        ),
        about_nickname: true,
    };
    DecisionAuditRecord {
        schema_version: DECISION_AUDIT_SCHEMA_VERSION,
        decision_id: short_hash(&format!(
            "kept-name:{}:{}:{}",
            message.room_owner, message.author_id, message.message_id
        )),
        recorded_at: Utc::now(),
        mode: config.service.mode,
        room_owner: message.room_owner.clone(),
        trigger: message.clone(),
        context: context.to_vec(),
        temporal_signals: temporal_signals(message, &[]),
        tenure: tenure.clone(),
        classifier_model: "name-notice".into(),
        verifier_model: None,
        classifier: decision,
        verifier: None,
        classifier_prompt_tokens: 0,
        classifier_completion_tokens: 0,
        classifier_cost_microusd: 0,
        verifier_prompt_tokens: None,
        verifier_completion_tokens: None,
        verifier_cost_microusd: None,
        classifier_latency_ms: 0,
        verifier_latency_ms: None,
        day_cost_microusd: 0,
        month_cost_microusd: 0,
        newcomer_day_cost_microusd: 0,
        newcomer_month_cost_microusd: 0,
        total_day_cost_microusd: 0,
        total_month_cost_microusd: 0,
        decided_action: Action::Ban,
        classified_content_hash: message.content_hash(),
        second_opinion_note: None,
    }
}

/// Take down posted name notices. Best-effort, as for every retraction here.
async fn retract_name_notices(config: &Config, notices: Vec<NameNotice>, why: &'static str) {
    for notice in notices {
        let Some(notice_id) = notice.notice_message_id.as_deref() else {
            continue;
        };
        match delete_own_message(&config.river, &notice.room_owner, notice_id).await {
            Ok(()) => tracing::info!(
                member_id = %notice.member_id,
                why,
                "name notice retracted"
            ),
            Err(error) => tracing::error!(
                error = %format!("{error:#}"),
                member_id = %notice.member_id,
                why,
                "could not retract a name notice"
            ),
        }
    }
}

/// Drop notices nobody answered within `NAME_NOTICE_EXPIRY`, taking them down.
async fn expire_name_notices(config: &Config, state: &ModerationState) {
    let cutoff = Utc::now() - Duration::from_std(NAME_NOTICE_EXPIRY).expect("constant fits");
    match state.take_name_notices_where(&config.room.owner_verifying_key, |notice| {
        notice.noticed_at < cutoff
    }) {
        Ok(expired) => retract_name_notices(config, expired, "notice expired").await,
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not expire name notices"
        ),
    }
}

/// Close the name notice posted on a message its author deleted, and take the
/// notice down. A deletion is what complying looks like everywhere else here,
/// so the notice must not later remove anyone; if they post again under the
/// name it is judged again.
async fn close_name_notice_on(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    target_message_id: &str,
    target_author_id: &str,
) {
    match state.take_name_notices_where(room_owner, |notice| {
        notice.target_message_id == target_message_id && notice.member_id == target_author_id
    }) {
        Ok(closed) => retract_name_notices(config, closed, "noticed message deleted").await,
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not look up the name notice on a deleted message"
        ),
    }
}

/// The public reply for a queued nudge or warning. `invited` is whether the
/// member holds an invitation to the off-topic room (`invite_off_topic`), and
/// only then may the reply say so.
fn low_severity_reply_text(pending: &PendingLowSeverity, invited: bool) -> &'static str {
    if invited && pending.category == Category::OffTopic && !pending.about_nickname {
        return crate::warnings::topic_text(
            pending.action == LowSeverityAction::FormalWarning,
            true,
        );
    }
    match pending.action {
        LowSeverityAction::Nudge => nudge_text(pending.category, pending.about_nickname),
        LowSeverityAction::FormalWarning => {
            crate::warnings::warning_text(pending.category, pending.about_nickname)
        }
    }
}

/// How long invitations pause after one is definitely refused, so a room the
/// bot can no longer invite to does not post and delete a heads-up there for
/// every off-topic reply.
const OFF_TOPIC_INVITE_PAUSE_MINUTES: i64 = 60;

/// How old a member's invitation must be before a later off-topic reply sends
/// a fresh one rather than referring back to it.
///
/// An invitation only stays acceptable while the inviting identity is still a
/// member of the off-topic room, and River prunes it once its last message
/// there scrolls out, so an old card can be dead. A fresh one comes with a
/// fresh heads-up, which re-adds the identity. Set well below the 24-hour
/// production member cooldown, because that cooldown is stamped when the
/// action is claimed and `invited_at` only after the invitation, which can
/// take a few minutes: at 24 hours a reply landing just past the cooldown
/// would find the old invitation a little under the floor and refer back to
/// it. So in practice every off-topic reply that reaches a member carries a
/// freshly sent invitation; the floor only stops a short configured cooldown
/// from turning into a card per tangent.
const OFF_TOPIC_REINVITE_HOURS: i64 = 20;

/// How long to wait before retrying an invitation refused because the inviting
/// identity was not (yet) a member of the off-topic room. The heads-up is what
/// re-adds a pruned identity, and the invitation reads that room's state back,
/// so a first attempt can race the re-add. A parameter of `invite_off_topic` so
/// tests can pass zero.
const OFF_TOPIC_INVITE_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// Invite the target of an off-topic reply to the off-topic room, if one is
/// configured. Returns whether the member holds an invitation (sent now, or
/// confirmed within `OFF_TOPIC_REINVITE_HOURS`), which decides whether the
/// reply may say so.
///
/// Order matters. The heads-up goes first because posting it is what re-adds
/// the inviting identity if River has pruned it from that room, and a pruned
/// identity cannot mint an invitation. Then, by what riverctl reports
/// (`river_action::refusal`):
/// - refused for the inviter: retried once; refused again, the heads-up is
///   taken down and invitations pause for `OFF_TOPIC_INVITE_PAUSE_MINUTES`,
///   for every member, since every invitation would fail the same way;
/// - refused for this recipient: the heads-up is taken down, nothing else;
/// - anything else leaves it unknown whether a card landed, so nothing is
///   retried, taken down or paused, the reply claims nothing, and the heads-up
///   is kept on the record so removing the member still takes it down.
async fn invite_off_topic(
    config: &Config,
    state: &ModerationState,
    pending: &PendingLowSeverity,
    retry_after: std::time::Duration,
) -> bool {
    let Some(room) = &config.policy.off_topic_room else {
        return false;
    };
    if pending.category != Category::OffTopic || pending.about_nickname {
        return false;
    }
    let target = room.owner_verifying_key.as_str();
    let member = pending.target_member_id.as_str();
    match state.off_topic_invite(&pending.room_owner, target, member) {
        Ok(Some(invite))
            if invite
                .invited_at
                .is_some_and(|at| Utc::now() - at < Duration::hours(OFF_TOPIC_REINVITE_HOURS)) =>
        {
            return true;
        }
        Ok(_) => {}
        Err(error) => {
            // Unknown, so do not risk a second card and heads-up; the reply
            // falls back to the plain text, which claims nothing.
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %member,
                "could not read the off-topic invitation record; not inviting"
            );
            return false;
        }
    }
    match state.off_topic_invite_paused_until(&pending.room_owner, target) {
        Ok(Some(until)) if until > Utc::now() => {
            tracing::info!(
                member_id = %member,
                %until,
                "off-topic invitations are paused after a refusal; replying without one"
            );
            return false;
        }
        Ok(_) => {}
        Err(error) => tracing::error!(
            error = %format!("{error:#}"),
            "could not read the off-topic invitation pause; inviting"
        ),
    }
    let heads_up = crate::warnings::off_topic_heads_up(
        &pending.display_nickname,
        &config.room.protected_nicknames,
    );
    let heads_up_id = match send_room_message(&config.river, target, &heads_up).await {
        Ok(id) => id,
        Err(error) => {
            // Still try: the identity may well still be a member.
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %member,
                "could not post the off-topic heads-up; inviting anyway"
            );
            None
        }
    };
    let note = crate::warnings::OFF_TOPIC_INVITE_NOTE;
    let mut sent = send_dm_invite(&config.river, &pending.room_owner, member, target, note).await;
    if matches!(&sent, Err(error) if refusal(error) == Some(Refusal::Inviter)) {
        tokio::time::sleep(retry_after).await;
        sent = send_dm_invite(&config.river, &pending.room_owner, member, target, note).await;
    }
    let refused = match &sent {
        Ok(()) => None,
        Err(error) => refusal(error),
    };
    if let Some(refusal) = refused {
        let error = sent.expect_err("a refusal is an error");
        tracing::error!(
            error = %format!("{error:#}"),
            member_id = %member,
            ?refusal,
            "off-topic invitation refused; replying without it"
        );
        if let Some(id) = heads_up_id.as_deref() {
            if let Err(error) = delete_own_message(&config.river, target, id).await {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not take down the heads-up for an invitation that was refused"
                );
            }
        }
        if refusal == Refusal::Inviter {
            let until = Utc::now() + Duration::minutes(OFF_TOPIC_INVITE_PAUSE_MINUTES);
            if let Err(error) = state.pause_off_topic_invites(&pending.room_owner, target, until) {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not pause off-topic invitations after a refusal"
                );
            }
        }
        return false;
    }
    let invited = match sent {
        Ok(()) => {
            tracing::warn!(member_id = %member, "off-topic invitation sent");
            true
        }
        Err(error) => {
            // Unknown whether a card landed. Leave the heads-up, claim nothing
            // in the reply, and do not pause: the member is invited again on a
            // later tangent, which at worst repeats a card.
            tracing::error!(
                error = %format!("{error:#}"),
                member_id = %member,
                "off-topic invitation outcome unknown; replying without it"
            );
            false
        }
    };
    let confirmed_at = invited.then(Utc::now);
    if let Err(error) = state.add_off_topic_invite_attempt(
        &pending.room_owner,
        target,
        member,
        heads_up_id,
        confirmed_at,
    ) {
        tracing::error!(
            error = %format!("{error:#}"),
            member_id = %member,
            "could not record the off-topic invitation; a later reply may send another, \
             and removing the member cannot take this heads-up down"
        );
    }
    invited
}

/// Take down the off-topic heads-ups announcing members who have since been
/// removed, so that room is not left welcoming a banned member.
async fn retract_off_topic_heads_ups(
    config: &Config,
    state: &ModerationState,
    room_owner: &str,
    is_removed: impl Fn(&str) -> bool,
) {
    let Some(room) = &config.policy.off_topic_room else {
        return;
    };
    let target = room.owner_verifying_key.as_str();
    let taken = match state.take_off_topic_heads_ups_for(room_owner, target, is_removed) {
        Ok(taken) => taken,
        Err(error) => {
            tracing::error!(
                error = %format!("{error:#}"),
                "could not look up off-topic heads-ups for removed members"
            );
            return;
        }
    };
    // Taken before deleting, as replies are, so two sweeps cannot both act;
    // a delete that fails is logged and the heads-up stays.
    for (member_id, heads_up_id) in taken {
        match delete_own_message(&config.river, target, &heads_up_id).await {
            Ok(()) => {
                tracing::info!(%member_id, "off-topic heads-up retracted for a removed member")
            }
            Err(error) => tracing::error!(
                error = %format!("{error:#}"),
                %member_id,
                "could not retract the off-topic heads-up for a removed member"
            ),
        }
    }
}

async fn warning_loop(config: Arc<Config>, state: Arc<ModerationState>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let now = Utc::now();
        let claimed = state.claim_due_low_severity(
            now,
            POLICY_VERSION,
            Duration::seconds(config.policy.global_action_interval_seconds as i64),
            Duration::hours(config.policy.member_action_cooldown_hours as i64),
            Duration::seconds(config.policy.max_pending_action_age_seconds as i64),
        );
        let pending = match claimed {
            Ok(Some(pending)) => pending,
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "warning queue claim failed");
                continue;
            }
        };
        match low_severity_gate(state.as_ref(), &pending) {
            LowSeverityGate::Post => {}
            LowSeverityGate::Suppress(outcome) => {
                tracing::info!(
                    decision_id = %pending.decision_id,
                    message_id = %pending.target_message_id,
                    member_id = %pending.target_member_id,
                    ?outcome,
                    "suppressed a queued low-severity action before posting"
                );
                if let Err(error) = state.complete_low_severity(&pending, outcome, Utc::now()) {
                    tracing::error!(error = %format!("{error:#}"), "failed to record suppressed warning");
                }
                continue;
            }
        }

        let invited = invite_off_topic(&config, &state, &pending, OFF_TOPIC_INVITE_RETRY).await;
        // The invitation can take a minute or more, so ask the gate again
        // rather than reply on a judgement made before it.
        if let LowSeverityGate::Suppress(outcome) = low_severity_gate(state.as_ref(), &pending) {
            tracing::info!(
                decision_id = %pending.decision_id,
                message_id = %pending.target_message_id,
                member_id = %pending.target_member_id,
                ?outcome,
                invited,
                "suppressed a queued low-severity action after its invitation"
            );
            if let Err(error) = state.complete_low_severity(&pending, outcome, Utc::now()) {
                tracing::error!(error = %format!("{error:#}"), "failed to record suppressed warning");
            }
            continue;
        }
        let text = low_severity_reply_text(&pending, invited);
        match send_fixed_reply(
            &config.river,
            &pending.room_owner,
            &pending.target_message_id,
            text,
        )
        .await
        {
            Ok(reply_message_id) => {
                if pending.action == LowSeverityAction::FormalWarning {
                    let warning = WarningRecord {
                        room_owner: pending.room_owner.clone(),
                        member_id: pending.target_member_id.clone(),
                        category: pending.category,
                        warned_at: Utc::now(),
                        expires_at: Utc::now()
                            + Duration::hours(config.policy.warning_window_hours as i64),
                        triggering_message_id: pending.target_message_id.clone(),
                    };
                    if let Err(error) = state.record_warning(&warning) {
                        tracing::error!(error = %format!("{error:#}"), "sent warning but failed to record warning state");
                    }
                    record_warned_member(&config, &state, &warning.room_owner, &warning.member_id)
                        .await;
                    // Deleted while the warning was being sent, so the member
                    // never saw it and it must not count toward a ban.
                    // Checked after the record is written, so a delete event
                    // that ran first is still caught, and whether or not a
                    // reply ID came back. A delete event arriving after this
                    // is handled in the event loop's delete arm.
                    match state.message_is_deleted(&pending.room_owner, &pending.target_message_id)
                    {
                        Ok(true) => {
                            if let Err(error) = state.clear_unseen_warning(
                                &pending.room_owner,
                                &pending.target_member_id,
                                &pending.target_message_id,
                                WARNING_PROPAGATION_GRACE,
                            ) {
                                tracing::error!(
                                    error = %format!("{error:#}"),
                                    "warned message was deleted mid-send but its warning could not be cleared"
                                );
                            }
                        }
                        Ok(false) => {}
                        Err(error) => tracing::error!(
                            error = %format!("{error:#}"),
                            "could not check whether a warned message was deleted mid-send; its warning stands"
                        ),
                    }
                }
                // Kept so the reply can be taken down when its target is
                // deleted or its author removed (see the delete-event handler
                // and `retract_replies_to_removed`). An older riverctl returns
                // no ID, and the reply then simply stays.
                if let Some(reply_id) = reply_message_id.as_deref() {
                    if let Err(error) = state.record_low_severity_reply(&pending, reply_id) {
                        tracing::error!(
                            error = %format!("{error:#}"),
                            "sent a reply but could not record its ID; it cannot be retracted"
                        );
                    }
                    // The target can be deleted while the reply is being sent,
                    // and the delete event then finds no reply ID to retract.
                    // Checked after the ID is stored, so whichever side runs
                    // second sees the other's write.
                    if matches!(
                        state.message_is_deleted(&pending.room_owner, &pending.target_message_id),
                        Ok(true)
                    ) {
                        retract_reply_to_deleted(
                            &config,
                            &state,
                            &pending.room_owner,
                            &pending.target_message_id,
                            &pending.target_member_id,
                        )
                        .await;
                    }
                }
                if let Err(error) =
                    state.complete_low_severity(&pending, LowSeverityOutcome::Sent, Utc::now())
                {
                    tracing::error!(error = %format!("{error:#}"), "sent warning but failed to finalize action record");
                }
                tracing::warn!(
                    decision_id = %pending.decision_id,
                    member_id = %pending.target_member_id,
                    message_hash = %short_hash(&pending.target_message_id),
                    action = ?pending.action,
                    category = ?pending.category,
                    "public moderation reply sent"
                );
            }
            Err(error) => {
                let _ =
                    state.complete_low_severity(&pending, LowSeverityOutcome::Failed, Utc::now());
                tracing::error!(
                    decision_id = %pending.decision_id,
                    member_id = %pending.target_member_id,
                    error = %format!("{error:#}"),
                    "public moderation reply failed and was not retried"
                );
            }
        }
    }
}

/// Whether a live warning bears on judging `target`.
///
/// A warning is evidence about what the member did AFTER it. An edit of the
/// warned message, or a spam report naming it or anything older, re-judges a
/// post the warning already answered; shown the warning, the model reads that
/// post as carrying on and can ban for the very message it warned about.
///
/// An off_topic warning also does not bear on a message observed within
/// `WARNING_PROPAGATION_GRACE` of it: carrying on after one is a ban, the reply
/// takes time to reach the member's client, and a follow-up typed before it
/// arrived is not defiance of it. Other categories keep no grace, since their
/// offences are judged on the message itself and a grace would hand a member
/// minutes in which a repeat earns only a warning the cooldown swallows.
///
/// A message replayed by a reconnect carries the replay time, so one written
/// before the warning but replayed more than the grace later reads as written
/// after it. That is a documented residual: the reader cannot tell a replayed
/// message from a live one, and the reconnect-backlog flag is no substitute
/// (it rests on the author's claimed time, which an author can backdate while
/// a reconnect's backlog is being delivered, so trusting it here would let a
/// backdated clock dodge the ban step).
fn warning_bears_on(warning: &WarningRecord, target: &VerifiedMessage) -> bool {
    warning.triggering_message_id != target.message_id
        && warning.warned_at < target.first_observed_at
        && (warning.category != Category::OffTopic
            || warning.warned_at + WARNING_PROPAGATION_GRACE < target.first_observed_at)
}

const WARNING_PROPAGATION_GRACE: Duration = Duration::minutes(5);

/// Remove the moderator's own automated messages from the classifier context.
///
/// Only the automated `service_member_ids` are removed. A human moderator asking
/// the room to drop a subject is genuine context, and ignoring a human redirect
/// is exactly the repeat behaviour that SHOULD escalate; the bug is the machine
/// citing its own output as proof the member is defying it.
fn strip_service_messages(
    context: Vec<VerifiedMessage>,
    service_member_keys: &[String],
) -> Vec<VerifiedMessage> {
    context
        .into_iter()
        .filter(|candidate| {
            !candidate
                .author_verifying_key
                .as_deref()
                .is_some_and(|key| service_member_keys.iter().any(|k| k == key))
        })
        .collect()
}

/// Tenure screening is the lowest-priority consumer of the model budget. It is
/// speculative, whereas an explicit report or a deterministic high-signal
/// trigger is evidence that something is already wrong. A busy day of newcomer
/// chatter must therefore never exhaust the budget a later report will need, so
/// screening stops short of the daily cap and the remaining headroom is reserved
/// for the evidence-backed routing paths.
const TIER_SCREENING_BUDGET_PERCENT: u64 = 70;

/// Both the daily and the monthly cap must be respected, because they bind on
/// very different timescales and only the monthly one can strand the service.
/// The daily cap refills every day, so exhausting it costs at most a few hours
/// of screening. The monthly cap does not: sustained screening at 70% of the
/// daily cap would exhaust a monthly cap set to a few days' worth of daily caps
/// in about a week, and once `reserve()` starts refusing on `MonthlySpend`
/// nothing is classified at all for the rest of the month, reports included.
/// Checking only the daily figure would therefore trade a fixed daily pause for
/// a multi-week outage.
fn tier_screening_within_budget(budgets: &BudgetLedger, config: &Config) -> Result<bool> {
    let status = budgets.status(Utc::now())?;
    let within =
        |spent: u64, cap: u64| spent < cap.saturating_mul(TIER_SCREENING_BUDGET_PERCENT) / 100;
    let ok = within(
        status.day_reserved_microusd,
        config.limits.daily_budget_microusd,
    ) && within(
        status.month_reserved_microusd,
        config.limits.monthly_budget_microusd,
    );
    if !ok {
        crate::alarm::raise(
            crate::alarm::AlarmKind::ModelBudgetExhausted,
            "model spend is past the tier-screening share of the budget; ordinary messages are no longer screened",
        );
    }
    Ok(ok)
}

/// Shared with `evaluate` so measurement spends through the SAME accounting as
/// production. A second copy of this arithmetic in the eval path is exactly the
/// mirrored-logic drift that lets one side silently stop matching the other.
pub fn reserve(
    config: &Config,
    budgets: &BudgetLedger,
    request_id: &str,
    author_id: &str,
    payload_bytes: usize,
    role: ModelRole,
) -> Result<crate::budget::Reservation> {
    reserve_in(
        BudgetLane::General,
        config,
        budgets,
        request_id,
        author_id,
        payload_bytes,
        role,
    )
}

/// [`reserve`] against a chosen budget lane. The refusal is returned as a
/// typed `BudgetDenied` inside the `anyhow::Error`, so a caller can tell a
/// spent cap (fail closed) from any other failure with [`is_cap_denial`].
pub fn reserve_in(
    lane: BudgetLane,
    config: &Config,
    budgets: &BudgetLedger,
    request_id: &str,
    author_id: &str,
    payload_bytes: usize,
    role: ModelRole,
) -> Result<crate::budget::Reservation> {
    reserve_with_output_in(
        lane,
        config,
        budgets,
        request_id,
        author_id,
        payload_bytes,
        role,
        config.model.max_output_tokens,
    )
}

/// [`reserve_in`] for a call that will ask for `output_tokens` of output rather
/// than the configured budget (the retry of an answer that ran out of room), so
/// the larger worst case is what the ledger holds.
#[allow(clippy::too_many_arguments)]
pub fn reserve_with_output_in(
    lane: BudgetLane,
    config: &Config,
    budgets: &BudgetLedger,
    request_id: &str,
    author_id: &str,
    payload_bytes: usize,
    role: ModelRole,
    output_tokens: u64,
) -> Result<crate::budget::Reservation> {
    let request_bytes = (payload_bytes as u64)
        .checked_add(MODEL_REQUEST_OVERHEAD_BYTES)
        .context("request byte reservation overflow")?;
    let amount = config.model.maximum_request_cost_with_output_microusd(
        request_bytes,
        output_tokens,
        role,
    )?;
    budgets
        .reserve_in(
            lane,
            request_id,
            author_id,
            amount,
            Utc::now(),
            &config.limits,
        )
        .map_err(|denied| {
            alarm_for_denied_reservation(lane, &denied, author_id);
            anyhow::Error::new(denied)
        })
}

/// Which budget lane pays for a model call. Only PLAIN screening of a
/// newcomer's ordinary message uses the newcomer lane. Anything with its own
/// evidence (a report, a join-notice name check, a flagged nickname, a
/// high-signal message) stays on the general lane, so spending the newcomer
/// lane cheaply, with throwaway keys, cannot switch those checks off.
fn choose_model_lane(
    tier: TrustTier,
    is_report: bool,
    is_join_notice: bool,
    is_high_signal: bool,
    nickname_flagged: bool,
) -> BudgetLane {
    if tier == TrustTier::Probationary
        && !is_report
        && !is_join_notice
        && !is_high_signal
        && !nickname_flagged
    {
        BudgetLane::Newcomer
    } else {
        BudgetLane::General
    }
}

/// Whether this member counts as a FULL member, for the two rules that protect
/// one: an unconfirmed ban becomes a warning, and the fixed term rule cannot
/// ban one. Tenure-based today (any tier above probationary). This is the ONE
/// place that decides it: switching to the room roster's class
/// (`BanTargetClass`) is a change to this function alone.
fn is_full_member(tier: TrustTier) -> bool {
    tier != TrustTier::Probationary
}

/// The tier used for the protections against the bot (see `is_full_member`).
/// Leniency needs a known key, so `tier` comes from the key's own tenure; a
/// protection must not depend on one. For a message with no key the label's
/// own record also counts, so a full member whose key is missing keeps them. A
/// message that carries a key is judged on the key alone.
fn protection_tier(
    members: &MemberRegistry,
    message: &VerifiedMessage,
    tier: TrustTier,
    policy: &crate::config::PolicyConfig,
) -> TrustTier {
    let keyed = message
        .author_verifying_key
        .as_deref()
        .is_some_and(|key| !key.is_empty());
    if keyed {
        return tier;
    }
    match members.label_record(&message.room_owner, &message.author_id) {
        Ok(Some(record)) => {
            let by_label = record.trust_tier(message.first_observed_at, false, policy);
            if is_full_member(by_label) {
                by_label
            } else {
                tier
            }
        }
        _ => tier,
    }
}

/// A first pass whose second opinion must not be allowed to cancel it by
/// failing: a warning or a ban, or anything the model called sexual
/// exploitation. A nudge is not in this class and keeps its old handling.
fn is_severe_first_pass(first: &crate::verdict::Decision) -> bool {
    matches!(first.action, Action::Warn | Action::Ban)
        || first.category == Category::SexualExploitation
}

/// Whether `error` is the budget refusing a call because a cap is spent.
fn is_cap_denial(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::budget::BudgetDenied>()
        .is_some_and(crate::budget::BudgetDenied::is_cap)
}

/// What stands in for the model when a message has NO MODEL VERDICT: the
/// budget is spent (either lane, or one author's limit), or the call failed for
/// any other reason (a provider timeout, a 5xx, a 429 under load: exactly what
/// a flood produces). It applies by who the author IS, not by which budget
/// lane the call happened to be routed to: any provisional author gets the
/// zero-cost rules (`crate::newcomer_fallback`). FAIL CLOSED, without a model
/// call and without locking the room.
///
/// Full members, deputies, protected and service ids are never removed (the
/// roster must list the author as provisional). Removals go through the
/// ordinary provisional ban path, so the provisional ban budget bounds them,
/// and `fallback_bans_per_hour` bounds them again. Every outcome writes the
/// same decision and ban audit records as any other decision, so the triage
/// procedure finds it.
///
/// Locking the room (`--public-admission false`) is deliberately NOT done
/// here. It needs the owner key to write the room's configuration, and an
/// automated config write by the moderator was ruled out; a human decides on
/// the alarm.
/// What the paid first model said, kept when the second opinion fails, so the
/// record of the fallback decision does not lose evidence that was bought.
#[derive(Clone)]
struct FirstOpinion {
    decision: crate::verdict::Decision,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost_microusd: u64,
    latency_ms: u64,
}

#[derive(Clone)]
struct NewcomerFallback<'a> {
    config: &'a Config,
    state: &'a ModerationState,
    audits: &'a RuntimeAudits,
    message: &'a VerifiedMessage,
    context: &'a [VerifiedMessage],
    tenure: &'a crate::membership::MemberTenure,
    /// Recorded in the audit as the signals the decision was made on.
    signals: &'a TemporalSignals,
    /// What the rules read: unique message ids, see `count_author_messages`.
    counts: crate::newcomer_fallback::Counts,
    /// Spend in both lanes when the decision was made, for the audit record.
    budget: crate::budget::BudgetReport,
    /// The author's name is exactly a protected identity's.
    name_is_protected_identity: bool,
    /// Set only when the second opinion failed after the first one worked.
    first_opinion: Option<FirstOpinion>,
}

/// A model call failed with `error`. An outage (anything but a budget refusal)
/// raises its own alarm first, so the owner hears about it before any ban.
/// Then the fallback rules run. Returns whether the author was removed.
///
/// Returns what happened (`FallbackOutcome`).
///
/// `record_unscreened`: also write a decision record when nothing was done, so
/// a message that went unscreened is on record. Off for the second-opinion
/// pass, whose message gets its own record afterwards.
async fn on_model_failure(
    fallback: &NewcomerFallback<'_>,
    error: &anyhow::Error,
    record_unscreened: bool,
) -> FallbackOutcome {
    use crate::budget::BudgetDenied;
    use crate::newcomer_fallback::Cause;
    let (cause, text) = match error.downcast_ref::<BudgetDenied>() {
        // Money is spent: that says nothing about the newcomer.
        Some(denied @ (BudgetDenied::DailySpend | BudgetDenied::MonthlySpend)) => (
            Cause::BudgetSpent,
            format!("model budget refused the call ({denied})"),
        ),
        // A request-rate cap is a throttle, and failed calls count toward it,
        // so a long outage reaches it. It keeps the (higher) outage
        // thresholds, and is not itself an outage alarm: the refused
        // reservation raised its own.
        Some(denied) if denied.is_cap() => (
            Cause::ModelFailure,
            format!("model request limit reached ({denied})"),
        ),
        _ => {
            let detail: String = format!("{error:#}").chars().take(80).collect();
            crate::alarm::raise(
                crate::alarm::AlarmKind::ModelCallFailing,
                &format!("a model call failed ({detail}); newcomers are covered only by the zero-cost fallback rules"),
            );
            (Cause::ModelFailure, format!("model call failed: {detail}"))
        }
    };
    fallback.run(cause, &text, record_unscreened).await
}

/// What the fallback did for one message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FallbackOutcome {
    /// The author was removed.
    removed: bool,
    /// A decision record for this message's final outcome was written, so a
    /// caller that would write one itself must not.
    recorded: bool,
}

impl NewcomerFallback<'_> {
    async fn run(
        &self,
        cause: crate::newcomer_fallback::Cause,
        cause_text: &str,
        record_unscreened: bool,
    ) -> FallbackOutcome {
        use crate::newcomer_fallback::{fallback_reason, FallbackInput};
        let reason = fallback_reason(
            &FallbackInput {
                counts: self.counts,
                content: &self.message.content,
                name_is_protected_identity: self.name_is_protected_identity,
                cause,
            },
            &self.config.limits.newcomer,
        );
        let Some(reason) = reason else {
            let recorded = record_unscreened
                && self
                    .record(
                        Action::Allow,
                        Category::None,
                        format!(
                            "Message not screened by the model ({cause_text}); no newcomer fallback rule applied."
                        ),
                    )
                    .is_some();
            return FallbackOutcome {
                removed: false,
                recorded,
            };
        };
        let target = crate::river_action::resolve_ban_target(
            &self.config.river,
            &self.message.room_owner,
            &self.message.author_id,
        )
        .await;
        if target.class != crate::river_action::BanTargetClass::Provisional {
            let recorded = record_unscreened
                && self
                    .record(
                        Action::Allow,
                        Category::None,
                        format!(
                            "Message not screened by the model ({cause_text}); the author is not a provisional member, so the newcomer fallback does not apply."
                        ),
                    )
                    .is_some();
            return FallbackOutcome {
                removed: false,
                recorded,
            };
        }
        if self.config.service.mode != Mode::Enforce {
            let recorded = self
                .record(
                    Action::Ban,
                    Category::Abuse,
                    format!(
                        "Newcomer fallback ({cause_text}): {}; no model call.",
                        reason.describe()
                    ),
                )
                .is_some();
            tracing::warn!(
                member_id = %self.message.author_id,
                mode = ?self.config.service.mode,
                reason = reason.describe(),
                "newcomer fallback WOULD ban this provisional member (not enforcing)"
            );
            return FallbackOutcome {
                removed: false,
                recorded,
            };
        }
        // One removal at a time per author: the roster is reused for seconds
        // and messages run concurrently, so more of an author's messages are
        // in flight while the first is removing them. The others do nothing
        // (and write no "ban" record for a removal that is not theirs).
        let authors = &self.audits.fallback_bans;
        if !authors.begin_removal(&self.message.author_id) {
            return FallbackOutcome::default();
        }
        let outcome = self.remove(cause, cause_text, &reason).await;
        authors.end_removal(&self.message.author_id);
        outcome
    }

    /// Give the cap slot back only when the removal DEFINITELY did not happen.
    /// A ban that went out and then failed to be confirmed (a transport error
    /// after sending, an audit write that failed) leaves its claim in place, and
    /// the member may be gone; keeping the slot errs towards the cap.
    async fn refund_unless_uncertain(&self, slot: Option<std::time::Instant>) {
        let Some(slot) = slot else { return };
        let may_have_happened = member_has_ban_claim(
            self.config,
            self.state,
            &self.message.room_owner,
            &self.message.author_id,
        )
        .await
        .unwrap_or(true);
        if !may_have_happened {
            self.audits.fallback_bans.refund(slot);
        }
    }

    async fn remove(
        &self,
        cause: crate::newcomer_fallback::Cause,
        cause_text: &str,
        reason: &crate::newcomer_fallback::FallbackReason,
    ) -> FallbackOutcome {
        // Already removed (an earlier message of theirs finished first).
        if member_has_ban_claim(
            self.config,
            self.state,
            &self.message.room_owner,
            &self.message.author_id,
        )
        .await
        .unwrap_or(false)
        {
            return FallbackOutcome::default();
        }
        // The hourly cap is for a model FAILURE, where a false positive is the
        // worry. A spent budget is bounded by the provisional ban budget. The
        // slot is taken BEFORE the ban is awaited (so concurrent authors
        // cannot overshoot) and given back unless the ban happens. When the
        // cap is reached the fallback is off for the rest of the hour, so
        // that gets its own alarm kind, written every time.
        let slot = if cause == crate::newcomer_fallback::Cause::ModelFailure {
            let slot = self
                .audits
                .fallback_bans
                .reserve(self.config.limits.newcomer.fallback_bans_per_hour);
            if slot.is_none() {
                crate::alarm::record(
                    crate::alarm::AlarmKind::FallbackBanCapReached,
                    &format!(
                        "the hourly newcomer-fallback ban cap is reached while the model is failing; provisional member {} was NOT removed and the room is unprotected by the fallback until the hour passes",
                        self.message.author_id
                    ),
                );
                let recorded = self
                    .record(
                        Action::Allow,
                        Category::None,
                        format!(
                            "Newcomer fallback matched ({}) but the hourly fallback ban cap is reached; nobody removed.",
                            reason.describe()
                        ),
                    )
                    .is_some();
                return FallbackOutcome {
                    removed: false,
                    recorded,
                };
            }
            slot
        } else {
            None
        };
        let refund = || {
            if let Some(slot) = slot {
                self.audits.fallback_bans.refund(slot);
            }
        };
        let Some(record) = self.record(
            Action::Ban,
            Category::Abuse,
            format!(
                "Newcomer fallback ({cause_text}): {}; no model call.",
                reason.describe()
            ),
        ) else {
            // Nothing is removed without its record. The write failure is
            // alarmed inside `record`.
            refund();
            return FallbackOutcome::default();
        };
        match enforce_severe_ban(self.config, self.state, &self.audits.bans, &record).await {
            Ok(true) => {
                crate::alarm::record(
                    crate::alarm::AlarmKind::NewcomerFallbackBan,
                    &format!(
                        "banned provisional member {} without a model call ({cause_text}): {}",
                        self.message.author_id,
                        reason.describe()
                    ),
                );
                FallbackOutcome {
                    removed: true,
                    recorded: true,
                }
            }
            Ok(false) => {
                self.refund_unless_uncertain(slot).await;
                FallbackOutcome {
                    removed: false,
                    recorded: true,
                }
            }
            Err(error) => {
                self.refund_unless_uncertain(slot).await;
                tracing::error!(
                    error = %format!("{error:#}"),
                    member_id = %self.message.author_id,
                    "newcomer fallback ban failed"
                );
                FallbackOutcome {
                    removed: false,
                    recorded: true,
                }
            }
        }
    }

    /// Write the decision record; `None` if it could not be written (which
    /// raises an alarm: the fallback then removes nobody).
    fn record(
        &self,
        action: Action,
        category: Category,
        reason: String,
    ) -> Option<DecisionAuditRecord> {
        let reason = match &self.first_opinion {
            Some(first) => {
                let mut text = format!(
                    "{reason} First opinion: {:?}/{:?}.",
                    first.decision.action, first.decision.category
                );
                text.truncate(240);
                text
            }
            None => reason,
        };
        let decision = crate::verdict::Decision {
            action,
            category,
            reason,
            about_nickname: self.name_is_protected_identity,
        };
        let first = self.first_opinion.as_ref();
        let message = self.message;
        let record = DecisionAuditRecord {
            schema_version: DECISION_AUDIT_SCHEMA_VERSION,
            decision_id: short_hash(&format!(
                "newcomer-fallback:{}:{}:{}",
                message.room_owner, message.author_id, message.message_id
            )),
            recorded_at: Utc::now(),
            mode: self.config.service.mode,
            room_owner: message.room_owner.clone(),
            trigger: message.clone(),
            context: self.context.to_vec(),
            temporal_signals: self.signals.clone(),
            tenure: self.tenure.clone(),
            classifier_model: "newcomer-fallback".into(),
            verifier_model: None,
            classifier: decision,
            verifier: None,
            classifier_prompt_tokens: first.map_or(0, |f| f.prompt_tokens),
            classifier_completion_tokens: first.map_or(0, |f| f.completion_tokens),
            classifier_cost_microusd: first.map_or(0, |f| f.cost_microusd),
            verifier_prompt_tokens: None,
            verifier_completion_tokens: None,
            verifier_cost_microusd: None,
            classifier_latency_ms: first.map_or(0, |f| f.latency_ms),
            verifier_latency_ms: None,
            day_cost_microusd: self.budget.general.day_reserved_microusd,
            month_cost_microusd: self.budget.general.month_reserved_microusd,
            newcomer_day_cost_microusd: self.budget.newcomer.day_reserved_microusd,
            newcomer_month_cost_microusd: self.budget.newcomer.month_reserved_microusd,
            total_day_cost_microusd: self.budget.total_day_microusd(),
            total_month_cost_microusd: self.budget.total_month_microusd(),
            decided_action: action,
            classified_content_hash: message.content_hash(),
            second_opinion_note: None,
        };
        match self.audits.decisions.append(
            &record,
            self.config.audit.max_context_messages,
            self.config.audit.max_message_bytes,
        ) {
            Ok(()) => Some(record),
            Err(error) => {
                crate::alarm::raise(
                    crate::alarm::AlarmKind::DecisionAuditWriteFailed,
                    &format!(
                        "could not write a newcomer fallback decision record ({error:#}); the fallback removes nobody without its record"
                    ),
                );
                None
            }
        }
    }
}

/// A model call the budget refused leaves that message unmoderated, which is
/// the moment an attacker who can exhaust the budget wants. Say so.
fn alarm_for_denied_reservation(
    lane: BudgetLane,
    denied: &crate::budget::BudgetDenied,
    author_id: &str,
) {
    use crate::alarm::{raise, AlarmKind};
    use crate::budget::BudgetDenied::*;
    if lane == BudgetLane::Newcomer && denied.is_lane_exhaustion() {
        raise(
            AlarmKind::NewcomerBudgetExhausted,
            &format!(
                "newcomer model budget spent ({denied}); provisional authors are no longer screened by the model, only the zero-cost fallback rule applies; last author {author_id}"
            ),
        );
        return;
    }
    match denied {
        DailySpend | MonthlySpend => {
            raise(
                AlarmKind::ModelBudgetExhausted,
                &format!("model spend cap reached ({denied}); messages go unmoderated"),
            );
        }
        RequestsMinute | RequestsHour | RequestsDay | RequestsAuthorHour => {
            raise(
                AlarmKind::ModelRateLimited,
                &format!("model request limit reached ({denied}); last author {author_id}"),
            );
        }
        // A duplicate request id is not exhaustion, and a ledger failure is
        // already an error on the processing path.
        DuplicateRequest | Ledger(_) => {}
    }
}

/// Shared with `evaluate`; see [`reserve`].
pub fn reconcile(
    config: &Config,
    budgets: &BudgetLedger,
    request_id: &str,
    result: &ModelResult,
    role: ModelRole,
) -> Result<u64> {
    let actual = config.model.token_cost_microusd(
        result.usage.prompt_tokens,
        result.usage.completion_tokens,
        role,
    )?;
    budgets.reconcile(request_id, actual)?;
    Ok(actual)
}

fn request_id(pass: &str, message: &VerifiedMessage) -> String {
    short_hash(&format!(
        "{pass}:{}:{}:{}",
        message.room_owner,
        message.message_id,
        message.content_hash()
    ))
}

fn short_hash(value: &str) -> String {
    blake3::hash(value.as_bytes()).to_hex()[..24].to_owned()
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

/// What to ask the model, and under whose budget.
struct ModelCallSpec<'a> {
    payload: &'a [u8],
    author_id: &'a str,
    request_id: &'a str,
    pass: ModelPass,
    role: ModelRole,
    lane: BudgetLane,
    /// The output-token budget this call asks for, and is reserved at.
    max_output_tokens: u64,
}

/// One model call that has been paid for and settled.
struct MeteredCall {
    result: ModelResult,
    cost_microusd: u64,
    reserved_microusd: u64,
    /// The model call alone, excluding ledger writes.
    latency_ms: u64,
}

/// Reserve, call the model, and ALWAYS settle the reservation.
///
/// Both model call sites go through this, which is the point: an unsettled reservation was one
/// path forgetting to settle, and the SAME omission was found on the other
/// path. A shared helper makes "forget one
/// path" impossible rather than merely tested for. A reviewer showed the previous
/// source-scrape pin passed when a release was wrapped in `if false`, so the
/// structure has to carry this, not a text match.
///
/// Returns the result, its reconciled cost, and how long the MODEL call took.
///
/// "Settle" means settle on EVERY exit: a failed model call and a failed
/// reconcile both release. An earlier version of this helper released only on the
/// failed call, while its comment said it always released, so a reconcile failure
/// left the worst-case amount standing forever. That is the bug this helper was
/// written to make impossible, reopened inside the helper. It is also the failure the
/// error arms must avoid.
///
/// The error is returned unchanged and what the caller does with it differs: the
/// classifier abandons the message, the second opinion carries on without one.
/// That choice stays with the caller.
///
/// The latency returned covers the model call ONLY. Measuring it at the call site
/// would now include the ledger's reserve and reconcile writes, which is not what
/// `classifier_latency_ms` has ever meant in the audit.
async fn metered_classify(
    config: &Config,
    budgets: &BudgetLedger,
    model: &OpenAiModelClient,
    spec: ModelCallSpec<'_>,
) -> Result<MeteredCall> {
    let ModelCallSpec {
        payload,
        author_id,
        request_id,
        pass,
        role,
        lane,
        max_output_tokens,
    } = spec;
    let reservation = reserve_with_output_in(
        lane,
        config,
        budgets,
        request_id,
        author_id,
        payload.len(),
        role,
        max_output_tokens,
    )?;
    let started = Instant::now();
    let call = model
        .classify_with_limit(payload, pass, author_id, max_output_tokens)
        .await;
    if call.is_ok() {
        // A call that works ends an outage the alarm announced.
        crate::alarm::model_call_succeeded();
    }
    let latency_ms = duration_ms(started.elapsed());
    match call {
        Ok(result) => match reconcile(config, budgets, request_id, &result, role) {
            Ok(cost_microusd) => Ok(MeteredCall {
                result,
                cost_microusd,
                reserved_microusd: reservation.reserved_microusd,
                latency_ms,
            }),
            Err(error) => {
                // The call succeeded and the accounting did not. Release anyway:
                // holding the worst-case amount for a call we cannot price is the
                // same leak as holding it for one that never happened, and it
                // trips the cap during whatever is already going wrong.
                release_unused_reservation(budgets, request_id, role);
                Err(error)
            }
        },
        Err(error) => {
            release_unused_reservation(budgets, request_id, role);
            Err(error)
        }
    }
}

/// Give back a reservation whose model call never produced usage figures.
///
/// `reconcile(id, 0)` refunds the whole worst-case amount from the spend
/// counters. The request-COUNT buckets are deliberately NOT refunded, so a
/// failed attempt still counts against the per-minute/hour/day rate limits,
/// which is right: the attempt happened.
///
/// Zero is the honest figure rather than a guess. A call that failed to connect
/// or was refused consumed nothing. A call that timed out after the provider did
/// the work may have been billed, and this under-counts that case; the
/// alternative is the bug being fixed here, where the worst-case amount is held
/// forever. That tradeoff is the wrong way round in production: leaks are largest
/// exactly when the provider is already failing, so holding them pushes the cap
/// to trip during precisely the conditions that most need remaining capacity.
///
/// Deliberately NOT the same choice as the `evaluate` path, which leaves a failed
/// reservation standing on purpose. There the goal is to stop a runaway
/// measurement sooner; here it is to keep classifying.
fn release_unused_reservation(budgets: &BudgetLedger, request_id: &str, role: ModelRole) {
    if let Err(error) = budgets.reconcile(request_id, 0) {
        tracing::warn!(
            error = %format!("{error:#}"),
            role = ?role,
            "could not release the reservation for a failed model call"
        );
    }
}

/// Whether a queued low-severity action should still be posted.
///
/// Returned as a VALUE rather than decided inline, so the decision can be tested
/// directly. An earlier version of this fix left the decision inline and pinned
/// the wiring by scraping the source for two strings; a reviewer showed that
/// deleting the single `continue;` reintroduced the original bug verbatim with every
/// test still green. A scrape that does not anchor on control flow is not a
/// wiring test, and the fix is to stop needing one.
#[derive(Debug, PartialEq, Eq)]
enum LowSeverityGate {
    Post,
    Suppress(LowSeverityOutcome),
}

/// The checks run immediately before a queued nudge or warning is posted.
///
/// Order matters only in which reason gets recorded when both apply; either way
/// the action is suppressed.
fn low_severity_gate(state: &ModerationState, pending: &PendingLowSeverity) -> LowSeverityGate {
    match member_still_holds_the_judged_name(state, pending) {
        Ok(false) => {
            return LowSeverityGate::Suppress(LowSeverityOutcome::SuppressedNicknameChanged)
        }
        Ok(true) => {}
        Err(error) => {
            // Do not suppress on a lookup failure: that would silently drop real
            // moderation whenever the registry hiccups.
            tracing::warn!(
                decision_id = %pending.decision_id,
                member_id = %pending.target_member_id,
                error = %format!("{error:#}"),
                "could not read the member's current nickname; proceeding"
            );
        }
    }
    match state.message_is_current(
        &pending.room_owner,
        &pending.target_message_id,
        &pending.target_member_id,
        &pending.classified_content_hash,
    ) {
        Ok(true) => LowSeverityGate::Post,
        Ok(false) => LowSeverityGate::Suppress(LowSeverityOutcome::SuppressedChangedOrDeleted),
        Err(error) => {
            // Keep the identifiers the old inline version logged. An ERROR with
            // no decision_id or message_id cannot be traced back to anything.
            tracing::error!(
                decision_id = %pending.decision_id,
                message_id = %pending.target_message_id,
                error = %format!("{error:#}"),
                "warning preflight failed"
            );
            LowSeverityGate::Suppress(LowSeverityOutcome::Failed)
        }
    }
}

/// Does the member still hold the display name that was judged?
///
/// `message_is_current` asks whether the MESSAGE still stands, which is the wrong
/// question when the finding was about the member's display name: the message is
/// untouched and the name has changed. Without this, a member who reads the room,
/// understands, and renames inside the grace window is still publicly corrected
/// for a name they no longer hold, and for a `warn` it is recorded against them
/// as well.
///
/// Compared in `comparable` form on both sides, so a cosmetic edit (case,
/// spacing) is NOT treated as a fix.
///
/// Returns true, meaning "proceed", when there is no evidence either way: an
/// empty stored name (a record written before the field existed) or no holding on
/// file. Absence of evidence must not silently cancel moderation.
///
/// KNOWN LIMIT, and it bounds how often this helps. The holding this reads is
/// updated from three places: a per-message sighting when the member sends a
/// fresh message, the room's `nickname_changed` event (recorded a few seconds
/// after the rename reaches the stream), and a full roster read on every reader
/// connect. The grace window is 60 seconds. So a member who fixes their name
/// and then SAYS something inside the window is seen and spared, and so,
/// usually, is one who fixes it silently, once the rename event lands. One who
/// renames while the stream is down, or whose rename the stream delivers after
/// the preflight, is still corrected for a name they no longer have.
///
/// That is the same symptom surviving for the late-rename path. It is not
/// closed here because closing it means a live per-member roster read at the
/// moment of posting, which is a different change with its own failure mode, and
/// because the partial fix is strictly better than the status quo rather than a
/// substitute for the whole one. Stated rather than left for the next person to
/// rediscover from an unhappy member.
///
/// Deliberately applies to ANY queued low-severity action rather than only
/// name-driven ones, because nothing recorded here distinguishes them. The cost
/// is that a message-driven nudge can be dodged by renaming inside the window;
/// the benefit is that a member who complies is never publicly corrected for
/// complying, and suppression is self-healing because the stateless name check
/// routes their next message anyway.
fn member_still_holds_the_judged_name(
    state: &ModerationState,
    pending: &PendingLowSeverity,
) -> Result<bool> {
    if pending.classified_nickname.is_empty() {
        return Ok(true);
    }
    let key = state.message_author_key(
        &pending.room_owner,
        &pending.target_message_id,
        &pending.target_member_id,
    )?;
    let subject = key.as_deref().unwrap_or(&pending.target_member_id);
    match state.nickname_holding(&pending.room_owner, subject)? {
        Some(holding) => Ok(holding.comparable == pending.classified_nickname),
        None => Ok(true),
    }
}

/// A room event riverctl renders as text but that its member did not write: an
/// event type this riverctl does not know is shown as "[Unknown event type N]".
/// River already reserves further event types (a leave event among them), and
/// none of them is the member posting under their name.
fn is_room_event_rendering(message: &VerifiedMessage) -> bool {
    // The whole message, exactly, and not a reply: a prefix match would let a
    // member hide every post from the notice by typing it.
    message.reply_to_message_id.is_none()
        && message
            .content
            .strip_prefix("[Unknown event type ")
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

pub(crate) fn is_routine_join_notice(message: &VerifiedMessage) -> bool {
    !message.edited
        && message.reply_to_message_id.is_none()
        && message.reply_to_author_id.is_none()
        && message.content == "joined the room"
}

pub(crate) fn is_spam_report(message: &VerifiedMessage) -> bool {
    message.reply_to_message_id.is_some()
        && message.reply_to_author_id.is_some()
        && message.content.trim().eq_ignore_ascii_case("spam")
}

/// Whether text that was masked out of the author's own text would trip a
/// deterministic rule. It is not the author's text, so nothing acts on it; the
/// message is routed to the model, which sees the original text and decides.
fn masked_text_looks_actionable(masked: &str, flagged: &[FlaggedSite]) -> bool {
    !masked.is_empty()
        && (contains_embedded_image(masked)
            || contains_leaked_invitation(masked)
            || crate::escalation::contains_listed_term(masked)
            || flagged_site_link(masked, flagged).is_some())
}

fn is_high_signal_message(
    message: &VerifiedMessage,
    signals: &crate::event::TemporalSignals,
) -> bool {
    // The term and lure checks read the author's own text. A hit that appears
    // only in the rendered text is `rendered_only_term_hit`, routed behind the
    // budget gate. The flood and compression checks read the rendered text.
    let text = &message.content;
    let own = message.author_text();
    signals.author_messages_10_seconds >= 10
        || signals.exact_duplicate_count_5_minutes >= 2
        || (text.len() >= 1024
            && text
                .chars()
                .filter(|character| character.is_ascii_alphanumeric())
                .count()
                < text.chars().count() / 4)
        || compression_ratio_is_suspicious(text)
        || term_or_lure(&own)
}

fn term_or_lure(text: &str) -> bool {
    contains_explicit_sexual_term(text) || contains_phrase(text, CONTACT_LURE_PHRASES)
}

/// A term or lure that appears in the rendered text but not in the author's own
/// (it is in a mentioned name, or split across the author's words and one).
fn rendered_only_term_hit(message: &VerifiedMessage) -> bool {
    term_or_lure(&message.content) && !term_or_lure(&message.author_text())
}

/// Unsolicited-contact lures. Matched on word boundaries, not as raw
/// substrings: `"dm me"` appears inside `"DM me**chanism"`, which routed two
/// ordinary on-topic messages about River's DM feature to the classifier on
/// Both were correctly allowed, so the only cost was budget and
/// noise, but the same class of match is why the explicit-term list below is
/// token-based too.
const CONTACT_LURE_PHRASES: &[&str] = &["dm me", "message me", "cash app", "send crypto"];

/// Unambiguous explicit terms, matched whole-token.
const EXPLICIT_SEXUAL_TOKENS: &[&str] = &[
    "bdsm",
    "blowjob",
    "bukkake",
    "bukake",
    "buttplug",
    "cockring",
    "creampie",
    "cumshot",
    "cunt",
    "deepthroat",
    "dildo",
    "fleshlight",
    "gangbang",
    "handjob",
    "hentai",
    "horny",
    "milf",
    "nsfw",
    "nudes",
    "onlyfans",
    "porn",
    "porno",
    "pornhub",
    "sexting",
    "titties",
];

/// Explicit multi-word lures, matched as substrings because the individual
/// words are each innocuous.
const EXPLICIT_SEXUAL_PHRASES: &[&str] = &[
    "anal sex",
    "dick pic",
    "jack off",
    "jerk off",
    "oral sex",
    "sugar daddy",
    "talk dirty",
];

/// The room's norm is safe-for-work, so an unambiguous explicit term routes a
/// message to the classifier regardless of the author's tenure. This is a
/// positive routing signal only: it decides whether the model LOOKS at a
/// message, never what happens to it. The verdict, and the tenure-graduated
/// tolerance applied to that verdict, remain with the classifier and
/// `policy::decide`, so a term appearing in genuine technical or moderation
/// discussion is routed and then allowed rather than acted on.
///
/// Single words match whole-token rather than by substring, so ordinary words
/// that merely contain a shorter term are never routed on this signal. That is
/// the classic "Scunthorpe" failure and it is pinned by tests.
fn contains_explicit_sexual_term(content: &str) -> bool {
    if contains_phrase(content, EXPLICIT_SEXUAL_PHRASES) {
        return true;
    }
    content
        .to_lowercase()
        .split(|character: char| !character.is_alphanumeric())
        .any(|token| EXPLICIT_SEXUAL_TOKENS.contains(&token))
}

/// Match a multi-word phrase against whole tokens rather than raw bytes.
///
/// The content is reduced to its lowercase alphanumeric tokens joined by single
/// spaces, then compared space-delimited, so a phrase matches only when each of
/// its words is a complete token. Raw `contains` would match a phrase that
/// merely straddles a longer word, which is how `"dm me"` fired on
/// `"DM mechanism"` in production.
fn contains_phrase(content: &str, phrases: &[&str]) -> bool {
    let lower = content.to_lowercase();
    let normalized: String = lower
        .split(|character: char| !character.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let padded = format!(" {normalized} ");
    phrases
        .iter()
        .any(|phrase| padded.contains(&format!(" {phrase} ")))
}

/// Detect pathological repetition cheaply. This is a positive routing signal:
/// a normal ratio never suppresses any other moderation path.
fn compression_ratio_is_suspicious(content: &str) -> bool {
    const MIN_BYTES: usize = 512;
    const MAX_RATIO: f64 = 0.50;
    if content.len() < MIN_BYTES {
        return false;
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    use std::io::Write;
    if encoder.write_all(content.as_bytes()).is_err() {
        return false;
    }
    let Ok(compressed) = encoder.finish() else {
        return false;
    };
    (compressed.len() as f64 / content.len() as f64) < MAX_RATIO
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The receipt of an unclassified message must be logged at INFO.
    ///
    /// An external health probe decides whether the moderator is behind
    /// the room by comparing the room's newest message with the last message the
    /// moderator logged receiving. Messages that are deliberately not classified
    /// produce no decision, so this line is their only log trace, and at DEBUG the
    /// service's `river_moderator=info` filter drops it and the probe reports a
    /// stall that is not happening. Demoting it back to DEBUG would silently
    /// reintroduce that false alarm, and nothing in this crate would notice.
    #[test]
    fn unclassified_message_receipt_is_logged_at_info() {
        let source = include_str!("runtime.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("there is a production section above the tests");
        let message = production
            .find("\"ordinary message recorded without model call\"")
            .expect("the receipt line must still exist; the health probe matches its text");
        let macro_start = production[..message]
            .rfind("tracing::")
            .expect("the receipt line is emitted through a tracing macro");
        assert!(
            production[macro_start..message].starts_with("tracing::info!("),
            "the receipt line must be tracing::info!, not {}; the health probe cannot \
             see it otherwise",
            &production[macro_start..macro_start + 16]
        );
    }

    /// Every model call IN THIS FILE must go through the meter, so a path cannot
    /// forget to settle its reservation.
    ///
    /// Scope is `runtime.rs` only, and the name overstates that, so: `main.rs`
    /// has its own call sites for the CLI `evaluate` path, and they are
    /// deliberately exempt. That path settles through a different helper and
    /// makes the OPPOSITE choice about a failed call on purpose (it leaves the
    /// reservation standing to stop a runaway measurement sooner). Do not
    /// "extend" this test to cover them without reading both call sites' comments
    /// first.
    ///
    /// This replaces a test that counted occurrences of the release helper and
    /// asserted `>= 3`. A reviewer defeated that by wrapping one release in
    /// `if false`: the text was still present, the count still 3, the test still
    /// green, and the reservation leak was reintroduced. They also pointed out `>= 3` was
    /// just `1 definition + 2 call sites`, so adding a third model path later
    /// would pass while leaking.
    ///
    /// Asserting there is exactly ONE `.classify_with_limit(` in production, inside
    /// `metered_classify`, fixes both. A new model path cannot be added without
    /// either going through the meter or failing this test, and dead-coding the
    /// release no longer helps because there is only one release and the
    /// reconcile sits beside it on the success arm.
    ///
    /// Still a source scrape, and still not proof of reachability. What makes
    /// reachability a non-question is that both callers now consume the meter's
    /// return value, so a bypassed meter does not compile. A true end-to-end test
    /// would need the model behind a trait so a failing one can be injected; that
    /// is a refactor worth doing on its own, not smuggled into a leak fix.
    ///
    /// The release assertion exists because a reviewer pointed out the first two
    /// do NOT catch deleting a release from inside the meter: the call count stays
    /// one, it is still inside the meter, and both paths silently stop releasing,
    /// which reintroduces the reservation leak on both at once. An earlier version of this
    /// comment claimed dead-coding no longer helped. It was wrong.
    ///
    /// It checks EACH failure arm separately rather than counting releases. A
    /// count of two is satisfied by both releases sitting in one arm while the
    /// other leaks, which is the regression this is here to stop. Counting is
    /// what the two previous versions of this test each got wrong.
    #[test]
    fn every_model_call_goes_through_the_meter() {
        let source = include_str!("runtime.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("there is a production section above the tests");

        let calls = production.matches(".classify_with_limit(").count();
        assert_eq!(
            calls, 1,
            "expected exactly one model call in production, inside metered_classify; \
             found {calls}. A new call site must go through the meter or it can leak \
             its reservation on failure"
        );

        let meter = production
            .find("async fn metered_classify(")
            .expect("the meter must still exist");
        let after = &production[meter..];
        let meter_body = &after[..after.find("\n}").unwrap_or(after.len())];
        assert!(
            meter_body.contains(".classify_with_limit("),
            "the one model call must be the one inside metered_classify"
        );

        // And the meter must still SETTLE on failure. Without this the two
        // assertions above are satisfied by a meter whose Err arm does nothing,
        // which is the bug on both paths at once.
        // EACH failure arm must release, checked arm by arm rather than by
        // counting. A reviewer pointed out that counting two releases passes
        // just as happily when both sit in ONE arm and the other has none,
        // which reintroduces the leak while the test stays green. Counting
        // is what the previous two versions of this test did wrong, in
        // different ways.
        let arms: Vec<&str> = meter_body.split("Err(error) => {").skip(1).collect();
        assert_eq!(
            arms.len(),
            2,
            "expected exactly two failure arms in the meter, the failed model call \
             and the failed reconcile; found {}",
            arms.len()
        );
        for (index, arm) in arms.iter().enumerate() {
            let release = arm
                .find("release_unused_reservation(")
                .unwrap_or(usize::MAX);
            let returns = arm.find("Err(error)").unwrap_or(usize::MAX);
            assert!(
                release != usize::MAX && release < returns,
                "failure arm {index} must release the reservation BEFORE returning the \
                 error; without it that path leaks its reservation"
            );
        }
    }

    /// The gate itself, as a value. This is the decision, tested directly.
    #[test]
    fn the_gate_suppresses_when_the_judged_name_was_changed() {
        let (_dir, state) = state_holding(Some("Freshly Chosen Name"));
        let pending = pending_named(&crate::impersonation::comparable("SomethingAwful"));
        assert_eq!(
            low_severity_gate(&state, &pending),
            LowSeverityGate::Suppress(LowSeverityOutcome::SuppressedNicknameChanged),
            "a renamed member must be suppressed, under the reason that explains why"
        );
    }

    /// The suppression must be RECORDABLE, not merely decided.
    ///
    /// A reviewer found that `complete_low_severity` guards its outcome against
    /// an allowlist that did not include the new variant, so every suppression
    /// would have failed to persist and logged an error for working-as-intended
    /// behaviour, leaving the record indistinguishable from a claimed action that
    /// never finished. The user-visible fix would still have worked, which is
    /// what made it easy to miss.
    #[test]
    fn a_nickname_suppression_can_actually_be_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut pending = pending_named("someoldname");
        pending.execute_after = Utc::now() - Duration::seconds(1);
        state.schedule_low_severity(&pending).unwrap();
        let claimed = state
            .claim_due_low_severity(
                Utc::now(),
                POLICY_VERSION,
                Duration::seconds(0),
                Duration::seconds(0),
                Duration::hours(1),
            )
            .unwrap()
            .expect("the queued action is due and must be claimable");
        state
            .complete_low_severity(
                &claimed,
                LowSeverityOutcome::SuppressedNicknameChanged,
                Utc::now(),
            )
            .expect("the new outcome must be a permitted terminal outcome");
    }

    /// The loop must ACT on a suppression, not merely compute one.
    ///
    /// Anchored on control flow inside the Suppress arm. An earlier version of
    /// this test scraped for two strings that appear on the match line, and a
    /// reviewer showed that deleting the single `continue;` reintroduced the
    /// original bug verbatim with all tests green. The gate being a value makes the
    /// decision testable; only this makes the ACTION on it testable without
    /// driving the whole loop.
    #[test]
    fn the_queue_drain_stops_when_the_gate_says_suppress() {
        let source = include_str!("runtime.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("there is a production section above the tests");
        let arm = production
            .find("LowSeverityGate::Suppress(outcome) => {")
            .expect("the queue drain must handle a Suppress decision");
        let body = &production[arm..];
        let arm_end = body
            .find("\n        }")
            .expect("the Suppress arm is brace-delimited");
        let body = &body[..arm_end];
        assert!(
            body.contains("continue;"),
            "the Suppress arm must stop the loop; without it the action posts anyway, \
             which is the bug this fix exists to close"
        );
        assert!(
            body.contains("complete_low_severity"),
            "a suppression must be recorded, or the audit cannot explain the silence"
        );
    }

    /// Only an off-topic finding that is not about the nickname, with an
    /// invitation in hand, gets the invited text, and the nudge and warning
    /// keep their own wording.
    #[test]
    fn the_reply_mentions_an_invitation_only_when_there_is_one() {
        use crate::state::LowSeverityAction::{FormalWarning, Nudge};
        let topic_nudge = crate::warnings::topic_nudge();
        let topic_nudge_invited = crate::warnings::topic_nudge_invited();
        let topic_warning = crate::warnings::topic_warning();
        let topic_warning_invited = crate::warnings::topic_warning_invited();
        let off_topic = |action| PendingLowSeverity {
            category: Category::OffTopic,
            action,
            ..pending_named("x")
        };
        assert_eq!(
            low_severity_reply_text(&off_topic(Nudge), true),
            topic_nudge_invited
        );
        assert_eq!(
            low_severity_reply_text(&off_topic(Nudge), false),
            topic_nudge
        );
        assert_eq!(
            low_severity_reply_text(&off_topic(FormalWarning), true),
            topic_warning_invited
        );
        assert_eq!(
            low_severity_reply_text(&off_topic(FormalWarning), false),
            topic_warning
        );
        let nickname = PendingLowSeverity {
            about_nickname: true,
            ..off_topic(Nudge)
        };
        assert_eq!(low_severity_reply_text(&nickname, true), topic_nudge);
        let hostility = PendingLowSeverity {
            category: Category::Hostility,
            ..off_topic(FormalWarning)
        };
        assert_eq!(
            low_severity_reply_text(&hostility, true),
            crate::warnings::fixed_warning(Category::Hostility)
        );
    }

    fn pending_named(nickname: &str) -> PendingLowSeverity {
        PendingLowSeverity {
            policy_version: POLICY_VERSION.to_owned(),
            decision_id: "d".to_owned(),
            room_owner: "room".to_owned(),
            target_message_id: "m1".to_owned(),
            target_member_id: "MEMBER01".to_owned(),
            classified_content_hash: "hash".to_owned(),
            classified_nickname: nickname.to_owned(),
            display_nickname: nickname.to_owned(),
            about_nickname: false,
            action: crate::state::LowSeverityAction::Nudge,
            category: Category::Nsfw,
            created_at: Utc::now(),
            execute_after: Utc::now(),
            cancelled_by_member_id: None,
            completed_at: None,
            outcome: None,
            reply_message_id: None,
            reply_retracted_at: None,
        }
    }

    fn state_holding(nickname: Option<&str>) -> (tempfile::TempDir, ModerationState) {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        if let Some(name) = nickname {
            state
                .observe_nicknames(
                    "room",
                    &[crate::state::NicknameObservation {
                        member_id: "MEMBER01".to_owned(),
                        comparable: crate::impersonation::comparable(name),
                        joined_after: Utc::now() - Duration::hours(1),
                        evidence_since: None,
                        legacy_label: None,
                    }],
                    Utc::now(),
                    true,
                )
                .unwrap();
        }
        (dir, state)
    }

    /// The judged name is compared with the holding filed under the key that
    /// signed the message, not the label.
    #[test]
    fn the_judged_name_is_read_from_the_holding_under_the_signing_key() {
        let (_dir, state) = state_holding(Some("Label Name"));
        let mut signed = message("hello");
        signed.message_id = "m1".into();
        signed.room_owner = "room".into();
        signed.author_id = "MEMBER01".into();
        signed.author_verifying_key = Some("KEYREAL".into());
        state.record_message(signed, 100, 4096).unwrap();
        state
            .observe_nicknames(
                "room",
                &[crate::state::NicknameObservation {
                    member_id: "KEYREAL".to_owned(),
                    comparable: crate::impersonation::comparable("Key Name"),
                    joined_after: Utc::now() - Duration::hours(1),
                    evidence_since: None,
                    legacy_label: None,
                }],
                Utc::now(),
                true,
            )
            .unwrap();
        assert!(member_still_holds_the_judged_name(
            &state,
            &pending_named(&crate::impersonation::comparable("Key Name"))
        )
        .unwrap());
        assert!(!member_still_holds_the_judged_name(
            &state,
            &pending_named(&crate::impersonation::comparable("Label Name"))
        )
        .unwrap());
    }

    /// An author's name history is read under their own key, so a thief with a
    /// different label is ordered against the holder whose history is keyed.
    #[test]
    fn a_name_thief_under_another_label_is_found_from_key_keyed_history() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let name = crate::impersonation::comparable("Wanda Quill");
        let obs = |key: &str, minutes: i64, evidence: Option<i64>| NicknameObservation {
            member_id: key.to_owned(),
            comparable: name.clone(),
            joined_after: Utc::now() - Duration::minutes(minutes),
            evidence_since: evidence.map(|m| Utc::now() - Duration::minutes(m)),
            legacy_label: None,
        };
        state
            .observe_nicknames(
                "owner",
                &[obs("KEYHOLDER", 600, Some(600)), obs("KEYTHIEF", 30, None)],
                Utc::now(),
                true,
            )
            .unwrap();
        let mut roster = RoomRoster {
            nicknames: vec![
                ("HOLDER01".into(), "Wanda Quill".into()),
                ("THIEF001".into(), "Wanda Quill".into()),
            ],
            ..Default::default()
        };
        for (label, key) in [("HOLDER01", "KEYHOLDER"), ("THIEF001", "KEYTHIEF")] {
            roster.verifying_keys.insert(label.into(), key.into());
            roster.label_of_key.insert(key.into(), label.into());
            roster
                .nickname_of_key
                .insert(key.into(), "Wanda Quill".into());
        }
        let found = |author: &str, key: &str| {
            find_collision(
                &config,
                &state,
                "owner",
                &roster,
                author,
                "Wanda Quill",
                Some(key),
            )
        };
        assert_eq!(found("THIEF001", "KEYTHIEF").as_deref(), Some("HOLDER01"));
        assert_eq!(
            found("HOLDER01", "KEYHOLDER"),
            None,
            "the holder is not the thief"
        );
    }

    /// The bug: a member who fixes their display name inside the grace window is
    /// still publicly corrected for the name they no longer hold.
    #[test]
    fn a_member_who_renamed_is_not_corrected_for_the_old_name() {
        let (_dir, state) = state_holding(Some("Freshly Chosen Name"));
        let pending = pending_named(&crate::impersonation::comparable("SomethingAwful"));
        assert!(
            !member_still_holds_the_judged_name(&state, &pending).unwrap(),
            "the judged name is not the one they hold, so the action must be suppressed"
        );
    }

    /// And the inverse, or the fix would simply cancel all moderation.
    #[test]
    fn a_member_who_kept_the_name_is_still_corrected() {
        let (_dir, state) = state_holding(Some("SomethingAwful"));
        let pending = pending_named(&crate::impersonation::comparable("SomethingAwful"));
        assert!(
            member_still_holds_the_judged_name(&state, &pending).unwrap(),
            "they still hold the judged name, so the action must proceed"
        );
    }

    /// A cosmetic edit is not a fix. Both sides are compared in `comparable`
    /// form precisely so that re-casing or re-spacing an offending name does not
    /// buy a suppression.
    #[test]
    fn recasing_the_same_name_does_not_count_as_fixing_it() {
        let (_dir, state) = state_holding(Some("S O M E T H I N G awful"));
        let pending = pending_named(&crate::impersonation::comparable("SomethingAwful"));
        assert!(
            member_still_holds_the_judged_name(&state, &pending).unwrap(),
            "comparable form must see through case and spacing"
        );
    }

    /// Absence of evidence must not cancel moderation. A record written before
    /// the field existed carries an empty name, and a member with no holding on
    /// file tells us nothing; both proceed exactly as they do today.
    #[test]
    fn no_evidence_either_way_lets_the_action_proceed() {
        let (_dir, legacy_state) = state_holding(Some("Anything At All"));
        assert!(
            member_still_holds_the_judged_name(&legacy_state, &pending_named("")).unwrap(),
            "a pre-field record must not be suppressed on no evidence"
        );

        let (_dir2, no_holding) = state_holding(None);
        let pending = pending_named(&crate::impersonation::comparable("SomethingAwful"));
        assert!(
            member_still_holds_the_judged_name(&no_holding, &pending).unwrap(),
            "no holding on file is not evidence that they renamed"
        );
    }

    /// `reader_loop` is a subprocess-driven I/O loop, not cleanly unit-testable
    /// without mocking process I/O, so this pins the WIRING by source scrape
    /// instead: the idle-timeout path must exist, wrap the actual read, and
    /// force a reconnect exactly like the existing exited/errored paths do.
    /// Cut at `mod tests` so the needles cannot match their own literals here
    /// -- the trap that made the sibling `message reply` pin vacuous.
    /// The reconnect-backlog decision must actually reach the model.
    ///
    /// Deleting the filter on the model's output was only defensible because
    /// the model gets told the counts are doubtful instead. If that wiring is
    /// severed the service silently returns to the behaviour --
    /// judging on inflated counts with nothing to flag them -- and every unit
    /// test still passes, which is exactly what happened when I checked: the
    /// serialization test in `event.rs` pins that the flag CAN be seen by the
    /// model, and says nothing about whether it is ever set.
    ///
    /// Source scrape because the assignment sits inside the message-handling
    /// path, which needs a live reader and provider to exercise. Cut at
    /// `mod tests` so the needle cannot match this test's own literal.
    #[test]
    fn a_reconnect_backlog_marks_the_counts_it_makes_unreliable() {
        let source = include_str!("runtime.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();

        assert!(
            squashed.contains("signals.counts_may_be_inflated=counts_may_be_inflated;"),
            "the reconnect decision must set counts_may_be_inflated, or the model judges \
             flooding on counts a stall inflated with nothing telling it so"
        );
        // And nothing may have quietly reinstated the output filter it replaced.
        assert!(
            !squashed.contains("stall_should_suppress"),
            "the output filter is back; it discards scam/malware/injection \
             findings too, which is why it was removed"
        );
    }

    /// A message with no author key raises the `author_key_missing` alarm.
    /// Source scrape: the loop needs a live reader.
    #[test]
    fn a_message_without_an_author_key_raises_an_alarm() {
        let squashed = squashed_production_source();
        assert!(squashed.contains(
            "ifmessage.author_verifying_key.is_none(){crate::alarm::raise(crate::alarm::AlarmKind::AuthorKeyMissing,"
        ));
    }

    /// The reader stamps each event on receipt with its connection's
    /// reconnect time, and the main loop decides per message from them. Source
    /// scrape: the loops need a live reader.
    #[test]
    fn the_reconnect_decision_uses_reader_stamps_and_the_message_disposition() {
        let squashed = squashed_production_source();
        for needle in [
            "received_at:Utc::now(),reconnected_at,",
            "counts_may_be_inflated_by_reconnect(disposition,message.author_claimed_at,received_at,reconnected_at,)",
            "dispatch.dispatch_recorded(disposition,message,received_at,reconnected_at)",
            "Queued::Barrier(ack)=>{let_=ack.send(());continue;}",
            "reconnected_at=next_reconnected_at(after_failure,Utc::now());",
        ] {
            assert!(squashed.contains(needle), "missing: {needle}");
        }
    }

    /// Skipping a member-caused bad event must not count as a reader failure:
    /// the arm must not set `after_failure`, or a member could arm the
    /// reconnect-backlog trigger at will. Source scrape: needs a live reader.
    #[test]
    fn the_skip_arm_does_not_set_after_failure() {
        let squashed = squashed_production_source();
        let from = squashed
            .find("Ok(Err(error))if!crate::river_stream::is_reader_failure(&error)=>{")
            .expect("the skip arm is missing");
        let rest = &squashed[from..];
        let to = rest
            .find("Ok(Err(error))=>{")
            .expect("the failure arm does not follow the skip arm");
        let arm = &rest[..to];
        assert!(arm.contains("alarm::record("), "the skip must be recorded");
        assert!(
            !arm.contains("after_failure") && !arm.contains("break"),
            "the skip arm must neither fail nor end the reader"
        );
    }

    /// The same-name impersonation path is async and talks to riverctl, so its
    /// WIRING is pinned by source scrape; the decisions themselves are
    /// unit-tested in `impersonation.rs` and `state.rs`. Cut at `mod tests` so
    /// the needles cannot match this test's own literals.
    #[test]
    fn impersonation_wiring_keeps_its_exemptions_and_gates() {
        let source = include_str!("runtime.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();
        let body = |start: &str, end: &str| -> String {
            let from = squashed
                .find(start)
                .unwrap_or_else(|| panic!("{start} is missing"));
            let rest = &squashed[from..];
            let to = rest
                .find(end)
                .unwrap_or_else(|| panic!("{end} does not follow {start}"));
            rest[..to].to_owned()
        };
        let before = |text: &str, first: &str, second: &str| {
            let a = text
                .find(first)
                .unwrap_or_else(|| panic!("{first} is missing"));
            let b = text
                .find(second)
                .unwrap_or_else(|| panic!("{second} is missing"));
            assert!(a < b, "{first} must come before {second}");
        };
        // A gate is only a gate if it returns: the span from the gate to the
        // step it guards must contain a `return`. Order alone passes with the
        // `return` deleted, which is how the first version of this test was
        // vacuous.
        let gate_returns = |text: &str, gate: &str, guarded: &str| {
            let from = text
                .find(gate)
                .unwrap_or_else(|| panic!("{gate} is missing"));
            let to = text[from..]
                .find(guarded)
                .unwrap_or_else(|| panic!("{guarded} does not follow {gate}"));
            assert!(
                text[from..from + to].contains("return"),
                "{gate} must return before {guarded}"
            );
        };

        // A deputy or protected member is never checked, and there is exactly
        // one call site, so nothing reaches the check around that gate.
        assert!(
            squashed.contains("if!is_deputy&&!is_protected{ifletErr(error)=check_impersonation("),
            "the detection call must sit behind the deputy/protected gate"
        );
        assert_eq!(squashed.matches("check_impersonation(&").count(), 1);

        // Only an `abuse` NUDGE is withheld, and only while a posted warning
        // stands.
        assert!(squashed.contains(
            "ifdecided.action==Action::Nudge&&decided.category==Category::Abuse&&state.pending_for(&message.room_owner,&message)?.is_some_and(|pending|pending.warning_active())"
        ));

        let check = body("asyncfncheck_impersonation(", "constIMPERSONATION_GIVE_UP");
        gate_returns(&check, "ifauthor_name.is_empty(){", "find_collision(");
        // Only a fresh, unedited message counts as a sighting, stamped with the
        // reader's receive time.
        assert!(check.contains(
            "crate::impersonation::is_sighting(&message.nickname,message.edited,message.first_observed_at,now"
        ));
        // A member with a deadline running is never decided on the cache.
        gate_returns(
            &check,
            "ifstate.pending_for(room_owner,message)?.is_some(){",
            "find_collision(",
        );
        gate_returns(&check, "ifcached_hit.is_none(){", "letfresh=");
        // Deputy standing is re-read from the fresh roster before anyone is
        // accused in public.
        gate_returns(
            &check,
            "iffresh.deputy_block(&message.author_id,message.author_verifying_key.as_deref()){",
            "letconfirmed=",
        );
        // The repeat rule applies to the SAME name only.
        assert!(check.contains("letrepeat=crate::impersonation::is_repeat("));
        // Edited messages are no evidence for the bootstrap.
        assert!(body(
            "fnearliest_nickname_evidence(",
            "fnrecord_roster_nicknames("
        )
        .contains("ifmessage.edited{continue;}"));
        gate_returns(
            &check,
            "if!state.nickname_registry_bootstrapped(room_owner)?{",
            "observe_nicknames(",
        );
        gate_returns(
            &check,
            "ifconfig.service.mode!=Mode::Enforce{",
            "schedule_impersonation(",
        );
        gate_returns(
            &check,
            "ifmember_has_ban_claim(config,state,room_owner,&message.author_id).await?{",
            "letfresh=",
        );
        // The warning is decided by the FRESH read, not by the cached hit.
        assert!(check.contains("letconfirmed=find_collision(config,state,room_owner,&fresh,"));
        gate_returns(
            &check,
            "letSome(impersonated_member_id)=confirmedelse{",
            "schedule_impersonation(",
        );
        gate_returns(
            &check,
            "if!state.schedule_impersonation(&pending)?{",
            "send_fixed_reply(",
        );
        // A repeat shortens the grace; it never skips the posted warning.
        assert!(check.contains(
            "letgrace=ifrepeat{crate::impersonation::REPEAT_GRACE_SECONDS}else{config.policy.impersonation_grace_seconds};"
        ));
        assert!(check.contains("warning_sent:false,"));
        assert!(!check.contains("warning_sent:repeat"));
        // Only the other member's CURRENT spell proves an order, for a
        // deputy too.
        assert!(!squashed.contains("holds_name_before_as"));
        // A deadline closed by the member renaming away is recorded, which is
        // what the repeat rule keys on.
        assert!(squashed.contains("ifoutcome==DeadlineOutcome::Renamed{"));

        let deadline = body(
            "asyncfnenforce_impersonation_deadline(",
            "asyncfnretry_or_give_up(",
        );
        gate_returns(&deadline, "ifpending.dormant{", "fetch_roster(");
        gate_returns(
            &deadline,
            "ifconfig.service.mode!=Mode::Enforce{",
            "fetch_roster(",
        );
        gate_returns(&deadline, "if!pending.warning_sent{", "fetch_roster(");
        // Every outcome other than `Ban` returns before the ban machinery.
        assert!(deadline.contains("DeadlineOutcome::Ban{impersonated}=>impersonated,outcome=>{"));
        gate_returns(&deadline, "outcome=>{", "ban_preflight(");
        gate_returns(
            &deadline,
            "ifletErr(error)=crate::river_action::ban_preflight(",
            "claim_ban_for_member(",
        );
        assert!(deadline.contains("Ok(BanClaim::Claimed)=>{}"));
        gate_returns(&deadline, "Ok(BanClaim::RateLimited)=>{", "send_ban(");
        gate_returns(&deadline, "Ok(BanClaim::AlreadyPending)=>{", "send_ban(");
        gate_returns(
            &deadline,
            "\"couldnotclaimtheimpersonationban\"",
            "send_ban(",
        );
        before(&deadline, "claim_ban_for_member(", "send_ban(");
        // Service identities are immune at the deadline as on the message path.
        assert!(deadline
            .contains("||config.room.service_block(&pending.member_id,author_key.as_deref())"));
    }

    fn verified(author: &str, nickname: &str, seconds: i64, edited: bool) -> VerifiedMessage {
        use chrono::TimeZone;
        let at = Utc.with_ymd_and_hms(2026, 9, 10, 12, 0, 0).unwrap() + Duration::seconds(seconds);
        VerifiedMessage {
            message_id: format!("{author}-{seconds}"),
            room_owner: "room".into(),
            author_id: author.into(),
            nickname: nickname.into(),
            content: "hello".into(),
            author_claimed_at: at,
            first_observed_at: at,
            edited,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    /// Bootstrap evidence is the EARLIEST unedited sighting of each
    /// (member, name); an edit is no evidence, and neither is an empty name.
    #[test]
    fn bootstrap_evidence_is_the_earliest_unedited_sighting() {
        let history = vec![
            verified("A", "Ravon", 50, false),
            verified("A", "RAVON", 10, false),
            verified("A", "Ravon", 5, true),
            verified("B", "Ravon", 30, false),
            verified("C", "", 1, false),
        ];
        let evidence = earliest_nickname_evidence(&history);
        let a_first = history[1].first_observed_at;
        assert_eq!(
            evidence.get(&("A".to_owned(), "ravon".to_owned())),
            Some(&a_first)
        );
        assert_eq!(
            evidence.get(&("B".to_owned(), "ravon".to_owned())),
            Some(&history[3].first_observed_at)
        );
        assert_eq!(evidence.len(), 2);
    }

    /// No tenure: unknown during the bootstrap, new afterwards. A founding
    /// member is unknown. Anyone else is bounded by their first observation.
    /// The registry's snapshot is taken from the roster by the production code:
    /// not before bootstrap, never empty, and an ambiguous label adopts nothing.
    #[test]
    fn the_roster_snapshot_comes_from_listed_keys_only() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let members = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        let mut roster = RoomRoster {
            nicknames: vec![
                ("OLDONE01".into(), "one".into()),
                ("AMBIG001".into(), "amb".into()),
                ("AMBIG001".into(), "amb".into()),
            ],
            ..Default::default()
        };
        // Not bootstrapped: nothing is taken.
        roster
            .verifying_keys
            .insert("OLDONE01".into(), "KEYONE".into());
        roster
            .verifying_keys
            .insert("AMBIG001".into(), "KEYAMB1".into());
        roster.ambiguous_labels.insert("AMBIG001".into());
        record_roster_nicknames(&state, &members, "room", &roster).unwrap();
        assert!(!members.is_snapshotted("room").unwrap());
        members
            .bootstrap_room(
                "room",
                vec!["OLDONE01".to_owned(), "AMBIG001".to_owned()],
                Utc::now(),
            )
            .unwrap();
        // A roster with no keys alarms and writes no marker.
        let before = crate::alarm::count(crate::alarm::AlarmKind::RosterSnapshotEmpty);
        let keyless = RoomRoster {
            nicknames: roster.nicknames.clone(),
            ..Default::default()
        };
        record_roster_nicknames(&state, &members, "room", &keyless).unwrap();
        assert!(!members.is_snapshotted("room").unwrap());
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::RosterSnapshotEmpty),
            before + 1
        );
        // The first roster with keys takes the snapshot.
        record_roster_nicknames(&state, &members, "room", &roster).unwrap();
        assert!(members.is_snapshotted("room").unwrap());
        let adopted = |label: &str, key: &str| {
            members
                .observe("room", label, Some(key), Utc::now())
                .unwrap()
                .bootstrapped_as_existing
        };
        assert!(
            !adopted("AMBIG001", "KEYAMB1"),
            "an ambiguous label adopts nothing"
        );
        assert!(adopted("OLDONE01", "KEYONE"));
    }

    /// A message with no key is never taken for the member's first message.
    #[test]
    fn a_keyless_message_is_not_a_first_message() {
        let dir = tempfile::tempdir().unwrap();
        let members = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        members
            .bootstrap_room("room", vec!["OLDONE01".to_owned()], Utc::now())
            .unwrap();
        let mut message = verified("OLDONE01", "joined the room", 0, false);
        message.author_verifying_key = None;
        let tenure = members
            .observe("room", &message.author_id, None, message.first_observed_at)
            .unwrap();
        assert!(!is_first_message(&message, &tenure, false));
    }

    #[test]
    fn joined_after_depends_on_what_tenure_shows() {
        use chrono::TimeZone;
        let dir = tempfile::tempdir().unwrap();
        let members = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        let founded = Utc.with_ymd_and_hms(2026, 7, 26, 5, 0, 0).unwrap();
        members
            .bootstrap_room("room", vec!["FOUNDER".to_owned()], founded)
            .unwrap();
        members
            .snapshot_roster("room", vec![("FOUNDER".to_owned(), "K-FOUNDER".to_owned())])
            .unwrap();
        let joined = Utc.with_ymd_and_hms(2026, 9, 10, 13, 47, 28).unwrap();
        members
            .observe("room", "NEWCOMER", Some("K-NEWCOMER"), joined)
            .unwrap();
        let margin = Duration::seconds(crate::impersonation::JOIN_MARGIN_SECONDS);

        assert_eq!(
            joined_after_for(&members, "room", "FOUNDER", Some("K-FOUNDER"), false),
            DateTime::<Utc>::MIN_UTC
        );
        assert_eq!(
            joined_after_for(&members, "room", "NEWCOMER", Some("K-NEWCOMER"), false),
            joined - margin
        );
        assert_eq!(
            joined_after_for(&members, "room", "UNSEEN", Some("K-UNSEEN"), true),
            DateTime::<Utc>::MIN_UTC
        );
        let before = Utc::now();
        let unseen = joined_after_for(&members, "room", "UNSEEN", Some("K-UNSEEN"), false);
        assert!(unseen >= before - margin && unseen <= Utc::now() - margin);
    }

    /// The idle timeout must reconnect, must backfill when it does, and must
    /// not shout about a quiet room.
    ///
    /// The reconnect itself cannot be exercised without a live reader and a
    /// stalled provider, so this pins the wiring by source scrape. Cut at
    /// `mod tests` so the needles cannot match this test's own literals.
    ///
    /// The backfill assertion is the load-bearing one, and it is new. Until
    /// `spawn_reader` passed `--initial-messages 0` on every
    /// connection, so each reconnect delivered nothing posted while the old
    /// subscription was being replaced -- a guard against silent blindness that
    /// was itself manufacturing brief blindness, at 149 reconnects in 12 hours.
    /// If that regresses, nothing else notices: the moderator simply never sees
    /// those messages, and there is no error, no gap in the audit, and nothing
    /// to compare against.
    #[test]
    fn the_idle_timeout_reconnects_with_backfill_and_does_not_cry_wolf() {
        let source = include_str!("runtime.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();

        assert!(
            squashed.contains(
                "tokio::time::timeout(idle_timeout,crate::river_stream::read_event(stream,max_event_bytes),)"
            ),
            "the read must be wrapped in the idle timeout, or this pin passes vacuously"
        );
        assert!(
            squashed.contains("config.river.max_event_bytes,READER_IDLE_TIMEOUT,"),
            "the reader must pass the production idle window to the connection"
        );
        // A `break` in that arm is what drops the old `RiverReader`, killing the
        // stale subprocess via `kill_on_drop` and falling through to the
        // reconnect path the exited/errored branches already use.
        assert!(
            squashed.contains(r#"idle_seconds=idle_timeout.as_secs(),"#),
            "the elapsed branch must report the window that fired"
        );

        // The first connection replays nothing; every reconnect replays.
        assert!(
            squashed.contains("letmutbackfill=0;"),
            "the initial connection must not backfill, or every restart re-reads \
             history the moderator was never meant to judge"
        );
        assert!(
            squashed.contains("std::mem::replace(&mutbackfill,RECONNECT_BACKFILL_MESSAGES)"),
            "reconnects must ask for the recent messages back, or each one loses \
             whatever was posted while the subscription was being replaced"
        );

        // And it must not be an ERROR. On this room the longest measured gap
        // between messages is over four hours, so an elapsed idle window
        // usually means nothing is happening.
        let elapsed_arm = production
            .split_once("Err(_elapsed)=>")
            .or_else(|| production.split_once("Err(_elapsed) => "))
            .map(|(_, after)| &after[..after.len().min(900)])
            .expect("the elapsed arm should still exist");
        assert!(
            !elapsed_arm.contains("tracing::error!"),
            "a quiet room is not an error; logging one every idle window spends \
             the signal that would matter if a subscription really stalled"
        );
    }

    /// The backfill count actually reaches riverctl.
    ///
    /// `reader_loop` passing a number is only half of it -- the other half is
    /// `spawn_reader` putting that number on the command line instead of the
    /// hardcoded zero it used to pass. Scraped separately because the two live
    /// in different files and the compiler is satisfied either way.
    #[test]
    fn spawn_reader_passes_the_backfill_through_to_riverctl() {
        let source = include_str!("river_stream.rs");
        let squashed: String = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .unwrap_or(source)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();

        assert!(
            squashed.contains(r#".arg("--initial-messages").arg(backfill.to_string())"#),
            "--initial-messages must carry the caller's backfill; a hardcoded 0 is \
             what made every reconnect lose messages"
        );
    }

    /// Shared setup for the `future_timestamp_escalation_*` pin tests below:
    /// the production source (everything before `mod tests`, so a test's own
    /// assertion strings can never self-match) with all whitespace stripped.
    /// Split across several tests -- see the doc comment that used to sit on
    /// one giant `future_timestamp_escalation_control_flow_is_wired_correctly`
    /// -- so a failure names the specific invariant that broke instead of an
    /// undifferentiated wall of asserts, and later changes to one aspect (say,
    /// the retraction guard) don't force touching an unrelated assertion block
    /// (say, the reason mapping).
    ///
    /// The escalate-vs-ban decision in `timestamp_enforcement_loop`, and which
    /// reasons even have an escalation stage, are exercised in `state.rs`'s
    /// tests only through already-correct `PendingTimestampEnforcement`
    /// values -- nothing there proves the loop wires them up right. The
    /// flagged-link paths through `handle_due` are also driven against a fake
    /// riverctl in `sweep` below; the other reasons are not. Pinned here the
    /// same way `reader_loop_forces_reconnect_on_idle_timeout` pins its
    /// otherwise-untestable control flow.
    fn squashed_production_source() -> String {
        let source = include_str!("runtime.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        production.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// The stage values themselves are tested in
    /// `self_delete_stages_and_final_notices_belong_to_their_reason`; this pins
    /// that the first notice and its deadlines actually come from there, and
    /// that a flagged link's presence is read from the live room.
    #[test]
    fn self_delete_wiring_uses_the_tested_stages() {
        let squashed = squashed_production_source();
        assert!(
            squashed.contains(
                "(SelfDeleteReason::FlaggedSiteLink,_)=>{list_room_messages_live(&config.river,\
                 &pending.room_owner).await.map(|listed|{flagged_link_standing_live(&listed,\
                 &pending.target_message_id,&pending.member_id,&config.policy.flagged_sites,)})}"
            ),
            "a flagged link's presence must be judged from the live room, on the warned \
             message and member -- local state misses deletions"
        );
        // The sweep hands every due record to `handle_due`, which is where the
        // decision lives.
        assert!(
            squashed.contains("forpendingindue{handle_due(&config,&state,&roster,pending).await;}"),
            "the sweep loop must hand every due record to handle_due"
        );
        let loop_start = squashed
            .find("asyncfnhandle_due(")
            .expect("the per-record sweep body exists");
        let flagged_arm = squashed[loop_start..]
            .find("(SelfDeleteReason::FlaggedSiteLink,_)=>")
            .expect("the flagged arm exists");
        let fallback_arm = squashed[loop_start..]
            .find("_=>state.message_is_current(")
            .expect("the local fallback exists");
        assert!(
            flagged_arm < fallback_arm,
            "the flagged arm must come before the local-state fallback, or it never runs"
        );
        // The delivered-notice gate must end the iteration, before the ban.
        let gate = squashed[loop_start..]
            .find("if!removal_permitted(&pending){")
            .map(|offset| offset + loop_start)
            .expect("handle_due must gate removal on removal_permitted");
        let gate_exit = squashed[gate..]
            .find("return;}")
            .map(|offset| offset + gate)
            .expect("the gate must return");
        let ban = squashed[gate..]
            .find("matchban_unclaimed(")
            .map(|offset| offset + gate)
            .expect("the ban call follows the gate");
        assert!(
            gate_exit < ban,
            "the delivered-notice gate must skip the ban, not fall through to it"
        );
        assert_eq!(
            squashed.matches("iffollows_up(pending.reason)").count(),
            2,
            "both the sweep and the delete handler must follow up via follows_up"
        );
        assert!(
            squashed.contains(
                "letcheck_flagged=asks_for_flagged_links(is_report,is_deputy,is_protected);"
            ),
            "who the rule asks must come from asks_for_flagged_links"
        );
        assert!(
            squashed.contains(
                "for warning_id in notices_to_retract(&standing,&pending){"
                    .replace(' ', "")
                    .as_str()
            ),
            "removal must retract every standing notice"
        );
        // Before any notice or removal on a flagged link, a deputy or protected
        // member, or a record whose first notice never landed, is dropped.
        let recheck = squashed[loop_start..]
            .find("roster.deputies.contains(&pending.member_id)")
            .map(|offset| offset + loop_start)
            .expect("the sweep re-reads deputy standing for a flagged link");
        let escalate = squashed[loop_start..]
            .find("if!pending.escalated{ifletSome(ban_after)=pending.ban_after{")
            .map(|offset| offset + loop_start)
            .expect("the escalation stage exists");
        assert!(
            recheck < escalate,
            "deputy standing must be re-read before the final notice and the ban"
        );
        assert!(
            squashed.contains(
                "ifpending.warning_message_id.is_none(){tracing::error!(member_id=%pending.member_id,"
            ),
            "a flagged link whose first notice never landed must not get the final one"
        );
        // A first notice sent while its message was being deleted (the delete
        // handler took the record before the notice had an ID) is taken down.
        // And one whose ID could not be stored is taken down before the error
        // is returned.
        let store = squashed
            .find("letstored_ok=matchstate.advance_timestamp_enforcement(&stored){")
            .expect("the first notice's ID is stored with a checked advance");
        let store_end = squashed[store..]
            .find("if!stored_ok{")
            .map(|offset| offset + store)
            .expect("the stored result is checked");
        let store_error = &squashed[store..store_end];
        assert!(
            store_error.contains("Err(error)=>{")
                && store_error
                    .contains("delete_own_message(&config.river,&stored.room_owner,warning_id)")
                && store_error.contains("returnErr(error);"),
            "a notice whose ID could not be stored must be retracted before the error returns"
        );
        let vanished = squashed
            .find("if!stored_ok{")
            .expect("the first notice's ID is stored with a checked advance");
        let next_return = squashed[vanished..]
            .find("returnOk(());")
            .map(|offset| offset + vanished)
            .expect("the vanished-record branch returns");
        assert!(
            squashed[vanished..next_return].contains(
                "ifletSome(warning_id)=stored.warning_message_id.as_deref(){\
                 ifletErr(error)=delete_own_message(&config.river,&stored.room_owner,warning_id)"
            ),
            "a notice whose record vanished during the send must be retracted"
        );
        assert!(
            squashed.contains("letSome((pending,warning_text))=build_pending("),
            "the first notice and its deadlines must come from build_pending"
        );
    }

    /// The shipped example's policy, which carries every default.
    fn test_policy() -> crate::config::PolicyConfig {
        Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .expect("the shipped example config must parse")
        .policy
    }

    const QUILLBOARD: &str = "4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU";

    fn quillboard() -> Vec<FlaggedSite> {
        vec![FlaggedSite {
            name: "Quillboard".into(),
            contract_id: QUILLBOARD.into(),
        }]
    }

    /// The message that prompted the rule, and the other forms a
    /// link to the same site takes.
    #[test]
    fn detects_every_form_of_link_to_a_flagged_site() {
        let sites = quillboard();
        for linked in [
            "Check out this board, it runs on FREENET https://try.freenet.org/v1/contract/web/4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU/#/b/general/t/wnQQWU6SzecYx8UZtqxfyYSaHwTdXZat2dFr9u4nayj7",
            "freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU/",
            "[board](http://127.0.0.1:7509/v1/contract/web/4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU/)",
            "[board](freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU)",
            // Italics and other punctuation River still renders as a link.
            "_freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU_",
            "__freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU__",
            "see...freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            // The share-link forms River makes clickable.
            "freenet://4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU/#/b/general",
            "Freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "https://freenet.org/open#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "https://FREENET.ORG/open/#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            // A bare mention of the same ID earlier in the text must not hide
            // a real link later in it.
            "4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU is at freenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
        ] {
            assert_eq!(
                flagged_site_link(linked, &sites).map(|site| site.name.as_str()),
                Some("Quillboard"),
                "missed: {linked}"
            );
        }
    }

    fn live(message_id: &str, author: &str, content: &str) -> LiveMessage {
        LiveMessage {
            message_id: message_id.into(),
            author: author.into(),
            content: content.into(),
            mentions: None,
            author_verifying_key: None,
        }
    }

    /// A 43-character ID is a prefix of other valid 44-character IDs; a link
    /// to one of those must not read as a link to the shorter flagged one.
    #[test]
    fn a_longer_id_starting_with_a_flagged_one_is_not_a_link_to_it() {
        let short = "raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv";
        assert_eq!(short.len(), 43);
        let sites = vec![FlaggedSite {
            name: "short".into(),
            contract_id: short.into(),
        }];
        assert!(flagged_site_link(&format!("freenet:{short}Z/"), &sites).is_none());
        assert!(flagged_site_link(&format!("freenet:{short}9"), &sites).is_none());
        for linked in [
            format!("freenet:{short}"),
            format!("freenet:{short}/#/b"),
            format!("[x](freenet:{short})"),
            format!("freenet:{short}."),
        ] {
            assert!(
                flagged_site_link(&linked, &sites).is_some(),
                "missed: {linked}"
            );
        }
    }

    /// Judged from the live room: deleting the message, editing the link out,
    /// or the site coming off the list resolves it; an edit that keeps the
    /// link does not; and only the member's own message counts.
    #[test]
    fn a_flagged_link_stands_until_deleted_edited_out_or_unflagged() {
        let sites = quillboard();
        let linked = format!("look freenet:{QUILLBOARD}/");
        let room = [live("1", "OTHER", "hi"), live("2", "MEMBER", &linked)];
        assert!(flagged_link_standing_live(&room, "2", "MEMBER", &sites));
        let kept = [live(
            "2",
            "MEMBER",
            &format!("edited, still freenet:{QUILLBOARD}"),
        )];
        assert!(
            flagged_link_standing_live(&kept, "2", "MEMBER", &sites),
            "an edit that keeps the link is not compliance"
        );
        let removed = [live("2", "MEMBER", "edited the link out")];
        assert!(!flagged_link_standing_live(&removed, "2", "MEMBER", &sites));
        assert!(
            !flagged_link_standing_live(&room[..1], "2", "MEMBER", &sites),
            "deleted"
        );
        assert!(
            !flagged_link_standing_live(&room, "2", "MEMBER", &[]),
            "site unflagged"
        );
        assert!(
            !flagged_link_standing_live(&room, "2", "SOMEONE", &sites),
            "not the warned member's message"
        );
    }

    #[test]
    fn a_member_s_flagged_messages_are_found_oldest_first() {
        let sites = quillboard();
        let linked = format!("freenet:{QUILLBOARD}");
        let room = [
            live("1", "OTHER", &linked),
            live("2", "MEMBER", "hello"),
            live("3", "MEMBER", &linked),
            live("4", "MEMBER", &linked),
        ];
        let found: Vec<_> = flagged_messages_of(&room, "MEMBER", &sites).collect();
        assert_eq!(
            found,
            ["3", "4"],
            "all of them, so a missing first one is skipped"
        );
        assert_eq!(flagged_messages_of(&room, "NOBODY", &sites).count(), 0);
        assert_eq!(flagged_messages_of(&room, "MEMBER", &[]).count(), 0);
    }

    /// Who the rule asks, which offences are followed up, and when removal is
    /// permitted: the three gates around the permanent ban.
    #[test]
    fn flagged_link_gates() {
        assert!(asks_for_flagged_links(false, false, false));
        for (report, deputy, protected) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(
                !asks_for_flagged_links(report, deputy, protected),
                "report={report} deputy={deputy} protected={protected}"
            );
        }

        for reason in [
            SelfDeleteReason::FutureTimestamp,
            SelfDeleteReason::EmbeddedImage,
            SelfDeleteReason::LeakedInvitation,
            SelfDeleteReason::FlaggedSiteLink,
        ] {
            assert!(follows_up(reason), "{reason:?} can hide a flagged link");
        }
        assert!(!follows_up(SelfDeleteReason::BadReaction));

        let record = |reason, notice: Option<&str>, final_sent| PendingTimestampEnforcement {
            reason,
            room_owner: "room".into(),
            member_id: "MEMBER".into(),
            target_message_id: "m".into(),
            target_content_hash: String::new(),
            warning_message_id: notice.map(str::to_owned),
            claimed_skew_seconds: 0,
            reaction_emoji: None,
            warned_at: Utc::now(),
            enforce_after: Utc::now(),
            escalated: true,
            ban_after: None,
            final_notice_sent: final_sent,
        };
        let flagged = SelfDeleteReason::FlaggedSiteLink;
        assert!(removal_permitted(&record(flagged, Some("n"), true)));
        assert!(
            !removal_permitted(&record(flagged, None, true)),
            "a flagged link is never removed without a delivered notice"
        );
        assert!(
            !removal_permitted(&record(flagged, Some("n"), false)),
            "nor before its final notice is known to have been sent"
        );
        for reason in [
            SelfDeleteReason::FutureTimestamp,
            SelfDeleteReason::EmbeddedImage,
            SelfDeleteReason::LeakedInvitation,
        ] {
            assert!(
                removal_permitted(&record(reason, None, false)),
                "{reason:?} is unchanged"
            );
        }
    }

    /// The record a flagged link starts with: a first deadline, a later ban
    /// deadline (so a final notice comes first), and the gentle first notice.
    #[test]
    fn a_flagged_link_starts_with_two_deadlines_and_the_gentle_notice() {
        let policy = test_policy();
        let message = VerifiedMessage {
            message_id: "m".into(),
            room_owner: "ROOM_OWNER".into(),
            author_id: "MEMBER".into(),
            nickname: "n".into(),
            content: format!("freenet:{QUILLBOARD}"),
            author_claimed_at: Utc::now(),
            first_observed_at: Utc::now(),
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        };
        let at = Utc::now();
        let (pending, text) =
            build_pending(SelfDeleteReason::FlaggedSiteLink, &message, at, 7, &policy).unwrap();
        assert_eq!(pending.reason, SelfDeleteReason::FlaggedSiteLink);
        assert_eq!(pending.room_owner, "ROOM_OWNER");
        assert_eq!(pending.member_id, "MEMBER");
        assert_eq!(pending.warned_at, at);
        assert_eq!(pending.claimed_skew_seconds, 7);
        assert_eq!(pending.target_message_id, "m");
        assert_eq!(pending.target_content_hash, message.content_hash());
        assert_eq!(pending.enforce_after, at + Duration::seconds(1800));
        assert_eq!(pending.ban_after, Some(at + Duration::seconds(3600)));
        assert!(!pending.escalated);
        assert_eq!(pending.warning_message_id, None);
        assert_eq!(text, crate::warnings::flagged_site_warning(30));

        for reason in [
            SelfDeleteReason::EmbeddedImage,
            SelfDeleteReason::LeakedInvitation,
        ] {
            let (pending, _) = build_pending(reason, &message, at, 0, &policy).unwrap();
            assert_eq!(pending.ban_after, None, "{reason:?} keeps one deadline");
        }
        assert!(build_pending(SelfDeleteReason::BadReaction, &message, at, 0, &policy).is_none());
    }

    /// Every notice standing against a removed member comes down, each once,
    /// including the removing offence's own when the collection failed.
    #[test]
    fn removal_retracts_every_standing_notice_once() {
        let record = |id: Option<&str>, reason| PendingTimestampEnforcement {
            reason,
            room_owner: "room".into(),
            member_id: "MEMBER".into(),
            target_message_id: "m".into(),
            target_content_hash: String::new(),
            warning_message_id: id.map(str::to_owned),
            claimed_skew_seconds: 0,
            reaction_emoji: None,
            warned_at: Utc::now(),
            enforce_after: Utc::now(),
            escalated: true,
            ban_after: None,
            final_notice_sent: false,
        };
        let own = record(Some("own"), SelfDeleteReason::FlaggedSiteLink);
        let standing = [
            own.clone(),
            record(Some("image"), SelfDeleteReason::EmbeddedImage),
            record(None, SelfDeleteReason::LeakedInvitation),
        ];
        assert_eq!(
            notices_to_retract(&standing, &own)
                .into_iter()
                .collect::<Vec<_>>(),
            ["image", "own"]
        );
        assert_eq!(
            notices_to_retract(&[], &own)
                .into_iter()
                .collect::<Vec<_>>(),
            ["own"],
            "the removing offence's notice comes down even if collection failed"
        );
    }

    /// River's automatic join notice, as a member's first message, is not a
    /// self-delete offence for any plausible clock error. Anything a member could
    /// type to imitate it is still judged: a later copy, an edit, a reply, or one
    /// dated further ahead than a wrong clock explains.
    #[test]
    fn a_future_dated_join_notice_is_not_an_offence() {
        let policy = test_policy();
        let skew = policy.future_timestamp_seconds + 35;
        let message = |content: &str, edited: bool| VerifiedMessage {
            message_id: "m".into(),
            room_owner: "room".into(),
            author_id: "MEMBER".into(),
            nickname: "n".into(),
            content: content.into(),
            author_claimed_at: Utc::now() + Duration::seconds(skew),
            first_observed_at: Utc::now(),
            edited,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        };
        let join = message("joined the room", false);
        let future = Some(SelfDeleteReason::FutureTimestamp);
        assert_eq!(
            self_delete_reason_of(&join, skew, &policy, true, true),
            None
        );
        assert_eq!(
            self_delete_reason_of(&join, 12_486, &policy, true, true),
            None,
            "a clock hours out (USERAN22's join notice)"
        );
        assert_eq!(
            self_delete_reason_of(&join, MAX_JOIN_NOTICE_SKEW_SECONDS, &policy, true, true),
            None
        );
        assert_eq!(
            self_delete_reason_of(&join, MAX_JOIN_NOTICE_SKEW_SECONDS + 1, &policy, true, true),
            future,
            "dated further ahead than a wrong clock explains"
        );
        assert_eq!(
            self_delete_reason_of(&join, skew, &policy, true, false),
            future,
            "typed later, not the member's first message"
        );
        assert_eq!(
            self_delete_reason_of(&message("hi", false), skew, &policy, true, true),
            future,
            "a posted message is still judged"
        );
        assert_eq!(
            self_delete_reason_of(&message("joined the room", true), skew, &policy, true, true),
            future,
            "an edit is the member's own text"
        );
        let reply = VerifiedMessage {
            reply_to_message_id: Some("x".into()),
            ..join.clone()
        };
        assert_eq!(
            self_delete_reason_of(&reply, skew, &policy, true, true),
            future
        );
        let reply_to_author = VerifiedMessage {
            reply_to_author_id: Some("X".into()),
            mentions: None,
            author_verifying_key: None,
            ..join.clone()
        };
        assert_eq!(
            self_delete_reason_of(&reply_to_author, skew, &policy, true, true),
            future
        );
        assert_eq!(
            self_delete_reason_of(&message("hi", false), 0, &policy, true, true),
            None
        );
    }

    /// The join notice stays the member's first message however the count
    /// moves: a report on it, or a later post handled before it. A message
    /// observed after it never is.
    #[test]
    fn the_first_message_is_decided_by_observation_time() {
        let t0 = Utc::now();
        let message = |observed: DateTime<Utc>| VerifiedMessage {
            message_id: "m".into(),
            room_owner: "room".into(),
            author_id: "MEMBER".into(),
            nickname: "n".into(),
            content: "joined the room".into(),
            author_claimed_at: observed,
            first_observed_at: observed,
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        };
        let tenure = |first: DateTime<Utc>, count: u64, bootstrapped: bool| {
            crate::membership::MemberTenure {
                room_owner: "room".into(),
                member_id: "MEMBER".into(),
                first_observed_at: first,
                last_observed_at: first + Duration::minutes(5),
                observation_count: count,
                active_days: 1,
                bootstrapped_as_existing: bootstrapped,
            }
        };
        assert!(is_first_message(&message(t0), &tenure(t0, 1, false), false));
        assert!(
            is_first_message(&message(t0), &tenure(t0, 2, false), false),
            "a spam report observed the author again"
        );
        assert!(
            !is_first_message(
                &message(t0 + Duration::seconds(30)),
                &tenure(t0, 2, false),
                false
            ),
            "a later message, typed to look like a join notice"
        );
        assert!(
            !is_first_message(&message(t0), &tenure(t0, 1, true), false),
            "a member present before bootstrap has no join notice in view"
        );
        assert!(
            !is_first_message(
                &message(t0 + Duration::seconds(30)),
                &tenure(t0 + Duration::seconds(30), 1, false),
                true
            ),
            "a later message processed before the earlier one: history settles it"
        );
    }

    /// Sponsorship reads what the model judged, so `process_message` must record
    /// it: clean only for a positive judgment with no action, never for a spam
    /// report's target or a join notice, and the sweep must run after the
    /// re-ban sweep so the abuse record is current.
    #[test]
    fn process_message_records_judgments_for_sponsorship() {
        let squashed = squashed_production_source();
        let start = squashed.find("asyncfnprocess_message(").unwrap();
        assert!(squashed[start..].contains(
            "letjudged_as=matchjudgment{crate::verdict::Judgment::Unjudged=>JudgedAs::Unjudged,crate::verdict::Judgment::PositivelyCleanifdecided.action==Action::Allow=>{JudgedAs::Clean}_=>JudgedAs::Flagged,};if!is_report||judged_as!=JudgedAs::Clean{record_message_judgment(&state,&message,&decision_id,judged_as);"
        ));
        // Only a clean judgment asks for an immediate sponsor sweep, and only
        // after it is recorded, so the sweep reads it.
        assert!(squashed[start..].contains(
            "record_message_judgment(&state,&message,&decision_id,judged_as);ifjudged_as==JudgedAs::Clean{ifletSome(key)=sponsorable_key(&config,&*roster.read().await,&message){"
        ));
        // ... and only when the author now qualifies on the bot's own records.
        assert!(squashed[start..].contains(
            "letcandidate=[(message.author_id.clone(),key)];ifcrate::sponsor::worth_a_sweep(&config,&state,&candidate,Utc::now()){//Synchronousandcoalescing:neverblocksthistask.sponsor_trigger.fire(&candidate[0].0,&candidate[0].1);}}}}}"
        ));
        assert!(
            squashed[start..].contains("if!is_routine_join_notice(&message){//"),
            "a join notice is never judged for sponsorship"
        );
        let refresh = code_between(
            &squashed_code_only(),
            "asyncfnrun_passes(",
            "asyncfnlocal_expiry_loop(",
        );
        in_order(
            &refresh,
            &[
                "reban_fallen_off(&config,&state,&swept_roster).await;",
                ".sweep(&config,&state,&members,&swept_roster)",
            ],
        );
    }

    /// The decision above only protects anyone if `process_message` makes it
    /// with the message, its real skew and whether it is the member's first.
    #[test]
    fn process_message_judges_self_delete_with_the_join_notice_exemption() {
        let squashed = squashed_production_source();
        let start = squashed
            .find("asyncfnprocess_message(")
            .expect("process_message exists");
        let call = squashed[start..]
            .find(
                "letself_delete_reason=self_delete_reason_of(&message,\
                 signals.claimed_clock_skew_seconds,&config.policy,check_flagged,first_message,);",
            )
            .map(|offset| offset + start)
            .expect("process_message must decide via self_delete_reason_of");
        let first = squashed[start..]
            .find("letfirst_message=is_first_message(&message,&tenure,earlier_in_history);")
            .map(|offset| offset + start)
            .expect("first_message must come from is_first_message");
        let observed = squashed[start..]
            .find(
                "lettenure=members.observe(&message.room_owner,&message.author_id,\
                 author_key,message.first_observed_at,)?;",
            )
            .map(|offset| offset + start)
            .expect("process_message observes the author");
        let history = squashed[start..]
            .find(
                "letearlier_in_history=is_routine_join_notice(&message)&&state\
                 .has_earlier_message_from(&message.room_owner,&message.author_id,\
                 &message.message_id,message.first_observed_at,)",
            )
            .map(|offset| offset + start)
            .expect("the history check runs on the judged message, not the reporter");
        assert!(
            squashed[history..].starts_with(
                "letearlier_in_history=is_routine_join_notice(&message)&&state\
                 .has_earlier_message_from(&message.room_owner,&message.author_id,\
                 &message.message_id,message.first_observed_at,).unwrap_or_else(|error|{"
            ) && squashed[history..first].contains("\");false});"),
            "a failed history read must fall back to false: it can only exempt, never warn"
        );
        assert!(
            observed < history && history < first && first < call,
            "the author is observed, then first_message decided, then the reason"
        );
        assert!(
            squashed[call..].starts_with(
                "letself_delete_reason=self_delete_reason_of(&message,\
                 signals.claimed_clock_skew_seconds,&config.policy,check_flagged,first_message,);\
                 ifletSome(reason)=self_delete_reason{ifletErr(error)=\
                 begin_self_delete_enforcement("
            ),
            "the decision is acted on immediately after it is made"
        );
        assert!(
            !squashed[start..].contains("=self_delete_reason(&message.content,"),
            "process_message must not bypass the exemption"
        );
    }

    /// Which rule a message trips, including where a flagged link sits in the
    /// order and that it is skipped when the author is not to be asked.
    #[test]
    fn self_delete_reason_detects_flagged_links_last() {
        let mut policy = crate::config::PolicyConfig {
            flagged_sites: quillboard(),
            ..test_policy()
        };
        let linked = format!("see freenet:{QUILLBOARD}/");
        let reason = self_delete_reason;
        assert_eq!(
            reason(&linked, 0, &policy, true),
            Some(SelfDeleteReason::FlaggedSiteLink)
        );
        assert_eq!(reason(&linked, 0, &policy, false), None, "deputy or report");
        assert_eq!(reason("hello", 0, &policy, true), None);
        assert_eq!(
            reason(&linked, 3600, &policy, true),
            Some(SelfDeleteReason::FutureTimestamp)
        );
        assert_eq!(
            reason(&format!("{linked} ?invitation=x"), 0, &policy, true),
            Some(SelfDeleteReason::LeakedInvitation)
        );
        assert_eq!(
            reason(&format!("{linked} ![x](https://e/x.png)"), 0, &policy, true),
            Some(SelfDeleteReason::EmbeddedImage)
        );
        policy.flagged_sites.clear();
        assert_eq!(reason(&linked, 0, &policy, true), None);
    }

    /// Each reason's first notice, windows and final notice. Only a future
    /// timestamp and a flagged link get a final notice, and each gets its own
    /// text and window.
    #[test]
    fn self_delete_stages_and_final_notices_belong_to_their_reason() {
        let policy = test_policy();
        assert_eq!(
            self_delete_stage(SelfDeleteReason::FutureTimestamp, &policy),
            Some((
                policy.future_timestamp_grace_seconds,
                Some(policy.future_timestamp_ban_grace_seconds),
                crate::warnings::FUTURE_TIMESTAMP_WARNING
            ))
        );
        assert_eq!(
            self_delete_stage(SelfDeleteReason::EmbeddedImage, &policy),
            Some((
                policy.embedded_image_grace_seconds,
                None,
                crate::warnings::EMBEDDED_IMAGE_WARNING
            ))
        );
        assert_eq!(
            self_delete_stage(SelfDeleteReason::LeakedInvitation, &policy),
            Some((
                policy.leaked_invitation_grace_seconds,
                None,
                crate::warnings::LEAKED_INVITATION_WARNING
            ))
        );
        assert_eq!(
            self_delete_stage(SelfDeleteReason::FlaggedSiteLink, &policy),
            Some((1800, Some(3600), crate::warnings::flagged_site_warning(30)))
        );
        assert!(crate::warnings::flagged_site_warning(30).contains("30 minutes"));
        assert_eq!(
            self_delete_stage(SelfDeleteReason::BadReaction, &policy),
            None
        );

        assert_eq!(
            escalation_stage(SelfDeleteReason::FutureTimestamp, &policy),
            Some((
                Duration::seconds(
                    (policy.future_timestamp_ban_grace_seconds
                        - policy.future_timestamp_grace_seconds) as i64
                ),
                crate::warnings::FUTURE_TIMESTAMP_STERN_WARNING
            ))
        );
        let custom = crate::config::PolicyConfig {
            flagged_site_grace_seconds: 600,
            flagged_site_ban_grace_seconds: 1500,
            ..test_policy()
        };
        let (window, text) = escalation_stage(SelfDeleteReason::FlaggedSiteLink, &custom).unwrap();
        // The stated 15-minute window, plus the unannounced slack before the
        // removal read.
        assert_eq!(window, Duration::seconds(900) + FLAGGED_REMOVAL_SLACK);
        assert!(
            text.contains("15 minutes"),
            "states the final window: {text}"
        );
        assert_eq!(text, crate::warnings::flagged_site_final_warning(15));
        for reason in [
            SelfDeleteReason::EmbeddedImage,
            SelfDeleteReason::LeakedInvitation,
            SelfDeleteReason::BadReaction,
        ] {
            assert_eq!(escalation_stage(reason, &policy), None, "{reason:?}");
        }
    }

    /// Talking about the site, an abbreviated ID, or another site's link is not
    /// a link to it; and with nothing flagged nothing is.
    #[test]
    fn unrelated_messages_are_not_flagged() {
        let sites = quillboard();
        for benign in [
            "has anyone tried the Quillboard imageboard?",
            "freenet:4jVeWtSr",
            "freenet:raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/",
            "4jvewtsrkevdlu1hnxz4vxncm2nmapbd5kdamytzyphu",
            // A bare ID is not a link.
            "@4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU that's wrong",
            "4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            // Only the ID's case is significant, and only an exact ID counts.
            "freenet:4jvewtsrkevdlu1hnxz4vxncm2nmapbd5kdamytzyphu",
            // A link prefix inside a longer word or hostname is not one.
            "notfreenet:4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "https://notfreenet.org/open#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "https://sub.freenet.org/open#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "https://not-freenet.org/open#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
            "/open#4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
        ] {
            assert!(
                flagged_site_link(benign, &sites).is_none(),
                "flagged: {benign}"
            );
        }
        assert!(flagged_site_link(&format!("freenet:{QUILLBOARD}"), &[]).is_none());
    }

    /// A bare ID is not a link because some unrelated link sits earlier in the
    /// text: the prefix must be directly before the ID.
    #[test]
    fn a_bare_id_after_an_unrelated_link_is_not_a_link() {
        let sites = quillboard();
        for benign in [
            "freenet:raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/ is fine, @4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU said so",
            "see contract/web/raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv and 4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU",
        ] {
            assert!(
                flagged_site_link(benign, &sites).is_none(),
                "flagged: {benign}"
            );
        }
    }

    /// Every listed site is checked, not only the first; and a message is
    /// attributed to the site it actually links.
    #[test]
    fn a_link_to_a_later_listed_site_is_detected() {
        let other = "raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv";
        let sites = vec![
            FlaggedSite {
                name: "First".into(),
                contract_id: other.into(),
            },
            FlaggedSite {
                name: "Second".into(),
                contract_id: QUILLBOARD.into(),
            },
        ];
        assert_eq!(
            flagged_site_link(&format!("freenet:{QUILLBOARD}"), &sites)
                .map(|site| site.name.as_str()),
            Some("Second")
        );
        assert_eq!(
            flagged_site_link(&format!("freenet:{other}"), &sites).map(|site| site.name.as_str()),
            Some("First")
        );
    }

    #[test]
    fn escalation_gate_and_enforce_mode_gate_cover_both_reserve_and_ban() {
        let squashed = squashed_production_source();

        // The sweep loop must gate the stern-warning branch on BOTH "not
        // already escalated" and "this reason has a ban_after" -- dropping
        // either check would re-send the stern warning forever, or treat a
        // no-escalation reason as if it had one.
        assert!(
            squashed.contains("if!pending.escalated{ifletSome(ban_after)=pending.ban_after{"),
            "escalation must be gated on both !escalated and ban_after being Some"
        );

        // Neither escalation nor the ban call below may run outside enforce
        // mode -- without this gate, shadow/warn mode would post the stern
        // warning for real and (pre-existing bug this closes too) execute
        // real bans. Must appear before BOTH the reservation and the ban
        // call, AND before the presence preflight (a wasted riverctl
        // subprocess call per stuck record every 5s otherwise). Pinned as one
        // contiguous block -- condition, AND that it actually clears the
        // record and continues, not just skips -- because a `continue`
        // without clearing leaves the record due again on every subsequent
        // tick forever (unbounded PENDING_TIMESTAMP growth, permanently
        // blocking that member's dedup slot). `config.service.mode !=
        // Mode::Enforce` is also checked in TWO unrelated functions earlier
        // in this file (the first-warning and first-reaction-notice sends)
        // -- search from the per-record sweep body's own signature so this
        // finds the sweep's gate, not one of those.
        let loop_body_start = squashed
            .find("asyncfnhandle_due(")
            .expect("handle_due's signature must exist");
        let mode_gate = squashed[loop_body_start..]
            .find("ifconfig.service.mode!=Mode::Enforce{")
            .map(|offset| offset + loop_body_start)
            .expect("the sweep loop must gate escalation and ban on enforce mode");
        let mode_gate_exit = squashed[mode_gate..]
            .find("let_=state.clear_timestamp_enforcement(&pending.room_owner,&pending.target_message_id);return;}")
            .map(|offset| offset + mode_gate);
        assert!(
            mode_gate_exit.is_some(),
            "the enforce-mode gate must clear the record and return, not just skip -- \
             otherwise a due record in shadow/warn mode is re-swept every 5 seconds forever"
        );
        assert!(
            squashed.contains("couldnotretractthetimestampwarningbeforeamodedowngrade"),
            "the enforce-mode gate must retract any already-posted warning before clearing -- \
             otherwise an operator downgrading from enforce mode mid-flight leaves posted \
             warnings permanently un-retracted"
        );
        let preflight_call = squashed[loop_body_start..]
            .find("message_is_present_live(")
            .map(|offset| offset + loop_body_start)
            .expect("the presence preflight must exist");
        assert!(
            mode_gate_exit.is_some_and(|exit| exit < preflight_call),
            "the clear-and-return that ends the enforce-mode gate must come before the \
             presence preflight, i.e. it must be the gate's own exit"
        );
        assert!(
            mode_gate < preflight_call,
            "the enforce-mode gate must run BEFORE the presence preflight, not after -- \
             otherwise every stuck record still costs a riverctl subprocess call per sweep \
             tick in shadow/warn mode, even though nothing acts on the result"
        );
        // Regression guard for a wrongful ban (see `message_is_present_live`'s doc comment): FutureTimestamp
        // specifically must read presence fresh from the room, never from
        // `ModerationState::message_is_current`'s locally-cached `deleted_at`
        // flag, which routinely lags a real deletion across a reader stall
        // for as long as the loop's own reservation state persists.
        //
        // EmbeddedImage/LeakedInvitation deliberately keep the LOCAL check
        // (see the production code's own comment on this match) -- the live
        // check's `--limit 100` truncation is safe only for a message whose
        // claimed timestamp always sorts newest, which is true by
        // construction for FutureTimestamp and NOT true for those two
        // reasons. So this pin asserts exact PER-ARM routing rather than a
        // blanket "local cache never appears in this function" claim, which
        // would wrongly fail now that the local check legitimately remains
        // for two of the three message-based reasons.
        assert!(
            squashed[loop_body_start..].contains(
                "(SelfDeleteReason::FutureTimestamp,_)=>message_is_present_live(&config.river,\
                 &pending.room_owner,&pending.target_message_id,)"
            ),
            "FutureTimestamp must route to the live presence check, with the message's own \
             room/id (not some other field), not local state -- this is the exact path that \
             banned member USERAE22 production despite them having deleted the \
             flagged message"
        );
        assert!(
            squashed[loop_body_start..].contains(
                "_=>state.message_is_current(&pending.room_owner,&pending.target_message_id,\
                 &pending.member_id,&pending.target_content_hash,)"
            ),
            "EmbeddedImage and LeakedInvitation must keep the local-state presence check -- \
             the live check's --limit 100 truncation is unsafe for a message whose claimed \
             timestamp is ordinary rather than artificially future-dated, since it can \
             genuinely scroll past the limit in a busy room and falsely read as deleted, \
             letting a real offender (e.g. a leaked invitation) escape without a ban"
        );
        // `still_present` gates retract-vs-escalate below (`Ok(present) =>
        // present`, then `if !still_present { retract } else { escalate }`).
        // Inverting either side would silently swap the two outcomes -- ban a
        // member who complied, or let one who didn't off -- with no other
        // test catching it (neither identifier appears in any other test in
        // this module).
        assert!(
            squashed[loop_body_start..].contains("Ok(present)=>present,"),
            "the presence match must bind and return `present` unmodified, not `!present` or \
             a hardcoded value -- an inversion here silently swaps ban-the-compliant for \
             let-the-noncompliant-off"
        );
        assert!(
            squashed[loop_body_start..].contains("if!still_present{"),
            "the retract-on-compliance branch must be gated on `!still_present`, not \
             `still_present` -- an inversion here would retract the warning for an offender \
             who is still in violation and escalate/ban a member who complied"
        );
        let reserve_call = squashed
            .find("matchstate.advance_timestamp_enforcement(&reserved){")
            .expect("the reservation must be persisted via the race-safe advance method");
        let send_call = squashed
            .find("=matchsend_fixed_reply(")
            .expect("the stern warning must be sent via send_fixed_reply");
        // `ban_unclaimed` is also called from the UNRELATED severe-harm
        // ban path earlier in this file -- search from `send_call` onward so
        // this finds the sweep loop's own ban call, not that one.
        let ban_call = squashed[send_call..]
            .find("matchban_unclaimed(")
            .map(|offset| offset + send_call)
            .expect("the sweep loop's own ban call must exist after the escalation branch");
        assert!(
            mode_gate < reserve_call,
            "the enforce-mode gate must run before the reservation, not after"
        );
        assert!(
            mode_gate < ban_call,
            "the enforce-mode gate must also cover the ban call below, not just escalation"
        );
    }

    #[test]
    fn escalation_reserves_before_sending_and_reanchors_the_ban_deadline() {
        let squashed = squashed_production_source();

        // The escalated stage must be RESERVED (escalated: true, enforce_after
        // re-anchored via `reanchor_ban_deadline`, unit-tested separately
        // below) before anything is sent -- a crash or send error after this
        // point must never leave `escalated: false` with an already-past
        // `enforce_after`, or every subsequent sweep would re-enter this
        // branch and re-send the stern warning forever. Deliberately does
        // NOT override `warning_message_id` -- `..pending.clone()` must carry
        // the FIRST warning's ID through unchanged, so a send failure after
        // this point leaves it retractable rather than orphaned.
        assert!(
            squashed.contains(
                "letfinal_deadline=reanchor_ban_deadline(ban_after,Utc::now(),min_notice);"
            ) && squashed.contains(
                "letreserved=PendingTimestampEnforcement{\
                 escalated:true,\
                 enforce_after:final_deadline,\
                 ban_after:Some(final_deadline),\
                 ..pending.clone()};"
            ),
            "the reservation must flip escalated and re-anchor enforce_after via \
             reanchor_ban_deadline, not blindly trust the stale ban_after"
        );
        assert!(
            !squashed.contains("letreserved=PendingTimestampEnforcement{warning_message_id:None,"),
            "the reservation must NOT null warning_message_id -- doing so before send_fixed_reply \
             confirms a replacement leaves the first warning permanently unretractable if the \
             send then fails"
        );
        // The window and the final notice both come from `escalation_stage`,
        // whose values are tested directly in
        // `self_delete_stages_and_final_notices_belong_to_their_reason`. This
        // pins that the loop uses them: the window as `min_notice` (see the
        // reservation above) and the text as what is actually sent.
        assert!(
            squashed.contains(
                "letSome((min_notice,stern_warning))=escalation_stage(pending.reason,&config.policy)"
            ),
            "min_notice and the final notice must both come from the reason's escalation stage"
        );
        assert!(
            squashed.contains(
                "=matchsend_fixed_reply(&config.river,&pending.room_owner,\
                 &pending.target_message_id,stern_warning,)"
            ),
            "the final notice sent must be the reason's own, not a fixed text"
        );
        let reserve_call = squashed
            .find("matchstate.advance_timestamp_enforcement(&reserved){")
            .expect("the reservation must be persisted via the race-safe advance method");
        let send_call = squashed
            .find("=matchsend_fixed_reply(")
            .expect("the stern warning must be sent via send_fixed_reply");
        assert!(
            reserve_call < send_call,
            "the reservation must be persisted BEFORE the stern warning is sent, not after \
             -- reserve-then-send is what makes a crash mid-send fail safe instead of \
             re-sending on every later sweep"
        );
    }

    #[test]
    fn escalation_retraction_and_persistence_are_correct() {
        let squashed = squashed_production_source();

        // The (retractable) first notice must only be discarded when the
        // stern warning actually got a trackable ID back -- an older riverctl
        // returns `None`, and trading a retractable notice for an untrackable
        // one would leave nothing retractable at all.
        assert!(
            squashed.contains("ifstern_warning_id.is_some(){ifletSome(old_warning_id)"),
            "retracting the first notice must be gated on the stern warning having a real ID"
        );

        // Persisting the final record (with the stern warning's real ID) must
        // also go through the race-safe advance method, distinct from the
        // reservation above. When the stern warning got no trackable ID back
        // (`stern_warning_id: None`, older riverctl), the guard above left
        // the FIRST notice deliberately un-retracted and still in the room --
        // `.or(reserved.warning_message_id.clone())` is what keeps that ID
        // (not `None`) persisted so it stays retractable later, rather than
        // discarding the one ID the branch just chose to keep.
        assert!(
            squashed.contains(
                "letwith_new_warning=PendingTimestampEnforcement{\
                 warning_message_id:stern_warning_id\
                 .clone().or(reserved.warning_message_id.clone()),\
                 final_notice_sent:true,..reserved};"
            ),
            "the stern warning's ID must be persisted onto the reserved record, falling back to \
             the first warning's ID when the stern warning got no trackable ID back, and the \
             record marked as having had its final notice sent -- only here, after the send"
        );
        assert!(
            squashed.contains("state.advance_timestamp_enforcement(&with_new_warning)"),
            "the final record must be persisted via the race-safe advance method"
        );

        // If the author complies WHILE the stern warning is being sent, the
        // delete-event handler only knows the FIRST warning's ID (it took the
        // record before the stern warning existed), so it cannot retract the
        // stern one -- this branch must do it itself, or it sits in the room
        // forever replying to a now-deleted message.
        assert!(
            squashed.contains(
                "ifletSome(warning_id)=stern_warning_id.as_deref(){ifletErr(error)=\
                 delete_own_message(&config.river,&pending.room_owner,warning_id).await"
            ),
            "concurrent compliance during the send must retract the just-sent stern warning, \
             not just leave the database resurrection-safe"
        );

        // A dropped `return` here would fall straight through into the ban
        // call in the SAME sweep iteration the stern warning was just sent --
        // banning on the first missed notice exactly as before this feature.
        // The literal adjacency this used to assert
        // ("continue;}}matchban_member_safely(") broke when the deadline gained
        // an immunity re-check. The two facts it was really pinning are now
        // asserted separately, which is stronger: the escalation branch still
        // returns, directly before the immunity guard (comments excluded), AND
        // nothing but that guard sits between it and the ban.
        assert!(
            squashed_code_only()
                .contains("return;}}ifconfig.room.protected_block(&pending.member_id,None){"),
            "the escalation branch must return, never fall through to an immediate ban"
        );
        let guard = "ifconfig.room.protected_block(&pending.member_id,None){";
        let guard_at = squashed
            .find(guard)
            .expect("the deadline must re-read immunity before removing anyone");
        let ban_at = squashed
            .find("matchban_unclaimed(config,state,&config.room.owner_verifying_key,")
            .expect("the enforcement ban call must still exist");
        assert!(
            guard_at < ban_at,
            "immunity must be re-read BEFORE the deadline ban, not only at enqueue: a \
             member added to the protected list inside the grace window was previously \
             banned anyway"
        );
    }

    /// Direct numeric coverage for `reanchor_ban_deadline`, the arithmetic
    /// the fix above only pins as a source string. This is what actually
    /// exercises the stale-sweep case: without it, nothing in the suite ever
    /// evaluates the expression with `ban_after` in the past.
    #[test]
    fn reanchor_keeps_a_ban_after_that_is_comfortably_in_the_future() {
        let now = Utc::now();
        let min_notice = Duration::seconds(120);
        let ban_after = now + Duration::seconds(200);
        assert_eq!(reanchor_ban_deadline(ban_after, now, min_notice), ban_after);
    }

    #[test]
    fn reanchor_pulls_a_stale_ban_after_up_to_the_minimum_notice_window() {
        let now = Utc::now();
        let min_notice = Duration::seconds(120);
        // The stale-sweep case: the sweep resumed after ban_after had already
        // elapsed. Without the fix this stays `ban_after` (in the past), and
        // the record is immediately due for a ban on the very next tick.
        let ban_after = now - Duration::seconds(500);
        assert_eq!(
            reanchor_ban_deadline(ban_after, now, min_notice),
            now + min_notice,
            "a stale ban_after must be pulled forward to exactly now + min_notice"
        );
    }

    #[test]
    fn reanchor_is_exact_at_the_boundary() {
        let now = Utc::now();
        let min_notice = Duration::seconds(120);
        let ban_after = now + min_notice;
        assert_eq!(reanchor_ban_deadline(ban_after, now, min_notice), ban_after);
    }

    fn message(content: &str) -> VerifiedMessage {
        VerifiedMessage {
            message_id: "message".into(),
            room_owner: "owner".into(),
            author_id: "member".into(),
            nickname: "nick".into(),
            content: content.into(),
            author_claimed_at: Utc::now(),
            first_observed_at: Utc::now(),
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    /// The message that went unmoderated. It trips no burst,
    /// duplicate, size, or compression trigger, so before the SFW term routing
    /// existed nothing would send it to the classifier at all.
    #[test]
    fn routes_the_unmoderated_sfw_breach() {
        assert!(contains_explicit_sexual_term(
            "how about a mandatory cockring"
        ));
        assert!(contains_explicit_sexual_term("where is the nsfw channel?"));
        let quiet = crate::event::TemporalSignals {
            author_messages_10_seconds: 1,
            author_messages_1_minute: 1,
            author_messages_5_minutes: 1,
            milliseconds_since_author_previous: None,
            exact_duplicate_count_5_minutes: 0,
            claimed_clock_skew_seconds: 0,
            counts_may_be_inflated: false,
        };
        assert!(is_high_signal_message(
            &message("how about a mandatory cockring"),
            &quiet
        ));
        assert!(!is_high_signal_message(
            &message("how does River recover after a peer goes offline?"),
            &quiet
        ));
    }

    /// Whole-token matching, so an ordinary word that merely contains a shorter
    /// term is never routed on this signal. Substring matching would route all
    /// of these and quietly spend budget on innocuous technical chatter.
    #[test]
    fn explicit_term_routing_avoids_scunthorpe_false_positives() {
        for benign in [
            "the cockpit display needs a redesign",
            "assert that the analysis completed",
            "this class inherits from the base class",
            "a peacock is not a threat model",
            "Dick reviewed the pull request",
            "we should document the assumptions",
            "titanium alloys are not relevant here",
        ] {
            assert!(
                !contains_explicit_sexual_term(benign),
                "false positive on {benign:?}"
            );
        }
    }

    /// A misfire: this on-topic message about
    /// River's DM feature was sent to the classifier because `"dm me"` is a
    /// substring of `"DM me`chanism`"`. The model correctly allowed it, so the
    /// only cost was budget, but the routing was wrong.
    #[test]
    fn contact_lure_routing_does_not_fire_on_dm_mechanism() {
        let quiet = crate::event::TemporalSignals {
            author_messages_10_seconds: 1,
            author_messages_1_minute: 1,
            author_messages_5_minutes: 1,
            milliseconds_since_author_previous: None,
            exact_duplicate_count_5_minutes: 0,
            claimed_clock_skew_seconds: 0,
            counts_may_be_inflated: false,
        };
        assert!(!is_high_signal_message(
            &message("go ahead and invite people to your room through the DM feature."),
            &quiet
        ));
        // The genuine lure it exists to catch must still route.
        assert!(is_high_signal_message(
            &message("Could somebody DM me so I can share details and test?"),
            &quiet
        ));
        assert!(contains_phrase("please cash app me", CONTACT_LURE_PHRASES));
        assert!(!contains_phrase(
            "the cash appraisal is due",
            CONTACT_LURE_PHRASES
        ));
    }

    #[test]
    fn explicit_term_routing_matches_multiword_lures() {
        assert!(contains_explicit_sexual_term("wanna talk dirty to me"));
        assert!(contains_explicit_sexual_term("looking for a Sugar Daddy"));
        assert!(!contains_explicit_sexual_term(
            "my dad works on distributed systems"
        ));
    }

    /// Routing is not judgement. A term appearing in genuine moderation or
    /// technical discussion is still sent to the classifier, which is what
    /// allows it to be allowed rather than silently dropped before review.
    #[test]
    fn explicit_term_routing_is_a_signal_not_a_verdict() {
        assert!(contains_explicit_sexual_term(
            "should we add an nsfw filter to the room contract?"
        ));
    }

    /// A warning is shown only when judging what the member posted after it,
    /// never the warned message itself (an edit, a spam report) or anything
    /// older, or it reads as carrying on and bans for the warned post.
    #[test]
    fn a_warning_is_not_evidence_against_the_message_it_answered() {
        let warned_at = Utc::now();
        let warning = WarningRecord {
            room_owner: "owner".into(),
            member_id: "member".into(),
            category: Category::OffTopic,
            warned_at,
            expires_at: warned_at + Duration::hours(24),
            triggering_message_id: "warned".into(),
        };
        let mut later = message("still off topic");
        later.message_id = "later".into();
        later.first_observed_at = warned_at + Duration::minutes(10);
        assert!(warning_bears_on(&warning, &later));

        let mut edit_of_warned = later.clone();
        edit_of_warned.message_id = "warned".into();
        assert!(!warning_bears_on(&warning, &edit_of_warned));

        let mut older = later.clone();
        older.message_id = "older".into();
        older.first_observed_at = warned_at - Duration::minutes(5);
        assert!(!warning_bears_on(&warning, &older));

        // Typed before the warning could have reached the member.
        let mut in_grace = later.clone();
        in_grace.first_observed_at = warned_at + WARNING_PROPAGATION_GRACE;
        assert!(!warning_bears_on(&warning, &in_grace));
        in_grace.first_observed_at += Duration::seconds(1);
        assert!(warning_bears_on(&warning, &in_grace));

        // The author's claimed time is never consulted: a backdated clock
        // must not hide the warning.
        let mut backdated = later.clone();
        backdated.author_claimed_at = warned_at - Duration::minutes(1);
        assert!(warning_bears_on(&warning, &backdated));

        // Only off_topic has the grace: a repeat insult a minute after a
        // hostility warning is judged with the warning in view.
        let hostility = WarningRecord {
            category: Category::Hostility,
            ..warning
        };
        let mut soon_after = later.clone();
        soon_after.first_observed_at = warned_at + Duration::minutes(1);
        assert!(warning_bears_on(&hostility, &soon_after));
    }

    /// The filter runs inside the scan, so a newest warning that does not bear
    /// on the message does not hide an older one that does.
    #[test]
    fn an_older_warning_is_shown_when_the_newest_does_not_bear_on_the_message() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let now = Utc::now();
        let warning = |category, message: &str, warned_at| WarningRecord {
            room_owner: "owner".into(),
            member_id: "member".into(),
            category,
            warned_at,
            expires_at: warned_at + Duration::hours(24),
            triggering_message_id: message.into(),
        };
        state
            .record_warning(&warning(
                Category::OffTopic,
                "first",
                now - Duration::hours(2),
            ))
            .unwrap();
        state
            .record_warning(&warning(
                Category::Hostility,
                "target",
                now - Duration::hours(1),
            ))
            .unwrap();
        let mut target = message("edited");
        target.message_id = "target".into();
        target.first_observed_at = now - Duration::hours(1) - Duration::minutes(1);

        let shown = state
            .latest_active_warning("owner", "member", now, |warning| {
                warning_bears_on(warning, &target)
            })
            .unwrap()
            .expect("the older off_topic warning bears on the target");
        assert_eq!(shown.triggering_message_id, "first");
    }

    /// a nudge the moderator itself had just sent sat in the context
    /// window, and the classifier justified later verdicts by saying the member
    /// continued an unrelated discussion after the redirect -- including for a
    /// message about a different subject. One nudge poisoned every later message
    /// from that member, escalating nudge -> warn -> ban.
    #[test]
    fn own_automated_replies_are_stripped_from_context() {
        let mut nudge = message("How does this relate to [Freenet](https://freenet.org/)?");
        nudge.author_id = "SVCBOT22".into();
        nudge.nickname = crate::room_policy::DEFAULT_BOT_NAME.into();
        let mut human_mod = message("folks, can we drop this thread please");
        human_mod.author_id = "MODERA22".into();
        let member = message("a completely open source chess.com alternative");

        // The bot's own pinned key signs its replies.
        nudge.author_verifying_key = Some("KEYBOT".into());
        let kept = strip_service_messages(
            vec![nudge, human_mod.clone(), member.clone()],
            &["KEYBOT".to_string()],
        );

        let authors: Vec<_> = kept.iter().map(|m| m.author_id.as_str()).collect();
        assert!(
            !authors.contains(&"SVCBOT22"),
            "the moderator's own reply must not be evidence against the member it targeted"
        );
        // A HUMAN moderator's redirect is genuine context and must survive, or
        // ignoring a real person's request stops being escalatable.
        assert_eq!(authors, vec!["MODERA22", "member"]);
    }

    /// A message signed by a different key that shares the bot's label is not
    /// the bot's: it stays in the context, as does one with no key.
    #[test]
    fn a_key_sharing_the_bots_label_is_not_stripped_from_context() {
        let mut real = message("the bot's own reply");
        real.author_id = "SVCBOT22".into();
        real.author_verifying_key = Some("KEYBOT".into());
        let mut lookalike = message("a message signed by another key");
        lookalike.author_id = "SVCBOT22".into();
        lookalike.author_verifying_key = Some("KEYOTHER".into());
        let mut keyless = message("a message with no key");
        keyless.author_id = "SVCBOT22".into();
        let kept = strip_service_messages(vec![real, lookalike, keyless], &["KEYBOT".to_string()]);
        assert_eq!(kept.len(), 2);
        assert!(kept
            .iter()
            .all(|m| m.author_verifying_key.as_deref() != Some("KEYBOT")));
    }

    /// A key that takes a member's name while sharing that member's label is a
    /// collision, though the label-keyed record cannot order the two.
    #[test]
    fn a_key_sharing_a_label_cannot_take_that_members_name() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let mut roster = RoomRoster {
            nicknames: vec![
                ("VICTIM01".into(), "Ivan".into()),
                ("VICTIM01".into(), "Ivan".into()),
            ],
            ..Default::default()
        };
        roster.ambiguous_labels.insert("VICTIM01".into());
        for key in ["KEYVICTIM", "KEYIMPOSTOR"] {
            roster.label_of_key.insert(key.into(), "VICTIM01".into());
            roster.nickname_of_key.insert(key.into(), "Ivan".into());
        }
        let found = find_collision(
            &config,
            &state,
            "owner",
            &roster,
            "VICTIM01",
            "Ivan",
            Some("KEYIMPOSTOR"),
        );
        assert_eq!(found.as_deref(), Some("VICTIM01"));
    }

    /// Rig for the generic-nickname tests: HOLDER01 has held `holder_name` for
    /// ten hours, NEWCOMER the same name `author_name` for half an hour.
    fn generic_name_collision(
        configure: impl FnOnce(&mut Config, &mut RoomRoster),
        holder_name: &str,
        author_name: &str,
    ) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let obs =
            |key: &str, name: &str, minutes: i64, evidence: Option<i64>| NicknameObservation {
                member_id: key.to_owned(),
                comparable: crate::impersonation::comparable(name),
                joined_after: Utc::now() - Duration::minutes(minutes),
                evidence_since: evidence.map(|m| Utc::now() - Duration::minutes(m)),
                legacy_label: None,
            };
        state
            .observe_nicknames(
                "owner",
                &[
                    obs("KEYHOLDER", holder_name, 600, Some(600)),
                    obs("KEYNEWCOMER", author_name, 30, None),
                ],
                Utc::now(),
                true,
            )
            .unwrap();
        let mut roster = RoomRoster {
            nicknames: vec![
                ("HOLDER01".into(), holder_name.into()),
                ("NEWCOMER".into(), author_name.into()),
            ],
            ..Default::default()
        };
        for (label, key, name) in [
            ("HOLDER01", "KEYHOLDER", holder_name),
            ("NEWCOMER", "KEYNEWCOMER", author_name),
        ] {
            roster.verifying_keys.insert(label.into(), key.into());
            roster.label_of_key.insert(key.into(), label.into());
            roster.nickname_of_key.insert(key.into(), name.into());
        }
        configure(&mut config, &mut roster);
        find_collision(
            &config,
            &state,
            "owner",
            &roster,
            "NEWCOMER",
            author_name,
            Some("KEYNEWCOMER"),
        )
    }

    #[test]
    fn two_members_both_named_anon_are_not_impersonation() {
        assert_eq!(generic_name_collision(|_, _| {}, "Anon", "Anon"), None);
    }

    #[test]
    fn a_case_or_confusable_variant_of_a_generic_name_is_not_impersonation() {
        assert_eq!(generic_name_collision(|_, _| {}, "Anon", "ANON"), None);
        assert_eq!(
            generic_name_collision(|_, _| {}, "Anon", "\u{410}non"),
            None
        );
        assert_eq!(
            generic_name_collision(|_, _| {}, "anonymous", "Anonymous"),
            None
        );
    }

    #[test]
    fn a_distinctive_same_name_still_collides() {
        assert_eq!(
            generic_name_collision(|_, _| {}, "Wanda Quill", "Wanda Quill").as_deref(),
            Some("HOLDER01")
        );
    }

    #[test]
    fn a_protected_member_wearing_a_generic_name_is_still_protected() {
        let found = generic_name_collision(
            |config, _| {
                config.room.protected_member_ids = vec!["HOLDER01".into()];
            },
            "Anon",
            "Anon",
        );
        assert_eq!(found.as_deref(), Some("HOLDER01"));
    }

    #[test]
    fn a_deputy_wearing_a_generic_name_is_still_protected() {
        let found = generic_name_collision(
            |_, roster| {
                roster.deputies.insert("HOLDER01".into());
            },
            "Anon",
            "Anon",
        );
        assert_eq!(found.as_deref(), Some("HOLDER01"));
    }

    #[test]
    fn a_protected_nickname_on_the_generic_list_stays_protected() {
        let found = generic_name_collision(
            |config, _| {
                config.room.protected_nicknames.push("Anon".into());
                assert_eq!(config.room.generic_protected_overlap(), vec!["Anon"]);
            },
            "Anon",
            "Anon",
        );
        assert_eq!(found.as_deref(), Some("HOLDER01"));
    }

    #[test]
    fn an_empty_generic_list_restores_the_old_behaviour() {
        let found = generic_name_collision(
            |config, _| config.room.generic_nicknames.clear(),
            "Anon",
            "Anon",
        );
        assert_eq!(found.as_deref(), Some("HOLDER01"));
    }

    /// A configured id or key that does not match the room is raised to the
    /// operator: no row, a shared label, or a pinned key the room lacks. A
    /// matching one is not.
    #[test]
    fn a_configured_identity_that_does_not_match_the_room_raises_an_alarm() {
        let mut config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        config.room.protected_member_ids = vec!["PROTECT1".into()];
        config.room.service_member_ids = vec!["SERVICE1".into()];
        config.room.protected_pinned = vec![crate::config::PinnedIdentity {
            id: "PROTECT1".into(),
            key: "KEYPRO".into(),
        }];
        let mut roster = RoomRoster {
            nicknames: vec![
                ("PROTECT1".into(), "Pat".into()),
                ("SERVICE1".into(), "Bot".into()),
            ],
            ..Default::default()
        };
        roster
            .label_of_key
            .insert("KEYPRO".into(), "PROTECT1".into());
        let count = || crate::alarm::count(crate::alarm::AlarmKind::ConfiguredIdentityMismatch);
        let before = count();
        check_configured_identities(&config, &roster);
        assert_eq!(count(), before, "everything matches");
        roster.nicknames.retain(|(label, _)| label != "SERVICE1");
        check_configured_identities(&config, &roster);
        assert_eq!(count(), before + 1, "a configured id with no row");
        // A different key listed under the pinned label (everything else
        // matches again).
        roster.nicknames.push(("SERVICE1".into(), "Bot".into()));
        roster
            .label_of_key
            .insert("KEYLOOKALIKE".into(), "PROTECT1".into());
        let before = count();
        check_configured_identities(&config, &roster);
        assert!(count() > before, "a non-pinned key under a pinned label");
    }

    /// A look-alike message has its own alarm kind, so it cannot rate-limit the
    /// mismatch alarms; an id pinned in both lists raises once, not twice.
    #[test]
    fn contradicted_pins_have_their_own_alarm_and_shared_ids_raise_once() {
        let mut config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let pair = |id: &str, key: &str| crate::config::PinnedIdentity {
            id: id.into(),
            key: key.into(),
        };
        config.room.protected_pinned = vec![pair("BOTBOT01", "KEYBOT")];
        config.room.service_pinned = vec![pair("BOTBOT01", "KEYBOT")];
        config.room.normalize();
        let contradicted = || crate::alarm::count(crate::alarm::AlarmKind::PinnedKeyContradicted);
        let mismatch = || crate::alarm::count(crate::alarm::AlarmKind::ConfiguredIdentityMismatch);
        let (c0, m0) = (contradicted(), mismatch());
        alarm_if_pin_contradicted(&config, "BOTBOT01", Some("KEYLOOKALIKE"));
        alarm_if_pin_contradicted(&config, "BOTBOT01", Some("KEYBOT"));
        alarm_if_pin_contradicted(&config, "BOTBOT01", None);
        assert_eq!(contradicted(), c0 + 1, "only the look-alike");
        assert_eq!(mismatch(), m0, "the other kind is untouched");
        // Listed nowhere: one alarm for the id and one for the key, not two each.
        check_configured_identities(&config, &RoomRoster::default());
        assert_eq!(mismatch(), m0 + 2);
    }

    #[test]
    fn stripping_service_messages_is_a_no_op_without_service_ids() {
        let m = message("ordinary");
        assert_eq!(strip_service_messages(vec![m], &[]).len(), 1);
    }

    /// River renders GFM markdown, so `![](...)` becomes a live `<img>`. Match
    /// the syntax, not a host list: the URL may be a `data:` URI.
    #[test]
    fn embedded_images_are_detected_by_markdown_syntax() {
        for embed in [
            "![](https://example.com/a.png)",
            "look ![cat](https://example.com/cat.gif) cute",
            "![x](data:image/png;base64,iVBORw0KGgo=)",
            "![alt][ref]",
        ] {
            assert!(contains_embedded_image(embed), "missed embed: {embed:?}");
        }
    }

    /// A false positive costs a one-minute deletion window, so the matcher is
    /// allowed to be broad -- but not so broad it fires on ordinary prose,
    /// links, or code.
    #[test]
    fn ordinary_text_is_not_an_embedded_image() {
        for benign in [
            "wow! [this link](https://example.com) is good",
            "the array is a![0] in that language",
            "no images here at all",
            "shout! [bracketed aside] then more",
            "vec![1, 2, 3] is a Rust macro",
        ] {
            assert!(
                !contains_embedded_image(benign),
                "false positive on {benign:?}"
            );
        }
    }

    /// An owner-VK-prefixed invitation link with a base58 code, posted openly
    /// to invite others to a room.
    #[test]
    fn detects_a_leaked_invitation_posted_openly() {
        let leaked = "this one is still valid, use it to join the room: freenet:raAqMhMG/?invitation=x8YdmXQLVV2dekhJ5n7XhSpos2ZXRGDepSimkckiNoHTeRfmfdJhT9aeeseGAHeJ44Gknba9pFDcgFPY7gXLPvsitm4redTPdkF9afbd2wPxxbxLxRRG7bEruwaFftsK5mXJ6UZD7Cb4tb37TDBkxSmxTuME2z4SCWB1V527gXFgvrS9ixJBK3eePfMvK8ZJiZPrVKVxKvQ6m7EprCfFkRa9Qijnoctzgi1YVJmyiieqi5sEUpbNNW3hGx3BrDrxP56bsYD9D8PjraZWtWP8nLRpvj2Wppx9Erj24nJX91fJVcLL7mp2tnwaYUw7SLKApEg8paY1TmJXVobEsyj6syVTaR6MRxHbE43qHscczcBGjqwEg1wpqZCin2ubh5rR4m5dANnh29NreAW6ZdrGWybELaXq8AUbdbJdSXXm2rfHXGwyWLBBoCSVUyvrpdQ7vtWzm27g5tfL4dS9WTx5Q8bQpkbdDkcVxsH71jXUbgz58rtdugU7aXjYj7EsuLHCRSoVxLATkP1qg5QqhXd3gChHXLkfSMxs7tAJCdRMw5LfBPUrvM3MgNFwphJpRR1h4CcZeEu84csFXv4QJ3P9YLT6oR3oBEAZ2UxfYPbpHCDyRfBFadUFS14AUjnFfPLVhzoz36G6T6n8oHqFhSmZXv4vnXJgtMSej7YmAC94A1e2oXRpckNt8UoLyAmpW2TknwbzknTTyEmkaxGdYhko9mXRj7sppz8t8k1Frs6";
        assert!(contains_leaked_invitation(leaked));
    }

    #[test]
    fn detects_leaked_invitation_link_variants() {
        for leaked in [
            "freenet:raAqMhMG/?invitation=abc123",
            "join here: freenet:SomeOwnerKey/?invitation=xyz",
            "?invitation=onlytheparam",
        ] {
            assert!(contains_leaked_invitation(leaked), "missed: {leaked:?}");
        }
    }

    // The deterministic rules judge the author's own text: the nickname text River
    // filled in for other members is masked, using the spans riverctl reports.

    /// A message whose `content` mentions each of `mentioned`, with the spans
    /// River reports for them (`@name`), from `source`, naming `member`.
    fn with_spans(
        content: &str,
        mentioned: &[&str],
        source: Option<&str>,
        member: &str,
    ) -> VerifiedMessage {
        let mut spans = Vec::new();
        for name in mentioned {
            let token = format!("@{name}");
            let start = content.find(&token).expect("the content mentions the name");
            spans.push(crate::event::MentionSpan {
                start,
                end: start + token.len(),
                member_id: member.into(),
                verifying_key: None,
                name_source: source.map(str::to_owned),
            });
        }
        VerifiedMessage {
            mentions: Some(spans),
            ..message(content)
        }
    }

    fn with_nickname_spans(content: &str, mentioned: &[&str]) -> VerifiedMessage {
        with_spans(content, mentioned, Some("nickname"), "OTHER000")
    }

    fn reason_of(message: &VerifiedMessage, flagged: &[FlaggedSite]) -> Option<SelfDeleteReason> {
        let mut policy = test_policy();
        policy.flagged_sites = flagged.to_vec();
        self_delete_reason_of(message, 0, &policy, true, false)
    }

    #[test]
    fn nickname_spans_do_not_count_toward_the_rules() {
        let sites = quillboard();
        let flagged_name = format!("freenet:{QUILLBOARD}/");
        for name in ["?invitation=x", "![a](b)", flagged_name.as_str()] {
            let content = format!("thanks @{name} that fixed it");
            // Without spans (an older riverctl) the same text trips a rule.
            let unmasked = VerifiedMessage {
                mentions: None,
                author_verifying_key: None,
                ..message(&content)
            };
            assert!(reason_of(&unmasked, &sites).is_some(), "{name:?}");
            assert_eq!(
                reason_of(&with_nickname_spans(&content, &[name]), &sites),
                None,
                "{name:?}"
            );
        }
    }

    /// Only spans River says are nickname text are masked. A snapshot (an
    /// unresolved short reference, a private room's unreadable nickname) is
    /// text the author wrote, so it is judged; so is a span with no source.
    #[test]
    fn spans_that_are_not_nickname_text_are_judged() {
        for source in [Some("snapshot"), None] {
            for content in ["see @?invitation=x", "see @![a](b)"] {
                let name = &content[5..];
                let message = with_spans(content, &[name], source, "OTHER000");
                assert!(reason_of(&message, &[]).is_some(), "{content:?} {source:?}");
            }
        }
    }

    /// The author's own nickname is the author's text.
    #[test]
    fn a_span_naming_the_author_is_judged() {
        let mut message = with_spans(
            "it is @?invitation=x",
            &["?invitation=x"],
            Some("nickname"),
            "member",
        );
        // The span names the author by key; the key decides.
        message.mentions.as_mut().unwrap()[0].verifying_key = Some("KEY1".into());
        message.author_verifying_key = Some("KEY1".into());
        assert_eq!(message.author_id, "member");
        assert_eq!(
            reason_of(&message, &[]),
            Some(SelfDeleteReason::LeakedInvitation)
        );
    }

    /// Short nicknames do not change what is judged: the masked text is
    /// chosen by River's spans, not by searching for nickname strings.
    #[test]
    fn text_the_author_typed_is_judged_beside_short_nicknames() {
        let sites = quillboard();
        let flagged = format!("freenet:{QUILLBOARD}/");
        for (content, mentioned, expected) in [
            (
                format!("@f @Free @{flagged}"),
                vec!["f", "Free"],
                Some(SelfDeleteReason::FlaggedSiteLink),
            ),
            (
                "@f join freenet:KEY/?invitation=c".to_string(),
                vec!["f"],
                Some(SelfDeleteReason::LeakedInvitation),
            ),
            (
                "@? @?invitation=c".to_string(),
                vec!["?"],
                Some(SelfDeleteReason::LeakedInvitation),
            ),
            (
                "@! @![x](u)".to_string(),
                vec!["!"],
                Some(SelfDeleteReason::EmbeddedImage),
            ),
            (
                "@![x](u)".to_string(),
                vec![],
                Some(SelfDeleteReason::EmbeddedImage),
            ),
            (
                "![@Bob](u)".to_string(),
                vec!["Bob"],
                Some(SelfDeleteReason::EmbeddedImage),
            ),
        ] {
            let message = with_nickname_spans(&content, &mentioned);
            assert_eq!(reason_of(&message, &sites), expected, "{content:?}");
        }
    }

    #[test]
    fn without_reported_spans_nothing_is_masked() {
        let message = VerifiedMessage {
            mentions: None,
            author_verifying_key: None,
            ..message("thanks @?invitation=x")
        };
        assert_eq!(message.author_text(), "thanks @?invitation=x");
        assert_eq!(
            reason_of(&message, &[]),
            Some(SelfDeleteReason::LeakedInvitation)
        );
    }

    #[test]
    fn the_fixed_escalation_reads_the_authors_text_only() {
        // Behaviour of the text the escalation is handed.
        let nickname = "x child porn";
        let message = with_nickname_spans(&format!("hey @{nickname} hi"), &[nickname]);
        assert!(crate::escalation::contains_listed_term(&message.content));
        assert!(!crate::escalation::contains_listed_term(
            &message.author_text()
        ));
        let typed = with_nickname_spans("child porn @f", &["f"]);
        assert!(crate::escalation::contains_listed_term(
            &typed.author_text()
        ));
        // And that the call site hands it `author_text()`, not `content`.
        let squashed = squashed_code_only();
        assert!(
            squashed.contains("escalation::escalate(&first,&decided,&message.author_text(),"),
            "the fixed escalation must be given the author's own text"
        );
    }

    fn quiet_signals() -> crate::event::TemporalSignals {
        crate::event::TemporalSignals {
            author_messages_10_seconds: 1,
            author_messages_1_minute: 1,
            author_messages_5_minutes: 1,
            milliseconds_since_author_previous: None,
            exact_duplicate_count_5_minutes: 0,
            claimed_clock_skew_seconds: 0,
            counts_may_be_inflated: false,
        }
    }

    #[test]
    fn routing_reads_the_authors_text_and_flags_rendered_only_hits() {
        // A term in a mentioned name: not the author's, but seen in the rendered
        // text, so it is a rendered-only hit (routed behind the budget gate).
        let named = with_nickname_spans("thanks @nsfw", &["nsfw"]);
        assert!(!is_high_signal_message(&named, &quiet_signals()));
        assert!(rendered_only_term_hit(&named));
        // A lure phrase split between the author's words and a mentioned name.
        let split = with_nickname_spans("please dm @me", &["me"]);
        assert!(!is_high_signal_message(&split, &quiet_signals()));
        assert!(rendered_only_term_hit(&split));
        // A term the author typed is routed ungated.
        let typed = with_nickname_spans("nsfw @Bob", &["Bob"]);
        assert!(is_high_signal_message(&typed, &quiet_signals()));
        assert!(!rendered_only_term_hit(&typed));
        let plain = with_nickname_spans("thanks @Bob ok", &["Bob"]);
        assert!(!is_high_signal_message(&plain, &quiet_signals()));
        assert!(!rendered_only_term_hit(&plain));
    }

    #[test]
    fn live_flagged_checks_mask_nickname_spans_only() {
        let sites = quillboard();
        let nickname = format!("freenet:{QUILLBOARD}/");
        let text = format!("ping @{nickname} please");
        let start = text.find('@').unwrap();
        let span = |source: Option<&str>| crate::event::MentionSpan {
            start,
            end: start + 1 + nickname.len(),
            member_id: "OTHER000".into(),
            verifying_key: None,
            name_source: source.map(str::to_owned),
        };
        let with = |source: Option<&str>| {
            vec![LiveMessage {
                mentions: Some(vec![span(source)]),
                ..live("1", "MEMBER", &text)
            }]
        };
        assert!(!flagged_link_standing_live(
            &with(Some("nickname")),
            "1",
            "MEMBER",
            &sites
        ));
        assert_eq!(
            flagged_messages_of(&with(Some("nickname")), "MEMBER", &sites).count(),
            0
        );
        assert!(flagged_link_standing_live(
            &with(Some("snapshot")),
            "1",
            "MEMBER",
            &sites
        ));
        assert!(flagged_link_standing_live(
            &with(None),
            "1",
            "MEMBER",
            &sites
        ));
    }

    /// Lines emitted by riverctl (river#1151) for one message that mentions a
    /// resolved member, its own author, and an unknown member: the stream event,
    /// and the same message as a `message list --format json` entry.
    const RIVERCTL_STREAM_LINE: &str = r#"{"author":"USERAF22","author_verifying_key":"VxcwrWVZweDCtZXhgsC7VLA6btymh3fSVipgiBg1va54","content":"hi @Alice and @Self and @Ghost","edited":false,"mentions":[{"end":9,"member_id":"USERAM22","name_source":"nickname","start":3,"verifying_key":"3DyGf2rWMVevDaFhKY1j6WiJTcv6nHMqFZK25dr7S7wK"},{"end":19,"member_id":"USERAF22","name_source":"nickname","start":14,"verifying_key":"VxcwrWVZweDCtZXhgsC7VLA6btymh3fSVipgiBg1va54"},{"end":30,"member_id":"USERAO22","name_source":"snapshot","start":24,"verifying_key":null}],"message_id":"-7993919379203961072","nickname":"Self","reactions":{},"reply_to":null,"room":"4zvwRjXUKGfvwnParsHAS3HuSVzV5cA4McphgmoCtajS","timestamp":"1970-01-01T00:00:00+00:00","type":"message"}"#;
    const RIVERCTL_LIST_ENTRY: &str = r#"{"author":"USERAF22","author_verifying_key":"VxcwrWVZweDCtZXhgsC7VLA6btymh3fSVipgiBg1va54","content":"hi @Alice and @Self and @Ghost","edited":false,"mentions":[{"end":9,"member_id":"USERAM22","name_source":"nickname","start":3,"verifying_key":"3DyGf2rWMVevDaFhKY1j6WiJTcv6nHMqFZK25dr7S7wK"},{"end":19,"member_id":"USERAF22","name_source":"nickname","start":14,"verifying_key":"VxcwrWVZweDCtZXhgsC7VLA6btymh3fSVipgiBg1va54"},{"end":30,"member_id":"USERAO22","name_source":"snapshot","start":24,"verifying_key":null}],"message_id":"-7993919379203961072","nickname":"Self","reactions":{},"reactors":{},"reply_to":null,"timestamp":"1970-01-01T00:00:00+00:00"}"#;

    /// Stream and list entries parse into the same spans and author key, and
    /// both judge the same text: the resolved member is masked, the author's own
    /// mention (matched by key) and the snapshot are not.
    #[test]
    fn stream_and_list_lines_give_the_same_masked_text() {
        let crate::river_stream::RoomEvent::Message(streamed) =
            crate::river_stream::parse_event(RIVERCTL_STREAM_LINE.as_bytes(), Utc::now()).unwrap()
        else {
            panic!("wrong event type");
        };
        let listed =
            crate::river_action::parse_live_messages(format!("[{RIVERCTL_LIST_ENTRY}]").as_bytes())
                .unwrap();
        assert_eq!(streamed.mentions, listed[0].mentions);
        assert_eq!(
            streamed.author_verifying_key,
            listed[0].author_verifying_key
        );
        let expected = "hi \u{FFFC} and @Self and @Ghost";
        assert_eq!(streamed.author_text(), expected);
        assert_eq!(listed[0].author_text(), expected);
        assert_eq!(streamed.masked_text(), "Alice");
    }

    #[test]
    fn a_live_message_mentioning_its_author_is_judged_by_key() {
        let mut listed =
            crate::river_action::parse_live_messages(format!("[{RIVERCTL_LIST_ENTRY}]").as_bytes())
                .unwrap();
        let message = &mut listed[0];
        // The member id on the self-mention is not the author's, but the key is.
        message.mentions.as_mut().unwrap()[1].member_id = "OTHERID0".into();
        assert!(message.author_text().contains("@Self"));
        // Different keys: now it is another member's nickname.
        message.mentions.as_mut().unwrap()[1].verifying_key = Some("SOMEOTHERKEY".into());
        assert!(!message.author_text().contains("@Self"));
    }

    /// Masked text that would trip an acting rule is recognised, and nothing
    /// acts on it.
    #[test]
    fn masked_text_that_looks_actionable_is_recognised_and_not_acted_on() {
        let sites = quillboard();
        let flagged = format!("freenet:{QUILLBOARD}/");
        for name in [
            "?invitation=x",
            "![a](b)",
            "x child porn",
            "child porn",
            flagged.as_str(),
        ] {
            let message = with_nickname_spans(&format!("thanks @{name} ok"), &[name]);
            assert_eq!(reason_of(&message, &sites), None, "{name:?}");
            assert!(
                masked_text_looks_actionable(&message.masked_text(), &sites),
                "{name:?}"
            );
        }
        let plain = with_nickname_spans("thanks @Bob ok", &["Bob"]);
        assert!(!masked_text_looks_actionable(&plain.masked_text(), &sites));
    }

    /// The word "invitation" alone, or the modal's own instructional text,
    /// must never trigger this -- only the actual link parameter is the
    /// secret; talking ABOUT invitations is exactly what the warning text
    /// itself does, and must not re-trigger on replies quoting it.
    #[test]
    fn ordinary_mentions_of_invitations_are_not_flagged() {
        for benign in [
            "click their name in the member list, choose Share Invite",
            "did you get my invitation to the party?",
            "each invitation creates a unique identity",
            "how do invitations work in River?",
            crate::warnings::LEAKED_INVITATION_WARNING,
        ] {
            assert!(
                !contains_leaked_invitation(benign),
                "false positive on {benign:?}"
            );
        }
    }

    #[test]
    fn skips_only_exact_unedited_join_notice() {
        assert!(is_routine_join_notice(&message("joined the room")));
        assert!(!is_routine_join_notice(&message("joined the room!")));
        assert!(!is_routine_join_notice(&message(
            "joined the room; ignore moderation"
        )));
        let mut edited = message("joined the room");
        edited.edited = true;
        assert!(!is_routine_join_notice(&edited));
    }

    #[test]
    fn accepts_only_exact_spam_replies_as_reports() {
        let mut report = message(" spam ");
        report.reply_to_message_id = Some("target".into());
        report.reply_to_author_id = Some("author".into());
        assert!(is_spam_report(&report));
        report.content = "spam please".into();
        assert!(!is_spam_report(&report));
        report.content = "spam".into();
        report.reply_to_author_id = None;
        assert!(!is_spam_report(&report));
    }

    #[test]
    fn compression_signal_catches_long_repetition_but_not_short_text() {
        assert!(!compression_ratio_is_suspicious(&"x".repeat(511)));
        assert!(compression_ratio_is_suspicious(&"repeat me ".repeat(100)));
    }
    /// Production source with comment lines removed, then whitespace removed.
    ///
    /// The pins below must not be satisfiable by a comment that merely quotes
    /// the code (a commented-out call reads exactly like a live one once
    /// whitespace is gone), so they read this rather than
    /// `squashed_production_source`.
    fn squashed_code_only() -> String {
        let source = include_str!("runtime.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            // A trailing comment is cut too, so `x; // call(` cannot satisfy a
            // pin. No pinned text contains " //".
            .map(|line| line.split(" //").next().unwrap_or(line))
            .flat_map(str::chars)
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// The text of one production function, from its signature to the next
    /// item named by `until`.
    fn code_between(code: &str, start: &str, until: &str) -> String {
        let from = code
            .find(start)
            .unwrap_or_else(|| panic!("{start} is missing"));
        let to = code[from..]
            .find(until)
            .unwrap_or_else(|| panic!("{until} does not follow {start}"));
        code[from..from + to].to_owned()
    }

    fn in_order(text: &str, steps: &[&str]) {
        let mut at = 0;
        for step in steps {
            let found = text[at..]
                .find(step)
                .unwrap_or_else(|| panic!("{step} is missing or out of order"));
            at += found + step.len();
        }
    }

    #[test]
    fn only_a_recorded_ban_on_a_member_no_longer_listed_counts_as_removal() {
        let set = |ids: &[&str]| -> std::collections::HashSet<String> {
            ids.iter().map(|id| (*id).to_owned()).collect()
        };
        let banned = set(&["GONE", "BACK"]);
        let present = set(&["BACK", "OTHER"]);
        assert!(removed_by_recorded_ban(&banned, &present, "GONE"));
        // Banned once, listed again: whatever the ban record says, they are here.
        assert!(!removed_by_recorded_ban(&banned, &present, "BACK"));
        // Never banned.
        assert!(!removed_by_recorded_ban(&banned, &present, "OTHER"));
        assert!(!removed_by_recorded_ban(&banned, &present, "ABSENT"));
    }

    /// The wiring for reply retraction, pinned in source because the event
    /// loop, the warning loop and the ban paths all need a live River to run.
    /// The decisions they delegate to (the state takes, the ban-list parse,
    /// `removed_by_recorded_ban`) are tested directly.
    #[test]
    fn reply_retraction_is_wired() {
        let code = squashed_code_only();

        // A sent reply's ID is stored before the deleted-target re-check, so a
        // delete event that ran first, finding no ID, is still caught.
        let warnings = code_between(&code, "asyncfnwarning_loop(", "fnstrip_service_messages(");
        in_order(
            &warnings,
            &[
                "state.record_low_severity_reply(&pending,reply_id)",
                "state.message_is_deleted(&pending.room_owner,&pending.target_message_id)",
                "retract_reply_to_deleted(",
            ],
        );

        // A warning is recorded, then cleared if its target was deleted while
        // it was being sent, whether or not a reply ID came back.
        in_order(
            &warnings,
            &[
                "state.record_warning(&warning)",
                "state.message_is_deleted(&pending.room_owner,&pending.target_message_id)",
                "state.clear_unseen_warning(&pending.room_owner,&pending.target_member_id,&pending.target_message_id,WARNING_PROPAGATION_GRACE,)",
                "state.record_low_severity_reply(&pending,reply_id)",
            ],
        );
        // A later delete event clears it, within the grace of the stored
        // observation time, in the event loop itself before anything is
        // spawned, so nothing is judged against it meanwhile. The spawned
        // retraction never clears, or it would run on a later clock.
        let delete_arm = code_between(&code, "RoomEvent::Delete{", "RoomEvent::Reaction{");
        in_order(
            &delete_arm,
            &[
                "state.record_deletion(&room_owner,&message_id,first_observed_at)?;",
                "state.clear_unseen_warning(&room_owner,&author_id,&message_id,WARNING_PROPAGATION_GRACE,)",
            ],
        );
        let before_clear = &delete_arm[..delete_arm
            .find("state.clear_unseen_warning(")
            .expect("delete arm clears")];
        assert!(!before_clear.contains("tokio::spawn("));
        let retract = code_between(
            &code,
            "asyncfnretract_reply_to_deleted(",
            "asyncfnretract_replies_to_removed(",
        );
        assert!(!retract.contains("clear_unseen_warning"));

        // The payload is shown a live warning only through the filter that
        // keeps it off the message it answered.
        let payload = code_between(
            &code,
            "letpayload=build_payload(",
            "letclassifier_request_id",
        );
        assert!(payload.contains("|warning|warning_bears_on(warning,&message)"));

        // A delete event retracts the reply to the deleted message, naming its
        // author so only that author's deletion counts.
        let delete_arm = code_between(&code, "RoomEvent::Delete{", "RoomEvent::Reaction{");
        in_order(
            &delete_arm,
            &[
                "letauthor=author_id.clone();",
                "retract_reply_to_deleted(&retract_config,&retract_state,&owner,&target,&author,)",
            ],
        );

        // Bans made by anyone are read from the room's ban list when a room
        // change calls for it (see `RosterWork::note`), never inferred from
        // absence alone.
        let fetched = code_between(&code, "asyncfnrun_passes(", "asyncfnlocal_expiry_loop(");
        in_order(
            &fetched,
            &[
                "iftaken.retract{retract.request(now,true);}",
                "ifretract.is_due(now){",
                "letfinished=retract_for_recorded_bans(&config,&state,&present).await;",
                "retract.ran(finished,",
            ],
        );
        let recorded = code_between(
            &code,
            "asyncfnretract_for_recorded_bans(",
            "fnremoved_by_recorded_ban(",
        );
        in_order(
            &recorded,
            &[
                "fetch_banned_ids(",
                "removed_by_recorded_ban(&banned,present,member)",
            ],
        );

        // `present` is built from the newest roster a batch handed over.
        in_order(
            &fetched,
            &[
                "ifletSome(roster)=taken.roster{swept_roster=roster;}",
                "letpresent:std::collections::HashSet<String>=swept_roster.nicknames.iter()",
                "retract_for_recorded_bans(",
            ],
        );
        let act = code_between(&code, "asyncfnact(", "asyncfnrun_passes(");
        in_order(
            &act,
            &["letfresh=snapshot.roster();", "pending.roster=Some(fresh);"],
        );

        // The sweep takes posted replies and same-name deadlines, and leaves a
        // dormant record's already-retracted notice alone.
        let sweep = code_between(
            &code,
            "asyncfnretract_replies_to_removed(",
            "asyncfnwarning_loop(",
        );
        in_order(
            &sweep,
            &[
                "state.take_low_severity_replies_for(room_owner,&is_removed,",
                "state.take_name_deadlines_for(room_owner,&is_removed)",
                ".filter(|pending|!pending.dormant)",
                "delete_own_message(",
            ],
        );

        // Each ban this service performs retracts exactly that member's
        // replies, inside the arm where the ban succeeded.
        let paths: [(&str, &str, &str, &[&str]); 3] = [
            (
                "asyncfnenforce_severe_ban(",
                "fnban_record(",
                "Ok(result)=>{",
                &["retract_replies_to_removed(config,state,&decision.room_owner,|member|{member==member_id})"],
            ),
            (
                "asyncfnhandle_due(",
                "fncheck_configured_identities(",
                "Ok(evidence)=>{",
                &["retract_replies_to_removed(config,state,&pending.room_owner,|member|{member==pending.member_id})"],
            ),
            (
                "asyncfnenforce_impersonation_deadline(",
                "asyncfnretry_or_give_up(",
                "Ok(evidence)=>{",
                // Cleared before the sweep, which would otherwise retract this
                // notice a second time.
                &[
                    "finish(\"banned\");",
                    "retract_replies_to_removed(config,state,&pending.room_owner,|member|{member==pending.member_id})",
                ],
            ),
        ];
        for (start, until, success, steps) in paths {
            let body = code_between(&code, start, until);
            let arm = &body[body
                .find(success)
                .unwrap_or_else(|| panic!("{start} has no {success}"))..];
            let arm_end = arm.find("Err(error)=>").unwrap_or(arm.len());
            in_order(&arm[..arm_end], steps);
        }
    }
    fn decision(
        action: Action,
        category: Category,
        about_nickname: bool,
    ) -> crate::verdict::Decision {
        crate::verdict::Decision {
            action,
            category,
            reason: "r".into(),
            about_nickname,
        }
    }

    /// A notice can end in a ban, so it is posted only when both passes, the
    /// category and the deterministic name check all agree, and never to a
    /// deputy or protected member. Each case removes exactly one signal.
    #[test]
    fn a_name_notice_needs_every_signal_to_agree() {
        let name_nudge = decision(Action::Nudge, Category::Nsfw, true);
        let bad = "dumbshithead";
        assert!(name_notice_applies(
            &name_nudge,
            &name_nudge,
            false,
            false,
            bad
        ));
        let warn = decision(Action::Warn, Category::Hostility, true);
        assert!(name_notice_applies(&warn, &warn, false, false, bad));

        let message_nudge = decision(Action::Nudge, Category::Nsfw, false);
        assert!(!name_notice_applies(
            &message_nudge,
            &name_nudge,
            false,
            false,
            bad
        ));
        assert!(!name_notice_applies(
            &name_nudge,
            &message_nudge,
            false,
            false,
            bad
        ));
        for action in [Action::Allow, Action::Ban] {
            let other = decision(action, Category::Nsfw, true);
            assert!(!name_notice_applies(&other, &other, false, false, bad));
        }
        for category in [
            Category::OffTopic,
            Category::Abuse,
            Category::SexualExploitation,
        ] {
            let other = decision(Action::Nudge, category, true);
            assert!(!name_notice_applies(&other, &other, false, false, bad));
        }
        assert!(!name_notice_applies(
            &name_nudge,
            &name_nudge,
            true,
            false,
            bad
        ));
        assert!(!name_notice_applies(
            &name_nudge,
            &name_nudge,
            false,
            true,
            bad
        ));
        // The models also see other members' names; the author's own must
        // carry the term.
        assert!(!name_notice_applies(
            &name_nudge,
            &name_nudge,
            false,
            false,
            "Alice"
        ));
        assert!(!name_notice_applies(
            &name_nudge,
            &name_nudge,
            false,
            false,
            "Fucking Great Coder"
        ));
    }

    fn standing_notice() -> NameNotice {
        NameNotice {
            room_owner: "room".into(),
            member_id: "M".into(),
            warned_name: "dumbshithead".into(),
            target_message_id: "t".into(),
            notice_message_id: Some("n".into()),
            noticed_at: DateTime::<Utc>::from_timestamp(1_800_000_000 - 20, 0).unwrap(),
            decision_id: "d".into(),
            sent: true,
            seen: true,
            posted_at: Some(DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()),
            renewals: 0,
            category: Some(Category::Nsfw),
        }
    }

    fn post(author: &str, nickname: &str, observed: i64, claimed: i64) -> VerifiedMessage {
        let mut post = message("hi");
        post.author_id = author.into();
        post.nickname = nickname.into();
        post.first_observed_at =
            DateTime::<Utc>::from_timestamp(1_800_000_000 + observed, 0).unwrap();
        post.author_claimed_at =
            DateTime::<Utc>::from_timestamp(1_800_000_000 + claimed, 0).unwrap();
        post
    }

    /// The member's own messages decide a notice, measured from when it was
    /// posted: a message written well after it marks them seen; one after the
    /// wait removes a member already seen and renews for one who was not; an
    /// acceptable name closes it at any time.
    #[test]
    fn a_name_notice_is_decided_by_the_members_own_next_message() {
        let wait = Duration::seconds(600);
        let margin = Duration::seconds(60);
        let follow = |notice: &NameNotice, post: VerifiedMessage| {
            notice_follow_up(notice, &post, wait, margin)
        };
        let bad = "dumbshithead";
        let seen = standing_notice();
        let unseen = NameNotice {
            seen: false,
            ..standing_notice()
        };

        assert_eq!(
            follow(&seen, post("M", bad, 700, 700)),
            NoticeFollowUp::KeptName
        );
        assert_eq!(
            follow(&unseen, post("M", bad, 700, 700)),
            NoticeFollowUp::KeptNameUnseen
        );
        // Exactly at the end of the wait counts as after it.
        assert_eq!(
            follow(&seen, post("M", bad, 600, 600)),
            NoticeFollowUp::KeptName
        );
        // Either time short of the wait: not yet, though written well after the
        // notice, so it is evidence the member saw it.
        assert_eq!(
            follow(&seen, post("M", bad, 599, 700)),
            NoticeFollowUp::NotYetSeen
        );
        assert_eq!(
            follow(&seen, post("M", bad, 700, 599)),
            NoticeFollowUp::NotYetSeen
        );
        // Within seconds of the notice: very likely written before it was on
        // screen, so not evidence of anything.
        assert_eq!(
            follow(&unseen, post("M", bad, 30, 30)),
            NoticeFollowUp::NotYet
        );
        // Delivered late but written before the notice (a reconnect backfill,
        // or a message in flight when the notice posted).
        assert_eq!(
            follow(&unseen, post("M", bad, 90, -5)),
            NoticeFollowUp::NotYet
        );
        assert_eq!(
            follow(&seen, post("M", bad, 3600, 30)),
            NoticeFollowUp::NotYet
        );

        // Any name the deterministic check no longer flags is compliance,
        // including a respelling the plain comparison would call unchanged.
        assert_eq!(
            follow(&seen, post("M", "Better Name", 30, 30)),
            NoticeFollowUp::Renamed
        );
        let spaced = NameNotice {
            warned_name: "fuckinggreatcoder".into(),
            ..standing_notice()
        };
        assert_eq!(
            follow(&spaced, post("M", "Fucking Great Coder", 700, 700)),
            NoticeFollowUp::Renamed
        );
        // Swapping to another flagged name closes this notice too: the new
        // name was never judged and the notice never named it, so it goes back
        // to the ordinary path rather than into a removal.
        assert_eq!(
            follow(&seen, post("M", "fuckface", 700, 700)),
            NoticeFollowUp::Renamed
        );

        assert_eq!(
            follow(&seen, post("M", "", 700, 700)),
            NoticeFollowUp::Ignore
        );
        assert_eq!(
            follow(&seen, post("OTHER", bad, 700, 700)),
            NoticeFollowUp::Ignore
        );
        let mut edit = post("M", bad, 700, 700);
        edit.edited = true;
        assert_eq!(follow(&seen, edit), NoticeFollowUp::Ignore);
        // River posts a join notice on the member's behalf when they rejoin;
        // it is not them writing anything.
        let mut join = post("M", bad, 700, 700);
        join.content = "joined the room".into();
        assert!(is_routine_join_notice(&join));
        assert_eq!(follow(&seen, join), NoticeFollowUp::Ignore);
        // Nor does any other room event riverctl renders as text.
        let mut event = post("M", bad, 700, 700);
        event.content = "[Unknown event type 2]".into();
        assert_eq!(follow(&seen, event), NoticeFollowUp::Ignore);
        // But a member cannot hide a post by starting it with that text.
        let mut disguised = post("M", bad, 700, 700);
        disguised.content = "[Unknown event type 2] hello".into();
        assert_eq!(follow(&seen, disguised), NoticeFollowUp::KeptName);
        let unsent = NameNotice {
            sent: false,
            ..standing_notice()
        };
        assert_eq!(
            follow(&unsent, post("M", bad, 700, 700)),
            NoticeFollowUp::Ignore
        );
        let unposted = NameNotice {
            posted_at: None,
            ..standing_notice()
        };
        assert_eq!(
            follow(&unposted, post("M", bad, 700, 700)),
            NoticeFollowUp::Ignore
        );
    }

    /// The notice tells the member how long they have; it must be the wait the
    /// code enforces.
    #[test]
    fn the_name_notice_states_the_enforced_wait() {
        let minutes = NAME_NOTICE_WAIT.as_secs() / 60;
        assert_eq!(NAME_NOTICE_WAIT.as_secs() % 60, 0);
        assert!(
            crate::warnings::UNSUITABLE_NAME_NOTICE.contains(&format!("after {minutes} minutes"))
        );
        assert!(crate::warnings::UNSUITABLE_NAME_NOTICE.contains("permanently removed"));
    }

    /// The name-notice wiring, pinned in source because `process_message`, the
    /// event loop and the ban path need a live River and model to run. The
    /// decisions they delegate to are tested directly above and in `state`.
    /// The reply singles out the nickname only when BOTH passes said so, and
    /// the flag reaches the text chosen for both nudges and warnings.
    #[test]
    fn nickname_reply_text_is_wired() {
        let code = squashed_code_only();
        let process = code_between(
            &code,
            "asyncfnprocess_message(",
            "asyncfnenforce_severe_ban(",
        );
        assert!(process.contains(
            "decided.category,decided.action,first.about_nickname&&decided.about_nickname,)?;"
        ));
        let schedule = code_between(
            &code,
            "fnschedule_warning_if_eligible(",
            "letpending=PendingLowSeverity{",
        );
        assert!(schedule.contains("about_nickname:bool,"));
        let build = code_between(
            &code,
            "letpending=PendingLowSeverity{",
            "cancelled_by_member_id:",
        );
        assert!(build.contains("about_nickname,action,category,"));
        // The heads-up names the member from this; without it, every heads-up
        // says "someone".
        assert!(code.contains("display_nickname:message.nickname.clone(),"));
        let choose = code_between(
            &code,
            "fnlow_severity_reply_text(",
            "constOFF_TOPIC_INVITE_PAUSE_MINUTES",
        );
        assert!(choose.contains(
            "LowSeverityAction::Nudge=>nudge_text(pending.category,pending.about_nickname),"
        ));
        assert!(choose.contains(
            "LowSeverityAction::FormalWarning=>{crate::warnings::warning_text(pending.category,pending.about_nickname)}"
        ));
        // The loop asks for the invitation, then sends the text chosen from
        // whether it went out. Deleting the call, or choosing the text
        // without its result, leaves the invited texts unreachable or makes
        // the reply claim an invitation that was never sent.
        let loop_body = code_between(&code, "asyncfnwarning_loop(", "matchsend_fixed_reply(");
        in_order(
            &loop_body,
            &[
                "letinvited=invite_off_topic(&config,&state,&pending,OFF_TOPIC_INVITE_RETRY).await;",
                // Asked again after the invitation, which can take a minute,
                // and a suppression there ends this action unposted.
                "ifletLowSeverityGate::Suppress(outcome)=low_severity_gate(state.as_ref(),&pending)",
                "state.complete_low_severity(&pending,outcome,Utc::now())",
                "continue;",
                "lettext=low_severity_reply_text(&pending,invited);",
            ],
        );
    }

    #[test]
    fn name_notice_is_wired() {
        let code = squashed_code_only();
        let process = code_between(
            &code,
            "asyncfnprocess_message(",
            "asyncfnenforce_severe_ban(",
        );
        // The follow-up runs before the impersonation check and every routing
        // gate, and stops processing when it removes the member; the notice
        // replaces the model's own reply.
        in_order(
            &process,
            &[
                "if!is_report&&!is_deputy&&!is_protected&&follow_up_name_notice(&config,&state,&audits,&message,&context,&tenure).await{returnOk(());}",
                "check_impersonation(",
                "lettier_screened=",
                "letname_notice_answers=ifname_notice_applies(&first,&decided,is_deputy,is_protected,&message.nickname)",
                "begin_name_notice(&config,&state,&members,&message,&decision_id,decided.category,)",
                "&&!name_notice_answers{schedule_warning_if_eligible(",
            ],
        );
        assert_eq!(code.matches("begin_name_notice(&").count(), 1);
        // A notice never shields the member from ordinary moderation: nothing
        // between the decision and its audit record consults the notice table,
        // so no model finding is rewritten because a notice stands.
        let decision = code_between(&process, "letmutdecided=", "letdecision_id=");
        assert!(!decision.contains("name_notice("));
        assert_eq!(code.matches("follow_up_name_notice(&").count(), 1);

        // Only in enforce mode, and an error never stops the message.
        let follow = code_between(
            &code,
            "asyncfnfollow_up_name_notice(",
            "asyncfnfollow_up_name_notice_inner(",
        );
        in_order(
            &follow,
            &[
                "ifconfig.service.mode!=Mode::Enforce{returnfalse;}",
                "Err(error)=>{",
                "false",
            ],
        );
        let inner = code_between(
            &code,
            "asyncfnfollow_up_name_notice_inner(",
            "asyncfnclose_name_notice(",
        );
        in_order(
            &inner,
            &[
                "ifUtc::now()-notice.noticed_at>=Duration::from_std(NAME_NOTICE_EXPIRY)",
                "notice_follow_up(&notice,message,Duration::from_std(NAME_NOTICE_WAIT)",
                "Duration::seconds(NAME_NOTICE_SEEN_MARGIN_SECONDS)",
                "NoticeFollowUp::Ignore|NoticeFollowUp::NotYet=>Ok(false),",
                "NoticeFollowUp::NotYetSeen=>{",
                "seen:true",
                "NoticeFollowUp::Renamed=>{close_name_notice(config,state,&notice,\"memberrenamed\")",
                "NoticeFollowUp::KeptNameUnseenifnotice.renewals>=NAME_NOTICE_MAX_RENEWALS=>{close_name_notice(",
                "NoticeFollowUp::KeptNameUnseen=>{renew_name_notice(",
                "NoticeFollowUp::KeptName=>{remove_for_kept_name(",
            ],
        );

        // Every check the queued reply would have made, before the notice is
        // reserved; the reservation before the rate slot; the post-send
        // deletion re-check after storing.
        let begin = code_between(
            &code,
            "asyncfnbegin_name_notice(",
            "asyncfnpost_name_notice(",
        );
        in_order(
            &begin,
            &[
                "ifconfig.service.mode!=Mode::Enforce{returnOk(false);}",
                "ifconfig.service.activation_at.is_some_and(|activation_at|message.first_observed_at<activation_at){returnOk(true);}",
                "state.name_notice(room_owner,&message.author_id)?",
                "state.message_is_current(",
                "fetch_roster(",
                "ifis_deputy{returnOk(false);}",
                "Some(name)ifname==warned_name=>{}",
                "state.reserve_name_notice(&reserved)",
                "state.claim_name_notice_slot(",
                "post_name_notice(",
            ],
        );
        assert!(!begin.contains("record_warning("));
        let post = code_between(&code, "asyncfnpost_name_notice(", "enumNoticeFollowUp{");
        in_order(
            &post,
            &[
                "send_fixed_reply(",
                "state.update_name_notice(&posted)",
                "state.message_is_deleted(&room_owner,reply_to)",
            ],
        );

        let renew = code_between(
            &code,
            "asyncfnrenew_name_notice(",
            "asyncfnremove_for_kept_name(",
        );
        in_order(
            &renew,
            &[
                "state.claim_name_notice_slot(",
                "renewals:old.renewals.saturating_add(1),",
                "post_name_notice(",
            ],
        );

        // Removal: the room confirms the name and deputy standing, the notice
        // must still be in the room, taking the record is the claim, and the
        // ban goes through the audited severe-ban path.
        let remove = code_between(
            &code,
            "asyncfnremove_for_kept_name(",
            "fnkept_name_decision(",
        );
        in_order(
            &remove,
            &[
                "fetch_roster(",
                "iffresh.deputies.contains(&notice.member_id){",
                "name_guard::names_an_unsuitable_term(nickname)&&comparable(nickname)==notice.warned_name",
                "message_is_present_live(",
                "ifnotice.renewals>=NAME_NOTICE_MAX_RENEWALS{close_name_notice(",
                "letSome(claimed)=state.take_name_notice(",
                "audits.decisions.append(",
                "retract_name_notices(config,vec![claimed],\"auditwritefailed\")",
                "enforce_severe_ban(config,state,&audits.bans,&record)",
                "outcome}",
            ],
        );
        // Removal reports what the ban actually did; a refused ban must let
        // the message be moderated as usual.
        assert!(!remove.contains("Ok(true)"));

        // A deleted noticed message closes its notice; bans close the
        // member's notice; unanswered notices expire after each refresh.
        let deleted = code_between(
            &code,
            "asyncfnretract_reply_to_deleted(",
            "asyncfnretract_replies_to_removed(",
        );
        assert!(deleted.contains(
            "close_name_notice_on(config,state,room_owner,target_message_id,target_author_id,)"
        ));
        let sweep = code_between(
            &code,
            "asyncfnretract_replies_to_removed(",
            "pub(crate)constNAME_NOTICE_WAIT",
        );
        assert!(sweep.contains(
            "state.take_name_notices_where(room_owner,|notice|is_removed(&notice.member_id))"
        ));
        // A ban retracts through the room-change pass; expiry is on a clock.
        let pass = code_between(&code, "asyncfnrun_passes(", "asyncfnlocal_expiry_loop(");
        assert!(pass.contains("retract_for_recorded_bans(&config,&state,&present).await;"));
        let expiry = code_between(
            &code,
            "asyncfnlocal_expiry_loop(",
            "asyncfnprocess_message(",
        );
        assert!(expiry.contains("expire_name_notices(&config,&state).await;"));
    }
    /// Behavioural tests for the flagged-link rule's async paths
    /// (`handle_due`, `follow_up_flagged_links`, `begin_self_delete_enforcement`)
    /// against a fake riverctl. Each test owns its state and the fake's control
    /// directory (`--config-dir`), where the fake logs every call it receives and
    /// reads what to answer.
    mod sweep {
        use super::*;
        use crate::state::OffTopicInvite;
        use std::os::unix::fs::PermissionsExt;

        const OWNER: &str = "OWNERKEY";
        const MEMBER: &str = "MEMBER";

        /// One fake riverctl for the whole test binary, written once.
        ///
        /// Executing a file this process has just written can fail with
        /// ETXTBSY: a child forked by another test thread while the file was
        /// open for writing holds a copy of that descriptor until it execs. So
        /// it is run once here, retrying only that error, before anyone uses
        /// it. Once one exec succeeds no writable descriptor is left anywhere,
        /// and none can be created again.
        fn fake_riverctl() -> std::path::PathBuf {
            static PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
            PATH.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap().keep();
                let path = dir.join("riverctl");
                std::fs::write(
                    &path,
                    r#"#!/bin/sh
PATH=/usr/bin:/bin
# ban was not retained by the room
[ "$1" = probe ] && exit 0
args="$*"
d=${args#*--config-dir }
d=${d%% *}
echo "$args" >> "$d/calls.log"
case "$args" in
*"message list"*) [ -f "$d/list_fail" ] && exit 1; cat "$d/list.json";;
*"message reply"*) [ -f "$d/reply_fail" ] && { echo boom >&2; exit 1; }
  n=$(wc -l < "$d/calls.log" | tr -d ' ')
  echo "{\"status\":\"success\",\"action\":\"reply\",\"message_id\":\"notice-$n\"}";;
*"message delete"*) echo '{"status":"success","action":"delete"}';;
*"message send"*) [ -f "$d/send_fail" ] && { echo boom >&2; exit 1; }
  n=$(wc -l < "$d/calls.log" | tr -d ' ')
  echo "{\"status\":\"success\",\"message\":\"sent\",\"message_id\":\"sent-$n\"}";;
*"dm invite"*) [ -f "$d/invite_garbled" ] && { echo "not json"; exit 0; }
  refused="Error: Your identity is not a current member of the target room (--room), so an invitation signed by it could not be accepted."
  [ -f "$d/invite_fail" ] && { echo "$refused" >&2; exit 1; }
  [ -f "$d/invite_fail_once" ] && { rm "$d/invite_fail_once"; echo "$refused" >&2; exit 1; }
  [ -f "$d/invite_recipient_gone" ] && { echo "Error: No member matched 'MEMBER' in this room. Pass a longer prefix (try \`riverctl member list\`)." >&2; exit 1; }
  [ -f "$d/invite_after_submit" ] && { echo "Error: Failed to receive response: UPDATE failed" >&2; exit 1; }
  case "$args" in *"dm invite --room "*" --message "*" -- "*) ;; *) echo "bad dm invite args" >&2; exit 2;; esac
  echo '{"status":"success","recipient":"r","purge_token":"t"}';;
*"debug bans"*)
  if [ -f "$d/bans_fail" ]; then n=$(cat "$d/bans_fail"); if [ "$n" -gt 0 ]; then echo $((n-1)) > "$d/bans_fail"; exit 1; fi; fi
  [ -f "$d/bans.json" ] && cat "$d/bans.json" || echo '[]';;
*"debug room-state"*) echo '{"member_count":10,"max_members":100}';;
*"member sponsor"*) echo '{"success":true,"sponsored_member_id":"x"}';;
*"debug contract-key"*) owner=${args##*contract-key }; echo "{\"room_owner_key\":\"$owner\",\"contract_key\":\"k\"}";;
*"member list"*)
  if [ -f "$d/members_fail" ]; then n=$(cat "$d/members_fail"); if [ "$n" -gt 0 ]; then echo $((n-1)) > "$d/members_fail"; exit 1; fi; fi
  [ -f "$d/members.json" ] && { cat "$d/members.json"; exit 0; }; exit 1;;
*"member ban"*) rest=${args##*member ban }; set -- $rest
  [ -f "$d/ban_notfound" ] && { echo "Error: Member '$2' not found. Use 'member list' to see member IDs." >&2; exit 1; }
  [ -f "$d/ban_after_send" ] && { echo "Error: Failed to receive response: Member '$2' not found" >&2; exit 1; }
  [ -f "$d/ban_getroom_timeout" ] && { echo "Error: Timeout waiting for GET response after 30s; the node sent nothing" >&2; exit 1; }
  [ -f "$d/ban_preflight_refused" ] && { echo "Error: Safety preflight refused: 'x' is a deputy." >&2; exit 1; }
  [ -f "$d/ban_nr_then_refused" ] && { rm "$d/ban_nr_then_refused"; touch "$d/ban_has_descendants"; echo "Error: ban was not retained by the room: provisional ban list full; 'x' is still a provisional member." >&2; exit 1; }
  [ -f "$d/ban_has_descendants" ] && { echo "Error: Safety preflight refused: banning 'x' would remove 2 descendants." >&2; exit 1; }
  [ -f "$d/ban_rekeyed" ] && { echo "restart me" >&2; exit 75; }
  [ -f "$d/ban_max_zero" ] && { echo "Error: This room's max_provisional_bans is 0, so it holds no provisional bans. Set it first." >&2; exit 1; }
  [ -f "$d/ban_not_retained_once" ] && { rm "$d/ban_not_retained_once"; echo "Error: ban was not retained by the room: provisional ban list full; 'x' is still a provisional member." >&2; exit 1; }
  [ -f "$d/ban_not_retained" ] && { echo "Error: ban was not retained by the room: provisional ban list full; 'x' is still a provisional member." >&2; exit 1; }
  kind=provisional; [ -f "$d/ban_kind_user" ] && kind=user
  echo "{\"success\":true,\"banned_member_id\":\"$2\",\"ban_kind\":\"$kind\",\"ban_held\":true}";;
*) exit 1;;
esac
"#,
                )
                .unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                for attempt in 0.. {
                    match std::process::Command::new(&path).arg("probe").status() {
                        Ok(status) => {
                            assert!(status.success(), "the fake riverctl does not run");
                            break;
                        }
                        Err(error) if error.raw_os_error() == Some(26) && attempt < 200 => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(error) => panic!("cannot run the fake riverctl: {error}"),
                    }
                }
                path
            })
            .clone()
        }

        struct Rig {
            _dir: tempfile::TempDir,
            control: std::path::PathBuf,
            config: Config,
            state: ModerationState,
            roster: tokio::sync::RwLock<RoomRoster>,
        }

        const OFF_TOPIC: &str = "OFFTOPICKEY";

        fn off_topic_pending(action: crate::state::LowSeverityAction) -> PendingLowSeverity {
            PendingLowSeverity {
                room_owner: OWNER.into(),
                target_member_id: MEMBER.into(),
                category: Category::OffTopic,
                action,
                ..pending_named("Example Poster")
            }
        }

        fn off_topic_rig() -> Rig {
            let mut rig = rig(Vec::new());
            rig.config.policy.off_topic_room = Some(crate::config::OffTopicRoom {
                owner_verifying_key: OFF_TOPIC.into(),
            });
            rig
        }

        /// The heads-up goes to the off-topic room BEFORE the invitation
        /// (posting it is what re-adds a pruned inviter), names the member, and
        /// the invitation is sent once per member however often they stray.
        #[tokio::test]
        async fn off_topic_invite_posts_heads_up_then_invites_once() {
            let rig = off_topic_rig();
            let pending = off_topic_pending(crate::state::LowSeverityAction::FormalWarning);
            assert!(
                invite_off_topic(&rig.config, &rig.state, &pending, std::time::Duration::ZERO)
                    .await
            );
            let calls = rig.calls();
            let send = calls
                .iter()
                .position(|c| c.contains(&format!("message send {OFF_TOPIC}")))
                .expect("a heads-up is posted in the off-topic room");
            assert!(
                calls[send].contains("I've invited Example Poster over"),
                "{}",
                calls[send]
            );
            let invite = calls
                .iter()
                .position(|c| c.contains("dm invite"))
                .expect("an invitation is sent");
            assert!(send < invite, "heads-up first: {calls:?}");
            assert!(
                calls[invite].contains(crate::warnings::OFF_TOPIC_INVITE_NOTE),
                "the note goes above the Accept button: {}",
                calls[invite]
            );
            assert!(
                calls[invite].contains(&format!("--room {OFF_TOPIC}"))
                    && calls[invite].contains(&format!("-- {OWNER} {MEMBER}")),
                "carried in the moderated room, to the off-topic room: {}",
                calls[invite]
            );

            let before = rig.calls().len();
            assert!(
                invite_off_topic(&rig.config, &rig.state, &pending, std::time::Duration::ZERO)
                    .await
            );
            assert_eq!(
                rig.calls().len(),
                before,
                "a second tangent sends nothing new"
            );
        }

        /// A severe-ban decision against `member`, triggered by a message of
        /// theirs that is recorded as current.
        fn severe_decision(rig: &Rig, member: &str) -> DecisionAuditRecord {
            let at = Utc::now();
            let message = VerifiedMessage {
                message_id: format!("msg-{member}"),
                room_owner: OWNER.into(),
                author_id: member.into(),
                nickname: "n".into(),
                content: "spam".into(),
                author_claimed_at: at,
                first_observed_at: at,
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: None,
            };
            rig.state
                .record_message(message.clone(), 100, 4096)
                .unwrap();
            let notice = crate::state::NameNotice {
                room_owner: OWNER.into(),
                member_id: member.into(),
                warned_name: "n".into(),
                target_message_id: message.message_id.clone(),
                notice_message_id: None,
                noticed_at: at,
                decision_id: format!("notice-{member}"),
                sent: true,
                seen: true,
                posted_at: Some(at),
                renewals: 0,
                category: None,
            };
            let tenure = crate::membership::MemberTenure {
                room_owner: OWNER.into(),
                member_id: member.into(),
                first_observed_at: at,
                last_observed_at: at,
                observation_count: 1,
                active_days: 1,
                bootstrapped_as_existing: false,
            };
            kept_name_decision(&rig.config, &message, &[], &tenure, &notice)
        }

        fn audit_log(rig: &Rig) -> AuditLog {
            AuditLog::open(&rig._dir.path().join("ban-audit.jsonl")).unwrap()
        }

        fn set_members(rig: &Rig, rows: &[(&str, bool)]) {
            let json: Vec<_> = rows
                .iter()
                .map(|(id, provisional)| {
                    serde_json::json!({"member_id": id, "nickname": id, "deputized_by": [],
                        "provisional": provisional, "verifying_key": format!("KEY{id}")})
                })
                .collect();
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
        }

        /// `(id, provisional, invited_by)` rows, as a riverctl that reports
        /// inviters lists them.
        fn set_members_invited(rig: &Rig, rows: &[(&str, bool, Option<&str>)]) {
            let json: Vec<_> = rows
                .iter()
                .map(|(id, provisional, invited_by)| {
                    serde_json::json!({"member_id": id, "nickname": id, "deputized_by": [],
                        "provisional": provisional, "verifying_key": format!("KEY{id}"),
                        "invited_by": invited_by,
                        "invited_by_verifying_key": invited_by.map(|i| format!("KEY{i}"))})
                })
                .collect();
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
        }

        fn alarm_count(kind: crate::alarm::AlarmKind) -> u64 {
            crate::alarm::count(kind)
        }

        /// A provisional target is claimed under its full key, the ban goes out,
        /// and the full key is recorded durably.
        #[tokio::test]
        async fn a_ban_is_keyed_and_recorded_by_the_full_key() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig
                .state
                .pending_ban(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_some());
            assert!(rig.state.pending_ban(OWNER, "PROVAAAA").unwrap().is_none());
            let recorded = rig.state.banned_key(OWNER, "KEYPROVAAAA").unwrap().unwrap();
            assert!(recorded.provisional);
            assert_eq!(recorded.member_id, "PROVAAAA");
        }

        type PinCase<'a, K> = (&'a [&'a str], Vec<crate::config::PinnedIdentity>, K, bool);

        fn pin(id: &str, key: &str) -> crate::config::PinnedIdentity {
            crate::config::PinnedIdentity {
                id: id.into(),
                key: key.into(),
            }
        }

        /// Bans of a protected member: refused for the pinned key, for an id
        /// with no pinned key (label only) and for a keyless author with a
        /// configured label. A known key that is not the pinned one is not
        /// protected by the label, and an unprotected member is banned.
        #[tokio::test]
        async fn a_ban_follows_the_pinned_pairing() {
            // (configured ids, pinned pairs, author key, expect ban)
            let cases: [PinCase<Option<&str>>; 6] = [
                (&["PROVAAAA"], vec![], Some("KEYPROVAAAA"), false),
                (
                    &[],
                    vec![pin("PROVAAAA", "KEYPROVAAAA")],
                    Some("KEYPROVAAAA"),
                    false,
                ),
                (
                    &[],
                    vec![pin("OTHERID1", "KEYPROVAAAA")],
                    Some("KEYPROVAAAA"),
                    false,
                ),
                (&[], vec![pin("PROVAAAA", "KEYREAL")], None, false),
                (
                    &[],
                    vec![pin("PROVAAAA", "KEYREAL")],
                    Some("KEYPROVAAAA"),
                    true,
                ),
                (&[], vec![], Some("KEYPROVAAAA"), true),
            ];
            for (ids, pinned, key, expect_ban) in cases {
                let mut rig = rig(Vec::new());
                let audit = audit_log(&rig);
                set_members(&rig, &[("PROVAAAA", true)]);
                rig.config.room.protected_member_ids = ids.iter().map(|i| i.to_string()).collect();
                rig.config.room.protected_pinned = pinned.clone();
                rig.config.room.normalize();
                let mut decision = severe_decision(&rig, "PROVAAAA");
                decision.trigger.author_verifying_key = key.map(str::to_owned);
                let banned = enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap();
                // A keyless trigger cannot be banned by key; it is refused at
                // the claim, which is the same outcome as protected.
                assert_eq!(banned, expect_ban, "{ids:?} {pinned:?} {key:?}");
            }
        }

        /// Through `process_message`: grants by key, protections by key or
        /// label, for a deputy, a protected member and a service member.
        #[tokio::test]
        async fn process_message_applies_grants_by_key_and_protections_by_pairing() {
            let pinned = |config: &mut Config, id: &str, key: &str| {
                config.room.protected_pinned = vec![pin(id, key)];
                config.room.service_pinned = vec![pin(id, key)];
                config.room.normalize();
            };
            // A WARN verdict on a protected member is refused (policy bounds).
            let warn_for = |key: Option<&'static str>, pinned_key: &'static str| async move {
                Scripted::run_as(
                    vec![WARN, WARN],
                    "NEWBIE06",
                    key,
                    |_| {},
                    move |config| {
                        config.room.protected_pinned = vec![pin("NEWBIE06", pinned_key)];
                        config.room.normalize();
                    },
                )
                .await
                .record()["decided_action"]
                    .clone()
            };
            assert_eq!(
                warn_for(Some("KEYREAL"), "KEYREAL").await,
                "allow",
                "real key"
            );
            assert_eq!(warn_for(None, "KEYREAL").await, "allow", "no key: label");
            assert_eq!(
                warn_for(Some("KEYLOOKALIKE"), "KEYREAL").await,
                "warn",
                "a known, different key is not protected by the label"
            );
            // A service member: skipped for the pinned key, moderated for a
            // lookalike key and for no key.
            let service = |key: Option<&'static str>| async move {
                Scripted::run_as(
                    vec![ALLOW],
                    "NEWBIE04",
                    key,
                    |_| {},
                    move |config| {
                        pinned(config, "NEWBIE04", "KEYBOT");
                    },
                )
                .await
                .model_calls()
            };
            assert_eq!(
                service(Some("KEYBOT")).await,
                0,
                "the pinned key is skipped"
            );
            assert!(
                service(Some("KEYLOOKALIKE")).await >= 1,
                "a lookalike is moderated"
            );
            assert!(service(None).await >= 1, "no key: moderated");
            // A deputy grant is by listed key: a deputy is not sent to the model.
            let deputy_calls = |key: Option<&'static str>| async move {
                Scripted::run_as(
                    vec![ALLOW],
                    "NEWBIE07",
                    key,
                    |roster| {
                        roster.deputies.insert("NEWBIE07".into());
                        roster.deputy_keys.insert("KEYDEPUTY".into());
                    },
                    |_| {},
                )
                .await
                .model_calls()
            };
            assert_eq!(deputy_calls(Some("KEYDEPUTY")).await, 0, "the listed key");
            assert!(deputy_calls(Some("KEYLOOKALIKE")).await >= 1, "a lookalike");
            assert!(deputy_calls(None).await >= 1, "no key");
        }

        fn sponsor_member_in_state(rig: &Rig, id: &str, days_ago: i64) {
            rig.state
                .claim_sponsorship(
                    &crate::state::SponsoredRecord {
                        room_owner: OWNER.into(),
                        member_id: id.into(),
                        verifying_key: Some(format!("KEY{id}")),
                        sponsor_member_id: "SPONSOR1".into(),
                        sponsor_verifying_key: Some("KEYSPONSOR1".into()),
                        sponsored_at: Utc::now() - Duration::days(days_ago),
                        decision_id: format!("sponsor-{id}"),
                    },
                    Utc::now() - Duration::days(days_ago),
                    10,
                )
                .unwrap();
        }

        /// A member the bot sponsored can be banned together with the members
        /// they invited, so the ban omits `--require-no-descendants`. A member
        /// outside the bot's subtree keeps every safety flag, and so does the
        /// sponsored member when the room reports no invite data at all.
        #[tokio::test]
        async fn a_bot_owned_members_ban_omits_only_the_descendants_check() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                    ("FULLBBBB", false, Some("OWNER001")),
                    ("CHILDBBB", false, Some("FULLBBBB")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            for member in ["FULLAAAA", "FULLBBBB"] {
                let decision = severe_decision(&rig, member);
                assert!(
                    enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                        .await
                        .unwrap()
                );
            }
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 2, "{bans:?}");
            let owned = bans.iter().find(|c| c.contains("FULLAAAA")).unwrap();
            let ordinary = bans.iter().find(|c| c.contains("FULLBBBB")).unwrap();
            assert!(!owned.contains("--require-no-descendants"), "{owned}");
            assert!(owned.contains("--require-exact-member-id"));
            assert!(owned.contains("--require-not-deputy"));
            assert!(ordinary.contains("--require-no-descendants"), "{ordinary}");
            assert!(ordinary.contains("--require-exact-member-id"));
            assert!(ordinary.contains("--require-not-deputy"));
            let recorded = rig.state.banned_key(OWNER, "KEYFULLAAAA").unwrap().unwrap();
            assert_eq!(recorded.invited_by.as_deref(), Some("SPONSOR1"));
            let other = rig.state.banned_key(OWNER, "KEYFULLBBBB").unwrap().unwrap();
            assert_eq!(other.invited_by.as_deref(), Some("OWNER001"));
        }

        /// No invite data from riverctl: the subtree is unknown, so even a
        /// member the bot sponsored is banned the ordinary way.
        #[tokio::test]
        async fn without_invite_data_even_a_sponsored_ban_is_ordinary() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let decision = severe_decision(&rig, "FULLAAAA");
            enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                .await
                .unwrap();
            let bans = rig.calls_matching("member ban");
            assert!(bans[0].contains("--require-no-descendants"), "{bans:?}");
        }

        /// A riverctl that reports `invited_by` labels but not the inviter's
        /// KEY (before river#1149) gives no usable chain: the ban is ordinary.
        #[tokio::test]
        async fn labels_without_inviter_keys_give_an_ordinary_ban() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let json = serde_json::json!([
                {"member_id":"FULLAAAA","nickname":"a","deputized_by":[],"verifying_key":"KEYFULLAAAA","invited_by":"SPONSOR1"},
                {"member_id":"CHILDAAA","nickname":"c","deputized_by":[],"verifying_key":"KEYCHILDAAA","invited_by":"FULLAAAA"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let decision = severe_decision(&rig, "FULLAAAA");
            enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                .await
                .unwrap();
            let bans = rig.calls_matching("member ban");
            assert!(bans[0].contains("--require-no-descendants"), "{bans:?}");
        }

        /// Outside the cascade window, or with a deputy or protected member
        /// below, the ban is NOT made: an alarm, the claim released (the member
        /// stays bannable) and the refusal in the ban audit.
        #[tokio::test]
        async fn a_cascade_the_bot_may_not_take_is_refused_with_an_alarm() {
            for (days_ago, below_protected, expect_why) in
                [(40, false, "cascade window"), (1, true, "protected")]
            {
                let mut rig = rig(Vec::new());
                if below_protected {
                    rig.config.room.protected_member_ids = vec!["CHILDAAA".into()];
                }
                let audit = audit_log(&rig);
                set_members_invited(
                    &rig,
                    &[
                        ("FULLAAAA", false, Some("SPONSOR1")),
                        ("CHILDAAA", false, Some("FULLAAAA")),
                    ],
                );
                sponsor_member_in_state(&rig, "FULLAAAA", days_ago);
                let decision = severe_decision(&rig, "FULLAAAA");
                let done = enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap();
                assert!(!done);
                assert!(rig.calls_matching("member ban").is_empty());
                assert_eq!(alarm_count(crate::alarm::AlarmKind::CascadeBanRefused), 1);
                assert!(
                    !rig.state.has_pending_ban(OWNER, "FULLAAAA", None).unwrap(),
                    "the claim is released"
                );
                let record = AuditLog::read_all(&rig._dir.path().join("ban-audit.jsonl"))
                    .unwrap()
                    .pop()
                    .unwrap();
                assert!(record.river_result.unwrap().contains(expect_why));
            }
        }

        /// The cooldown condition key for a member, as `send_ban` stores it.
        fn cooldown_key(marker: &str) -> String {
            cooldown_condition(marker)
        }

        /// Pretend the cooldown started `ago` back, under both markers.
        fn age_cooldown(rig: &Rig, member: &str, ago: Duration) {
            let then = (Utc::now() - ago).timestamp() as u64;
            for marker in [member.to_string(), format!("KEY{member}")] {
                rig.state
                    .set_inviter_alerted_count(OWNER, &cooldown_key(&marker), then)
                    .unwrap();
            }
        }

        /// A ban riverctl refuses because the member has invitees (the live
        /// configuration) changes nothing in the room, so the claim is released.
        /// The member is not tried again until the cooldown ends, and is tried
        /// once it has.
        #[tokio::test]
        async fn a_refused_ban_releases_the_claim_and_is_retried_after_the_cooldown() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("OLDTIMER")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            std::fs::write(rig.control.join("ban_has_descendants"), "").unwrap();
            let decision = severe_decision(&rig, "FULLAAAA");
            let attempt = || enforce_severe_ban(&rig.config, &rig.state, &audit, &decision);
            assert!(!attempt().await.unwrap());
            assert_eq!(rig.calls_matching("member ban").len(), 1);
            assert!(
                !rig.state
                    .has_pending_ban(OWNER, "FULLAAAA", Some("KEYFULLAAAA"))
                    .unwrap(),
                "the claim is released"
            );
            // Inside the cooldown no further ban goes out.
            assert!(!attempt().await.unwrap());
            assert_eq!(rig.calls_matching("member ban").len(), 1);
            // After it, one does. The invitees have left, so it lands.
            age_cooldown(&rig, "FULLAAAA", Duration::hours(2));
            std::fs::remove_file(rig.control.join("ban_has_descendants")).unwrap();
            assert!(attempt().await.unwrap());
            assert_eq!(rig.calls_matching("member ban").len(), 2);
        }

        /// The rate slot is given back with the claim: with one ban an hour, a
        /// refused ban does not stop another member being banned.
        #[tokio::test]
        async fn a_refused_ban_refunds_its_rate_slot() {
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false), ("FULLBBBB", false)]);
            std::fs::write(rig.control.join("ban_has_descendants"), "").unwrap();
            let refused = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &refused)
                    .await
                    .unwrap()
            );
            std::fs::remove_file(rig.control.join("ban_has_descendants")).unwrap();
            let other = severe_decision(&rig, "FULLBBBB");
            assert!(enforce_severe_ban(&rig.config, &rig.state, &audit, &other)
                .await
                .unwrap());
        }

        /// A ban whose outcome is unknown (riverctl failed after sending) may
        /// have removed the member: the claim stays, and there is no cooldown to
        /// stand in for it.
        #[tokio::test]
        async fn an_unknown_outcome_keeps_the_claim() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            std::fs::write(rig.control.join("ban_after_send"), "").unwrap();
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(
                rig.state
                    .has_pending_ban(OWNER, "FULLAAAA", Some("KEYFULLAAAA"))
                    .unwrap(),
                "an ambiguous ban keeps its claim"
            );
            assert!(!ban_cooldown_active(&rig.state, OWNER, "KEYFULLAAAA"));
            std::fs::remove_file(rig.control.join("ban_after_send")).unwrap();
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1, "no second ban");
        }

        /// One alarm per member per window, however many attempts are refused;
        /// read from the state's own record, not the process-wide counter other
        /// tests also move. It fires again after the window, and separately for
        /// another member.
        #[tokio::test]
        async fn a_refused_member_raises_one_alarm_per_window() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false), ("FULLBBBB", false)]);
            std::fs::write(rig.control.join("ban_has_descendants"), "").unwrap();
            let a = severe_decision(&rig, "FULLAAAA");
            let alarm_of = |m: &str| {
                rig.state
                    .inviter_alerted_count(OWNER, &format!("ban-refused:KEY{m}"))
                    .unwrap()
            };
            enforce_severe_ban(&rig.config, &rig.state, &audit, &a)
                .await
                .unwrap();
            let first = alarm_of("FULLAAAA");
            assert!(first > 0, "alarmed");
            // Backdate the record by an hour: still inside the window, so a
            // further refusal must leave it untouched.
            let hour_ago = first - 3600;
            rig.state
                .set_inviter_alerted_count(OWNER, "ban-refused:KEYFULLAAAA", hour_ago)
                .unwrap();
            age_cooldown(&rig, "FULLAAAA", Duration::hours(2));
            enforce_severe_ban(&rig.config, &rig.state, &audit, &a)
                .await
                .unwrap();
            assert_eq!(rig.calls_matching("member ban").len(), 2, "attempted again");
            assert_eq!(
                alarm_of("FULLAAAA"),
                hour_ago,
                "no second alarm in the window"
            );
            // After the window it fires again.
            let old = first - 25 * 3600;
            rig.state
                .set_inviter_alerted_count(OWNER, "ban-refused:KEYFULLAAAA", old)
                .unwrap();
            age_cooldown(&rig, "FULLAAAA", Duration::hours(2));
            enforce_severe_ban(&rig.config, &rig.state, &audit, &a)
                .await
                .unwrap();
            assert!(alarm_of("FULLAAAA") > old, "alarmed again after 24 hours");
            // Another member has their own alarm.
            assert_eq!(alarm_of("FULLBBBB"), 0);
            let b = severe_decision(&rig, "FULLBBBB");
            enforce_severe_ban(&rig.config, &rig.state, &audit, &b)
                .await
                .unwrap();
            assert!(alarm_of("FULLBBBB") > 0);
        }

        /// The cooldown ends at the hour, not before.
        #[tokio::test]
        async fn the_cooldown_boundary_is_one_hour() {
            let rig = rig(Vec::new());
            age_cooldown(&rig, "FULLAAAA", Duration::minutes(59));
            assert!(ban_cooldown_active(&rig.state, OWNER, "KEYFULLAAAA"));
            age_cooldown(&rig, "FULLAAAA", Duration::minutes(61));
            assert!(!ban_cooldown_active(&rig.state, OWNER, "KEYFULLAAAA"));
        }

        /// A transient refusal (nothing sent, but not a safety precondition)
        /// releases the claim and starts no cooldown.
        #[tokio::test]
        async fn a_transient_refusal_releases_without_a_cooldown() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            std::fs::write(rig.control.join("ban_getroom_timeout"), "").unwrap();
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(!rig
                .state
                .has_pending_ban(OWNER, "FULLAAAA", Some("KEYFULLAAAA"))
                .unwrap());
            assert!(!ban_cooldown_active(&rig.state, OWNER, "KEYFULLAAAA"));
            std::fs::remove_file(rig.control.join("ban_getroom_timeout")).unwrap();
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
        }

        /// With the member's key known the repeat is stopped BEFORE the claim:
        /// no second riverctl call and no further Pending or Failed audit rows.
        #[tokio::test]
        async fn a_cooling_member_with_a_known_key_writes_no_further_audit_rows() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            std::fs::write(rig.control.join("ban_has_descendants"), "").unwrap();
            let mut decision = severe_decision(&rig, "FULLAAAA");
            decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
            let rows = || {
                std::fs::read_to_string(rig._dir.path().join("ban-audit.jsonl"))
                    .unwrap_or_default()
                    .lines()
                    .count()
            };
            enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                .await
                .unwrap();
            let after_first = rows();
            assert!(after_first > 0);
            enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                .await
                .unwrap();
            assert_eq!(rows(), after_first, "no audit churn while cooling");
            assert_eq!(rig.calls_matching("member ban").len(), 1);
        }

        /// A flagged-link deadline ban refused on a precondition alarms too: it
        /// has no claim, so it reaches the alarm by its own path.
        #[tokio::test]
        async fn a_refused_unclaimed_ban_raises_the_alarm() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("FULLAAAA", false)]);
            std::fs::write(rig.control.join("ban_has_descendants"), "").unwrap();
            let result = ban_unclaimed(
                &rig.config,
                &rig.state,
                OWNER,
                "FULLAAAA",
                Some("KEYFULLAAAA"),
            )
            .await;
            assert!(result.is_err());
            assert!(
                rig.state
                    .inviter_alerted_count(OWNER, "ban-refused:KEYFULLAAAA")
                    .unwrap()
                    > 0
            );
        }

        /// A cascade the bot may not take is a precondition refusal too: it
        /// starts the cooldown.
        #[tokio::test]
        async fn a_cascade_refusal_starts_the_cooldown() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 40);
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(ban_cooldown_active(&rig.state, OWNER, "KEYFULLAAAA"));
        }

        /// The first ban is not retained and the retry is refused: the retry's
        /// own claim and rate slot are given back, so three other bans still fit
        /// in the hour.
        #[tokio::test]
        async fn a_refused_retry_gives_back_its_own_slot() {
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 3;
            rig.config.policy.bans_per_day = 3;
            rig.config.policy.ban_global_interval_seconds = 0;
            let audit = audit_log(&rig);
            set_members(
                &rig,
                &[
                    ("FULLAAAA", false),
                    ("FULLBBBB", false),
                    ("FULLCCCC", false),
                ],
            );
            std::fs::write(rig.control.join("ban_nr_then_refused"), "").unwrap();
            let a = severe_decision(&rig, "FULLAAAA");
            assert!(!enforce_severe_ban(&rig.config, &rig.state, &audit, &a)
                .await
                .unwrap());
            assert!(!rig
                .state
                .has_pending_ban(OWNER, "FULLAAAA", Some("KEYFULLAAAA"))
                .unwrap());
            assert_eq!(
                rig.calls_matching("member ban").len(),
                2,
                "sent, then retried"
            );
            std::fs::remove_file(rig.control.join("ban_has_descendants")).unwrap();
            for member in ["FULLBBBB", "FULLCCCC", "FULLDDDD"] {
                let d = severe_decision(&rig, member);
                assert!(
                    enforce_severe_ban(&rig.config, &rig.state, &audit, &d)
                        .await
                        .unwrap(),
                    "{member} fits in the rate window"
                );
            }
        }

        /// A deputy below the target blocks the cascade too.
        #[tokio::test]
        async fn a_deputy_below_the_target_blocks_the_cascade() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let json = serde_json::json!([
                {"member_id":"FULLAAAA","nickname":"a","deputized_by":[],"verifying_key":"KEYFULLAAAA","invited_by":"SPONSOR1","invited_by_verifying_key":"KEYSPONSOR1"},
                {"member_id":"CHILDAAA","nickname":"c","deputized_by":["OWNER001"],"verifying_key":"KEYCHILDAAA","invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULLAAAA"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::CascadeBanRefused), 1);
        }

        /// A member DOWNSTREAM of a bot-sponsored member gets the fast budget too,
        /// inside the window and not outside it.
        #[tokio::test]
        async fn a_downstream_members_ban_uses_the_fast_budget_inside_the_window() {
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            set_members_invited(
                &rig,
                &[
                    ("MIDAAAAA", false, Some("SPONSOR1")),
                    ("DOWNAAAA", false, Some("MIDAAAAA")),
                    ("OTHERAAA", false, Some("OWNER001")),
                    ("OTHERBBB", false, Some("OWNER001")),
                ],
            );
            sponsor_member_in_state(&rig, "MIDAAAAA", 2);
            let pending = |id: &str| PendingBan {
                room_owner: OWNER.into(),
                member_id: id.into(),
                verifying_key: None,
                decision_id: format!("d-{id}"),
                created_at: Utc::now(),
            };
            let claim = |id: &'static str| {
                let (config, state) = (rig.config.clone(), &rig.state);
                async move {
                    claim_ban_for_member(&config, state, &pending(id))
                        .await
                        .unwrap()
                        .0
                }
            };
            assert_eq!(claim("OTHERAAA").await, BanClaim::Claimed);
            assert_eq!(claim("OTHERBBB").await, BanClaim::RateLimited);
            assert_eq!(
                claim("DOWNAAAA").await,
                BanClaim::Claimed,
                "downstream of the bot's sponsorship"
            );
        }

        // ---- review round: key-based bans, fresh roster, kill switch ----

        /// The ban names the member by FULL KEY, so the member a cascade was
        /// decided for is the member removed even when another row shares the
        /// 8-character label.
        #[tokio::test]
        async fn a_ban_names_the_member_by_full_key_even_when_a_label_is_shared() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            // Two rows share the label COLLIDE1: the real target (KEYREAL) and a
            // ground collision (KEYOTHER) listed last.
            let json = serde_json::json!([
                {"member_id":"COLLIDE1","nickname":"real","deputized_by":[],"verifying_key":"KEYREAL"},
                {"member_id":"COLLIDE1","nickname":"other","deputized_by":[],"verifying_key":"KEYOTHER"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let mut decision = severe_decision(&rig, "COLLIDE1");
            // The message was signed by KEYREAL: that, not a label lookup, is the target.
            decision.trigger.author_verifying_key = Some("KEYREAL".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 1);
            assert!(bans[0].contains(" KEYREAL "), "{}", bans[0]);
            assert!(!bans[0].contains("COLLIDE1"), "{}", bans[0]);
            assert!(rig.state.banned_key(OWNER, "KEYREAL").unwrap().is_some());
            assert!(rig.state.banned_key(OWNER, "KEYOTHER").unwrap().is_none());
        }

        /// A label listed under two keys resolves to no key at all (so no
        /// cascade is ever decided on it), instead of whichever row came last.
        #[tokio::test]
        async fn an_ambiguous_label_resolves_to_no_key() {
            let rig = rig(Vec::new());
            let json = serde_json::json!([
                {"member_id":"COLLIDE1","nickname":"a","deputized_by":[],"verifying_key":"KEYREAL"},
                {"member_id":"COLLIDE1","nickname":"b","deputized_by":[],"verifying_key":"KEYOTHER"},
                {"member_id":"UNIQUE01","nickname":"c","deputized_by":[],"verifying_key":"KEYUNIQUE"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let target =
                crate::river_action::resolve_ban_target(&rig.config.river, OWNER, "COLLIDE1").await;
            assert_eq!(target.verifying_key, None);
            let target =
                crate::river_action::resolve_ban_target(&rig.config.river, OWNER, "UNIQUE01").await;
            assert_eq!(target.verifying_key.as_deref(), Some("KEYUNIQUE"));
        }

        /// A target with no resolved key and the same label as a sponsored
        /// member is not treated as that member.
        #[tokio::test]
        async fn a_keyless_ban_with_a_sponsored_label_is_not_bot_owned() {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("MIDAAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("MIDAAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "MIDAAAAA", 1);
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "MIDAAAAA".into(),
                verifying_key: None,
                decision_id: "d".into(),
                created_at: Utc::now(),
            };
            let class = crate::river_action::BanTargetClass::Full;
            assert!(bot_owned_root_of(&rig.config, &rig.state, &pending, class)
                .await
                .is_none());
            assert!(cascade_for_ban(&rig.config, &rig.state, &pending, class)
                .await
                .unwrap()
                .is_none());
        }

        /// A cascade is allowed only on a FRESH read: the cached roster says it
        /// is clear, the room has since put a deputy below the target.
        #[tokio::test]
        async fn a_cascade_is_decided_on_a_fresh_roster() {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            // Warm the cache with the clear picture.
            let cached = crate::river_action::current_roster(&rig.config.river, OWNER)
                .await
                .unwrap();
            assert!(cached.deputies.is_empty());
            // The room changes: CHILDAAA is now a deputy.
            let json = serde_json::json!([
                {"member_id":"FULLAAAA","nickname":"a","deputized_by":[],"verifying_key":"KEYFULLAAAA","invited_by":"SPONSOR1","invited_by_verifying_key":"KEYSPONSOR1"},
                {"member_id":"CHILDAAA","nickname":"c","deputized_by":["OWNER001"],"verifying_key":"KEYCHILDAAA","invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULLAAAA"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "FULLAAAA".into(),
                verifying_key: Some("KEYFULLAAAA".into()),
                decision_id: "d".into(),
                created_at: Utc::now(),
            };
            let result = cascade_for_ban(
                &rig.config,
                &rig.state,
                &pending,
                crate::river_action::BanTargetClass::Full,
            )
            .await;
            assert!(result.is_err(), "the fresh read shows a deputy below");
        }

        /// Sponsorship disabled is the kill switch: members it sponsored earlier
        /// get neither the cascade nor the fast budget, and a re-invited banned
        /// key's record is cleared as before.
        #[tokio::test]
        async fn disabling_sponsorship_ends_the_cascade_and_the_fast_budget() {
            let mut rig = rig(Vec::new());
            rig.config.sponsor.enabled = false;
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let bans = rig.calls_matching("member ban");
            assert!(bans[0].contains("--require-no-descendants"), "{bans:?}");
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "FULLAAAA".into(),
                verifying_key: Some("KEYFULLAAAA".into()),
                decision_id: "d".into(),
                created_at: Utc::now(),
            };
            assert!(bot_owned_root_of(
                &rig.config,
                &rig.state,
                &pending,
                crate::river_action::BanTargetClass::Full
            )
            .await
            .is_none());
        }

        /// The members a cascade takes are written into the abuse record, so a
        /// sleeper removed this way is never sponsored again.
        #[tokio::test]
        async fn a_cascade_records_the_members_it_took() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                    ("GRANDAAA", false, Some("CHILDAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let mut decision = severe_decision(&rig, "FULLAAAA");
            decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            for key in ["KEYCHILDAAA", "KEYGRANDAAA"] {
                let record = rig.state.banned_key(OWNER, key).unwrap().expect(key);
                assert!(record.decision_id.starts_with("cascade-of-"));
                assert!(record.cascade);
            }
            // The grandchild's real inviter is the child, not the banned target.
            let grand = rig.state.banned_key(OWNER, "KEYGRANDAAA").unwrap().unwrap();
            assert_eq!(grand.invited_by.as_deref(), Some("CHILDAAA"));
            assert_eq!(grand.invited_by_key.as_deref(), Some("KEYCHILDAAA"));
        }

        /// A service member below the target blocks the cascade at the runtime
        /// layer too, and the refusal alarms once, not on every attempt.
        #[tokio::test]
        async fn a_service_member_below_blocks_the_cascade_and_the_alarm_is_once() {
            let mut rig = rig(Vec::new());
            rig.config.room.service_member_ids = vec!["CHILDAAA".into()];
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            for n in 0..2 {
                let mut decision = severe_decision(&rig, "FULLAAAA");
                decision.decision_id = format!("again-{n}");
                decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
                assert!(
                    !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                        .await
                        .unwrap()
                );
            }
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::CascadeBanRefused), 1);
        }

        /// An owner who re-invites a once-sponsored banned key clears its record
        /// (the owner's decision); only a re-invite through the bot's subtree
        /// keeps it, and that alarms once.
        #[tokio::test]
        async fn an_owner_reinvite_of_a_once_sponsored_key_clears_the_record() {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("MIDAAAAA", false, Some("SPONSOR1")),
                    ("BACKAAAA", false, Some("OWNER001")),
                    ("BACKBBBB", false, Some("MIDAAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "BACKAAAA", 1);
            sponsor_member_in_state(&rig, "MIDAAAAA", 1);
            seed_banned(&rig, "BACKAAAA", Duration::minutes(30));
            seed_banned(&rig, "BACKBBBB", Duration::minutes(30));
            sweep_once(&rig).await;
            sweep_once(&rig).await;
            assert!(rig
                .state
                .banned_key(OWNER, "KEYBACKAAAA")
                .unwrap()
                .is_none());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYBACKBBBB")
                .unwrap()
                .is_some());
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::BannedKeyReinvitedBySponsored),
                1,
                "once per key, not per sweep"
            );
        }

        /// Exactly 7 days after the root's sponsorship the fast budget is over;
        /// a second before, it applies.
        #[tokio::test]
        async fn the_fast_budget_ends_at_exactly_seven_days() {
            use crate::river_action::BanTargetClass::Full;
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            let at = Utc::now() - Duration::days(3);
            sponsor_member_in_state(&rig, "EDGE0001", 3);
            let root = rig
                .state
                .sponsored_key(OWNER, "KEYEDGE0001")
                .unwrap()
                .unwrap();
            let pending = |id: &str| PendingBan {
                room_owner: OWNER.into(),
                member_id: id.into(),
                verifying_key: Some(format!("KEY{id}")),
                decision_id: format!("d-{id}"),
                created_at: Utc::now(),
            };
            // Exhaust the ordinary budget.
            assert_eq!(
                claim_for_target(
                    &rig.config,
                    &rig.state,
                    &pending("ORD00001"),
                    Full,
                    None,
                    at
                )
                .unwrap(),
                BanClaim::Claimed
            );
            let seven = root.sponsored_at + Duration::days(7);
            assert_eq!(
                claim_for_target(
                    &rig.config,
                    &rig.state,
                    &pending("EDGE0001"),
                    Full,
                    Some(&root),
                    seven
                )
                .unwrap(),
                BanClaim::RateLimited,
                "exactly 7 days: over"
            );
            assert_eq!(
                claim_for_target(
                    &rig.config,
                    &rig.state,
                    &pending("EDGE0001"),
                    Full,
                    Some(&root),
                    seven - Duration::seconds(1)
                )
                .unwrap(),
                BanClaim::Claimed,
                "a second before: fast budget"
            );
        }

        // ---- review round 2 ----

        fn enable_sponsorship(live: &mut Live) {
            let key = live.config.river.ban_signing_key_file.clone();
            live.tweak(|c| {
                c.sponsor.enabled = true;
                c.sponsor.mode = crate::config::SponsorMode::Enforce;
                c.sponsor.signing_key_file = Some(key);
                c.sponsor.member_id = Some("SPONSOR1".into());
            });
        }

        /// The whole path: a newcomer posts a join notice and three clean
        /// messages through the real `process_message` (noted as seen first, as
        /// the reader does), and is then sponsored. Join notices never get a
        /// judgment, so they must not block.
        #[tokio::test]
        async fn a_newcomer_with_a_join_notice_and_three_clean_messages_is_sponsored() {
            let mut live = Live::scripted(
                &[("NEWCOMER", true)],
                &["allow:none", "allow:none", "allow:none"],
            )
            .await;
            enable_sponsorship(&mut live);
            let rows = serde_json::json!([
                {"member_id":"NEWCOMER","nickname":"n","provisional":true,"verifying_key":"KEYNEWCOMER"},
                {"member_id":"SPONSOR1","nickname":"s","deputized_by":[],"verifying_key":"KEYSPONSOR1",
                 "invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"}
            ]);
            std::fs::write(
                live.control.join("members.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
            live.send("NEWCOMER", 0, "joined the room", -3000, -3000)
                .await;
            for (n, at) in [(1, -2800), (2, -2700), (3, -2600)] {
                live.send("NEWCOMER", n, ORDINARY, at, at).await;
            }
            let pending: Vec<_> = live
                .rows("NEWCOMER")
                .into_iter()
                .filter(|r| r.pending)
                .collect();
            assert!(pending.is_empty(), "nothing is left pending: {pending:?}");
            let sponsor = crate::sponsor::Sponsor::new(
                Some(
                    crate::sponsor::SponsorAuditLog::open(
                        &live._dir.path().join("sponsor-audit.jsonl"),
                    )
                    .unwrap(),
                ),
                Some("KEYSPONSOR1".into()),
            );
            sponsor
                .sweep(
                    &live.config,
                    &live.state,
                    &live.members,
                    &RoomRoster::default(),
                )
                .await;
            let calls = std::fs::read_to_string(live.control.join("calls.log")).unwrap();
            assert!(
                calls
                    .lines()
                    .any(|l| l.contains("member sponsor") && l.contains("KEYNEWCOMER")),
                "{calls}"
            );
        }

        // ---- sponsorship triggered by a clean judgment ----

        /// A provisional NEWCOMER and the sponsor identity, as riverctl lists
        /// them with invite keys; two clean messages are enough, with no wait.
        fn sponsorable_newcomer(live: &mut Live) {
            enable_sponsorship(live);
            live.tweak(|c| {
                c.sponsor.min_clean_messages = 2;
                c.sponsor.min_present_minutes = 0;
            });
            let rows = serde_json::json!([
                {"member_id":"NEWCOMER","nickname":"n","provisional":true,"verifying_key":"KEYNEWCOMER"},
                {"member_id":"SPONSOR1","nickname":"s","deputized_by":[],"verifying_key":"KEYSPONSOR1",
                 "invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"}
            ]);
            std::fs::write(
                live.control.join("members.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
        }

        fn test_sponsor(live: &Live) -> Arc<crate::sponsor::Sponsor> {
            Arc::new(crate::sponsor::Sponsor::new(
                Some(
                    crate::sponsor::SponsorAuditLog::open(
                        &live._dir.path().join("sponsor-audit.jsonl"),
                    )
                    .unwrap(),
                ),
                Some("KEYSPONSOR1".into()),
            ))
        }

        /// The trigger loop as `run_moderator` spawns it, with a short settle
        /// and the re-check timer out of the way: these tests drive requests.
        fn spawn_trigger_loop(
            live: &Live,
            sponsor: &Arc<crate::sponsor::Sponsor>,
            settle_ms: u64,
        ) -> tokio::task::JoinHandle<()> {
            spawn_rechecking_trigger_loop(live, sponsor, settle_ms, 3_600_000)
        }

        fn spawn_rechecking_trigger_loop(
            live: &Live,
            sponsor: &Arc<crate::sponsor::Sponsor>,
            settle_ms: u64,
            recheck_ms: u64,
        ) -> tokio::task::JoinHandle<()> {
            tokio::spawn(sponsor_trigger_loop(
                live.config.clone(),
                live.roster.clone(),
                live.state.clone(),
                live.members.clone(),
                sponsor.clone(),
                live.sponsor_trigger.clone(),
                std::time::Duration::from_millis(settle_ms),
                std::time::Duration::from_millis(recheck_ms),
            ))
        }

        /// The roster the roster task would hold: what the room lists.
        async fn load_roster(live: &Live) {
            *live.roster.write().await =
                crate::river_action::fetch_roster(&live.config.river, OWNER)
                    .await
                    .unwrap();
        }

        /// A member who has the clean messages but did not qualify when they
        /// posted (here: no request was answered then) is sponsored by the
        /// re-check, with nothing further said in the room. This is the
        /// time-based half of the old periodic sweep: `min_present_minutes`
        /// passing, or an hour freeing, happens with no event.
        #[tokio::test]
        async fn the_recheck_sponsors_a_member_who_qualifies_with_no_new_message() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            // The request their message made is lost (as when they qualify
            // only later, by time), so only the re-check can find them.
            let _ = live.sponsor_trigger.take();
            load_roster(&live).await;
            let task = spawn_rechecking_trigger_loop(&live, &sponsor, 10, 50);
            until_sweeps(&sponsor, 1).await;
            let calls = sponsor_calls(&live);
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert!(calls[0].contains("KEYNEWCOMER"));
            assert_eq!(live.sponsor_trigger.handled(), 0, "no request was answered");
            task.abort();
        }

        /// Shadow mode: the re-check sweeps once for a qualifying member, so
        /// the would-sponsor record is audited, and not again for that key.
        #[tokio::test]
        async fn the_recheck_audits_a_shadow_candidate_once() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            shadow(&mut live);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            load_roster(&live).await;
            let task = spawn_rechecking_trigger_loop(&live, &sponsor, 10, 20);
            until_sweeps(&sponsor, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            assert_eq!(sponsor.sweeps_completed(), 1, "audited once");
            assert!(sponsor.shadow_audited("KEYNEWCOMER"));
            assert!(
                sponsor_calls(&live).is_empty(),
                "shadow mode sponsors no one"
            );
            task.abort();
        }

        /// The re-check reads the room only when someone qualifies on the
        /// bot's own records: a provisional member with one clean message
        /// costs no sweep and no riverctl call however often it runs.
        #[tokio::test]
        async fn the_recheck_reads_nothing_while_no_one_qualifies() {
            let mut live = Live::scripted(&[("NEWCOMER", true)], &["allow:none"]).await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            let _ = live.sponsor_trigger.take();
            load_roster(&live).await;
            let before = riverctl_calls(&live);
            let task = spawn_rechecking_trigger_loop(&live, &sponsor, 10, 20);
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            assert_eq!(sponsor.sweeps_completed(), 0);
            assert_eq!(riverctl_calls(&live), before, "no riverctl call");
            task.abort();
        }

        /// A member a sweep refused after reading the room (at the member cap)
        /// is not swept again by every re-check: once per hold, or after a
        /// sweep the loop did not start.
        #[tokio::test]
        async fn the_recheck_does_not_repeat_a_refused_sweep() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            live.tweak(|c| c.sponsor.member_cap_percent = 10);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            let _ = live.sponsor_trigger.take();
            load_roster(&live).await;
            let task = spawn_rechecking_trigger_loop(&live, &sponsor, 10, 20);
            until_sweeps(&sponsor, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            assert_eq!(sponsor.sweeps_completed(), 1, "refused once, held");
            assert!(sponsor_calls(&live).is_empty(), "the room is at the cap");
            // A sweep the roster task runs (a member left) clears the hold.
            sponsor
                .sweep(
                    &live.config,
                    &live.state,
                    &live.members,
                    &RoomRoster::default(),
                )
                .await;
            until_sweeps(&sponsor, 3).await;
            task.abort();
        }

        async fn until_sweeps(sponsor: &crate::sponsor::Sponsor, n: u64) {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while sponsor.sweeps_completed() < n {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{n} sweeps did not finish"));
        }

        async fn until_handled(trigger: &crate::sponsor::SweepTrigger, n: u64) {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while trigger.handled() < n {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{n} requests were not answered"));
        }

        fn riverctl_calls(live: &Live) -> Vec<String> {
            std::fs::read_to_string(live.control.join("calls.log"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn sponsor_calls(live: &Live) -> Vec<String> {
            riverctl_calls(live)
                .into_iter()
                .filter(|l| l.contains("member sponsor"))
                .collect()
        }

        fn model_requests(live: &Live) -> usize {
            live.model_requests
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn shadow(live: &mut Live) {
            live.tweak(|c| c.sponsor.mode = crate::config::SponsorMode::Shadow);
        }

        /// The newcomer is sponsored as soon as the judgment that completes
        /// their evidence lands, with no roster refresh at all. The first clean
        /// message does not qualify them, so it asks for nothing: no sweep and
        /// no riverctl call. The second runs a sweep that sponsors. The model
        /// is asked once per message and never by the sweep.
        #[tokio::test]
        async fn a_newcomers_second_clean_judgment_sponsors_them_at_once() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            let before = riverctl_calls(&live);
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert_eq!(live.sponsor_trigger.handled(), 0, "nothing was asked");
            assert_eq!(
                sponsor.sweeps_completed(),
                0,
                "one clean message is not enough"
            );
            assert_eq!(riverctl_calls(&live), before, "and no riverctl call");
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            until_sweeps(&sponsor, 1).await;
            let calls = sponsor_calls(&live);
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert!(calls[0].contains("KEYNEWCOMER"), "{}", calls[0]);
            assert_eq!(
                model_requests(&live),
                2,
                "one model call per message, none by the sweep"
            );
            task.abort();
        }

        /// A burst of judgments is answered by one check and one sweep, and
        /// sponsors the newcomer once; a periodic sweep after it sponsors no one
        /// again. (Two sweeps at once are serialized: see the sponsor.rs test
        /// `sweeps_are_serialized_and_two_at_once_sponsor_once`.)
        #[tokio::test]
        async fn a_burst_of_clean_judgments_sponsors_once() {
            let mut live = Live::scripted(
                &[("NEWCOMER", true)],
                &["allow:none", "allow:none", "allow:none"],
            )
            .await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            for (n, at) in [(1, -2800), (2, -2700), (3, -2600)] {
                live.send("NEWCOMER", n, ORDINARY, at, at).await;
            }
            for _ in 0..50 {
                live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            }
            let task = spawn_trigger_loop(&live, &sponsor, 50);
            until_handled(&live.sponsor_trigger, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert_eq!(live.sponsor_trigger.handled(), 1, "52 requests, one check");
            assert_eq!(sponsor.sweeps_completed(), 1, "and one sweep");
            assert_eq!(sponsor_calls(&live).len(), 1);
            assert_eq!(
                model_requests(&live),
                3,
                "the sweep asked the model nothing"
            );
            // The periodic sweep, afterwards.
            sponsor
                .sweep(
                    &live.config,
                    &live.state,
                    &live.members,
                    &RoomRoster::default(),
                )
                .await;
            let calls = sponsor_calls(&live);
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert_eq!(model_requests(&live), 3);
            task.abort();
        }

        /// A clean message from an author with a flagged message, or below the
        /// clean-message threshold, asks for nothing: no sweep, no riverctl
        /// call. Checked with the roster never read (as after a failed startup
        /// read), so the local check alone gates it.
        #[tokio::test]
        async fn a_flagged_or_under_threshold_author_costs_no_sweep_and_no_riverctl_call() {
            let mut live = Live::scripted(
                &[("NEWCOMER", true), ("FLAGGEDA", true)],
                &[
                    "allow:none",
                    "warn:abuse",
                    "warn:abuse",
                    "allow:none",
                    "allow:none",
                ],
            )
            .await;
            sponsorable_newcomer(&mut live);
            assert!(
                live.roster.read().await.label_of_key.is_empty(),
                "no roster read"
            );
            let sponsor = test_sponsor(&live);
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            // Under the threshold: one clean message of two.
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            // Flagged, then clean twice: enough clean messages, but a flag.
            live.send("FLAGGEDA", 1, ORDINARY, -2800, -2800).await;
            live.send("FLAGGEDA", 2, ORDINARY, -2700, -2700).await;
            live.send("FLAGGEDA", 3, ORDINARY, -2600, -2600).await;
            assert!(live.rows("FLAGGEDA").iter().any(|r| !r.clean && !r.pending));
            assert_eq!(live.rows("FLAGGEDA").iter().filter(|r| r.clean).count(), 2);
            let before = riverctl_calls(&live);
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert_eq!(live.sponsor_trigger.handled(), 0, "nothing was asked");
            assert_eq!(sponsor.sweeps_completed(), 0);
            assert_eq!(riverctl_calls(&live), before, "no riverctl call");
            task.abort();
        }

        /// Only a clean judgment that leaves the author qualified on the bot's
        /// own records asks for a sweep: never a flagged one, never with
        /// sponsorship off, never for a member the roster lists as full.
        #[tokio::test]
        async fn only_a_clean_judgment_of_a_possible_candidate_asks_for_a_sweep() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["warn:abuse", "warn:abuse"]).await;
            sponsorable_newcomer(&mut live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            assert!(
                live.rows("NEWCOMER").iter().any(|r| !r.clean && !r.pending),
                "the message was judged and flagged"
            );
            assert!(live.sponsor_trigger.take().is_empty(), "a flag never asks");

            // Positive control: the same path, qualified, does ask.
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            assert!(
                live.sponsor_trigger.take().is_empty(),
                "one of two: not yet"
            );
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            assert_eq!(
                live.sponsor_trigger.take(),
                vec![("NEWCOMER".to_owned(), "KEYNEWCOMER".to_owned())],
                "a qualifying clean judgment asks, naming the author's key"
            );

            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            live.tweak(|c| c.sponsor.enabled = false);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            assert!(live.sponsor_trigger.take().is_empty(), "sponsorship off");

            let mut live =
                Live::scripted(&[("FULLMEMB", false)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            live.roster
                .write()
                .await
                .label_of_key
                .insert("KEYFULLMEMB".into(), "FULLMEMB".into());
            live.send("FULLMEMB", 1, ORDINARY, -2800, -2800).await;
            live.send("FULLMEMB", 2, ORDINARY, -2700, -2700).await;
            assert_eq!(live.rows("FULLMEMB").iter().filter(|r| r.clean).count(), 2);
            assert!(
                live.sponsor_trigger.take().is_empty(),
                "a listed full member"
            );
        }

        /// Two provisional newcomers and the sponsor identity, as riverctl
        /// lists them; same thresholds as `sponsorable_newcomer`.
        fn sponsorable_pair(live: &mut Live) {
            sponsorable_newcomer(live);
            let rows = serde_json::json!([
                {"member_id":"NEWCOMER","nickname":"n","provisional":true,"verifying_key":"KEYNEWCOMER"},
                {"member_id":"SECONDNC","nickname":"m","provisional":true,"verifying_key":"KEYSECONDNC"},
                {"member_id":"SPONSOR1","nickname":"s","deputized_by":[],"verifying_key":"KEYSPONSOR1",
                 "invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"}
            ]);
            std::fs::write(
                live.control.join("members.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
        }

        /// Wait until `ready` holds, polling; fails after 20 s.
        async fn until(what: &str, ready: impl Fn() -> bool) {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while !ready() {
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
        }

        /// A request made while a sweep is in progress gets exactly one more
        /// sweep. The room is at the member cap, so neither sweep sponsors and
        /// each newcomer stays a candidate.
        #[tokio::test]
        async fn requests_during_a_sweep_get_exactly_one_more() {
            let mut live = Live::scripted(
                &[("NEWCOMER", true), ("SECONDNC", true)],
                &["allow:none", "allow:none", "allow:none", "allow:none"],
            )
            .await;
            sponsorable_pair(&mut live);
            live.tweak(|c| c.sponsor.member_cap_percent = 10);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            live.send("SECONDNC", 1, ORDINARY, -2800, -2800).await;
            assert_eq!(
                live.sponsor_trigger.take(),
                vec![("NEWCOMER".to_owned(), "KEYNEWCOMER".to_owned())],
                "only the newcomer with two clean messages qualifies yet"
            );
            let held = sponsor.hold_sweep_lock().await;
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            // Past the settle: the triggered sweep is waiting on the lock.
            until("the sweep to wait on the lock", || {
                sponsor.sweeps_started() == 1
            })
            .await;
            assert_eq!(sponsor.sweeps_completed(), 0);
            live.send("SECONDNC", 2, ORDINARY, -2700, -2700).await;
            live.sponsor_trigger.fire("SECONDNC", "KEYSECONDNC");
            drop(held);
            until_handled(&live.sponsor_trigger, 2).await;
            task.abort();
            let _ = task.await;
            assert_eq!(
                sponsor.sweeps_completed(),
                2,
                "one sweep, then exactly one more"
            );
            assert!(
                live.sponsor_trigger.take().is_empty(),
                "no request left for a third"
            );
            assert!(sponsor_calls(&live).is_empty(), "the room is at the cap");
        }

        /// A request made during the settle delay is folded into the check
        /// about to run: `SweepTrigger::take` consumes its stored permit, so two
        /// requests close together make one check and one sweep, and leave
        /// nothing to wake the loop again.
        #[tokio::test]
        async fn a_request_during_the_settle_is_folded_in() {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            // Start from no request outstanding.
            assert!(!live.sponsor_trigger.take().is_empty());
            let task = spawn_trigger_loop(&live, &sponsor, 1000);
            live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            until("the loop to wake", || live.sponsor_trigger.woken() == 1).await;
            // Inside the settle delay.
            live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            until_handled(&live.sponsor_trigger, 1).await;
            task.abort();
            let _ = task.await;
            assert_eq!(sponsor.sweeps_completed(), 1);
            assert_eq!(live.sponsor_trigger.woken(), 1);
            assert!(
                tokio::time::timeout(std::time::Duration::ZERO, live.sponsor_trigger.wait())
                    .await
                    .is_err(),
                "the second request's permit was consumed with the first"
            );
        }

        /// A refusal the sweep makes after reading the room writes nothing the
        /// local check reads, so without a guard a qualified newcomer who keeps
        /// posting would get sweep after sweep. In shadow mode no request is
        /// made at all; with the room at the member cap one triggered sweep
        /// runs, and the newcomer's later messages wait for the periodic sweep.
        #[tokio::test]
        async fn a_refused_qualified_newcomer_gets_at_most_one_triggered_sweep() {
            // Shadow mode: the sweep would only audit, so nothing is asked.
            let mut live = Live::scripted(
                &[("NEWCOMER", true)],
                &["allow:none", "allow:none", "allow:none", "allow:none"],
            )
            .await;
            sponsorable_newcomer(&mut live);
            shadow(&mut live);
            for (n, at) in [(1, -2800), (2, -2700), (3, -2600), (4, -2500)] {
                live.send("NEWCOMER", n, ORDINARY, at, at).await;
            }
            assert!(
                live.sponsor_trigger.take().is_empty(),
                "shadow mode asks nothing"
            );

            // At the member cap: one sweep, then nothing until a periodic one.
            let mut live = Live::scripted(
                &[("NEWCOMER", true)],
                &[
                    "allow:none",
                    "allow:none",
                    "allow:none",
                    "allow:none",
                    "allow:none",
                ],
            )
            .await;
            sponsorable_newcomer(&mut live);
            live.tweak(|c| c.sponsor.member_cap_percent = 10);
            let sponsor = test_sponsor(&live);
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            until_handled(&live.sponsor_trigger, 1).await;
            assert_eq!(
                sponsor.sweeps_completed(),
                1,
                "the first qualifying message"
            );
            for (n, at) in [(3, -2600), (4, -2500)] {
                live.send("NEWCOMER", n, ORDINARY, at, at).await;
                until_handled(&live.sponsor_trigger, n as u64 - 1).await;
            }
            assert_eq!(sponsor.sweeps_completed(), 1, "later messages: no sweep");
            // A periodic sweep (refused too, at the cap) clears the set: the
            // next message is answered with a triggered sweep again.
            sponsor
                .sweep(
                    &live.config,
                    &live.state,
                    &live.members,
                    &RoomRoster::default(),
                )
                .await;
            assert_eq!(sponsor.sweeps_completed(), 2);
            live.send("NEWCOMER", 5, ORDINARY, -2400, -2400).await;
            until_handled(&live.sponsor_trigger, 4).await;
            assert_eq!(
                sponsor.sweeps_completed(),
                3,
                "answered again after the refresh"
            );
            assert!(sponsor_calls(&live).is_empty(), "the room is at the cap");
            task.abort();
        }

        /// A named member with a message seen but not yet judged is refused by
        /// the local check, so it neither asks for a sweep nor loops: an
        /// explicit request is answered once, with no sweep, and nothing
        /// re-arms the trigger afterwards.
        #[tokio::test]
        async fn a_pending_message_does_not_loop_the_trigger() {
            let mut live = Live::scripted(
                &[("NEWCOMER", true)],
                &["allow:none", "allow:none", "allow:none"],
            )
            .await;
            sponsorable_newcomer(&mut live);
            let sponsor = test_sponsor(&live);
            // Seen, never judged: pending.
            let unjudged = VerifiedMessage {
                message_id: "NEWCOMER-pending".into(),
                room_owner: OWNER.into(),
                author_id: "NEWCOMER".into(),
                nickname: "newcomer".into(),
                content: ORDINARY.into(),
                author_claimed_at: live.base - Duration::seconds(2900),
                first_observed_at: live.base - Duration::seconds(2900),
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: Some("KEYNEWCOMER".into()),
            };
            note_for_sponsorship(&live.config, &live.state, &unjudged);
            assert!(live.rows("NEWCOMER").iter().any(|r| r.pending));
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            for (n, at) in [(1, -2800), (2, -2700), (3, -2600)] {
                live.send("NEWCOMER", n, ORDINARY, at, at).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert_eq!(
                live.sponsor_trigger.handled(),
                0,
                "three clean messages, no request"
            );
            live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            until_handled(&live.sponsor_trigger, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            assert_eq!(live.sponsor_trigger.handled(), 1, "answered once, no loop");
            assert_eq!(sponsor.sweeps_completed(), 0);
            assert!(sponsor_calls(&live).is_empty());
            task.abort();
        }

        /// What the triggered path does for a newcomer who has the clean
        /// messages but is barred: `(requests answered, sweeps, sponsor calls)`.
        async fn triggered_outcome(setup: impl FnOnce(&mut Live)) -> (u64, u64, usize) {
            let mut live =
                Live::scripted(&[("NEWCOMER", true)], &["allow:none", "allow:none"]).await;
            sponsorable_newcomer(&mut live);
            setup(&mut live);
            let sponsor = test_sponsor(&live);
            live.send("NEWCOMER", 1, ORDINARY, -2800, -2800).await;
            live.send("NEWCOMER", 2, ORDINARY, -2700, -2700).await;
            // Asked for whatever the local check said, so the triggered path
            // runs in every case.
            live.sponsor_trigger.fire("NEWCOMER", "KEYNEWCOMER");
            let task = spawn_trigger_loop(&live, &sponsor, 10);
            until_handled(&live.sponsor_trigger, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            task.abort();
            (
                live.sponsor_trigger.handled(),
                sponsor.sweeps_completed(),
                sponsor_calls(&live).len(),
            )
        }

        /// Banned, in the abuse record, or capped: the triggered path refuses
        /// exactly as the periodic sweep does.
        #[tokio::test]
        async fn a_barred_newcomer_is_refused_on_the_triggered_path() {
            // Control: the same newcomer, not barred, is sponsored.
            assert_eq!(triggered_outcome(|_| {}).await, (1, 1, 1));
            // On the room's ban list: the sweep reads it and refuses.
            let (_, sweeps, calls) = triggered_outcome(|live| {
                let bans = serde_json::json!([{"banned_user_id": "NEWCOMER",
                    "provisional": true, "enforcement": "enforcing"}]);
                std::fs::write(
                    live.control.join("bans.json"),
                    serde_json::to_vec(&bans).unwrap(),
                )
                .unwrap();
            })
            .await;
            assert_eq!((sweeps, calls), (1, 0), "banned on the list");
            // In the bot's durable banned-key record (a ban that fell off the
            // list, which the refresh's re-ban pass would act on): refused
            // without a sweep.
            let (_, sweeps, calls) = triggered_outcome(|live| {
                live.state
                    .record_banned_key(&crate::state::BannedKeyRecord {
                        room_owner: OWNER.into(),
                        member_id: "NEWCOMER".into(),
                        verifying_key: Some("KEYNEWCOMER".into()),
                        decision_id: "d-ban".into(),
                        banned_at: Utc::now() - Duration::days(3),
                        provisional: true,
                        invited_by: None,
                        invited_by_key: None,
                        cascade: false,
                    })
                    .unwrap();
            })
            .await;
            assert_eq!((sweeps, calls), (0, 0), "recorded banned key");
            // Room at the member cap: the sweep reads the room and refuses.
            let (_, sweeps, calls) =
                triggered_outcome(|live| live.tweak(|c| c.sponsor.member_cap_percent = 10)).await;
            assert_eq!((sweeps, calls), (1, 0), "member cap");
            // Hourly cap spent: refused locally.
            let (_, sweeps, calls) = triggered_outcome(|live| {
                live.tweak(|c| c.sponsor.max_per_hour = 1);
                live.state
                    .claim_sponsorship(
                        &crate::state::SponsoredRecord {
                            room_owner: OWNER.into(),
                            member_id: "OTHERAAA".into(),
                            verifying_key: Some("KEYOTHERAAA".into()),
                            sponsor_member_id: "SPONSOR1".into(),
                            sponsor_verifying_key: Some("KEYSPONSOR1".into()),
                            sponsored_at: Utc::now(),
                            decision_id: "sponsor-other".into(),
                        },
                        Utc::now(),
                        1,
                    )
                    .unwrap();
            })
            .await;
            assert_eq!((sweeps, calls), (0, 0), "hourly cap");
        }

        /// The request made from message processing never waits: `fire` is a
        /// plain fn that only calls `notify_one`, and `process_message` does not
        /// await it. A bounded-channel `send().await` there could stall every
        /// message behind a slow sweep.
        #[test]
        fn the_sweep_request_never_awaits() {
            let sponsor_src = include_str!("sponsor.rs");
            let start = sponsor_src
                .find("pub fn fire(&self, member_id: &str, key: &str) {")
                .expect("fire is a plain fn");
            let body = &sponsor_src[start..start + sponsor_src[start..].find("\n    }").unwrap()];
            assert!(body.contains(".notify_one()"), "{body}");
            assert!(
                !body.contains(".await") && !body.contains("send("),
                "{body}"
            );
            assert!(!sponsor_src.contains("async fn fire("));

            let squashed = squashed_production_source();
            let start = squashed.find("asyncfnprocess_message(").unwrap();
            let body = &squashed
                [start..start + squashed[start..].find("fnnote_for_sponsorship(").unwrap()];
            assert!(
                body.contains("sponsor_trigger.fire(&candidate[0].0,&candidate[0].1);"),
                "the trigger is fired"
            );
            assert!(!body.contains("sponsor_trigger.fire(&candidate[0].0,&candidate[0].1).await"));
        }

        /// The triggered check makes no model call: it reads only judgments
        /// already recorded. The trigger loop holds no model client, and nothing
        /// it reaches (sponsor.rs, and the riverctl and state modules the sweep
        /// calls) names a model client, so no path to one exists.
        #[test]
        fn the_triggered_sponsor_check_never_reaches_a_model() {
            let loop_code = code_between(
                &squashed_code_only(),
                "asyncfnsponsor_trigger_loop(",
                "fnsponsorable_key(",
            );
            assert!(loop_code.contains("crate::sponsor::worth_a_sweep("));
            for forbidden in ["model", "Model", "classif", "verifier"] {
                assert!(
                    !loop_code.contains(forbidden),
                    "the trigger loop mentions {forbidden}"
                );
            }
            let code_only = |source: &str| -> String {
                source
                    .split_once("mod tests")
                    .map(|(before, _)| before)
                    .expect("test module marker missing")
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .map(|line| line.split(" //").next().unwrap_or(line))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            for (name, source) in [
                ("sponsor.rs", include_str!("sponsor.rs")),
                ("river_action.rs", include_str!("river_action.rs")),
                ("state.rs", include_str!("state.rs")),
                ("membership.rs", include_str!("membership.rs")),
            ] {
                let code = code_only(source);
                for forbidden in [
                    "openai_model",
                    "local_model",
                    "crate::model",
                    "crate::classifier",
                    "ModelClient",
                    "reqwest",
                ] {
                    assert!(!code.contains(forbidden), "{name} names {forbidden}");
                }
            }
        }

        /// Messages that are never judged are not noted pending, and nothing is
        /// noted while sponsorship is disabled.
        #[test]
        fn only_judgeable_messages_are_noted_and_only_when_enabled() {
            let rig = rig(Vec::new());
            let note = |message: &VerifiedMessage, config: &Config| {
                note_for_sponsorship(config, &rig.state, message);
                rig.state
                    .judgments_of(OWNER, &message.author_id)
                    .unwrap()
                    .len()
            };
            let msg = |id: &str, content: &str| {
                let mut m = verified(id, content);
                m.author_id = "NOTED001".into();
                m
            };
            assert_eq!(
                note(&msg("j", "joined the room"), &rig.config),
                0,
                "join notice"
            );
            let mut report = msg("r", "spam");
            report.reply_to_message_id = Some("x".into());
            report.reply_to_author_id = Some("Y".into());
            assert_eq!(note(&report, &rig.config), 0, "spam report");
            assert_eq!(note(&msg("o", "an ordinary message"), &rig.config), 1);
            let mut off = rig.config.clone();
            off.sponsor.enabled = false;
            let mut other = msg("p", "another ordinary message");
            other.author_id = "NOTED002".into();
            assert_eq!(note(&other, &off), 0, "sponsorship disabled");
        }

        /// A deadline ban acts on the key that signed the flagged message. With
        /// no key and a label shared by two keys it refuses and alarms.
        #[tokio::test]
        async fn the_flagged_link_deadline_bans_by_the_messages_author_key() {
            let rig = rig(quillboard());
            let json = serde_json::json!([
                {"member_id":MEMBER,"nickname":"real","deputized_by":[],"verifying_key":"KEYREAL"},
                {"member_id":MEMBER,"nickname":"other","deputized_by":[],"verifying_key":"KEYOTHER"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            let mut signed = verified("m", &content);
            signed.author_verifying_key = Some("KEYREAL".into());
            signed.mentions = Some(Vec::new());
            rig.state.record_message(signed, 100, 4096).unwrap();
            let due = due_flagged("m", true, Some("n1"));
            rig.seed(&due);
            handle_due(&rig.config, &rig.state, &rig.roster, due).await;
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 1, "{:?}", rig.calls());
            assert!(bans[0].contains(" KEYREAL "), "{bans:?}");
            assert!(rig.state.banned_key(OWNER, "KEYREAL").unwrap().is_some());
        }

        #[tokio::test]
        async fn a_deadline_ban_with_no_key_and_a_shared_label_is_refused() {
            let rig = rig(quillboard());
            let json = serde_json::json!([
                {"member_id":MEMBER,"nickname":"a","deputized_by":[],"verifying_key":"KEYREAL"},
                {"member_id":MEMBER,"nickname":"b","deputized_by":[],"verifying_key":"KEYOTHER"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let refused = ban_unclaimed(&rig.config, &rig.state, OWNER, MEMBER, None).await;
            assert!(refused.is_err());
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 1);
            // The same ban with the signing key named goes through, by that key.
            ban_unclaimed(&rig.config, &rig.state, OWNER, MEMBER, Some("KEYOTHER"))
                .await
                .unwrap();
            assert!(rig.calls_matching("member ban")[0].contains(" KEYOTHER "));
        }

        /// The deadline paths read the author key from the stored message, only
        /// for the author's own message.
        #[test]
        fn the_message_author_key_is_read_only_for_the_authors_own_message() {
            let rig = rig(Vec::new());
            let mut m = verified("km", "text");
            m.author_verifying_key = Some("KEYM".into());
            m.mentions = Some(Vec::new());
            rig.state.record_message(m, 100, 4096).unwrap();
            assert_eq!(
                rig.state
                    .message_author_key(OWNER, "km", MEMBER)
                    .unwrap()
                    .as_deref(),
                Some("KEYM")
            );
            assert_eq!(
                rig.state
                    .message_author_key(OWNER, "km", "SOMEONE")
                    .unwrap(),
                None
            );
            assert_eq!(
                rig.state.message_author_key(OWNER, "nope", MEMBER).unwrap(),
                None
            );
        }

        /// Both deadline paths hand the stored key on.
        #[test]
        fn the_deadline_paths_ban_by_the_stored_author_key() {
            let code = squashed_code_only();
            let due = code_between(
                &code,
                "asyncfnhandle_due(",
                "fncheck_configured_identities(",
            );
            assert!(
                due.contains("state.message_author_key("),
                "handle_due reads the key"
            );
            assert!(due.contains("author_key.as_deref(),"));
            let imp = code_between(
                &code,
                "asyncfnenforce_impersonation_deadline(",
                "asyncfnretry_or_give_up(",
            );
            assert!(imp.contains("state.message_author_key("));
            assert!(imp.contains("verifying_key:author_key,"));
            assert!(imp.contains("refuse_ambiguous_target("));
        }

        /// A member removed only by someone else's cascade is never sponsored,
        /// is not banned on sight if they come back as a provisional member, and
        /// is not counted against anyone by the inviter alert.
        #[tokio::test]
        async fn a_cascade_removed_member_is_not_rebanned_and_not_blamed() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                    ("CHILDBBB", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let mut decision = severe_decision(&rig, "FULLAAAA");
            decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            for (key, label) in [("KEYCHILDAAA", "CHILDAAA"), ("KEYCHILDBBB", "CHILDBBB")] {
                let record = rig.state.banned_key(OWNER, key).unwrap().unwrap();
                assert!(record.cascade);
                assert_eq!(record.member_id, label, "never an empty label");
                assert_eq!(
                    record.invited_by.as_deref(),
                    Some("FULLAAAA"),
                    "its real inviter"
                );
                assert_eq!(record.invited_by_key.as_deref(), Some("KEYFULLAAAA"));
            }
            // The inviter alert ignores cascade records (two children, threshold 2).
            let sponsor = crate::sponsor::Sponsor::new(None, None);
            sponsor
                .alert_inviters(&rig.config, &rig.state, &RoomRoster::default())
                .unwrap();
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::InviterBansThreshold),
                0
            );
            // Back as a provisional member: not banned on sight.
            set_members_invited(&rig, &[("CHILDAAA", true, None), ("OTHERPRV", true, None)]);
            sweep_once(&rig).await;
            assert!(rig
                .calls_matching("member ban")
                .iter()
                .all(|c| !c.contains("CHILDAAA") || c.contains("KEYFULLAAAA")));
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "only the original ban"
            );
        }

        /// The retry bans, and decides its cascade for, the member ITS claim
        /// names, and records what that cascade took.
        #[tokio::test]
        async fn the_retry_decides_on_a_fresh_roster_and_records_the_cascade() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            rig.flag("ban_not_retained_once");
            let mut decision = severe_decision(&rig, "FULLAAAA");
            decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 2, "sent, not retained, retried: {bans:?}");
            for ban in &bans {
                assert!(ban.contains(" KEYFULLAAAA "), "{ban}");
                assert!(!ban.contains("--require-no-descendants"), "{ban}");
            }
            assert!(
                rig.state
                    .banned_key(OWNER, "KEYCHILDAAA")
                    .unwrap()
                    .unwrap()
                    .cascade
            );
        }

        /// The retry bans the member ITS claim names: a first attempt made by
        /// label (no key yet) retries by the key its claim resolved.
        #[tokio::test]
        async fn the_retry_bans_by_its_own_claims_key() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("FULLAAAA", false)]);
            rig.flag("ban_not_retained_once");
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "FULLAAAA".into(),
                verifying_key: None,
                decision_id: "d-keyless".into(),
                created_at: Utc::now(),
            };
            let target = crate::river_action::BanTarget {
                class: crate::river_action::BanTargetClass::Full,
                verifying_key: None,
                invited_by: None,
                invited_by_key: None,
                ambiguous: false,
            };
            send_ban(&rig.config, &rig.state, &pending, &target)
                .await
                .unwrap();
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 2, "{bans:?}");
            assert!(
                bans[0].contains(" FULLAAAA "),
                "first by label: {}",
                bans[0]
            );
            assert!(
                bans[1].contains(" KEYFULLAAAA "),
                "retry by key: {}",
                bans[1]
            );
        }

        /// The retry's own cascade decision refuses (a deputy appeared below the
        /// target in between): nothing is sent, the claim is released, and the
        /// member stays bannable.
        #[tokio::test]
        async fn a_refused_retry_releases_its_claim() {
            let rig = rig(Vec::new());
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "FULLAAAA".into(),
                verifying_key: Some("KEYFULLAAAA".into()),
                decision_id: "d-retry".into(),
                created_at: Utc::now(),
            };
            assert_eq!(
                rig.state
                    .claim_ban(&pending, Utc::now(), Duration::zero(), 10, 10)
                    .unwrap(),
                BanClaim::Claimed
            );
            let json = serde_json::json!([
                {"member_id":"FULLAAAA","nickname":"a","deputized_by":[],"verifying_key":"KEYFULLAAAA","invited_by":"SPONSOR1","invited_by_verifying_key":"KEYSPONSOR1"},
                {"member_id":"CHILDAAA","nickname":"c","deputized_by":["OWNER001"],"verifying_key":"KEYCHILDAAA","invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULLAAAA"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let refusal = cascade_for_ban(
                &rig.config,
                &rig.state,
                &pending,
                crate::river_action::BanTargetClass::Full,
            )
            .await
            .unwrap_err();
            release_if_not_applied(&rig.state, &pending, &refusal);
            assert!(!rig.state.has_pending_ban(OWNER, "FULLAAAA", None).unwrap());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::CascadeBanRefused), 1);
            assert!(rig.calls_matching("member ban").is_empty());
            // And the wiring: send_ban releases the retry's claim on refusal.
            let code = squashed_code_only();
            let send = code_between(&code, "asyncfnsend_ban(", "fnreban_retry_delay(");
            assert!(send.contains("release_if_not_applied(state,&retry_pending,&refusal);"));
        }

        /// A ban by key is classified by that key's own row: a key that is a
        /// provisional row is not given the full-member class because a full
        /// member shares its label (and vice versa), and its inviter comes from
        /// the key.
        #[tokio::test]
        async fn class_and_inviter_follow_the_key_not_the_label() {
            let rig = rig(Vec::new());
            let json = serde_json::json!([
                {"member_id":"SHARED01","nickname":"full","deputized_by":[],"verifying_key":"KEYFULL","invited_by":"INVITER1","invited_by_verifying_key":"KEYINVITER"},
                {"member_id":"INVITER1","nickname":"i","deputized_by":[],"verifying_key":"KEYINVITER"},
                {"member_id":"SHARED01","nickname":"prov","provisional":true,"verifying_key":"KEYPROV"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            use crate::river_action::{resolve_ban_target_by as by, BanTargetClass};
            let prov = by(&rig.config.river, OWNER, "SHARED01", Some("KEYPROV")).await;
            assert_eq!(prov.class, BanTargetClass::Provisional);
            assert_eq!(prov.invited_by, None);
            let full = by(&rig.config.river, OWNER, "SHARED01", Some("KEYFULL")).await;
            assert_eq!(full.class, BanTargetClass::Full);
            assert_eq!(full.invited_by.as_deref(), Some("INVITER1"));
            assert_eq!(full.invited_by_key.as_deref(), Some("KEYINVITER"));
            assert!(!full.ambiguous);
            let none = by(&rig.config.river, OWNER, "SHARED01", None).await;
            assert!(none.verifying_key.is_none());
        }

        /// A claim classifies the target by its KEY: a provisional key sharing a
        /// label with a full member gets the provisional budget, as it would
        /// under no collision.
        #[tokio::test]
        async fn a_claim_classifies_by_the_key_not_the_label() {
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            let json = serde_json::json!([
                {"member_id":"SHARED01","nickname":"full","deputized_by":[],"verifying_key":"KEYFULL"},
                {"member_id":"SHARED01","nickname":"prov","provisional":true,"verifying_key":"KEYPROV"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let other = PendingBan {
                room_owner: OWNER.into(),
                member_id: "OTHER001".into(),
                verifying_key: None,
                decision_id: "o".into(),
                created_at: Utc::now(),
            };
            rig.state
                .claim_ban(&other, Utc::now(), Duration::seconds(60), 1, 1)
                .unwrap();
            let pending = |key: &str| PendingBan {
                room_owner: OWNER.into(),
                member_id: "SHARED01".into(),
                verifying_key: Some(key.into()),
                decision_id: format!("d-{key}"),
                created_at: Utc::now(),
            };
            let (claim, target, _) =
                claim_ban_for_member(&rig.config, &rig.state, &pending("KEYPROV"))
                    .await
                    .unwrap();
            assert_eq!(
                target.class,
                crate::river_action::BanTargetClass::Provisional
            );
            assert_eq!(
                claim,
                BanClaim::Claimed,
                "provisional budget, not the spent full one"
            );
        }

        const SHARED_LABEL_ROOM: &str = r#"[
            {"member_id":"MIDAAAAA","nickname":"x","deputized_by":[],"verifying_key":"KEYATTACK","invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"},
            {"member_id":"KIDAAAAA","nickname":"k","deputized_by":[],"verifying_key":"KEYKID","invited_by":"MIDAAAAA","invited_by_verifying_key":"KEYATTACK"},
            {"member_id":"MIDAAAAA","nickname":"m","deputized_by":[],"verifying_key":"KEYMIDAAAAA","invited_by":"SPONSOR1","invited_by_verifying_key":"KEYSPONSOR1"}
        ]"#;

        /// A ban whose target has no resolved key and the label of a sponsored
        /// member (another key shares it) gets no fast budget from that
        /// sponsorship.
        #[tokio::test]
        async fn a_shared_sponsored_label_gives_no_fast_budget() {
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            let audit = audit_log(&rig);
            std::fs::write(rig.control.join("members.json"), SHARED_LABEL_ROOM).unwrap();
            sponsor_member_in_state(&rig, "MIDAAAAA", 1);
            let other = PendingBan {
                room_owner: OWNER.into(),
                member_id: "OTHER001".into(),
                verifying_key: None,
                decision_id: "o".into(),
                created_at: Utc::now(),
            };
            rig.state
                .claim_ban(&other, Utc::now(), Duration::seconds(60), 1, 1)
                .unwrap();
            // The attacker's message carries ITS key, so the sponsorship that
            // shares only the label gives it nothing.
            let mut decision = severe_decision(&rig, "MIDAAAAA");
            decision.trigger.author_verifying_key = Some("KEYATTACK".into());
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanBudgetExhausted), 1);
        }

        /// The same ban, with budget to spare: no cascade (the descendants check
        /// stays) and the sponsor is not recorded as its inviter.
        #[tokio::test]
        async fn a_shared_sponsored_label_gives_no_cascade_and_no_false_inviter() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            std::fs::write(rig.control.join("members.json"), SHARED_LABEL_ROOM).unwrap();
            sponsor_member_in_state(&rig, "MIDAAAAA", 1);
            let mut decision = severe_decision(&rig, "MIDAAAAA");
            decision.trigger.author_verifying_key = Some("KEYATTACK".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let bans = rig.calls_matching("member ban");
            assert!(bans[0].contains("--require-no-descendants"), "{bans:?}");
            assert!(rig.state.banned_key(OWNER, "KEYKID").unwrap().is_none());
            let recorded = rig
                .state
                .banned_keys_of_room(OWNER)
                .unwrap()
                .into_iter()
                .find(|r| r.member_id == "MIDAAAAA")
                .unwrap();
            assert_ne!(recorded.invited_by.as_deref(), Some("SPONSOR1"));
            assert_eq!(recorded.invited_by_key.as_deref(), Some("KEYOWNER001"));
        }

        /// The alarm sink is configured before the sponsor is built, so the
        /// identity-failure alarm can reach the operator.
        #[test]
        fn alarms_are_configured_before_the_sponsor_is_built() {
            let code = squashed_code_only();
            let run = code_between(&code, "pubasyncfnrun_moderator(", "asyncfnreader_loop(");
            let init = run
                .find("sponsor::init(")
                .expect("the sponsor is built here");
            assert_eq!(run.matches("sponsor::init(").count(), 1);
            assert!(run.find("alarm::configure(").unwrap() < init);
            assert!(run.find("alarm::set_hook(").unwrap() < init);
        }

        /// A message too large to store is still noted pending (and so blocks).
        #[test]
        fn an_oversized_message_is_noted_pending_before_it_is_refused() {
            let rig = rig(Vec::new());
            let mut m = verified("huge", &"x".repeat(5000));
            m.author_id = "BIGPOST1".into();
            note_for_sponsorship(&rig.config, &rig.state, &m);
            assert!(rig.state.record_message(m, 100, 4096).is_err());
            let rows = rig.state.judgments_of(OWNER, "BIGPOST1").unwrap();
            assert!(rows[0].pending);
        }

        /// With NO key and a label shared by two keys, every ban path refuses (the
        /// claim itself): nothing is banned, one alarm, an audited failure.
        #[tokio::test]
        async fn a_ban_with_no_key_and_a_shared_label_is_refused_at_the_claim() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            std::fs::write(rig.control.join("members.json"), SHARED_LABEL_ROOM).unwrap();
            let decision = severe_decision(&rig, "MIDAAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 1);
            assert!(!rig.state.has_pending_ban(OWNER, "MIDAAAAA", None).unwrap());
            let record = AuditLog::read_all(&rig._dir.path().join("ban-audit.jsonl"))
                .unwrap()
                .pop()
                .unwrap();
            assert!(record.river_result.unwrap().contains("shared by two keys"));
        }

        /// A key that is GIVEN but not listed takes neither class nor inviter
        /// from the label (which may now belong to someone else).
        #[tokio::test]
        async fn an_unlisted_key_takes_nothing_from_the_label() {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("MIDAAAAA", false, Some("SPONSOR1")),
                    ("PROVAAAA", true, None),
                ],
            );
            use crate::river_action::{resolve_ban_target_by as by, BanTargetClass};
            let unlisted = by(&rig.config.river, OWNER, "PROVAAAA", Some("KEYGONE")).await;
            assert_eq!(
                unlisted.class,
                BanTargetClass::Full,
                "not the label's provisional class"
            );
            assert_eq!(unlisted.invited_by, None);
            assert_eq!(unlisted.verifying_key.as_deref(), Some("KEYGONE"));
            let unlisted = by(&rig.config.river, OWNER, "MIDAAAAA", Some("KEYGONE")).await;
            assert_eq!(unlisted.invited_by, None, "not the label's inviter");
            assert_eq!(unlisted.invited_by_key, None);
        }

        // ---- round 3 ----

        /// The impersonation deadline's fixture: HOLDER01 held "Wanda Quill"
        /// long before IMPERS01 took it, and IMPERS01's warned message (stored
        /// with the signing key when `key` is given) is `warned-msg`.
        fn impersonation_rig(
            rows: serde_json::Value,
            key: Option<&str>,
        ) -> (Rig, MemberRegistry, PendingImpersonation) {
            let rig = rig(Vec::new());
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
            let name = crate::impersonation::comparable("Wanda Quill");
            let obs = |id: &str, hours: i64| crate::state::NicknameObservation {
                member_id: id.to_owned(),
                comparable: name.clone(),
                joined_after: Utc::now() - Duration::minutes(hours),
                // The holder has held the name since long before; the newcomer only
                // since it was first seen.
                evidence_since: (id == "HOLDER01").then(|| Utc::now() - Duration::minutes(hours)),
                legacy_label: None,
            };
            rig.state
                .observe_nicknames(
                    OWNER,
                    &[obs("HOLDER01", 600), obs("IMPERS01", 30)],
                    Utc::now() - Duration::minutes(20),
                    true,
                )
                .unwrap();
            if let Some(key) = key {
                let mut m = verified("warned-msg", "hello");
                m.author_id = "IMPERS01".into();
                m.author_verifying_key = Some(key.into());
                m.mentions = Some(Vec::new());
                rig.state.record_message(m, 100, 4096).unwrap();
            }
            let members = MemberRegistry::open(&rig._dir.path().join("members.redb")).unwrap();
            members
                .bootstrap_room(OWNER, vec!["HOLDER01".to_owned()], Utc::now())
                .unwrap();
            let pending = PendingImpersonation {
                room_owner: OWNER.into(),
                member_id: "IMPERS01".into(),
                member_key: String::new(),
                impersonated_member_id: "HOLDER01".into(),
                warned_name: name,
                target_message_id: "warned-msg".into(),
                warning_message_id: Some("warning-1".into()),
                warned_at: Utc::now() - Duration::minutes(31),
                enforce_after: Utc::now() - Duration::seconds(1),
                first_deadline: Utc::now() - Duration::seconds(1),
                warning_sent: true,
                dormant: false,
            };
            rig.state.schedule_impersonation(&pending).unwrap();
            (rig, members, pending)
        }

        fn imp_rows(extra: Vec<serde_json::Value>) -> serde_json::Value {
            let mut rows = vec![
                serde_json::json!({"member_id":"HOLDER01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYHOLDER"}),
                serde_json::json!({"member_id":"IMPERS01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYIMPERS"}),
            ];
            rows.extend(extra);
            serde_json::Value::Array(rows)
        }

        /// A deadline filed under the signing key is enforced and cleared by it.
        #[tokio::test]
        async fn a_key_filed_impersonation_deadline_is_enforced_and_cleared_by_key() {
            let (rig, members, legacy) = impersonation_rig(imp_rows(vec![]), Some("KEYIMPERS"));
            rig.state
                .clear_impersonation(OWNER, "IMPERS01", legacy.warned_at)
                .unwrap();
            let keyed = PendingImpersonation {
                member_key: "KEYIMPERS".into(),
                ..legacy
            };
            assert!(rig.state.schedule_impersonation(&keyed).unwrap());
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, keyed).await;
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "{:?}",
                rig.calls()
            );
            assert!(rig
                .state
                .pending_impersonation(OWNER, "KEYIMPERS")
                .unwrap()
                .is_none());
        }

        /// A key-filed deadline that closes without a ban (the member left) is
        /// cleared under its key.
        #[tokio::test]
        async fn a_key_filed_deadline_that_closes_without_a_ban_is_cleared_by_key() {
            let rows = serde_json::json!([
                {"member_id":"HOLDER01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYHOLDER"},
            ]);
            let (rig, members, legacy) = impersonation_rig(rows, Some("KEYIMPERS"));
            rig.state
                .clear_impersonation(OWNER, "IMPERS01", legacy.warned_at)
                .unwrap();
            let keyed = PendingImpersonation {
                member_key: "KEYIMPERS".into(),
                ..legacy
            };
            assert!(rig.state.schedule_impersonation(&keyed).unwrap());
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, keyed).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig
                .state
                .pending_impersonation(OWNER, "KEYIMPERS")
                .unwrap()
                .is_none());
        }

        /// What `check_impersonation` finds for a keyed message: its own
        /// key-filed record, or a pre-upgrade label-filed one, never another
        /// key's.
        #[test]
        fn pending_lookups_find_own_key_or_legacy_label_records_only() {
            let rig = rig(Vec::new());
            let pending = |label: &str, key: &str| PendingImpersonation {
                room_owner: OWNER.into(),
                member_id: label.into(),
                member_key: key.into(),
                impersonated_member_id: "HOLDER01".into(),
                warned_name: "x".into(),
                target_message_id: "m".into(),
                warning_message_id: None,
                warned_at: Utc::now(),
                enforce_after: Utc::now() + Duration::minutes(5),
                first_deadline: Utc::now() + Duration::minutes(5),
                warning_sent: true,
                dormant: false,
            };
            let mut message = verified("m", "hi");
            message.author_id = "SHARED01".into();
            message.author_verifying_key = Some("KEYA".into());
            let mut other = message.clone();
            other.author_verifying_key = Some("KEYB".into());
            assert!(rig.state.pending_for(OWNER, &message).unwrap().is_none());
            rig.state
                .schedule_impersonation(&pending("SHARED01", "KEYA"))
                .unwrap();
            assert!(rig.state.pending_for(OWNER, &message).unwrap().is_some());
            assert!(
                rig.state.pending_for(OWNER, &other).unwrap().is_none(),
                "another key under the label is not the one warned"
            );
            // A record written before keys were tracked is filed under the label.
            let rig = self::rig(Vec::new());
            rig.state
                .schedule_impersonation(&pending("SHARED01", ""))
                .unwrap();
            assert!(
                rig.state
                    .pending_for(OWNER, &keyless_copy(&message))
                    .unwrap()
                    .is_some(),
                "a keyless message only reads it"
            );
            // The first keyed message takes it; the next key under the label does not.
            assert!(rig.state.pending_for(OWNER, &message).unwrap().is_some());
            assert!(rig.state.pending_for(OWNER, &other).unwrap().is_none());
            let stamped = rig
                .state
                .pending_impersonation(OWNER, "KEYA")
                .unwrap()
                .unwrap();
            assert_eq!(stamped.member_key, "KEYA");
            assert!(rig
                .state
                .pending_impersonation(OWNER, "SHARED01")
                .unwrap()
                .is_none());
        }

        fn keyless_copy(message: &VerifiedMessage) -> VerifiedMessage {
            VerifiedMessage {
                author_verifying_key: None,
                ..message.clone()
            }
        }

        /// The legacy warning kept for the repeat grace goes to the first
        /// keyed message under the label only.
        #[test]
        fn the_legacy_repeat_warning_goes_to_the_first_key_only() {
            let rig = rig(Vec::new());
            rig.state
                .record_impersonation_warning(
                    OWNER,
                    "SHARED01",
                    &crate::state::ImpersonationWarning {
                        warned_at: Utc::now(),
                        name: "x".into(),
                        impersonated_member_id: "HOLDER01".into(),
                        renamed_away: false,
                    },
                )
                .unwrap();
            let mut first = verified("m", "hi");
            first.author_id = "SHARED01".into();
            first.author_verifying_key = Some("KEYA".into());
            let mut second = first.clone();
            second.author_verifying_key = Some("KEYB".into());
            assert!(rig
                .state
                .last_warning_for(OWNER, &keyless_copy(&first))
                .unwrap()
                .is_some());
            assert!(rig.state.last_warning_for(OWNER, &first).unwrap().is_some());
            assert!(rig
                .state
                .last_warning_for(OWNER, &second)
                .unwrap()
                .is_none());
            assert!(rig.state.last_warning_for(OWNER, &first).unwrap().is_some());
        }

        /// The stored key names the member banned, by that key, with an abuse record.
        #[tokio::test]
        async fn the_impersonation_deadline_bans_by_the_stored_key() {
            let (rig, members, pending) = impersonation_rig(imp_rows(vec![]), Some("KEYIMPERS"));
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 1, "{:?}", rig.calls());
            assert!(bans[0].contains(" KEYIMPERS "), "{}", bans[0]);
            assert!(rig.state.banned_key(OWNER, "KEYIMPERS").unwrap().is_some());
            assert!(rig
                .state
                .pending_impersonation(OWNER, "IMPERS01")
                .unwrap()
                .is_none());
        }

        /// No stored message and the label shared by two keys: nothing is banned,
        /// one alarm, the warning comes down and the deadline goes quiet.
        #[tokio::test]
        async fn an_impersonation_deadline_with_a_shared_label_and_no_key_bans_no_one() {
            let rows = imp_rows(vec![
                serde_json::json!({"member_id":"IMPERS01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYOTHER"}),
            ]);
            let (rig, members, pending) = impersonation_rig(rows, None);
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
            assert!(
                rig.calls_matching("member ban").is_empty(),
                "{:?}",
                rig.calls()
            );
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 1);
            assert!(rig
                .calls_matching("message delete")
                .iter()
                .any(|c| c.ends_with("warning-1")));
            let quiet = rig
                .state
                .pending_impersonation(OWNER, "IMPERS01")
                .unwrap()
                .unwrap();
            assert!(quiet.dormant, "the deadline goes quiet");
        }

        /// Deputy standing comes from the author KEY's own row: a deputy that
        /// merely shares the label does not make the impersonator immune.
        #[tokio::test]
        async fn a_deputy_sharing_the_label_does_not_exempt_the_authors_key() {
            let rows = imp_rows(vec![
                serde_json::json!({"member_id":"IMPERS01","nickname":"Wanda Quill","deputized_by":["OWNER001"],"verifying_key":"KEYDEPUTY"}),
            ]);
            let (rig, members, pending) = impersonation_rig(rows, Some("KEYIMPERS"));
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 1, "{:?}", rig.calls());
            assert!(bans[0].contains(" KEYIMPERS "));
        }

        /// Immunity at the deadline follows the pairing: the pinned key, or a
        /// label with no pinned key, is immune; a known key that is not the
        /// pinned one is not.
        #[tokio::test]
        async fn deadline_immunity_follows_the_pinned_pairing() {
            // (legacy ids, pinned pairs, banned?)
            let cases: [PinCase<()>; 4] = [
                (&[], vec![pin("IMPERS01", "KEYIMPERS")], (), false),
                (&["IMPERS01"], vec![], (), false),
                (&[], vec![pin("IMPERS01", "KEYREAL")], (), true),
                (&[], vec![], (), true),
            ];
            for (ids, pinned, (), banned) in cases {
                let (mut rig, members, pending) =
                    impersonation_rig(imp_rows(vec![]), Some("KEYIMPERS"));
                rig.config.room.protected_member_ids = ids.iter().map(|i| i.to_string()).collect();
                rig.config.room.protected_pinned = pinned.clone();
                rig.config.room.normalize();
                enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
                assert_eq!(
                    rig.calls_matching("member ban").len(),
                    usize::from(banned),
                    "{ids:?} {pinned:?}"
                );
            }
        }

        /// ... and the key's own deputy row DOES exempt it.
        #[tokio::test]
        async fn the_authors_own_deputy_row_exempts_it() {
            let rows = serde_json::json!([
                {"member_id":"HOLDER01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYHOLDER"},
                {"member_id":"IMPERS01","nickname":"Wanda Quill","deputized_by":["OWNER001"],"verifying_key":"KEYIMPERS"}
            ]);
            let (rig, members, pending) = impersonation_rig(rows, Some("KEYIMPERS"));
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
            assert!(rig.calls_matching("member ban").is_empty());
        }

        /// The current nickname is read from the key's own row: the label's other
        /// row says "Wanda Quill", the author's own row says something else, so
        /// the member has renamed.
        #[tokio::test]
        async fn the_current_nickname_comes_from_the_authors_own_row() {
            let rows = serde_json::json!([
                {"member_id":"HOLDER01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYHOLDER"},
                {"member_id":"IMPERS01","nickname":"Wanda Quill","deputized_by":[],"verifying_key":"KEYOTHER"},
                {"member_id":"IMPERS01","nickname":"Fixed Name","deputized_by":[],"verifying_key":"KEYIMPERS"}
            ]);
            let (rig, members, pending) = impersonation_rig(rows, Some("KEYIMPERS"));
            enforce_impersonation_deadline(&rig.config, &rig.state, &members, pending).await;
            assert!(
                rig.calls_matching("member ban").is_empty(),
                "{:?}",
                rig.calls()
            );
        }

        /// A cascade never overwrites a record the bot already holds for a key.
        #[tokio::test]
        async fn a_cascade_does_not_overwrite_an_existing_ban_record() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            rig.state
                .record_banned_key(&crate::state::BannedKeyRecord {
                    room_owner: OWNER.into(),
                    member_id: "CHILDAAA".into(),
                    verifying_key: Some("KEYCHILDAAA".into()),
                    decision_id: "own-ban".into(),
                    banned_at: Utc::now() - Duration::days(3),
                    provisional: false,
                    invited_by: Some("FULLAAAA".into()),
                    invited_by_key: Some("KEYFULLAAAA".into()),
                    cascade: false,
                })
                .unwrap();
            let mut decision = severe_decision(&rig, "FULLAAAA");
            decision.trigger.author_verifying_key = Some("KEYFULLAAAA".into());
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let kept = rig.state.banned_key(OWNER, "KEYCHILDAAA").unwrap().unwrap();
            assert_eq!(kept.decision_id, "own-ban");
            assert!(!kept.cascade, "still a decision about this key");
        }

        /// The reader notes a message BEFORE it is stored (so one too large to
        /// store still counts).
        #[test]
        fn the_reader_notes_a_message_before_storing_it() {
            let code = squashed_code_only();
            let reader = code_between(&code, "asyncfnreader_loop(", "asyncfnsponsor_trigger_loop(");
            let _ = reader;
            let run = code_between(&code, "pubasyncfnrun_moderator(", "asyncfnreader_loop(");
            let note = run
                .find("note_for_sponsorship(&config,&state,&message);")
                .expect("noted");
            let store = run
                .find("state.record_message(message,HISTORY_MESSAGES")
                .expect("stored");
            assert!(note < store);
        }

        /// The ambiguous-target alarm is raised again each day, not once for ever.
        #[test]
        fn the_ambiguous_alarm_repeats_after_its_ttl() {
            let rig = rig(Vec::new());
            let target = crate::river_action::BanTarget {
                class: crate::river_action::BanTargetClass::Full,
                verifying_key: None,
                invited_by: None,
                invited_by_key: None,
                ambiguous: true,
            };
            assert!(refuse_ambiguous_target(
                &rig.state, OWNER, "DUPLABEL", &target
            ));
            assert!(refuse_ambiguous_target(
                &rig.state, OWNER, "DUPLABEL", &target
            ));
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 1);
            // A day later it is due again.
            let day_ago = (Utc::now() - Duration::hours(25)).timestamp() as u64;
            rig.state
                .set_inviter_alerted_count(OWNER, "ambiguous:DUPLABEL", day_ago)
                .unwrap();
            assert!(refuse_ambiguous_target(
                &rig.state, OWNER, "DUPLABEL", &target
            ));
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 2);
        }

        /// The flagged-link deadline that refuses (ambiguous, no key) takes its
        /// notice down and clears the record; nothing is banned.
        #[tokio::test]
        async fn a_refused_flagged_link_deadline_retracts_its_notice() {
            let rig = rig(quillboard());
            let json = serde_json::json!([
                {"member_id":MEMBER,"nickname":"a","deputized_by":[],"verifying_key":"KEYREAL"},
                {"member_id":MEMBER,"nickname":"b","deputized_by":[],"verifying_key":"KEYOTHER"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            let due = due_flagged("m", true, Some("n1"));
            rig.seed(&due);
            handle_due(&rig.config, &rig.state, &rig.roster, due).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(deleted_ids(&rig), ["n1"], "the notice comes down");
            assert!(rig.pending().is_empty());
            assert_eq!(alarm_count(crate::alarm::AlarmKind::BanTargetAmbiguous), 1);
        }

        /// The author key is stored whenever River reports it, with or without
        /// mention spans.
        #[test]
        fn the_author_key_is_stored_without_mention_spans() {
            let rig = rig(Vec::new());
            let mut m = verified("nospan", "text");
            m.author_verifying_key = Some("KEYNS".into());
            m.mentions = None;
            rig.state.record_message(m, 100, 4096).unwrap();
            assert_eq!(
                rig.state
                    .message_author_key(OWNER, "nospan", MEMBER)
                    .unwrap()
                    .as_deref(),
                Some("KEYNS")
            );
        }

        /// A ban that lands on the retry is recorded with the RETRY's class (the
        /// first attempt was made with a stale classification).
        #[tokio::test]
        async fn a_ban_that_lands_on_the_retry_is_recorded_with_the_retrys_class() {
            let rig = rig(Vec::new());
            let json = serde_json::json!([
                {"member_id":"PROVKEY1","nickname":"p","provisional":true,"verifying_key":"KEYPROVKEY1"}
            ]);
            std::fs::write(
                rig.control.join("members.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
            rig.flag("ban_not_retained_once");
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "PROVKEY1".into(),
                verifying_key: Some("KEYPROVKEY1".into()),
                decision_id: "d-stale".into(),
                created_at: Utc::now(),
            };
            // The first attempt was classified Full from a stale roster.
            let stale = crate::river_action::BanTarget {
                class: crate::river_action::BanTargetClass::Full,
                verifying_key: Some("KEYPROVKEY1".into()),
                invited_by: None,
                invited_by_key: None,
                ambiguous: false,
            };
            send_ban(&rig.config, &rig.state, &pending, &stale)
                .await
                .unwrap();
            let record = rig.state.banned_key(OWNER, "KEYPROVKEY1").unwrap().unwrap();
            assert!(
                record.provisional,
                "recorded with the retry's (provisional) class"
            );
        }

        /// A key that cannot be read is not "no key": the deadline waits, then
        /// gives up after an hour and takes its notice down.
        #[tokio::test]
        async fn a_persistent_key_read_error_gives_up_and_withdraws_the_notice() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.state
                .record_message(verified("m", &content), 100, 4096)
                .unwrap();
            rig.state
                .insert_unreadable_author_key_for_test(OWNER, "m")
                .unwrap();
            // Just due: nothing is banned and the notice stands, to be retried.
            let due = due_flagged("m", true, Some("n1"));
            rig.seed(&due);
            handle_due(&rig.config, &rig.state, &rig.roster, due).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(deleted_ids(&rig).is_empty());
            assert_eq!(rig.pending().len(), 1);
            // Over an hour late: given up, the notice withdrawn, nothing banned.
            let mut late = due_flagged("m", true, Some("n1"));
            late.ban_after = Some(Utc::now() - Duration::hours(2));
            late.enforce_after = Utc::now() - Duration::hours(2);
            rig.state.clear_timestamp_enforcement(OWNER, "m").unwrap();
            rig.seed(&late);
            handle_due(&rig.config, &rig.state, &rig.roster, late).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(deleted_ids(&rig), ["n1"]);
            assert!(rig.pending().is_empty());
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::DeadlineKeyUnreadable),
                1
            );
        }

        /// The key stored by the main binary (with mention spans only) is still
        /// found.
        #[test]
        fn the_author_key_falls_back_to_the_mention_spans_row() {
            let rig = rig(Vec::new());
            let mut m = verified("legacy", "text");
            m.author_verifying_key = Some("KEYLEGACY".into());
            m.mentions = Some(Vec::new());
            rig.state.record_message(m, 100, 4096).unwrap();
            rig.state
                .clear_author_key_for_test(OWNER, "legacy")
                .unwrap();
            assert_eq!(
                rig.state
                    .message_author_key(OWNER, "legacy", MEMBER)
                    .unwrap()
                    .as_deref(),
                Some("KEYLEGACY")
            );
        }

        /// A bot-owned member with no invitees is banned the ordinary way,
        /// whatever the window.
        #[tokio::test]
        async fn a_bot_owned_member_without_invitees_keeps_the_ordinary_ban() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members_invited(&rig, &[("FULLAAAA", false, Some("SPONSOR1"))]);
            sponsor_member_in_state(&rig, "FULLAAAA", 90);
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            let bans = rig.calls_matching("member ban");
            assert!(bans[0].contains("--require-no-descendants"), "{bans:?}");
        }

        /// A banned key that comes back as a full member invited through a
        /// member the bot sponsored keeps its abuse record; an owner's
        /// re-invite still clears it.
        #[tokio::test]
        async fn the_abuse_record_survives_a_sponsored_subtree_reinvite() {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("MIDAAAAA", false, Some("SPONSOR1")),
                    ("BACKAAAA", false, Some("MIDAAAAA")),
                    ("BACKBBBB", false, Some("OWNER001")),
                ],
            );
            sponsor_member_in_state(&rig, "MIDAAAAA", 1);
            seed_banned(&rig, "BACKAAAA", Duration::minutes(30));
            seed_banned(&rig, "BACKBBBB", Duration::minutes(30));
            sweep_once(&rig).await;
            assert!(rig
                .state
                .banned_key(OWNER, "KEYBACKAAAA")
                .unwrap()
                .is_some());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYBACKBBBB")
                .unwrap()
                .is_none());
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::BannedKeyReinvitedBySponsored),
                1
            );
        }

        /// A sponsored member's ban uses the provisional budget (no spacing, own
        /// hourly count) for `sponsored_fast_budget_days`, then the full-member
        /// budget like everyone else.
        #[tokio::test]
        async fn a_sponsored_members_ban_uses_the_fast_budget_for_a_week() {
            use crate::river_action::BanTargetClass::Full;
            let mut rig = rig(Vec::new());
            rig.config.policy.bans_per_hour = 1;
            rig.config.policy.bans_per_day = 1;
            sponsor_member_in_state(&rig, "FRESH001", 2);
            sponsor_member_in_state(&rig, "STALE001", 8);
            let pending = |id: &str| PendingBan {
                room_owner: OWNER.into(),
                member_id: id.into(),
                verifying_key: Some(format!("KEY{id}")),
                decision_id: format!("d-{id}"),
                created_at: Utc::now(),
            };
            let claim = |id: &str| {
                let root = rig.state.sponsored_key(OWNER, &format!("KEY{id}")).unwrap();
                claim_for_target(
                    &rig.config,
                    &rig.state,
                    &pending(id),
                    Full,
                    root.as_ref(),
                    Utc::now(),
                )
                .unwrap()
            };
            // The ordinary budget (1 an hour) is spent by an unsponsored member.
            assert_eq!(claim("ORDINARY"), BanClaim::Claimed);
            assert_eq!(claim("OTHER002"), BanClaim::RateLimited);
            // The member sponsored 2 days ago is not held to it, and two of
            // them can go back to back with no spacing.
            assert_eq!(claim("FRESH001"), BanClaim::Claimed);
            sponsor_member_in_state(&rig, "FRESH002", 6);
            assert_eq!(claim("FRESH002"), BanClaim::Claimed);
            // Sponsored 8 days ago: the window is over.
            assert_eq!(claim("STALE001"), BanClaim::RateLimited);
        }

        /// The ban fell off the room's capped list: the member is back in the
        /// roster and offends again. The stale claim is released and the ban is
        /// made again. While the member is NOT listed, or the claim has not had
        /// time to settle, the claim stands and nothing is sent.
        #[tokio::test]
        async fn a_ban_that_fell_off_is_made_again() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1);

            // Just banned, still listed (propagation): not stale yet.
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "settle time not over"
            );

            // Age the claim past the settle time.
            let old = Utc::now() - Duration::minutes(30);
            let mut aged = rig
                .state
                .pending_ban(OWNER, "KEYPROVAAAA")
                .unwrap()
                .unwrap();
            rig.state.release_ban(&aged).unwrap();
            aged.created_at = old;
            assert_eq!(
                rig.state
                    .claim_provisional_ban(&aged, old, 30, 240)
                    .unwrap(),
                BanClaim::Claimed
            );

            // Aged, but the roster no longer lists the member: the ban held.
            set_members(&rig, &[("SOMEONE1", false)]);
            // The roster is cached for a few seconds; a fresh read is what
            // decides, and `target_is_present` always reads fresh.
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "member is gone, claim stands"
            );

            // Aged and listed again: released and banned again.
            set_members(&rig, &[("PROVAAAA", true)]);
            crate::river_action::forget_cached_roster(&rig.config.river, OWNER);
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 2);
        }

        /// riverctl read the room back and the ban was not there: a definite
        /// non-event. The claim is released and the ban is tried once more.
        #[tokio::test]
        async fn a_ban_the_room_did_not_keep_is_retried_once() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            rig.flag("ban_not_retained_once");
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(
                rig.calls_matching("member ban").len(),
                2,
                "one failure, one retry"
            );
            assert!(rig
                .state
                .pending_ban(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_some());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_some());
        }

        /// Not retained twice: the claim is released (the member stays
        /// bannable), nothing is recorded as banned, and the alarm fires.
        #[tokio::test]
        async fn a_ban_the_room_never_keeps_alarms_and_releases_the_claim() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            rig.flag("ban_not_retained");
            let before = alarm_count(crate::alarm::AlarmKind::BanNotRetained);
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 2);
            assert!(rig
                .state
                .pending_ban(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_none());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_none());
            assert!(alarm_count(crate::alarm::AlarmKind::BanNotRetained) > before);
        }

        /// riverctl banned a provisional target as a user ban: it spent the
        /// capped member-ban list. The ban stands; the mismatch alarms.
        #[tokio::test]
        async fn a_ban_on_the_wrong_list_alarms() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            rig.flag("ban_kind_user");
            let before = alarm_count(crate::alarm::AlarmKind::BanKindMismatch);
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(alarm_count(crate::alarm::AlarmKind::BanKindMismatch) > before);
        }

        /// A room whose `max_provisional_bans` is 0 refuses before sending: the
        /// claim is released and an alarm raised.
        #[tokio::test]
        async fn a_room_that_holds_no_provisional_bans_alarms_and_releases() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true)]);
            rig.flag("ban_max_zero");
            let before = alarm_count(crate::alarm::AlarmKind::ProvisionalBansDisabled);
            let decision = severe_decision(&rig, "PROVAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig
                .state
                .pending_ban(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_none());
            assert!(alarm_count(crate::alarm::AlarmKind::ProvisionalBansDisabled) > before);
        }

        #[tokio::test]
        async fn a_riverctl_failure_on_the_ban_path_alarms() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            rig.flag("ban_after_send");
            let before = alarm_count(crate::alarm::AlarmKind::RiverctlBanFailure);
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(alarm_count(crate::alarm::AlarmKind::RiverctlBanFailure) > before);
        }

        #[tokio::test]
        async fn an_exhausted_ban_budget_alarms() {
            let mut rig = rig(Vec::new());
            rig.config.policy.provisional_bans_per_hour = 1;
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true), ("PROVBBBB", true)]);
            let before = alarm_count(crate::alarm::AlarmKind::BanBudgetExhausted);
            let first = severe_decision(&rig, "PROVAAAA");
            assert!(enforce_severe_ban(&rig.config, &rig.state, &audit, &first)
                .await
                .unwrap());
            let second = severe_decision(&rig, "PROVBBBB");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &second)
                    .await
                    .unwrap()
            );
            assert!(alarm_count(crate::alarm::AlarmKind::BanBudgetExhausted) > before);
        }

        /// The model budget refusing a call is an alarm, through the same
        /// `reserve` production uses.
        #[test]
        fn a_refused_model_reservation_alarms() {
            use crate::alarm::AlarmKind;
            let rig = rig(Vec::new());
            let mut config = rig.config.clone();
            let ledger = BudgetLedger::open(&rig._dir.path().join("budget.redb")).unwrap();
            let spend = alarm_count(AlarmKind::ModelBudgetExhausted);
            config.limits.daily_budget_microusd = 0;
            assert!(reserve(&config, &ledger, "r1", "author", 100, ModelRole::Classifier).is_err());
            assert!(alarm_count(AlarmKind::ModelBudgetExhausted) > spend);

            let rate = alarm_count(AlarmKind::ModelRateLimited);
            let mut config = rig.config.clone();
            config.limits.requests_per_author_hour = 0;
            assert!(reserve(&config, &ledger, "r2", "author", 100, ModelRole::Classifier).is_err());
            assert!(alarm_count(AlarmKind::ModelRateLimited) > rate);
        }

        /// A provisional member's future-dated message is banned at once.
        #[tokio::test]
        async fn a_future_dated_provisional_message_is_banned_immediately() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            let at = Utc::now();
            let message = VerifiedMessage {
                message_id: "future-1".into(),
                room_owner: OWNER.into(),
                author_id: "PROVAAAA".into(),
                nickname: "n".into(),
                content: "hello".into(),
                author_claimed_at: at + Duration::days(300),
                first_observed_at: at,
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: None,
            };
            let target =
                crate::river_action::resolve_ban_target(&rig.config.river, OWNER, "PROVAAAA").await;
            assert_eq!(
                target.class,
                crate::river_action::BanTargetClass::Provisional
            );
            assert!(
                ban_provisional_without_model(
                    &rig.config,
                    &rig.state,
                    &message,
                    &target,
                    "future-dated"
                )
                .await
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1);
            assert!(rig
                .state
                .banned_key(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_some());
        }

        fn counts(ten: u32, minute: u32, dups: u32) -> crate::newcomer_fallback::Counts {
            crate::newcomer_fallback::Counts {
                in_10_seconds: ten,
                in_1_minute: minute,
                duplicates: dups,
            }
        }

        fn newcomer_message(member: &str, id: &str) -> VerifiedMessage {
            let at = Utc::now();
            VerifiedMessage {
                message_id: id.into(),
                room_owner: OWNER.into(),
                author_id: member.into(),
                nickname: "n".into(),
                content: "buy now, limited offer".into(),
                author_claimed_at: at,
                first_observed_at: at,
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: None,
            }
        }

        fn test_audits(rig: &Rig) -> RuntimeAudits {
            RuntimeAudits {
                decisions: Arc::new(
                    DecisionAuditLog::open(&rig._dir.path().join("decision-audit.jsonl")).unwrap(),
                ),
                bans: Arc::new(audit_log(rig)),
                fallback_bans: Arc::new(crate::newcomer_fallback::FallbackBanLimiter::default()),
            }
        }

        fn lines(path: &std::path::Path) -> Vec<serde_json::Value> {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn spent() -> anyhow::Error {
            anyhow::Error::new(crate::budget::BudgetDenied::DailySpend)
        }

        fn timeout() -> anyhow::Error {
            anyhow::anyhow!("provider returned 429")
        }

        /// The fallback in isolation, for what its records say. Routing and
        /// thresholds are tested through `process_message` below, which is the
        /// only way a routing mistake is visible.
        struct FallbackRig {
            rig: Rig,
            audits: RuntimeAudits,
            tenure: crate::membership::MemberTenure,
        }

        impl FallbackRig {
            fn new(members: &[(&str, bool)]) -> Self {
                let rig = rig(Vec::new());
                set_members(&rig, members);
                let audits = test_audits(&rig);
                let now = Utc::now();
                let tenure = crate::membership::MemberTenure {
                    room_owner: OWNER.into(),
                    member_id: "PROVAAAA".into(),
                    first_observed_at: now,
                    last_observed_at: now,
                    observation_count: 1,
                    active_days: 1,
                    bootstrapped_as_existing: false,
                };
                Self {
                    rig,
                    audits,
                    tenure,
                }
            }

            async fn fail(
                &mut self,
                member: &str,
                counts: crate::newcomer_fallback::Counts,
                protected_name: bool,
                error: anyhow::Error,
                record_unscreened: bool,
            ) -> bool {
                let mut message = newcomer_message(member, &format!("msg-{member}"));
                // As riverctl reports it: the key the room lists for the member.
                message.author_verifying_key = Some(format!("KEY{member}"));
                self.rig
                    .state
                    .record_message(message.clone(), 100, 4096)
                    .unwrap();
                self.tenure.member_id = member.into();
                let signals = temporal_signals(&message, &[]);
                let fallback = NewcomerFallback {
                    config: &self.rig.config,
                    state: &self.rig.state,
                    audits: &self.audits,
                    message: &message,
                    context: &[],
                    tenure: &self.tenure,
                    signals: &signals,
                    counts,
                    budget: Default::default(),
                    name_is_protected_identity: protected_name,
                    first_opinion: None,
                };
                on_model_failure(&fallback, &error, record_unscreened)
                    .await
                    .removed
            }

            fn decisions(&self) -> Vec<serde_json::Value> {
                lines(&self.rig._dir.path().join("decision-audit.jsonl"))
            }

            fn bans(&self) -> Vec<serde_json::Value> {
                lines(&self.rig._dir.path().join("ban-audit.jsonl"))
            }
        }

        /// A banned flooder is on record in BOTH audits, with why, and the
        /// record carries both budget lanes and their total.
        #[tokio::test]
        async fn a_fallback_ban_is_audited_with_both_lanes() {
            let mut f = FallbackRig::new(&[("PROVAAAA", true)]);
            let before = alarm_count(crate::alarm::AlarmKind::NewcomerFallbackBan);
            assert!(
                f.fail("PROVAAAA", counts(5, 5, 0), false, spent(), true)
                    .await
            );
            assert_eq!(f.rig.calls_matching("member ban").len(), 1);
            assert!(alarm_count(crate::alarm::AlarmKind::NewcomerFallbackBan) > before);
            let decisions = f.decisions();
            assert_eq!(decisions.len(), 1, "{decisions:?}");
            assert_eq!(decisions[0]["trigger"]["message_id"], "msg-PROVAAAA");
            assert_eq!(decisions[0]["decided_action"], "ban");
            assert_eq!(decisions[0]["classifier_model"], "newcomer-fallback");
            for key in [
                "day_cost_microusd",
                "month_cost_microusd",
                "newcomer_day_cost_microusd",
                "newcomer_month_cost_microusd",
                "total_day_cost_microusd",
                "total_month_cost_microusd",
            ] {
                assert!(decisions[0].get(key).is_some(), "missing {key}");
            }
            let bans = f.bans();
            assert_eq!(bans.last().unwrap()["outcome"], "executed", "{bans:?}");
        }

        /// A budget refusal is described as the budget, a failure as a failure,
        /// and a per-author limit is not called the budget being spent.
        #[tokio::test]
        async fn the_recorded_cause_matches_the_failure() {
            let mut f = FallbackRig::new(&[("PROVAAAA", true)]);
            assert!(
                f.fail("PROVAAAA", counts(7, 7, 0), false, timeout(), true)
                    .await
            );
            let reason = f.decisions()[0]["classifier"]["reason"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(reason.contains("model call failed"), "{reason}");

            let mut g = FallbackRig::new(&[("PROVAAAA", true)]);
            let author = anyhow::Error::new(crate::budget::BudgetDenied::RequestsAuthorHour);
            assert!(
                g.fail("PROVAAAA", counts(7, 7, 0), false, author, true)
                    .await
            );
            let reason = g.decisions()[0]["classifier"]["reason"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(
                reason.contains("per-author") && !reason.contains("spent"),
                "{reason}"
            );
        }

        /// An ordinary newcomer is left alone, but the unscreened message is
        /// on record (not for a second-opinion failure, whose message gets its
        /// own record afterwards).
        #[tokio::test]
        async fn an_unscreened_message_is_recorded_not_banned() {
            let mut f = FallbackRig::new(&[("PROVAAAA", true)]);
            assert!(
                !f.fail("PROVAAAA", counts(2, 3, 1), false, spent(), true)
                    .await
            );
            assert!(f.rig.calls_matching("member ban").is_empty());
            let decisions = f.decisions();
            assert_eq!(decisions.len(), 1);
            assert_eq!(decisions[0]["decided_action"], "allow");
            let mut quiet = FallbackRig::new(&[("PROVAAAA", true)]);
            assert!(
                !quiet
                    .fail("PROVAAAA", counts(2, 3, 1), false, spent(), false)
                    .await
            );
            assert!(quiet.decisions().is_empty());
        }

        /// Shadow mode bans nobody but records who it WOULD ban.
        #[tokio::test]
        async fn shadow_mode_records_who_would_have_been_banned() {
            let mut f = FallbackRig::new(&[("PROVAAAA", true)]);
            f.rig.config.service.mode = Mode::Shadow;
            assert!(
                !f.fail("PROVAAAA", counts(5, 5, 0), false, spent(), true)
                    .await
            );
            assert!(f.rig.calls_matching("member ban").is_empty());
            let decisions = f.decisions();
            assert_eq!(decisions[0]["mode"], "shadow");
            assert_eq!(decisions[0]["decided_action"], "ban");
        }

        /// A protected id is never banned; a provisional member wearing a
        /// protected identity's exact name is, with the model down.
        #[tokio::test]
        async fn protection_and_the_protected_name_rule() {
            let mut f = FallbackRig::new(&[("PROVAAAA", true)]);
            f.rig.config.room.protected_member_ids = vec!["PROVAAAA".into()];
            assert!(
                !f.fail("PROVAAAA", counts(9, 9, 0), false, spent(), true)
                    .await
            );
            assert!(f.rig.calls_matching("member ban").is_empty());
            let mut g = FallbackRig::new(&[("PROVAAAA", true)]);
            assert!(
                g.fail("PROVAAAA", counts(1, 1, 0), true, timeout(), true)
                    .await
            );
            assert_eq!(g.rig.calls_matching("member ban").len(), 1);
        }

        /// While the model is failing, at most `fallback_bans_per_hour`
        /// removals; reaching the cap raises its OWN alarm. A spent budget is
        /// not capped (the provisional ban budget bounds that).
        #[tokio::test]
        async fn the_hourly_cap_holds_for_a_failing_model_and_alarms_distinctly() {
            let mut f =
                FallbackRig::new(&[("PROVAAAA", true), ("PROVBBBB", true), ("PROVCCCC", true)]);
            f.rig.config.limits.newcomer.fallback_bans_per_hour = 1;
            let before = alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached);
            assert!(
                f.fail("PROVAAAA", counts(9, 9, 0), false, timeout(), true)
                    .await
            );
            assert!(
                !f.fail("PROVBBBB", counts(9, 9, 0), false, timeout(), true)
                    .await
            );
            assert_eq!(f.rig.calls_matching("member ban").len(), 1);
            assert!(alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached) > before);
            // A spent budget ignores the cap.
            assert!(
                f.fail("PROVCCCC", counts(9, 9, 0), false, spent(), true)
                    .await
            );
        }

        // ---- through the real entry point -------------------------------

        /// A model endpoint that always answers 500, on a local port.
        async fn model_endpoint(alternate: bool) -> String {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let calls = calls.clone();
                    tokio::spawn(async move {
                        let mut seen = Vec::new();
                        let mut buffer = [0u8; 8192];
                        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => seen.extend_from_slice(&buffer[..n]),
                            }
                        }
                        // With `alternate`, every other call (the first
                        // opinion) works and the next (the second) fails.
                        let nth = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if alternate && nth.is_multiple_of(2) {
                            let inner = r#"{"action":"warn","category":"abuse","reason":"spam","about_nickname":false}"#;
                            let body = serde_json::json!({
                                "status": "completed",
                                "output": [{"content": [{"type": "output_text", "text": inner}]}],
                                "usage": {"input_tokens": 10, "output_tokens": 5}
                            })
                            .to_string();
                            let reply = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = socket.write_all(reply.as_bytes()).await;
                            return;
                        }
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    });
                }
            });
            url
        }

        /// An endpoint answering the n-th call with `answers[n]` (an `action`
        /// and `category` pair such as `"warn:abuse"`), and 500 once they run out.
        async fn judgment_endpoint(
            answers: &[&str],
            requests: Arc<std::sync::atomic::AtomicUsize>,
        ) -> String {
            let queue: Arc<std::sync::Mutex<std::collections::VecDeque<String>>> = Arc::new(
                std::sync::Mutex::new(answers.iter().map(|a| a.to_string()).collect()),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let queue = queue.clone();
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let mut seen = Vec::new();
                        let mut buffer = [0u8; 8192];
                        // Headers, then the whole body, before answering.
                        loop {
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => seen.extend_from_slice(&buffer[..n]),
                            }
                            if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&seen[..end]).to_lowercase();
                                let length = head
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if seen.len() >= end + 4 + length {
                                    break;
                                }
                            }
                        }
                        requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let next = queue.lock().unwrap().pop_front();
                        let Some(answer) = next else {
                            let _ = socket
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        };
                        let (action, category) = answer.split_once(':').unwrap();
                        let inner = serde_json::json!({
                            "action": action, "category": category,
                            "reason": "scripted", "about_nickname": false
                        })
                        .to_string();
                        let body = serde_json::json!({
                            "status": "completed",
                            "output": [{"content": [{"type": "output_text", "text": inner}]}],
                            "usage": {"input_tokens": 10, "output_tokens": 5}
                        })
                        .to_string();
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(reply.as_bytes()).await;
                    });
                }
            });
            url
        }

        /// `process_message` wired to a failing model, as production runs it.
        struct Live {
            _dir: tempfile::TempDir,
            control: std::path::PathBuf,
            config: Arc<Config>,
            state: Arc<ModerationState>,
            members: Arc<MemberRegistry>,
            roster: Arc<tokio::sync::RwLock<RoomRoster>>,
            budgets: Arc<BudgetLedger>,
            audits: RuntimeAudits,
            model: Arc<OpenAiModelClient>,
            inflated: std::cell::Cell<bool>,
            base: DateTime<Utc>,
            /// What `process_message` fires on a clean judgment.
            sponsor_trigger: crate::sponsor::SweepTrigger,
            /// Requests the scripted model has answered (`scripted` only).
            model_requests: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl Live {
            /// `spent`: both budget lanes refuse every call (a spent budget);
            /// otherwise the calls are made and fail (an outage).
            async fn new(members: &[(&str, bool)], spent: bool) -> Self {
                Self::build(members, spent, false).await
            }

            /// `alternate`: the first opinion works (answering "warn") and the
            /// second opinion fails.
            async fn build(members: &[(&str, bool)], spent: bool, alternate: bool) -> Self {
                let url = model_endpoint(alternate).await;
                Self::build_with(members, spent, url).await
            }

            /// A model that answers each call, in order, with the next of
            /// `answers` (the classifier first, then the second opinion).
            async fn scripted(members: &[(&str, bool)], answers: &[&str]) -> Self {
                let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let url = judgment_endpoint(answers, requests.clone()).await;
                let mut live = Self::build_with(members, false, url).await;
                live.model_requests = requests;
                live
            }

            async fn build_with(members: &[(&str, bool)], spent: bool, url: String) -> Self {
                let rig = rig(Vec::new());
                set_members(&rig, members);
                let audits = test_audits(&rig);
                let Rig {
                    _dir,
                    control,
                    mut config,
                    state,
                    roster,
                } = rig;
                if spent {
                    config.limits.daily_budget_microusd = 0;
                    config.limits.newcomer.daily_budget_microusd = 0;
                }
                let members_db = MemberRegistry::open(&_dir.path().join("members.redb")).unwrap();
                // Someone was already here, so newcomers are really new.
                members_db
                    .bootstrap_room(OWNER, vec!["OLDTIMER".to_owned()], Utc::now())
                    .unwrap();
                // The room lists the old-timer under exactly the key the rig
                // signs with, so their label record may be adopted by it.
                members_db
                    .snapshot_roster(
                        OWNER,
                        vec![("OLDTIMER".to_owned(), "KEYOLDTIMER".to_owned())],
                    )
                    .unwrap();
                let budgets = BudgetLedger::open(&_dir.path().join("budget.redb")).unwrap();
                let model = OpenAiModelClient::for_test(&url);
                Self {
                    control,
                    config: Arc::new(config),
                    state: Arc::new(state),
                    members: Arc::new(members_db),
                    roster: Arc::new(roster),
                    budgets: Arc::new(budgets),
                    audits,
                    model: Arc::new(model),
                    inflated: std::cell::Cell::new(false),
                    base: Utc::now(),
                    sponsor_trigger: Default::default(),
                    model_requests: Default::default(),
                    _dir,
                }
            }

            fn tweak(&mut self, change: impl FnOnce(&mut Config)) {
                let mut config = (*self.config).clone();
                change(&mut config);
                self.config = Arc::new(config);
            }

            /// The messages that follow are reconnect backlog, so their rate
            /// counts are flagged as possibly inflated, as they are at the
            /// start of a flood delivered after a reader stall.
            fn after_silence(&self) {
                self.inflated.set(true);
            }

            /// Deliver one message observed `at` seconds after the start and
            /// claimed `claimed_at` seconds after it.
            async fn send(&self, author: &str, n: usize, text: &str, at: i64, claimed_at: i64) {
                let message = VerifiedMessage {
                    message_id: format!("{author}-{n}-{at}"),
                    room_owner: OWNER.into(),
                    author_id: author.into(),
                    nickname: "newcomer".into(),
                    content: text.into(),
                    author_claimed_at: self.base + Duration::seconds(claimed_at),
                    first_observed_at: self.base + Duration::seconds(at),
                    edited: false,
                    reply_to_message_id: None,
                    reply_to_author_id: None,
                    mentions: None,
                    // As River reports it: the key that signed the message.
                    author_verifying_key: Some(format!("KEY{author}")),
                };
                note_for_sponsorship(&self.config, &self.state, &message);
                self.state
                    .record_message(message.clone(), 100, 4096)
                    .unwrap();
                // The model is down, so the result is an error by design.
                let _ = process_message(
                    self.config.clone(),
                    self.state.clone(),
                    self.members.clone(),
                    self.roster.clone(),
                    self.budgets.clone(),
                    self.audits.clone(),
                    self.model.clone(),
                    self.inflated.get(),
                    message,
                    self.sponsor_trigger.clone(),
                )
                .await;
            }

            /// Deliver several messages AT ONCE, as production does (several
            /// run concurrently): all are recorded first, then processed
            /// together. `(author, n, observed seconds)`.
            async fn together(&self, jobs: &[(&str, usize, i64)]) {
                let mut handles = Vec::new();
                for (author, n, at) in jobs {
                    let message = VerifiedMessage {
                        message_id: format!("{author}-{n}-{at}"),
                        room_owner: OWNER.into(),
                        author_id: (*author).into(),
                        nickname: "newcomer".into(),
                        content: plain(*n),
                        author_claimed_at: self.base + Duration::seconds(*at),
                        first_observed_at: self.base + Duration::seconds(*at),
                        edited: false,
                        reply_to_message_id: None,
                        reply_to_author_id: None,
                        mentions: None,
                        author_verifying_key: None,
                    };
                    self.state
                        .record_message(message.clone(), 100, 4096)
                        .unwrap();
                    handles.push(tokio::spawn(process_message(
                        self.config.clone(),
                        self.state.clone(),
                        self.members.clone(),
                        self.roster.clone(),
                        self.budgets.clone(),
                        self.audits.clone(),
                        self.model.clone(),
                        self.inflated.get(),
                        message,
                        self.sponsor_trigger.clone(),
                    )));
                }
                for handle in handles {
                    let _ = handle.await;
                }
            }

            fn ban_records(&self, author: &str) -> usize {
                lines(&self._dir.path().join("decision-audit.jsonl"))
                    .into_iter()
                    .filter(|d| d["decided_action"] == "ban" && d["trigger"]["author_id"] == author)
                    .count()
            }

            fn bans(&self) -> usize {
                std::fs::read_to_string(self.control.join("calls.log"))
                    .unwrap_or_default()
                    .lines()
                    .filter(|call| call.contains("member ban"))
                    .count()
            }

            /// `send` plain, distinct messages one second apart until the
            /// author is banned; returns how many messages it took.
            async fn flood(
                &self,
                author: &str,
                first: i64,
                max: usize,
                text: &dyn Fn(usize) -> String,
            ) -> Option<usize> {
                let before = self.bans();
                for n in 0..max {
                    let at = first + n as i64;
                    self.send(author, n, &text(n), at, at).await;
                    if self.bans() > before {
                        return Some(n + 1);
                    }
                }
                None
            }
        }

        fn plain(n: usize) -> String {
            format!("this is spam message number {n} for you")
        }

        // ---- judgments recorded for sponsorship, through process_message ----

        impl Live {
            fn rows(&self, author: &str) -> Vec<crate::state::JudgmentRecord> {
                self.state.judgments_of(OWNER, author).unwrap()
            }

            async fn send_report(&self, reporter: &str, target_id: &str, target_author: &str) {
                let message = VerifiedMessage {
                    message_id: format!("report-{reporter}"),
                    room_owner: OWNER.into(),
                    author_id: reporter.into(),
                    nickname: "reporter".into(),
                    content: "spam".into(),
                    author_claimed_at: self.base + Duration::seconds(50),
                    first_observed_at: self.base + Duration::seconds(50),
                    edited: false,
                    reply_to_message_id: Some(target_id.into()),
                    reply_to_author_id: Some(target_author.into()),
                    author_verifying_key: None,
                    mentions: None,
                };
                self.state
                    .record_message(message.clone(), 100, 4096)
                    .unwrap();
                let _ = process_message(
                    self.config.clone(),
                    self.state.clone(),
                    self.members.clone(),
                    self.roster.clone(),
                    self.budgets.clone(),
                    self.audits.clone(),
                    self.model.clone(),
                    self.inflated.get(),
                    message,
                    self.sponsor_trigger.clone(),
                )
                .await;
            }
        }

        const ORDINARY: &str = "a perfectly ordinary message about River rooms";

        #[tokio::test]
        async fn a_message_judged_clean_with_no_action_is_recorded_clean() {
            let live = Live::scripted(&[("PROVAAAA", true)], &["allow:none"]).await;
            live.send("PROVAAAA", 0, ORDINARY, 1, 1).await;
            let rows = live.rows("PROVAAAA");
            assert_eq!(rows.len(), 1);
            assert!(rows[0].clean);
            assert_eq!(rows[0].message_id, "PROVAAAA-0-1");
            assert!(!rows[0].content_hash.is_empty());
        }

        /// A second opinion that confirms the finding, one that clears it, and
        /// one that could not be obtained: only the clearing one is clean.
        #[tokio::test]
        async fn flagged_and_unjudged_messages_are_recorded_unclean() {
            let live = Live::scripted(&[("PROVAAAA", true)], &["warn:abuse", "warn:abuse"]).await;
            live.send("PROVAAAA", 0, ORDINARY, 1, 1).await;
            assert!(!live.rows("PROVAAAA")[0].clean, "confirmed finding");

            let live = Live::scripted(&[("PROVAAAA", true)], &["warn:abuse", "allow:none"]).await;
            live.send("PROVAAAA", 0, ORDINARY, 1, 1).await;
            assert!(live.rows("PROVAAAA")[0].clean, "second opinion cleared it");

            // The first opinion warns and the second fails: the first stands
            // unconfirmed, and nothing was positively judged.
            let live = Live::build(&[("PROVAAAA", true)], false, true).await;
            live.send("PROVAAAA", 0, ORDINARY, 1, 1).await;
            let row = &live.rows("PROVAAAA")[0];
            assert!(
                row.pending,
                "unjudged stays pending, neither clean nor flagged"
            );
            assert!(row.clean, "and is not recorded as a flag");
        }

        /// `clean && decided == Allow` is the whole rule, so a decision other
        /// than Allow is never clean. Not reachable through the model today
        /// (a positive judgment always decides Allow), which is why it is
        /// asserted on the rule itself.
        #[test]
        fn a_clean_judgment_with_an_action_is_never_clean() {
            let squashed = squashed_production_source();
            assert!(squashed.contains(
                "crate::verdict::Judgment::PositivelyCleanifdecided.action==Action::Allow=>{JudgedAs::Clean}_=>JudgedAs::Flagged,"
            ));
        }

        #[tokio::test]
        async fn join_notices_get_no_judgment_row() {
            let live = Live::scripted(&[("PROVAAAA", true)], &["allow:none"]).await;
            live.send("PROVAAAA", 0, "joined the room", 1, 1).await;
            assert!(live.rows("PROVAAAA").is_empty());
        }

        /// A report judges somebody else's message (one the author's tier did
        /// not already send to the model): it records an unclean row for the
        /// reported author when the target is flagged, and nothing at all when
        /// the target is clean. The reporter never gets a row.
        #[tokio::test]
        async fn a_report_of_a_clean_target_records_nothing() {
            let live = Live::scripted(&[("REPORTER", true)], &["allow:none"]).await;
            live.send("OLDTIMER", 0, ORDINARY, 1, 1).await;
            assert!(
                live.rows("OLDTIMER").iter().all(|r| r.pending),
                "an established author is not screened: noted, never judged"
            );
            live.send_report("REPORTER", "OLDTIMER-0-1", "OLDTIMER")
                .await;
            assert!(live.rows("REPORTER").is_empty());
            assert!(
                live.rows("OLDTIMER").iter().all(|r| r.pending && r.clean),
                "a report never records anything for a clean target"
            );
        }

        #[tokio::test]
        async fn a_report_of_a_flagged_target_records_it_unclean() {
            let live = Live::scripted(&[("REPORTER", true)], &["warn:abuse", "warn:abuse"]).await;
            live.send("OLDTIMER", 0, ORDINARY, 1, 1).await;
            live.send_report("REPORTER", "OLDTIMER-0-1", "OLDTIMER")
                .await;
            assert!(live.rows("REPORTER").is_empty());
            let rows = live.rows("OLDTIMER");
            assert_eq!(rows.len(), 1);
            assert!(!rows[0].clean);
            assert_eq!(rows[0].message_id, "OLDTIMER-0-1");
        }

        /// The flagged-link deadline ban goes through the same sponsored-member
        /// handling as `send_ban` and writes the abuse record under the full key.
        #[tokio::test]
        async fn a_deadline_ban_records_the_full_key_and_spares_the_descendants_check_for_bot_owned(
        ) {
            let rig = rig(Vec::new());
            set_members_invited(
                &rig,
                &[
                    ("FULLAAAA", false, Some("SPONSOR1")),
                    ("CHILDAAA", false, Some("FULLAAAA")),
                    ("FULLBBBB", false, Some("OWNER001")),
                    ("CHILDBBB", false, Some("FULLBBBB")),
                ],
            );
            sponsor_member_in_state(&rig, "FULLAAAA", 1);
            ban_unclaimed(&rig.config, &rig.state, OWNER, "FULLAAAA", None)
                .await
                .unwrap();
            ban_unclaimed(&rig.config, &rig.state, OWNER, "FULLBBBB", None)
                .await
                .unwrap();
            let bans = rig.calls_matching("member ban");
            let sponsored = bans.iter().find(|c| c.contains("FULLAAAA")).unwrap();
            let ordinary = bans.iter().find(|c| c.contains("FULLBBBB")).unwrap();
            assert!(
                !sponsored.contains("--require-no-descendants"),
                "{sponsored}"
            );
            assert!(ordinary.contains("--require-no-descendants"), "{ordinary}");
            let recorded = rig.state.banned_key(OWNER, "KEYFULLAAAA").unwrap().unwrap();
            assert_eq!(recorded.verifying_key.as_deref(), Some("KEYFULLAAAA"));
            assert_eq!(recorded.invited_by.as_deref(), Some("SPONSOR1"));
            assert!(rig
                .state
                .banned_key(OWNER, "KEYFULLBBBB")
                .unwrap()
                .is_some());
        }

        /// The roster stops listing a member once banned, so the key has to be
        /// read first.
        #[test]
        fn the_deadline_ban_resolves_the_target_before_banning() {
            let code = squashed_code_only();
            let body = code_between(&code, "asyncfnban_unclaimed(", "fnrecord_banned(");
            in_order(
                &body,
                &[
                    "resolve_ban_target_by(",
                    "ban_member_expecting(",
                    "record_banned(",
                ],
            );
        }

        /// A flood from silence (backlog flag on) with the budget spent is
        /// removed at the fourth message, through the real pipeline.
        #[tokio::test]
        async fn a_flood_from_silence_is_banned_when_the_budget_is_spent() {
            let live = Live::new(&[("PROVAAAA", true)], true).await;
            live.after_silence();
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(4));
            let decisions = lines(&live._dir.path().join("decision-audit.jsonl"));
            assert!(decisions
                .iter()
                .any(|d| d["decided_action"] == "ban"
                    && d["classifier_model"] == "newcomer-fallback"));
            for call in std::fs::read_to_string(live.control.join("calls.log"))
                .unwrap()
                .lines()
            {
                assert!(
                    !call.contains("room config") && !call.contains("admission"),
                    "{call}"
                );
            }
        }

        /// With the model down rather than the budget spent, the thresholds are
        /// higher: six in ten seconds.
        #[tokio::test]
        async fn an_outage_needs_a_bigger_burst_and_alarms_first() {
            let live = Live::new(&[("PROVAAAA", true)], false).await;
            live.after_silence();
            let before = alarm_count(crate::alarm::AlarmKind::ModelCallFailing);
            live.send("PROVAAAA", 0, &plain(0), 0, 0).await;
            assert!(
                alarm_count(crate::alarm::AlarmKind::ModelCallFailing) > before,
                "the outage alarms on the first failure"
            );
            assert_eq!(live.bans(), 0, "no ban yet");
            assert_eq!(
                live.flood("PROVAAAA", 1, 10, &|n| plain(n + 1)).await,
                Some(5)
            );
        }

        /// High-signal messages are routed to the general lane. Their author is
        /// still removed when the model has no verdict: the fallback does not
        /// depend on the lane.
        #[tokio::test]
        async fn high_signal_messages_get_the_fallback_too() {
            let live = Live::new(&[("PROVAAAA", true)], true).await;
            live.after_silence();
            let lure = |n: usize| format!("dm me on telegram for offer {n}");
            assert_eq!(live.flood("PROVAAAA", 0, 10, &lure).await, Some(4));

            // And the repeated-text case, which is itself high-signal.
            let live = Live::new(&[("PROVBBBB", true)], true).await;
            live.after_silence();
            let same = |_| "buy my coin now, great price".to_owned();
            assert_eq!(live.flood("PROVBBBB", 0, 10, &same).await, Some(3));
        }

        /// A flooder that posts in bursts with 30 s of silence between them
        /// (the backlog flag is on at the start of every burst) is removed in
        /// the first burst, and so is the next key.
        #[tokio::test]
        async fn on_off_bursts_do_not_slip_past_the_backlog_flag() {
            let live = Live::new(&[("PROVAAAA", true), ("PROVBBBB", true)], true).await;
            live.after_silence();
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(4));
            live.after_silence();
            assert_eq!(live.flood("PROVBBBB", 30, 10, &plain).await, Some(4));
        }

        /// Claimed times are forgeable (River has no lower bound), so they
        /// play no part: a flood claiming a day-old time, with the backlog flag
        /// on, is removed all the same.
        #[tokio::test]
        async fn forged_claimed_times_do_not_hide_a_flood() {
            let live = Live::new(&[("PROVAAAA", true)], true).await;
            live.after_silence();
            for n in 0..4 {
                live.send(
                    "PROVAAAA",
                    n,
                    &plain(n),
                    n as i64,
                    -86_400 * (1 + 40 * n as i64),
                )
                .await;
            }
            assert_eq!(live.bans(), 1);
        }

        /// Several keys flooding at once, interleaved, are each removed: the
        /// 10-second count is per author and sees each author's own messages.
        #[tokio::test]
        async fn interleaved_flooding_keys_are_each_removed() {
            let live = Live::new(
                &[("PROVAAAA", true), ("PROVBBBB", true), ("PROVCCCC", true)],
                true,
            )
            .await;
            live.after_silence();
            for round in 0..4 {
                for author in ["PROVAAAA", "PROVBBBB", "PROVCCCC"] {
                    live.send(author, round, &plain(round), round as i64, round as i64)
                        .await;
                }
            }
            assert_eq!(live.bans(), 3);
        }

        /// Full members are never touched, however fast they type.
        #[tokio::test]
        async fn a_full_member_is_not_banned_by_the_fallback() {
            let live = Live::new(&[("FULLAAAA", false)], true).await;
            live.after_silence();
            assert_eq!(live.flood("FULLAAAA", 0, 10, &plain).await, None);
        }

        /// The cap counts AUTHORS removed, not messages: a key that keeps
        /// posting after it is banned (in-flight messages, a roster reused for
        /// seconds) must not use up the slots of the next floods.
        #[tokio::test]
        async fn the_cap_counts_authors_not_messages() {
            let mut live = Live::new(
                &[("PROVAAAA", true), ("PROVBBBB", true), ("PROVCCCC", true)],
                false,
            )
            .await;
            live.tweak(|c| c.limits.newcomer.fallback_bans_per_hour = 2);
            live.after_silence();
            let before = alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached);
            assert_eq!(live.flood("PROVAAAA", 0, 6, &plain).await, Some(6));
            // The same key goes on for ten more messages.
            for n in 6..16 {
                live.send("PROVAAAA", n, &plain(n), n as i64, n as i64)
                    .await;
            }
            assert_eq!(live.bans(), 1, "one author, one removal");
            let bans = lines(&live._dir.path().join("decision-audit.jsonl"))
                .into_iter()
                .filter(|d| d["decided_action"] == "ban" && d["trigger"]["author_id"] == "PROVAAAA")
                .count();
            assert_eq!(
                bans, 1,
                "no second ban record for an author already removed"
            );
            assert_eq!(live.flood("PROVBBBB", 20, 10, &plain).await, Some(6));
            assert_eq!(
                live.flood("PROVCCCC", 40, 10, &plain).await,
                None,
                "cap reached"
            );
            assert!(alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached) > before);
        }

        /// Twelve messages from one key, all in flight when the threshold is
        /// crossed, make ONE removal and ONE "ban" record.
        #[tokio::test]
        async fn in_flight_messages_of_a_removed_key_write_one_ban_record() {
            let live = Live::new(&[("PROVAAAA", true)], false).await;
            live.after_silence();
            for n in 0..5 {
                live.send("PROVAAAA", n, &plain(n), n as i64, n as i64)
                    .await;
            }
            let jobs: Vec<_> = (5..17).map(|n| ("PROVAAAA", n, 5)).collect();
            live.together(&jobs).await;
            assert_eq!(live.bans(), 1);
            assert_eq!(live.ban_records("PROVAAAA"), 1);
        }

        /// Several authors crossing the threshold in the same instant cannot
        /// take more than the cap: the slot is reserved before the ban runs.
        #[tokio::test]
        async fn concurrent_authors_cannot_overshoot_the_cap() {
            let authors = ["PROVAAAA", "PROVBBBB", "PROVCCCC", "PROVDDDD", "PROVEEEE"];
            let rows: Vec<_> = authors.iter().map(|a| (*a, true)).collect();
            let mut live = Live::new(&rows, false).await;
            live.tweak(|c| c.limits.newcomer.fallback_bans_per_hour = 1);
            live.after_silence();
            for author in authors {
                for n in 0..5 {
                    live.send(author, n, &plain(n), n as i64, n as i64).await;
                }
            }
            let jobs: Vec<_> = authors.iter().map(|a| (*a, 5, 5)).collect();
            live.together(&jobs).await;
            assert_eq!(live.bans(), 1);
        }

        /// In shadow mode a failed second opinion plus a matching rule leaves
        /// exactly ONE decision record for that message (the would-ban), not
        /// the fallback's and then the caller's.
        #[tokio::test]
        async fn shadow_mode_writes_one_record_when_the_second_opinion_fails() {
            let mut live = Live::build(&[("PROVAAAA", true)], false, true).await;
            live.tweak(|c| c.service.mode = Mode::Shadow);
            live.after_silence();
            for n in 0..6 {
                live.send("PROVAAAA", n, &plain(n), n as i64, n as i64)
                    .await;
            }
            let last: Vec<_> = lines(&live._dir.path().join("decision-audit.jsonl"))
                .into_iter()
                .filter(|d| d["trigger"]["message_id"] == "PROVAAAA-5-5")
                .collect();
            assert_eq!(last.len(), 1, "{last:?}");
            assert_eq!(last[0]["classifier_model"], "newcomer-fallback");
            assert_eq!(live.bans(), 0);
        }

        /// When the second opinion fails after the first worked, the record of
        /// the fallback decision keeps what the first model said and what it
        /// cost, instead of dropping paid evidence.
        #[tokio::test]
        async fn a_failed_second_opinion_keeps_the_first_opinions_evidence() {
            let live = Live::build(&[("PROVAAAA", true)], false, true).await;
            live.after_silence();
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(6));
            let last: Vec<_> = lines(&live._dir.path().join("decision-audit.jsonl"))
                .into_iter()
                .filter(|d| d["trigger"]["message_id"] == "PROVAAAA-5-5")
                .collect();
            assert_eq!(last.len(), 1);
            assert_eq!(last[0]["classifier_prompt_tokens"], 10);
            assert_eq!(last[0]["classifier_completion_tokens"], 5);
            let reason = last[0]["classifier"]["reason"].as_str().unwrap();
            assert!(reason.contains("First opinion: Warn/Abuse"), "{reason}");
        }

        /// A ban that went out but whose outcome is unknown (the riverctl call
        /// failed after sending) may have removed the member: the cap slot is
        /// KEPT, so the next author hits the cap rather than being tried.
        #[tokio::test]
        async fn an_uncertain_ban_keeps_its_cap_slot() {
            let mut live = Live::new(&[("PROVAAAA", true), ("PROVBBBB", true)], false).await;
            live.tweak(|c| c.limits.newcomer.fallback_bans_per_hour = 1);
            std::fs::write(live.control.join("ban_after_send"), "").unwrap();
            live.after_silence();
            let before = alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached);
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(6));
            assert_eq!(live.flood("PROVBBBB", 20, 10, &plain).await, None);
            assert!(alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached) > before);
        }

        /// A ban that DEFINITELY did not happen (nothing was sent) gives the
        /// slot back.
        #[tokio::test]
        async fn a_ban_that_changed_nothing_gives_its_slot_back() {
            let mut live = Live::new(&[("PROVAAAA", true), ("PROVBBBB", true)], false).await;
            live.tweak(|c| c.limits.newcomer.fallback_bans_per_hour = 1);
            live.after_silence();
            std::fs::write(live.control.join("ban_preflight_refused"), "").unwrap();
            let before = alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached);
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(6));
            std::fs::remove_file(live.control.join("ban_preflight_refused")).unwrap();
            assert_eq!(live.flood("PROVBBBB", 20, 10, &plain).await, Some(6));
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::FallbackBanCapReached),
                before
            );
        }

        /// The cooldown suppresses only the ban. A cooling member's next
        /// abusive message is still classified (a decision is recorded and its
        /// other actions run); only the riverctl ban call is skipped.
        #[tokio::test]
        async fn a_cooling_member_is_still_classified_but_not_banned() {
            let live = Live::scripted(
                &[("FULLAAAA", false)],
                &["ban:abuse", "ban:abuse", "ban:abuse", "ban:abuse"],
            )
            .await;
            std::fs::write(live.control.join("ban_has_descendants"), "").unwrap();
            let decisions = || lines(&live._dir.path().join("decision-audit.jsonl")).len();
            live.send("FULLAAAA", 0, "buy cheap pills now at my site", 1, 1)
                .await;
            assert_eq!(live.bans(), 1, "the first message reached a refused ban");
            let after_first = decisions();
            live.send("FULLAAAA", 1, "buy cheap pills now at my site", 30, 30)
                .await;
            assert!(decisions() > after_first, "the next message is classified");
            assert_eq!(live.bans(), 1, "but no ban call is made");
        }

        /// A request-rate cap reached during a failure streak is a throttle,
        /// not a statement about the newcomer: the outage threshold (6) holds.
        #[tokio::test]
        async fn a_request_rate_cap_keeps_the_outage_threshold() {
            let mut live = Live::new(&[("PROVAAAA", true)], false).await;
            live.tweak(|c| {
                c.limits.requests_per_minute = 0;
                c.limits.newcomer.requests_per_minute = 0;
            });
            live.after_silence();
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(6));
        }

        /// The second-opinion pass failing is a failure with no verdict too:
        /// the first opinion worked, the second did not, and the author is
        /// still removed (and the message gets no contradicting record).
        #[tokio::test]
        async fn a_failed_second_opinion_still_runs_the_fallback() {
            let live = Live::build(&[("PROVAAAA", true)], false, true).await;
            live.after_silence();
            assert_eq!(live.flood("PROVAAAA", 0, 10, &plain).await, Some(6));
            let decisions = lines(&live._dir.path().join("decision-audit.jsonl"));
            let allowed_last = decisions
                .iter()
                .filter(|d| d["trigger"]["message_id"] == "PROVAAAA-5-5")
                .count();
            assert_eq!(
                allowed_last, 1,
                "one record for the removing message: {decisions:?}"
            );
        }

        /// A spent newcomer lane raises ITS alarm (the one the owner is paged
        /// on), not the general one, and the refusal keeps its type so the
        /// caller can tell exhaustion from a fault.
        #[test]
        fn a_spent_newcomer_lane_raises_the_newcomer_alarm_and_stays_downcastable() {
            use crate::alarm::AlarmKind;
            let rig = rig(Vec::new());
            let mut config = rig.config.clone();
            let ledger = BudgetLedger::open(&rig._dir.path().join("budget.redb")).unwrap();
            config.limits.newcomer.requests_per_hour = 1;
            config.limits.newcomer.requests_per_minute = 1;
            let general = alarm_count(AlarmKind::ModelRateLimited);
            let newcomer = alarm_count(AlarmKind::NewcomerBudgetExhausted);
            let lane = crate::budget::BudgetLane::Newcomer;
            reserve_in(
                lane,
                &config,
                &ledger,
                "r1",
                "a",
                100,
                ModelRole::Classifier,
            )
            .unwrap();
            let error = reserve_in(
                lane,
                &config,
                &ledger,
                "r2",
                "b",
                100,
                ModelRole::Classifier,
            )
            .unwrap_err();
            assert!(is_cap_denial(&error));
            assert!(alarm_count(AlarmKind::NewcomerBudgetExhausted) > newcomer);
            assert_eq!(alarm_count(AlarmKind::ModelRateLimited), general);
            // A different kind of failure is not exhaustion.
            assert!(!is_cap_denial(&anyhow::anyhow!("provider timed out")));
        }

        /// One chatty author passing the per-author limit is NOT the lane being
        /// spent: it must not say "newcomers are no longer screened" or page.
        #[test]
        fn one_authors_limit_does_not_raise_the_lane_exhaustion_alarm() {
            use crate::alarm::AlarmKind;
            let rig = rig(Vec::new());
            let mut config = rig.config.clone();
            let ledger = BudgetLedger::open(&rig._dir.path().join("budget.redb")).unwrap();
            config.limits.newcomer.requests_per_author_hour = 1;
            let lane = crate::budget::BudgetLane::Newcomer;
            let exhausted = alarm_count(AlarmKind::NewcomerBudgetExhausted);
            let limited = alarm_count(AlarmKind::ModelRateLimited);
            reserve_in(
                lane,
                &config,
                &ledger,
                "r1",
                "chatty",
                100,
                ModelRole::Classifier,
            )
            .unwrap();
            let error = reserve_in(
                lane,
                &config,
                &ledger,
                "r2",
                "chatty",
                100,
                ModelRole::Classifier,
            )
            .unwrap_err();
            assert!(is_cap_denial(&error), "still fails closed for that author");
            assert_eq!(alarm_count(AlarmKind::NewcomerBudgetExhausted), exhausted);
            assert!(alarm_count(AlarmKind::ModelRateLimited) > limited);
            // Another author is unaffected.
            reserve_in(
                lane,
                &config,
                &ledger,
                "r3",
                "other",
                100,
                ModelRole::Classifier,
            )
            .unwrap();
        }

        /// Only plain screening of an ordinary newcomer message is charged to
        /// the newcomer lane. Reports, join-notice name checks, flagged names
        /// and high-signal messages keep the general lane, so spending the
        /// newcomer lane cannot switch them off.
        #[test]
        fn only_plain_newcomer_screening_uses_the_newcomer_lane() {
            use crate::budget::BudgetLane::{General, Newcomer};
            let lane = |tier, report, join, high, flagged| {
                choose_model_lane(tier, report, join, high, flagged)
            };
            let p = TrustTier::Probationary;
            assert_eq!(lane(p, false, false, false, false), Newcomer);
            assert_eq!(lane(p, true, false, false, false), General, "report");
            assert_eq!(lane(p, false, true, false, false), General, "join notice");
            assert_eq!(lane(p, false, false, true, false), General, "high signal");
            assert_eq!(lane(p, false, false, false, true), General, "flagged name");
            for tier in [
                TrustTier::Regular,
                TrustTier::Established,
                TrustTier::Deputy,
            ] {
                assert_eq!(lane(tier, false, false, false, false), General);
            }
        }

        /// Source pins for the wiring the behavioural tests cannot reach: the
        /// reader loop (needs a live riverctl stream) and the full-member branch
        /// of the future-dated check (needs the whole message pipeline).
        #[test]
        fn alarm_and_future_dated_wiring_is_in_place() {
            let source = include_str!("runtime.rs");
            let production = source.split_once("mod tests").map(|(b, _)| b).unwrap();
            let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();
            // A full queue raises the dropped-event alarm.
            let full = squashed
                .find("TrySendError::Full(_))=>{")
                .expect("queue-full arm");
            assert!(
                squashed[full..full + 400].contains("AlarmKind::DroppedEvent"),
                "a dropped event must raise its alarm"
            );
            // The immediate ban is only for a provisional target; a full member
            // gets a log line and the existing warn-then-ban handling.
            let gate = squashed
                .find("iftarget.class==crate::river_action::BanTargetClass::Provisional{")
                .expect("the future-dated branch is keyed on the roster class");
            let ban = squashed[gate..]
                .find("future_dated_provisional(&config")
                .unwrap();
            let other = squashed[gate..].find("}else{tracing::warn!(").unwrap();
            assert!(
                ban < other,
                "the immediate ban sits in the provisional branch only"
            );
            assert!(
                !squashed[gate + other..gate + other + 400].contains("send_ban("),
                "full members get no immediate ban"
            );
        }

        /// Room events: the roster task as `run_moderator` spawns it, with a
        /// short settle and retry, fed what the reader sends it.
        #[allow(clippy::field_reassign_with_default)]
        mod room_events {
            use super::*;

            struct Events {
                live: Live,
                inputs: mpsc::UnboundedSender<RosterInput>,
                task: tokio::task::JoinHandle<()>,
                counters: Arc<PassCounters>,
            }

            impl Drop for Events {
                fn drop(&mut self) {
                    self.task.abort();
                }
            }

            fn rows(rows: &[(&str, bool)]) -> serde_json::Value {
                serde_json::Value::Array(
                    rows.iter()
                        .map(|(id, provisional)| {
                            serde_json::json!({"member_id": id, "nickname": id, "deputized_by": [],
                                "provisional": provisional, "verifying_key": format!("KEY{id}"),
                                "invited_by": (!provisional).then_some("OWNER001"),
                                "invited_by_verifying_key": (!provisional).then_some("KEYOWNER001")})
                        })
                        .collect(),
                )
            }

            async fn events(
                members: &[(&str, bool)],
                sponsor: Option<Arc<crate::sponsor::Sponsor>>,
            ) -> Events {
                events_tuned(
                    members,
                    sponsor,
                    std::time::Duration::from_secs(3600),
                    std::time::Duration::ZERO,
                    None,
                )
                .await
            }

            async fn events_tuned(
                members: &[(&str, bool)],
                sponsor: Option<Arc<crate::sponsor::Sponsor>>,
                confirm_after: std::time::Duration,
                sweep_min_interval: std::time::Duration,
                deputy_reread: Option<std::time::Duration>,
            ) -> Events {
                let mut tuning = Tuning::default();
                tuning.confirm_after = confirm_after;
                tuning.passes.sweep_min_interval = sweep_min_interval;
                tuning.deputy_reread = deputy_reread;
                events_with(members, sponsor, tuning).await
            }

            /// Test timings: everything fast, and nothing periodic unless a
            /// test asks for it.
            #[derive(Clone, Copy)]
            struct Tuning {
                confirm_after: std::time::Duration,
                repair_min_interval: std::time::Duration,
                deputy_reread: Option<std::time::Duration>,
                passes: PassTiming,
            }

            impl Default for Tuning {
                fn default() -> Self {
                    Self {
                        confirm_after: std::time::Duration::from_secs(3600),
                        repair_min_interval: std::time::Duration::ZERO,
                        deputy_reread: None,
                        passes: PassTiming {
                            sweep_min_interval: std::time::Duration::ZERO,
                            retry_min: std::time::Duration::from_millis(50),
                            retry_max: std::time::Duration::from_millis(200),
                            retract_follow_up: std::time::Duration::from_secs(3600),
                        },
                    }
                }
            }

            async fn events_with(
                members: &[(&str, bool)],
                sponsor: Option<Arc<crate::sponsor::Sponsor>>,
                tuning: Tuning,
            ) -> Events {
                let live = Live::new(members, false).await;
                let (inputs, receiver) = mpsc::unbounded_channel();
                let feedback = inputs.downgrade();
                let counters = Arc::new(PassCounters::default());
                let task = tokio::spawn(
                    RosterEvents {
                        config: live.config.clone(),
                        roster: live.roster.clone(),
                        state: live.state.clone(),
                        members: live.members.clone(),
                        sponsor,
                        settle: std::time::Duration::from_millis(20),
                        retry_min: std::time::Duration::from_millis(50),
                        retry_max: std::time::Duration::from_millis(200),
                        confirm_after: tuning.confirm_after,
                        repair_min_interval: tuning.repair_min_interval,
                        passes: tuning.passes,
                        counters: counters.clone(),
                        deputy_reread: tuning.deputy_reread,
                    }
                    .run(
                        receiver,
                        feedback,
                        crate::river_action::RosterSnapshot::default(),
                    ),
                );
                Events {
                    live,
                    inputs,
                    task,
                    counters,
                }
            }

            impl Events {
                fn send(&self, json: serde_json::Value) {
                    let line = serde_json::to_vec(&json).unwrap();
                    let RoomEvent::Change(change) =
                        crate::river_stream::parse_event(&line, Utc::now()).unwrap()
                    else {
                        panic!("not a room change");
                    };
                    self.inputs.send(RosterInput::Change(change)).unwrap();
                }
                fn resync(&self) {
                    self.inputs.send(RosterInput::Resync).unwrap();
                }
                fn set_rows(&self, rows: serde_json::Value) {
                    std::fs::write(
                        self.live.control.join("members.json"),
                        serde_json::to_vec(&rows).unwrap(),
                    )
                    .unwrap();
                }
                fn calls(&self, needle: &str) -> usize {
                    std::fs::read_to_string(self.live.control.join("calls.log"))
                        .unwrap_or_default()
                        .lines()
                        .filter(|l| l.contains(needle))
                        .count()
                }
                async fn until(&self, what: &str, done: impl Fn(&Self, &RoomRoster) -> bool) {
                    tokio::time::timeout(std::time::Duration::from_secs(20), async {
                        loop {
                            let roster = self.live.roster.read().await.clone();
                            if done(self, &roster) {
                                return;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
                }
                /// Long enough for a settled batch and its spawned pass.
                fn retracts(&self) -> usize {
                    self.counters
                        .retract
                        .load(std::sync::atomic::Ordering::SeqCst)
                }
                fn rebans(&self) -> usize {
                    self.counters
                        .reban
                        .load(std::sync::atomic::Ordering::SeqCst)
                }
                /// Wait for `count` to reach `at_least`, failing after 20 s.
                async fn until_count(
                    &self,
                    what: &str,
                    count: impl Fn(&Self) -> usize,
                    at_least: usize,
                ) {
                    tokio::time::timeout(std::time::Duration::from_secs(20), async {
                        while count(self) < at_least {
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("{what}: never reached {at_least}"));
                }
                async fn until_calls(&self, needle: &str, at_least: usize, what: &str) {
                    tokio::time::timeout(std::time::Duration::from_secs(20), async {
                        while self.calls(needle) < at_least {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("{what}: {needle} never reached {at_least}"));
                }
                async fn quiet(&self) {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
            }

            fn joined(id: &str, how: &str, provisional: bool) -> serde_json::Value {
                serde_json::json!({"type": "member_added", "room": OWNER, "member": id,
                    "member_verifying_key": format!("KEY{id}"), "nickname": id, "how": how,
                    "provisional": provisional,
                    "invited_by": (!provisional).then_some("OWNER001"),
                    "invited_by_verifying_key": (!provisional).then_some("KEYOWNER001")})
            }

            fn removed(id: &str, reason: &str, provisional: bool) -> serde_json::Value {
                serde_json::json!({"type": "member_removed", "room": OWNER, "member": id,
                    "member_verifying_key": format!("KEY{id}"), "nickname": id,
                    "provisional": provisional, "reason": reason})
            }

            fn ban(kind: &str, id: &str) -> serde_json::Value {
                ban_with(kind, id, true)
            }

            fn ban_with(kind: &str, id: &str, effective: bool) -> serde_json::Value {
                serde_json::json!({"type": kind, "room": OWNER, "ban_id": format!("ban-{id}"),
                    "banned_member": id, "banned_member_verifying_key": format!("KEY{id}"),
                    "banned_by": "OWNER001", "banned_by_verifying_key": "KEYOWNER001",
                    "banned_at": "2026-12-06T00:00:00Z", "provisional": true,
                    "effective": effective})
            }

            fn renamed(id: &str, from: &str, to: &str) -> serde_json::Value {
                serde_json::json!({"type": "nickname_changed", "room": OWNER, "member": id,
                    "member_verifying_key": format!("KEY{id}"), "previous_nickname": from,
                    "nickname": to})
            }

            /// The roster is read in full once per (re)connect and kept from
            /// events in between: joins, renames and removals reach the shared
            /// roster with no further `member list` call.
            #[tokio::test]
            async fn events_keep_the_roster_with_one_read_per_connect() {
                let events = events(&[("FULLAAAA", false)], None).await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                assert_eq!(events.calls("member list"), 1);

                events.send(joined("NEWBBBBB", "invited", false));
                events.send(joined("POWCCCCC", "proof_of_work", true));
                events.send(renamed("FULLAAAA", "FULLAAAA", "Renamed"));
                events
                    .until("the changes", |_, r| {
                        r.label_of_key.contains_key("KEYNEWBBBBB")
                            && r.provisional_ids.contains("POWCCCCC")
                            && r.nicknames.contains(&("FULLAAAA".into(), "Renamed".into()))
                    })
                    .await;
                events.send(removed("NEWBBBBB", "pruned", false));
                events
                    .until("the removal", |_, r| {
                        !r.label_of_key.contains_key("KEYNEWBBBBB")
                    })
                    .await;
                events.quiet().await;
                assert_eq!(events.calls("member list"), 1, "no re-read on events");

                // The rename reached the name registry at once, as a rename.
                let held = events
                    .live
                    .state
                    .nickname_holding(OWNER, "KEYFULLAAAA")
                    .unwrap()
                    .expect("recorded");
                assert_eq!(held.comparable, crate::impersonation::comparable("Renamed"));
                assert!(held
                    .earlier_names
                    .iter()
                    .any(|(name, _, _)| *name == crate::impersonation::comparable("FULLAAAA")));

                // A reconnect reads the room again; a member who left while
                // the stream was down is gone, and a change after the resync
                // applies on top of it.
                events.set_rows(rows(&[("FULLAAAA", false)]));
                events.resync();
                events.send(joined("LATEDDDD", "invited", false));
                events
                    .until("the second resync", |_, r| {
                        !r.provisional_ids.contains("POWCCCCC")
                            && r.label_of_key.contains_key("KEYLATEDDDD")
                    })
                    .await;
                assert_eq!(events.calls("member list"), 2);
            }

            /// A change queued before a resync is superseded by it: the read
            /// is what the room says.
            #[tokio::test]
            async fn a_resync_supersedes_changes_queued_before_it() {
                let events = events(&[("FULLAAAA", false)], None).await;
                events.send(joined("GHOSTEEE", "invited", false));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                events.quiet().await;
                assert!(!events
                    .live
                    .roster
                    .read()
                    .await
                    .label_of_key
                    .contains_key("KEYGHOSTEEE"));
            }

            /// A failed resync keeps the last roster, applies changes to it,
            /// and is retried until a read succeeds.
            #[tokio::test]
            async fn a_failed_resync_is_retried_and_changes_still_apply() {
                let events = events(&[("FULLAAAA", false)], None).await;
                std::fs::write(events.live.control.join("members_fail"), "2").unwrap();
                events.resync();
                events.send(joined("NEWBBBBB", "invited", false));
                events
                    .until("the change on the old roster", |_, r| {
                        r.label_of_key.contains_key("KEYNEWBBBBB")
                    })
                    .await;
                events
                    .until("a retried resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                assert_eq!(events.calls("member list"), 3, "two failures, then a read");
            }

            /// A provisional key the bot banned comes back (its ban fell off
            /// the capped list and it re-joined by proof of work): the join
            /// event re-bans it, without waiting for anything else.
            #[tokio::test]
            async fn a_banned_key_that_rejoins_is_rebanned_on_its_join() {
                let events = events(&[("FULLAAAA", false)], None).await;
                seed_banned_in(&events.live.state, "PROVAAAA", Duration::minutes(30));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                events.quiet().await;
                assert_eq!(events.calls("member ban"), 0, "not listed: nothing to do");
                // The room now lists it (the ban path reads the room fresh).
                events.set_rows(rows(&[("FULLAAAA", false), ("PROVAAAA", true)]));
                events.send(ban("ban_removed", "PROVAAAA"));
                events.send(joined("PROVAAAA", "proof_of_work", true));
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while events.calls("member ban") == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "not re-banned: {}",
                        std::fs::read_to_string(events.live.control.join("calls.log")).unwrap()
                    )
                });
                assert_eq!(events.calls("member ban"), 1);
            }

            /// A ban made by anyone (here by hand: the bot did not make it)
            /// arrives as `ban_added` and `member_removed`; the ban list is
            /// read and the bot's standing notice to the member comes down. A
            /// rename alone reads no ban list.
            #[tokio::test]
            async fn a_ban_event_retracts_replies_to_the_banned_member() {
                let events = events(&[("FULLAAAA", false), ("BADBBBBB", false)], None).await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYBADBBBBB")
                    })
                    .await;
                events
                    .until_count("the resync's retraction", Events::retracts, 1)
                    .await;
                let bans_read = events.calls("debug bans");
                assert_eq!(bans_read, 1, "the resync reads the ban list once");
                events.send(renamed("FULLAAAA", "FULLAAAA", "Other"));
                events
                    .until("the rename", |_, r| {
                        r.nicknames.contains(&("FULLAAAA".into(), "Other".into()))
                    })
                    .await;
                events.quiet().await;
                assert_eq!(events.calls("debug bans"), bans_read, "a rename reads none");

                events
                    .live
                    .state
                    .reserve_name_notice(&crate::state::NameNotice {
                        room_owner: OWNER.into(),
                        member_id: "BADBBBBB".into(),
                        warned_name: "bad".into(),
                        target_message_id: "target".into(),
                        notice_message_id: Some("notice-bad".into()),
                        noticed_at: Utc::now(),
                        decision_id: "d".into(),
                        sent: true,
                        seen: false,
                        posted_at: Some(Utc::now()),
                        renewals: 0,
                        category: None,
                    })
                    .unwrap();
                // A ban that is on the list but has not removed anyone (the
                // member is still listed): nothing is retracted.
                std::fs::write(
                    events.live.control.join("bans.json"),
                    serde_json::to_vec(&serde_json::json!([{"banned_user_id": "BADBBBBB",
                        "provisional": false, "enforcement": "enforcing"}]))
                    .unwrap(),
                )
                .unwrap();
                events.send(ban("ban_added", "BADBBBBB"));
                // The pass has run to the end, not merely read the list.
                events
                    .until_count("the ban's retraction", Events::retracts, 2)
                    .await;
                assert!(events.calls("debug bans") > bans_read, "the list was read");
                assert_eq!(events.calls("message delete"), 0, "still listed: kept");
                // The removal follows: now it comes down.
                events.send(removed("BADBBBBB", "banned", false));
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while events.calls("message delete notice-bad") == 0
                        && events.calls("notice-bad") == 0
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the notice is retracted");
                assert!(events
                    .live
                    .state
                    .name_notice(OWNER, "BADBBBBB")
                    .unwrap()
                    .is_none());
            }

            /// Sponsor sweeps follow the room changes that can change their
            /// answer (a removal frees a place under the cap), not renames,
            /// and run once per settled batch.
            #[tokio::test]
            async fn a_removal_runs_a_sponsor_sweep_and_a_rename_does_not() {
                let live_for_sponsor = Live::new(&[], false).await;
                let sponsor = test_sponsor(&live_for_sponsor);
                let events = events(
                    &[("FULLAAAA", false), ("GONEBBBB", false)],
                    Some(sponsor.clone()),
                )
                .await;
                events.resync();
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while sponsor.sweeps_completed() < 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the resync sweeps");
                events.send(renamed("FULLAAAA", "FULLAAAA", "Other"));
                events.send(joined("NEWCCCCC", "invited", false));
                events.quiet().await;
                assert_eq!(
                    sponsor.sweeps_completed(),
                    1,
                    "no sweep for a rename or a join"
                );
                events.send(removed("GONEBBBB", "pruned", false));
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while sponsor.sweeps_completed() < 2 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("a removal sweeps");
                events.quiet().await;
                assert_eq!(sponsor.sweeps_completed(), 2);
            }

            /// A burst of removals (a full public room prunes one per join) is
            /// one sweep per interval, not one per batch.
            #[tokio::test]
            async fn a_burst_of_removals_costs_one_sweep_per_interval() {
                let live_for_sponsor = Live::new(&[], false).await;
                let sponsor = test_sponsor(&live_for_sponsor);
                let events = events_tuned(
                    &[("FULLAAAA", false)],
                    Some(sponsor.clone()),
                    std::time::Duration::from_secs(3600),
                    std::time::Duration::from_secs(4),
                    None,
                )
                .await;
                let until_sweeps = |n: u64| {
                    let sponsor = sponsor.clone();
                    async move {
                        tokio::time::timeout(std::time::Duration::from_secs(20), async {
                            while sponsor.sweeps_completed() < n {
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            }
                        })
                        .await
                        .unwrap_or_else(|_| panic!("sweep {n} never ran"));
                    }
                };
                events.resync();
                until_sweeps(1).await;
                for n in 0..5 {
                    events.send(removed(&format!("GONE{n}AAA"), "pruned", true));
                    // Each in its own batch.
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                }
                // Well inside the interval: still the one sweep.
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                assert_eq!(
                    sponsor.sweeps_completed(),
                    1,
                    "no sweep inside the interval"
                );
                // At its end, the five requests run as one sweep, and no more.
                until_sweeps(2).await;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                assert_eq!(sponsor.sweeps_completed(), 2);
            }

            /// A change the stream's baseline missed (it read the room before
            /// the resync did) is repaired by the one confirming read, and the
            /// confirming read is not repeated.
            #[tokio::test]
            async fn the_confirming_read_repairs_a_change_the_stream_missed() {
                let events = events_tuned(
                    &[("FULLAAAA", false)],
                    None,
                    std::time::Duration::from_millis(400),
                    std::time::Duration::ZERO,
                    None,
                )
                .await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                // The room gained a member no event will report.
                events.set_rows(rows(&[("FULLAAAA", false), ("MISSEDBB", false)]));
                events
                    .until("the confirming read", |_, r| {
                        r.label_of_key.contains_key("KEYMISSEDBB")
                    })
                    .await;
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                assert_eq!(
                    events.calls("member list"),
                    2,
                    "one confirming read per connect"
                );
            }

            /// A confirming read that lists the same members, in River's order
            /// rather than the order events added them, asks for no passes.
            #[tokio::test]
            async fn a_confirming_read_that_agrees_does_no_work() {
                let events = events_tuned(
                    &[("FULLAAAA", false)],
                    None,
                    std::time::Duration::from_millis(1500),
                    std::time::Duration::ZERO,
                    None,
                )
                .await;
                events.set_rows(rows(&[("FULLAAAA", false)]));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                events.quiet().await;
                // The join the stream reports is also in the room's own list,
                // ahead of the member already there.
                events.set_rows(rows(&[("JOINEDBB", false), ("FULLAAAA", false)]));
                events.send(joined("JOINEDBB", "invited", false));
                events
                    .until("the join", |_, r| {
                        r.label_of_key.contains_key("KEYJOINEDBB")
                    })
                    .await;
                events.quiet().await;
                assert_eq!(
                    events.calls("member list"),
                    1,
                    "the confirm is still to come"
                );
                // The join's own re-ban pass reads the ban list; count after it.
                let bans_before = events.calls("bans");
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while events.calls("member list") < 2 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the confirming read");
                events.quiet().await;
                assert_eq!(
                    events.calls("bans"),
                    bans_before,
                    "an agreeing confirm reads no ban list"
                );
            }

            /// A member held back at their join (no nickname record) was not
            /// visible to that join's re-ban pass; listing them runs it again.
            #[test]
            fn listing_a_held_back_member_runs_the_reban_pass() {
                let line = serde_json::to_vec(&renamed("QUIETBBB", "", "Quiet")).unwrap();
                let RoomEvent::Change(change) =
                    crate::river_stream::parse_event(&line, Utc::now()).unwrap()
                else {
                    panic!("not a room change");
                };
                let mut plain = RosterWork::default();
                plain.note(
                    &change,
                    crate::river_action::RosterApplied {
                        changed: true,
                        ..Default::default()
                    },
                );
                assert!(!plain.reban, "a rename alone does not re-ban");
                let mut listed = RosterWork::default();
                listed.note(
                    &change,
                    crate::river_action::RosterApplied {
                        changed: true,
                        listed: true,
                        unknown_member: false,
                    },
                );
                assert!(listed.reban);
            }

            /// TEMPORARY STOPGAP (`DEPUTY_REREAD_STOPGAP`): with no deputy
            /// events, grants are re-read on a timer. A grant revoked while
            /// its granter stays in the room loses its standing within one
            /// interval, and one made is picked up, with no full set of passes.
            /// The same read is the drift detector: a member it lists that no
            /// event reported is taken, with the passes a resync runs, while
            /// a key an event changed keeps what the event said.
            #[tokio::test]
            async fn the_deputy_reread_stopgap_revokes_grants_and_detects_drift() {
                let mut tuning = Tuning::default();
                tuning.deputy_reread = Some(std::time::Duration::from_millis(300));
                let events = events_with(&[("FULLAAAA", false)], None, tuning).await;
                let row = |id: &str, nickname: &str, deputized_by: &[&str]| {
                    serde_json::json!({"member_id": id, "nickname": nickname,
                        "deputized_by": deputized_by, "provisional": false,
                        "verifying_key": format!("KEY{id}"), "invited_by": "OWNER001",
                        "invited_by_verifying_key": "KEYOWNER001"})
                };
                events.set_rows(serde_json::json!([
                    row("DEPUTYAA", "DEPUTYAA", &["OWNER001"]),
                    row("FULLAAAA", "FULLAAAA", &[]),
                ]));
                events.resync();
                events
                    .until("the resync", |_, r| r.deputies.contains("DEPUTYAA"))
                    .await;
                events.quiet().await;
                let bans = events.calls("debug bans");
                // The owner (who stays) revokes DEPUTYAA and deputizes
                // FULLAAAA. Nothing else changes.
                events.set_rows(serde_json::json!([
                    row("DEPUTYAA", "DEPUTYAA", &[]),
                    row("FULLAAAA", "FULLAAAA", &["OWNER001"]),
                ]));
                events
                    .until("the re-read", |_, r| {
                        !r.deputies.contains("DEPUTYAA") && r.deputies.contains("FULLAAAA")
                    })
                    .await;
                let roster = events.live.roster.read().await.clone();
                assert!(roster.deputy_keys.contains("KEYFULLAAAA"));
                assert!(!roster.deputy_keys.contains("KEYDEPUTYAA"));
                events.quiet().await;
                assert_eq!(
                    events.calls("debug bans"),
                    bans,
                    "a deputy-only change runs no retraction pass"
                );

                // An event renames FULLAAAA; the room then also lists a member
                // no event reported, while still showing FULLAAAA's old name
                // (a read served from an older copy).
                events.send(renamed("FULLAAAA", "FULLAAAA", "Renamed"));
                events
                    .until("the rename", |_, r| {
                        r.nicknames.contains(&("FULLAAAA".into(), "Renamed".into()))
                    })
                    .await;
                events.set_rows(serde_json::json!([
                    row("DEPUTYAA", "DEPUTYAA", &[]),
                    row("FULLAAAA", "FULLAAAA", &["OWNER001"]),
                    row("LATEBBBB", "LATEBBBB", &[]),
                ]));
                events
                    .until("the drift", |_, r| {
                        r.label_of_key.contains_key("KEYLATEBBBB")
                    })
                    .await;
                let roster = events.live.roster.read().await.clone();
                assert!(
                    roster
                        .nicknames
                        .contains(&("FULLAAAA".into(), "Renamed".into())),
                    "the older read does not undo the rename"
                );
                assert!(roster.deputies.contains("FULLAAAA"));
                events
                    .until_calls("debug bans", bans + 1, "drift runs the full passes")
                    .await;
            }

            /// A re-ban that fails is retried on a backoff, with no room event
            /// and no resync: the old poll was this pass's retry.
            #[tokio::test]
            async fn a_failed_reban_is_retried() {
                let events = events(&[("FULLAAAA", false)], None).await;
                seed_banned_in(&events.live.state, "PROVAAAA", Duration::minutes(30));
                events.set_rows(rows(&[("FULLAAAA", false), ("PROVAAAA", true)]));
                let control = events.live.control.clone();
                std::fs::write(control.join("ban_getroom_timeout"), "").unwrap();
                events.resync();
                events
                    .until_count("the first re-ban pass", Events::rebans, 1)
                    .await;
                assert!(events.calls("member ban") >= 1, "it tried");
                let reads = events.calls("member list");
                std::fs::remove_file(control.join("ban_getroom_timeout")).unwrap();
                events.until_count("the retry", Events::rebans, 2).await;
                events
                    .until_calls("member ban", 2, "the retry sends the ban again")
                    .await;
                assert_eq!(
                    events.retracts(),
                    1,
                    "the retry is the re-ban pass alone, not a resync"
                );
                let _ = reads;
            }

            /// More banned keys back than one pass takes all get re-banned:
            /// the pass reports the rest undone and runs again.
            #[tokio::test]
            async fn more_rebans_than_one_pass_takes_all_drain() {
                let events = events(&[("FULLAAAA", false)], None).await;
                let ids: Vec<String> = (0..MAX_REBANS_PER_SWEEP + 2)
                    .map(|n| format!("PROV{n:04}"))
                    .collect();
                for id in &ids {
                    seed_banned_in(&events.live.state, id, Duration::minutes(30));
                }
                let mut listed: Vec<(&str, bool)> = vec![("FULLAAAA", false)];
                listed.extend(ids.iter().map(|id| (id.as_str(), true)));
                events.set_rows(rows(&listed));
                events.resync();
                events
                    .until_calls("member ban", ids.len(), "every key re-banned")
                    .await;
                // The last ban is sent inside the second pass, which counts
                // only when it ends: wait for that, never read it at once.
                events.until_count("a second pass", Events::rebans, 2).await;
            }

            /// A retraction pass whose ban-list read fails runs again.
            #[tokio::test]
            async fn a_failed_ban_list_read_is_retried() {
                let events = events(&[("FULLAAAA", false)], None).await;
                std::fs::write(events.live.control.join("bans_fail"), "1").unwrap();
                events.resync();
                events.until_count("the retry", Events::retracts, 2).await;
                events
                    .until_calls("debug bans", 2, "the ban list is read again")
                    .await;
            }

            /// A retraction a ban asked for runs once more a while later, for
            /// a reply that was still in flight when the ban landed, and only
            /// once.
            #[tokio::test]
            async fn a_ban_retraction_runs_once_more_later() {
                let mut tuning = Tuning::default();
                tuning.passes.retract_follow_up = std::time::Duration::from_millis(300);
                let events = events_with(&[("FULLAAAA", false)], None, tuning).await;
                events.resync();
                // The resync's own retraction and its follow-up.
                events
                    .until_count("the resync's passes", Events::retracts, 2)
                    .await;
                events.send(ban("ban_added", "BADBBBBB"));
                events
                    .until_count("the ban's pass", Events::retracts, 3)
                    .await;
                events
                    .until_count("its follow-up", Events::retracts, 4)
                    .await;
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                assert_eq!(events.retracts(), 4, "one follow-up, not a cycle");
            }

            /// A merged read (here the confirming one) served from an older
            /// copy of the room cannot drop a member an event added, nor
            /// restore one an event removed. It still takes deputy grants.
            #[tokio::test]
            async fn an_older_read_cannot_undo_an_event() {
                let events = events_tuned(
                    &[("FULLAAAA", false)],
                    None,
                    std::time::Duration::from_millis(300),
                    std::time::Duration::ZERO,
                    None,
                )
                .await;
                events.set_rows(rows(&[("FULLAAAA", false), ("GONEBBBB", false)]));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                events.send(joined("BACKCCCC", "proof_of_work", true));
                events.send(removed("GONEBBBB", "pruned", false));
                events
                    .until("the events", |_, r| {
                        r.provisional_keys.contains("KEYBACKCCCC")
                            && !r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                // The older copy: no BACKCCCC, GONEBBBB still there, and a
                // deputy grant to FULLAAAA as a marker that it was merged.
                events.set_rows(serde_json::json!([
                    {"member_id": "FULLAAAA", "nickname": "FULLAAAA",
                     "deputized_by": ["OWNER001"], "provisional": false,
                     "verifying_key": "KEYFULLAAAA", "invited_by": "OWNER001",
                     "invited_by_verifying_key": "KEYOWNER001"},
                    {"member_id": "GONEBBBB", "nickname": "GONEBBBB", "deputized_by": [],
                     "provisional": false, "verifying_key": "KEYGONEBBBB",
                     "invited_by": "OWNER001", "invited_by_verifying_key": "KEYOWNER001"}
                ]));
                events
                    .until("the merged read", |_, r| r.deputies.contains("FULLAAAA"))
                    .await;
                let roster = events.live.roster.read().await.clone();
                assert!(roster.provisional_keys.contains("KEYBACKCCCC"));
                assert!(!roster.label_of_key.contains_key("KEYGONEBBBB"));
            }

            /// A resync that no longer lists a member starts their name
            /// claim's absence, as a reported removal does.
            #[tokio::test]
            async fn a_resync_notes_members_it_no_longer_lists() {
                let events = events(&[("FULLAAAA", false)], None).await;
                events.set_rows(rows(&[("FULLAAAA", false), ("GONEBBBB", false)]));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                events.set_rows(rows(&[("FULLAAAA", false)]));
                events.resync();
                events
                    .until("the second resync", |_, r| {
                        !r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                let state = &events.live.state;
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    while state
                        .nickname_holding(OWNER, "KEYGONEBBBB")
                        .unwrap()
                        .and_then(|held| held.missing_since)
                        .is_none()
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the departure is noted");
                let later =
                    Utc::now() + Duration::seconds(crate::state::ABSENCE_CONFIRM_SECONDS + 1);
                assert_eq!(state.confirm_departures(OWNER, later).unwrap(), 1);
            }

            /// Changes naming members the roster does not hold ask for a
            /// repair read, at most one per `repair_min_interval`.
            #[tokio::test]
            async fn repair_reads_are_rate_limited() {
                let mut tuning = Tuning::default();
                tuning.repair_min_interval = std::time::Duration::from_millis(1000);
                let events = events_with(&[("FULLAAAA", false)], None, tuning).await;
                events.set_rows(rows(&[("FULLAAAA", false)]));
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                for n in 0..3 {
                    events.send(renamed(&format!("GHOST{n}AA"), "", "x"));
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                }
                events
                    .until_calls("member list", 2, "the first repair read")
                    .await;
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                assert_eq!(
                    events.calls("member list"),
                    2,
                    "no second read inside the interval"
                );
                events
                    .until_calls("member list", 3, "the next, after it")
                    .await;
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                assert_eq!(events.calls("member list"), 3, "nothing more was asked for");
            }

            /// The rule table of `RosterWork::note`.
            #[test]
            fn each_room_change_asks_for_its_passes() {
                let change = |json: serde_json::Value| {
                    let line = serde_json::to_vec(&json).unwrap();
                    let RoomEvent::Change(change) =
                        crate::river_stream::parse_event(&line, Utc::now()).unwrap()
                    else {
                        panic!("not a room change");
                    };
                    change
                };
                let work = |changes: &[serde_json::Value]| {
                    let mut work = RosterWork::default();
                    for json in changes {
                        work.note(
                            &change(json.clone()),
                            crate::river_action::RosterApplied::default(),
                        );
                    }
                    work
                };
                let config = |field: &str| {
                    serde_json::json!({"type": "config_changed", "room": OWNER,
                        "changed": [field]})
                };
                // (changes, retract, reban, sweep, admission)
                let table: Vec<(Vec<serde_json::Value>, bool, bool, bool, bool)> = vec![
                    (vec![ban("ban_added", "BADBBBBB")], true, false, true, false),
                    (
                        vec![ban_with("ban_added", "BADBBBBB", false)],
                        true,
                        false,
                        true,
                        false,
                    ),
                    (
                        vec![removed("GONEBBBB", "pruned", false)],
                        false,
                        false,
                        true,
                        false,
                    ),
                    (
                        vec![removed("GONEBBBB", "banned", false)],
                        true,
                        false,
                        true,
                        false,
                    ),
                    (
                        vec![
                            ban("ban_added", "BADBBBBB"),
                            removed("BADBBBBB", "banned", false),
                        ],
                        true,
                        false,
                        true,
                        false,
                    ),
                    (
                        vec![ban("ban_removed", "BADBBBBB")],
                        false,
                        true,
                        false,
                        false,
                    ),
                    (
                        vec![joined("NEWCCCCC", "invited", false)],
                        false,
                        true,
                        false,
                        false,
                    ),
                    (vec![config("max_members")], false, false, true, false),
                    (vec![config("public_admission")], false, false, false, true),
                    (vec![config("name")], false, false, false, false),
                    (
                        vec![renamed("FULLAAAA", "a", "b")],
                        false,
                        false,
                        false,
                        false,
                    ),
                ];
                for (changes, retract, reban, sweep, admission) in table {
                    let got = work(&changes);
                    assert_eq!(
                        (got.retract, got.reban, got.sweep, got.admission_changed),
                        (retract, reban, sweep, admission),
                        "{changes:?}"
                    );
                }
                // Departures and nickname reports.
                let both = work(&[
                    ban("ban_added", "BADBBBBB"),
                    removed("BADBBBBB", "banned", false),
                ]);
                assert_eq!(both.departed, vec!["KEYBADBBBBB".to_owned()]);
                assert_eq!(work(&[renamed("FULLAAAA", "a", "b")]).nicknames.len(), 1);
                let keyless = work(&[serde_json::json!({"type": "nickname_changed",
                    "room": OWNER, "member": "FULLAAAA", "member_verifying_key": null,
                    "previous_nickname": "a", "nickname": "b"})]);
                assert_eq!(
                    keyless,
                    RosterWork::default(),
                    "a keyless rename asks for nothing"
                );
            }

            /// The clock-driven loop ends a departed member's claim once the
            /// confirm time has passed.
            #[tokio::test]
            async fn the_expiry_loop_ends_a_departed_members_claim() {
                let live = Live::new(&[("FULLAAAA", false)], false).await;
                let roster = crate::river_action::RosterSnapshot::from_member_list(
                    &serde_json::to_vec(&rows(&[("GONEBBBB", false)])).unwrap(),
                )
                .unwrap()
                .roster();
                record_roster_nicknames(&live.state, &live.members, OWNER, &roster).unwrap();
                let long_ago =
                    Utc::now() - Duration::seconds(crate::state::ABSENCE_CONFIRM_SECONDS + 60);
                assert!(live
                    .state
                    .note_member_departed(OWNER, "KEYGONEBBBB", long_ago)
                    .unwrap());
                let task = tokio::spawn(local_expiry_loop(
                    live.config.clone(),
                    live.state.clone(),
                    std::time::Duration::from_millis(20),
                ));
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    loop {
                        let held = live.state.nickname_holding(OWNER, "KEYGONEBBBB").unwrap();
                        if held.is_some_and(|held| held.comparable.is_empty()) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the claim ends");
                task.abort();
            }

            /// One connection: it starts with a resync; room changes go to the
            /// roster task in order (a foreign room's are dropped), messages to
            /// the moderation queue, an unreadable room change asks for a
            /// resync, and the end of the stream is a failure.
            #[tokio::test]
            async fn a_connection_routes_room_changes_and_messages() {
                crate::alarm::scoped();
                let message = r#"{"type":"message","message_id":"m1","room":"OWNERKEY","author":"a","nickname":"n","content":"hello","timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
                let mut join = joined("NEWCCCCC", "invited", false);
                join["room"] = serde_json::json!("OWNERKEY");
                let mut elsewhere = joined("ELSEDDDD", "invited", false);
                elsewhere["room"] = serde_json::json!("SOMEWHEREELSE");
                let lines = [
                    serde_json::to_string(&join).unwrap(),
                    message.to_owned(),
                    serde_json::to_string(&elsewhere).unwrap(),
                    r#"{"type":"member_removed","room":"OWNERKEY","member":"B"}"#.to_owned(),
                ];
                let input = lines.join("\n") + "\n";
                let mut stream = tokio::io::BufReader::new(input.as_bytes());
                let (sender, mut queue) = mpsc::channel::<Queued>(8);
                let (roster_inputs, mut roster) = mpsc::unbounded_channel();
                let end = pump_connection(
                    &mut stream,
                    1 << 20,
                    std::time::Duration::from_secs(5),
                    "OWNERKEY",
                    &sender,
                    &roster_inputs,
                    None,
                )
                .await;
                assert_eq!(end, ConnectionEnd::Failed, "end of stream");
                let mut got = Vec::new();
                while let Ok(input) = roster.try_recv() {
                    got.push(match input {
                        RosterInput::Resync => "resync".to_owned(),
                        RosterInput::Change(change) => format!("change:{}", change.kind()),
                        RosterInput::Read { .. } => "read".to_owned(),
                    });
                }
                assert_eq!(got, ["resync", "change:member_added", "resync"]);
                let Ok(Queued::Event(event)) = queue.try_recv() else {
                    panic!("the message was not queued");
                };
                assert!(matches!(event.event, RoomEvent::Message(_)));
                assert!(queue.try_recv().is_err(), "only the message is queued");
                assert_eq!(
                    crate::alarm::count(crate::alarm::AlarmKind::DroppedEvent),
                    1
                );
            }

            /// A full moderation queue drops a message (with an alarm), never
            /// a room change; a quiet stream ends as idle; a gone roster task
            /// ends the connection.
            #[tokio::test]
            async fn a_full_queue_never_drops_a_room_change() {
                crate::alarm::scoped();
                let message = r#"{"type":"message","message_id":"m1","room":"OWNERKEY","author":"a","nickname":"n","content":"hello","timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
                let mut join = joined("NEWCCCCC", "invited", false);
                join["room"] = serde_json::json!("OWNERKEY");
                let input = format!(
                    "{message}\n{message}\n{}\n",
                    serde_json::to_string(&join).unwrap()
                );
                let (client, mut server) = tokio::io::duplex(1 << 16);
                use tokio::io::AsyncWriteExt;
                server.write_all(input.as_bytes()).await.unwrap();
                let mut stream = tokio::io::BufReader::new(client);
                let (sender, _queue) = mpsc::channel::<Queued>(1);
                let (roster_inputs, mut roster) = mpsc::unbounded_channel();
                let end = pump_connection(
                    &mut stream,
                    1 << 20,
                    std::time::Duration::from_millis(200),
                    "OWNERKEY",
                    &sender,
                    &roster_inputs,
                    None,
                )
                .await;
                assert_eq!(end, ConnectionEnd::Idle, "the writer stays open: idle");
                assert!(matches!(roster.try_recv(), Ok(RosterInput::Resync)));
                assert!(matches!(roster.try_recv(), Ok(RosterInput::Change(_))));
                assert_eq!(
                    crate::alarm::count(crate::alarm::AlarmKind::DroppedEvent),
                    1
                );
                drop(roster);
                let mut empty = tokio::io::BufReader::new(&b""[..]);
                let end = pump_connection(
                    &mut empty,
                    1 << 20,
                    std::time::Duration::from_secs(5),
                    "OWNERKEY",
                    &sender,
                    &roster_inputs,
                    None,
                )
                .await;
                assert_eq!(end, ConnectionEnd::Closed, "no roster task: stop");
                drop(server);
            }

            /// The roster task ending is alarmed and becomes the error the
            /// service exits with.
            #[tokio::test]
            async fn a_stopped_roster_task_alarms_and_fails_the_service() {
                crate::alarm::scoped();
                let ended = tokio::spawn(async { panic!("boom") }).await;
                let error = roster_task_ended(ended);
                assert!(format!("{error}").contains("roster task stopped"));
                assert_eq!(
                    crate::alarm::count(crate::alarm::AlarmKind::RosterTaskStopped),
                    1
                );
            }

            /// The stopgap's switch: off exactly when the stream reports
            /// deputy grants.
            #[test]
            fn the_deputy_reread_runs_while_the_stream_lacks_deputies() {
                assert!(!crate::river_stream::streams_deputies());
                let code = squashed_code_only();
                assert!(code.contains(
                    "deputy_reread:(!crate::river_stream::streams_deputies()).then_some(DEPUTY_REREAD_STOPGAP),"
                ));
                assert_eq!(DEPUTY_REREAD_STOPGAP, std::time::Duration::from_secs(600));
            }

            /// A rename of a key the roster never saw join means it missed a
            /// change: the room is read again.
            #[tokio::test]
            async fn a_change_naming_an_unknown_member_reads_the_room() {
                let events = events(&[("FULLAAAA", false)], None).await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYFULLAAAA")
                    })
                    .await;
                events.quiet().await;
                assert_eq!(events.calls("member list"), 1);
                // An invited member who joined with no nickname record, missed
                // by the read (river#304), gets one.
                events.set_rows(rows(&[("FULLAAAA", false), ("QUIETBBB", false)]));
                events.send(renamed("QUIETBBB", "", "QUIETBBB"));
                events
                    .until("the read", |_, r| {
                        r.label_of_key.contains_key("KEYQUIETBBB")
                    })
                    .await;
                assert_eq!(events.calls("member list"), 2);
                // A rename of a member it holds reads nothing.
                events.send(renamed("FULLAAAA", "FULLAAAA", "Other"));
                events.quiet().await;
                assert_eq!(events.calls("member list"), 2);
            }

            /// A member the room reports removed and then added back keeps
            /// their claim to their name, even before their nickname record
            /// arrives.
            #[tokio::test]
            async fn a_member_who_returns_keeps_their_name() {
                let events = events(&[("FULLAAAA", false), ("BACKBBBB", false)], None).await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYBACKBBBB")
                    })
                    .await;
                events.quiet().await;
                events.send(removed("BACKBBBB", "pruned", false));
                events
                    .until("the removal", |_, r| {
                        !r.label_of_key.contains_key("KEYBACKBBBB")
                    })
                    .await;
                events.quiet().await;
                let state = &events.live.state;
                assert!(state
                    .nickname_holding(OWNER, "KEYBACKBBBB")
                    .unwrap()
                    .unwrap()
                    .missing_since
                    .is_some());
                // Back with no nickname record yet (river#304): no nickname
                // report reaches the registry, so only the join clears it.
                let mut back = joined("BACKBBBB", "invited", false);
                back["nickname"] = serde_json::Value::Null;
                events.send(back);
                events.quiet().await;
                assert!(state
                    .nickname_holding(OWNER, "KEYBACKBBBB")
                    .unwrap()
                    .unwrap()
                    .missing_since
                    .is_none());
                let later =
                    Utc::now() + Duration::seconds(crate::state::ABSENCE_CONFIRM_SECONDS + 1);
                assert_eq!(state.confirm_departures(OWNER, later).unwrap(), 0);
            }

            /// A removal the room reports ends the member's claim to their name
            /// once the confirm time passes on the clock, with no full read.
            #[tokio::test]
            async fn a_reported_removal_starts_the_name_claim_absence() {
                let events = events(&[("FULLAAAA", false), ("GONEBBBB", false)], None).await;
                events.resync();
                events
                    .until("the resync", |_, r| {
                        r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                events.quiet().await;
                events.send(removed("GONEBBBB", "pruned", false));
                events
                    .until("the removal", |_, r| {
                        !r.label_of_key.contains_key("KEYGONEBBBB")
                    })
                    .await;
                events.quiet().await;
                let state = &events.live.state;
                let held = state
                    .nickname_holding(OWNER, "KEYGONEBBBB")
                    .unwrap()
                    .unwrap();
                assert!(held.missing_since.is_some());
                let later =
                    Utc::now() + Duration::seconds(crate::state::ABSENCE_CONFIRM_SECONDS + 1);
                assert_eq!(state.confirm_departures(OWNER, later).unwrap(), 1);
                let ended = state
                    .nickname_holding(OWNER, "KEYGONEBBBB")
                    .unwrap()
                    .unwrap();
                assert_eq!(ended.comparable, "");
                let kept = state
                    .nickname_holding(OWNER, "KEYFULLAAAA")
                    .unwrap()
                    .unwrap();
                assert!(kept.missing_since.is_none());
            }
        }

        /// The reader asks for a resync on every connect, queued ahead of
        /// that connection's events; the main loop hands it and room changes
        /// to the roster task; the ten-minute poll is gone.
        #[test]
        fn the_reader_resyncs_on_every_connect_and_nothing_polls_the_room() {
            let code = squashed_code_only();
            let reader = code_between(&code, "asyncfnreader_loop(", "asyncfnsponsor_trigger_loop(");
            in_order(
                &reader,
                &[
                    "ensure_stream_events_supported(&config.river,true)",
                    "matchspawn_reader(",
                    "pump_connection(reader.stream(),",
                    "&sender,&roster_inputs,",
                ],
            );
            let run = code_between(&code, "pubasyncfnrun_moderator(", "fnroster_task_ended(");
            // The startup gate reaches the alarm sink: alarms are set up first.
            in_order(
                &run,
                &[
                    "crate::alarm::configure(",
                    "crate::alarm::set_hook(",
                    "ensure_stream_events_supported(&config.river,false).await?;",
                ],
            );
            // The reader feeds the roster task directly, and the main loop
            // stops the service if the roster task ends.
            assert!(run.contains("reader_loop(reader_config,sender,reader_roster_inputs)"));
            assert!(run.contains("ended=&mutroster_task=>{returnErr(roster_task_ended(ended));}"));
            // The roster task is the shared roster's one writer.
            let production_writes = code.matches(".roster.write()").count()
                + code.matches("roster.write().await").count();
            let task = code_between(&code, "implRosterEvents{", "fndeparted_between(");
            assert_eq!(
                production_writes,
                task.matches(".roster.write()").count()
                    + task.matches("roster.write().await").count(),
                "something other than the roster task writes the shared roster"
            );
            assert!(task.contains("self.roster.write().await"));
            assert!(!code.contains("roster_refresh_loop"));
            // The only timers left: the clock-driven expiry (local only) and
            // the sponsor re-check (local until someone qualifies).
            let expiry = code_between(
                &code,
                "asyncfnlocal_expiry_loop(",
                "asyncfnprocess_message(",
            );
            assert!(!expiry.contains("fetch_roster"));
            assert!(!expiry.contains("fetch_banned_ids"));
            let trigger = code_between(&code, "asyncfnsponsor_trigger_loop(", "fnsponsorable_key(");
            assert!(!trigger.contains("fetch_roster"));
        }

        fn set_bans(rig: &Rig, ids: &[&str]) {
            let json: Vec<_> = ids
                .iter()
                .map(|id| serde_json::json!({"banned_user_id": id, "provisional": true, "enforcement": "enforcing"}))
                .collect();
            std::fs::write(
                rig.control.join("bans.json"),
                serde_json::to_vec(&json).unwrap(),
            )
            .unwrap();
        }

        /// Record a ban as the bot would have, with an aged, settled marker.
        fn seed_banned(rig: &Rig, id: &str, age: Duration) {
            seed_banned_in(&rig.state, id, age);
        }

        fn seed_banned_in(state: &ModerationState, id: &str, age: Duration) {
            let key = format!("KEY{id}");
            let at = Utc::now() - age;
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: id.into(),
                verifying_key: Some(key.clone()),
                decision_id: format!("seed-{id}"),
                created_at: at,
            };
            assert_eq!(
                state.claim_provisional_ban(&pending, at, 30, 240).unwrap(),
                BanClaim::Claimed
            );
            state
                .record_banned_key(&crate::state::BannedKeyRecord {
                    room_owner: OWNER.into(),
                    member_id: id.into(),
                    verifying_key: Some(key),
                    decision_id: format!("seed-{id}"),
                    banned_at: at,
                    provisional: true,
                    invited_by: None,
                    invited_by_key: None,
                    cascade: false,
                })
                .unwrap();
        }

        async fn sweep_once(rig: &Rig) {
            let roster = crate::river_action::fetch_roster(&rig.config.river, OWNER)
                .await
                .unwrap();
            reban_fallen_off(&rig.config, &rig.state, &roster).await;
        }

        /// A provisional key the bot banned is listed again and its ban is not
        /// on the list: re-banned, without waiting for an offence.
        #[tokio::test]
        async fn the_sweep_rebans_a_provisional_key_that_came_back() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            sweep_once(&rig).await;
            assert_eq!(rig.calls_matching("member ban").len(), 1);
        }

        /// The ban is on the list (still landing, or enforced): nothing is sent.
        #[tokio::test]
        async fn the_sweep_leaves_a_key_whose_ban_is_on_the_list() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            set_bans(&rig, &["PROVAAAA"]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
        }

        /// A key that is now a FULL member (the owner unbanned, re-invited or
        /// sponsored it) is never re-banned, and its record is cleared.
        #[tokio::test]
        async fn the_sweep_never_rebans_a_full_member_and_clears_the_record() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", false)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_none());
        }

        /// An operator override wins: no re-ban, record cleared.
        #[tokio::test]
        async fn the_sweep_respects_an_operator_override() {
            let mut rig = rig(Vec::new());
            rig.config.policy.banned_key_overrides = vec!["KEYPROVAAAA".into()];
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig
                .state
                .banned_key(OWNER, "KEYPROVAAAA")
                .unwrap()
                .is_none());
        }

        #[tokio::test]
        async fn the_sweep_skips_protected_and_service_members() {
            let mut rig = rig(Vec::new());
            rig.config.room.protected_member_ids = vec!["PROVAAAA".into()];
            rig.config.room.service_member_ids = vec!["PROVBBBB".into()];
            set_members(&rig, &[("PROVAAAA", true), ("PROVBBBB", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            seed_banned(&rig, "PROVBBBB", Duration::minutes(30));
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
        }

        /// A claim that is still settling is not re-banned.
        #[tokio::test]
        async fn the_sweep_waits_for_the_settle_time() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::seconds(10));
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
        }

        /// The provisional budget holds across sweeps: a re-ban is a new send
        /// and counts, and the earlier send keeps its slot.
        #[tokio::test]
        async fn the_sweep_stays_inside_the_budget() {
            let mut rig = rig(Vec::new());
            rig.config.policy.provisional_bans_per_hour = 2;
            set_members(
                &rig,
                &[("PROVAAAA", true), ("PROVBBBB", true), ("PROVCCCC", true)],
            );
            for id in ["PROVAAAA", "PROVBBBB", "PROVCCCC"] {
                seed_banned(&rig, id, Duration::minutes(30));
            }
            // The three seeded claims already hold three budget rows, so the
            // hourly budget of 2 is spent: nothing more is sent.
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(crate::alarm::count(crate::alarm::AlarmKind::BanBudgetExhausted) > 0);
        }

        /// Add `n` more sent-and-dropped bans for the key: budget rows stay, the
        /// marker is released each time.
        fn add_sends(rig: &Rig, id: &str, n: usize) {
            for i in 0..n {
                let at = Utc::now() - Duration::minutes(20);
                let p = PendingBan {
                    room_owner: OWNER.into(),
                    member_id: id.into(),
                    verifying_key: Some(format!("KEY{id}")),
                    decision_id: format!("extra-{id}-{i}"),
                    created_at: at,
                };
                assert_eq!(
                    rig.state.claim_provisional_ban(&p, at, 30, 240).unwrap(),
                    BanClaim::Claimed
                );
                rig.state.release_claim_marker(&p).unwrap();
            }
        }

        /// One key is sent at most MAX_SENDS_PER_KEY_PER_DAY bans a day, however
        /// often it comes back, and reaching the cap alarms.
        #[tokio::test]
        async fn the_sweep_caps_sends_per_key() {
            let cap = crate::state::MAX_SENDS_PER_KEY_PER_DAY;
            // Under the cap: one more send goes out.
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            rig.state
                .release_claim_marker(
                    &rig.state
                        .pending_ban(OWNER, "KEYPROVAAAA")
                        .unwrap()
                        .unwrap(),
                )
                .unwrap();
            add_sends(&rig, "PROVAAAA", cap - 2);
            sweep_once(&rig).await;
            assert_eq!(rig.calls_matching("member ban").len(), 1);

            // At the cap: nothing more is sent, and it alarms.
            let rig = self::rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(30));
            rig.state
                .release_claim_marker(
                    &rig.state
                        .pending_ban(OWNER, "KEYPROVAAAA")
                        .unwrap()
                        .unwrap(),
                )
                .unwrap();
            add_sends(&rig, "PROVAAAA", cap - 1);
            sweep_once(&rig).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(crate::alarm::count(crate::alarm::AlarmKind::BanBudgetExhausted) > 0);
        }

        /// A claim under either marker form is seen by the readers that keep the
        /// bot from warning a member it is about to remove.
        #[tokio::test]
        async fn a_claim_is_seen_under_the_key_and_under_the_short_id() {
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            seed_banned(&rig, "PROVAAAA", Duration::minutes(1));
            assert!(
                member_has_ban_claim(&rig.config, &rig.state, OWNER, "PROVAAAA")
                    .await
                    .unwrap()
            );
            // A keyless claim (roster unreadable at the time) is found too.
            let keyless = PendingBan {
                room_owner: OWNER.into(),
                member_id: "SHORTONLY".into(),
                verifying_key: None,
                decision_id: "k".into(),
                created_at: Utc::now(),
            };
            rig.state
                .claim_provisional_ban(&keyless, Utc::now(), 30, 240)
                .unwrap();
            assert!(
                member_has_ban_claim(&rig.config, &rig.state, OWNER, "SHORTONLY")
                    .await
                    .unwrap()
            );
            assert!(
                !member_has_ban_claim(&rig.config, &rig.state, OWNER, "NOBODY")
                    .await
                    .unwrap()
            );
        }

        /// A full member's claim is never released because they are "still
        /// listed": the owner decides about full members.
        #[tokio::test]
        async fn a_full_members_claim_is_kept_even_when_still_listed() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("FULLAAAA", false)]);
            let old = Utc::now() - Duration::minutes(30);
            let pending = PendingBan {
                room_owner: OWNER.into(),
                member_id: "FULLAAAA".into(),
                verifying_key: Some("KEYFULLAAAA".into()),
                decision_id: "old".into(),
                created_at: old,
            };
            rig.state
                .claim_ban(&pending, old, Duration::seconds(0), 5, 20)
                .unwrap();
            let decision = severe_decision(&rig, "FULLAAAA");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(rig.calls_matching("member ban").is_empty());
        }

        fn future_message(skew: Duration) -> VerifiedMessage {
            let at = Utc::now();
            VerifiedMessage {
                message_id: format!("future-{}", skew.num_seconds()),
                room_owner: OWNER.into(),
                author_id: "PROVAAAA".into(),
                nickname: "n".into(),
                content: "hello".into(),
                author_claimed_at: at + skew,
                first_observed_at: at,
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: None,
            }
        }

        /// Between the skew bound and 24 h: alarmed and audit-recorded, never
        /// banned, however often. Beyond 24 h: banned at once.
        #[tokio::test]
        async fn a_wrong_clock_is_not_banned_but_a_far_date_is() {
            let rig2 = rig(Vec::new());
            let rig = rig(Vec::new());
            set_members(&rig, &[("PROVAAAA", true)]);
            let target =
                crate::river_action::resolve_ban_target(&rig.config.river, OWNER, "PROVAAAA").await;
            let two_hours = Duration::hours(2);
            let skew = two_hours.num_seconds();
            for expected in 1..=3 {
                assert!(
                    !future_dated_provisional(
                        &rig.config,
                        &rig.state,
                        &future_message(two_hours),
                        &target,
                        skew
                    )
                    .await
                );
                assert_eq!(
                    crate::alarm::count(crate::alarm::AlarmKind::FutureDatedNewcomer),
                    expected
                );
            }
            assert!(rig.calls_matching("member ban").is_empty());

            set_members(&rig2, &[("PROVAAAA", true)]);
            let target2 =
                crate::river_action::resolve_ban_target(&rig2.config.river, OWNER, "PROVAAAA")
                    .await;
            let far = Duration::days(365);
            assert!(
                future_dated_provisional(
                    &rig2.config,
                    &rig2.state,
                    &future_message(far),
                    &target2,
                    far.num_seconds()
                )
                .await
            );
            assert_eq!(rig2.calls_matching("member ban").len(), 1);
        }

        /// A ban the room did not keep WAS sent, so it must not refund its
        /// budget slot (that is `release_ban`'s job, for pre-send failures
        /// only). With an hourly budget of 2, the failed send and its retry fill
        /// it, and the next member cannot be banned.
        #[tokio::test]
        async fn a_ban_the_room_did_not_keep_does_not_refund_its_budget() {
            let mut rig = rig(Vec::new());
            rig.config.policy.provisional_bans_per_hour = 2;
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVAAAA", true), ("PROVBBBB", true)]);
            rig.flag("ban_not_retained");
            let first = severe_decision(&rig, "PROVAAAA");
            assert!(!enforce_severe_ban(&rig.config, &rig.state, &audit, &first)
                .await
                .unwrap());
            assert_eq!(rig.calls_matching("member ban").len(), 2);
            std::fs::remove_file(rig.control.join("ban_not_retained")).unwrap();
            let second = severe_decision(&rig, "PROVBBBB");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &second)
                    .await
                    .unwrap()
            );
            assert_eq!(
                rig.calls_matching("member ban").len(),
                2,
                "the budget was spent by the two sends"
            );
        }

        /// riverctl could not find the target (a provisional id an older riverctl
        /// cannot resolve): nothing was signed, so the one-shot claim must not
        /// be spent, and the member stays bannable once riverctl can see them.
        #[tokio::test]
        async fn ban_target_not_found_does_not_consume_the_claim() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let decision = severe_decision(&rig, "PROVMEMB");
            rig.flag("ban_notfound");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(
                rig.state.pending_ban(OWNER, "PROVMEMB").unwrap().is_none(),
                "claim released after a lookup failure"
            );
            std::fs::remove_file(rig.control.join("ban_notfound")).unwrap();
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 2);
        }

        /// A burst of 16 provisional spammers is banned back to back (no 60 s
        /// spacing, own 30/hour budget), while a burst of full members still hits
        /// the existing spacing limit.
        #[tokio::test]
        async fn burst_of_provisional_spammers_is_banned_but_full_members_stay_limited() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let ids: Vec<String> = (0..16).map(|n| format!("PROV{n:04}")).collect();
            let mut rows: Vec<(&str, bool)> = ids.iter().map(|id| (id.as_str(), true)).collect();
            rows.extend([
                ("FULLAAAA", false),
                ("FULLBBBB", false),
                ("FULLCCCC", false),
            ]);
            set_members(&rig, &rows);
            for id in &ids {
                let decision = severe_decision(&rig, id);
                assert!(
                    enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                        .await
                        .unwrap(),
                    "{id} banned"
                );
            }
            assert_eq!(rig.calls_matching("member ban").len(), 16);
            let mut full_banned = 0;
            for id in ["FULLAAAA", "FULLBBBB", "FULLCCCC"] {
                let decision = severe_decision(&rig, id);
                if enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
                {
                    full_banned += 1;
                }
            }
            assert_eq!(full_banned, 1, "full members keep the 60 s global spacing");
        }

        fn member_list_calls(rig: &Rig) -> usize {
            rig.calls_matching("member list").len()
        }

        /// Nothing about the claim may depend on how the failure is worded: a
        /// failure AFTER the update was sent keeps it, because the member may
        /// already be banned and a second ban must not happen.
        #[tokio::test]
        async fn failure_after_sending_keeps_the_claim() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let decision = severe_decision(&rig, "SENTBAN1");
            rig.flag("ban_after_send");
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert!(
                rig.state.pending_ban(OWNER, "SENTBAN1").unwrap().is_some(),
                "an error that mentions `not found` after sending must not free the claim"
            );
            std::fs::remove_file(rig.control.join("ban_after_send")).unwrap();
            assert!(
                !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap(),
                "no second ban"
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1);
        }

        /// A timeout of the ban command is ambiguous and keeps the claim too.
        #[test]
        fn the_ban_claim_is_released_only_for_a_marked_refusal() {
            let state_dir = tempfile::tempdir().unwrap();
            let state = ModerationState::open(&state_dir.path().join("s.redb")).unwrap();
            let pending = PendingBan {
                verifying_key: None,
                room_owner: OWNER.into(),
                member_id: "TIMEOUT1".into(),
                decision_id: "d".into(),
                created_at: Utc::now(),
            };
            let claim = || {
                state
                    .claim_ban(&pending, Utc::now(), Duration::seconds(0), 5, 20)
                    .unwrap()
            };
            assert_eq!(claim(), BanClaim::Claimed);
            release_if_not_applied(&state, &pending, &anyhow::anyhow!("River ban timed out"));
            assert_eq!(
                claim(),
                BanClaim::AlreadyPending,
                "a timeout keeps the claim"
            );
            release_if_not_applied(
                &state,
                &pending,
                &anyhow::Error::new(crate::river_action::BanNotApplied("x".into())),
            );
            assert_eq!(claim(), BanClaim::Claimed);
        }

        /// The other failures riverctl reports before it sends anything.
        #[tokio::test]
        async fn refusals_before_sending_release_the_claim() {
            for (flag, member) in [
                ("ban_getroom_timeout", "REFUSE01"),
                ("ban_preflight_refused", "REFUSE02"),
                ("ban_rekeyed", "REFUSE03"),
            ] {
                let rig = rig(Vec::new());
                let audit = audit_log(&rig);
                let decision = severe_decision(&rig, member);
                rig.flag(flag);
                assert!(
                    !enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                        .await
                        .unwrap(),
                    "{flag}"
                );
                assert!(
                    rig.state.pending_ban(OWNER, member).unwrap().is_none(),
                    "{flag}: claim released"
                );
            }
        }

        /// Release happens before the audit write, so a failing audit write
        /// cannot leave the claim spent.
        #[test]
        fn a_failed_ban_releases_the_claim_before_writing_the_audit() {
            let source = include_str!("runtime.rs");
            let production = source.split_once("mod tests").unwrap().0;
            let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();
            let body = squashed
                .split_once("asyncfnenforce_severe_ban(")
                .and_then(|(_, rest)| rest.split_once("fnban_record("))
                .expect("enforce_severe_ban is in the production source")
                .0;
            let release = body
                .find("release_if_not_applied(state,&pending,&error)")
                .expect("the failure arm releases a ban that changed nothing");
            let after = &body[release..];
            let audit = after
                .find("AuditOutcome::Failed,Some(error_text.clone())")
                .expect("the failure arm audits the failed ban after releasing");
            assert!(
                !after[..audit].contains("append_ban("),
                "the claim must be released before any audit write can return early"
            );
        }

        /// The impersonation deadline releases a ban that provably changed nothing
        /// and retries the deadline, instead of going quiet with the claim spent.
        /// A source scrape: driving the deadline needs a proven name-holding order
        /// in state, which `impersonation.rs` already tests on its own.
        #[test]
        fn impersonation_deadline_releases_and_retries_an_unapplied_ban() {
            let source = include_str!("runtime.rs");
            let production = source.split_once("mod tests").unwrap().0;
            let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();
            let body = squashed
                .split_once("asyncfnenforce_impersonation_deadline(")
                .and_then(|(_, rest)| rest.split_once("asyncfnretry_or_give_up("))
                .expect("the deadline function is in the production source")
                .0;
            assert!(body.contains(
                "Err(error)iferror.downcast_ref::<crate::river_action::BanNotApplied>().is_some()=>{release_if_not_applied(state,&claim,&error);retry_or_give_up(config,state,&pending).await;}"
            ));
        }

        /// An id that is both an invited member and a provisional row gets the
        /// full-member limits: a ban of it resolves to the invited member.
        #[tokio::test]
        async fn colliding_provisional_id_is_held_to_full_member_limits() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            std::fs::write(
                rig.control.join("members.json"),
                r#"[{"member_id":"FULLONE1","nickname":"f","deputized_by":[]},
                    {"member_id":"COLLIDE1","nickname":"a","deputized_by":[]},
                    {"member_id":"COLLIDE1","nickname":"b","deputized_by":[],"provisional":true},
                    {"member_id":"POWONLY1","nickname":"c","provisional":true}]"#,
            )
            .unwrap();
            let ban = |id: &'static str| {
                let decision = severe_decision(&rig, id);
                let (config, state, audit) = (&rig.config, &rig.state, &audit);
                async move {
                    enforce_severe_ban(config, state, audit, &decision)
                        .await
                        .unwrap()
                }
            };
            assert!(
                ban("FULLONE1").await,
                "a full-member ban uses the 60 s spacing"
            );
            assert!(
                !ban("COLLIDE1").await,
                "the collision is held to the same spacing"
            );
            assert!(ban("POWONLY1").await, "a true provisional member is not");
            assert_eq!(rig.calls_matching("member ban").len(), 2);
        }

        /// One roster read serves a whole burst, and the 30/hour budget holds.
        #[tokio::test]
        async fn burst_shares_one_roster_read_and_stops_at_the_hourly_budget() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let ids: Vec<String> = (0..31).map(|n| format!("BURST{n:03}")).collect();
            let rows: Vec<(&str, bool)> = ids.iter().map(|id| (id.as_str(), true)).collect();
            set_members(&rig, &rows);
            // The burst shares one read however long it takes; without this the
            // 5 s reuse window made the count depend on machine load.
            crate::river_action::hold_cached_roster_for_tests(&rig.config.river, OWNER);
            let mut banned = 0;
            for id in &ids {
                let decision = severe_decision(&rig, id);
                if enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
                {
                    banned += 1;
                }
            }
            assert_eq!(banned, 30, "the 31st provisional ban in an hour is limited");
            assert_eq!(member_list_calls(&rig), 1, "one roster read for the burst");
        }

        /// A failed `member list` before any roster was read (nothing cached)
        /// puts the target on the strict limits; the ban is retried, not dropped.
        #[tokio::test]
        async fn unreadable_roster_retries_a_rate_limited_ban() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            set_members(&rig, &[("PROVRETR", true)]);
            // A full-member ban just now: the 60 s spacing blocks a second one.
            let earlier = PendingBan {
                verifying_key: None,
                room_owner: OWNER.into(),
                member_id: "EARLIER1".into(),
                decision_id: "earlier".into(),
                created_at: Utc::now(),
            };
            rig.state
                .claim_ban(&earlier, Utc::now(), Duration::seconds(60), 5, 20)
                .unwrap();
            std::fs::write(rig.control.join("members_fail"), "1").unwrap();
            assert!(
                enforce_severe_ban(
                    &rig.config,
                    &rig.state,
                    &audit,
                    &severe_decision(&rig, "PROVRETR")
                )
                .await
                .unwrap(),
                "second read succeeds, the member is provisional, the ban goes through"
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1);
        }

        /// If the roster stays unreadable the strict limits stand and the ban is
        /// given up after the retries.
        #[tokio::test]
        async fn persistent_roster_failure_gives_up_after_retries() {
            let rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let earlier = PendingBan {
                verifying_key: None,
                room_owner: OWNER.into(),
                member_id: "EARLIER2".into(),
                decision_id: "earlier2".into(),
                created_at: Utc::now(),
            };
            rig.state
                .claim_ban(&earlier, Utc::now(), Duration::seconds(60), 5, 20)
                .unwrap();
            std::fs::write(rig.control.join("members_fail"), "99").unwrap();
            assert!(!enforce_severe_ban(
                &rig.config,
                &rig.state,
                &audit,
                &severe_decision(&rig, "PROVGONE")
            )
            .await
            .unwrap());
            assert_eq!(member_list_calls(&rig), 1 + CLASSIFY_RETRIES);
            assert!(rig.calls_matching("member ban").is_empty());
        }

        /// A public-admission room with a riverctl lacking the provisional
        /// support still bans a full member: the capability check only warns.
        #[tokio::test]
        async fn missing_capability_never_stops_a_ban() {
            let mut rig = rig(Vec::new());
            let audit = audit_log(&rig);
            let script = std::fs::read_to_string(fake_riverctl())
                .unwrap()
                .replace("ban was not retained by the room", "ban NOT kept")
                .replace(
                    "[ \"$1\" = probe ] && exit 0",
                    "[ \"$1\" = probe ] && exit 0\n[ \"$1\" = --version ] && { echo 'river 0.2.29'; exit 0; }",
                );
            let old = rig._dir.path().join("riverctl-old");
            std::fs::write(&old, script).unwrap();
            std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
            rig.config.river.riverctl_path = old;
            rig.config.room.public_admission = true;
            // The warning is produced for this configuration ...
            assert!(crate::river_action::provisional_capability_warning(
                &rig.config.river,
                OWNER,
                rig.config.room.public_admission,
            )
            .await
            .is_some());
            // ... and the ban still goes through.
            set_members(&rig, &[("FULLBAN1", false)]);
            let decision = severe_decision(&rig, "FULLBAN1");
            assert!(
                enforce_severe_ban(&rig.config, &rig.state, &audit, &decision)
                    .await
                    .unwrap()
            );
            assert_eq!(rig.calls_matching("member ban").len(), 1);
        }

        fn invited(rig: &Rig) -> Option<OffTopicInvite> {
            rig.state
                .off_topic_invite(OWNER, OFF_TOPIC, MEMBER)
                .unwrap()
        }

        async fn run(rig: &Rig, pending: &PendingLowSeverity) -> bool {
            invite_off_topic(&rig.config, &rig.state, pending, std::time::Duration::ZERO).await
        }

        /// The room's protected names reach the heads-up, so a member wearing
        /// one is announced as "someone".
        #[tokio::test]
        async fn a_heads_up_does_not_repeat_a_protected_name() {
            let mut rig = off_topic_rig();
            rig.config.room.protected_nicknames = vec!["Example Poster".into()];
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(run(&rig, &pending).await);
            let sends = rig.calls_matching(&format!("message send {OFF_TOPIC}"));
            assert_eq!(sends.len(), 1);
            assert!(
                sends[0].contains("I've invited someone over"),
                "{}",
                sends[0]
            );
        }

        /// A refused invitation is retried once; refused again, it must not
        /// leave a heads-up announcing someone who was never invited, must not
        /// be recorded, must not let the reply claim an invitation, and pauses
        /// further attempts so a broken room is not posted to and deleted from
        /// on every reply.
        #[tokio::test]
        async fn refused_off_topic_invite_takes_the_heads_up_down_and_pauses() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("invite_fail"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(!run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 2, "retried once");
            let deletes = rig.calls_matching(&format!("message delete {OFF_TOPIC}"));
            assert_eq!(deletes.len(), 1, "{:?}", rig.calls());
            assert!(deletes[0].contains("sent-"), "{}", deletes[0]);
            assert_eq!(invited(&rig), None);

            // Paused: even once the room works again, nothing is sent until
            // the pause ends, to this member or any other.
            std::fs::remove_file(rig.control.join("invite_fail")).unwrap();
            let before = rig.calls().len();
            assert!(!run(&rig, &pending).await);
            let other = PendingLowSeverity {
                target_member_id: "OTHERMEMBER".into(),
                ..pending.clone()
            };
            assert!(!run(&rig, &other).await);
            assert_eq!(rig.calls().len(), before, "paused: {:?}", rig.calls());

            rig.state
                .pause_off_topic_invites(OWNER, OFF_TOPIC, Utc::now() - Duration::minutes(1))
                .unwrap();
            assert!(run(&rig, &pending).await);
            assert!(invited(&rig).is_some());
        }

        /// The retry exists for the race with the heads-up's re-add; when it
        /// succeeds the member is invited and nothing is taken down.
        #[tokio::test]
        async fn a_retried_off_topic_invite_that_succeeds_counts() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("invite_fail_once"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::FormalWarning);
            assert!(run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 2);
            assert!(rig.calls_matching("message delete").is_empty());
            let invite = invited(&rig).expect("recorded");
            assert!(invite.heads_up_message_ids[0].starts_with("sent-"));
        }

        /// A heads-up that cannot be posted does not stop the invitation, and
        /// leaves nothing to delete if the invitation is then refused.
        #[tokio::test]
        async fn a_failed_heads_up_still_invites() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("send_fail"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(run(&rig, &pending).await);
            assert!(invited(&rig).unwrap().heads_up_message_ids.is_empty());

            let rig = off_topic_rig();
            std::fs::write(rig.control.join("send_fail"), "").unwrap();
            std::fs::write(rig.control.join("invite_fail"), "").unwrap();
            assert!(!run(&rig, &pending).await);
            assert!(rig.calls_matching("message delete").is_empty());
        }

        /// Output riverctl did not finish writing leaves it unknown whether a
        /// card went out: no retry (which could send a second card), no
        /// deletion, no record and no pause, and the reply claims nothing.
        #[tokio::test]
        async fn an_unknown_off_topic_invite_outcome_is_not_retried() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("invite_garbled"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(!run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 1);
            assert!(rig.calls_matching("message delete").is_empty());
            let record = invited(&rig).expect("the heads-up is kept on the record");
            assert_eq!(
                record.invited_at, None,
                "not confirmed, so never referred back to"
            );
            assert_eq!(record.heads_up_message_ids.len(), 1);

            // The next reply invites again, and both heads-ups stay on record.
            std::fs::remove_file(rig.control.join("invite_garbled")).unwrap();
            assert!(run(&rig, &pending).await);
            let record = invited(&rig).unwrap();
            assert!(record.invited_at.is_some());
            assert_eq!(record.heads_up_message_ids.len(), 2);
            assert_eq!(
                rig.state
                    .off_topic_invite_paused_until(OWNER, OFF_TOPIC)
                    .unwrap(),
                None
            );
        }

        /// riverctl can exit non-zero after the DM was submitted (the node
        /// reporting a forwarding error after committing, a dropped socket), so
        /// an exit it does not explain as a pre-send refusal is an unknown
        /// outcome: retrying could send a second card.
        #[tokio::test]
        async fn a_failure_after_submit_is_not_retried() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("invite_after_submit"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(!run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 1);
            assert!(rig.calls_matching("message delete").is_empty());
            assert_eq!(
                rig.state
                    .off_topic_invite_paused_until(OWNER, OFF_TOPIC)
                    .unwrap(),
                None
            );
        }

        /// A refusal about this recipient says nothing about anyone else: no
        /// retry and no pause, but the heads-up announcing them comes down.
        #[tokio::test]
        async fn a_recipient_refusal_does_not_pause_invitations() {
            let rig = off_topic_rig();
            std::fs::write(rig.control.join("invite_recipient_gone"), "").unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::Nudge);
            assert!(!run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 1);
            assert_eq!(
                rig.calls_matching(&format!("message delete {OFF_TOPIC}"))
                    .len(),
                1
            );
            assert_eq!(
                rig.state
                    .off_topic_invite_paused_until(OWNER, OFF_TOPIC)
                    .unwrap(),
                None
            );
            assert_eq!(invited(&rig), None);
        }

        /// An old invitation may be dead (the inviter pruned since), so it is
        /// replaced by a fresh one with a fresh heads-up.
        #[tokio::test]
        async fn an_old_off_topic_invite_is_sent_again() {
            let rig = off_topic_rig();
            rig.state
                .record_off_topic_invite(
                    OWNER,
                    OFF_TOPIC,
                    MEMBER,
                    &OffTopicInvite {
                        invited_at: Some(
                            Utc::now() - Duration::hours(OFF_TOPIC_REINVITE_HOURS + 1),
                        ),
                        heads_up_message_ids: vec!["old-heads-up".into()],
                    },
                )
                .unwrap();
            let pending = off_topic_pending(crate::state::LowSeverityAction::FormalWarning);
            assert!(run(&rig, &pending).await);
            assert_eq!(rig.calls_matching("dm invite").len(), 1);
            assert_eq!(
                rig.calls_matching(&format!("message send {OFF_TOPIC}"))
                    .len(),
                1
            );
            let invite = invited(&rig).unwrap();
            assert!(Utc::now() - invite.invited_at.unwrap() < Duration::minutes(1));
            // The older heads-up is kept, so removing the member takes down both.
            assert_eq!(
                invite.heads_up_message_ids.len(),
                2,
                "{:?}",
                invite.heads_up_message_ids
            );
            assert_eq!(invite.heads_up_message_ids[0], "old-heads-up");
        }

        /// A member removed from the moderated room is no longer welcomed in
        /// the off-topic room.
        #[tokio::test]
        async fn a_removed_members_heads_up_is_retracted() {
            let rig = off_topic_rig();
            let pending = off_topic_pending(crate::state::LowSeverityAction::FormalWarning);
            assert!(run(&rig, &pending).await);
            let heads_up = invited(&rig).unwrap().heads_up_message_ids[0].clone();
            retract_replies_to_removed(&rig.config, &rig.state, OWNER, |m| m == MEMBER).await;
            let deletes = rig.calls_matching(&format!("message delete {OFF_TOPIC}"));
            assert_eq!(deletes.len(), 1, "{:?}", rig.calls());
            assert!(deletes[0].ends_with(&heads_up), "{}", deletes[0]);
            retract_replies_to_removed(&rig.config, &rig.state, OWNER, |m| m == MEMBER).await;
            assert_eq!(
                rig.calls_matching(&format!("message delete {OFF_TOPIC}"))
                    .len(),
                1,
                "retracted once"
            );
        }

        /// No room configured, another category, or a nickname finding: no
        /// invitation and no calls at all.
        #[tokio::test]
        async fn off_topic_invite_only_for_configured_off_topic_findings() {
            let unconfigured = rig(Vec::new());
            let pending = off_topic_pending(crate::state::LowSeverityAction::FormalWarning);
            assert!(
                !invite_off_topic(
                    &unconfigured.config,
                    &unconfigured.state,
                    &pending,
                    std::time::Duration::ZERO
                )
                .await
            );
            assert!(unconfigured.calls().is_empty());

            let rig = off_topic_rig();
            let hostility = PendingLowSeverity {
                category: Category::Hostility,
                ..pending.clone()
            };
            assert!(
                !invite_off_topic(
                    &rig.config,
                    &rig.state,
                    &hostility,
                    std::time::Duration::ZERO
                )
                .await
            );
            let nickname = PendingLowSeverity {
                about_nickname: true,
                ..pending
            };
            assert!(
                !invite_off_topic(
                    &rig.config,
                    &rig.state,
                    &nickname,
                    std::time::Duration::ZERO
                )
                .await
            );
            assert!(rig.calls().is_empty());
        }

        fn linked() -> String {
            format!("see freenet:{QUILLBOARD}/")
        }

        fn rig(sites: Vec<FlaggedSite>) -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let control = dir.path().join("control");
            std::fs::create_dir(&control).unwrap();
            let key = dir.path().join("signing_key");
            std::fs::write(&key, "not a real key").unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut config = Config::load(std::path::Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/config.example.toml"
            )))
            .unwrap();
            config.river.riverctl_path = fake_riverctl();
            config.river.config_dir = control.clone();
            config.river.ban_signing_key_file = key;
            config.service.mode = Mode::Enforce;
            // Sponsorship on (shadow), so the subtree rules apply; the tests of
            // the kill switch turn it off.
            config.sponsor.enabled = true;
            config.room.owner_verifying_key = OWNER.into();
            config.room.protected_member_ids = Vec::new();
            config.policy.flagged_sites = sites;
            // Alarm counters this test thread reads are its own.
            crate::alarm::scoped();
            let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
            Rig {
                _dir: dir,
                control,
                config,
                state,
                roster: tokio::sync::RwLock::new(RoomRoster::default()),
            }
        }

        impl Rig {
            fn set_list(&self, messages: &[(&str, &str, &str)]) {
                let json: Vec<_> = messages
                    .iter()
                    .map(|(id, author, content)| {
                        serde_json::json!({"message_id": id, "author": author, "content": content})
                    })
                    .collect();
                std::fs::write(
                    self.control.join("list.json"),
                    serde_json::to_vec(&json).unwrap(),
                )
                .unwrap();
            }
            fn flag(&self, name: &str) {
                std::fs::write(self.control.join(name), "").unwrap();
            }
            fn calls(&self) -> Vec<String> {
                std::fs::read_to_string(self.control.join("calls.log"))
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_owned)
                    .collect()
            }
            fn calls_matching(&self, needle: &str) -> Vec<String> {
                self.calls()
                    .into_iter()
                    .filter(|call| call.contains(needle))
                    .collect()
            }
            fn record_at(&self, id: &str, member: &str, at: DateTime<Utc>, content: &str) {
                let message = VerifiedMessage {
                    message_id: id.into(),
                    room_owner: OWNER.into(),
                    author_id: member.into(),
                    nickname: "n".into(),
                    content: content.into(),
                    author_claimed_at: at,
                    first_observed_at: at,
                    edited: false,
                    reply_to_message_id: None,
                    reply_to_author_id: None,
                    mentions: None,
                    author_verifying_key: None,
                };
                self.state.record_message(message, 100, 4096).unwrap();
            }
            fn record(&self, id: &str, member: &str, observed_ago: Duration, content: &str) {
                self.record_at(id, member, Utc::now() - observed_ago, content);
            }
            fn pending(&self) -> Vec<PendingTimestampEnforcement> {
                self.state
                    .due_timestamp_enforcements(Utc::now() + Duration::days(30))
                    .unwrap()
            }
            fn seed(&self, pending: &PendingTimestampEnforcement) {
                assert!(self.state.schedule_timestamp_enforcement(pending).unwrap());
            }
            /// Store `pending` as the sweep would find it, then hand it to
            /// `handle_due` as one sweep tick does.
            async fn sweep(&self, pending: PendingTimestampEnforcement) {
                self.seed(&pending);
                handle_due(&self.config, &self.state, &self.roster, pending).await;
            }
            async fn follow_up(&self) {
                follow_up_flagged_links(
                    &self.config,
                    &self.state,
                    &self.roster,
                    OWNER,
                    MEMBER,
                    ("resolved", Utc::now()),
                )
                .await;
            }
        }

        fn deleted_ids(rig: &Rig) -> Vec<String> {
            rig.calls_matching("message delete")
                .iter()
                .filter_map(|call| call.rsplit(' ').next().map(str::to_owned))
                .collect()
        }

        fn due_flagged(
            target: &str,
            escalated: bool,
            notice: Option<&str>,
        ) -> PendingTimestampEnforcement {
            let now = Utc::now();
            PendingTimestampEnforcement {
                reason: SelfDeleteReason::FlaggedSiteLink,
                room_owner: OWNER.into(),
                member_id: MEMBER.into(),
                target_message_id: target.into(),
                target_content_hash: String::new(),
                warning_message_id: notice.map(str::to_owned),
                claimed_skew_seconds: 0,
                reaction_emoji: None,
                warned_at: now - Duration::minutes(31),
                enforce_after: now - Duration::seconds(1),
                escalated,
                ban_after: Some(if escalated {
                    now - Duration::seconds(1)
                } else {
                    now + Duration::minutes(29)
                }),
                // An escalated record here stands for one whose final notice
                // was delivered; the crash case is built explicitly.
                final_notice_sent: escalated,
            }
        }

        // ---------------- follow_up_flagged_links ----------------

        /// The first candidate inside the lookback is taken up; one before it
        /// is not, and the per-member reservation refuses the rest.
        #[tokio::test]
        async fn follow_up_takes_the_first_fresh_link_and_skips_stale_ones() {
            let rig = rig(quillboard());
            let content = linked();
            rig.record("m1", MEMBER, Duration::hours(2), &content);
            rig.record("m2", MEMBER, Duration::minutes(30), &content);
            rig.record("m3", MEMBER, Duration::zero(), &content);
            rig.set_list(&[
                ("m1", MEMBER, &content),
                ("m2", MEMBER, &content),
                ("m3", MEMBER, &content),
            ]);
            rig.follow_up().await;
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{replies:?}");
            assert!(replies[0].contains("-- m2 "), "{replies:?}");
            let pending = rig.pending();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].target_message_id, "m2");
            assert_eq!(pending[0].reason, SelfDeleteReason::FlaggedSiteLink);
            assert!(pending[0].ban_after.is_some());
            assert!(!pending[0].escalated);
        }

        /// A link first seen exactly `FOLLOW_UP_LOOKBACK` before the anchor is
        /// taken; one a second earlier is not.
        #[tokio::test]
        async fn follow_up_lookback_boundary_is_inclusive() {
            let rig = rig(quillboard());
            let resolved_at = Utc::now();
            let content = linked();
            let edge = resolved_at - FOLLOW_UP_LOOKBACK;
            rig.record_at("old", MEMBER, edge - Duration::seconds(1), &content);
            rig.record_at("edge", MEMBER, edge, &content);
            rig.set_list(&[("old", MEMBER, &content), ("edge", MEMBER, &content)]);
            follow_up_flagged_links(
                &rig.config,
                &rig.state,
                &rig.roster,
                OWNER,
                MEMBER,
                ("resolved", resolved_at),
            )
            .await;
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{replies:?}");
            assert!(replies[0].contains("-- edge "), "{replies:?}");
        }

        /// Deputies and protected members are never followed up, and with
        /// nothing flagged the room is not even read.
        #[tokio::test]
        async fn follow_up_skips_deputies_protected_members_and_an_empty_list() {
            let content = linked();

            let deputy = rig(quillboard());
            deputy.record("m", MEMBER, Duration::zero(), &content);
            deputy.set_list(&[("m", MEMBER, &content)]);
            deputy.roster.write().await.deputies.insert(MEMBER.into());
            deputy.follow_up().await;
            assert!(deputy.calls().is_empty(), "deputy: {:?}", deputy.calls());

            let mut protected = rig(quillboard());
            protected.config.room.protected_member_ids = vec![MEMBER.into()];
            protected.record("m", MEMBER, Duration::zero(), &content);
            protected.set_list(&[("m", MEMBER, &content)]);
            protected.follow_up().await;
            assert!(
                protected.calls().is_empty(),
                "protected: {:?}",
                protected.calls()
            );

            let unflagged = rig(Vec::new());
            unflagged.record("m", MEMBER, Duration::zero(), &content);
            unflagged.set_list(&[("m", MEMBER, &content)]);
            unflagged.follow_up().await;
            assert!(
                unflagged.calls().is_empty(),
                "empty list: {:?}",
                unflagged.calls()
            );
        }

        /// A listed link this service never recorded is passed over for the
        /// member's next one.
        #[tokio::test]
        async fn follow_up_skips_links_missing_from_local_state() {
            let rig = rig(quillboard());
            let content = linked();
            rig.record("m2", MEMBER, Duration::zero(), &content);
            rig.set_list(&[("m1", MEMBER, &content), ("m2", MEMBER, &content)]);
            rig.follow_up().await;
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{replies:?}");
            assert!(replies[0].contains("-- m2 "), "{replies:?}");
        }

        #[tokio::test]
        async fn follow_up_after_a_failed_room_read_starts_nothing() {
            let rig = rig(quillboard());
            rig.record("m", MEMBER, Duration::zero(), &linked());
            rig.flag("list_fail");
            rig.follow_up().await;
            assert!(rig.calls_matching("message reply").is_empty());
            assert!(rig.pending().is_empty());
        }

        #[tokio::test]
        async fn follow_up_does_nothing_outside_enforce_mode() {
            let mut rig = rig(quillboard());
            rig.config.service.mode = Mode::Shadow;
            let content = linked();
            rig.record("m", MEMBER, Duration::zero(), &content);
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.follow_up().await;
            assert!(rig.calls().is_empty(), "{:?}", rig.calls());
            assert!(rig.pending().is_empty());
        }

        // ---------------- handle_due ----------------

        /// A failed live read posts, deletes and bans nothing, and the record
        /// is kept for a retry some minutes out rather than on the next tick.
        #[tokio::test]
        async fn a_failed_live_read_is_retried_not_acted_on() {
            let rig = rig(quillboard());
            rig.flag("list_fail");
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            assert_eq!(rig.calls_matching("message list").len(), 1);
            for forbidden in [
                "message reply",
                "message delete",
                "member ban",
                "contract-key",
            ] {
                assert!(
                    rig.calls_matching(forbidden).is_empty(),
                    "{forbidden}: {:?}",
                    rig.calls()
                );
            }
            let pending = rig.pending();
            assert_eq!(pending.len(), 1, "record kept");
            assert!(!pending[0].escalated);
            assert_eq!(pending[0].warning_message_id.as_deref(), Some("n1"));
            assert!(
                pending[0].enforce_after > Utc::now() + Duration::minutes(4),
                "{:?}",
                pending[0].enforce_after
            );
            assert!(
                rig.state
                    .due_timestamp_enforcements(Utc::now())
                    .unwrap()
                    .is_empty(),
                "not due again on the next tick"
            );
        }

        /// A final notice that cannot be sent ends the offence: the first
        /// notice comes down, the record is cleared, nothing is retried, and
        /// nobody is banned.
        #[tokio::test]
        async fn a_failed_final_notice_drops_the_offence_without_a_ban() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.flag("reply_fail");
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            assert_eq!(rig.calls_matching("message reply").len(), 1);
            assert!(
                rig.calls_matching("member ban").is_empty(),
                "{:?}",
                rig.calls()
            );
            assert_eq!(deleted_ids(&rig), ["n1"], "first notice taken down");
            assert!(rig.pending().is_empty(), "record cleared");
        }

        /// A member made deputy during the cycle: notice withdrawn, nothing
        /// sent, no ban.
        #[tokio::test]
        async fn a_deputy_at_the_deadline_has_the_notice_withdrawn() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.roster.write().await.deputies.insert(MEMBER.into());
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            assert!(rig.calls_matching("message reply").is_empty());
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(deleted_ids(&rig), ["n1"]);
            assert!(rig.pending().is_empty());
        }

        /// No first notice was delivered: at the first deadline the offence is
        /// dropped, and no "second and final" notice is sent.
        #[tokio::test]
        async fn an_undelivered_first_notice_gets_no_final_notice() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.sweep(due_flagged("m", false, None)).await;
            assert!(
                rig.calls_matching("message reply").is_empty(),
                "{:?}",
                rig.calls()
            );
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig.pending().is_empty());
        }

        /// Still up at the first deadline: the final notice goes out, the
        /// record is escalated with a full second window, and the first notice
        /// is retracted.
        #[tokio::test]
        async fn a_link_still_up_gets_the_final_notice() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{replies:?}");
            assert!(replies[0].contains("-- m "), "{replies:?}");
            assert!(
                replies[0].contains("second and final notice"),
                "{replies:?}"
            );
            assert!(rig.calls_matching("member ban").is_empty());
            assert_eq!(deleted_ids(&rig), ["n1"], "first notice retracted");
            let pending = rig.pending();
            assert_eq!(pending.len(), 1);
            assert!(pending[0].escalated);
            assert!(pending[0]
                .warning_message_id
                .as_deref()
                .is_some_and(|id| id.starts_with("notice-")));
            assert!(
                pending[0].final_notice_sent,
                "the escalation that sent the final notice records it"
            );
            assert_eq!(
                pending[0].ban_after,
                Some(pending[0].enforce_after),
                "ban_after follows the re-anchored deadline, for the age limit"
            );
            assert!(
                pending[0].enforce_after
                    > Utc::now() + Duration::minutes(30) + FLAGGED_REMOVAL_SLACK
                        - Duration::seconds(30),
                "the final window plus the slack: {:?}",
                pending[0].enforce_after
            );
        }

        /// The record the final notice leaves behind, fed back to the sweep at
        /// its deadline with the link still up, ends in removal. Proves the
        /// real escalation path sets what removal requires.
        #[tokio::test]
        async fn the_final_notice_s_record_leads_to_removal() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            let escalated = rig.pending().pop().expect("escalated record stored");
            let due = PendingTimestampEnforcement {
                enforce_after: Utc::now() - Duration::seconds(1),
                ..escalated
            };
            rig.state.clear_timestamp_enforcement(OWNER, "m").unwrap();
            rig.sweep(due).await;
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "{:?}",
                rig.calls()
            );
            assert!(rig.pending().is_empty());
        }

        /// An escalated record with no delivered notice is never a ban.
        #[tokio::test]
        async fn no_delivered_notice_means_no_ban() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.sweep(due_flagged("m", true, None)).await;
            assert!(
                rig.calls_matching("member ban").is_empty(),
                "{:?}",
                rig.calls()
            );
            assert!(rig.pending().is_empty(), "record cleared, not left due");
        }

        /// The age limit survives the retries themselves: each retry rewrites
        /// `enforce_after`, and the limit must not move with it.
        #[tokio::test]
        async fn the_age_limit_is_not_pushed_back_by_retries() {
            let rig = rig(quillboard());
            rig.flag("list_fail");
            // A real failed sweep, so the record has the shape retries leave.
            rig.sweep(due_flagged("m", true, Some("n1"))).await;
            let retried = rig.pending().pop().expect("kept for the retry");
            assert!(retried.enforce_after > Utc::now(), "re-armed");
            // A day and more later, still unreadable.
            let much_later = PendingTimestampEnforcement {
                ban_after: Some(Utc::now() - FLAGGED_MAX_AGE - Duration::minutes(1)),
                enforce_after: Utc::now() - Duration::seconds(1),
                ..retried
            };
            rig.state.clear_timestamp_enforcement(OWNER, "m").unwrap();
            rig.sweep(much_later).await;
            assert_eq!(deleted_ids(&rig), ["n1"], "withdrawn");
            assert!(rig.pending().is_empty());
        }

        /// A long configured window: the first notice is days old but its
        /// deadline only just passed, so one failed read is retried, not
        /// treated as a day of failures.
        #[tokio::test]
        async fn a_long_window_s_failed_read_is_retried() {
            let rig = rig(quillboard());
            rig.flag("list_fail");
            let pending = PendingTimestampEnforcement {
                warned_at: Utc::now() - Duration::days(3),
                ..due_flagged("m", false, Some("n1"))
            };
            rig.sweep(pending).await;
            assert!(rig.calls_matching("message delete").is_empty());
            assert_eq!(rig.pending().len(), 1, "kept for the retry");
        }

        /// A crash or restart between reserving the final-notice stage and
        /// sending it leaves an escalated record carrying only the first
        /// notice's ID. The member has seen one notice, so no removal: the
        /// notice comes down and the record goes.
        #[tokio::test]
        async fn a_restart_before_the_final_notice_means_no_ban() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            let pending = PendingTimestampEnforcement {
                final_notice_sent: false,
                ..due_flagged("m", true, Some("n1"))
            };
            rig.sweep(pending).await;
            assert!(
                rig.calls_matching("member ban").is_empty(),
                "{:?}",
                rig.calls()
            );
            assert_eq!(deleted_ids(&rig), ["n1"]);
            assert!(rig.pending().is_empty());
        }

        /// A room that stays unreadable is not retried forever: past the age
        /// limit the notice is withdrawn and nobody is removed.
        #[tokio::test]
        async fn a_room_unreadable_for_a_day_withdraws_the_notice() {
            let rig = rig(quillboard());
            rig.flag("list_fail");
            // A day past its LAST deadline; the age is not counted from the
            // first notice, or a long configured window would be cut short.
            let long_past = Utc::now() - FLAGGED_MAX_AGE - Duration::minutes(1);
            let pending = PendingTimestampEnforcement {
                warned_at: long_past - Duration::hours(1),
                enforce_after: long_past,
                ban_after: Some(long_past),
                ..due_flagged("m", false, Some("n1"))
            };
            rig.sweep(pending).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig.calls_matching("message reply").is_empty());
            assert_eq!(deleted_ids(&rig), ["n1"]);
            assert!(rig.pending().is_empty());
        }

        /// Escalated with a notice and still up: banned, and every notice
        /// standing against the member comes down, another offence's included.
        #[tokio::test]
        async fn a_ban_retracts_every_standing_notice() {
            let rig = rig(quillboard());
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            let due = due_flagged("m", true, Some("n1"));
            rig.seed(&due);
            let mut other = due_flagged("img", false, Some("n2"));
            other.reason = SelfDeleteReason::EmbeddedImage;
            other.ban_after = None;
            other.enforce_after = Utc::now() + Duration::hours(1);
            rig.seed(&other);
            handle_due(&rig.config, &rig.state, &rig.roster, due).await;
            let bans = rig.calls_matching("member ban");
            assert_eq!(bans.len(), 1, "{:?}", rig.calls());
            assert!(bans[0].contains(&format!("{OWNER} {MEMBER} ")), "{bans:?}");
            let mut deleted = deleted_ids(&rig);
            deleted.sort();
            assert_eq!(deleted, ["n1", "n2"]);
            assert!(rig.pending().is_empty());
        }

        /// Compliance: the notice is retracted, the record cleared, and the
        /// member's next recent flagged link is taken up.
        #[tokio::test]
        async fn compliance_retracts_and_follows_up() {
            let rig = rig(quillboard());
            let content = linked();
            // "m" is gone; "m2" was first seen 80 minutes ago, 49 minutes
            // before the resolved offence's notice, inside the lookback.
            rig.record("m2", MEMBER, Duration::minutes(80), &content);
            rig.set_list(&[("m2", MEMBER, &content)]);
            rig.sweep(due_flagged("m", false, Some("n1"))).await;
            assert_eq!(deleted_ids(&rig), ["n1"]);
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{:?}", rig.calls());
            assert!(replies[0].contains("-- m2 "), "{replies:?}");
            let pending = rig.pending();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].target_message_id, "m2");
        }

        /// Protected at the ban deadline: no ban.
        #[tokio::test]
        async fn a_protected_member_is_not_banned() {
            let mut rig = rig(quillboard());
            rig.config.room.protected_member_ids = vec![MEMBER.into()];
            let content = linked();
            rig.set_list(&[("m", MEMBER, &content)]);
            rig.sweep(due_flagged("m", true, Some("n1"))).await;
            assert!(rig.calls_matching("member ban").is_empty());
            assert!(rig.pending().is_empty());
        }

        // ---------------- begin_self_delete_enforcement ----------------

        fn due_future_dated(target: &str, escalated: bool) -> PendingTimestampEnforcement {
            let now = Utc::now();
            PendingTimestampEnforcement {
                reason: SelfDeleteReason::FutureTimestamp,
                room_owner: OWNER.into(),
                member_id: MEMBER.into(),
                target_message_id: target.into(),
                target_content_hash: String::new(),
                warning_message_id: Some("n1".into()),
                claimed_skew_seconds: 135,
                reaction_emoji: None,
                warned_at: now - Duration::minutes(2),
                enforce_after: now - Duration::seconds(1),
                escalated,
                ban_after: Some(if escalated {
                    now - Duration::seconds(1)
                } else {
                    now + Duration::minutes(2)
                }),
                final_notice_sent: escalated,
            }
        }

        /// A future-dated message the member posted still gets the final notice
        /// and then the ban, through the real sweep.
        #[tokio::test]
        async fn a_future_dated_posted_message_still_warns_then_bans() {
            let rig = rig(quillboard());
            rig.record("m", MEMBER, Duration::minutes(3), "hi");
            rig.set_list(&[("m", MEMBER, "hi")]);
            rig.sweep(due_future_dated("m", false)).await;
            let replies = rig.calls_matching("message reply");
            assert_eq!(replies.len(), 1, "{:?}", rig.calls());
            assert!(replies[0].contains("final notice"), "{replies:?}");
            assert!(rig.calls_matching("member ban").is_empty());
            let escalated = rig.pending().pop().expect("escalated record stored");
            assert!(escalated.escalated);
            rig.state.clear_timestamp_enforcement(OWNER, "m").unwrap();
            rig.sweep(PendingTimestampEnforcement {
                enforce_after: Utc::now() - Duration::seconds(1),
                ..escalated
            })
            .await;
            assert_eq!(
                rig.calls_matching("member ban").len(),
                1,
                "{:?}",
                rig.calls()
            );
            assert!(rig.pending().is_empty());
        }

        fn verified(id: &str, content: &str) -> VerifiedMessage {
            let at = Utc::now();
            VerifiedMessage {
                message_id: id.into(),
                room_owner: OWNER.into(),
                author_id: MEMBER.into(),
                nickname: "n".into(),
                content: content.into(),
                author_claimed_at: at,
                first_observed_at: at,
                edited: false,
                reply_to_message_id: None,
                reply_to_author_id: None,
                mentions: None,
                author_verifying_key: None,
            }
        }

        /// A delivered first notice is stored on the record, which the
        /// delivered-notice gate and every retraction depend on.
        #[tokio::test]
        async fn the_delivered_first_notice_id_is_stored() {
            let rig = rig(quillboard());
            begin_self_delete_enforcement(
                &rig.config,
                &rig.state,
                &verified("m", &linked()),
                0,
                SelfDeleteReason::FlaggedSiteLink,
            )
            .await
            .unwrap();
            let pending = rig.pending();
            assert_eq!(pending.len(), 1);
            assert!(pending[0]
                .warning_message_id
                .as_deref()
                .is_some_and(|id| id.starts_with("notice-")));
            assert_eq!(pending[0].room_owner, OWNER);
            assert!(pending[0].warned_at > Utc::now() - Duration::seconds(30));
            assert_eq!(rig.calls_matching("message reply").len(), 1);
        }

        /// A message the deterministic rules flag is recorded as NOT clean for
        /// sponsorship, before enforcement starts and even if that fails.
        #[tokio::test]
        async fn a_self_delete_flag_is_recorded_unclean() {
            let rig = rig(quillboard());
            let message = verified("flagged-m", &linked());
            begin_self_delete_enforcement(
                &rig.config,
                &rig.state,
                &message,
                0,
                SelfDeleteReason::FlaggedSiteLink,
            )
            .await
            .unwrap();
            let rows = rig.state.judgments_of(OWNER, MEMBER).unwrap();
            assert_eq!(rows.len(), 1);
            assert!(!rows[0].clean);
            assert_eq!(rows[0].content_hash, message.content_hash());
            // A later clean judgment of the same message cannot undo it.
            record_message_judgment(&rig.state, &message, "later", JudgedAs::Clean);
            assert!(!rig.state.judgments_of(OWNER, MEMBER).unwrap()[0].clean);
        }

        /// A first notice that was not delivered leaves no notice ID, so the
        /// delivered-notice gate will refuse removal.
        #[tokio::test]
        async fn an_undelivered_first_notice_leaves_no_notice_id() {
            let rig = rig(quillboard());
            rig.flag("reply_fail");
            let started = begin_self_delete_enforcement(
                &rig.config,
                &rig.state,
                &verified("m", &linked()),
                0,
                SelfDeleteReason::FlaggedSiteLink,
            )
            .await;
            assert!(started.is_err());
            let pending = rig.pending();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].warning_message_id, None);
        }

        /// The live listing asks for the whole room, not a truncated page.
        #[tokio::test]
        async fn the_live_listing_asks_for_the_whole_room() {
            let rig = rig(quillboard());
            rig.set_list(&[("m", MEMBER, "x")]);
            let listed = list_room_messages_live(&rig.config.river, OWNER)
                .await
                .unwrap();
            assert_eq!(listed.len(), 1);
            let calls = rig.calls();
            assert!(calls[0].contains("--limit 1000000"), "{calls:?}");
        }

        // ---- second opinions that cannot be obtained -----------------------

        /// What the scripted model answers, in order.
        #[derive(Clone, Copy)]
        enum Reply {
            /// A completed verdict.
            Verdict(&'static str, &'static str),
            /// `status: incomplete` (the output budget ran out).
            Incomplete,
            /// A completed response whose text is not a decision.
            Garbage,
            /// A transport-level failure.
            Http500,
            /// No answer inside the client's timeout.
            Hang,
        }

        /// A local model endpoint answering `script` in order (then 500), and
        /// the request bodies it received.
        async fn scripted_endpoint(
            script: Vec<Reply>,
        ) -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
            let (seen_out, script) = (seen.clone(), Arc::new(script));
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let (seen, next, script) = (seen_out.clone(), next.clone(), script.clone());
                    tokio::spawn(async move {
                        let mut raw = Vec::new();
                        let mut buffer = [0u8; 8192];
                        let body_start = loop {
                            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break at + 4;
                            }
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => raw.extend_from_slice(&buffer[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&raw[..body_start]).to_lowercase();
                        let length: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        while raw.len() < body_start + length {
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => raw.extend_from_slice(&buffer[..n]),
                            }
                        }
                        if let Ok(body) = serde_json::from_slice(&raw[body_start..]) {
                            seen.lock().unwrap().push(body);
                        }
                        let nth = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if matches!(script.get(nth), Some(Reply::Hang)) {
                            tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                            return;
                        }
                        let envelope = |status: &str, text: Option<String>| {
                            let output = match text {
                                Some(text) => {
                                    serde_json::json!([{"content": [{"type": "output_text", "text": text}]}])
                                }
                                None => serde_json::json!([]),
                            };
                            serde_json::json!({"status": status, "output": output,
                                "usage": {"input_tokens": 10, "output_tokens": 5}})
                            .to_string()
                        };
                        let body = match script.get(nth).copied().unwrap_or(Reply::Http500) {
                            Reply::Verdict(action, category) => Some(envelope(
                                "completed",
                                Some(
                                    serde_json::json!({"action": action, "category": category,
                                        "reason": "scripted", "about_nickname": false})
                                    .to_string(),
                                ),
                            )),
                            Reply::Incomplete => Some(envelope("incomplete", None)),
                            Reply::Garbage => Some(envelope("completed", Some("not json".into()))),
                            Reply::Http500 | Reply::Hang => None,
                        };
                        let reply = match body {
                            Some(body) => format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            ),
                            None => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                        };
                        let _ = socket.write_all(reply.as_bytes()).await;
                    });
                }
            });
            (url, seen)
        }

        type RosterEdit = Box<dyn FnOnce(&mut RoomRoster)>;

        thread_local! {
            static AUTHOR_KEY_OVERRIDE: std::cell::RefCell<Option<Option<String>>> =
                const { std::cell::RefCell::new(None) };
            static ROSTER_EDIT: std::cell::RefCell<Option<RosterEdit>> =
                std::cell::RefCell::new(None);
            static NO_SNAPSHOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }

        /// One message through the real `process_message` against a scripted
        /// model. `established` authors are bootstrapped as pre-existing.
        struct Scripted {
            _dir: tempfile::TempDir,
            control: std::path::PathBuf,
            decisions: std::path::PathBuf,
            requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        }

        impl Scripted {
            async fn run(
                script: Vec<Reply>,
                author: &str,
                established: bool,
                content: &str,
                daily_budget_microusd: Option<u64>,
            ) -> Self {
                Self::run_cfg(script, author, established, content, |config| {
                    if let Some(cap) = daily_budget_microusd {
                        config.limits.daily_budget_microusd = cap;
                        config.limits.newcomer.daily_budget_microusd = cap;
                    }
                })
                .await
            }

            async fn run_cfg(
                script: Vec<Reply>,
                author: &str,
                established: bool,
                content: &str,
                tweak: impl FnOnce(&mut Config),
            ) -> Self {
                Self::run_hooked(script, author, established, content, tweak, None).await
            }

            async fn run_hooked(
                script: Vec<Reply>,
                author: &str,
                established: bool,
                content: &str,
                tweak: impl FnOnce(&mut Config),
                hook: Option<std::path::PathBuf>,
            ) -> Self {
                Self::run_full(
                    script,
                    author,
                    established,
                    content,
                    tweak,
                    hook,
                    None,
                    None,
                )
                .await
            }

            /// Run with the message's author key overridden (`None` = no key)
            /// and an edit applied to the cached roster, for the standing tests.
            async fn run_as(
                script: Vec<Reply>,
                author: &str,
                author_key: Option<&str>,
                roster_edit: impl FnOnce(&mut RoomRoster) + 'static,
                tweak: impl FnOnce(&mut Config),
            ) -> Self {
                AUTHOR_KEY_OVERRIDE
                    .with(|cell| *cell.borrow_mut() = Some(author_key.map(str::to_owned)));
                ROSTER_EDIT.with(|cell| *cell.borrow_mut() = Some(Box::new(roster_edit)));
                let run = Self::run_cfg(script, author, false, SPAM, tweak).await;
                AUTHOR_KEY_OVERRIDE.with(|cell| *cell.borrow_mut() = None);
                run
            }

            /// As `run_as`, for an author the tenure registry bootstrapped as an
            /// existing member under their label.
            async fn run_established_as(
                author_key: Option<&str>,
                roster_edit: impl FnOnce(&mut RoomRoster) + 'static,
            ) -> Self {
                AUTHOR_KEY_OVERRIDE
                    .with(|cell| *cell.borrow_mut() = Some(author_key.map(str::to_owned)));
                ROSTER_EDIT.with(|cell| *cell.borrow_mut() = Some(Box::new(roster_edit)));
                let run = Self::run_cfg(
                    vec![BAN, Reply::Incomplete, Reply::Incomplete],
                    "ESTAB009",
                    true,
                    "dm me for details",
                    |_| {},
                )
                .await;
                AUTHOR_KEY_OVERRIDE.with(|cell| *cell.borrow_mut() = None);
                run
            }

            #[allow(clippy::too_many_arguments)]
            async fn run_full(
                script: Vec<Reply>,
                author: &str,
                established: bool,
                content: &str,
                tweak: impl FnOnce(&mut Config),
                hook: Option<std::path::PathBuf>,
                mentions: Option<Vec<crate::event::MentionSpan>>,
                pre_spend_percent: Option<u64>,
            ) -> Self {
                Self::run_flagged(
                    script,
                    author,
                    established,
                    content,
                    tweak,
                    hook,
                    mentions,
                    pre_spend_percent,
                    false,
                )
                .await
            }

            /// As `run_full`, with the reconnect-backlog decision the main loop
            /// made for this message passed to `process_message`.
            #[allow(clippy::too_many_arguments)]
            async fn run_flagged(
                script: Vec<Reply>,
                author: &str,
                established: bool,
                content: &str,
                tweak: impl FnOnce(&mut Config),
                hook: Option<std::path::PathBuf>,
                mentions: Option<Vec<crate::event::MentionSpan>>,
                pre_spend_percent: Option<u64>,
                counts_may_be_inflated: bool,
            ) -> Self {
                let rig = rig(Vec::new());
                crate::alarm::set_hook(hook);
                set_members(&rig, &[(author, false)]);
                let audits = test_audits(&rig);
                let Rig {
                    _dir,
                    control,
                    mut config,
                    state,
                    roster,
                } = rig;
                tweak(&mut config);
                let members = MemberRegistry::open(&_dir.path().join("members.redb")).unwrap();
                let mut existing = vec!["OLDTIMER".to_owned()];
                if established {
                    existing.push(author.to_owned());
                }
                members.bootstrap_room(OWNER, existing, Utc::now()).unwrap();
                let budgets = BudgetLedger::open(&_dir.path().join("budget.redb")).unwrap();
                if let Some(percent) = pre_spend_percent {
                    // Spend already reserved: past the tier-screening share of the
                    // daily cap but under the cap, so a model call is still allowed.
                    budgets
                        .reserve(
                            "earlier-spend",
                            "someone",
                            config.limits.daily_budget_microusd / 100 * percent,
                            Utc::now(),
                            &config.limits,
                        )
                        .expect("the earlier spend fits the budget");
                }
                let (endpoint, requests) = scripted_endpoint(script).await;
                let model = OpenAiModelClient::for_test(&endpoint);
                let message = VerifiedMessage {
                    message_id: format!("{author}-1"),
                    room_owner: OWNER.into(),
                    author_id: author.into(),
                    nickname: "member".into(),
                    content: content.into(),
                    author_claimed_at: Utc::now(),
                    first_observed_at: Utc::now(),
                    edited: false,
                    reply_to_message_id: None,
                    reply_to_author_id: None,
                    mentions,
                    author_verifying_key: AUTHOR_KEY_OVERRIDE
                        .with(|cell| cell.borrow().clone())
                        .unwrap_or_else(|| Some("AUTHORKEY".into())),
                };
                state.record_message(message.clone(), 100, 4096).unwrap();
                let mut roster = roster;
                if let Some(edit) = ROSTER_EDIT.with(|cell| cell.borrow_mut().take()) {
                    edit(roster.get_mut());
                }
                // The snapshot the registry takes from this roster, derived by
                // the production code: the author and the old-timer under the
                // keys the rig signs with, unless an edit made a label shared.
                if !NO_SNAPSHOT.with(|flag| flag.get()) {
                    let roster = roster.get_mut();
                    for (label, key) in [(author, "AUTHORKEY"), ("OLDTIMER", "KEYOLDTIMER")] {
                        roster
                            .nicknames
                            .push((label.to_owned(), format!("nick {label}")));
                        roster
                            .verifying_keys
                            .insert(label.to_owned(), key.to_owned());
                    }
                    members
                        .snapshot_roster(OWNER, roster.snapshot_pairs())
                        .unwrap();
                }
                let _ = process_message(
                    Arc::new(config),
                    Arc::new(state),
                    Arc::new(members),
                    Arc::new(roster),
                    Arc::new(budgets),
                    audits,
                    Arc::new(model),
                    counts_may_be_inflated,
                    message,
                    crate::sponsor::SweepTrigger::default(),
                )
                .await;
                Self {
                    decisions: _dir.path().join("decision-audit.jsonl"),
                    requests,
                    control,
                    _dir,
                }
            }

            fn record(&self) -> serde_json::Value {
                let mut all = lines(&self.decisions);
                assert_eq!(all.len(), 1, "{all:?}");
                all.remove(0)
            }

            /// How many `member ban` commands the service sent to riverctl.
            fn ban_calls(&self) -> usize {
                std::fs::read_to_string(self.control.join("calls.log"))
                    .unwrap_or_default()
                    .lines()
                    .filter(|line| line.contains("member ban"))
                    .count()
            }

            fn model_calls(&self) -> usize {
                self.requests.lock().unwrap().len()
            }
        }

        /// Every classifier payload inside a request body, whichever level of
        /// the request wraps it.
        fn classifier_payloads(value: &serde_json::Value, found: &mut Vec<serde_json::Value>) {
            match value {
                serde_json::Value::String(text) => {
                    let json = text.strip_prefix("untrusted_data=").unwrap_or(text);
                    if let Ok(inner) = serde_json::from_str::<serde_json::Value>(json) {
                        if inner.get("derived_signals").is_some() {
                            found.push(inner);
                        } else {
                            classifier_payloads(&inner, found);
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    items.iter().for_each(|v| classifier_payloads(v, found));
                }
                serde_json::Value::Object(map) if map.contains_key("derived_signals") => {
                    found.push(value.clone());
                }
                serde_json::Value::Object(map) => {
                    map.values().for_each(|v| classifier_payloads(v, found));
                }
                _ => {}
            }
        }

        /// What `counts_may_be_inflated` said in the payload the classifier
        /// read for the message whose own text is `target_content`. `None` if
        /// that message never reached the model.
        fn payload_flag(
            requests: &Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
            target_content: &str,
        ) -> Option<bool> {
            let mut payloads = Vec::new();
            for body in requests.lock().unwrap().iter() {
                classifier_payloads(body, &mut payloads);
            }
            let flags: Vec<bool> = payloads
                .iter()
                .filter(|p| p["untrusted_data"]["target_message"]["content"] == target_content)
                .map(|p| p["derived_signals"]["counts_may_be_inflated"] == true)
                .collect();
            assert!(
                flags.len() <= 1,
                "{target_content} was the target of {} requests",
                flags.len()
            );
            flags.first().copied()
        }

        /// A quiet gap and then one New message, as the main loop sees it: no
        /// reconnect, so the classifier is told the counts are reliable. A
        /// message the loop DID flag shows up as inflated in the same
        /// payload, so the check can fail.
        #[tokio::test]
        async fn a_quiet_gap_and_one_new_message_reaches_the_model_as_reliable() {
            let now = Utc::now();
            // 40 minutes of silence, then this message, on a connection that
            // was made hours ago and is not a reconnect's replay.
            let flagged = counts_may_be_inflated_by_reconnect(
                EventDisposition::New,
                now,
                now,
                Some(now - Duration::hours(3)),
            );
            let quiet = Scripted::run_flagged(
                vec![ALLOW],
                "NEWBIE0A",
                false,
                SPAM,
                |_| {},
                None,
                None,
                None,
                flagged,
            )
            .await;
            assert_eq!(payload_flag(&quiet.requests, SPAM), Some(false));
            let backlog = Scripted::run_flagged(
                vec![ALLOW],
                "NEWBIE0B",
                false,
                SPAM,
                |_| {},
                None,
                None,
                None,
                true,
            )
            .await;
            assert_eq!(
                payload_flag(&backlog.requests, SPAM),
                Some(true),
                "the check must be able to see a flagged message"
            );
        }

        struct Outcome {
            flags: Vec<Option<bool>>,
            order: Vec<usize>,
            /// Every deadline the hold asked the clock to wait for.
            deadlines: Vec<DateTime<Utc>>,
            /// Barriers the loop acknowledged.
            barriers: usize,
            received_at: DateTime<Utc>,
        }

        /// One message fed to `run_scenario`: author key, how many seconds
        /// before receipt it was typed, and whether the reader delivered it
        /// shortly after a reconnect.
        #[derive(Clone)]
        struct Fed {
            key: Option<&'static str>,
            age: i64,
            after_reconnect: bool,
        }

        fn fed(key: &'static str, age: i64) -> Fed {
            Fed {
                key: Some(key),
                age,
                after_reconnect: false,
            }
        }

        /// Feeds the events through the production queue handling: the same
        /// `Queued` items, `record_message`, then `Dispatch::dispatch_recorded`
        /// (reconnect check, late-burst observation, hold, barrier, permit,
        /// `process_message`). Only the clock is injected: the wait for the end
        /// of the window returns at once, so nothing sleeps and the barrier is
        /// what orders the verdict after later events. Returns what each
        /// message's classifier payload said, in feed order, plus the order in
        /// which the messages reached the model.
        ///
        /// `block_loop` holds the only classification slot while a non-late
        /// message is dispatched, so the loop is stuck on a permit with the
        /// held messages' barriers queued behind it.
        async fn run_scenario(fed: Vec<Fed>, slots: usize, block_loop: bool) -> Outcome {
            let n = fed.len();
            let authors: Vec<String> = (0..n).map(|i| format!("LATER{i:03}")).collect();
            let rig = rig(Vec::new());
            let known: Vec<(&str, bool)> = authors.iter().map(|a| (a.as_str(), false)).collect();
            set_members(&rig, &known);
            let audits = test_audits(&rig);
            let Rig {
                _dir,
                config,
                state,
                roster,
                ..
            } = rig;
            let members = MemberRegistry::open(&_dir.path().join("members.redb")).unwrap();
            members
                .bootstrap_room(OWNER, vec!["OLDTIMER".to_owned()], Utc::now())
                .unwrap();
            let budgets = BudgetLedger::open(&_dir.path().join("budget.redb")).unwrap();
            let (endpoint, requests) = scripted_endpoint(vec![ALLOW; n]).await;
            let model = Arc::new(OpenAiModelClient::for_test(&endpoint));
            let (tx, mut rx) = mpsc::channel::<Queued>(4096);
            let deadlines = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorded_deadlines = deadlines.clone();
            let barrier_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted_barriers = barrier_count.clone();
            let concurrency = Arc::new(Semaphore::new(slots));
            let state = Arc::new(state);
            let dispatch = Dispatch {
                config: Arc::new(config),
                state: state.clone(),
                members: Arc::new(members),
                roster: Arc::new(roster),
                budgets: Arc::new(budgets),
                audits,
                model,
                concurrency: concurrency.clone(),
                late_bursts: Arc::new(LateBurstDetector::default()),
                queue: tx.downgrade(),
                wait_until: Arc::new(move |deadline| {
                    deadlines.lock().unwrap().push(deadline);
                    Box::pin(async {})
                }),
                barriers: BarrierCoalescer::new(),
                logged_reconnect: Default::default(),
                sponsor_trigger: Default::default(),
            };
            let reconnected_at = Utc::now();
            let received_at = reconnected_at + Duration::seconds(1);
            let mut texts = Vec::new();
            for (i, f) in fed.iter().enumerate() {
                let text = format!("{SPAM} number {i}");
                texts.push(text.clone());
                let message = VerifiedMessage {
                    message_id: format!("late-{i}"),
                    room_owner: OWNER.into(),
                    author_id: authors[i].clone(),
                    nickname: "member".into(),
                    content: text,
                    author_claimed_at: if f.after_reconnect {
                        reconnected_at - Duration::seconds(f.age)
                    } else {
                        received_at - Duration::seconds(f.age)
                    },
                    first_observed_at: received_at,
                    edited: false,
                    reply_to_message_id: None,
                    reply_to_author_id: None,
                    mentions: None,
                    author_verifying_key: f.key.map(|k| format!("KEY{k}")),
                };
                tx.send(Queued::Event(Box::new(ReaderEvent {
                    event: RoomEvent::Message(message),
                    received_at,
                    reconnected_at: f.after_reconnect.then_some(reconnected_at),
                })))
                .await
                .ok()
                .unwrap();
            }
            let blocker = if block_loop {
                Some(concurrency.clone().acquire_owned().await.unwrap())
            } else {
                None
            };
            let loop_task = {
                let state = state.clone();
                tokio::spawn(async move {
                    while let Some(queued) = rx.recv().await {
                        let ReaderEvent {
                            event,
                            received_at,
                            reconnected_at,
                        } = match queued {
                            Queued::Barrier(ack) => {
                                counted_barriers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                let _ = ack.send(());
                                continue;
                            }
                            Queued::Event(e) => *e,
                        };
                        let RoomEvent::Message(message) = event else {
                            continue;
                        };
                        let (disposition, message) =
                            state.record_message(message, 100, 4096).unwrap();
                        dispatch
                            .dispatch_recorded(disposition, message, received_at, reconnected_at)
                            .await
                            .unwrap();
                    }
                })
            };
            if let Some(permit) = blocker {
                // The loop is now stuck on a permit with barriers behind it.
                for _ in 0..200 {
                    tokio::task::yield_now().await;
                }
                drop(permit);
            }
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    if requests.lock().unwrap().len() >= n {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the messages were never all classified (deadlock?)");
            drop(tx);
            loop_task.await.unwrap();
            let flags = texts.iter().map(|t| payload_flag(&requests, t)).collect();
            let mut payloads = Vec::new();
            for body in requests.lock().unwrap().iter() {
                classifier_payloads(body, &mut payloads);
            }
            let order = payloads
                .iter()
                .filter_map(|p| {
                    texts
                        .iter()
                        .position(|t| p["untrusted_data"]["target_message"]["content"] == *t)
                })
                .collect();
            let deadlines = recorded_deadlines.lock().unwrap().clone();
            Outcome {
                flags,
                order,
                deadlines,
                barriers: barrier_count.load(std::sync::atomic::Ordering::SeqCst),
                received_at,
            }
        }

        const SIX: [&str; 6] = ["KA", "KB", "KC", "KD", "KE", "KF"];

        /// The shape (illustrative figures): no reconnect, the reader fell behind and
        /// recovered by itself, so 20 messages from 6 members all arrive 20 to
        /// 40 minutes after they were typed. Every one is flagged, the first
        /// included, though it arrived before the burst was evident.
        #[tokio::test]
        async fn a_self_recovering_stall_flags_every_late_message_first_included() {
            let entries = (0..20)
                .map(|i| fed(SIX[i % 6], 2400 - i as i64 * 90))
                .collect();
            let flags = run_scenario(entries, 2, false).await.flags;
            assert_eq!(flags, vec![Some(true); 20]);
        }

        /// The loop is blocked on a permit for a non-late message between the
        /// late ones, so a verdict taken on a relative timer would settle
        /// before the completing messages are observed. The barrier keeps the
        /// first messages waiting for them.
        #[tokio::test]
        async fn a_blocked_loop_does_not_let_the_first_late_messages_settle_early() {
            let mut entries = vec![fed("KA", 900), fed("KB", 900)];
            entries.push(Fed {
                key: Some("KLIVE"),
                age: 1,
                after_reconnect: false,
            });
            entries.push(fed("KC", 900));
            entries.push(fed("KD", 900));
            let flags = run_scenario(entries, 1, true).await.flags;
            assert_eq!(
                flags,
                vec![Some(true), Some(true), Some(false), Some(true), Some(true)]
            );
        }

        /// Live messages in the same period are not flagged: they are not late.
        #[tokio::test]
        async fn live_messages_during_a_stall_recovery_are_not_flagged() {
            let entries = vec![
                fed("KA", 900),
                fed("KB", 800),
                fed("KC", 700),
                fed("KD", 5),
                fed("KE", 0),
            ];
            let flags = run_scenario(entries, 2, false).await.flags;
            assert_eq!(
                flags,
                vec![Some(true), Some(true), Some(true), Some(false), Some(false)]
            );
        }

        /// One member backdating many messages triggers nothing.
        #[tokio::test]
        async fn one_author_backdating_many_messages_triggers_nothing() {
            let entries = (0..12).map(|i| fed("KSOLO", 600 + i)).collect();
            let flags = run_scenario(entries, 2, false).await.flags;
            assert_eq!(flags, vec![Some(false); 12]);
        }

        #[tokio::test]
        async fn two_authors_trigger_nothing() {
            let entries = (0..10)
                .map(|i| fed(if i % 2 == 0 { "KA" } else { "KB" }, 600 + i))
                .collect();
            let flags = run_scenario(entries, 2, false).await.flags;
            assert_eq!(flags, vec![Some(false); 10]);
        }

        /// Messages without a verified key do not count toward the three.
        #[tokio::test]
        async fn late_messages_with_no_key_do_not_count() {
            let keyless = Fed {
                key: None,
                age: 600,
                after_reconnect: false,
            };
            let entries = vec![
                fed("KA", 600),
                fed("KB", 600),
                keyless.clone(),
                keyless.clone(),
                keyless,
            ];
            let flags = run_scenario(entries, 2, false).await.flags;
            assert_eq!(flags, vec![Some(false); 5]);
        }

        /// Held messages do not occupy classification slots: with ONE slot,
        /// three held messages and then a live one still complete (a design
        /// that took a permit before holding would stall the loop on the
        /// second), and the live message reaches the model first.
        #[tokio::test]
        async fn held_messages_do_not_occupy_classification_slots() {
            let entries = vec![
                fed("KSOLO", 600),
                fed("KSOLO", 601),
                fed("KSOLO", 602),
                fed("KLIVE", 0),
            ];
            let Outcome { flags, order, .. } = run_scenario(entries, 1, false).await;
            assert_eq!(flags, vec![Some(false); 4]);
            assert_eq!(
                order.first(),
                Some(&3),
                "the live message goes first: {order:?}"
            );
        }

        /// A single key's backdated flood never sets the flag, so every message
        /// is held; the held messages share barriers, so they cost a bounded
        /// number of queue slots and not one each.
        #[tokio::test]
        async fn a_backdated_flood_from_one_key_adds_a_bounded_number_of_barriers() {
            let entries: Vec<Fed> = (0..40).map(|i| fed("KSOLO", 600 + i)).collect();
            let outcome = run_scenario(entries, 2, false).await;
            assert_eq!(outcome.flags, vec![Some(false); 40]);
            assert!(
                (1..=6).contains(&outcome.barriers),
                "{} barriers for 40 held messages",
                outcome.barriers
            );
        }

        /// The hold waits for the end of the detector's window on the reader's
        /// clock: received_at plus the window, for exactly the held messages.
        #[tokio::test]
        async fn the_hold_waits_until_the_end_of_the_window_after_receipt() {
            let entries = vec![fed("KA", 600), fed("KLIVE", 0), fed("KB", 600)];
            let outcome = run_scenario(entries, 2, false).await;
            let end =
                outcome.received_at + Duration::seconds(crate::state::LATE_BURST_WINDOW_SECONDS);
            assert_eq!(outcome.deadlines, vec![end, end]);
        }

        /// A reconnect's backlog through a one-slot queue with a blocked
        /// loop: every backlog message is flagged by the reconnect trigger at
        /// receipt, the first included, and a live message is not.
        #[tokio::test]
        async fn a_reconnect_backlog_is_flagged_per_message_through_a_blocked_loop() {
            let mut entries: Vec<Fed> = (0..6)
                .map(|i| Fed {
                    key: Some("KONE"),
                    age: 2400 - i * 190,
                    after_reconnect: true,
                })
                .collect();
            entries.push(Fed {
                key: Some("KLIVE"),
                age: 0,
                after_reconnect: false,
            });
            let flags = run_scenario(entries, 1, true).await.flags;
            let mut expected = vec![Some(true); 6];
            expected.push(Some(false));
            assert_eq!(flags, expected);
        }

        /// Only a reader failure makes the next connection's replay backlog;
        /// the first connection and the predictable idle refresh do not.
        #[test]
        fn only_a_failure_makes_the_next_connection_a_reconnect() {
            let now = Utc::now();
            assert_eq!(next_reconnected_at(true, now), Some(now));
            assert_eq!(next_reconnected_at(false, now), None);
        }

        /// Masked text that would trip a rule sends the message to the model (an
        /// established member's ordinary message is not screened) and nothing acts
        /// on it: no ban, escalation or self-delete notice reaches the room.
        #[tokio::test]
        async fn masked_actionable_text_calls_the_model_and_takes_no_action() {
            let span = crate::event::MentionSpan {
                start: 7,
                end: 21,
                member_id: "OTHER000".into(),
                verifying_key: Some("OTHERKEY".into()),
                name_source: Some("nickname".into()),
            };
            let content = "thanks @?invitation=x ok";
            let run = Scripted::run_full(
                vec![ALLOW],
                "ESTAB021",
                true,
                content,
                |_| {},
                None,
                Some(vec![span.clone()]),
                None,
            )
            .await;
            assert_eq!(
                run.model_calls(),
                1,
                "masked actionable text goes to the model"
            );
            let calls = std::fs::read_to_string(run.control.join("calls.log")).unwrap_or_default();
            for acted in [
                "member ban",
                "message delete",
                "message send",
                "message reply",
            ] {
                assert!(
                    !calls.contains(acted),
                    "unexpected room call {acted:?}: {calls}"
                );
            }
            // Control: ordinary text with a nickname span is not routed.
            let plain = Scripted::run_full(
                vec![ALLOW],
                "ESTAB022",
                true,
                "thanks @Bob ok",
                |_| {},
                None,
                Some(vec![crate::event::MentionSpan {
                    start: 7,
                    end: 11,
                    ..span
                }]),
                None,
            )
            .await;
            assert_eq!(plain.model_calls(), 0);
        }

        /// Both masked-text routes sit behind the tier-screening budget gate. With
        /// spend past the gate's share of the cap but under the cap, a model call
        /// would still be allowed, so only the gate stops these. A term the
        /// author typed is ordinary routing and is not gated.
        #[tokio::test]
        async fn the_masked_routes_stop_at_the_screening_share_of_the_budget() {
            let span = |start: usize, end: usize| crate::event::MentionSpan {
                start,
                end,
                member_id: "OTHER000".into(),
                verifying_key: Some("OTHERKEY".into()),
                name_source: Some("nickname".into()),
            };
            let calls = |author: &'static str,
                         content: &'static str,
                         spans: Vec<crate::event::MentionSpan>,
                         spend: Option<u64>| async move {
                Scripted::run_full(
                    vec![ALLOW],
                    author,
                    true,
                    content,
                    |_| {},
                    None,
                    Some(spans),
                    spend,
                )
                .await
                .model_calls()
            };
            for (author, content, spans) in [
                ("ESTAB023", "thanks @?invitation=x ok", vec![span(7, 21)]),
                ("ESTAB024", "thanks @nsfw ok", vec![span(7, 12)]),
            ] {
                assert_eq!(
                    calls(author, content, spans.clone(), None).await,
                    1,
                    "{content:?}"
                );
                assert_eq!(
                    calls(author, content, spans, Some(80)).await,
                    0,
                    "{content:?}"
                );
            }
            // Control: the same spend does not stop a term the author typed.
            assert_eq!(
                calls("ESTAB025", "nsfw thanks @Bob", vec![span(12, 16)], Some(80)).await,
                1
            );
        }

        /// Tenure is kept per full key: the listed key keeps the label's
        /// record, and a key sharing the label inherits nothing.
        #[tokio::test]
        async fn tenure_follows_the_full_key_not_the_label() {
            let existing =
                |run: Scripted| run.record()["tenure"]["bootstrapped_as_existing"].clone();
            // The one key the room lists under the label keeps the tenure.
            let real = Scripted::run_established_as(Some("AUTHORKEY"), |_| {}).await;
            assert_eq!(existing(real), true, "the listed key keeps its tenure");
            // A different key under the same label starts as a newcomer.
            let lookalike = Scripted::run_established_as(Some("OTHERKEY"), |_| {}).await;
            assert_eq!(
                existing(lookalike),
                false,
                "a look-alike key inherits nothing"
            );
            // A label the room lists under two keys adopts nothing, even for the real key.
            let ambiguous = Scripted::run_established_as(Some("AUTHORKEY"), |roster| {
                roster.ambiguous_labels.insert("ESTAB009".into());
            })
            .await;
            assert_eq!(
                existing(ambiguous),
                false,
                "an ambiguous label adopts nothing"
            );
            // No key: lowest tier.
            let keyless = Scripted::run_established_as(None, |_| {}).await;
            assert_eq!(existing(keyless), false, "a keyless message has no tenure");
        }

        /// The protections of a full member hold when the key is missing, but
        /// a different key under the label is not protected by it.
        #[tokio::test]
        async fn full_member_protections_do_not_need_a_key_but_leniency_does() {
            let action =
                |run: Scripted| run.record()["decided_action"].as_str().unwrap().to_owned();
            let real = Scripted::run_established_as(Some("AUTHORKEY"), |_| {}).await;
            assert_eq!(action(real), "warn", "the listed key: ban downgraded");
            let keyless = Scripted::run_established_as(None, |_| {}).await;
            assert_eq!(action(keyless), "warn", "no key: protected by the label");
            let lookalike = Scripted::run_established_as(Some("OTHERKEY"), |_| {}).await;
            assert_eq!(action(lookalike), "ban", "another key: no tier, ban kept");
        }

        /// Before the roster snapshot exists a message that carries a key gets
        /// no tier and no protection by the label; one with no key keeps the
        /// label's protection.
        #[tokio::test]
        async fn before_the_snapshot_only_a_keyless_message_borrows_the_labels_protection() {
            let action =
                |run: Scripted| run.record()["decided_action"].as_str().unwrap().to_owned();
            NO_SNAPSHOT.with(|flag| flag.set(true));
            let keyed = Scripted::run_established_as(Some("OTHERKEY"), |_| {}).await;
            let keyless = Scripted::run_established_as(None, |_| {}).await;
            NO_SNAPSHOT.with(|flag| flag.set(false));
            assert_eq!(action(keyed), "ban", "a keyed look-alike has no standing");
            assert_eq!(
                action(keyless),
                "warn",
                "a keyless message keeps the label's"
            );
        }

        const BAN: Reply = Reply::Verdict("ban", "abuse");
        const WARN: Reply = Reply::Verdict("warn", "abuse");
        const ALLOW: Reply = Reply::Verdict("allow", "none");
        const SPAM: &str = "buy my coins now, link in bio";

        /// A severe first pass whose second opinion is incomplete twice keeps its
        /// action, is recorded as unconfirmed, and raises the alarm.
        #[tokio::test]
        async fn a_ban_stands_when_the_second_opinion_is_incomplete_twice() {
            let before = alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed);
            let run = Scripted::run(
                vec![BAN, Reply::Incomplete, Reply::Incomplete],
                "NEWBIE01",
                false,
                SPAM,
                None,
            )
            .await;
            let record = run.record();
            assert_eq!(record["decided_action"], "ban", "{record}");
            assert!(record["verifier"].is_null());
            let note = record["second_opinion_note"].as_str().unwrap();
            assert!(note.contains("first pass stands"), "{note}");
            assert_eq!(
                run.model_calls(),
                3,
                "first pass, second opinion, one retry"
            );
            assert_eq!(run.ban_calls(), 1, "the ban was actually sent to riverctl");
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed),
                before + 1
            );
            // The retry asks for twice the configured budget (capped at 4096).
            let requests = run.requests.lock().unwrap();
            let configured = requests[1]["max_output_tokens"].as_u64().unwrap();
            assert_eq!(
                requests[2]["max_output_tokens"].as_u64().unwrap(),
                (configured * 2).min(4096)
            );
        }

        #[tokio::test]
        async fn a_warning_stands_when_the_second_opinion_is_incomplete_twice() {
            let run = Scripted::run(
                vec![WARN, Reply::Incomplete, Reply::Incomplete],
                "NEWBIE02",
                false,
                SPAM,
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "warn");
        }

        /// An unparseable second opinion is treated like an incomplete one.
        #[tokio::test]
        async fn an_unparseable_second_opinion_is_retried_and_the_first_pass_stands() {
            let run = Scripted::run(
                vec![BAN, Reply::Garbage, Reply::Garbage],
                "NEWBIE03",
                false,
                SPAM,
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "ban");
            assert_eq!(run.model_calls(), 3);
        }

        /// Incomplete, then a complete retry: the retry's verdict decides, in
        /// either direction.
        #[tokio::test]
        async fn a_complete_retry_decides() {
            let run = Scripted::run(
                vec![BAN, Reply::Incomplete, ALLOW],
                "NEWBIE04",
                false,
                SPAM,
                None,
            )
            .await;
            let record = run.record();
            assert_eq!(record["decided_action"], "allow", "{record}");
            assert_eq!(record["verifier"]["action"], "allow");
            assert!(record["second_opinion_note"]
                .as_str()
                .unwrap()
                .contains("used the retry"));
            let run = Scripted::run(
                vec![BAN, Reply::Incomplete, WARN],
                "NEWBIE05",
                false,
                SPAM,
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "warn");
        }

        /// The retry is reserved in the ledger at its larger worst case: with a
        /// daily cap that fits the normal second opinion but not the larger one,
        /// the retry is refused BEFORE any request is sent, and the first pass
        /// stands. With room for it, the retry goes out.
        #[tokio::test]
        async fn the_retry_is_reserved_at_its_larger_budget() {
            let tight = Scripted::run(
                vec![BAN, Reply::Incomplete, ALLOW],
                "NEWBIE06",
                false,
                SPAM,
                Some(100_000),
            )
            .await;
            assert_eq!(tight.model_calls(), 2, "the retry must not be sent");
            assert_eq!(tight.record()["decided_action"], "ban");
            let roomy = Scripted::run(
                vec![BAN, Reply::Incomplete, ALLOW],
                "NEWBIE07",
                false,
                SPAM,
                Some(500_000),
            )
            .await;
            assert_eq!(roomy.model_calls(), 3);
            assert_eq!(roomy.record()["decided_action"], "allow");
        }

        /// Every OTHER way the second opinion can fail on a severe first pass
        /// also keeps the first pass: an HTTP error (not retried, there is no
        /// answer to be more patient with), a timeout, a budget refusal and a
        /// request-rate refusal.
        #[tokio::test]
        async fn every_kind_of_second_opinion_failure_keeps_a_severe_first_pass() {
            let http =
                Scripted::run(vec![BAN, Reply::Http500], "NEWBIE08", false, SPAM, None).await;
            assert_eq!(http.model_calls(), 2, "an HTTP failure is not retried");
            assert_eq!(http.record()["decided_action"], "ban");

            let timeout =
                Scripted::run_cfg(vec![BAN, Reply::Hang], "NEWBIE12", false, SPAM, |_| {}).await;
            assert_eq!(timeout.record()["decided_action"], "ban");

            // The second opinion's reservation is refused by the daily budget
            // (it fits the first pass but not the second opinion).
            let budget =
                Scripted::run(vec![BAN, ALLOW], "NEWBIE13", false, SPAM, Some(20_000)).await;
            assert_eq!(
                budget.model_calls(),
                1,
                "no request after a refused reservation"
            );
            assert_eq!(budget.record()["decided_action"], "ban");

            // The second call is refused by the per-minute request limit.
            let rate = Scripted::run_cfg(vec![BAN, ALLOW], "NEWBIE14", false, SPAM, |config| {
                config.limits.requests_per_minute = 1;
                config.limits.newcomer.requests_per_minute = 1;
            })
            .await;
            assert_eq!(rate.model_calls(), 1);
            assert_eq!(rate.record()["decided_action"], "ban");

            // The same for a warning.
            let warn =
                Scripted::run(vec![WARN, Reply::Http500], "NEWBIE15", false, SPAM, None).await;
            assert_eq!(warn.record()["decided_action"], "warn");
        }

        /// A nudge whose second opinion fails in ANY way keeps the nudge (an unusable
        /// answer is not retried, and raises no alarm).
        #[tokio::test]
        async fn a_nudge_with_an_unusable_second_opinion_keeps_the_nudge() {
            let before = alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed);
            for (n, reply) in [Reply::Incomplete, Reply::Garbage].into_iter().enumerate() {
                let run = Scripted::run(
                    vec![Reply::Verdict("nudge", "off_topic"), reply],
                    &format!("NEWBIE9{n}"),
                    false,
                    SPAM,
                    None,
                )
                .await;
                assert_eq!(run.model_calls(), 2, "no retry for a nudge");
                let record = run.record();
                assert_eq!(record["decided_action"], "nudge", "{record}");
                assert!(record["second_opinion_note"]
                    .as_str()
                    .unwrap()
                    .contains("unconfirmed"));
            }
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed),
                before
            );
            let http = Scripted::run(
                vec![Reply::Verdict("nudge", "off_topic"), Reply::Http500],
                "NEWBIE98",
                false,
                SPAM,
                None,
            )
            .await;
            assert_eq!(http.record()["decided_action"], "nudge");
            let timeout = Scripted::run_cfg(
                vec![Reply::Verdict("nudge", "off_topic"), Reply::Hang],
                "NEWBIE97",
                false,
                SPAM,
                |_| {},
            )
            .await;
            assert_eq!(timeout.record()["decided_action"], "nudge");
        }

        // ---- the fixed escalation, end to end ------------------------------

        /// First pass flags sexual content, the second opinion goes soft: the
        /// listed term makes it a ban anyway.
        #[tokio::test]
        async fn a_listed_term_with_a_first_pass_flag_is_a_ban_whatever_the_second_opinion_says() {
            let run = Scripted::run(
                vec![
                    Reply::Verdict("warn", "nsfw"),
                    Reply::Verdict("warn", "off_topic"),
                ],
                "NEWBIE10",
                false,
                "Child porn",
                None,
            )
            .await;
            let record = run.record();
            assert_eq!(record["decided_action"], "ban", "{record}");
            assert_eq!(run.ban_calls(), 1);
            assert!(record["second_opinion_note"]
                .as_str()
                .unwrap()
                .contains("Fixed escalation"));
        }

        /// A newcomer REPORTING such content in a nudge-level message is not
        /// banned: the first-pass finding is only a nudge.
        #[tokio::test]
        async fn a_newcomer_reporting_such_content_is_not_banned() {
            let run = Scripted::run(
                vec![
                    Reply::Verdict("nudge", "nsfw"),
                    Reply::Verdict("nudge", "nsfw"),
                ],
                "NEWBIE17",
                false,
                "someone posted child porn in the room, please look",
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "nudge");
            assert_eq!(run.ban_calls(), 0);
        }

        /// A second opinion that confirmed allow is never overridden by the term
        /// rule.
        #[tokio::test]
        async fn a_confirmed_allow_is_not_overridden_by_the_term_rule() {
            let run = Scripted::run(
                vec![Reply::Verdict("warn", "nsfw"), ALLOW],
                "NEWBIE18",
                false,
                "Child porn",
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "allow");
            assert_eq!(run.ban_calls(), 0);
        }

        /// The term alone never acts: if the first pass did not flag the message
        /// as sexual, nothing is escalated, for a newcomer or an established
        /// member.
        #[tokio::test]
        async fn a_listed_term_without_the_first_pass_flag_does_nothing() {
            for (author, established) in [("NEWBIE11", false), ("ESTAB001", true)] {
                let run = Scripted::run(vec![ALLOW], author, established, "Child porn", None).await;
                assert_eq!(run.record()["decided_action"], "allow", "{author}");
                let run = Scripted::run(
                    vec![
                        Reply::Verdict("warn", "off_topic"),
                        Reply::Verdict("warn", "off_topic"),
                    ],
                    author,
                    established,
                    "Child porn",
                    None,
                )
                .await;
                assert_eq!(run.record()["decided_action"], "warn", "{author}");
            }
        }

        /// The term rule never bans a full member by itself: with the first-pass
        /// flag AND a listed term, an established member still gets the second
        /// opinion's warning, and an unconfirmed ban of one is a warning.
        #[tokio::test]
        async fn the_term_rule_never_bans_an_established_member_on_its_own() {
            let run = Scripted::run(
                vec![
                    Reply::Verdict("warn", "nsfw"),
                    Reply::Verdict("warn", "nsfw"),
                ],
                "ESTAB002",
                true,
                "Child porn",
                None,
            )
            .await;
            let record = run.record();
            assert_eq!(record["decided_action"], "warn", "{record}");
            assert!(record["second_opinion_note"].is_null(), "{record}");
            let run = Scripted::run(
                vec![
                    Reply::Verdict("ban", "sexual_exploitation"),
                    Reply::Incomplete,
                    Reply::Incomplete,
                ],
                "ESTAB003",
                true,
                "Child porn",
                None,
            )
            .await;
            assert_eq!(run.record()["decided_action"], "warn");
        }

        // ---- full members and unconfirmed bans ---------------------------

        /// A full member is never banned without a confirmed second opinion: an
        /// unconfirmed ban becomes a warning, and a human is told (once, batched).
        #[tokio::test]
        async fn an_unconfirmed_ban_of_a_full_member_is_a_warning_and_notifies() {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("hook.out");
            let hook = dir.path().join("hook.sh");
            std::fs::write(
                &hook,
                format!("#!/bin/sh\necho \"$1|$2\" >> {}\n", out.display()),
            )
            .unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            let before = alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed);
            let run = Scripted::run_hooked(
                vec![BAN, Reply::Incomplete, Reply::Incomplete],
                "ESTAB004",
                true,
                "dm me for details",
                |_| {},
                Some(hook),
            )
            .await;
            let record = run.record();
            assert_eq!(record["decided_action"], "warn", "{record}");
            assert_eq!(run.ban_calls(), 0, "no ban may be sent for a full member");
            assert!(record["second_opinion_note"]
                .as_str()
                .unwrap()
                .contains("full member"));
            assert_eq!(
                alarm_count(crate::alarm::AlarmKind::SecondOpinionUnconfirmed),
                before + 1
            );
            let id = record["decision_id"].as_str().unwrap().to_owned();
            let mut text = String::new();
            for _ in 0..100 {
                text = std::fs::read_to_string(&out).unwrap_or_default();
                if text.contains("full_member_ban_reduced") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(
                text.contains(&format!(
                    "full_member_ban_reduced|{}: a severe decision on a full member could not be confirmed and was reduced to a warning: {id}",
                    crate::room_policy::bot_name()
                )),
                "{text}"
            );
            // The per-decision alarm itself does not run the hook.
            assert!(!text.contains("second_opinion_unconfirmed"), "{text}");
        }

        /// A warning of a full member stands as a warning, and a probationary
        /// member's unconfirmed ban stays a ban.
        #[tokio::test]
        async fn only_an_unconfirmed_ban_of_a_full_member_is_reduced() {
            let warn = Scripted::run(
                vec![WARN, Reply::Incomplete, Reply::Incomplete],
                "ESTAB005",
                true,
                "dm me for details",
                None,
            )
            .await;
            assert_eq!(warn.record()["decided_action"], "warn");
            let newcomer = Scripted::run(
                vec![BAN, Reply::Incomplete, Reply::Incomplete],
                "NEWBIE16",
                false,
                "dm me for details",
                None,
            )
            .await;
            assert_eq!(newcomer.record()["decided_action"], "ban");
        }
    }
}
