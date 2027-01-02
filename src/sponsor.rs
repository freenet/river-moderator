//! Automatic, silent sponsorship of provisional (proof-of-work admitted)
//! members, and the inviter alert that goes with it.
//!
//! A provisional member holds only their two newest messages. A member can
//! sponsor one, making them an ordinary member invited by the sponsor. This
//! module does that for newcomers who have earned it, through a dedicated
//! sponsor identity and never the room owner key, so that every sponsored
//! member shares one inviter and banning that inviter would remove them all.
//!
//! Nothing here posts to the room. Every outcome is audited, and every failure
//! to read state, budgets or the room means NOT sponsoring.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use crate::{
    config::{Config, SponsorConfig, SponsorMode},
    membership::MemberRegistry,
    river_action::RoomRoster,
    state::{JudgmentRecord, ModerationState, SponsorClaim, SponsoredRecord, ToldBans},
};

fn short_hash(value: &str) -> String {
    blake3::hash(value.as_bytes()).to_hex()[..24].to_owned()
}

/// Why a member is not (yet) sponsored. Logged and audited; never shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    CurrentlyBanned,
    InAbuseRecord(&'static str),
    AlreadySponsored,
    HasFlaggedMessage,
    ActiveWarning,
    NotPresentLongEnough,
    NotEnoughCleanMessages,
    CleanMessagesTooClustered,
    NoFirstSeen,
    /// A message of theirs has no judgment of its current content.
    UnjudgedMessage,
    /// Something of the bot's is still in flight against them.
    ActionInFlight,
}

/// What the abuse record says about a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abuse {
    Banned,
    Warned,
}

/// The evidence a sponsorship rests on, audited with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub first_seen: DateTime<Utc>,
    pub present_minutes: i64,
    /// `(message_id, message time, judgment decision id)` of each clean message.
    pub clean_messages: Vec<(String, DateTime<Utc>, String)>,
    pub distinct_minutes: usize,
}

/// Everything the criteria need, already read. Pure so each criterion is tested
/// alone.
pub struct Facts<'a> {
    pub now: DateTime<Utc>,
    pub first_seen: Option<DateTime<Utc>>,
    /// Judgments of the member's messages that still exist (not deleted).
    pub judgments: &'a [JudgmentRecord],
    pub currently_banned: bool,
    pub abuse: Option<Abuse>,
    pub already_sponsored: bool,
    /// A warning from the bot is standing against the member right now.
    pub active_warning: bool,
    /// A recorded message of theirs has no judgment of its current content
    /// (never judged, edited since, or the judgment could not be written).
    pub unjudged_message: bool,
    /// A claimed or pending ban, deadline, notice or queued warning exists.
    pub action_in_flight: bool,
}

pub fn evaluate(config: &SponsorConfig, facts: &Facts<'_>) -> Result<Evidence, Refusal> {
    if facts.currently_banned {
        return Err(Refusal::CurrentlyBanned);
    }
    match facts.abuse {
        Some(Abuse::Banned) => return Err(Refusal::InAbuseRecord("banned")),
        Some(Abuse::Warned) => return Err(Refusal::InAbuseRecord("warned")),
        None => {}
    }
    if facts.already_sponsored {
        return Err(Refusal::AlreadySponsored);
    }
    if facts.active_warning {
        return Err(Refusal::ActiveWarning);
    }
    if facts.action_in_flight {
        return Err(Refusal::ActionInFlight);
    }
    // Any message the model flagged, or could not judge as clean while acting
    // on it, disqualifies: "no warning, no flag, no ban decision".
    if facts.judgments.iter().any(|j| !j.clean) {
        return Err(Refusal::HasFlaggedMessage);
    }
    if facts.unjudged_message {
        return Err(Refusal::UnjudgedMessage);
    }
    let first_seen = facts.first_seen.ok_or(Refusal::NoFirstSeen)?;
    // Clamped at zero. `first_seen` is the bot's own observation time
    // (`first_observed_at`), not the author's claimed time, so it is ahead of
    // `now` only if the host clock stepped back; that must not refuse a member
    // under `min_present_minutes = 0`.
    let present = (facts.now - first_seen).max(Duration::zero());
    if present < Duration::minutes(config.min_present_minutes as i64) {
        return Err(Refusal::NotPresentLongEnough);
    }
    let mut clean: Vec<&JudgmentRecord> = facts
        .judgments
        .iter()
        .filter(|j| j.clean && !j.pending)
        .collect();
    clean.sort_by_key(|j| (j.message_at, j.message_id.clone()));
    if clean.len() < config.min_clean_messages {
        return Err(Refusal::NotEnoughCleanMessages);
    }
    let minutes: HashSet<i64> = clean
        .iter()
        .map(|j| j.message_at.timestamp().div_euclid(60))
        .collect();
    if minutes.len() < config.min_clean_distinct_minutes {
        return Err(Refusal::CleanMessagesTooClustered);
    }
    Ok(Evidence {
        first_seen,
        present_minutes: present.num_minutes(),
        clean_messages: clean
            .iter()
            .map(|j| (j.message_id.clone(), j.message_at, j.decision_id.clone()))
            .collect(),
        distinct_minutes: minutes.len(),
    })
}

/// The durable abuse record for a key: every key the bot banned (any list, no
/// expiry) or formally warned (until `warning_expiry_days`).
pub fn abuse_record(
    state: &ModerationState,
    config: &SponsorConfig,
    room_owner: &str,
    member_id: &str,
    verifying_key: &str,
    now: DateTime<Utc>,
) -> Result<Option<Abuse>> {
    for id in [verifying_key, member_id] {
        if state.banned_key(room_owner, id)?.is_some() {
            return Ok(Some(Abuse::Banned));
        }
    }
    for id in [verifying_key, member_id] {
        if let Some(warned) = state.warned_key_any(room_owner, id)? {
            if warned.warned_at > now - Duration::days(config.warning_expiry_days as i64) {
                return Ok(Some(Abuse::Warned));
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Serialize)]
struct SponsorAuditRecord<'a> {
    schema_version: u32,
    at: DateTime<Utc>,
    room_owner: &'a str,
    /// `would_sponsor`, `attempting`, `sponsored`, `failed`, `inviter_alert`.
    outcome: &'a str,
    mode: &'a str,
    decision_id: &'a str,
    member_id: &'a str,
    verifying_key: Option<&'a str>,
    evidence: Option<&'a Evidence>,
    detail: Option<&'a str>,
}

/// Append-only, mode 0600, beside the decision audit.
pub struct SponsorAuditLog {
    file: Mutex<File>,
}

impl SponsorAuditLog {
    pub fn path_for(config: &Config) -> PathBuf {
        config
            .audit
            .decision_path
            .with_file_name("sponsor-audit.jsonl")
    }

    pub fn open(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(path)
            .with_context(|| format!("cannot open sponsor audit log {}", path.display()))?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    fn append(&self, record: &SponsorAuditRecord<'_>) -> Result<()> {
        let mut encoded = serde_json::to_vec(record)?;
        encoded.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("sponsor audit lock poisoned"))?;
        file.write_all(&encoded)?;
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }
}

/// Longest invite chain followed. River's own depth cap is far smaller; a
/// longer walk means malformed data.
const MAX_INVITE_DEPTH: usize = 32;

/// The bot-sponsored member at the root of the invite chain of `target_key`
/// (the target itself included), walked by FULL VERIFYING KEY only:
/// `roster.invited_by_key` against the bot's sponsored-key records. The 40-bit
/// member id is never used, since it can be ground to collide. Fails closed: no
/// key, a chain that is cyclic, too long, or stops before reaching a sponsored
/// member (a missing `invited_by_verifying_key`, an inviter with no row) is not
/// bot-owned.
pub fn bot_owned_root(
    state: &ModerationState,
    roster: &RoomRoster,
    room_owner: &str,
    target_key: Option<&str>,
) -> Result<Option<SponsoredRecord>> {
    let Some(mut current) = target_key.filter(|k| !k.is_empty()).map(str::to_string) else {
        return Ok(None);
    };
    let mut seen = HashSet::new();
    for _ in 0..MAX_INVITE_DEPTH {
        if !seen.insert(current.clone()) {
            return Ok(None);
        }
        if let Some(record) = state.sponsored_key(room_owner, &current)? {
            // A record alone proves nothing: the member's inviter, as the room
            // reports it NOW, must be the sponsor identity's key. An owner who
            // re-invited a once-sponsored key does not make it bot-owned.
            let invited_by_sponsor = record.sponsor_verifying_key.is_some()
                && record.sponsor_verifying_key.as_ref() == roster.invited_by_key.get(&current);
            if record.verifying_key.as_deref() == Some(current.as_str()) && invited_by_sponsor {
                return Ok(Some(record));
            }
        }
        match roster.invited_by_key.get(&current) {
            Some(inviter) if !inviter.is_empty() => current = inviter.clone(),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// Every member below `target_key` in the invite tree, by full key.
pub fn descendants_of(roster: &RoomRoster, target_key: &str) -> Vec<String> {
    let mut children: std::collections::HashMap<&str, Vec<&str>> = Default::default();
    for (member, inviter) in &roster.invited_by_key {
        children
            .entry(inviter.as_str())
            .or_default()
            .push(member.as_str());
    }
    let mut out = Vec::new();
    let mut seen: HashSet<&str> = HashSet::from([target_key]);
    let mut queue = vec![target_key];
    while let Some(next) = queue.pop() {
        for child in children.get(next).into_iter().flatten() {
            if seen.insert(child) {
                out.push((*child).to_string());
                queue.push(child);
            }
        }
    }
    out.sort();
    out
}

/// How a ban of a bot-owned member treats the members they invited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cascade {
    /// Nothing changes: the ban keeps `--require-no-descendants`.
    Ordinary,
    /// The ban may take the subtree (`--require-no-descendants` omitted).
    /// The root, and the full keys of every member the ban takes with it.
    Allowed(SponsoredRecord, Vec<String>),
    /// The ban must not be made. Carries the evidence.
    Refused(String),
}

/// Decide a ban's cascade. Only a member whose invite chain passes through a
/// bot-sponsored member can cascade, only within `sponsored_cascade_days` of
/// THAT sponsorship, and only if no deputy, protected or service member is
/// below the target. Without invite data (an older riverctl) nothing about the
/// tree is known, so the ban stays ordinary.
pub fn cascade_decision(
    config: &Config,
    state: &ModerationState,
    roster: &RoomRoster,
    target_key: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Cascade> {
    let Some(target_key) = target_key.filter(|k| !k.is_empty()) else {
        return Ok(Cascade::Ordinary);
    };
    if roster.invited_by_key.is_empty() {
        return Ok(Cascade::Ordinary);
    }
    // A label shared by two keys, or a row below the target that reports an
    // inviter label but no inviter key, means the tree below is not fully known:
    // no cascade.
    let target_label = roster.label_of_key.get(target_key);
    if target_label.is_some_and(|l| roster.ambiguous_labels.contains(l)) {
        return Ok(Cascade::Ordinary);
    }
    if let Some(label) = target_label {
        let keyed: HashSet<&String> = roster.invited_by_key.keys().collect();
        let unkeyed_child = roster.invited_by.iter().any(|(member, inviter)| {
            inviter == label
                && !roster
                    .verifying_keys
                    .get(member)
                    .is_some_and(|k| keyed.contains(k))
        });
        if unkeyed_child {
            return Ok(Cascade::Ordinary);
        }
    }
    let descendants = descendants_of(roster, target_key);
    if descendants.is_empty() {
        return Ok(Cascade::Ordinary);
    }
    let room_owner = &config.room.owner_verifying_key;
    let Some(root) = bot_owned_root(state, roster, room_owner, Some(target_key))? else {
        return Ok(Cascade::Ordinary);
    };
    let age = now - root.sponsored_at;
    // Each descendant is judged by the id its OWN row was listed under, so a
    // member sharing a label with a deputy is flagged too (the cautious way).
    let label = |key: &String| roster.label_of_key.get(key).cloned().unwrap_or_default();
    let blockers: Vec<&String> = descendants
        .iter()
        .filter(|d| {
            // A protection: a descendant that is a deputy, protected or service
            // member by its own key OR by its label blocks the cascade, even
            // when the label is shared with another key.
            let id = label(d);
            let key = Some(d.as_str());
            roster.deputy_block(&id, key)
                || config.room.protected_block(&id, key)
                || config.room.service_block(&id, key)
        })
        .collect();
    let within = age < Duration::days(config.sponsor.sponsored_cascade_days as i64);
    if within && blockers.is_empty() {
        return Ok(Cascade::Allowed(root, descendants));
    }
    let why = if !within {
        format!(
            "the sponsorship of {} was {} days ago, outside the {} day cascade window",
            root.member_id,
            age.num_days(),
            config.sponsor.sponsored_cascade_days
        )
    } else {
        format!(
            "a deputy, protected or service member is below the target: {}",
            blockers
                .iter()
                .map(|b| label(b))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    Ok(Cascade::Refused(format!(
        "not banning {target_key}: it would remove {} invited members ({}) and {why}",
        descendants.len(),
        descendants.iter().map(label).collect::<Vec<_>>().join(", ")
    )))
}

/// Messages of `member_id` in the room history that have no judgment of their
/// CURRENT content. Join notices (never judged) and spam reports (the member's
/// own message is the report, which judges someone else's) do not count, and
/// neither does a message since deleted.
fn has_unjudged_message(
    state: &ModerationState,
    room_owner: &str,
    member_id: &str,
    judgments: &[JudgmentRecord],
) -> Result<bool> {
    for message in state.room_history(room_owner)? {
        if message.author_id != member_id
            || crate::runtime::is_routine_join_notice(&message)
            || crate::runtime::is_spam_report(&message)
        {
            continue;
        }
        if state.message_is_deleted(room_owner, &message.message_id)? {
            continue;
        }
        let hash = message.content_hash();
        let judged = judgments
            .iter()
            .any(|j| j.message_id == message.message_id && j.content_hash == hash);
        if !judged {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A recorded message of the member awaits a judgment of its current content
/// (queued, too large to store, a failed or incomplete judgment, or edited
/// since). A deleted message is nothing to judge.
fn has_pending_judgment(
    state: &ModerationState,
    room_owner: &str,
    judgments: &[JudgmentRecord],
) -> Result<bool> {
    for j in judgments.iter().filter(|j| j.pending) {
        if !state.message_is_deleted(room_owner, &j.message_id)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Evaluate one candidate from LOCAL state only: the judgments recorded for
/// their key, the abuse record, sponsorship and warning records. Makes no
/// riverctl and no model call. `currently_banned` is the one fact read from the
/// room; the sweep passes the ban list it read, and the triggered pre-check
/// passes `false` (the sweep then reads the list before anything is signed).
pub fn evaluate_candidate(
    state: &ModerationState,
    sponsor: &SponsorConfig,
    room_owner: &str,
    member_id: &str,
    key: &str,
    now: DateTime<Utc>,
    currently_banned: bool,
) -> Result<std::result::Result<Evidence, Refusal>> {
    // Evidence is this KEY's own: a row carries the key that signed the
    // message. A key that later took a departed newcomer's label
    // inherits none of their judgments. A row without a key (written
    // before keys were reported) can still BLOCK (a flag, a pending
    // message) but never counts as clean.
    let all: Vec<JudgmentRecord> = state
        .judgments_of(room_owner, member_id)?
        .into_iter()
        .filter(|j| match j.author_key.as_deref() {
            Some(k) => k == key,
            None => !j.clean || j.pending,
        })
        .collect();
    let mut judgments = Vec::new();
    for j in &all {
        // A deleted message drops out of the CLEAN count only. A
        // flag stays whatever happens to the message, and an
        // unreadable deletion status refuses the candidate.
        if j.clean && state.message_is_deleted(room_owner, &j.message_id)? {
            continue;
        }
        judgments.push(j.clone());
    }
    // First seen: this key's own earliest message.
    let first_seen = all
        .iter()
        .filter(|j| j.author_key.as_deref() == Some(key))
        .map(|j| j.message_at)
        .min();
    let facts = Facts {
        now,
        first_seen,
        judgments: &judgments,
        currently_banned,
        abuse: abuse_record(state, sponsor, room_owner, member_id, key, now)?,
        already_sponsored: state.sponsored_key(room_owner, key)?.is_some(),
        active_warning: state
            .latest_active_warning(room_owner, member_id, now, |_| true)?
            .is_some(),
        unjudged_message: has_unjudged_message(state, room_owner, member_id, &all)?
            || has_pending_judgment(state, room_owner, &all)?,
        action_in_flight: state.member_has_action_in_flight(room_owner, member_id, Some(key))?,
    };
    Ok(evaluate(sponsor, &facts))
}

/// Build the sponsor at startup. Sponsorship stays enabled only if the sponsor
/// key is verified (not the owner's, and the configured member) and the audit
/// log opens; otherwise it is DISABLED for this run with an alarm and the
/// service carries on moderating. The audit log is not opened when sponsorship
/// is disabled.
pub async fn init(config: &mut Config) -> Sponsor {
    if !config.sponsor.enabled {
        return Sponsor::new(None, None);
    }
    let attempt = async {
        let key_file = config
            .sponsor
            .signing_key_file
            .clone()
            .context("sponsor.signing_key_file is not set")?;
        let (id, is_owner, key) = crate::river_action::sponsor_identity(
            &config.river,
            &config.room.owner_verifying_key,
            &key_file,
        )
        .await?;
        anyhow::ensure!(!is_owner, "the sponsor key is the room owner's key");
        anyhow::ensure!(
            Some(id.as_str()) == config.sponsor.member_id.as_deref(),
            "the sponsor key is member {id}, not sponsor.member_id"
        );
        let audit = SponsorAuditLog::open(&SponsorAuditLog::path_for(config))?;
        Ok::<_, anyhow::Error>((audit, key))
    };
    match attempt.await {
        Ok((audit, key)) => Sponsor::new(Some(audit), Some(key)),
        Err(error) => {
            crate::alarm::record(
                crate::alarm::AlarmKind::SponsorIdentityFailed,
                &format!("sponsorship is disabled for this run: {error:#}"),
            );
            config.sponsor.enabled = false;
            Sponsor::new(None, None)
        }
    }
}

/// A request for a sponsor sweep, made when a message is judged clean so a
/// newcomer who has met the criteria is sponsored within seconds of the
/// message that completes their record.
///
/// `fire` never blocks and never awaits: it is called from message processing.
/// Requests coalesce. Any number made while no sweep is waiting become ONE
/// stored permit plus the set of members they named, so a burst of judgments
/// is answered by one check (see `worth_a_sweep`) and at most one sweep. The
/// sweep itself is the same `Sponsor::sweep` the roster task runs on room
/// changes, with all of its checks.
#[derive(Clone, Default)]
pub struct SweepTrigger(std::sync::Arc<TriggerInner>);

#[derive(Default)]
struct TriggerInner {
    notify: tokio::sync::Notify,
    /// `(member_id, key)` named by requests not yet answered.
    candidates: Mutex<HashSet<(String, String)>>,
    /// Requests answered, for tests that wait on one.
    handled: std::sync::atomic::AtomicU64,
    /// Wake-ups of the waiting loop.
    woken: std::sync::atomic::AtomicU64,
}

/// At most this many members wait on one trigger. Past it a request still
/// wakes the loop but is not checked by name; the loop's re-check of the
/// roster's provisional members covers it.
const MAX_TRIGGER_CANDIDATES: usize = 1024;

impl SweepTrigger {
    /// Ask for a sweep on behalf of the member whose message was judged clean.
    /// Synchronous: a short uncontended `std` lock and `Notify::notify_one`,
    /// which stores at most one permit and returns at once.
    pub fn fire(&self, member_id: &str, key: &str) {
        if let Ok(mut candidates) = self.0.candidates.lock() {
            if candidates.len() < MAX_TRIGGER_CANDIDATES {
                candidates.insert((member_id.to_owned(), key.to_owned()));
            }
        }
        self.0.notify.notify_one();
    }

    /// Wait for the next request.
    pub async fn wait(&self) {
        self.0.notify.notified().await;
        self.0
            .woken
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Times `wait` has returned, for tests that act while the loop settles.
    pub fn woken(&self) -> u64 {
        self.0.woken.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Take every request made so far: consume a stored permit, if any, and
    /// return the members named. Folds requests made during the settle delay
    /// into the check about to run.
    pub fn take(&self) -> Vec<(String, String)> {
        let notified = self.0.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match self.0.candidates.lock() {
            Ok(mut candidates) => candidates.drain().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Record that a request was answered (checked, and swept or not).
    pub fn mark_handled(&self) {
        self.0
            .handled
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Requests answered so far.
    pub fn handled(&self) -> u64 {
        self.0.handled.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Whether a triggered request is worth a sweep, from LOCAL state only: no
/// riverctl call and no model call. True when sponsorship is enabled, the hourly
/// cap has room, and one of the named members has had no sponsorship attempt in
/// the last hour and passes `evaluate_candidate` (the sweep's own evaluation:
/// clean-message count and spread, no flag, warning or abuse record, not
/// already sponsored) on what is recorded for their key, with the ban list not
/// yet read, and only when the sweep would act (enforce mode). Called before a
/// request is made and again before the sweep. Any error is false. This can only hold a sweep back: the sweep
/// that follows reads the room and repeats every check before anything is
/// signed. It keeps the sweep's order (cheap local checks before any riverctl
/// call), so a request for someone who does not yet qualify costs nothing.
pub fn worth_a_sweep(
    config: &Config,
    state: &ModerationState,
    candidates: &[(String, String)],
    now: DateTime<Utc>,
) -> bool {
    // Not when the sweep would only audit (shadow mode, or a service not in
    // enforce mode): such a sweep records nothing that would stop the next
    // request, so a chatty member would cause sweep after sweep. The periodic
    // sweep still audits them.
    if !Sponsor::enforcing(config) {
        return false;
    }
    qualifies_locally(config, state, candidates, now)
}

/// `worth_a_sweep` without its enforce-mode gate: whether one of `candidates`
/// passes the sweep's local checks right now. The re-check timer uses it in
/// shadow mode, for members whose would-sponsor record is not yet audited
/// (`Sponsor::shadow_audited`), so each is audited once.
pub fn qualifies_locally(
    config: &Config,
    state: &ModerationState,
    candidates: &[(String, String)],
    now: DateTime<Utc>,
) -> bool {
    let sponsor = &config.sponsor;
    let room_owner = &config.room.owner_verifying_key;
    if !sponsor.enabled || candidates.is_empty() {
        return false;
    }
    match state.sponsorships_in_last_hour(room_owner, now) {
        Ok(used) if used < sponsor.max_per_hour => {}
        Ok(_) => return false,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "could not read the hourly sponsorship count");
            return false;
        }
    }
    candidates.iter().any(|(member_id, key)| {
        Some(member_id.as_str()) != sponsor.member_id.as_deref()
            && !config.room.protected_member_ids.contains(member_id)
            && !config.room.service_member_ids.contains(member_id)
            && matches!(
                state.sponsor_attempted_within_hour(room_owner, key, now),
                Ok(false)
            )
            && matches!(
                evaluate_candidate(state, sponsor, room_owner, member_id, key, now, false),
                Ok(Ok(_))
            )
    })
}

/// The sponsored key is still listed as a provisional member under the
/// record's label: the sponsorship did not take effect. One test for
/// `Sponsor::reconcile` and `Sponsor::reconcile_due`, so the re-check never
/// sweeps for a record the sweep would not act on.
fn sponsorship_not_applied(record: &SponsoredRecord, roster: &RoomRoster) -> bool {
    let Some(key) = record.verifying_key.as_deref() else {
        return false;
    };
    roster.provisional_ids.contains(&record.member_id)
        && roster
            .verifying_keys
            .get(&record.member_id)
            .map(String::as_str)
            == Some(key)
}

/// Process-lifetime sponsorship state: the audit log and what has been logged
/// already so a repeated sweep does not log it again.
pub struct Sponsor {
    audit: Option<SponsorAuditLog>,
    /// The sponsor identity's full key (verified at startup). Without it, no
    /// sponsorship is made and no chain is accepted.
    sponsor_key: Option<String>,
    warned_no_invite_data: std::sync::atomic::AtomicBool,
    shadow_seen: Mutex<HashSet<String>>,
    last_full_warning: Mutex<Option<DateTime<Utc>>>,
    consecutive_failures: std::sync::atomic::AtomicU32,
    rotation: std::sync::atomic::AtomicUsize,
    /// Held for the whole of a sweep, so a sweep the roster task runs and one
    /// the trigger loop runs never run at the same time.
    sweep_lock: tokio::sync::Mutex<()>,
    /// Sweeps begun (waiting for the lock or running), for tests.
    sweeps_started: std::sync::atomic::AtomicU64,
    /// Sweeps finished, for the logs and for tests that wait on a sweep.
    sweeps_completed: std::sync::atomic::AtomicU64,
}

impl Sponsor {
    pub fn new(audit: Option<SponsorAuditLog>, sponsor_key: Option<String>) -> Self {
        Self {
            audit,
            sponsor_key,
            warned_no_invite_data: Default::default(),
            shadow_seen: Mutex::default(),
            last_full_warning: Mutex::default(),
            consecutive_failures: Default::default(),
            rotation: Default::default(),
            sweep_lock: tokio::sync::Mutex::new(()),
            sweeps_started: Default::default(),
            sweeps_completed: Default::default(),
        }
    }

    /// How many sweeps have begun in this process (including one waiting for
    /// the lock).
    pub fn sweeps_started(&self) -> u64 {
        self.sweeps_started
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Hold the sweep lock, as a sweep in progress does.
    #[cfg(test)]
    pub(crate) async fn hold_sweep_lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sweep_lock.lock().await
    }

    /// Whether a shadow-mode sweep has already audited this key as one it
    /// would sponsor. Such a key is audited once per process.
    pub fn shadow_audited(&self, key: &str) -> bool {
        self.shadow_seen
            .lock()
            .map(|seen| seen.contains(key))
            .unwrap_or(true)
    }

    /// Whether a sweep would reconcile a recorded sponsorship now: sponsorship
    /// is enabled (only then does a sweep reconcile) and a record is an hour
    /// old and still provisional in `roster`, by the same test `reconcile`
    /// applies. Local only: reads the bot's records and the roster it is given.
    pub fn reconcile_due(
        config: &Config,
        state: &ModerationState,
        roster: &RoomRoster,
        now: DateTime<Utc>,
    ) -> bool {
        if !config.sponsor.enabled {
            return false;
        }
        let room_owner = &config.room.owner_verifying_key;
        let Ok(records) = state.sponsored_keys_of_room(room_owner) else {
            return false;
        };
        records.iter().any(|record| {
            now - record.sponsored_at >= Duration::hours(1)
                && sponsorship_not_applied(record, roster)
        })
    }

    /// How many sweeps have finished in this process.
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// One pass. Sponsorship runs only when enabled; the inviter alert runs
    /// regardless, since it reads the bot's own ban records. Never fails: an
    /// error is logged and means no sponsorship this pass.
    ///
    /// `roster_hint` is the roster kept from room events, used only for the alert when
    /// a fresh read fails. Sponsorship reads its own fresh roster, so a member
    /// mid-ban is not judged on a roster minutes old.
    pub async fn sweep(
        &self,
        config: &Config,
        state: &ModerationState,
        members: &MemberRegistry,
        roster_hint: &RoomRoster,
    ) {
        // One sweep at a time: the roster task's sweep and a triggered one wait for
        // each other rather than reading the same evidence side by side.
        self.sweeps_started
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let _serialized = self.sweep_lock.lock().await;
        self.sweep_serialized(config, state, members, roster_hint)
            .await;
        self.sweeps_completed
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    async fn sweep_serialized(
        &self,
        config: &Config,
        state: &ModerationState,
        members: &MemberRegistry,
        roster_hint: &RoomRoster,
    ) {
        let room_owner = &config.room.owner_verifying_key;
        let fresh = crate::river_action::fetch_roster(&config.river, room_owner).await;
        match &fresh {
            Ok(roster) if config.sponsor.enabled => {
                if let Err(error) = self.sweep_inner(config, state, members, roster).await {
                    tracing::error!(
                        error = %format!("{error:#}"),
                        "sponsor sweep failed; nothing further sponsored"
                    );
                }
            }
            Ok(_) => {}
            Err(error) => tracing::error!(
                error = %format!("{error:#}"),
                "sponsor sweep could not read the roster; nothing sponsored"
            ),
        }
        let roster = fresh.as_ref().unwrap_or(roster_hint);
        if let Err(error) = self.alert_inviters(config, state, roster, Utc::now()) {
            tracing::error!(error = %format!("{error:#}"), "inviter alert check failed");
        }
        if let Err(error) = state.prune_judgments_before(Utc::now() - Duration::days(30)) {
            tracing::warn!(error = %format!("{error:#}"), "could not prune old judgments");
        }
    }

    fn append_audit(&self, record: &SponsorAuditRecord<'_>) -> Result<()> {
        match &self.audit {
            Some(log) => log.append(record),
            None => Ok(()),
        }
    }

    /// Real sponsorship needs both switches. A service in shadow or warn mode
    /// must not change the room's membership.
    pub fn enforcing(config: &Config) -> bool {
        config.sponsor.mode == SponsorMode::Enforce
            && config.service.mode == crate::config::Mode::Enforce
    }

    /// A recorded sponsorship whose member is still provisional an hour later
    /// did not take effect (an ambiguous failure kept the record). Alarm, audit
    /// and drop the record so bans of that member are ordinary again.
    fn reconcile(
        &self,
        config: &Config,
        state: &ModerationState,
        roster: &RoomRoster,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let room_owner = &config.room.owner_verifying_key;
        for record in state.sponsored_keys_of_room(room_owner)? {
            let Some(key) = record.verifying_key.as_deref() else {
                continue;
            };
            if !sponsorship_not_applied(&record, roster)
                || now - record.sponsored_at < Duration::hours(1)
            {
                continue;
            }
            let detail = format!(
                "member {} was recorded as sponsored at {} but is still provisional; the sponsorship did not take effect",
                record.member_id, record.sponsored_at
            );
            crate::alarm::record(crate::alarm::AlarmKind::SponsorNotApplied, &detail);
            self.append_audit(&SponsorAuditRecord {
                schema_version: 1,
                at: now,
                room_owner,
                outcome: "not_applied",
                mode: "enforce",
                decision_id: &record.decision_id,
                member_id: &record.member_id,
                verifying_key: Some(key),
                evidence: None,
                detail: Some(&detail),
            })?;
            state.release_sponsorship(&record)?;
        }
        Ok(())
    }

    /// The room is below `member_cap_percent` of `max_members` counting
    /// `extra` sponsorships made this pass. `member_count` is the room's
    /// invited members (riverctl's own cap check counts the same); provisional
    /// members are held separately and are not in it.
    async fn below_cap(&self, config: &Config, extra: u64) -> Result<bool> {
        let capacity = crate::river_action::fetch_room_capacity(
            &config.river,
            &config.room.owner_verifying_key,
        )
        .await
        .context("cannot read the room's member count; not sponsoring")?;
        anyhow::ensure!(capacity.max_members > 0, "room reports max_members 0");
        let held = capacity.member_count + extra;
        if held * 100 >= capacity.max_members * config.sponsor.member_cap_percent {
            self.warn_room_full(Utc::now(), held, capacity.max_members);
            return Ok(false);
        }
        Ok(true)
    }

    async fn sweep_inner(
        &self,
        config: &Config,
        state: &ModerationState,
        _members: &MemberRegistry,
        roster: &RoomRoster,
    ) -> Result<()> {
        let sponsor = &config.sponsor;
        let room_owner = &config.room.owner_verifying_key;
        let now = Utc::now();

        self.reconcile(config, state, roster, now)?;

        {
            // Real sponsorship needs the invite tree, by key, and the sponsor
            // key: without either, nothing could be attributed or bounded.
            // Shadow mode reports the same refusal enforce mode would make.
            if Self::enforcing(config) && self.sponsor_key.is_none() {
                anyhow::bail!("the sponsor identity's key is not known; not sponsoring");
            }
            if roster.invited_by_key.is_empty() {
                if !self
                    .warned_no_invite_data
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    crate::alarm::record(
                        crate::alarm::AlarmKind::SponsorNoInviteData,
                        "sponsorship is enabled but riverctl does not report invited_by_verifying_key; not sponsoring until a riverctl containing river#1149 is installed",
                    );
                }
                return Ok(());
            }
        }

        // Cheap local checks first, so a quiet room costs no riverctl calls.
        let mut candidates: Vec<(&String, &String)> = roster
            .provisional_ids
            .iter()
            .filter_map(|id| roster.verifying_keys.get(id).map(|key| (id, key)))
            .filter(|(id, _)| {
                // A label shared by two keys cannot say which key is meant: the
                // key found by label may be one that never posted.
                !roster.ambiguous_labels.contains(*id)
                    && Some(id.as_str()) != sponsor.member_id.as_deref()
                    && !config.room.protected_member_ids.contains(id)
                    && !config.room.service_member_ids.contains(id)
            })
            .collect();
        candidates.sort();
        if candidates.is_empty() {
            return Ok(());
        }
        // Rotate so ids that are stuck (a failing sponsorship, an unjudged
        // message) do not starve the ones behind them.
        let offset = self.rotation.load(std::sync::atomic::Ordering::Relaxed) % candidates.len();
        candidates.rotate_left(offset);

        let used = state.sponsorships_in_last_hour(room_owner, now)?;
        if used >= sponsor.max_per_hour {
            tracing::info!(used, "sponsorship hourly cap reached; none this pass");
            return Ok(());
        }
        if !self.below_cap(config, 0).await? {
            return Ok(());
        }

        let banned = crate::river_action::fetch_banned_ids(&config.river, room_owner)
            .await
            .context("cannot read the ban list; not sponsoring")?;

        let mut slots = sponsor.max_per_hour - used;
        let mut attempted = 0u64;
        let mut examined = 0usize;
        for (member_id, key) in candidates {
            examined += 1;
            if slots == 0 {
                break;
            }
            let evaluated = evaluate_candidate(
                state,
                sponsor,
                room_owner,
                member_id,
                key,
                now,
                banned.contains(member_id),
            );
            let evidence = match evaluated {
                Err(error) => {
                    tracing::error!(
                        member_id = %member_id,
                        error = %format!("{error:#}"),
                        "could not evaluate a candidate; not sponsoring them"
                    );
                    continue;
                }
                Ok(Err(refusal)) => {
                    tracing::debug!(member_id = %member_id, ?refusal, "not sponsoring yet");
                    continue;
                }
                Ok(Ok(evidence)) => evidence,
            };
            if !Self::enforcing(config) {
                self.record_would_sponsor(config, member_id, key, &evidence)?;
                continue;
            }
            // The room may have filled since the pass began: check before each
            // one, counting the attempts already made.
            if attempted > 0 && !self.below_cap(config, attempted).await? {
                break;
            }
            if self
                .sponsor_one(config, state, member_id, key, &evidence, now)
                .await?
            {
                slots -= 1;
                attempted += 1;
            }
        }
        self.rotation.fetch_add(
            (attempted as usize).max(examined.min(1)),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(())
    }

    fn warn_room_full(&self, now: DateTime<Utc>, held: u64, max: u64) {
        let Ok(mut last) = self.last_full_warning.lock() else {
            return;
        };
        if last.is_none_or(|at| now - at >= Duration::hours(1)) {
            *last = Some(now);
            tracing::warn!(
                held,
                max,
                "room is at or above the sponsorship member cap; not sponsoring"
            );
        }
    }

    fn record_would_sponsor(
        &self,
        config: &Config,
        member_id: &str,
        key: &str,
        evidence: &Evidence,
    ) -> Result<()> {
        let first_time = self
            .shadow_seen
            .lock()
            .map_err(|_| anyhow::anyhow!("sponsor shadow lock poisoned"))?
            .insert(key.to_string());
        if !first_time {
            return Ok(());
        }
        let decision_id = format!("sponsor-{}", short_hash(key));
        tracing::info!(
            member_id,
            clean_messages = evidence.clean_messages.len(),
            present_minutes = evidence.present_minutes,
            "shadow: would sponsor this member"
        );
        self.append_audit(&SponsorAuditRecord {
            schema_version: 1,
            at: Utc::now(),
            room_owner: &config.room.owner_verifying_key,
            outcome: "would_sponsor",
            mode: "shadow",
            decision_id: &decision_id,
            member_id,
            verifying_key: Some(key),
            evidence: Some(evidence),
            detail: None,
        })
    }

    /// Claim, audit the intent, call riverctl, audit the outcome. Returns
    /// whether a sponsorship was attempted (and so spent its slot).
    async fn sponsor_one(
        &self,
        config: &Config,
        state: &ModerationState,
        member_id: &str,
        key: &str,
        evidence: &Evidence,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let sponsor = &config.sponsor;
        let room_owner = &config.room.owner_verifying_key;
        let key_file = sponsor
            .signing_key_file
            .as_deref()
            .context("sponsor.signing_key_file is not set")?;
        let sponsor_id = sponsor
            .member_id
            .clone()
            .context("sponsor.member_id is not set")?;
        let decision_id = format!("sponsor-{}-{}", short_hash(key), now.timestamp());
        let record = SponsoredRecord {
            room_owner: room_owner.clone(),
            member_id: member_id.to_string(),
            verifying_key: Some(key.to_string()),
            sponsor_member_id: sponsor_id,
            sponsor_verifying_key: self.sponsor_key.clone(),
            sponsored_at: now,
            decision_id: decision_id.clone(),
        };
        // The intent is on disk before anything is signed. If it cannot be
        // written, nothing is.
        let audit = |outcome: &str, detail: Option<&str>| {
            self.append_audit(&SponsorAuditRecord {
                schema_version: 1,
                at: Utc::now(),
                room_owner,
                outcome,
                mode: "enforce",
                decision_id: &decision_id,
                member_id,
                verifying_key: Some(key),
                evidence: Some(evidence),
                detail,
            })
        };
        match state.claim_sponsorship(&record, now, sponsor.max_per_hour)? {
            SponsorClaim::Claimed => {}
            SponsorClaim::RateLimited | SponsorClaim::RecentAttempt => return Ok(false),
        }
        if let Err(error) = audit("attempting", None) {
            state.release_sponsorship(&record)?;
            return Err(error.context("sponsor audit write failed; not sponsoring"));
        }
        match crate::river_action::sponsor_member(&config.river, room_owner, key_file, key).await {
            Ok(result) => {
                tracing::info!(member_id, "sponsored a provisional member");
                self.consecutive_failures
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                audit("sponsored", Some(&result))?;
            }
            Err(error) => {
                let text = format!("{error:#}");
                // Only a refusal riverctl made before signing proves nothing
                // changed. Anything else (a timeout, a bad reply) may have
                // landed: the record stays, and `reconcile` checks it later.
                let refused = error
                    .downcast_ref::<crate::river_action::SponsorRefused>()
                    .is_some();
                if refused {
                    state.release_sponsorship(&record)?;
                }
                tracing::error!(member_id, error = %text, refused, "sponsorship failed");
                let failures = self
                    .consecutive_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if failures == sponsor.failure_alarm_after {
                    crate::alarm::raise(
                        crate::alarm::AlarmKind::SponsorFailing,
                        &format!(
                            "{failures} sponsorship attempts in a row have failed; latest: {text}"
                        ),
                    );
                }
                audit(
                    if refused {
                        "refused"
                    } else {
                        "unknown_outcome"
                    },
                    Some(&text),
                )?;
            }
        }
        Ok(true)
    }

    /// Alarm (never ban) when an inviter's banned invitees reach the threshold.
    /// Counts distinct invitees banned inside the window, never the sponsor
    /// identity (every member it sponsored has it as inviter, which is the
    /// design, not a finding). It alarms again when one of the counted bans
    /// has not been told yet, whatever the count was before.
    pub fn alert_inviters(
        &self,
        config: &Config,
        state: &ModerationState,
        roster: &RoomRoster,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let room_owner = &config.room.owner_verifying_key;
        let since = now - Duration::days(config.sponsor.inviter_alert_window_days as i64);
        // Grouped by the inviter's KEY when the ban recorded one, else by label.
        type Group = (
            String,
            std::collections::BTreeMap<String, crate::state::BannedKeyRecord>,
        );
        let mut by_inviter: std::collections::BTreeMap<String, Group> = Default::default();
        for record in state.banned_keys_of_room(room_owner)? {
            if record.banned_at < since || record.cascade {
                continue;
            }
            if let Some(inviter) = record.invited_by.clone() {
                // Never alert about the sponsor identity, the room owner, a
                // deputy or a protected or service member: "consider banning the
                // inviter" must not point at someone the bot may not ban.
                let inviter_key = record.invited_by_key.as_deref();
                if Some(inviter.as_str()) == config.sponsor.member_id.as_deref()
                    || roster.deputy_block(&inviter, inviter_key)
                    || config.room.protected_block(&inviter, inviter_key)
                    || config.room.service_block(&inviter, inviter_key)
                    || record.invited_by_key.as_deref()
                        == Some(config.room.owner_verifying_key.as_str())
                {
                    continue;
                }
                let group = record
                    .invited_by_key
                    .clone()
                    .unwrap_or_else(|| inviter.clone());
                by_inviter
                    .entry(group)
                    .or_insert_with(|| (inviter, Default::default()))
                    .1
                    .insert(record.member_id.clone(), record);
            }
        }
        for (group, (inviter, banned)) in by_inviter {
            let count = banned.len();
            let stored = state.told_invitee_bans(room_owner, &group)?;
            let current: ToldBans = banned
                .iter()
                .map(|(id, ban)| (id.clone(), ban.banned_at))
                .collect();
            // A member banned again while the ban that was told is still in the
            // window is not news: their entry moves on to the later ban.
            let mut told = current.clone();
            told.retain(|id, _| stored.get(id).is_some_and(|at| *at >= since));
            if count < config.sponsor.inviter_alert_threshold || told.len() == count {
                if told != stored {
                    state.set_told_invitee_bans(room_owner, &group, &told)?;
                }
                continue;
            }
            let inviter_key = if group == inviter {
                roster.verifying_keys.get(&inviter).cloned()
            } else {
                Some(group.clone())
            };
            let inviter_is_bot_sponsored = match &inviter_key {
                Some(key) => state.sponsored_key(room_owner, key)?.is_some(),
                None => false,
            };
            let invitees: Vec<String> = banned
                .values()
                .map(|b| {
                    format!(
                        "{} ({})",
                        b.member_id,
                        b.verifying_key.as_deref().unwrap_or("key unknown")
                    )
                })
                .collect();
            let detail = format!(
                "{count} members invited by {inviter} (key {}) have been banned by the bot: {}.{} Consider banning the inviter; the bot never does.",
                inviter_key.as_deref().unwrap_or("not in the current roster"),
                invitees.join(", "),
                if inviter_is_bot_sponsored {
                    " The inviter is themselves a member this bot sponsored."
                } else {
                    ""
                },
            );
            // One notice per inviter: `record` would let a second inviter in the
            // same sweep be marked alerted without reaching the hook.
            crate::alarm::raise_each(crate::alarm::AlarmKind::InviterBansThreshold, &detail);
            let decision_id = format!("inviter-alert-{}-{count}", short_hash(&inviter));
            self.append_audit(&SponsorAuditRecord {
                schema_version: 1,
                at: Utc::now(),
                room_owner,
                outcome: "inviter_alert",
                mode: "alert",
                decision_id: &decision_id,
                member_id: &inviter,
                verifying_key: inviter_key.as_deref(),
                evidence: None,
                detail: Some(&detail),
            })?;
            state.set_told_invitee_bans(room_owner, &group, &current)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;
    use crate::state::{BannedKeyRecord, WarnedKeyRecord};
    use std::os::unix::fs::PermissionsExt;

    const OWNER: &str = "OWNERKEY";
    const SPONSOR_KEY: &str = "sponsor_signing_key";

    fn at(minutes_ago: i64) -> DateTime<Utc> {
        Utc::now() - Duration::minutes(minutes_ago)
    }

    fn judgment(id: &str, minutes_ago: i64, clean: bool) -> JudgmentRecord {
        JudgmentRecord {
            room_owner: OWNER.into(),
            member_id: "NEWCOMER".into(),
            message_id: id.into(),
            message_at: at(minutes_ago),
            judged_at: at(minutes_ago),
            decision_id: format!("d-{id}"),
            clean,
            content_hash: String::new(),
            pending: false,
            author_key: None,
        }
    }

    fn good_judgments() -> Vec<JudgmentRecord> {
        vec![
            judgment("m1", 40, true),
            judgment("m2", 35, true),
            judgment("m3", 31, true),
        ]
    }

    fn facts(judgments: &[JudgmentRecord]) -> Facts<'_> {
        Facts {
            now: Utc::now(),
            first_seen: Some(at(45)),
            judgments,
            currently_banned: false,
            abuse: None,
            already_sponsored: false,
            active_warning: false,
            unjudged_message: false,
            action_in_flight: false,
        }
    }

    /// A first message dated ahead of the clock counts as present now, not as
    /// negative presence: with `min_present_minutes = 0` it passes.
    #[test]
    fn a_future_first_message_is_present_now_not_negatively() {
        let judgments = good_judgments();
        let mut f = facts(&judgments);
        f.first_seen = Some(Utc::now() + Duration::minutes(5));
        let cfg = SponsorConfig {
            min_present_minutes: 0,
            ..SponsorConfig::default()
        };
        let evidence = evaluate(&cfg, &f).expect("present, with no minimum");
        assert_eq!(evidence.present_minutes, 0);
        assert_eq!(
            evaluate(&SponsorConfig::default(), &f).unwrap_err(),
            Refusal::NotPresentLongEnough,
            "a positive minimum still applies"
        );
    }

    #[test]
    fn an_earned_member_passes_and_the_evidence_is_complete() {
        let judgments = good_judgments();
        let evidence = evaluate(&SponsorConfig::default(), &facts(&judgments)).unwrap();
        assert_eq!(evidence.clean_messages.len(), 3);
        assert_eq!(evidence.distinct_minutes, 3);
        assert!(evidence.present_minutes >= 44);
        assert_eq!(evidence.clean_messages[0].0, "m1");
    }

    /// Each criterion alone refuses, and nothing else is wrong in these cases.
    #[test]
    fn each_single_failure_refuses() {
        let cfg = SponsorConfig::default();
        let good = good_judgments();
        let refused = |mutate: &dyn Fn(&mut Facts<'_>), js: &[JudgmentRecord]| {
            let mut f = facts(js);
            mutate(&mut f);
            evaluate(&cfg, &f).unwrap_err()
        };
        assert_eq!(
            refused(&|f| f.currently_banned = true, &good),
            Refusal::CurrentlyBanned
        );
        assert_eq!(
            refused(&|f| f.abuse = Some(Abuse::Banned), &good),
            Refusal::InAbuseRecord("banned")
        );
        assert_eq!(
            refused(&|f| f.abuse = Some(Abuse::Warned), &good),
            Refusal::InAbuseRecord("warned")
        );
        assert_eq!(
            refused(&|f| f.already_sponsored = true, &good),
            Refusal::AlreadySponsored
        );
        assert_eq!(
            refused(&|f| f.active_warning = true, &good),
            Refusal::ActiveWarning
        );
        assert_eq!(
            refused(&|f| f.unjudged_message = true, &good),
            Refusal::UnjudgedMessage
        );
        assert_eq!(
            refused(&|f| f.action_in_flight = true, &good),
            Refusal::ActionInFlight
        );
        assert_eq!(
            refused(&|f| f.first_seen = Some(at(29)), &good),
            Refusal::NotPresentLongEnough
        );
        assert_eq!(
            refused(&|f| f.first_seen = None, &good),
            Refusal::NoFirstSeen
        );
        // Two clean messages are not three.
        assert_eq!(
            refused(&|_| {}, &good[..2]),
            Refusal::NotEnoughCleanMessages
        );
        // One flagged message among enough clean ones.
        let mut flagged = good.clone();
        flagged.push(judgment("m4", 20, false));
        assert_eq!(refused(&|_| {}, &flagged), Refusal::HasFlaggedMessage);
        // Three clean messages inside one minute.
        let clustered = vec![
            judgment("a", 40, true),
            judgment("b", 40, true),
            judgment("c", 40, true),
        ];
        let mut one_minute = clustered.clone();
        let base = one_minute[0].message_at.timestamp().div_euclid(60) * 60 + 5;
        for (i, j) in one_minute.iter_mut().enumerate() {
            j.message_at = DateTime::from_timestamp(base + i as i64, 0).unwrap();
        }
        assert_eq!(
            refused(&|f| f.first_seen = Some(at(60)), &one_minute),
            Refusal::CleanMessagesTooClustered
        );
    }

    #[test]
    fn thresholds_come_from_the_config() {
        let cfg = SponsorConfig {
            min_clean_messages: 2,
            min_present_minutes: 5,
            ..SponsorConfig::default()
        };
        let two = &good_judgments()[..2].to_vec();
        let mut f = facts(two);
        f.first_seen = Some(at(6));
        assert!(evaluate(&cfg, &f).is_ok());
    }

    #[test]
    fn enabled_sponsorship_needs_its_identity_and_sane_limits() {
        let mut cfg = SponsorConfig::default();
        assert!(cfg.validate().is_ok(), "disabled needs nothing");
        cfg.enabled = true;
        assert!(cfg.validate().is_err(), "no key file");
        cfg.signing_key_file = Some("/run/credentials/x/sponsor".into());
        assert!(cfg.validate().is_err(), "no member id");
        cfg.member_id = Some("SPONSOR1".into());
        assert!(cfg.validate().is_ok());
        cfg.max_per_hour = 0;
        assert!(cfg.validate().is_err());
        assert_eq!(SponsorConfig::default().mode, SponsorMode::Shadow);
        assert!(!SponsorConfig::default().enabled);
    }

    fn open_state() -> (tempfile::TempDir, ModerationState) {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("s.redb")).unwrap();
        (dir, state)
    }

    fn banned(key: &str, provisional: bool) -> BannedKeyRecord {
        BannedKeyRecord {
            room_owner: OWNER.into(),
            member_id: "NEWCOMER".into(),
            verifying_key: Some(key.into()),
            decision_id: "ban-1".into(),
            banned_at: at(60 * 24 * 90),
            provisional,
            invited_by: None,
            invited_by_key: None,
            cascade: false,
            full_member_inviter_key: None,
        }
    }

    #[test]
    fn a_ban_never_expires_from_the_abuse_record_and_a_warning_does() {
        let (_dir, state) = open_state();
        let cfg = SponsorConfig::default();
        state.record_banned_key(&banned("KEYB", true)).unwrap();
        // Ninety days on, on any list or none: still refused.
        assert_eq!(
            abuse_record(&state, &cfg, OWNER, "NEWCOMER", "KEYB", Utc::now()).unwrap(),
            Some(Abuse::Banned)
        );
        let warn = |key: &str, days_ago: i64| WarnedKeyRecord {
            room_owner: OWNER.into(),
            member_id: "W".into(),
            verifying_key: Some(key.into()),
            warned_at: Utc::now() - Duration::days(days_ago),
            // The record's own expiry (30 days) is not what sponsorship uses.
            expires_at: Utc::now() + Duration::days(30 - days_ago),
        };
        state.record_warned_key(&warn("KEYW13", 13)).unwrap();
        state.record_warned_key(&warn("KEYW15", 15)).unwrap();
        let now = Utc::now();
        assert_eq!(
            abuse_record(&state, &cfg, OWNER, "W", "KEYW13", now).unwrap(),
            Some(Abuse::Warned)
        );
        assert_eq!(
            abuse_record(&state, &cfg, OWNER, "W", "KEYW15", now).unwrap(),
            None,
            "a warning older than warning_expiry_days no longer counts"
        );
        // A ban recorded by short id only (no key at the time) still refuses.
        let mut by_id = banned("ignored", false);
        by_id.verifying_key = None;
        by_id.member_id = "SHORTONLY".into();
        state.record_banned_key(&by_id).unwrap();
        assert_eq!(
            abuse_record(&state, &cfg, OWNER, "SHORTONLY", "KEYOTHER", now).unwrap(),
            Some(Abuse::Banned)
        );
    }

    #[test]
    fn a_flag_is_never_undone_by_a_later_clean_judgment() {
        let (_dir, state) = open_state();
        state.record_judgment(&judgment("m1", 40, false)).unwrap();
        state.record_judgment(&judgment("m1", 40, true)).unwrap();
        let all = state.judgments_of(OWNER, "NEWCOMER").unwrap();
        assert_eq!(all.len(), 1);
        assert!(!all[0].clean);
    }

    /// The re-check asks for a reconcile sweep only when a sweep would
    /// reconcile: sponsorship on, the record an hour old, and its key still
    /// provisional under the record's label by the test `reconcile` applies.
    #[test]
    fn reconcile_due_matches_what_reconcile_acts_on() {
        let (_dir, state) = open_state();
        let mut config = Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap();
        config.room.owner_verifying_key = OWNER.into();
        config.sponsor.enabled = true;
        let at = Utc::now() - Duration::minutes(90);
        let record = SponsoredRecord {
            room_owner: OWNER.into(),
            member_id: "NEWCOMER".into(),
            verifying_key: Some("KEYNEWCOMER".into()),
            sponsor_member_id: "SPONSOR1".into(),
            sponsor_verifying_key: Some("KEYSPONSOR1".into()),
            sponsored_at: at,
            decision_id: "d".into(),
        };
        assert_eq!(
            state.claim_sponsorship(&record, at, 10).unwrap(),
            SponsorClaim::Claimed
        );
        let mut roster = RoomRoster::default();
        roster.provisional_ids.insert("NEWCOMER".into());
        roster.provisional_keys.insert("KEYNEWCOMER".into());
        roster
            .verifying_keys
            .insert("NEWCOMER".into(), "KEYNEWCOMER".into());
        let now = Utc::now();
        assert!(Sponsor::reconcile_due(&config, &state, &roster, now));
        assert!(!Sponsor::reconcile_due(
            &config,
            &state,
            &roster,
            at + Duration::minutes(59)
        ));
        // The label is held by a full member too (a ground collision): the
        // sweep would not reconcile it, so the re-check does not ask.
        let mut collided = roster.clone();
        collided.provisional_ids.remove("NEWCOMER");
        collided
            .verifying_keys
            .insert("NEWCOMER".into(), "KEYFULLMEMBER".into());
        assert!(!Sponsor::reconcile_due(&config, &state, &collided, now));
        // Sponsorship off: no sweep reconciles anything.
        config.sponsor.enabled = false;
        assert!(!Sponsor::reconcile_due(&config, &state, &roster, now));
    }

    #[test]
    fn the_hourly_cap_and_the_per_key_gap_are_enforced_atomically() {
        let (_dir, state) = open_state();
        let rec = |key: &str, n: u32| SponsoredRecord {
            room_owner: OWNER.into(),
            member_id: key.into(),
            verifying_key: Some(key.into()),
            sponsor_member_id: "SPONSOR1".into(),
            sponsor_verifying_key: Some("KEYSPONSOR1".into()),
            sponsored_at: Utc::now(),
            decision_id: format!("d{n}"),
        };
        let now = Utc::now();
        assert_eq!(
            state.claim_sponsorship(&rec("A", 1), now, 2).unwrap(),
            SponsorClaim::Claimed
        );
        assert_eq!(
            state.claim_sponsorship(&rec("A", 2), now, 2).unwrap(),
            SponsorClaim::RecentAttempt
        );
        assert_eq!(
            state.claim_sponsorship(&rec("B", 3), now, 2).unwrap(),
            SponsorClaim::Claimed
        );
        assert_eq!(
            state.claim_sponsorship(&rec("C", 4), now, 2).unwrap(),
            SponsorClaim::RateLimited
        );
        // An hour later the cap is free again.
        assert_eq!(
            state
                .claim_sponsorship(&rec("C", 5), now + Duration::minutes(61), 2)
                .unwrap(),
            SponsorClaim::Claimed
        );
        // Releasing a refused attempt keeps its slot spent.
        state.release_sponsorship(&rec("C", 5)).unwrap();
        assert!(state.sponsored_key(OWNER, "C").unwrap().is_none());
    }

    // ---- sweep tests against a fake riverctl ----

    fn fake_riverctl() -> PathBuf {
        static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        PATH.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap().keep();
            let path = dir.join("riverctl");
            std::fs::write(
                &path,
                r#"#!/bin/sh
PATH=/usr/bin:/bin
[ "$1" = probe ] && exit 0
args="$*"
d=${args#*--config-dir }
d=${d%% *}
echo "$args" >> "$d/calls.log"
case "$args" in
*"identity whoami"*) cat "$d/whoami.json";;
*"member sponsor"*) [ -f "$d/sponsor_garbled" ] && { echo "not json"; exit 0; }
  [ -f "$d/sponsor_fail" ] && { echo "Error: not sponsoring." >&2; exit 1; }
  [ -f "$d/sponsor_net_fail" ] && { echo "Error: Failed to receive response: UPDATE failed" >&2; exit 1; }
  echo '{"success":true,"sponsored_member_id":"x"}';;
*"debug room-state"*) [ -f "$d/room_state.json" ] && cat "$d/room_state.json" || exit 1;;
*"debug bans"*) [ -f "$d/bans.json" ] && cat "$d/bans.json" || exit 1;;
*"member list"*) cat "$d/members.json";;
*) exit 1;;
esac
"#,
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            for attempt in 0.. {
                match std::process::Command::new(&path).arg("probe").status() {
                    Ok(status) => {
                        assert!(status.success());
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
        control: PathBuf,
        config: Config,
        state: ModerationState,
        members: MemberRegistry,
        sponsor: Sponsor,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let control = dir.path().join("control");
            std::fs::create_dir(&control).unwrap();
            let key = dir.path().join(SPONSOR_KEY);
            std::fs::write(&key, "not a real key").unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut config = Config::load(Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/config.example.toml"
            )))
            .unwrap();
            config.river.riverctl_path = fake_riverctl();
            config.river.config_dir = control.clone();
            config.service.mode = Mode::Enforce;
            config.room.owner_verifying_key = OWNER.into();
            config.audit.decision_path = dir.path().join("decision-audit.jsonl");
            config.sponsor.enabled = true;
            config.sponsor.mode = SponsorMode::Enforce;
            config.sponsor.signing_key_file = Some(key);
            config.sponsor.member_id = Some("SPONSOR1".into());
            config.room.protected_member_ids = vec!["SPONSOR1".into()];
            crate::alarm::scoped();
            let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
            let members = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
            members
                .bootstrap_room(OWNER, Vec::<String>::new(), Utc::now())
                .unwrap();
            let sponsor = Sponsor::new(
                Some(SponsorAuditLog::open(&SponsorAuditLog::path_for(&config)).unwrap()),
                Some("KEYSPONSOR1".into()),
            );
            let rig = Self {
                _dir: dir,
                control,
                config,
                state,
                members,
                sponsor,
            };
            rig.set_room(10, 100);
            rig.set_bans(&[]);
            rig
        }

        fn set_room(&self, held: u64, max: u64) {
            std::fs::write(
                self.control.join("room_state.json"),
                format!(r#"{{"member_count":{held},"max_members":{max}}}"#),
            )
            .unwrap();
        }

        fn set_bans(&self, ids: &[&str]) {
            let rows: Vec<_> = ids
                .iter()
                .map(|id| serde_json::json!({"banned_user_id": id, "enforcement": "enforcing"}))
                .collect();
            std::fs::write(
                self.control.join("bans.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
        }

        /// Provisional members listed in the room.
        fn set_members(&self, ids: &[&str]) {
            let mut rows: Vec<_> = ids
                .iter()
                .map(|id| {
                    serde_json::json!({"member_id": id, "nickname": id, "provisional": true,
                        "verifying_key": format!("KEY{id}")})
                })
                .collect();
            // The sponsor identity, an ordinary member invited by the owner, so
            // the room reports invite keys.
            rows.push(serde_json::json!({"member_id": "SPONSOR1", "nickname": "S",
                "verifying_key": "KEYSPONSOR1", "invited_by": "OWNER001",
                "invited_by_verifying_key": "KEYOWNER001"}));
            std::fs::write(
                self.control.join("members.json"),
                serde_json::to_vec(&rows).unwrap(),
            )
            .unwrap();
        }

        /// Give a member a full record of earned trust.
        fn earn(&self, id: &str) {
            self.members.observe(OWNER, id, Some(id), at(45)).unwrap();
            for (n, minutes_ago) in [(1, 40), (2, 35), (3, 31)] {
                let mut j = judgment(&format!("{id}-{n}"), minutes_ago, true);
                j.member_id = id.into();
                j.author_key = Some(format!("KEY{id}"));
                self.state.record_judgment(&j).unwrap();
            }
        }

        async fn sweep(&self) {
            let roster = RoomRoster::default();
            self.sponsor
                .sweep(&self.config, &self.state, &self.members, &roster)
                .await;
        }

        fn calls(&self, needle: &str) -> Vec<String> {
            std::fs::read_to_string(self.control.join("calls.log"))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains(needle))
                .map(str::to_owned)
                .collect()
        }

        fn audit(&self) -> Vec<serde_json::Value> {
            std::fs::read_to_string(SponsorAuditLog::path_for(&self.config))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    #[tokio::test]
    async fn an_earned_member_is_sponsored_with_the_sponsor_key_and_full_key() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.sweep().await;
        let calls = rig.calls("member sponsor");
        assert_eq!(calls.len(), 1, "{calls:?}");
        let key_file = rig.config.sponsor.signing_key_file.as_ref().unwrap();
        assert!(
            calls[0].contains(&format!("--signing-key-file {}", key_file.display())),
            "signed by the sponsor identity, not the owner key: {}",
            calls[0]
        );
        assert!(
            calls[0].ends_with(&format!("member sponsor {OWNER} KEYNEWC0001")),
            "named by the FULL key: {}",
            calls[0]
        );
        assert!(!calls[0].contains("ban_signing"), "never the owner key");
        let record = rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .unwrap();
        assert_eq!(record.sponsor_member_id, "SPONSOR1");
        // Audited, with the evidence, intent first.
        let audit = rig.audit();
        assert_eq!(audit[0]["outcome"], "attempting");
        assert_eq!(audit[1]["outcome"], "sponsored");
        assert_eq!(
            audit[1]["evidence"]["clean_messages"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        // Silent: nothing is ever posted.
        assert!(rig.calls("message").is_empty());
        // And it is not repeated.
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    /// Two sweeps (the roster task's and a triggered one) never run at once: a sweep
    /// waits for the lock, and the two together sponsor a member once.
    #[tokio::test]
    async fn sweeps_are_serialized_and_two_at_once_sponsor_once() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let held = rig.sponsor.sweep_lock.lock().await;
        let both = async { tokio::join!(rig.sweep(), rig.sweep()) };
        tokio::pin!(both);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut both)
                .await
                .is_err(),
            "no sweep runs while another holds the lock"
        );
        assert_eq!(rig.sponsor.sweeps_completed(), 0);
        assert!(
            rig.calls("member list").is_empty(),
            "nothing was read either"
        );
        drop(held);
        both.await;
        assert_eq!(rig.sponsor.sweeps_completed(), 2);
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    /// Requests coalesce: any number of them leave one to take.
    #[tokio::test]
    async fn sweep_requests_coalesce_into_one() {
        let trigger = SweepTrigger::default();
        assert!(trigger.take().is_empty(), "nothing asked yet");
        for n in 0..100 {
            trigger.fire(&format!("M{}", n % 2), &format!("KEYM{}", n % 2));
        }
        let mut taken = trigger.take();
        taken.sort();
        assert_eq!(
            taken,
            vec![
                ("M0".to_owned(), "KEYM0".to_owned()),
                ("M1".to_owned(), "KEYM1".to_owned())
            ],
            "a hundred requests are one check of the two members named"
        );
        assert!(trigger.take().is_empty());
        // The permit was consumed with them: nothing is left to wake a waiter.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), trigger.wait())
                .await
                .is_err()
        );
        trigger.fire("M0", "KEYM0");
        tokio::time::timeout(std::time::Duration::from_secs(1), trigger.wait())
            .await
            .expect("a stored request wakes the waiter");
    }

    #[tokio::test]
    async fn shadow_mode_audits_once_and_calls_nothing() {
        let mut rig = Rig::new();
        rig.config.sponsor.mode = SponsorMode::Shadow;
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.sweep().await;
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        let audit = rig.audit();
        assert_eq!(audit.len(), 1, "logged once, not every sweep");
        assert_eq!(audit[0]["outcome"], "would_sponsor");
        assert_eq!(audit[0]["mode"], "shadow");
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_service_not_in_enforce_mode_never_changes_membership() {
        let mut rig = Rig::new();
        rig.config.service.mode = Mode::Warn;
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn disabled_does_nothing_at_all() {
        let mut rig = Rig::new();
        rig.config.sponsor.enabled = false;
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.sweep().await;
        assert!(rig.calls("sponsor").is_empty() && rig.calls("debug").is_empty());
        assert!(rig.audit().is_empty());
    }

    #[tokio::test]
    async fn a_member_who_has_not_earned_it_is_left_alone() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001", "NEWC0002"]);
        // 0001: only two clean messages. 0002: a flagged message too.
        rig.members
            .observe(OWNER, "NEWC0001", Some("NEWC0001"), at(45))
            .unwrap();
        for (n, m) in [(1, 40), (2, 35)] {
            let mut j = judgment(&format!("a{n}"), m, true);
            j.member_id = "NEWC0001".into();
            j.author_key = Some("KEYNEWC0001".into());
            rig.state.record_judgment(&j).unwrap();
        }
        rig.earn("NEWC0002");
        let mut f = judgment("flag", 20, false);
        f.member_id = "NEWC0002".into();
        f.author_key = Some("KEYNEWC0002".into());
        rig.state.record_judgment(&f).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn a_banned_member_is_not_sponsored_even_after_the_ban_fell_off_the_list() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        // The bot banned this key on the provisional list; the room's capped
        // list has since dropped the ban (bans.json is empty), and the key
        // posted cleanly after rejoining.
        let mut record = banned("KEYNEWC0001", true);
        record.member_id = "NEWC0001".into();
        rig.state.record_banned_key(&record).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        // And a ban still on the list refuses too, abuse record or not.
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.set_bans(&["NEWC0001"]);
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn a_formally_warned_member_waits_out_the_warning() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let warn = |days_ago: i64| WarnedKeyRecord {
            room_owner: OWNER.into(),
            member_id: "NEWC0001".into(),
            verifying_key: Some("KEYNEWC0001".into()),
            warned_at: Utc::now() - Duration::days(days_ago),
            expires_at: Utc::now() + Duration::days(30),
        };
        rig.state.record_warned_key(&warn(3)).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "warned 3 days ago");
        rig.state.record_warned_key(&warn(15)).unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1, "warning expired");
    }

    #[tokio::test]
    async fn the_hourly_rate_limit_bounds_a_bug() {
        let mut rig = Rig::new();
        rig.config.sponsor.max_per_hour = 2;
        let ids = ["NEWC0001", "NEWC0002", "NEWC0003", "NEWC0004"];
        rig.set_members(&ids);
        for id in ids {
            rig.earn(id);
        }
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 2);
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 2, "still capped");
    }

    #[tokio::test]
    async fn at_ninety_percent_of_max_members_nothing_is_sponsored() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.set_room(90, 100);
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "90 of 100");
        rig.set_room(89, 100);
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1, "89 of 100");
    }

    #[tokio::test]
    async fn unreadable_room_or_ban_list_fails_closed() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        std::fs::remove_file(rig.control.join("room_state.json")).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "no member count");
        rig.set_room(10, 100);
        std::fs::remove_file(rig.control.join("bans.json")).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "no ban list");
        // A room reporting max_members 0 is not a number to divide by.
        rig.set_bans(&[]);
        rig.set_room(0, 0);
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "max_members 0");
    }

    #[tokio::test]
    async fn an_unwritable_audit_means_nothing_is_signed() {
        // The intent record cannot be written: simulate with a closed-over
        // read-only file by pointing the audit at /dev/full.
        let mut rig = Rig::new();
        rig.sponsor = Sponsor::new(
            Some(SponsorAuditLog {
                file: Mutex::new(File::options().write(true).open("/dev/full").unwrap()),
            }),
            Some("KEYSPONSOR1".into()),
        );
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_refused_sponsorship_leaves_no_record_and_is_not_hammered() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        std::fs::write(rig.control.join("sponsor_fail"), "").unwrap();
        rig.sweep().await;
        rig.sweep().await;
        assert_eq!(
            rig.calls("member sponsor").len(),
            1,
            "one try per key per hour"
        );
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_none());
        assert_eq!(rig.audit().last().unwrap()["outcome"], "refused");
    }

    fn seed_ban(rig: &Rig, id: &str, inviter: &str) {
        seed_ban_at(rig, id, inviter, Utc::now());
    }

    fn seed_ban_at(rig: &Rig, id: &str, inviter: &str, banned_at: DateTime<Utc>) {
        rig.state
            .record_banned_key(&BannedKeyRecord {
                room_owner: OWNER.into(),
                member_id: id.into(),
                verifying_key: Some(format!("KEY{id}")),
                decision_id: format!("ban-{id}"),
                banned_at,
                provisional: false,
                invited_by: Some(inviter.into()),
                invited_by_key: None,
                cascade: false,
                full_member_inviter_key: None,
            })
            .unwrap();
    }

    #[tokio::test]
    async fn the_inviter_alert_fires_at_the_threshold_and_never_bans() {
        let rig = Rig::new();
        rig.set_members(&[]);
        let alarm = |_: &Rig| crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold);
        seed_ban(&rig, "INV1A", "INVITER1");
        rig.sweep().await;
        assert_eq!(
            alarm(&rig),
            0,
            "one banned invitee is below the threshold of two"
        );
        seed_ban(&rig, "INV1B", "INVITER1");
        seed_ban(&rig, "OTHER1", "INVITER2");
        rig.sweep().await;
        assert_eq!(alarm(&rig), 1);
        let audit = rig.audit();
        let entry = audit
            .iter()
            .find(|r| r["outcome"] == "inviter_alert")
            .unwrap();
        assert_eq!(entry["member_id"], "INVITER1");
        let detail = entry["detail"].as_str().unwrap();
        assert!(detail.contains("INV1A") && detail.contains("INV1B") && !detail.contains("OTHER1"));
        // Not repeated for the same count; raised again when it grows.
        rig.sweep().await;
        assert_eq!(alarm(&rig), 1);
        seed_ban(&rig, "INV1C", "INVITER1");
        rig.sweep().await;
        assert_eq!(alarm(&rig), 2);
        assert!(rig.calls("member ban").is_empty(), "an alert never bans");
    }

    /// The inviter alert alone, on a clock that the test moves: day 0 is now.
    struct AlertClock {
        rig: Rig,
        start: DateTime<Utc>,
    }

    impl AlertClock {
        fn new() -> Self {
            Self {
                rig: Rig::new(),
                start: Utc::now(),
            }
        }

        fn ban(&self, day: i64, ids: &[&str]) {
            for id in ids {
                seed_ban_at(&self.rig, id, "INVITER1", self.start + Duration::days(day));
            }
        }

        /// Run the check on `day`; the number of alarms raised so far.
        fn alarms_on(&self, day: i64) -> u64 {
            self.rig
                .sponsor
                .alert_inviters(
                    &self.rig.config,
                    &self.rig.state,
                    &RoomRoster::default(),
                    self.start + Duration::days(day),
                )
                .unwrap();
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold)
        }
    }

    #[tokio::test]
    async fn a_smaller_wave_after_an_expired_one_alarms_again() {
        let clock = AlertClock::new();
        clock.ban(0, &["OLD1", "OLD2", "OLD3", "OLD4", "OLD5"]);
        assert_eq!(clock.alarms_on(0), 1);
        assert_eq!(clock.alarms_on(31), 1, "bans that expire are not news");
        clock.ban(32, &["NEW1"]);
        assert_eq!(clock.alarms_on(32), 1, "below the threshold of two");
        clock.ban(33, &["NEW2"]);
        assert_eq!(clock.alarms_on(33), 2);
        assert_eq!(clock.alarms_on(34), 2, "told once");
    }

    /// The same, when no check saw the window empty (the bot was not running).
    #[tokio::test]
    async fn a_smaller_wave_alarms_without_a_check_in_between() {
        let clock = AlertClock::new();
        clock.ban(0, &["OLD1", "OLD2", "OLD3", "OLD4", "OLD5"]);
        assert_eq!(clock.alarms_on(0), 1);
        clock.ban(40, &["NEW1", "NEW2"]);
        assert_eq!(clock.alarms_on(40), 2);
    }

    /// One ban expires as another arrives: the count stands still, but the new
    /// one has not been told.
    #[tokio::test]
    async fn a_new_ban_that_replaces_an_expired_one_alarms() {
        let clock = AlertClock::new();
        clock.ban(0, &["INV1A"]);
        clock.ban(10, &["INV1B", "INV1C"]);
        assert_eq!(clock.alarms_on(10), 1);
        assert_eq!(clock.alarms_on(31), 1, "the two that remain were told");
        clock.ban(41, &["INV1D"]);
        assert_eq!(clock.alarms_on(41), 1, "alone in the window");
        clock.ban(50, &["INV1E"]);
        assert_eq!(clock.alarms_on(50), 2);
        // INV1D expires on day 71, as INV1F is banned.
        clock.ban(72, &["INV1F"]);
        assert_eq!(clock.alarms_on(72), 3);
    }

    /// A told member banned again inside the window is not news, either at once
    /// or when the ban that was told would have expired. Once their latest ban
    /// has left the window, another one is.
    #[tokio::test]
    async fn a_member_banned_again_is_news_only_after_their_ban_expired() {
        let clock = AlertClock::new();
        clock.ban(0, &["INV1A", "INV1B"]);
        assert_eq!(clock.alarms_on(0), 1);
        clock.ban(20, &["INV1A", "INV1B"]);
        assert_eq!(clock.alarms_on(20), 1);
        assert_eq!(clock.alarms_on(35), 1);
        clock.ban(60, &["INV1A", "INV1B"]);
        assert_eq!(clock.alarms_on(60), 2);
    }

    #[tokio::test]
    async fn the_alert_says_when_the_inviter_is_a_bot_sponsored_member() {
        let rig = Rig::new();
        rig.set_members(&["MID00001"]);
        rig.state
            .claim_sponsorship(
                &SponsoredRecord {
                    room_owner: OWNER.into(),
                    member_id: "MID00001".into(),
                    verifying_key: Some("KEYMID00001".into()),
                    sponsor_member_id: "SPONSOR1".into(),
                    sponsor_verifying_key: Some("KEYSPONSOR1".into()),
                    sponsored_at: Utc::now(),
                    decision_id: "d".into(),
                },
                Utc::now(),
                10,
            )
            .unwrap();
        seed_ban(&rig, "KID0001", "MID00001");
        seed_ban(&rig, "KID0002", "MID00001");
        rig.sweep().await;
        let audit = rig.audit();
        let entry = audit
            .iter()
            .find(|r| r["outcome"] == "inviter_alert")
            .unwrap();
        assert!(entry["detail"].as_str().unwrap().contains("sponsored"));
    }

    fn message_from(
        id: &str,
        member: &str,
        content: &str,
        minutes_ago: i64,
    ) -> crate::event::VerifiedMessage {
        crate::event::VerifiedMessage {
            message_id: id.into(),
            room_owner: OWNER.into(),
            author_id: member.into(),
            nickname: "n".into(),
            content: content.into(),
            author_claimed_at: at(minutes_ago),
            first_observed_at: at(minutes_ago),
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            author_verifying_key: None,
            mentions: None,
        }
    }

    #[tokio::test]
    async fn deleting_a_flagged_message_does_not_erase_the_flag() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let m = message_from("flagged", "NEWC0001", "buy my thing", 38);
        rig.state.record_message(m, 100, 4096).unwrap();
        let mut f = judgment("flagged", 38, false);
        f.member_id = "NEWC0001".into();
        f.author_key = Some("KEYNEWC0001".into());
        rig.state.record_judgment(&f).unwrap();
        rig.state
            .record_deletion(OWNER, "flagged", Utc::now())
            .unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn a_deleted_clean_message_stops_counting_toward_the_three() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.state
            .record_message(
                message_from("NEWC0001-1", "NEWC0001", "hello", 40),
                100,
                4096,
            )
            .unwrap();
        rig.state
            .record_deletion(OWNER, "NEWC0001-1", Utc::now())
            .unwrap();
        rig.sweep().await;
        assert!(
            rig.calls("member sponsor").is_empty(),
            "two clean messages are left"
        );
    }

    #[tokio::test]
    async fn an_unjudged_or_edited_message_blocks_until_it_is_judged() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let m = message_from("late", "NEWC0001", "something", 5);
        rig.state.record_message(m.clone(), 100, 4096).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "never judged");
        // Judged clean, but of different content (the message was edited).
        let mut j = judgment("late", 5, true);
        j.member_id = "NEWC0001".into();
        j.author_key = Some("KEYNEWC0001".into());
        j.content_hash = "hash-of-the-old-text".into();
        rig.state.record_judgment(&j).unwrap();
        rig.sweep().await;
        assert!(
            rig.calls("member sponsor").is_empty(),
            "judged before the edit"
        );
        j.content_hash = m.content_hash();
        rig.state.record_judgment(&j).unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1, "judged as it stands");
    }

    #[tokio::test]
    async fn join_notices_and_spam_reports_are_not_unjudged_messages() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        rig.state
            .record_message(
                message_from("join", "NEWC0001", "joined the room", 44),
                100,
                4096,
            )
            .unwrap();
        let mut report = message_from("rep", "NEWC0001", "spam", 20);
        report.reply_to_message_id = Some("x".into());
        report.reply_to_author_id = Some("OTHER".into());
        rig.state.record_message(report, 100, 4096).unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    #[tokio::test]
    async fn a_member_with_a_ban_or_deadline_in_flight_is_left_alone() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let pending = crate::state::PendingBan {
            room_owner: OWNER.into(),
            member_id: "NEWC0001".into(),
            verifying_key: Some("KEYNEWC0001".into()),
            decision_id: "d".into(),
            created_at: Utc::now(),
        };
        rig.state
            .claim_provisional_ban(&pending, Utc::now(), 10, 10)
            .unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn capacity_is_rechecked_before_each_sponsorship() {
        let rig = Rig::new();
        let ids = ["NEWC0001", "NEWC0002", "NEWC0003", "NEWC0004"];
        rig.set_members(&ids);
        for id in ids {
            rig.earn(id);
        }
        // 87 of 100: one more is 88, two more 89, three more 90.
        rig.set_room(87, 100);
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 3, "stops short of 90");
    }

    #[tokio::test]
    async fn an_ambiguous_failure_keeps_the_record_and_reconcile_drops_a_dead_one() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        std::fs::write(rig.control.join("sponsor_garbled"), "").unwrap();
        rig.sweep().await;
        assert!(
            rig.state
                .sponsored_key(OWNER, "KEYNEWC0001")
                .unwrap()
                .is_some(),
            "riverctl may have applied it"
        );
        assert_eq!(rig.audit().last().unwrap()["outcome"], "unknown_outcome");
        // Within the hour the member is simply still provisional: no alarm.
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorNotApplied),
            0
        );
        // An hour on and still provisional: it did not take effect.
        let roster = crate::river_action::fetch_roster(&rig.config.river, OWNER)
            .await
            .unwrap();
        rig.sponsor
            .reconcile(
                &rig.config,
                &rig.state,
                &roster,
                Utc::now() + Duration::hours(2),
            )
            .unwrap();
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorNotApplied),
            1
        );
        assert!(rig.audit().iter().any(|r| r["outcome"] == "not_applied"));
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn repeated_failures_alarm_and_the_rotation_moves_on() {
        let rig = Rig::new();
        let ids = ["NEWC0001", "NEWC0002", "NEWC0003", "NEWC0004"];
        rig.set_members(&ids);
        for id in ids {
            rig.earn(id);
        }
        std::fs::write(rig.control.join("sponsor_fail"), "").unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 4);
        assert!(crate::alarm::count(crate::alarm::AlarmKind::SponsorFailing) >= 1);
        assert_eq!(
            rig.sponsor
                .rotation
                .load(std::sync::atomic::Ordering::Relaxed),
            4
        );
    }

    #[tokio::test]
    async fn the_sponsor_identity_is_never_the_subject_of_an_inviter_alert() {
        let rig = Rig::new();
        rig.set_members(&[]);
        for id in ["A1", "A2", "A3"] {
            seed_ban(&rig, id, "SPONSOR1");
        }
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            0
        );
    }

    #[tokio::test]
    async fn the_alert_counts_distinct_members_inside_the_window() {
        let rig = Rig::new();
        rig.set_members(&[]);
        let count = || crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold);
        // One member recorded under both a key and a short id is one member.
        seed_ban(&rig, "DUP1", "INVITER1");
        rig.state
            .record_banned_key(&BannedKeyRecord {
                room_owner: OWNER.into(),
                member_id: "DUP1".into(),
                verifying_key: None,
                decision_id: "d".into(),
                banned_at: Utc::now(),
                provisional: false,
                invited_by: Some("INVITER1".into()),
                invited_by_key: None,
                cascade: false,
                full_member_inviter_key: None,
            })
            .unwrap();
        rig.sweep().await;
        assert_eq!(count(), 0);
        // A second ban from long ago is outside the 30 day window.
        let mut old = banned("KEYOLD", false);
        old.member_id = "OLD1".into();
        old.invited_by = Some("INVITER1".into());
        rig.state.record_banned_key(&old).unwrap();
        rig.sweep().await;
        assert_eq!(count(), 0);
        seed_ban(&rig, "NEW2", "INVITER1");
        rig.sweep().await;
        assert_eq!(count(), 1);
    }

    #[tokio::test]
    async fn the_alert_runs_with_sponsorship_disabled() {
        let mut rig = Rig::new();
        rig.config.sponsor.enabled = false;
        rig.set_members(&[]);
        seed_ban(&rig, "A1", "INVITER1");
        seed_ban(&rig, "A2", "INVITER1");
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            1
        );
    }

    #[test]
    fn the_sponsor_identity_must_be_protected_and_not_the_ban_key() {
        let mut config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap();
        config.sponsor.enabled = true;
        config.sponsor.member_id = Some("SPONSOR1".into());
        config.sponsor.signing_key_file = Some("/run/credentials/x/sponsor".into());
        config.river.ban_signing_key_file = "/run/credentials/x/owner".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("protected_member_ids"), "{err}");
        config.room.protected_member_ids.push("SPONSOR1".into());
        config.sponsor.signing_key_file = Some(config.river.ban_signing_key_file.clone());
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("ban key"), "{err}");
        config.sponsor.signing_key_file = Some("/run/credentials/x/sponsor".into());
        config.validate().unwrap();
    }

    #[tokio::test]
    async fn the_sponsor_key_is_checked_against_the_configured_member() {
        let rig = Rig::new();
        let key = rig.config.sponsor.signing_key_file.clone().unwrap();
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":false,"member_id":"SPONSOR1","verifying_key":"KEYSPONSOR1"}"#,
        )
        .unwrap();
        let (id, owner, _key) =
            crate::river_action::sponsor_identity(&rig.config.river, OWNER, &key)
                .await
                .unwrap();
        assert_eq!((id.as_str(), owner), ("SPONSOR1", false));
        std::fs::write(&key, "short").unwrap();
        assert!(
            crate::river_action::sponsor_identity(&rig.config.river, OWNER, &key)
                .await
                .is_err()
        );
    }

    // ---- invite subtrees (D1) and the cascade rule (D2) ----

    fn roster(edges: &[(&str, &str)]) -> RoomRoster {
        let mut roster = RoomRoster::default();
        for (member, inviter) in edges {
            roster
                .invited_by
                .insert((*member).into(), (*inviter).into());
            roster
                .verifying_keys
                .insert((*member).into(), format!("KEY{member}"));
            roster
                .invited_by_key
                .insert(format!("KEY{member}"), format!("KEY{inviter}"));
            roster
                .label_of_key
                .insert(format!("KEY{member}"), (*member).into());
        }
        roster
    }

    fn sponsored(rig: &Rig, id: &str, days_ago: i64) {
        let at = Utc::now() - Duration::days(days_ago);
        rig.state
            .claim_sponsorship(
                &SponsoredRecord {
                    room_owner: OWNER.into(),
                    member_id: id.into(),
                    verifying_key: Some(format!("KEY{id}")),
                    sponsor_member_id: "SPONSOR1".into(),
                    sponsor_verifying_key: Some("KEYSPONSOR1".into()),
                    sponsored_at: at,
                    decision_id: format!("d-{id}"),
                },
                at,
                100,
            )
            .unwrap();
    }

    #[test]
    fn the_bots_subtree_is_found_through_several_levels() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        // OWNER <- SPONSOR1 <- MID <- B <- C <- D, and an unrelated X <- OWNER.
        let r = roster(&[
            ("SPONSOR1", "OWNER"),
            ("MID", "SPONSOR1"),
            ("B", "MID"),
            ("C", "B"),
            ("D", "C"),
            ("X", "OWNER"),
        ]);
        for member in ["MID", "B", "C", "D"] {
            let root =
                bot_owned_root(&rig.state, &r, OWNER, Some(&format!("KEY{member}"))).unwrap();
            assert_eq!(root.unwrap().member_id, "MID", "{member}");
        }
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYX"))
            .unwrap()
            .is_none());
        // The sponsor identity is above the sponsored member, not below.
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYSPONSOR1"))
            .unwrap()
            .is_none());
        assert_eq!(descendants_of(&r, "KEYB"), vec!["KEYC", "KEYD"]);
        assert_eq!(descendants_of(&r, "KEYD"), Vec::<String>::new());
    }

    #[test]
    fn a_broken_malformed_or_cyclic_chain_is_not_bot_owned() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        // The chain ends before reaching a sponsored member.
        let r = roster(&[("B", "GHOST")]);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYB"))
            .unwrap()
            .is_none());
        // An empty inviter.
        let r = roster(&[("B", "")]);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYB"))
            .unwrap()
            .is_none());
        // A cycle, which no honest room has.
        let r = roster(&[("A", "B"), ("B", "A")]);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYA"))
            .unwrap()
            .is_none());
        // A chain longer than any real one.
        let edges: Vec<(String, String)> = (0..40)
            .map(|i| (format!("N{i}"), format!("N{}", i + 1)))
            .collect();
        let edges: Vec<(&str, &str)> = edges
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let r = roster(&edges);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYN0"))
            .unwrap()
            .is_none());
    }

    fn decide(rig: &Rig, r: &RoomRoster, target: &str) -> Cascade {
        cascade_decision(
            &rig.config,
            &rig.state,
            r,
            Some(&format!("KEY{target}")),
            Utc::now(),
        )
        .unwrap()
    }

    #[test]
    fn the_cascade_rule_branches() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 5);
        let tree = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        // Inside the window, nobody protected below: may take the subtree.
        assert!(matches!(decide(&rig, &tree, "B"), Cascade::Allowed(r, _) if r.member_id == "MID"));
        assert!(matches!(decide(&rig, &tree, "MID"), Cascade::Allowed(..)));
        // No descendants: an ordinary ban, nothing to cascade.
        assert_eq!(decide(&rig, &tree, "C"), Cascade::Ordinary);
        // Not bot-owned: an ordinary ban, riverctl refuses descendants as before.
        let other = roster(&[("X", "OWNER"), ("Y", "X")]);
        assert_eq!(decide(&rig, &other, "X"), Cascade::Ordinary);
        // No invite data at all: the subtree is unknown, so ordinary.
        assert_eq!(
            decide(&rig, &RoomRoster::default(), "MID"),
            Cascade::Ordinary
        );

        // A deputy below.
        let mut deputy = tree.clone();
        deputy.deputies.insert("C".into());
        deputy.deputy_keys.insert("KEYC".into());
        let Cascade::Refused(why) = decide(&rig, &deputy, "B") else {
            panic!("a deputy below must block")
        };
        assert!(
            why.contains("deputy, protected or service") && why.contains('C'),
            "{why}"
        );
        // A deputy's label shared with a second key still blocks the cascade.
        let mut sharing = tree.clone();
        sharing.deputies.insert("C".into());
        sharing.ambiguous_labels.insert("C".into());
        assert!(matches!(decide(&rig, &sharing, "B"), Cascade::Refused(_)));
        // The same for a protected label.
        let mut shared_protected = Rig::new();
        sponsored(&shared_protected, "MID", 5);
        shared_protected
            .config
            .room
            .protected_member_ids
            .push("C".into());
        let mut shared_tree = tree.clone();
        shared_tree.ambiguous_labels.insert("C".into());
        assert!(matches!(
            decide(&shared_protected, &shared_tree, "B"),
            Cascade::Refused(_)
        ));
        // A protected member below, and a service member below.
        let mut protected = Rig::new();
        sponsored(&protected, "MID", 5);
        protected.config.room.protected_member_ids.push("C".into());
        assert!(matches!(
            decide(&protected, &tree, "B"),
            Cascade::Refused(_)
        ));
        let mut service = Rig::new();
        sponsored(&service, "MID", 5);
        service.config.room.service_member_ids.push("C".into());
        assert!(matches!(decide(&service, &tree, "B"), Cascade::Refused(_)));
        let _ = (&mut protected, &mut service);
    }

    #[test]
    fn the_cascade_window_runs_from_the_roots_sponsorship() {
        let mut rig = Rig::new();
        rig.config.sponsor.sponsored_cascade_days = 30;
        sponsored(&rig, "MID", 29);
        let tree = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        assert!(matches!(decide(&rig, &tree, "B"), Cascade::Allowed(..)));
        let rig = Rig::new();
        sponsored(&rig, "MID", 31);
        let Cascade::Refused(why) = decide(&rig, &tree, "B") else {
            panic!("outside the window must refuse")
        };
        assert!(why.contains("cascade window"), "{why}");
        // B was invited long after nothing: the window is MID's, not B's.
    }

    /// The chain is walked by full key. Two members can share a 40-bit label
    /// (a ground collision): an attacker X shares the label of the sponsored
    /// member MID, and their invitee Y must NOT be read as downstream of MID.
    /// Under a label match this test fails.
    #[test]
    fn a_label_collision_does_not_join_the_bots_subtree() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        let mut r = roster(&[("MID", "SPONSOR1"), ("B", "MID")]);
        // Attacker: key KEYX but listed under the SAME label as MID; its invitee
        // Y reports the inviter label "MID" and the attacker's key.
        r.label_of_key.insert("KEYX".into(), "MID".into());
        r.invited_by_key.insert("KEYX".into(), "KEYOWNER".into());
        r.invited_by.insert("Y".into(), "MID".into());
        r.verifying_keys.insert("Y".into(), "KEYY".into());
        r.invited_by_key.insert("KEYY".into(), "KEYX".into());
        r.label_of_key.insert("KEYY".into(), "Y".into());
        // By key: Y's chain is Y <- X <- owner, which never meets a sponsored key.
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYY"))
            .unwrap()
            .is_none());
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYX"))
            .unwrap()
            .is_none());
        // The real member's chain is unaffected.
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYB"))
            .unwrap()
            .is_some());
        // The attacker's subtree is not the sponsored member's.
        assert_eq!(descendants_of(&r, "KEYX"), vec!["KEYY"]);
        assert_eq!(descendants_of(&r, "KEYMID"), vec!["KEYB"]);
    }

    /// A row without `invited_by_verifying_key` (an older riverctl, or a row
    /// with no key) breaks the walk: not bot-owned, and no cascade.
    #[test]
    fn a_missing_key_is_not_bot_owned() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        let mut r = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        // Labels alone, as riverctl 0.2.31 reports them.
        let labels_only = RoomRoster {
            invited_by: r.invited_by.clone(),
            verifying_keys: r.verifying_keys.clone(),
            ..RoomRoster::default()
        };
        assert!(
            bot_owned_root(&rig.state, &labels_only, OWNER, Some("KEYC"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            cascade_decision(
                &rig.config,
                &rig.state,
                &labels_only,
                Some("KEYB"),
                Utc::now()
            )
            .unwrap(),
            Cascade::Ordinary
        );
        // One link missing in the middle: C's inviter key is gone.
        r.invited_by_key.remove("KEYC");
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYC"))
            .unwrap()
            .is_none());
        // No key for the target at all.
        assert!(bot_owned_root(&rig.state, &r, OWNER, None)
            .unwrap()
            .is_none());
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some(""))
            .unwrap()
            .is_none());
    }

    // ---- review round: proof of inviter, bounds, boundaries, fail-closed ----

    #[test]
    fn a_sponsorship_record_alone_does_not_make_a_member_bot_owned() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        let mut r = roster(&[("MID", "SPONSOR1"), ("B", "MID")]);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYB"))
            .unwrap()
            .is_some());
        // The owner re-invited the once-sponsored key: its inviter is no longer
        // the sponsor, so neither it nor its invitees are bot-owned.
        r.invited_by_key.insert("KEYMID".into(), "KEYOWNER".into());
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYMID"))
            .unwrap()
            .is_none());
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYB"))
            .unwrap()
            .is_none());
        // A record written without the sponsor's key proves nothing either.
        let rig2 = Rig::new();
        let at = Utc::now();
        rig2.state
            .claim_sponsorship(
                &SponsoredRecord {
                    room_owner: OWNER.into(),
                    member_id: "MID".into(),
                    verifying_key: Some("KEYMID".into()),
                    sponsor_member_id: "SPONSOR1".into(),
                    sponsor_verifying_key: None,
                    sponsored_at: at,
                    decision_id: "x".into(),
                },
                at,
                10,
            )
            .unwrap();
        let ok = roster(&[("MID", "SPONSOR1")]);
        assert!(bot_owned_root(&rig2.state, &ok, OWNER, Some("KEYMID"))
            .unwrap()
            .is_none());
    }

    /// The walk's depth bound is exact: a sponsored root 31 links up is found,
    /// 32 links up is not. (A walk that simply followed links forever would
    /// find the second.)
    #[test]
    fn the_depth_bound_is_exact_and_a_cycle_ends() {
        let rig = Rig::new();
        sponsored(&rig, "ROOT", 1);
        let chain = |links: usize| {
            // N0 <- N1 <- ... <- N{links-1} <- ROOT, so N0 is `links` above... below ROOT.
            let mut edges: Vec<(String, String)> = Vec::new();
            for i in 0..links {
                let inviter = if i + 1 == links {
                    "ROOT".to_string()
                } else {
                    format!("N{}", i + 1)
                };
                edges.push((format!("N{i}"), inviter));
            }
            edges.push(("ROOT".into(), "SPONSOR1".into()));
            let edges: Vec<(&str, &str)> = edges
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            roster(&edges)
        };
        assert!(bot_owned_root(&rig.state, &chain(31), OWNER, Some("KEYN0"))
            .unwrap()
            .is_some());
        assert!(bot_owned_root(&rig.state, &chain(32), OWNER, Some("KEYN0"))
            .unwrap()
            .is_none());
        // A cycle that never reaches the sponsored member ends with no root.
        let r = roster(&[("A", "B"), ("B", "C"), ("C", "A"), ("ROOT", "SPONSOR1")]);
        assert!(bot_owned_root(&rig.state, &r, OWNER, Some("KEYA"))
            .unwrap()
            .is_none());
        // And descendants_of terminates on a cycle too.
        assert_eq!(descendants_of(&r, "KEYA").len(), 2);
    }

    #[test]
    fn a_label_shared_by_two_keys_blocks_the_cascade() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        let mut r = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        assert!(matches!(decide(&rig, &r, "B"), Cascade::Allowed(..)));
        r.ambiguous_labels.insert("B".into());
        assert_eq!(decide(&rig, &r, "B"), Cascade::Ordinary);
    }

    #[test]
    fn a_row_below_the_target_without_a_key_blocks_the_cascade() {
        let rig = Rig::new();
        sponsored(&rig, "MID", 1);
        let mut r = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        // D claims B as inviter by label only (no keys): the tree below B is not
        // fully known.
        r.invited_by.insert("D".into(), "B".into());
        r.verifying_keys.insert("D".into(), "KEYD".into());
        assert_eq!(decide(&rig, &r, "B"), Cascade::Ordinary);
    }

    #[test]
    fn the_exact_boundaries_of_the_windows_and_thresholds() {
        let cfg = SponsorConfig::default();
        let good = good_judgments();
        // 30 minutes present passes, one second less does not.
        let mut f = facts(&good);
        f.first_seen = Some(f.now - Duration::minutes(30));
        assert!(evaluate(&cfg, &f).is_ok());
        f.first_seen = Some(f.now - Duration::minutes(30) + Duration::seconds(1));
        assert_eq!(
            evaluate(&cfg, &f).unwrap_err(),
            Refusal::NotPresentLongEnough
        );
        // Exactly 3 clean messages pass; 2 do not (see each_single_failure).
        assert!(evaluate(&cfg, &facts(&good)).is_ok());
        // The cascade window: 30 days exactly is outside, a second inside.
        let rig = Rig::new();
        let tree = roster(&[("MID", "SPONSOR1"), ("B", "MID"), ("C", "B")]);
        let at = Utc::now() - Duration::days(30);
        rig.state
            .claim_sponsorship(
                &SponsoredRecord {
                    room_owner: OWNER.into(),
                    member_id: "MID".into(),
                    verifying_key: Some("KEYMID".into()),
                    sponsor_member_id: "SPONSOR1".into(),
                    sponsor_verifying_key: Some("KEYSPONSOR1".into()),
                    sponsored_at: at,
                    decision_id: "d".into(),
                },
                at,
                10,
            )
            .unwrap();
        let decide_at =
            |now| cascade_decision(&rig.config, &rig.state, &tree, Some("KEYB"), now).unwrap();
        assert!(matches!(
            decide_at(at + Duration::days(30)),
            Cascade::Refused(_)
        ));
        assert!(matches!(
            decide_at(at + Duration::days(30) - Duration::seconds(1)),
            Cascade::Allowed(..)
        ));
    }

    #[tokio::test]
    async fn without_invite_keys_enforce_mode_refuses_and_alarms_once() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        // The roster has no invite keys at all (an older riverctl).
        let rows: Vec<_> = vec![serde_json::json!({"member_id": "NEWC0001", "nickname": "n",
            "provisional": true, "verifying_key": "KEYNEWC0001"})];
        std::fs::write(
            rig.control.join("members.json"),
            serde_json::to_vec(&rows).unwrap(),
        )
        .unwrap();
        rig.sweep().await;
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorNoInviteData),
            1
        );
    }

    #[tokio::test]
    async fn the_hourly_slot_stays_spent_after_a_refusal() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        std::fs::write(rig.control.join("sponsor_fail"), "").unwrap();
        rig.sweep().await;
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_none());
        assert_eq!(
            rig.state
                .sponsorships_in_last_hour(OWNER, Utc::now())
                .unwrap(),
            1
        );
    }

    /// A network failure after sending is ambiguous: the record stays.
    #[tokio::test]
    async fn a_network_failure_after_sending_keeps_the_record() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        std::fs::write(rig.control.join("sponsor_net_fail"), "").unwrap();
        rig.sweep().await;
        assert!(rig
            .state
            .sponsored_key(OWNER, "KEYNEWC0001")
            .unwrap()
            .is_some());
        assert_eq!(rig.audit().last().unwrap()["outcome"], "unknown_outcome");
    }

    #[tokio::test]
    async fn the_failure_alarm_fires_once_per_streak() {
        let mut rig = Rig::new();
        rig.config.sponsor.failure_alarm_after = 2;
        let ids = ["NEWC0001", "NEWC0002", "NEWC0003", "NEWC0004"];
        rig.set_members(&ids);
        for id in ids {
            rig.earn(id);
        }
        std::fs::write(rig.control.join("sponsor_fail"), "").unwrap();
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorFailing),
            1
        );
    }

    #[tokio::test]
    async fn the_inviter_alert_never_names_the_owner_a_deputy_or_a_protected_member() {
        let mut rig = Rig::new();
        rig.config.room.protected_member_ids.push("PROT0001".into());
        rig.set_members(&[]);
        for inviter in ["PROT0001", "DEP00001", "OWNERLBL"] {
            seed_ban(&rig, &format!("{inviter}-a"), inviter);
            seed_ban(&rig, &format!("{inviter}-b"), inviter);
        }
        // The owner is recognised by the inviter KEY recorded at ban time.
        for record in rig.state.banned_keys_of_room(OWNER).unwrap() {
            if record.invited_by.as_deref() == Some("OWNERLBL") {
                let mut r = record.clone();
                r.invited_by_key = Some(rig.config.room.owner_verifying_key.clone());
                rig.state.record_banned_key(&r).unwrap();
            }
        }
        let mut roster = RoomRoster::default();
        roster.deputies.insert("DEP00001".into());
        rig.sponsor
            .alert_inviters(&rig.config, &rig.state, &roster, Utc::now())
            .unwrap();
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            0
        );
        // An ordinary inviter still alerts.
        seed_ban(&rig, "X-a", "ORDINARY");
        seed_ban(&rig, "X-b", "ORDINARY");
        rig.sponsor
            .alert_inviters(&rig.config, &rig.state, &roster, Utc::now())
            .unwrap();
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            1
        );
    }

    #[tokio::test]
    async fn a_failed_sponsor_identity_disables_sponsorship_and_keeps_moderating() {
        let mut rig = Rig::new();
        std::fs::write(
            rig.config.sponsor.signing_key_file.as_ref().unwrap(),
            [7u8; 32],
        )
        .unwrap();
        // The key belongs to a different member than configured.
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":false,"member_id":"SOMEONE9","verifying_key":"KEYSOMEONE9"}"#,
        )
        .unwrap();
        let sponsor = init(&mut rig.config).await;
        assert!(!rig.config.sponsor.enabled);
        assert!(sponsor.audit.is_none() && sponsor.sponsor_key.is_none());
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorIdentityFailed),
            1
        );
        // The owner's key is refused the same way.
        let mut rig = Rig::new();
        std::fs::write(
            rig.config.sponsor.signing_key_file.as_ref().unwrap(),
            [7u8; 32],
        )
        .unwrap();
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":true,"member_id":"SPONSOR1","verifying_key":"KEYSPONSOR1"}"#,
        )
        .unwrap();
        init(&mut rig.config).await;
        assert!(!rig.config.sponsor.enabled);
        // A good identity keeps it enabled, with the audit open and the key known.
        let mut rig = Rig::new();
        std::fs::write(
            rig.config.sponsor.signing_key_file.as_ref().unwrap(),
            [7u8; 32],
        )
        .unwrap();
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":false,"member_id":"SPONSOR1","verifying_key":"KEYSPONSOR1"}"#,
        )
        .unwrap();
        let sponsor = init(&mut rig.config).await;
        assert!(rig.config.sponsor.enabled);
        assert_eq!(sponsor.sponsor_key.as_deref(), Some("KEYSPONSOR1"));
    }

    #[tokio::test]
    async fn the_audit_log_is_not_opened_when_sponsorship_is_disabled() {
        let mut rig = Rig::new();
        // Everything else is in order (a valid key and identity), so only the
        // disabled switch keeps the log closed.
        std::fs::write(
            rig.config.sponsor.signing_key_file.as_ref().unwrap(),
            [7u8; 32],
        )
        .unwrap();
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":false,"member_id":"SPONSOR1","verifying_key":"KEYSPONSOR1"}"#,
        )
        .unwrap();
        rig.config.sponsor.enabled = false;
        let path = SponsorAuditLog::path_for(&rig.config);
        let _ = std::fs::remove_file(&path);
        let sponsor = init(&mut rig.config).await;
        assert!(sponsor.audit.is_none());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn an_unwritable_audit_disables_sponsorship_instead_of_stopping_startup() {
        let mut rig = Rig::new();
        std::fs::write(
            rig.config.sponsor.signing_key_file.as_ref().unwrap(),
            [7u8; 32],
        )
        .unwrap();
        std::fs::write(
            rig.control.join("whoami.json"),
            r#"{"is_owner":false,"member_id":"SPONSOR1","verifying_key":"KEYSPONSOR1"}"#,
        )
        .unwrap();
        rig.config.audit.decision_path = "/nonexistent-dir/decision-audit.jsonl".into();
        init(&mut rig.config).await;
        assert!(!rig.config.sponsor.enabled);
    }

    #[test]
    fn the_config_bounds_stop_a_duration_that_would_panic() {
        let bad = |change: &dyn Fn(&mut SponsorConfig)| {
            let mut cfg = SponsorConfig::default();
            change(&mut cfg);
            cfg.validate().is_err()
        };
        assert!(bad(&|c| c.sponsored_fast_budget_days = u64::MAX));
        assert!(bad(&|c| c.sponsored_cascade_days = 36_501));
        assert!(bad(&|c| c.warning_expiry_days = u64::MAX));
        assert!(bad(&|c| c.inviter_alert_window_days = u64::MAX));
        assert!(bad(&|c| c.min_present_minutes = u64::MAX));
        // riverctl itself refuses at 90%.
        let mut cfg = SponsorConfig {
            enabled: true,
            signing_key_file: Some("/k".into()),
            member_id: Some("S".into()),
            member_cap_percent: 91,
            ..SponsorConfig::default()
        };
        assert!(cfg.validate().is_err());
        cfg.member_cap_percent = 90;
        assert!(cfg.validate().is_ok());
    }

    // ---- unjudged content blocks (pending rows) ----

    fn big_message(id: &str, member: &str, hash_seed: &str) -> crate::event::VerifiedMessage {
        message_from(id, member, &format!("{hash_seed}{}", "x".repeat(5000)), 5)
    }

    #[tokio::test]
    async fn a_message_too_large_to_store_still_blocks_sponsorship() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let m = big_message("huge", "NEWC0001", "a");
        // As the reader does: noted first, then the (refused) store.
        rig.state.note_message_seen(&m).unwrap();
        assert!(rig.state.record_message(m.clone(), 100, 4096).is_err());
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        // Once judged it no longer blocks.
        let mut j = judgment("huge", 5, true);
        j.member_id = "NEWC0001".into();
        j.author_key = Some("KEYNEWC0001".into());
        j.content_hash = m.content_hash();
        rig.state.record_judgment(&j).unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    #[tokio::test]
    async fn an_edit_into_something_unjudged_blocks_and_never_hides_a_flag() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let ok = message_from("e1", "NEWC0001", "fine", 5);
        rig.state.note_message_seen(&ok).unwrap();
        let mut j = judgment("e1", 5, true);
        j.member_id = "NEWC0001".into();
        j.author_key = Some("KEYNEWC0001".into());
        j.content_hash = ok.content_hash();
        rig.state.record_judgment(&j).unwrap();
        // Edited into a new text (here too large to store): pending again.
        let edited = big_message("e1", "NEWC0001", "b");
        rig.state.note_message_seen(&edited).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        let rows = rig.state.judgments_of(OWNER, "NEWC0001").unwrap();
        assert!(rows.iter().any(|r| r.message_id == "e1" && r.pending));
    }

    #[tokio::test]
    async fn a_pending_message_that_scrolled_out_of_history_still_blocks() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let early = message_from("early", "NEWC0001", "first", 20);
        rig.state.note_message_seen(&early).unwrap();
        rig.state.record_message(early, 2, 4096).unwrap();
        // Two later messages by someone else push it out of a 2-message history.
        for n in 0..2 {
            rig.state
                .record_message(
                    message_from(&format!("o{n}"), "OTHER", "x", 10 - n),
                    2,
                    4096,
                )
                .unwrap();
        }
        assert!(!rig
            .state
            .room_history(OWNER)
            .unwrap()
            .iter()
            .any(|m| m.message_id == "early"));
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[test]
    fn a_missing_verdict_is_pending_not_flagged() {
        let (_dir, state) = open_state();
        let m = message_from("m", "NEWC0001", "text", 5);
        state.mark_judgment_pending(&m).unwrap();
        let rows = state.judgments_of(OWNER, "NEWC0001").unwrap();
        assert!(rows[0].pending && rows[0].clean);
        // A flag recorded earlier survives a later pending mark.
        let mut f = judgment("m2", 5, false);
        f.member_id = "NEWC0001".into();
        f.author_key = Some("KEYNEWC0001".into());
        state.record_judgment(&f).unwrap();
        let m2 = message_from("m2", "NEWC0001", "text", 5);
        state.mark_judgment_pending(&m2).unwrap();
        let row = state
            .judgments_of(OWNER, "NEWC0001")
            .unwrap()
            .into_iter()
            .find(|r| r.message_id == "m2")
            .unwrap();
        assert!(row.pending && !row.clean);
    }

    // ---- review round 2 ----

    #[tokio::test]
    async fn a_candidate_whose_label_is_shared_by_two_keys_is_skipped() {
        let rig = Rig::new();
        // Two provisional rows share the label NEWC0001: the key found by label
        // may be one that never posted.
        let rows = vec![
            serde_json::json!({"member_id":"NEWC0001","nickname":"a","provisional":true,"verifying_key":"KEYA"}),
            serde_json::json!({"member_id":"NEWC0001","nickname":"b","provisional":true,"verifying_key":"KEYB"}),
            serde_json::json!({"member_id":"SPONSOR1","nickname":"s","verifying_key":"KEYSPONSOR1",
                "invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"}),
        ];
        std::fs::write(
            rig.control.join("members.json"),
            serde_json::to_vec(&rows).unwrap(),
        )
        .unwrap();
        // KEYB, the key a label lookup finds, has earned everything: only the
        // shared label keeps it from being sponsored.
        rig.members
            .observe(OWNER, "NEWC0001", Some("NEWC0001"), at(45))
            .unwrap();
        for (n, minutes_ago) in [(1, 40), (2, 35), (3, 31)] {
            let mut j = judgment(&format!("b-{n}"), minutes_ago, true);
            j.member_id = "NEWC0001".into();
            j.author_key = Some("KEYB".into());
            rig.state.record_judgment(&j).unwrap();
        }
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn a_cascade_removed_member_is_never_sponsored() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let mut record = banned("KEYNEWC0001", false);
        record.member_id = "NEWC0001".into();
        record.cascade = true;
        rig.state.record_banned_key(&record).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    #[tokio::test]
    async fn shadow_mode_reports_the_refusal_enforce_would_make() {
        let mut rig = Rig::new();
        rig.config.sponsor.mode = SponsorMode::Shadow;
        rig.earn("NEWC0001");
        let rows = vec![serde_json::json!({"member_id":"NEWC0001","nickname":"n",
            "provisional":true,"verifying_key":"KEYNEWC0001"})];
        std::fs::write(
            rig.control.join("members.json"),
            serde_json::to_vec(&rows).unwrap(),
        )
        .unwrap();
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::SponsorNoInviteData),
            1
        );
        assert!(
            rig.audit().iter().all(|r| r["outcome"] != "would_sponsor"),
            "no would_sponsor that enforce could not make"
        );
    }

    #[test]
    fn a_zero_failure_alarm_threshold_is_refused() {
        let cfg = SponsorConfig {
            enabled: true,
            signing_key_file: Some("/k".into()),
            member_id: Some("S".into()),
            failure_alarm_after: 0,
            ..SponsorConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    /// Rows written by the earlier binary (before these fields existed) still
    /// load, with the safe defaults.
    #[test]
    fn legacy_rows_still_deserialize() {
        let sponsored: SponsoredRecord = serde_json::from_str(
            r#"{"room_owner":"r","member_id":"m","verifying_key":"k","sponsor_member_id":"s",
                "sponsored_at":"2026-01-01T00:00:00Z","decision_id":"d"}"#,
        )
        .unwrap();
        assert_eq!(sponsored.sponsor_verifying_key, None);
        let judgment: JudgmentRecord = serde_json::from_str(
            r#"{"room_owner":"r","member_id":"m","message_id":"x","message_at":"2026-01-01T00:00:00Z",
                "judged_at":"2026-01-01T00:00:00Z","decision_id":"d","clean":true}"#,
        )
        .unwrap();
        assert!(!judgment.pending && judgment.content_hash.is_empty());
        let banned: BannedKeyRecord = serde_json::from_str(
            r#"{"room_owner":"r","member_id":"m","verifying_key":null,"decision_id":"d",
                "banned_at":"2026-01-01T00:00:00Z","provisional":false}"#,
        )
        .unwrap();
        assert!(!banned.cascade && banned.invited_by.is_none() && banned.invited_by_key.is_none());
        // A sponsored record with no sponsor key proves nothing about ownership
        // (see a_sponsorship_record_alone_does_not_make_a_member_bot_owned).
    }

    // ---- round 3 ----

    /// A key that later takes a departed newcomer's label inherits none of their
    /// judgments or tenure.
    #[tokio::test]
    async fn a_key_taking_a_departed_newcomers_label_inherits_nothing() {
        let rig = Rig::new();
        // NEWC0001 was earned by KEYOLD (three clean messages, long ago); the
        // roster now lists the label under KEYNEWC0001, which never posted.
        rig.set_members(&["NEWC0001"]);
        for (n, minutes_ago) in [(1, 40), (2, 35), (3, 31)] {
            let mut j = judgment(&format!("old-{n}"), minutes_ago, true);
            j.member_id = "NEWC0001".into();
            j.author_key = Some("KEYOLD".into());
            rig.state.record_judgment(&j).unwrap();
        }
        // The CURRENT key has one clean message of its own: with the departed
        // key's three that would be four, with its own alone it is one.
        let mut own = judgment("own-1", 40, true);
        own.member_id = "NEWC0001".into();
        own.author_key = Some("KEYNEWC0001".into());
        rig.state.record_judgment(&own).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
        // The departed key's own evidence still works for that key.
        let rows = vec![
            serde_json::json!({"member_id":"NEWC0001","nickname":"o","provisional":true,"verifying_key":"KEYOLD"}),
            serde_json::json!({"member_id":"SPONSOR1","nickname":"s","verifying_key":"KEYSPONSOR1",
                "invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER001"}),
        ];
        std::fs::write(
            rig.control.join("members.json"),
            serde_json::to_vec(&rows).unwrap(),
        )
        .unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    /// Tenure is the key's own earliest message, not the label's.
    #[tokio::test]
    async fn tenure_counts_from_the_keys_own_first_message() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        // Three clean messages by the CURRENT key, but only 20 minutes old: not
        // present long enough, whatever an older key under the label did.
        for (n, minutes_ago) in [(1, 20), (2, 15), (3, 10)] {
            let mut j = judgment(&format!("new-{n}"), minutes_ago, true);
            j.member_id = "NEWC0001".into();
            j.author_key = Some("KEYNEWC0001".into());
            rig.state.record_judgment(&j).unwrap();
        }
        let mut old = judgment("ancient", 600, true);
        old.member_id = "NEWC0001".into();
        old.author_key = Some("KEYOLD".into());
        rig.state.record_judgment(&old).unwrap();
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty());
    }

    /// Rows written without a key can block but never count as clean.
    #[tokio::test]
    async fn keyless_rows_never_count_as_clean_evidence() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        // One keyed clean message (gives a tenure) and two keyless ones: with the
        // keyless rows counted that would be three, honestly it is one.
        let mut keyed = judgment("k-0", 45, true);
        keyed.member_id = "NEWC0001".into();
        keyed.author_key = Some("KEYNEWC0001".into());
        rig.state.record_judgment(&keyed).unwrap();
        for (n, minutes_ago) in [(1, 40), (2, 35)] {
            let mut j = judgment(&format!("k-{n}"), minutes_ago, true);
            j.member_id = "NEWC0001".into();
            rig.state.record_judgment(&j).unwrap();
        }
        rig.sweep().await;
        assert!(
            rig.calls("member sponsor").is_empty(),
            "keyless clean rows are no evidence"
        );
    }

    /// Two of the three clean messages inside one clock minute still pass the
    /// 2-distinct-minutes rule.
    #[test]
    fn two_of_three_messages_in_one_minute_still_pass_two_distinct_minutes() {
        let cfg = SponsorConfig::default();
        let base = Utc::now() - Duration::minutes(40);
        let base = DateTime::from_timestamp(base.timestamp().div_euclid(60) * 60 + 5, 0).unwrap();
        let mut js = vec![
            judgment("a", 0, true),
            judgment("b", 0, true),
            judgment("c", 0, true),
        ];
        js[0].message_at = base;
        js[1].message_at = base + Duration::seconds(20);
        js[2].message_at = base + Duration::minutes(3);
        let mut f = facts(&js);
        f.first_seen = Some(base);
        let evidence = evaluate(&cfg, &f).unwrap();
        assert_eq!(evidence.distinct_minutes, 2);
    }

    /// The alert groups by the inviter's KEY: two labels for one key are one inviter.
    #[tokio::test]
    async fn the_inviter_alert_groups_by_key() {
        let rig = Rig::new();
        rig.set_members(&[]);
        let seed = |id: &str, label: &str, key: &str| {
            rig.state
                .record_banned_key(&BannedKeyRecord {
                    room_owner: OWNER.into(),
                    member_id: id.into(),
                    verifying_key: Some(format!("KEY{id}")),
                    decision_id: format!("ban-{id}"),
                    banned_at: Utc::now(),
                    provisional: false,
                    invited_by: Some(label.into()),
                    invited_by_key: Some(key.into()),
                    cascade: false,
                    full_member_inviter_key: None,
                })
                .unwrap();
        };
        // Same label, two different inviter KEYS: two inviters, one ban each.
        seed("A1", "SHARED01", "KEYINV-A");
        seed("A2", "SHARED01", "KEYINV-B");
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            0
        );
        // Two different labels, ONE key: one inviter, two bans.
        seed("B1", "LABEL-ONE", "KEYINV-C");
        seed("B2", "LABEL-TWO", "KEYINV-C");
        rig.sweep().await;
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::InviterBansThreshold),
            1
        );
    }

    /// Fails closed: a label reused by a new key is blocked by the OLD key's
    /// messages still in the retained history (they have no row for the new key)
    /// until those scroll out. Documented in the threat model.
    #[tokio::test]
    async fn a_reused_label_is_blocked_by_the_old_keys_history_until_it_scrolls_out() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        // A message by the label's previous key is still in the history.
        rig.state
            .record_message(
                message_from("old-msg", "NEWC0001", "from before", 50),
                100,
                4096,
            )
            .unwrap();
        let mut old = judgment("old-msg", 50, true);
        old.member_id = "NEWC0001".into();
        old.author_key = Some("KEYOLD".into());
        old.content_hash = message_from("old-msg", "NEWC0001", "from before", 50).content_hash();
        rig.state.record_judgment(&old).unwrap();
        rig.sweep().await;
        assert!(
            rig.calls("member sponsor").is_empty(),
            "blocked by the old key's history"
        );
        // Once it scrolls out of the (here 1-message) history the new key passes.
        rig.state
            .record_message(message_from("later", "OTHER", "x", 1), 1, 4096)
            .unwrap();
        rig.sweep().await;
        assert_eq!(rig.calls("member sponsor").len(), 1);
    }

    /// An edit puts a clean row back to pending NOW: pruning old judgments must
    /// not delete it just because the original judgment is nearly 30 days old.
    #[tokio::test]
    async fn an_edited_old_row_is_not_pruned_and_keeps_blocking() {
        let rig = Rig::new();
        rig.set_members(&["NEWC0001"]);
        rig.earn("NEWC0001");
        let original = message_from("edited", "NEWC0001", "fine", 40);
        let mut j = judgment("edited", 40, true);
        j.member_id = "NEWC0001".into();
        j.author_key = Some("KEYNEWC0001".into());
        j.content_hash = original.content_hash();
        j.judged_at = Utc::now() - Duration::hours(29 * 24 + 22); // 29.9 days
        rig.state.record_judgment(&j).unwrap();
        // The message is edited into something unjudged.
        let mut edited = message_from("edited", "NEWC0001", "something else", 40);
        edited.author_verifying_key = Some("KEYNEWC0001".into());
        rig.state.note_message_seen(&edited).unwrap();
        // Pruning with a cutoff just past the original judgment's age.
        rig.state
            .prune_judgments_before(Utc::now() - Duration::days(29))
            .unwrap();
        let rows = rig.state.judgments_of(OWNER, "NEWC0001").unwrap();
        assert!(
            rows.iter().any(|r| r.message_id == "edited" && r.pending),
            "{rows:?}"
        );
        rig.sweep().await;
        assert!(rig.calls("member sponsor").is_empty(), "still blocked");
    }
}
