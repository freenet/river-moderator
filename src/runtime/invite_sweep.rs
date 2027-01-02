//! Removes members whose invite came from an address gkapi has blocked since. What
//! the invite says is judged in `crate::invite_block`; this finds out who is exempt
//! and makes the bans, through the same claim, limits and riverctl checks as every
//! other ban.

use super::*;
use crate::{
    alarm::AlarmKind,
    invite_block::{Finding, Ground, InviteLists},
    membership::MemberTenure,
};

/// Each sweep without news costs three `stat`s and a few local lookups, and a
/// member who joins on a hoarded invite is there to post at once.
const TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a member is left alone after an attempt, whatever came of it. Also
/// covers the seconds until the roster shows that a banned member is gone.
const RETRY_AFTER: Duration = Duration::minutes(10);

/// The same outside enforce mode, where the member stays and each time would add
/// one more identical record to the audit.
const REPORT_AGAIN_AFTER: Duration = Duration::days(1);

/// Some editors move a file aside while they save it.
const UNREADABLE_ALARM_AFTER: Duration = Duration::minutes(1);

/// The start of these bans' decision ids, by which the hourly limit counts them.
const DECISION_PREFIX: &str = "invite-block-";

pub(super) async fn invite_sweep_loop(
    config: Arc<Config>,
    gkapi: crate::config::GkapiConfig,
    state: Arc<ModerationState>,
    members: Arc<MemberRegistry>,
    roster: Arc<tokio::sync::RwLock<RoomRoster>>,
    audit: Arc<AuditLog>,
) {
    tracing::info!(
        max_bans_per_hour = gkapi.max_bans_per_hour,
        "removing members whose invites came from blocked addresses"
    );
    let sweeper = Arc::new(tokio::sync::Mutex::new(InviteSweeper::new(&gkapi)));
    loop {
        let (config, state, members, roster, audit, sweeper) = (
            config.clone(),
            state.clone(),
            members.clone(),
            roster.clone(),
            audit.clone(),
            sweeper.clone(),
        );
        isolated_pass("blocked invite", async move {
            let mut sweeper = sweeper.lock().await;
            let swept = sweeper
                .sweep(&config, &state, &members, &roster, &audit)
                .await;
            if let Err(error) = &swept {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not look for members invited from blocked addresses"
                );
            }
            swept.is_ok()
        })
        .await;
        tokio::time::sleep(TICK).await;
    }
}

pub(super) struct InviteSweeper {
    lists: InviteLists,
    max_bans_per_hour: usize,
    /// Whether the room was read in full since the service started.
    caught_up: bool,
    /// Members by full key who were dealt with, and until when.
    settled: std::collections::HashMap<String, DateTime<Utc>>,
    pub(super) unreadable_since: Option<DateTime<Utc>>,
}

/// A listed member who is to be removed.
struct Target {
    member_id: String,
    key: String,
    nickname: String,
    tenure: Option<MemberTenure>,
    finding: Finding,
}

impl InviteSweeper {
    pub(super) fn new(gkapi: &crate::config::GkapiConfig) -> Self {
        Self {
            lists: InviteLists::new(gkapi),
            max_bans_per_hour: gkapi.max_bans_per_hour,
            caught_up: false,
            settled: Default::default(),
            unreadable_since: None,
        }
    }

    pub(super) async fn sweep(
        &mut self,
        config: &Config,
        state: &ModerationState,
        members: &MemberRegistry,
        roster: &tokio::sync::RwLock<RoomRoster>,
        audit: &AuditLog,
    ) -> Result<()> {
        let room_owner = &config.room.owner_verifying_key;
        if !self.caught_up {
            // Before the blocks are noted below: whoever joined while the bot was
            // down must not look as if they came after a block made meanwhile. The
            // shared roster can be incomplete until its first resync.
            let first = crate::river_action::fresh_roster(&config.river, room_owner)
                .await
                .context("cannot read the room's members")?;
            state.note_listed_members(room_owner, listed_keys(&first), Utc::now())?;
            self.caught_up = true;
        }
        // Also while the files cannot be read, so that joins get their right time.
        let listed: Vec<(String, String)> = {
            let roster = roster.read().await;
            state.note_listed_members(room_owner, listed_keys(&roster), Utc::now())?;
            roster
                .verifying_keys
                .iter()
                .map(|(member_id, key)| (member_id.clone(), key.clone()))
                .collect()
        };
        if !self.read_lists() {
            return Ok(());
        }
        let now = Utc::now();
        self.settled.retain(|_, until| *until > now);
        let blocked_at = state.note_invite_blocks(room_owner, &self.lists.in_force(now), now)?;
        if blocked_at.is_empty() {
            return Ok(());
        }

        let mut targets = Vec::new();
        {
            let roster = roster.read().await;
            for (member_id, key) in &listed {
                targets.extend(self.target(
                    config,
                    state,
                    members,
                    &roster,
                    &blocked_at,
                    member_id,
                    key,
                )?);
            }
        }
        targets.sort_by_key(|target| target.finding.ground);
        for target in targets {
            // Bans take seconds each. Meanwhile the operator may have corrected the
            // list, and the member may have left, spoken or been made a deputy.
            if !self.read_lists() {
                return Ok(());
            }
            let target = {
                let roster = roster.read().await;
                self.target(
                    config,
                    state,
                    members,
                    &roster,
                    &blocked_at,
                    &target.member_id,
                    &target.key,
                )?
            };
            let Some(target) = target else {
                continue;
            };
            if config.service.mode == Mode::Enforce && self.cap_reached(state, room_owner)? {
                return Ok(());
            }
            // Before the attempt, so that an error in it cannot repeat every tick.
            let pause = match config.service.mode {
                Mode::Enforce => RETRY_AFTER,
                _ => REPORT_AGAIN_AFTER,
            };
            self.settled.insert(target.key.clone(), Utc::now() + pause);
            if let Some(retry_at) = ban(config, state, audit, &target).await? {
                self.settled.insert(target.key, retry_at);
            }
        }
        Ok(())
    }

    /// Whether the lists could be read. If not, nobody is banned.
    fn read_lists(&mut self) -> bool {
        let Err(error) = self.lists.refresh() else {
            self.unreadable_since = None;
            return true;
        };
        let now = Utc::now();
        let since = *self.unreadable_since.get_or_insert(now);
        if now - since >= UNREADABLE_ALARM_AFTER {
            crate::alarm::raise_keyed(
                AlarmKind::InviteListsUnreadable,
                "gkapi",
                std::time::Duration::from_secs(86_400),
                true,
                &format!("members invited from blocked addresses are not being removed: {error:#}"),
            );
        }
        false
    }

    /// The listed member, if they are to be removed.
    #[allow(clippy::too_many_arguments)]
    fn target(
        &self,
        config: &Config,
        state: &ModerationState,
        members: &MemberRegistry,
        roster: &RoomRoster,
        blocked_at: &std::collections::HashMap<String, DateTime<Utc>>,
        member_id: &str,
        key: &str,
    ) -> Result<Option<Target>> {
        let room_owner = &config.room.owner_verifying_key;
        let exempt = self.settled.contains_key(key)
            // Gone, or a label that does not say which member was invited.
            || !roster.sole_key_for_label(member_id, Some(key))
            || config.room.protected_block(member_id, Some(key))
            || config.room.service_block(member_id, Some(key))
            || roster.deputy_block(member_id, Some(key))
            || config.policy.banned_key_overrides.iter().any(|k| k == key);
        if exempt {
            return Ok(None);
        }
        let now = Utc::now();
        let tenure = members.get(room_owner, member_id, Some(key))?;
        // A record kept by label from before keys were tracked protects as well.
        let by_label = match &tenure {
            Some(_) => None,
            None => members.label_record(room_owner, member_id)?,
        };
        if tenure
            .iter()
            .chain(&by_label)
            .any(|record| is_full_member(record.trust_tier(now, false, &config.policy)))
        {
            return Ok(None);
        }
        // The room drops quiet members and lists them again when they post, so
        // someone who was heard from before did not join just now.
        let joined_at = state.joined_at(room_owner, key)?.map(|listed| {
            tenure
                .as_ref()
                .map_or(listed, |tenure| listed.min(tenure.first_observed_at))
        });
        let finding = self.lists.judge(member_id, joined_at, blocked_at, now, || {
            let spoke = state.has_spoken(room_owner, member_id);
            spoke.map(|spoke| !spoke).unwrap_or_else(|error| {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "could not read what a member has posted; not removing them"
                );
                false
            })
        });
        Ok(finding.map(|finding| Target {
            member_id: member_id.to_owned(),
            key: key.to_owned(),
            nickname: roster.nickname_of_key.get(key).cloned().unwrap_or_default(),
            tenure,
            finding,
        }))
    }

    /// Counted from the durable ban records, so a restart does not reset it.
    fn cap_reached(&self, state: &ModerationState, room_owner: &str) -> Result<bool> {
        let since = Utc::now() - Duration::hours(1);
        let recent = state
            .banned_keys_of_room(room_owner)?
            .iter()
            .filter(|ban| ban.banned_at > since && ban.decision_id.starts_with(DECISION_PREFIX))
            .count();
        if recent < self.max_bans_per_hour {
            return Ok(false);
        }
        crate::alarm::raise_keyed(
            AlarmKind::InviteBanCapReached,
            "gkapi",
            std::time::Duration::from_secs(3600),
            true,
            &format!(
                "{recent} members invited from blocked addresses were banned within an hour, which is the limit. The others have to wait, and may by then fall outside the 2 or 48 hours within which they can be removed. If the blocklist is wrong, correct it now"
            ),
        );
        Ok(true)
    }
}

fn listed_keys(roster: &RoomRoster) -> impl Iterator<Item = &String> {
    roster.verifying_keys.values()
}

/// Remember that the author said something: anything but the notice that River writes
/// when they join. The room and its stored history keep only the newest messages,
/// and none that was deleted.
pub(super) fn note_speaker(config: &Config, state: &ModerationState, message: &VerifiedMessage) {
    if config.gkapi.is_none() || is_routine_join_notice(message) {
        return;
    }
    if let Err(error) = state.note_speaker(&message.room_owner, &message.author_id) {
        tracing::error!(
            member_id = %message.author_id,
            error = %format!("{error:#}"),
            "could not note that a member has spoken"
        );
    }
}

/// Whether the room itself holds anything by the member but their join notice: the
/// bot may have been down when they posted.
async fn has_spoken_live(config: &Config, room_owner: &str, target: &Target) -> Result<bool> {
    let messages = crate::river_action::list_room_messages_live(&config.river, room_owner).await?;
    Ok(messages
        .iter()
        .filter(|message| {
            message.author == target.member_id
                || message.author_verifying_key.as_ref() == Some(&target.key)
        })
        .any(|message| message.content != JOIN_NOTICE))
}

/// Ban the member, and record in the ban audit what came of it. Returns when to try
/// again, if that is known.
async fn ban(
    config: &Config,
    state: &ModerationState,
    audit: &AuditLog,
    target: &Target,
) -> Result<Option<DateTime<Utc>>> {
    let room_owner = &config.room.owner_verifying_key;
    let member_id = target.member_id.as_str();
    let reason = target.finding.reason();
    let decision = ban_decision(config, target);
    let record = |outcome: AuditOutcome, result: Option<String>| {
        let mut record = ban_record(&decision, outcome, result);
        record.membership.target_verifying_key = Some(target.key.clone());
        audit.append_ban(
            &record,
            config.audit.max_context_messages,
            config.audit.max_message_bytes,
        )?;
        Ok(None)
    };
    if ban_cooldown_active(state, room_owner, &target.key) {
        return Ok(None);
    }
    let unread = |error: anyhow::Error| {
        tracing::error!(
            member_id,
            error = %format!("{error:#}"),
            "the room could not be read; not banning a member invited from a blocked address yet"
        );
        record(AuditOutcome::Failed, Some(format!("{error:#}")))
    };
    if target.finding.ground == Ground::SilentFromRange {
        match has_spoken_live(config, room_owner, target).await {
            Ok(false) => {}
            Ok(true) => {
                state.note_speaker(room_owner, member_id)?;
                return Ok(None);
            }
            Err(error) => return unread(error),
        }
    }
    if config.service.mode != Mode::Enforce {
        tracing::warn!(member_id, reason, "would ban this member (not enforcing)");
        return record(AuditOutcome::ShadowOnly, None);
    }
    // Before the claim, as in `attempt_severe_ban`.
    if let Err(error) = crate::river_action::ban_preflight(&config.river, room_owner).await {
        return unread(error);
    }
    let pending = PendingBan {
        room_owner: room_owner.clone(),
        member_id: member_id.to_owned(),
        verifying_key: Some(target.key.clone()),
        decision_id: decision.decision_id.clone(),
        created_at: Utc::now(),
    };
    let (claim, ban_target, pending) = claim_ban_with_retry(config, state, &pending).await?;
    match claim {
        BanClaim::Claimed => {}
        // Another path is banning them.
        BanClaim::AlreadyPending => return Ok(None),
        BanClaim::Spaced { retry_at } => return Ok(Some(retry_at)),
        BanClaim::RateLimited => {
            crate::alarm::raise(
                AlarmKind::BanBudgetExhausted,
                &format!("a ban of member {member_id}, invited from a blocked address, was refused by a ban limit; it is tried again"),
            );
            return record(AuditOutcome::RateLimited, None);
        }
    }
    if let Err(error) = record(AuditOutcome::Pending, None) {
        // Nothing was sent, and nobody is removed without a record.
        state.release_ban(&pending)?;
        return Err(error);
    }
    match send_ban(config, state, &pending, &ban_target).await {
        Ok(evidence) => {
            tracing::error!(
                member_id,
                reason,
                "banned a member invited from a blocked address"
            );
            let recorded = record(AuditOutcome::Executed, Some(evidence));
            retract_replies_to_removed(config, state, room_owner, |member| member == member_id)
                .await;
            recorded
        }
        Err(error) => {
            release_if_not_applied(state, &pending, &error);
            tracing::error!(
                member_id,
                reason,
                error = %format!("{error:#}"),
                "a ban of a member invited from a blocked address failed"
            );
            record(AuditOutcome::Failed, Some(format!("{error:#}")))
        }
    }
}

/// The decision as the ban audit stores it. There is no message to name as the
/// trigger, so an empty one stands in.
fn ban_decision(config: &Config, target: &Target) -> DecisionAuditRecord {
    let now = Utc::now();
    let room_owner = &config.room.owner_verifying_key;
    let decision_id = format!(
        "{DECISION_PREFIX}{}-{}",
        short_hash(&target.key),
        now.timestamp()
    );
    let trigger = VerifiedMessage {
        message_id: decision_id.clone(),
        room_owner: room_owner.clone(),
        author_id: target.member_id.clone(),
        nickname: target.nickname.clone(),
        content: String::new(),
        author_claimed_at: now,
        first_observed_at: now,
        edited: false,
        reply_to_message_id: None,
        reply_to_author_id: None,
        mentions: None,
        author_verifying_key: Some(target.key.clone()),
    };
    let tenure = target.tenure.clone().unwrap_or_else(|| MemberTenure {
        room_owner: room_owner.clone(),
        member_id: target.member_id.clone(),
        first_observed_at: now,
        last_observed_at: now,
        observation_count: 0,
        active_days: 0,
        bootstrapped_as_existing: false,
    });
    let decision = crate::verdict::Decision {
        action: Action::Ban,
        category: Category::Abuse,
        reason: target.finding.reason(),
        about_nickname: false,
    };
    rule_decision(
        config,
        &trigger,
        &[],
        &tenure,
        decision_id,
        "invite-blocklist",
        decision,
    )
}
