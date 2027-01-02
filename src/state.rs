use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::{event::VerifiedMessage, verdict::Category};

const EVENTS: TableDefinition<&str, &[u8]> = TableDefinition::new("moderation_events_v1");
const HISTORY: TableDefinition<&str, &[u8]> = TableDefinition::new("room_history_v1");
/// Mention spans of a stored message, by event key. Kept apart from `EVENTS` and
/// `HISTORY` so those records keep the format older binaries read; an older
/// binary never opens this table.
const MENTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("message_mentions_v1");
const WARNINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("moderation_warnings_v1");
const OBSERVATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("policy_observations_v1");
const PENDING_BANS: TableDefinition<&str, &[u8]> = TableDefinition::new("pending_bans_v1");
/// Every member the bot has banned, keyed by room and full verifying key.
const BANNED_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("banned_keys_v1");
/// Keys the bot has formally warned, each with an expiry.
const WARNED_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("warned_keys_v1");
const BAN_ACTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("ban_actions_v1");
const PENDING_LOW_SEVERITY: TableDefinition<&str, &[u8]> =
    TableDefinition::new("pending_low_severity_v1");
const ACTION_LIMITS: TableDefinition<&str, &[u8]> = TableDefinition::new("action_limits_v1");
const REPORT_OUTCOMES: TableDefinition<&str, &[u8]> = TableDefinition::new("report_outcomes_v1");
const PENDING_TIMESTAMP: TableDefinition<&str, &[u8]> =
    TableDefinition::new("pending_timestamp_v1");
const PENDING_IMPERSONATION: TableDefinition<&str, &[u8]> =
    TableDefinition::new("pending_impersonation_v1");
const NICKNAME_HOLDERS: TableDefinition<&str, &[u8]> = TableDefinition::new("nickname_holders_v1");
/// Label-keyed holdings already adopted by a full key: `{room}:{label}` -> key.
const NICKNAME_ADOPTED: TableDefinition<&str, &str> =
    TableDefinition::new("nickname_holders_adopted_v1");
const NICKNAME_META: TableDefinition<&str, u8> = TableDefinition::new("nickname_holders_meta_v1");
/// Standing unsuitable-name notices, one per member. A table of its own so an
/// older binary rolled back onto this database never opens it.
const NAME_NOTICES: TableDefinition<&str, &[u8]> = TableDefinition::new("name_notices_v1");
/// The last invitation each member was sent to the off-topic room, keyed by
/// `<moderated room>:<off-topic room>:<member>`, as a JSON `OffTopicInvite`.
const OFF_TOPIC_INVITES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("off_topic_invites_v1");
/// Until when invitations to an off-topic room are paused after a definite
/// failure, keyed by `<moderated room>:<off-topic room>`, as RFC 3339.
const OFF_TOPIC_INVITE_PAUSES: TableDefinition<&str, &str> =
    TableDefinition::new("off_topic_invite_pauses_v1");
/// Members the bot sponsored, keyed by full key (else short id). Durable: it
/// widens what a ban of the member may do and which budget it uses.
const SPONSORED_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("sponsored_keys_v1");
/// One row per sponsorship attempt, for the hourly cap and the per-key retry gap.
const SPONSOR_ACTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sponsor_actions_v1");
/// What the bot's model judged of each member's messages, for sponsorship.
const JUDGMENTS: TableDefinition<&str, &[u8]> = TableDefinition::new("member_judgments_v1");
/// When an alarm condition or ban cooldown was last recorded, as an epoch second
/// (0 = cleared). The table name is from its first use: old rows keyed by an
/// inviter hold a count that nothing reads any more.
const ALARM_MARKS: TableDefinition<&str, u64> = TableDefinition::new("inviter_alerts_v1");
/// The bans the operator has been told of in an inviter alarm, per inviter:
/// a JSON map of each banned invitee's member id to the time of the ban.
const TOLD_INVITEE_BANS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("told_invitee_bans_v1");
/// Standing alarm conditions currently present, `{room}:{scope}:{detail}` to the
/// epoch second each was first seen. A condition that is re-checked on every
/// roster pass is alarmed when it first appears, not on every pass, and this
/// survives a restart.
const STANDING_ALARMS: TableDefinition<&str, u64> = TableDefinition::new("standing_alarms_v1");
/// The full key that signed a message, kept whenever River reports it (the
/// mention-spans table only holds it for messages with spans).
const AUTHOR_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("message_author_keys_v1");
/// When the bot first listed each member, `{room}:member:{key}`, and first saw each
/// invite block now in force, `{room}:entry:{entry}`, in Unix milliseconds. Zero
/// for members who were there when this began, which `{room}:began` marks. Also who
/// has said something, `{room}:spoke:{member id}`.
const INVITE_SIGHTINGS: TableDefinition<&str, i64> = TableDefinition::new("invite_sightings_v1");
const IMPERSONATION_WARNINGS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("impersonation_warnings_v1");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventDisposition {
    New,
    Edited,
    Duplicate,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredEvent {
    message: VerifiedMessage,
    content_hash: String,
    deleted_at: Option<DateTime<Utc>>,
}

/// A warning recorded against a member.
///
/// There is deliberately no `warning_group` field. It used to be stored
/// alongside `category`, which made it a second copy of a fact `category`
/// already determines -- and the copy went stale the moment the categories were
/// collapsed, because a `String` in storage is not reached by the enum's serde
/// aliases. A record written under the old taxonomy still said "civility", and
/// `classifier.rs` handed that string straight to the model as the category the
/// member was warned for, in a vocabulary the prompt no longer defines.
///
/// Derive it with `warning_group(record.category)` instead. Old records still
/// load: `serde_json` ignores the now-unknown field, and `category` -- which
/// the aliases DO cover -- carries the meaning.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WarningRecord {
    pub room_owner: String,
    pub member_id: String,
    pub category: Category,
    pub warned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub triggering_message_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ObservationHistory {
    times: Vec<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PendingBan {
    pub room_owner: String,
    pub member_id: String,
    /// The target's full verifying key when the roster gave one. The marker is
    /// keyed by this, because a short id is 40 bits and an outsider can grind a
    /// key whose short id equals another member's. Absent in markers written
    /// before this field existed, and when the roster could not supply it; the
    /// marker is then keyed by the short id, as it always was.
    #[serde(default)]
    pub verifying_key: Option<String>,
    pub decision_id: String,
    pub created_at: DateTime<Utc>,
}

impl PendingBan {
    /// What the one-shot marker is keyed by: the full key, else the short id.
    /// A short id never equals a base58 key, so the two forms cannot collide.
    pub fn marker_id(&self) -> &str {
        self.verifying_key.as_deref().unwrap_or(&self.member_id)
    }
}

/// Banned invitees by member id, with the time of each ban.
pub type ToldBans = std::collections::BTreeMap<String, DateTime<Utc>>;

/// A member the bot banned. This is the durable abuse record: automatic
/// sponsorship refuses any key in it (bans never expire), the re-ban sweep
/// reads it, and the inviter alert groups it by `invited_by`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BannedKeyRecord {
    pub room_owner: String,
    pub member_id: String,
    pub verifying_key: Option<String>,
    pub decision_id: String,
    pub banned_at: DateTime<Utc>,
    pub provisional: bool,
    /// Who invited the banned member, when known (the room's roster or the
    /// bot's own sponsorship record). Absent in records written before this.
    #[serde(default)]
    pub invited_by: Option<String>,
    /// The inviter's full key, when known. The alert excludes the owner by this
    /// key, not by a roster label.
    #[serde(default)]
    pub invited_by_key: Option<String>,
    /// The member was removed as part of ANOTHER member's cascade ban, not by a
    /// decision about them. Never sponsored again, never auto-banned on return,
    /// and not counted by the inviter alert.
    #[serde(default)]
    pub cascade: bool,
    /// The inviter's full key at the latest ban of this key as a FULL member. Kept
    /// when the key is banned again as a provisional one, which has no inviter.
    /// Read through `banned_membership`.
    #[serde(default)]
    pub full_member_inviter_key: Option<String>,
}

impl BannedKeyRecord {
    /// The full membership this key was banned on, named by its inviter's full
    /// key. Records written before `full_member_inviter_key` say the same by being
    /// of a full member.
    pub fn banned_membership(&self) -> Option<&str> {
        let of_this_ban = || {
            (!self.provisional && !self.cascade)
                .then_some(self.invited_by_key.as_deref())
                .flatten()
        };
        self.full_member_inviter_key.as_deref().or_else(of_this_ban)
    }
}

/// A member the bot sponsored.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SponsoredRecord {
    pub room_owner: String,
    pub member_id: String,
    pub verifying_key: Option<String>,
    /// The sponsor member that signed it (the inviter of this member).
    pub sponsor_member_id: String,
    /// The sponsor identity's full key. The chain walk requires the sponsored
    /// member's inviter KEY to equal it, so a record alone does not make a
    /// member bot-owned.
    #[serde(default)]
    pub sponsor_verifying_key: Option<String>,
    pub sponsored_at: DateTime<Utc>,
    pub decision_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct SponsorActionRecord {
    at: DateTime<Utc>,
    marker: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SponsorClaim {
    Claimed,
    /// The hourly cap is spent.
    RateLimited,
    /// This key was attempted in the last hour (or is already sponsored).
    RecentAttempt,
}

/// The bot's model judged a message of this member. `clean` is true only for a
/// positive judgment with no action decided.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct JudgmentRecord {
    pub room_owner: String,
    pub member_id: String,
    pub message_id: String,
    pub message_at: DateTime<Utc>,
    pub judged_at: DateTime<Utc>,
    pub decision_id: String,
    pub clean: bool,
    /// Hash of the content that was judged, so an edit after the judgment
    /// (different content, no judgment) is seen as unjudged.
    #[serde(default)]
    pub content_hash: String,
    /// The current content has no judgment yet: the message was seen but not
    /// judged (still queued, too large to store, a model or budget failure, no
    /// second opinion), or was edited since it was judged. Blocks sponsorship.
    /// `clean` keeps what earlier judgments found, so a flag is never lost.
    #[serde(default)]
    pub pending: bool,
    /// The full key that signed the message, when River reported it. Evidence is
    /// counted for a KEY only from rows carrying that key: a key that later takes
    /// a departed newcomer's label inherits nothing.
    #[serde(default)]
    pub author_key: Option<String>,
}

/// A key the bot formally warned. Expires: a warning is not a permanent mark.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WarnedKeyRecord {
    pub room_owner: String,
    pub member_id: String,
    pub verifying_key: Option<String>,
    pub warned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanClaim {
    Claimed,
    AlreadyPending,
    /// The hourly, daily or per-key cap is reached.
    RateLimited,
    /// Only the spacing between full-member bans stands in the way: the same
    /// claim can succeed from `retry_at` on. Nothing was recorded.
    Spaced {
        retry_at: DateTime<Utc>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LowSeverityAction {
    Nudge,
    FormalWarning,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LowSeverityOutcome {
    Claimed,
    Sent,
    Failed,
    SuppressedStale,
    SuppressedChangedOrDeleted,
    SuppressedPolicyChanged,
    /// The member changed their display name during the grace period, so the
    /// name that was judged is no longer the name they hold.
    SuppressedNicknameChanged,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PendingLowSeverity {
    /// A queued warning must never survive a policy/prompt deployment. Empty
    /// deserializes old records safely and is deliberately treated as stale.
    #[serde(default)]
    pub policy_version: String,
    pub decision_id: String,
    pub room_owner: String,
    pub target_message_id: String,
    pub target_member_id: String,
    pub classified_content_hash: String,
    /// The display name that was judged, in `impersonation::comparable` form.
    ///
    /// Stored because the preflight's question for a name-driven finding is "does
    /// the member still hold the name we are about to correct them for", and
    /// nothing else recorded here can answer it: `classified_content_hash` is
    /// about the MESSAGE, which is not what the finding was about.
    ///
    /// Empty deserializes records written before this field existed, following
    /// the precedent `policy_version` sets above. Empty is treated as "unknown",
    /// which preserves today's behaviour for those records rather than
    /// suppressing them on no evidence.
    #[serde(default)]
    pub classified_nickname: String,
    /// The author's nickname as shown in the room, for the off-topic heads-up
    /// that names who was invited (`warnings::off_topic_heads_up`). Unlike
    /// `classified_nickname` it is not normalised. Empty for records written
    /// before it existed; the heads-up then says "someone".
    #[serde(default)]
    pub display_nickname: String,
    /// Whether BOTH model passes said the finding is about the author's own
    /// nickname. Selects the nickname reply text (`warnings::nudge_text` and
    /// `warnings::warning_text`) so the reply does not read as a verdict on the
    /// message it answers. Defaults to
    /// false, the ordinary text, for records written before it existed.
    #[serde(default)]
    pub about_nickname: bool,
    pub action: LowSeverityAction,
    pub category: Category,
    pub created_at: DateTime<Utc>,
    pub execute_after: DateTime<Utc>,
    pub cancelled_by_member_id: Option<String>,
    pub completed_at: Option<DateTime<Utc>>,
    pub outcome: Option<LowSeverityOutcome>,
    /// The reply the moderator posted, once it has been sent, so it can be
    /// taken down when the message it answers is deleted or its author is
    /// removed. Otherwise it stays in the room replying to nothing, rendered as
    /// "Original message unavailable", which reads as an unexplained accusation.
    ///
    /// A plain optional field rather than a new `LowSeverityOutcome` variant, so
    /// an older binary rolled back onto this database still decodes the record.
    #[serde(default)]
    pub reply_message_id: Option<String>,
    /// When `reply_message_id` was taken for retraction. Set before the delete
    /// is attempted, so two triggers (a delete event and a roster read) cannot
    /// both act on one reply.
    #[serde(default)]
    pub reply_retracted_at: Option<DateTime<Utc>>,
}

/// An invitation to the off-topic room (`runtime::invite_off_topic`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct OffTopicInvite {
    /// When a card was last confirmed sent. `None` when the only attempts had
    /// an unknown outcome, which is never referred back to.
    #[serde(default)]
    pub invited_at: Option<DateTime<Utc>>,
    /// Every heads-up posted in the off-topic room for this member and not yet
    /// taken for deletion, so removing the member takes down all of them, not
    /// only the newest. A heads-up whose post returned no ID is not here.
    #[serde(default)]
    pub heads_up_message_ids: Vec<String>,
}

/// Why a message or reaction is awaiting its author's deletion. Every reason
/// shares one mechanism: only the author may delete their own content, so the
/// moderator can ask, wait, and then remove the account.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SelfDeleteReason {
    /// Dated ahead, so it pins itself to the bottom of the room forever.
    FutureTimestamp,
    /// Embeds an image. River renders GFM markdown, so `![](...)` becomes a
    /// live `<img>`; until that is properly bounded a malicious embed can put
    /// arbitrary picture content in front of everyone in the room.
    EmbeddedImage,
    /// A reaction payload that is not a single emoji. `ReactionPayload.emoji` is
    /// unvalidated free text with no cap on size or count, so it is an
    /// unbounded field that replicates to every peer.
    BadReaction,
    /// A `freenet:<key>/?invitation=<code>` link posted publicly. The code is a
    /// real, usable member keypair, generated one-time for exactly one person;
    /// posting it in the room hands that identity to everyone reading. Each
    /// claimant CAN use it -- it does not stop working -- but they all share
    /// the one identity, appear as the same member, and a ban on that identity
    /// removes everyone who claimed it.
    LeakedInvitation,
    /// A link to a site in `PolicyConfig::flagged_sites`: one without adequate
    /// protection against abusive material. Usually posted innocently, so it
    /// gets a gentle notice and a final one before removal.
    ///
    /// Rollback hazard: a binary older than this variant cannot decode a
    /// pending record carrying it. Both `due_timestamp_enforcements` and
    /// `schedule_timestamp_enforcement` iterate the whole table, so while one
    /// such record exists the older binary neither enforces nor schedules ANY
    /// self-delete offence, and it cannot resolve the record either. The older
    /// binary also refuses a config carrying `flagged_sites` or the
    /// `flagged_site_*` keys. To roll back: empty `flagged_sites` on the new
    /// binary, wait until no flagged record is pending (each resolves at its
    /// next deadline), then revert the config and the binary together.
    FlaggedSiteLink,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingTimestampEnforcement {
    /// Defaults to the future-timestamp case so records written before image
    /// enforcement existed still deserialize.
    #[serde(default = "default_self_delete_reason")]
    pub reason: SelfDeleteReason,
    pub room_owner: String,
    pub member_id: String,
    pub target_message_id: String,
    /// The text the notice was for. A record of it only: deadlines read the
    /// room.
    pub target_content_hash: String,
    /// The moderator's own warning, so it can be retracted once the offending
    /// message is gone. `None` until a notice is known to have reached the
    /// room; nobody is removed while it is (`runtime::removal_permitted`).
    pub warning_message_id: Option<String>,
    pub claimed_skew_seconds: i64,
    /// The offending reaction payload, for `BadReaction` only. Needed at the
    /// deadline: unlike a message, a reaction is identified by (message, emoji,
    /// member) rather than by an ID of its own.
    #[serde(default)]
    pub reaction_emoji: Option<String>,
    pub warned_at: DateTime<Utc>,
    /// Absolute time the NEXT action on this offence is due: the sterner
    /// second warning while `!escalated`, or the ban once `escalated` (or
    /// always the ban, for a reason with no escalation stage).
    pub enforce_after: DateTime<Utc>,
    /// Set once the sterner second warning has been sent. Records written
    /// before escalation existed default to `false`, which combined with
    /// `ban_after: None` reproduces the old single-deadline behavior exactly.
    #[serde(default)]
    pub escalated: bool,
    /// The eventual ban deadline, for a reason with an escalation stage.
    /// `None` means `enforce_after` IS the ban deadline (the behavior for
    /// every reason except `FutureTimestamp` and `FlaggedSiteLink`).
    #[serde(default)]
    pub ban_after: Option<DateTime<Utc>>,
    /// Set once the final notice of an escalation stage has actually been
    /// sent. The stage is reserved BEFORE the send, so a crash or restart in
    /// between leaves a record that is escalated and carries the first notice's
    /// ID, indistinguishable from one whose final notice went out. A flagged
    /// link is never removed unless this is set (`runtime::removal_permitted`).
    /// Defaults to `false`, so a record written before the field existed reads
    /// as "not sent", which only ever withholds a removal.
    #[serde(default)]
    pub final_notice_sent: bool,
    /// How many times a first notice that did not reach the room has been sent
    /// again (`runtime::resend_first_notice`). Bounds the tries.
    #[serde(default)]
    pub notice_resends: u32,
}

/// A member warned that their nickname is another member's, and the deadline
/// for changing it.
///
/// Keyed by MEMBER, not by message: the offence is the name, which the member
/// carries onto every message, so one warning covers all of them. Kept in its
/// own table rather than as a new `SelfDeleteReason`, because that enum is how
/// `PendingTimestampEnforcement` records are decoded, and an older binary that
/// meets a variant it does not know fails the whole enforcement scan on every
/// tick. Rolling back while a record was pending would silently stop all
/// future-timestamp, image, invitation and reaction enforcement. A table the
/// older binary never opens cannot do that.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PendingImpersonation {
    pub room_owner: String,
    pub member_id: String,
    /// What the record is filed under: the member's signing key, or empty for
    /// a record written before keys were tracked (then the label).
    #[serde(default)]
    pub member_key: String,
    /// An earlier holder of the nickname. Logged; never posted.
    pub impersonated_member_id: String,
    /// The name the member was warned about, in `impersonation::comparable`
    /// form. The deadline acts only on this name: a member who renames to
    /// something else is not removed for the new name without a warning of its
    /// own, even if that name also collides.
    pub warned_name: String,
    /// The message the warning replied to. Logged with the warning.
    pub target_message_id: String,
    /// The moderator's own warning, so it can be retracted once the member
    /// changes their name, or once the ban has swept the message it replied to.
    pub warning_message_id: Option<String>,
    pub warned_at: DateTime<Utc>,
    /// When the next step is due: the ban, a retry, or the end of the quiet
    /// period.
    pub enforce_after: DateTime<Utc>,
    /// The deadline as first set. Retries re-arm `enforce_after`; the give-up
    /// cutoff is measured from this so that it does not move.
    pub first_deadline: DateTime<Utc>,
    /// Set once the warning has actually been posted. A record reserved but
    /// never sent (a crash between the two) must never end in a ban.
    pub warning_sent: bool,
    /// The deadline could not be enforced (the ban failed, or retries ran
    /// out). The warning has been taken down and the record is kept idle until
    /// `enforce_after`, so the member is not re-warned in a loop.
    pub dormant: bool,
}

/// The last same-name impersonation warning given to a member, for the repeat
/// rule (`impersonation::is_repeat`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ImpersonationWarning {
    pub warned_at: DateTime<Utc>,
    /// The warned name, in `impersonation::comparable` form.
    pub name: String,
    /// The earlier holder the warning was about.
    pub impersonated_member_id: String,
    /// The deadline closed because the member renamed away, not because they
    /// or the earlier holder left. Leaving is deliberately not counted: a
    /// member can be missing from one bad read, or pruned by River along with
    /// the very messages that carried their warning.
    pub renamed_away: bool,
}

impl PendingImpersonation {
    /// The identity this record is filed under.
    pub fn subject(&self) -> &str {
        if self.member_key.is_empty() {
            &self.member_id
        } else {
            &self.member_key
        }
    }

    /// A posted warning is standing in the room.
    pub fn warning_active(&self) -> bool {
        self.warning_sent && !self.dormant
    }
}

/// A notice asking a member to change a nickname both model passes found
/// unsuitable, waiting for what the member does next.
///
/// There is no deadline timer; the member's own messages decide it (see
/// `runtime::notice_follow_up`). A message under an acceptable name closes it.
/// A message under a still-unsuitable name, written after the notice was
/// posted, marks it `seen`; one written after `runtime::NAME_NOTICE_WAIT`
/// removes a member already `seen`, and renews the notice once for one who was
/// not. A member who never posts again is never acted on, and the notice
/// expires.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NameNotice {
    pub room_owner: String,
    pub member_id: String,
    /// The judged name, in `impersonation::comparable` form.
    pub warned_name: String,
    /// The message the notice replies to.
    pub target_message_id: String,
    /// The notice itself, once posted, so it can be retracted.
    pub notice_message_id: Option<String>,
    /// When the notice was reserved. Only messages the member wrote after
    /// this plus the wait can end in removal.
    pub noticed_at: DateTime<Utc>,
    /// The model decision that found the name unsuitable, carried onto any
    /// ban claim so the ban can be found in the decision audit.
    pub decision_id: String,
    /// Set once the notice is in the room. A record reserved but never posted
    /// (a crash between the two) never removes anyone.
    pub sent: bool,
    /// Set when the member posts under the name a while after the notice was
    /// posted and before the wait is over, which is the evidence that they had
    /// it in front of them. A member never seen then is told again instead of
    /// being removed.
    #[serde(default)]
    pub seen: bool,
    /// When the notice actually reached the room. The wait, and what counts as
    /// written after the notice, run from here rather than from the
    /// reservation, so a slow send does not shorten either.
    #[serde(default)]
    pub posted_at: Option<DateTime<Utc>>,
    /// How many times the notice was renewed for a member not seen. Capped,
    /// so a member who posts only rarely is not threatened under every
    /// message.
    #[serde(default)]
    pub renewals: u8,
    /// The category of the finding that posted the notice, carried onto the
    /// removal's audit record.
    #[serde(default)]
    pub category: Option<Category>,
}

/// What the moderator has observed about when a member took their current
/// nickname.
///
/// The member took it at some moment in `(not_before, since]`: `since` is the
/// first time the moderator saw them using it, and `not_before` the latest
/// moment it knows they were not (the last sighting under a different name, or
/// a bound on when they can have entered the room). Same-name impersonation is
/// decided only where two of these intervals prove an order; see
/// `impersonation::holds_name_before`.
///
/// Room tenure alone is the wrong measure: an older member who renames to a
/// newer member's name would win on it. A single "first seen" time is not
/// enough either: a rename that lands between roster reads is seen late, so a
/// squatter who posts first would look like the earlier holder.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NicknameHolding {
    /// The nickname in `impersonation::comparable` form.
    pub comparable: String,
    pub not_before: DateTime<Utc>,
    pub since: DateTime<Utc>,
    /// The latest sighting under this name. It becomes the next holding's
    /// `not_before` when the member renames.
    pub last_seen: DateTime<Utc>,
    /// The first full roster read that did not list this member since they
    /// were last seen, and how many consecutive full reads have missed them.
    /// Absence ends the spell only after `ABSENCE_CONFIRM_READS` misses
    /// spanning `ABSENCE_CONFIRM_SECONDS`; any sighting clears both.
    #[serde(default)]
    pub missing_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub missed_reads: u32,
    /// This member's earlier names as `(name, lower bound, last sighting)`, at
    /// most `EARLIER_NAMES_KEPT`. The lower bound is that spell's `not_before`,
    /// the earliest the member can have taken the name then; keeping it rather
    /// than the first sighting is what stops an absence from turning an
    /// unordered pair into a proven one. A member taking back a name the other
    /// member cannot be proven to have held before their earlier spell is never
    /// the impersonator; see `impersonation::holds_name_before`.
    #[serde(default)]
    pub earlier_names: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
}

/// The holding after a member is seen under `new_name`, where `""` means seen
/// with no usable name or found absent from the room.
///
/// They did not have `new_name` at their last sighting under the old name, so
/// that sighting bounds the new spell from below. That is true of an empty old
/// name too: being seen with no usable name is still being seen without the
/// new one. (Resetting to unknown instead let "🙂" then "Ravon" escape
/// detection.)
fn renamed(held: NicknameHolding, new_name: &str, now: DateTime<Utc>) -> NicknameHolding {
    let mut earlier_names = held.earlier_names;
    if !held.comparable.is_empty() {
        match earlier_names
            .iter_mut()
            .find(|(name, _, _)| *name == held.comparable)
        {
            Some((_, lower, last)) => {
                *lower = (*lower).min(held.not_before);
                *last = (*last).max(held.last_seen);
            }
            None => earlier_names.push((held.comparable.clone(), held.not_before, held.last_seen)),
        }
    }
    // Evict the shortest-held spells first, so the names a member actually used
    // for a long time, usually their main one, survive any run of quick renames
    // or detours. Never the name just left or the name being taken back: those
    // are the two a brief rename needs. Among equally short spells the youngest
    // goes first. A spell whose start is unknown counts as long-held.
    while earlier_names.len() > EARLIER_NAMES_KEPT {
        let Some(victim) = earlier_names
            .iter()
            .enumerate()
            .filter(|(_, (name, _, _))| *name != held.comparable && name.as_str() != new_name)
            .min_by_key(|(_, (_, lower, last))| (*last - *lower, std::cmp::Reverse(*lower)))
            .map(|(index, _)| index)
        else {
            break;
        };
        earlier_names.remove(victim);
    }
    NicknameHolding {
        comparable: new_name.to_owned(),
        not_before: held.last_seen,
        since: now,
        last_seen: now,
        earlier_names,
        missing_since: None,
        missed_reads: 0,
    }
}

/// The spell ends, but the member was last SEEN at their real last sighting,
/// not now: the next spell's lower bound must be something that was observed.
/// Stamping the confirmation time made a member who quietly took a new name
/// first look like its later holder.
fn spell_ended_by_absence(held: NicknameHolding, now: DateTime<Utc>) -> NicknameHolding {
    let seen = held.last_seen;
    NicknameHolding {
        last_seen: seen,
        ..renamed(held, "", now)
    }
}

/// How long a member must be missing from full roster reads before their
/// spell ends, as well as `ABSENCE_CONFIRM_READS` consecutive misses.
pub const ABSENCE_CONFIRM_SECONDS: i64 = 1800;

/// How many consecutive full roster reads must miss a member before their
/// spell ends. Elapsed time alone is not enough: a node restart produces one
/// degraded read before it and one syncing read after it, however far apart.
/// The reads counted are every full roster read, including the fresh ones
/// taken to confirm a warning or at a deadline, not only the read on each
/// reader connect. A removal the room reports counts as all of them
/// (`note_member_departed`). Ending a
/// spell early only ever gives up evidence: a missed warning, never a ban.
pub const ABSENCE_CONFIRM_READS: u32 = 3;

/// How many earlier names a holding remembers.
pub const EARLIER_NAMES_KEPT: usize = 8;

/// One member's nickname as seen now, for `observe_nicknames`.
#[derive(Clone, Debug)]
pub struct NicknameObservation {
    pub member_id: String,
    /// The nickname in `impersonation::comparable` form.
    pub comparable: String,
    /// When the moderator has no holding for this member yet: the earliest they
    /// can have taken any name, from their room tenure
    /// (`impersonation::joined_after`), or `MIN_UTC` when that is unknown.
    pub joined_after: DateTime<Utc>,
    /// One-time bootstrap only: the earliest retained message from this member
    /// under this name, which is evidence they were using it by then.
    pub evidence_since: Option<DateTime<Utc>>,
    /// Set only when `member_id` is a full key and the room lists its label
    /// under that one key: a holding recorded under the label before keys were
    /// tracked may then be adopted for the key, once.
    pub legacy_label: Option<String>,
}

/// Whether `ours` may replace or clear the `stored` record at its key: the same
/// offence, from no earlier a try, and not missing a notice recorded since.
fn is_current_copy(
    ours: &PendingTimestampEnforcement,
    stored: &PendingTimestampEnforcement,
) -> bool {
    stored.member_id == ours.member_id
        && stored.warned_at == ours.warned_at
        && stored.notice_resends <= ours.notice_resends
        && (stored.warning_message_id.is_none() || ours.warning_message_id.is_some())
}

fn default_self_delete_reason() -> SelfDeleteReason {
    SelfDeleteReason::FutureTimestamp
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ActionLimitRecord {
    last_action_at: DateTime<Utc>,
    /// The ban counts against the separate provisional budget: its target was a
    /// provisional (open-admission) member, a recently sponsored one, or an
    /// account less than a day old. Absent in records written before that
    /// budget existed, which were all full-member bans.
    #[serde(default)]
    provisional: bool,
    /// What the ban's marker was keyed by (full key, else short id), so the
    /// per-key send cap can count sends. Absent in older records.
    #[serde(default)]
    marker: Option<String>,
}

/// The most bans SENT for one key in a day, re-bans and retries included. Each
/// sent ban spends a budget slot that is never refunded; this stops one key
/// that keeps coming back from spending the whole provisional budget.
pub const MAX_SENDS_PER_KEY_PER_DAY: usize = 3;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ReportOutcome {
    room_owner: String,
    reporter_id: String,
    observed_at: DateTime<Utc>,
    /// The classifier found something wrong with the reported message, in any
    /// category. The name is older than that rule and is kept for stored rows.
    target_is_spam: bool,
}

/// How long after a reader reconnect its backlog can still be arriving.
///
/// A reconnect starts riverctl with `--initial-messages 1000`, which replays the
/// room's recent messages as the first events on the stream. On the idle
/// refresh that replay was observed about 50 ms after the reconnect (the
/// duplicate-only replay was logged ~50 ms after reconnecting). 60 s is that
/// time plus a wide allowance for a slow node or WebSocket handshake. It is not tuned finer
/// because widening it costs little (the claimed-time test below still has to
/// pass) and narrowing it risks leaving the tail of a slow replay unflagged.
/// Messages first received later than this are live.
pub const BACKLOG_DELIVERY_SECONDS: i64 = 60;

/// How far before the reconnect a message's CLAIMED send time must be for it
/// to count as backlog.
///
/// A live message is claimed by the member's client at about the time it is
/// received, so its claimed time is at or after the reconnect, give or take
/// the client's clock error. Backlog is by definition older: the reader was
/// silent for at least the 30-minute idle timeout before it reconnected, or
/// died, and replay covers what the room still holds. 30 s is an allowance for
/// client clock error larger than ordinary NTP drift, so a live message from a
/// slightly slow clock is not discounted, while still far below the age of
/// real backlog. The cost of a larger value is that backlog typed in the last
/// seconds before the reconnect keeps unflagged counts, which is harmless
/// because few messages are typed in those seconds.
pub const BACKLOG_CLAIM_SKEW_SECONDS: i64 = 30;

/// Whether this message's rate counts may be inflated by a reader reconnect.
///
/// `author_messages_10_seconds` counts by `first_observed_at`, which is
/// stamped when THIS PROCESS first observes a message, not when it was sent.
/// If the reader silently stalls -- two ~40-minute stalls, zero
/// errors logged either time -- and then reconnects, the messages typed over
/// the whole stall are delivered together and all land in the same observed
/// second, spuriously spiking the flood signal fed to the classifier. Two
/// members were flagged this way at the SAME recovery, and a third received a
/// public warning that had to be retracted by hand.
///
/// True only for a NEW message that the reader received within
/// `BACKLOG_DELIVERY_SECONDS` of a reconnect and whose claimed send time is
/// more than `BACKLOG_CLAIM_SKEW_SECONDS` before that reconnect. Everything
/// else keeps reliable counts: a quiet gap, a replay of messages already known
/// (`Duplicate`), an edit, a live message after the reconnect, and any message
/// on the first connection. The reconnect is the signal no member controls: it
/// is one that follows a reader failure (riverctl exiting, a node or transport
/// error). A quiet room and the idle refresh are not stalls, and an oversized
/// or unparsable event, which a member can cause, is skipped by the reader and
/// is not a failure.
///
/// The claimed time is author-controlled, so the discount can be claimed by
/// backdating -- but only for messages delivered in the delivery window after a
/// reconnect the member did not cause, and it only tells the model the rate
/// counts are doubtful; it never suppresses a finding.
pub fn counts_may_be_inflated_by_reconnect(
    disposition: EventDisposition,
    claimed_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
    reconnected_at: Option<DateTime<Utc>>,
) -> bool {
    if disposition != EventDisposition::New {
        return false;
    }
    let Some(reconnected_at) = reconnected_at else {
        return false;
    };
    let delivered_in = received_at.signed_duration_since(reconnected_at);
    delivered_in <= Duration::seconds(BACKLOG_DELIVERY_SECONDS)
        && claimed_at <= reconnected_at - Duration::seconds(BACKLOG_CLAIM_SKEW_SECONDS)
}

/// How long after its claimed send time a New message must arrive to count
/// as late. Ordinary delivery takes seconds, and a client clock can be a
/// minute or two off, so 120 s is above both; real stalls run to tens of
/// minutes, so it costs no sensitivity.
pub const LATE_ARRIVAL_SECONDS: i64 = 120;

/// How many DIFFERENT verified author keys must have late messages inside one
/// window before they are taken as a reader stall. One member can backdate any
/// number of their own messages, and two can do it together, so one or two
/// keys prove nothing about the reader. Three is the smallest count a pair of
/// colluders cannot reach. A stall hits everyone who typed during it, so a
/// real one clears this easily.
pub const LATE_BURST_AUTHORS: usize = 3;

/// The window in which late messages are grouped. A recovering reader delivers
/// its backlog within seconds of recovering, so 30 s collects one recovery
/// while keeping unrelated late messages (a member's clock error hours apart)
/// from accumulating into three keys. It is also how long a late message
/// waits for the verdict before it is classified.
pub const LATE_BURST_WINDOW_SECONDS: i64 = 30;

/// Entries kept per window; a flood of late messages cannot grow it. An entry
/// evicted by this cap or the per-key cap can no longer be flagged, and no
/// longer counts toward the author total: the caps bound memory, and a window
/// that large is already a flood, not a stall.
pub const LATE_BURST_MAX_ENTRIES: usize = 512;

/// Entries kept per author key (and for all key-less messages together). One
/// member's flood of backdated messages therefore cannot push other authors'
/// entries out of the window and mask a real burst. 8 is far more than the
/// handful of messages one member types during a stall, and 3 keys at 8 each
/// is tiny against the total cap.
pub const LATE_BURST_MAX_PER_KEY: usize = 8;

/// The verdict on one late message, shared with the detector so that a
/// message seen BEFORE the burst was confirmed is flagged once it is.
#[derive(Clone, Debug, Default)]
pub struct BacklogFlag(Arc<std::sync::atomic::AtomicBool>);

impl BacklogFlag {
    pub fn is_set(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn set(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Detects a reader stall that recovered WITHOUT a reconnect: the
/// reader fell behind and caught up by itself, so no reconnect marks the
/// backlog. The signal is several different authors' messages all arriving
/// late at once, which no single member controls.
pub struct LateBurstDetector {
    window: Duration,
    entries: std::sync::Mutex<std::collections::VecDeque<LateEntry>>,
}

struct LateEntry {
    received_at: DateTime<Utc>,
    key: Option<String>,
    flag: BacklogFlag,
}

impl Default for LateBurstDetector {
    fn default() -> Self {
        Self::new(Duration::seconds(LATE_BURST_WINDOW_SECONDS))
    }
}

impl LateBurstDetector {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            entries: Default::default(),
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    /// Record one message at receipt. `None` if it is not a late New message
    /// (not tracked, never flagged by this trigger). Otherwise a flag that is
    /// already set when this message completes a burst or joins one in
    /// progress, and that is set later if the burst is completed by a later
    /// message inside the window.
    ///
    /// A message without a key is tracked and flagged along with a burst but
    /// never counts toward the author total.
    pub fn observe(
        &self,
        disposition: EventDisposition,
        claimed_at: DateTime<Utc>,
        received_at: DateTime<Utc>,
        author_key: Option<&str>,
    ) -> Option<BacklogFlag> {
        if disposition != EventDisposition::New
            || received_at.signed_duration_since(claimed_at)
                <= Duration::seconds(LATE_ARRIVAL_SECONDS)
        {
            return None;
        }
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while entries
            .front()
            .is_some_and(|e| received_at.signed_duration_since(e.received_at) > self.window)
        {
            entries.pop_front();
        }
        let same_key = |e: &LateEntry| e.key.as_deref() == author_key;
        if entries.iter().filter(|e| same_key(e)).count() >= LATE_BURST_MAX_PER_KEY {
            if let Some(oldest) = entries.iter().position(same_key) {
                entries.remove(oldest);
            }
        }
        if entries.len() >= LATE_BURST_MAX_ENTRIES {
            entries.pop_front();
        }
        let flag = BacklogFlag::default();
        entries.push_back(LateEntry {
            received_at,
            key: author_key.map(str::to_owned),
            flag: flag.clone(),
        });
        let keys: std::collections::HashSet<&str> =
            entries.iter().filter_map(|e| e.key.as_deref()).collect();
        if keys.len() >= LATE_BURST_AUTHORS {
            let newly = entries.iter().filter(|e| !e.flag.is_set()).count();
            for entry in entries.iter() {
                entry.flag.set();
            }
            if newly > 0 {
                tracing::info!(
                    trigger = "late_burst",
                    authors = keys.len(),
                    newly_flagged = newly,
                    window_messages = entries.len(),
                    "counts marked possibly inflated"
                );
            }
        }
        Some(flag)
    }
}

pub struct ModerationState {
    database: Arc<Database>,
}

impl ModerationState {
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_database(Arc::new(Database::create(path)?))
    }

    pub fn from_database(database: Arc<Database>) -> Result<Self> {
        let write = database.begin_write()?;
        write.open_table(EVENTS)?;
        write.open_table(MENTIONS)?;
        write.open_table(HISTORY)?;
        write.open_table(WARNINGS)?;
        write.open_table(OBSERVATIONS)?;
        write.open_table(PENDING_BANS)?;
        write.open_table(BANNED_KEYS)?;
        write.open_table(WARNED_KEYS)?;
        write.open_table(BAN_ACTIONS)?;
        write.open_table(PENDING_LOW_SEVERITY)?;
        write.open_table(ACTION_LIMITS)?;
        write.open_table(REPORT_OUTCOMES)?;
        rekey_pending_reactions(&mut write.open_table(PENDING_TIMESTAMP)?)?;
        write.open_table(PENDING_IMPERSONATION)?;
        write.open_table(NICKNAME_HOLDERS)?;
        write.open_table(NICKNAME_META)?;
        write.open_table(NICKNAME_ADOPTED)?;
        write.open_table(IMPERSONATION_WARNINGS)?;
        write.open_table(NAME_NOTICES)?;
        write.open_table(OFF_TOPIC_INVITES)?;
        write.open_table(OFF_TOPIC_INVITE_PAUSES)?;
        write.open_table(SPONSORED_KEYS)?;
        write.open_table(SPONSOR_ACTIONS)?;
        write.open_table(JUDGMENTS)?;
        write.open_table(ALARM_MARKS)?;
        write.open_table(TOLD_INVITEE_BANS)?;
        write.open_table(STANDING_ALARMS)?;
        write.open_table(AUTHOR_KEYS)?;
        write.open_table(INVITE_SIGHTINGS)?;
        write.commit()?;
        Ok(Self { database })
    }

    /// Persist an authenticated event before any classification. Existing local
    /// first-observed time wins over a reconnect or attacker-controlled timestamp.
    pub fn record_message(
        &self,
        mut message: VerifiedMessage,
        max_history: usize,
        max_message_bytes: usize,
    ) -> Result<(EventDisposition, VerifiedMessage)> {
        anyhow::ensure!(max_history > 0, "history limit must be positive");
        anyhow::ensure!(
            message.content.len() <= max_message_bytes,
            "message exceeds persistent content limit"
        );
        let key = event_key(&message.room_owner, &message.message_id);
        let new_hash = message.content_hash();
        let write = self.database.begin_write()?;
        let mut events = write.open_table(EVENTS)?;
        let existing = events.get(key.as_str())?;
        let disposition = match existing.as_ref() {
            Some(value) => {
                let old: StoredEvent = serde_json::from_slice(value.value())?;
                message.first_observed_at = old.message.first_observed_at;
                if old.content_hash == new_hash && old.deleted_at.is_none() {
                    EventDisposition::Duplicate
                } else {
                    EventDisposition::Edited
                }
            }
            None => EventDisposition::New,
        };
        drop(existing);

        if disposition != EventDisposition::Duplicate {
            let stored = StoredEvent {
                message: message.clone(),
                content_hash: new_hash,
                deleted_at: None,
            };
            let encoded = serde_json::to_vec(&stored)?;
            events.insert(key.as_str(), encoded.as_slice())?;
            drop(events);

            if let Some(author_key) = message.author_verifying_key.as_ref() {
                let mut keys = write.open_table(AUTHOR_KEYS)?;
                let row = serde_json::to_vec(&(message.content_hash(), author_key))?;
                keys.insert(key.as_str(), row.as_slice())?;
            }
            let mut mentions = write.open_table(MENTIONS)?;
            match message.mentions.as_ref() {
                Some(spans) => {
                    let row = StoredMentions {
                        content_hash: message.content_hash(),
                        spans: spans.clone(),
                        author_verifying_key: message.author_verifying_key.clone(),
                    };
                    mentions.insert(key.as_str(), serde_json::to_vec(&row)?.as_slice())?;
                }
                None => {
                    mentions.remove(key.as_str())?;
                }
            }
            drop(mentions);

            let mut history_table = write.open_table(HISTORY)?;
            let existing_history = history_table.get(message.room_owner.as_str())?;
            let mut history: Vec<VerifiedMessage> = existing_history
                .as_ref()
                .map(|value| serde_json::from_slice(value.value()))
                .transpose()?
                .unwrap_or_default();
            drop(existing_history);
            history.retain(|entry| entry.message_id != message.message_id);
            history.push(message.clone());
            history.sort_by_key(|entry| entry.first_observed_at);
            if history.len() > max_history {
                history.drain(..history.len() - max_history);
            }
            let encoded = serde_json::to_vec(&history)?;
            history_table.insert(message.room_owner.as_str(), encoded.as_slice())?;
        } else {
            drop(events);
        }
        write.commit()?;
        Ok((disposition, message))
    }

    pub fn record_deletion(
        &self,
        room_owner: &str,
        message_id: &str,
        deleted_at: DateTime<Utc>,
    ) -> Result<bool> {
        let key = event_key(room_owner, message_id);
        let write = self.database.begin_write()?;
        let mut events = write.open_table(EVENTS)?;
        let existing = events.get(key.as_str())?;
        let Some(value) = existing.as_ref() else {
            return Ok(false);
        };
        let mut stored: StoredEvent = serde_json::from_slice(value.value())?;
        drop(existing);
        stored.deleted_at = Some(deleted_at);
        let encoded = serde_json::to_vec(&stored)?;
        events.insert(key.as_str(), encoded.as_slice())?;
        drop(events);

        let mut history_table = write.open_table(HISTORY)?;
        let history_value = history_table.get(room_owner)?;
        let mut history: Vec<VerifiedMessage> = history_value
            .as_ref()
            .map(|value| serde_json::from_slice(value.value()))
            .transpose()?
            .unwrap_or_default();
        drop(history_value);
        history.retain(|message| message.message_id != message_id);
        let encoded = serde_json::to_vec(&history)?;
        history_table.insert(room_owner, encoded.as_slice())?;
        drop(history_table);
        write.commit()?;
        Ok(true)
    }

    /// Whether a delete event has been recorded for the message. Unlike
    /// `!message_is_current`, an edit or an unknown message is not a deletion.
    pub fn message_is_deleted(&self, room_owner: &str, message_id: &str) -> Result<bool> {
        let key = event_key(room_owner, message_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(EVENTS)?;
        let Some(value) = table.get(key.as_str())? else {
            return Ok(false);
        };
        let stored: StoredEvent = serde_json::from_slice(value.value())?;
        Ok(stored.deleted_at.is_some())
    }

    /// Confirm that the authenticated message still has exactly the content
    /// that was classified and has not since been deleted.
    pub fn message_is_current(
        &self,
        room_owner: &str,
        message_id: &str,
        member_id: &str,
        classified_content_hash: &str,
    ) -> Result<bool> {
        let key = event_key(room_owner, message_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(EVENTS)?;
        let Some(value) = table.get(key.as_str())? else {
            return Ok(false);
        };
        let stored: StoredEvent = serde_json::from_slice(value.value())?;
        Ok(stored.message.author_id == member_id
            && stored.content_hash == classified_content_hash
            && stored.deleted_at.is_none())
    }

    /// The stored message, as last edited, while it is not known to be
    /// deleted and is still `member_id`'s. Local state can miss a deletion, so
    /// this is a starting point for a decision, never the decision itself.
    pub fn current_message(
        &self,
        room_owner: &str,
        message_id: &str,
        member_id: &str,
    ) -> Result<Option<VerifiedMessage>> {
        let key = event_key(room_owner, message_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(EVENTS)?;
        let Some(value) = table.get(key.as_str())? else {
            return Ok(None);
        };
        let mut stored: StoredEvent = serde_json::from_slice(value.value())?;
        if stored.message.author_id != member_id || stored.deleted_at.is_some() {
            return Ok(None);
        }
        attach_mentions(
            &read.open_table(MENTIONS)?,
            &read.open_table(AUTHOR_KEYS)?,
            &key,
            &mut stored.message,
        );
        Ok(Some(stored.message))
    }

    /// When a message was first observed, whether or not it has since been
    /// deleted.
    pub fn first_observed_at(
        &self,
        room_owner: &str,
        message_id: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        let key = event_key(room_owner, message_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(EVENTS)?;
        let Some(value) = table.get(key.as_str())? else {
            return Ok(None);
        };
        let stored: StoredEvent = serde_json::from_slice(value.value())?;
        Ok(Some(stored.message.first_observed_at))
    }

    /// The full key that signed `message_id`, when the reader supplied it and
    /// the message is `author_id`'s. Read from the stored event whether or not it
    /// was since deleted. Deadline bans use it so they act on the key that
    /// posted, never a key looked up from a label.
    pub fn message_author_key(
        &self,
        room_owner: &str,
        message_id: &str,
        author_id: &str,
    ) -> Result<Option<String>> {
        let key = event_key(room_owner, message_id);
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let Some(value) = events.get(key.as_str())? else {
            return Ok(None);
        };
        let stored: StoredEvent = serde_json::from_slice(value.value())?;
        if stored.message.author_id != author_id {
            return Ok(None);
        }
        // Kept for the content it was stored with. A message stored by the main
        // binary (before this table existed) has its key only with its mention
        // spans: fall back to that row.
        let keys = read.open_table(AUTHOR_KEYS)?;
        if let Some(row) = keys.get(key.as_str())? {
            let (content_hash, author_key): (String, String) = serde_json::from_slice(row.value())?;
            return Ok((content_hash == stored.message.content_hash()).then_some(author_key));
        }
        let mentions = read.open_table(MENTIONS)?;
        let Some(row) = mentions.get(key.as_str())? else {
            return Ok(None);
        };
        let row: StoredMentions = serde_json::from_slice(row.value())?;
        if row.content_hash != stored.message.content_hash() {
            return Ok(None);
        }
        Ok(row.author_verifying_key)
    }

    /// Drop the dedicated author-key row, as for a message the main binary stored.
    pub fn clear_author_key_for_test(&self, room_owner: &str, message_id: &str) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut keys = write.open_table(AUTHOR_KEYS)?;
        keys.remove(event_key(room_owner, message_id).as_str())?;
        drop(keys);
        write.commit()?;
        Ok(())
    }

    /// Insert unreadable bytes as a message's stored author key, to simulate
    /// corruption.
    pub fn insert_unreadable_author_key_for_test(
        &self,
        room_owner: &str,
        message_id: &str,
    ) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut keys = write.open_table(AUTHOR_KEYS)?;
        keys.insert(
            event_key(room_owner, message_id).as_str(),
            b"not json".as_slice(),
        )?;
        drop(keys);
        write.commit()?;
        Ok(())
    }

    /// Whether the room history holds a message from `author_id`, other than
    /// `message_id`, first observed before `before`. Messages are recorded one
    /// at a time in observation order, each before its own processing task is
    /// spawned, so any message observed earlier is already here even when a
    /// later one is processed first.
    pub fn has_earlier_message_from(
        &self,
        room_owner: &str,
        author_id: &str,
        message_id: &str,
        before: DateTime<Utc>,
    ) -> Result<bool> {
        let read = self.database.begin_read()?;
        let table = read.open_table(HISTORY)?;
        let Some(value) = table.get(room_owner)? else {
            return Ok(false);
        };
        let history: Vec<VerifiedMessage> = serde_json::from_slice(value.value())?;
        Ok(history.iter().any(|message| {
            message.author_id == author_id
                && message.message_id != message_id
                && message.first_observed_at < before
        }))
    }

    /// Whether a message from `author_id` was first observed before `before`,
    /// counting deleted ones and those that have left the room history. Reads
    /// every stored event, so it is for rare questions only.
    pub fn has_earlier_event_from(
        &self,
        room_owner: &str,
        author_id: &str,
        before: DateTime<Utc>,
    ) -> Result<bool> {
        let read = self.database.begin_read()?;
        let table = read.open_table(EVENTS)?;
        for entry in table.iter()? {
            let (_, value) = entry?;
            let stored: StoredEvent = serde_json::from_slice(value.value())?;
            if stored.message.room_owner == room_owner
                && stored.message.author_id == author_id
                && stored.message.first_observed_at < before
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The messages the model sees around `current`: the room's
    /// newest and the author's own newest. Other members' join notices are not
    /// conversation, and a burst of them would push out what was said, so they
    /// do not count toward the room's share, except one the current message
    /// replies to (a spam report finds its target here). `current` itself need
    /// not be in the history any more: in a long replay it can be pushed out
    /// before it is judged.
    pub fn context(
        &self,
        current: &VerifiedMessage,
        room_messages: usize,
        author_messages: usize,
    ) -> Result<Vec<VerifiedMessage>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(HISTORY)?;
        let value = table.get(current.room_owner.as_str())?;
        let history: Vec<VerifiedMessage> = value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()))
            .transpose()?
            .unwrap_or_default();

        let mut selected: Vec<VerifiedMessage> = history
            .iter()
            .rev()
            .filter(|message| {
                message.message_id != current.message_id
                    && (!crate::runtime::is_routine_join_notice(message)
                        || current.reply_to_message_id.as_ref() == Some(&message.message_id))
            })
            .take(room_messages)
            .cloned()
            .collect();
        selected.extend(
            history
                .iter()
                .rev()
                .filter(|message| {
                    message.message_id != current.message_id
                        && message.author_id == current.author_id
                })
                .take(author_messages)
                .cloned(),
        );
        // The id breaks ties, so copies of one message are adjacent and the
        // dedup below sees them.
        selected.sort_by(|left, right| {
            (left.first_observed_at, &left.message_id)
                .cmp(&(right.first_observed_at, &right.message_id))
        });
        selected.dedup_by(|left, right| left.message_id == right.message_id);
        let mentions = read.open_table(MENTIONS)?;
        let author_keys = read.open_table(AUTHOR_KEYS)?;
        for message in &mut selected {
            let key = event_key(&message.room_owner, &message.message_id);
            attach_mentions(&mentions, &author_keys, &key, message);
        }
        Ok(selected)
    }

    pub fn record_report_outcome(
        &self,
        report: &VerifiedMessage,
        target_is_spam: bool,
    ) -> Result<()> {
        let key = event_key(&report.room_owner, &report.message_id);
        let outcome = ReportOutcome {
            room_owner: report.room_owner.clone(),
            reporter_id: report.author_id.clone(),
            observed_at: report.first_observed_at,
            target_is_spam,
        };
        let encoded = serde_json::to_vec(&outcome)?;
        let write = self.database.begin_write()?;
        write
            .open_table(REPORT_OUTCOMES)?
            .insert(key.as_str(), encoded.as_slice())?;
        write.commit()?;
        Ok(())
    }

    pub fn recent_negative_reports(
        &self,
        room_owner: &str,
        reporter_id: &str,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<usize> {
        let read = self.database.begin_read()?;
        let table = read.open_table(REPORT_OUTCOMES)?;
        let mut count = 0;
        for entry in table.iter()? {
            let (_, value) = entry?;
            let outcome: ReportOutcome = serde_json::from_slice(value.value())?;
            if outcome.room_owner == room_owner
                && outcome.reporter_id == reporter_id
                && !outcome.target_is_spam
                && outcome.observed_at >= since
                && outcome.observed_at <= until
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Count prior observations WITHOUT recording one.
    ///
    /// A recorded observation is a deferred action: `policy::decide` turns a
    /// later first-offence nudge into a formal warning once the count is above
    /// zero, and a formal warning makes the one after that a ban. So recording
    /// on a classification that never produced an action silently raises the
    /// penalty on the member's next real infraction.
    ///
    /// That mattered, when two members were marked by verdicts
    /// that replayed as `allow` 3/3 against the identical payload. Reading the
    /// count here lets the caller decide first and record only what survives
    /// confirmation.
    pub fn policy_observation_count(
        &self,
        room_owner: &str,
        member_id: &str,
        category: Category,
        now: DateTime<Utc>,
        window: Duration,
    ) -> Result<u32> {
        let key = observation_key(room_owner, member_id, category);
        let read = self.database.begin_read()?;
        let table = read.open_table(OBSERVATIONS)?;
        let Some(entry) = table.get(key.as_str())? else {
            return Ok(0);
        };
        let history: ObservationHistory = serde_json::from_slice(entry.value())?;
        let live = history
            .times
            .iter()
            .filter(|time| **time >= now - window && **time <= now)
            .count();
        Ok(live.try_into().unwrap_or(u32::MAX))
    }

    pub fn record_policy_observation(
        &self,
        room_owner: &str,
        member_id: &str,
        category: Category,
        now: DateTime<Utc>,
        window: Duration,
    ) -> Result<u32> {
        let key = observation_key(room_owner, member_id, category);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(OBSERVATIONS)?;
        let existing = table.get(key.as_str())?;
        let mut history: ObservationHistory = existing
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()))
            .transpose()?
            .unwrap_or(ObservationHistory { times: vec![] });
        drop(existing);
        history
            .times
            .retain(|time| *time >= now - window && *time <= now);
        let prior = history.times.len().try_into().unwrap_or(u32::MAX);
        history.times.push(now);
        if history.times.len() > 100 {
            history.times.drain(..history.times.len() - 100);
        }
        let encoded = serde_json::to_vec(&history)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(prior)
    }

    /// Queue a self-delete offence for enforcement. Idempotent per message (per
    /// message and reactor for a reaction, see `pending_key`), so a redelivery
    /// or restart cannot stack two deadlines on one offence.
    pub fn schedule_timestamp_enforcement(
        &self,
        pending: &PendingTimestampEnforcement,
    ) -> Result<bool> {
        let key = pending_key(pending);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_TIMESTAMP)?;
        if table.get(key.as_str())?.is_some() {
            drop(table);
            write.commit()?;
            return Ok(false);
        }
        // One warning per MEMBER, not per message. A wrongly-set clock dates
        // EVERY message ahead, so keying only on the message produced a public
        // warning per message: USERAL22 got two 45 seconds apart.
        // The member already has a deadline running, and a ban that follows
        // sweeps all their messages. If they comply instead, the runtime looks
        // for the next offence (`follow_up_offences`).
        //
        // A flagged-site link deduplicates only against other flagged-site
        // links. Against any other reason it must not, in either direction:
        // an unrelated pending offence would let a link through unwarned.
        let flagged = SelfDeleteReason::FlaggedSiteLink;
        let mut member_already_pending = false;
        for entry in table.iter()? {
            let (_, value) = entry?;
            let existing: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
            if (pending.reason == flagged) == (existing.reason == flagged)
                && existing.room_owner == pending.room_owner
                && existing.member_id == pending.member_id
            {
                member_already_pending = true;
                break;
            }
        }
        if member_already_pending {
            drop(table);
            write.commit()?;
            return Ok(false);
        }
        let encoded = serde_json::to_vec(pending)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    /// Overwrite an already-scheduled timestamp enforcement in place, moving it
    /// from its escalation stage to its ban stage.
    ///
    /// Unlike `schedule_timestamp_enforcement`, this does not dedupe by
    /// member: it assumes the caller just read this exact record via
    /// `due_timestamp_enforcements` and is advancing it, not creating a new
    /// offence. It guards against the record having changed since that read --
    /// not just having been REMOVED (the author complied and the delete-event
    /// handler already took it via `take_timestamp_enforcements_for_message`),
    /// but having been REPLACED by another record at the same key. The key
    /// alone is not a stable identity: a redelivered message re-enters
    /// `begin_self_delete_enforcement` and reserves a fresh record the instant
    /// the delete handler frees the key. A presence-only check would happily
    /// overwrite that with this call's stale data. The identity check
    /// (`member_id` + `warned_at`, which together uniquely pin the offence
    /// this record was created for) closes that gap. Returns `false` when
    /// identity does not match -- gone, replaced, or anything else -- so the
    /// caller never treats someone else's record as freshly escalated by this
    /// call.
    ///
    /// The same offence can also have moved on since the read: a first send so
    /// slow that the deadline passed meets the sweep sending the notice again.
    /// So a write from an earlier try, or one that would lose a recorded
    /// notice, is refused too (`false`), and its caller takes its own notice
    /// down.
    pub fn advance_timestamp_enforcement(
        &self,
        pending: &PendingTimestampEnforcement,
    ) -> Result<bool> {
        let key = pending_key(pending);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_TIMESTAMP)?;
        let still_current = match table.get(key.as_str())? {
            Some(value) => {
                let current: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
                is_current_copy(pending, &current)
            }
            None => false,
        };
        if !still_current {
            drop(table);
            write.commit()?;
            return Ok(false);
        }
        let encoded = serde_json::to_vec(pending)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    pub fn due_timestamp_enforcements(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<PendingTimestampEnforcement>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(PENDING_TIMESTAMP)?;
        let mut due = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let pending: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
            if pending.enforce_after <= now {
                due.push(pending);
            }
        }
        Ok(due)
    }

    /// Take every pending record on `target_message_id`: its author's offence,
    /// and any member's reaction on it, which goes when the message does.
    ///
    /// Removes and returns them in one step so a delete event and the deadline
    /// sweep cannot both act on the same offence.
    pub fn take_timestamp_enforcements_for_message(
        &self,
        room_owner: &str,
        target_message_id: &str,
    ) -> Result<Vec<PendingTimestampEnforcement>> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_TIMESTAMP)?;
        let mut keys = vec![event_key(room_owner, target_message_id)];
        let prefix = reaction_key_prefix(room_owner, target_message_id);
        for entry in table.range(prefix.as_str()..)? {
            let (key, _) = entry?;
            if !key.value().starts_with(&prefix) {
                break;
            }
            keys.push(key.value().to_owned());
        }
        let mut taken = Vec::new();
        for key in keys {
            if let Some(value) = table.remove(key.as_str())? {
                taken.push(serde_json::from_slice(value.value())?);
            }
        }
        drop(table);
        write.commit()?;
        Ok(taken)
    }

    /// Take every pending self-delete record for `member_id`, so that a ban,
    /// which sweeps all of the member's messages, can retract every notice
    /// still standing against them. River emits no delete event for a swept
    /// message, so nothing else would.
    pub fn take_timestamp_enforcements_for_member(
        &self,
        room_owner: &str,
        member_id: &str,
    ) -> Result<Vec<PendingTimestampEnforcement>> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_TIMESTAMP)?;
        let mut taken = Vec::new();
        let mut keys = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let pending: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
            if pending.room_owner == room_owner && pending.member_id == member_id {
                keys.push(key.value().to_owned());
                taken.push(pending);
            }
        }
        for key in keys {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(taken)
    }

    /// Clear the pending record at `pending`'s key only if it is still the
    /// same offence and has not moved on (as in
    /// `advance_timestamp_enforcement`). A record that has since been replaced
    /// at the same key, or has gained a notice the caller does not know of and
    /// so could not take down, is left alone for the next sweep. Returns whether
    /// anything was cleared.
    pub fn clear_timestamp_enforcement_if_same(
        &self,
        pending: &PendingTimestampEnforcement,
    ) -> Result<bool> {
        let key = pending_key(pending);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_TIMESTAMP)?;
        let same = match table.get(key.as_str())? {
            Some(value) => {
                let current: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
                is_current_copy(pending, &current)
            }
            None => false,
        };
        if same {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(same)
    }

    /// Reserve an impersonation deadline. Returns `false`, writing nothing,
    /// when one is already pending for this member, so a burst of messages
    /// under the same name yields one warning and a restart cannot warn twice.
    pub fn schedule_impersonation(&self, pending: &PendingImpersonation) -> Result<bool> {
        let key = member_key(&pending.room_owner, pending.subject());
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_IMPERSONATION)?;
        if table.get(key.as_str())?.is_some() {
            drop(table);
            write.commit()?;
            return Ok(false);
        }
        let encoded = serde_json::to_vec(pending)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    /// Overwrite a pending impersonation record with an updated copy of the
    /// SAME offence (same `warned_at`). Returns `false`, writing nothing, when
    /// the record is gone or a different offence now holds the key, so a late
    /// update cannot resurrect a cleared deadline.
    pub fn update_impersonation(&self, pending: &PendingImpersonation) -> Result<bool> {
        let key = member_key(&pending.room_owner, pending.subject());
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_IMPERSONATION)?;
        let same_offence = match table.get(key.as_str())? {
            Some(value) => {
                let current: PendingImpersonation = serde_json::from_slice(value.value())?;
                current.warned_at == pending.warned_at
            }
            None => false,
        };
        if same_offence {
            let encoded = serde_json::to_vec(pending)?;
            table.insert(key.as_str(), encoded.as_slice())?;
        }
        drop(table);
        write.commit()?;
        Ok(same_offence)
    }

    pub fn pending_impersonation(
        &self,
        room_owner: &str,
        member_id: &str,
    ) -> Result<Option<PendingImpersonation>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(PENDING_IMPERSONATION)?;
        let value = table.get(member_key(room_owner, member_id).as_str())?;
        value
            .map(|entry| {
                serde_json::from_slice(entry.value()).context("invalid impersonation record")
            })
            .transpose()
    }

    /// Give a record filed under the label alone (written before keys were
    /// tracked) to `key`: it is re-filed under the key with `member_key` set,
    /// and the label row is removed, so no other key under the label finds it.
    /// Returns the record now filed under `key`, if any.
    pub fn stamp_legacy_impersonation(
        &self,
        room_owner: &str,
        label: &str,
        key: &str,
    ) -> Result<Option<PendingImpersonation>> {
        let write = self.database.begin_write()?;
        let stamped = {
            let mut table = write.open_table(PENDING_IMPERSONATION)?;
            let legacy_slot = member_key(room_owner, label);
            let legacy: Option<PendingImpersonation> = table
                .get(legacy_slot.as_str())?
                .map(|entry| serde_json::from_slice(entry.value()))
                .transpose()?;
            match legacy.filter(|pending| pending.member_key.is_empty()) {
                Some(mut pending) => {
                    pending.member_key = key.to_owned();
                    table.remove(legacy_slot.as_str())?;
                    let encoded = serde_json::to_vec(&pending)?;
                    table.insert(member_key(room_owner, key).as_str(), encoded.as_slice())?;
                    Some(pending)
                }
                None => None,
            }
        };
        write.commit()?;
        Ok(stamped)
    }

    /// As `stamp_legacy_impersonation`, for the last warning kept for the
    /// repeat rule.
    pub fn stamp_legacy_warning(
        &self,
        room_owner: &str,
        label: &str,
        key: &str,
    ) -> Result<Option<ImpersonationWarning>> {
        let write = self.database.begin_write()?;
        let moved = {
            let mut table = write.open_table(IMPERSONATION_WARNINGS)?;
            let legacy_slot = member_key(room_owner, label);
            let legacy: Option<ImpersonationWarning> = table
                .get(legacy_slot.as_str())?
                .map(|entry| serde_json::from_slice(entry.value()))
                .transpose()?;
            if let Some(warning) = &legacy {
                table.remove(legacy_slot.as_str())?;
                let encoded = serde_json::to_vec(warning)?;
                table.insert(member_key(room_owner, key).as_str(), encoded.as_slice())?;
            }
            legacy
        };
        write.commit()?;
        Ok(moved)
    }

    /// Due deadlines. A record that no longer decodes is removed, with an
    /// error logged, rather than failing the scan: one bad record must not stop
    /// every other member's deadline.
    pub fn due_impersonations(&self, now: DateTime<Utc>) -> Result<Vec<PendingImpersonation>> {
        let write = self.database.begin_write()?;
        let mut due = Vec::new();
        {
            let mut table = write.open_table(PENDING_IMPERSONATION)?;
            let mut unreadable = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                match serde_json::from_slice::<PendingImpersonation>(value.value()) {
                    Ok(pending) if pending.enforce_after <= now => due.push(pending),
                    Ok(_) => {}
                    Err(error) => {
                        tracing::error!(%error, key = key.value(), "removing an unreadable impersonation record");
                        unreadable.push(key.value().to_owned());
                    }
                }
            }
            for key in unreadable {
                table.remove(key.as_str())?;
            }
        }
        write.commit()?;
        Ok(due)
    }

    /// The room reported that this member left (`member_removed`). That is
    /// positive evidence, unlike absence from one read: riverctl reports a
    /// removal only from merged room states, so a stale read cannot produce
    /// one. It counts as the full `ABSENCE_CONFIRM_READS` misses, and starts
    /// the clock if it is not running; the spell still ends only once
    /// `ABSENCE_CONFIRM_SECONDS` have passed with no sighting
    /// (`confirm_departures`), so a member who is back within that time keeps
    /// it. Returns whether a holding was marked.
    pub fn note_member_departed(
        &self,
        room_owner: &str,
        member_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let write = self.database.begin_write()?;
        let marked = {
            let mut table = write.open_table(NICKNAME_HOLDERS)?;
            let key = member_key(room_owner, member_id);
            let held: Option<NicknameHolding> = table
                .get(key.as_str())?
                .map(|entry| serde_json::from_slice(entry.value()))
                .transpose()?;
            match held.filter(|held| !held.comparable.is_empty()) {
                Some(held) => {
                    let updated = NicknameHolding {
                        missing_since: Some(held.missing_since.unwrap_or(now)),
                        missed_reads: held.missed_reads.max(ABSENCE_CONFIRM_READS),
                        ..held
                    };
                    let encoded = serde_json::to_vec(&updated)?;
                    table.insert(key.as_str(), encoded.as_slice())?;
                    true
                }
                None => false,
            }
        };
        write.commit()?;
        Ok(marked)
    }

    /// The room reported this member added again: a departure noted for them
    /// is void (they never stopped holding their name). Returns whether one
    /// was cleared.
    pub fn note_member_returned(&self, room_owner: &str, member_id: &str) -> Result<bool> {
        let write = self.database.begin_write()?;
        let cleared = {
            let mut table = write.open_table(NICKNAME_HOLDERS)?;
            let key = member_key(room_owner, member_id);
            let held: Option<NicknameHolding> = table
                .get(key.as_str())?
                .map(|entry| serde_json::from_slice(entry.value()))
                .transpose()?;
            match held.filter(|held| held.missing_since.is_some()) {
                Some(held) => {
                    let updated = NicknameHolding {
                        missing_since: None,
                        missed_reads: 0,
                        ..held
                    };
                    let encoded = serde_json::to_vec(&updated)?;
                    table.insert(key.as_str(), encoded.as_slice())?;
                    true
                }
                None => false,
            }
        };
        write.commit()?;
        Ok(cleared)
    }

    /// End every spell whose absence is confirmed: `ABSENCE_CONFIRM_READS`
    /// misses (or a reported departure) and `ABSENCE_CONFIRM_SECONDS` since the
    /// first, with no sighting in between. The same test a full roster read
    /// applies, run on a clock so that a departure the room reported is
    /// confirmed without waiting for the next full read. Reads only local
    /// state. Returns how many spells ended.
    pub fn confirm_departures(&self, room_owner: &str, now: DateTime<Utc>) -> Result<usize> {
        let write = self.database.begin_write()?;
        let ended = {
            let mut table = write.open_table(NICKNAME_HOLDERS)?;
            let prefix = format!("{room_owner}:");
            let confirm = Duration::seconds(ABSENCE_CONFIRM_SECONDS);
            let mut due = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let key = key.value();
                if !key.starts_with(&prefix) {
                    continue;
                }
                let held: NicknameHolding = serde_json::from_slice(value.value())?;
                let confirmed = !held.comparable.is_empty()
                    && held.missed_reads >= ABSENCE_CONFIRM_READS
                    && held
                        .missing_since
                        .is_some_and(|since| now - since >= confirm);
                if confirmed {
                    due.push((key.to_owned(), held));
                }
            }
            for (key, held) in &due {
                let encoded = serde_json::to_vec(&spell_ended_by_absence(held.clone(), now))?;
                table.insert(key.as_str(), encoded.as_slice())?;
            }
            due.len()
        };
        write.commit()?;
        Ok(ended)
    }

    pub fn nickname_registry_bootstrapped(&self, room_owner: &str) -> Result<bool> {
        let read = self.database.begin_read()?;
        let table = read.open_table(NICKNAME_META)?;
        Ok(table.get(room_owner)?.is_some())
    }

    pub fn nickname_holding(
        &self,
        room_owner: &str,
        member_id: &str,
    ) -> Result<Option<NicknameHolding>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(NICKNAME_HOLDERS)?;
        let value = table.get(member_key(room_owner, member_id).as_str())?;
        value
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid nickname record"))
            .transpose()
    }

    /// Record members' current nicknames, as seen at `now`.
    ///
    /// Same name as before: only `last_seen` moves. A rename: a new holding
    /// from `now`, whose `not_before` is the old name's `last_seen`. A member
    /// with no holding yet: `since` is `now` and `not_before` is
    /// `joined_after`.
    ///
    /// Until the registry is bootstrapped, only a FULL roster read
    /// (`from_full_roster`) records anything. That first read may start a
    /// holding at `evidence_since`, the earliest retained message under that
    /// name, which is what lets a collision already in the room at deploy be
    /// resolved. Recording single messages before the bootstrap would give
    /// whoever happened to post first a later `since` than the evidence gives
    /// everyone else. Evidence is never used after the bootstrap.
    pub fn observe_nicknames(
        &self,
        room_owner: &str,
        observations: &[NicknameObservation],
        now: DateTime<Utc>,
        from_full_roster: bool,
    ) -> Result<()> {
        let write = self.database.begin_write()?;
        {
            let mut meta = write.open_table(NICKNAME_META)?;
            let bootstrapping = meta.get(room_owner)?.is_none();
            if bootstrapping && !from_full_roster {
                drop(meta);
                write.commit()?;
                return Ok(());
            }
            let mut table = write.open_table(NICKNAME_HOLDERS)?;
            for observation in observations {
                let key = member_key(room_owner, &observation.member_id);
                let existing: Option<NicknameHolding> = table
                    .get(key.as_str())?
                    .map(|entry| serde_json::from_slice(entry.value()))
                    .transpose()?;
                let existing = match existing {
                    Some(held) => Some(held),
                    None => match observation.legacy_label.as_deref() {
                        Some(label) => {
                            let legacy_key = member_key(room_owner, label);
                            let mut adopted = write.open_table(NICKNAME_ADOPTED)?;
                            if adopted.get(legacy_key.as_str())?.is_some() {
                                None
                            } else {
                                let legacy: Option<NicknameHolding> = table
                                    .get(legacy_key.as_str())?
                                    .map(|entry| serde_json::from_slice(entry.value()))
                                    .transpose()?;
                                if legacy.is_some() {
                                    adopted.insert(
                                        legacy_key.as_str(),
                                        observation.member_id.as_str(),
                                    )?;
                                }
                                legacy
                            }
                        }
                        None => None,
                    },
                };
                let holding = match existing {
                    Some(held) if held.comparable == observation.comparable => NicknameHolding {
                        last_seen: held.last_seen.max(now),
                        missing_since: None,
                        missed_reads: 0,
                        ..held
                    },
                    Some(held) => renamed(held, &observation.comparable, now),
                    None => {
                        let since = if bootstrapping {
                            observation
                                .evidence_since
                                .map_or(now, |evidence| evidence.min(now))
                        } else {
                            now
                        };
                        NicknameHolding {
                            comparable: observation.comparable.clone(),
                            not_before: observation.joined_after.min(since),
                            since,
                            last_seen: now,
                            earlier_names: Vec::new(),
                            missing_since: None,
                            missed_reads: 0,
                        }
                    }
                };
                let encoded = serde_json::to_vec(&holding)?;
                table.insert(key.as_str(), encoded.as_slice())?;
            }
            // A member missing from full roster reads for
            // `ABSENCE_CONFIRM_SECONDS` is no longer in the room, so they no
            // longer hold their name: the spell ends as if they had been seen
            // under another one. Without this a member pruned for inactivity
            // kept their claim for ever, and on returning months later got
            // whoever had taken the free name in between warned and banned.
            //
            // Absence is confirmed over several reads and over time, never
            // judged from one read: a stale or truncated read only starts the
            // count, and any sighting clears it. (Judging a single read by how
            // much of the room it lacked got stuck after a real mass departure,
            // and then no spell ended at all.) An empty read says nothing and is
            // ignored.
            if from_full_roster && !bootstrapping && !observations.is_empty() {
                let present: std::collections::HashSet<String> = observations
                    .iter()
                    .flat_map(|observation| {
                        // A label row still waiting to be adopted is not absent.
                        let label = observation
                            .legacy_label
                            .iter()
                            .map(|label| member_key(room_owner, label));
                        std::iter::once(member_key(room_owner, &observation.member_id)).chain(label)
                    })
                    .collect();
                let prefix = format!("{room_owner}:");
                let mut missing = Vec::new();
                for entry in table.iter()? {
                    let (key, value) = entry?;
                    let key = key.value();
                    if !key.starts_with(&prefix) || present.contains(key) {
                        continue;
                    }
                    let held: NicknameHolding = serde_json::from_slice(value.value())?;
                    if !held.comparable.is_empty() {
                        missing.push((key.to_owned(), held));
                    }
                }
                let confirm = Duration::seconds(ABSENCE_CONFIRM_SECONDS);
                for (key, held) in missing {
                    let first_missed = held.missing_since.unwrap_or(now);
                    let missed_reads = held.missed_reads.saturating_add(1);
                    let updated =
                        if missed_reads >= ABSENCE_CONFIRM_READS && now - first_missed >= confirm {
                            spell_ended_by_absence(held, now)
                        } else {
                            NicknameHolding {
                                missing_since: Some(first_missed),
                                missed_reads,
                                ..held
                            }
                        };
                    let encoded = serde_json::to_vec(&updated)?;
                    table.insert(key.as_str(), encoded.as_slice())?;
                }
            }
            if bootstrapping {
                meta.insert(room_owner, 1)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// The retained room history, oldest first.
    pub fn room_history(&self, room_owner: &str) -> Result<Vec<VerifiedMessage>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(HISTORY)?;
        let value = table.get(room_owner)?;
        Ok(value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()))
            .transpose()?
            .unwrap_or_default())
    }

    /// Remember that a member was warned for same-name impersonation, so a
    /// repeat soon after is not given a second grace period.
    pub fn record_impersonation_warning(
        &self,
        room_owner: &str,
        member_id: &str,
        warning: &ImpersonationWarning,
    ) -> Result<()> {
        let encoded = serde_json::to_vec(warning)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(IMPERSONATION_WARNINGS)?;
        table.insert(
            member_key(room_owner, member_id).as_str(),
            encoded.as_slice(),
        )?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    pub fn last_impersonation_warning(
        &self,
        room_owner: &str,
        member_id: &str,
    ) -> Result<Option<ImpersonationWarning>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(IMPERSONATION_WARNINGS)?;
        let value = table.get(member_key(room_owner, member_id).as_str())?;
        value
            .map(|entry| {
                serde_json::from_slice(entry.value())
                    .context("invalid impersonation warning record")
            })
            .transpose()
    }

    /// Record that the member's warning given at `warned_at` closed because
    /// they renamed away. Returns `false`, changing nothing, when the stored
    /// warning is a different one.
    pub fn mark_impersonation_renamed(
        &self,
        room_owner: &str,
        member_id: &str,
        warned_at: DateTime<Utc>,
    ) -> Result<bool> {
        let key = member_key(room_owner, member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(IMPERSONATION_WARNINGS)?;
        let current: Option<ImpersonationWarning> = table
            .get(key.as_str())?
            .map(|entry| serde_json::from_slice(entry.value()))
            .transpose()?;
        let updated = match current {
            Some(warning) if warning.warned_at == warned_at => {
                let encoded = serde_json::to_vec(&ImpersonationWarning {
                    renamed_away: true,
                    ..warning
                })?;
                table.insert(key.as_str(), encoded.as_slice())?;
                true
            }
            _ => false,
        };
        drop(table);
        write.commit()?;
        Ok(updated)
    }

    /// Remove the pending record for THIS offence (`warned_at`). Returns
    /// `false`, removing nothing, when the record is gone or belongs to a newer
    /// offence: a deadline that finishes late must not delete one scheduled
    /// while it was waiting on the room.
    pub fn clear_impersonation(
        &self,
        room_owner: &str,
        member_id: &str,
        warned_at: DateTime<Utc>,
    ) -> Result<bool> {
        let key = member_key(room_owner, member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_IMPERSONATION)?;
        let same_offence = match table.get(key.as_str())? {
            Some(value) => {
                let current: PendingImpersonation = serde_json::from_slice(value.value())?;
                current.warned_at == warned_at
            }
            None => false,
        };
        if same_offence {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(same_offence)
    }

    pub fn record_warning(&self, warning: &WarningRecord) -> Result<()> {
        let key = warning_key(&warning.room_owner, &warning.member_id, warning.category);
        let encoded = serde_json::to_vec(warning)?;
        let write = self.database.begin_write()?;
        write
            .open_table(WARNINGS)?
            .insert(key.as_str(), encoded.as_slice())?;
        write.commit()?;
        Ok(())
    }

    pub fn active_warning(
        &self,
        room_owner: &str,
        member_id: &str,
        category: Category,
        now: DateTime<Utc>,
    ) -> Result<Option<WarningRecord>> {
        let key = warning_key(room_owner, member_id, category);
        let read = self.database.begin_read()?;
        let table = read.open_table(WARNINGS)?;
        let value = table.get(key.as_str())?;
        let warning: Option<WarningRecord> = value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()))
            .transpose()?;
        Ok(warning.filter(|entry| entry.warned_at <= now && entry.expires_at >= now))
    }

    /// Forget the off_topic warning a deleted message earned, if the deletion
    /// came before the member could have seen it.
    ///
    /// A message deleted while its warning was being sent, or observed deleted
    /// within `grace` of the warning, was most likely deleted before the
    /// warning reached the member, and carrying on after an off_topic warning
    /// is a ban. A later deletion leaves the record in place: the member
    /// saw the warning, and clearing it would let deleting the post wipe the
    /// strike. Off_topic only: no other category has a ban step that rests on
    /// the warning, and clearing a seen hostility warning would let a member
    /// insult, delete, and insult again without a strike ever standing. Only a
    /// record whose `triggering_message_id` matches is
    /// considered, so a later warning for another message survives.
    ///
    /// The deletion time is the one `record_deletion` stored when the delete
    /// event was observed, not when this runs, so a backlog between the two
    /// cannot push a prompt deletion outside the grace. Nothing is cleared for
    /// a message with no recorded deletion.
    pub fn clear_unseen_warning(
        &self,
        room_owner: &str,
        member_id: &str,
        message_id: &str,
        grace: Duration,
    ) -> Result<bool> {
        let prefix = format!("{room_owner}:{member_id}:");
        let write = self.database.begin_write()?;
        let deleted_at = {
            let events = write.open_table(EVENTS)?;
            let stored = events.get(event_key(room_owner, message_id).as_str())?;
            let stored: Option<StoredEvent> = stored
                .as_ref()
                .map(|value| serde_json::from_slice(value.value()))
                .transpose()?;
            stored.and_then(|event| event.deleted_at)
        };
        let Some(deleted_at) = deleted_at else {
            return Ok(false);
        };
        let mut table = write.open_table(WARNINGS)?;
        let mut matching = Vec::new();
        for entry in table.range(prefix.as_str()..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(prefix.as_str()) {
                break;
            }
            let warning: WarningRecord = serde_json::from_slice(value.value())?;
            if warning.category == Category::OffTopic
                && warning.triggering_message_id == message_id
                && deleted_at <= warning.warned_at + grace
            {
                matching.push(key.value().to_owned());
            }
        }
        if matching.is_empty() {
            // Dropping the transaction aborts it: no write for the common case
            // of a deletion with no warning behind it.
            return Ok(false);
        }
        for key in &matching {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(true)
    }

    /// The member's most recent unexpired warning, across every warning group.
    ///
    /// [`active_warning`](Self::active_warning) is group-scoped, which requires
    /// knowing the category -- so it can only run AFTER classification. That
    /// ordering is why `ClassifierPayload.active_warning` was hardcoded to
    /// `None` at the one production call site: the payload is built before the
    /// category exists. The model was therefore instructed that "doing again
    /// what they were warned for is deliberate disruption" while being shown
    /// no warning history at all.
    ///
    /// This is not group-scoped, so it can be fetched before classification.
    /// Cross-group is also the more useful signal: a member warned for hate
    /// last week and now being off-topic is a different situation from a
    /// first-time arrival, and the group boundary hides that.
    ///
    /// Only warnings `bears_on` keeps are considered, and the filter runs
    /// inside the scan: filtering the latest afterwards would hide an older
    /// warning that does bear on the message whenever the newest one does not.
    pub fn latest_active_warning(
        &self,
        room_owner: &str,
        member_id: &str,
        now: DateTime<Utc>,
        bears_on: impl Fn(&WarningRecord) -> bool,
    ) -> Result<Option<WarningRecord>> {
        let prefix = format!("{room_owner}:{member_id}:");
        let read = self.database.begin_read()?;
        let table = read.open_table(WARNINGS)?;
        let mut latest: Option<WarningRecord> = None;
        for entry in table.range(prefix.as_str()..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(prefix.as_str()) {
                break;
            }
            let warning: WarningRecord = serde_json::from_slice(value.value())?;
            if warning.warned_at > now || warning.expires_at < now || !bears_on(&warning) {
                continue;
            }
            if latest
                .as_ref()
                .is_none_or(|best| warning.warned_at > best.warned_at)
            {
                latest = Some(warning);
            }
        }
        Ok(latest)
    }

    /// The member registry kept in this same database.
    pub fn members(&self) -> Result<crate::membership::MemberRegistry> {
        crate::membership::MemberRegistry::from_database(self.database.clone())
    }

    pub fn mark_pending_ban(&self, pending: &PendingBan) -> Result<()> {
        let key = member_key(&pending.room_owner, pending.marker_id());
        let encoded = serde_json::to_vec(pending)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_BANS)?;
        anyhow::ensure!(
            table.get(key.as_str())?.is_none(),
            "member already has a pending ban"
        );
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    pub fn pending_ban(&self, room_owner: &str, member_id: &str) -> Result<Option<PendingBan>> {
        let key = member_key(room_owner, member_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(PENDING_BANS)?;
        let value = table.get(key.as_str())?;
        value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid pending ban"))
            .transpose()
    }

    /// Persist the no-retry marker and consume the rate-limit slot in one
    /// transaction before any external River I/O.
    ///
    /// Bans of established full members only: bans on the provisional budget are
    /// neither counted here nor limited by these figures. See
    /// `claim_provisional_ban`.
    pub fn claim_ban(
        &self,
        pending: &PendingBan,
        now: DateTime<Utc>,
        global_interval: Duration,
        per_hour: u64,
        per_day: u64,
    ) -> Result<BanClaim> {
        self.claim_ban_in(pending, now, global_interval, per_hour, per_day, false)
    }

    /// As `claim_ban` for a newcomer (who counts as one is decided by
    /// `runtime::claim_for_target`): its own hourly and daily budget, counted
    /// only against other bans on this budget, and no spacing between bans, so a
    /// burst of new spam accounts can be removed as fast as they appear.
    pub fn claim_provisional_ban(
        &self,
        pending: &PendingBan,
        now: DateTime<Utc>,
        per_hour: u64,
        per_day: u64,
    ) -> Result<BanClaim> {
        self.claim_ban_in(pending, now, Duration::zero(), per_hour, per_day, true)
    }

    fn claim_ban_in(
        &self,
        pending: &PendingBan,
        now: DateTime<Utc>,
        global_interval: Duration,
        per_hour: u64,
        per_day: u64,
        provisional: bool,
    ) -> Result<BanClaim> {
        let member_key = member_key(&pending.room_owner, pending.marker_id());
        let write = self.database.begin_write()?;
        let mut pending_table = write.open_table(PENDING_BANS)?;
        // Any marker on the same SHORT ID blocks the claim, whatever key it was
        // made under, so a keyless claim sees a keyed marker. Two keys that
        // share a short id also block each other: fail safe, skip the ban.
        if let Some((_, existing)) =
            find_marker(&pending_table, &pending.room_owner, &pending.member_id)?
        {
            let _ = existing;
            return Ok(BanClaim::AlreadyPending);
        }

        let mut actions = write.open_table(BAN_ACTIONS)?;
        let mut hour_count = 0u64;
        let mut day_count = 0u64;
        let mut key_sends = 0usize;
        let mut latest = None;
        let room_prefix = format!("{}:", pending.room_owner);
        for entry in actions.iter()? {
            let (key, value) = entry?;
            if !key.value().starts_with(&room_prefix) {
                continue;
            }
            let action: ActionLimitRecord = serde_json::from_slice(value.value())?;
            if action.marker.as_deref() == Some(pending.marker_id())
                && action.last_action_at > now - Duration::days(1)
            {
                key_sends += 1;
            }
            if action.provisional != provisional {
                continue;
            }
            if action.last_action_at > now - Duration::hours(1) {
                hour_count = hour_count.saturating_add(1);
            }
            if action.last_action_at > now - Duration::days(1) {
                day_count = day_count.saturating_add(1);
            }
            latest = Some(latest.map_or(action.last_action_at, |seen: DateTime<Utc>| {
                seen.max(action.last_action_at)
            }));
        }
        if key_sends >= MAX_SENDS_PER_KEY_PER_DAY {
            crate::alarm::raise(
                crate::alarm::AlarmKind::BanBudgetExhausted,
                &format!(
                    "{key_sends} bans were already sent for one key in a day; not sending another (member {})",
                    pending.member_id
                ),
            );
            return Ok(BanClaim::RateLimited);
        }
        if hour_count >= per_hour || day_count >= per_day {
            return Ok(BanClaim::RateLimited);
        }
        if let Some(last) = latest.filter(|last| *last > now - global_interval) {
            return Ok(BanClaim::Spaced {
                retry_at: last + global_interval,
            });
        }

        let pending_encoded = serde_json::to_vec(pending)?;
        pending_table.insert(member_key.as_str(), pending_encoded.as_slice())?;
        let action_key = format!("{}:{}", pending.room_owner, pending.decision_id);
        let action_encoded = serde_json::to_vec(&ActionLimitRecord {
            last_action_at: now,
            provisional,
            marker: Some(pending.marker_id().to_string()),
        })?;
        actions.insert(action_key.as_str(), action_encoded.as_slice())?;
        drop(actions);
        drop(pending_table);
        write.commit()?;
        Ok(BanClaim::Claimed)
    }

    /// Undo a `claim_ban` / `claim_provisional_ban` whose ban provably changed
    /// nothing in the room (riverctl refused before signing, e.g. the target is
    /// not in its member lookup). Frees the no-retry marker and the rate-limit
    /// slot. Never call it for an ambiguous outcome such as a timeout.
    pub fn release_ban(&self, pending: &PendingBan) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut pending_table = write.open_table(PENDING_BANS)?;
        pending_table.remove(member_key(&pending.room_owner, pending.marker_id()).as_str())?;
        let mut actions = write.open_table(BAN_ACTIONS)?;
        actions.remove(format!("{}:{}", pending.room_owner, pending.decision_id).as_str())?;
        drop(actions);
        drop(pending_table);
        write.commit()?;
        Ok(())
    }

    /// Release the marker for `target` when it is a CLAIM THAT DID NOT HOLD: it
    /// is older than `settle` (so the ban it recorded has had time to land) and
    /// the caller has just seen the target present in the room. Frees the
    /// marker, so the caller can claim again within the budget; the earlier send
    /// keeps its rate-limit slot. Returns the released claim. The caller decides "present" from a
    /// fresh roster; this only enforces the settle time.
    ///
    /// Why: a ban can be dropped by the room (the capped provisional list
    /// evicts it, a re-key) while the claim stays permanent, and the member
    /// then returns immune. A claim records an attempt, not an outcome.
    pub fn release_stale_claim(
        &self,
        target: &PendingBan,
        now: DateTime<Utc>,
        settle: Duration,
    ) -> Result<Option<PendingBan>> {
        let write = self.database.begin_write()?;
        let mut pending_table = write.open_table(PENDING_BANS)?;
        let found = find_marker(&pending_table, &target.room_owner, &target.member_id)?;
        let Some((form, existing)) = found else {
            return Ok(None);
        };
        if existing.created_at > now - settle {
            return Ok(None);
        }
        // The marker goes; the budget row stays. That ban WAS sent, and a sent
        // ban spends its slot for good: only a failure before sending refunds.
        pending_table.remove(form.as_str())?;
        drop(pending_table);
        write.commit()?;
        Ok(Some(existing))
    }

    /// Free the no-retry marker of a ban that WAS sent but did not hold (the
    /// room dropped it). Unlike `release_ban`, the budget row is kept.
    pub fn release_claim_marker(&self, pending: &PendingBan) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut pending_table = write.open_table(PENDING_BANS)?;
        pending_table.remove(member_key(&pending.room_owner, pending.marker_id()).as_str())?;
        drop(pending_table);
        write.commit()?;
        Ok(())
    }

    /// The ban claim for this member, under either marker form.
    pub fn ban_claim(&self, room_owner: &str, member_id: &str) -> Result<Option<PendingBan>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(PENDING_BANS)?;
        Ok(find_marker(&table, room_owner, member_id)?.map(|(_, claim)| claim))
    }

    /// Is there a ban claim for this member, under either marker form?
    pub fn has_pending_ban(
        &self,
        room_owner: &str,
        member_id: &str,
        _verifying_key: Option<&str>,
    ) -> Result<bool> {
        Ok(self.ban_claim(room_owner, member_id)?.is_some())
    }

    /// Forget a banned-key record: the operator override, and the automatic
    /// clear when the key has become a full member.
    pub fn clear_banned_key(&self, room_owner: &str, key_or_id: &str) -> Result<bool> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(BANNED_KEYS)?;
        let removed = table
            .remove(member_key(room_owner, key_or_id).as_str())?
            .is_some();
        drop(table);
        write.commit()?;
        Ok(removed)
    }

    /// Remember that the bot banned this member, under its full key when known.
    pub fn record_banned_key(&self, record: &BannedKeyRecord) -> Result<()> {
        let key = member_key(
            &record.room_owner,
            record.verifying_key.as_deref().unwrap_or(&record.member_id),
        );
        let encoded = serde_json::to_vec(record)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(BANNED_KEYS)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// The record for a banned key (or short id, for a ban made without a key).
    pub fn banned_key(&self, room_owner: &str, key_or_id: &str) -> Result<Option<BannedKeyRecord>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(BANNED_KEYS)?;
        let value = table.get(member_key(room_owner, key_or_id).as_str())?;
        value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid banned key record"))
            .transpose()
    }

    /// Record a formal warning to this member, expiring after `expiry`. A later
    /// warning replaces the earlier one and restarts the clock.
    pub fn record_warned_key(&self, record: &WarnedKeyRecord) -> Result<()> {
        let key = member_key(
            &record.room_owner,
            record.verifying_key.as_deref().unwrap_or(&record.member_id),
        );
        let encoded = serde_json::to_vec(record)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(WARNED_KEYS)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// The warning on this key whether or not it has expired: sponsorship
    /// applies its own (shorter) expiry to `warned_at`.
    pub fn warned_key_any(
        &self,
        room_owner: &str,
        key_or_id: &str,
    ) -> Result<Option<WarnedKeyRecord>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(WARNED_KEYS)?;
        let value = table.get(member_key(room_owner, key_or_id).as_str())?;
        value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid warned key record"))
            .transpose()
    }

    /// Every banned-key record of this room.
    pub fn banned_keys_of_room(&self, room_owner: &str) -> Result<Vec<BannedKeyRecord>> {
        let prefix = format!("{room_owner}:");
        let read = self.database.begin_read()?;
        let table = read.open_table(BANNED_KEYS)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            if key.value().starts_with(&prefix) {
                records.push(
                    serde_json::from_slice(value.value()).context("invalid banned key record")?,
                );
            }
        }
        Ok(records)
    }

    /// Remember when each member was first listed. The members of the first call
    /// were there before. A member who leaves is not forgotten, because the room
    /// drops quiet members and takes them back when they post.
    pub fn note_listed_members<'a>(
        &self,
        room_owner: &str,
        keys: impl Iterator<Item = &'a String>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let record = |key: &str| format!("{room_owner}:member:{key}");
        let began = format!("{room_owner}:began");
        let (began_before, new) = {
            let read = self.database.begin_read()?;
            let table = read.open_table(INVITE_SIGHTINGS)?;
            let mut new = Vec::new();
            for key in keys.map(|key| record(key)) {
                if table.get(key.as_str())?.is_none() {
                    new.push(key);
                }
            }
            (table.get(began.as_str())?.is_some(), new)
        };
        if began_before && new.is_empty() {
            return Ok(());
        }
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(INVITE_SIGHTINGS)?;
            table.insert(began.as_str(), 1)?;
            let at = if began_before {
                now.timestamp_millis()
            } else {
                0
            };
            for key in new {
                table.insert(key.as_str(), at)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// When `note_listed_members` first saw this key join. `None` if it never did,
    /// or if the member was there before.
    pub fn joined_at(&self, room_owner: &str, key: &str) -> Result<Option<DateTime<Utc>>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(INVITE_SIGHTINGS)?;
        let at = table.get(format!("{room_owner}:member:{key}").as_str())?;
        Ok(at
            .map(|at| at.value())
            .filter(|at| *at > 0)
            .and_then(DateTime::from_timestamp_millis))
    }

    /// Remember for good that this member has said something.
    pub fn note_speaker(&self, room_owner: &str, member_id: &str) -> Result<()> {
        if self.has_spoken(room_owner, member_id)? {
            return Ok(());
        }
        let write = self.database.begin_write()?;
        write
            .open_table(INVITE_SIGHTINGS)?
            .insert(format!("{room_owner}:spoke:{member_id}").as_str(), 1)?;
        write.commit()?;
        Ok(())
    }

    pub fn has_spoken(&self, room_owner: &str, member_id: &str) -> Result<bool> {
        let read = self.database.begin_read()?;
        let table = read.open_table(INVITE_SIGHTINGS)?;
        let spoke = table.get(format!("{room_owner}:spoke:{member_id}").as_str())?;
        Ok(spoke.is_some())
    }

    /// Remember when each invite block in force was first seen, and forget those
    /// no longer in force. Returns the times.
    pub fn note_invite_blocks(
        &self,
        room_owner: &str,
        in_force: &[String],
        now: DateTime<Utc>,
    ) -> Result<std::collections::HashMap<String, DateTime<Utc>>> {
        let prefix = format!("{room_owner}:entry:");
        let mut known = std::collections::HashMap::new();
        {
            let read = self.database.begin_read()?;
            let table = read.open_table(INVITE_SIGHTINGS)?;
            for row in table.range(prefix.as_str()..)? {
                let (key, at) = row?;
                let Some(entry) = key.value().strip_prefix(&prefix) else {
                    break;
                };
                known.insert(entry.to_owned(), at.value());
            }
        }
        let earlier = known.clone();
        known.retain(|entry, _| in_force.contains(entry));
        for entry in in_force {
            known.entry(entry.clone()).or_insert(now.timestamp_millis());
        }
        if known != earlier {
            let write = self.database.begin_write()?;
            {
                let mut table = write.open_table(INVITE_SIGHTINGS)?;
                for entry in earlier.keys().filter(|entry| !known.contains_key(*entry)) {
                    table.remove(format!("{prefix}{entry}").as_str())?;
                }
                for (entry, at) in &known {
                    table.insert(format!("{prefix}{entry}").as_str(), *at)?;
                }
            }
            write.commit()?;
        }
        Ok(known
            .into_iter()
            .filter_map(|(entry, at)| Some((entry, DateTime::from_timestamp_millis(at)?)))
            .collect())
    }

    /// Remember what was judged of one message. A flag is never undone by a
    /// later clean judgment of the same message (even of edited content); the
    /// content hash follows the latest judgment.
    pub fn record_judgment(&self, record: &JudgmentRecord) -> Result<()> {
        let key = format!(
            "{}:{}:{}",
            record.room_owner, record.member_id, record.message_id
        );
        let write = self.database.begin_write()?;
        let mut table = write.open_table(JUDGMENTS)?;
        let mut record = record.clone();
        if let Some(existing) = table.get(key.as_str())? {
            let existing: JudgmentRecord = serde_json::from_slice(existing.value())?;
            record.clean = record.clean && existing.clean;
        }
        // Judged (or explicitly marked pending by the caller): `record.pending`
        // is the caller's word.
        let encoded = serde_json::to_vec(&record)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// A message was seen. If it has no row yet, or its content differs from
    /// the judged content (an edit), it is marked pending until judged. Written
    /// BEFORE the message is stored, so a message too large to store, or one
    /// that scrolls out of the history window before it is judged, still blocks
    /// the author's sponsorship. Never changes `clean`.
    pub fn note_message_seen(&self, message: &VerifiedMessage) -> Result<()> {
        self.mark_seen(message, false)
    }

    /// Mark a message pending even though its content was seen before (a
    /// judgment attempt that produced no verdict).
    pub fn mark_judgment_pending(&self, message: &VerifiedMessage) -> Result<()> {
        self.mark_seen(message, true)
    }

    fn mark_seen(&self, message: &VerifiedMessage, force: bool) -> Result<()> {
        let key = format!(
            "{}:{}:{}",
            message.room_owner, message.author_id, message.message_id
        );
        let hash = message.content_hash();
        let write = self.database.begin_write()?;
        let mut table = write.open_table(JUDGMENTS)?;
        let mut row = match table.get(key.as_str())? {
            Some(existing) => {
                let existing: JudgmentRecord = serde_json::from_slice(existing.value())?;
                if existing.content_hash == hash && !force {
                    return Ok(());
                }
                existing
            }
            None => JudgmentRecord {
                room_owner: message.room_owner.clone(),
                member_id: message.author_id.clone(),
                message_id: message.message_id.clone(),
                message_at: message.first_observed_at,
                judged_at: Utc::now(),
                decision_id: "seen".into(),
                clean: true,
                content_hash: String::new(),
                pending: true,
                author_key: None,
            },
        };
        row.content_hash = hash;
        row.pending = true;
        // Back to pending now: retention counts from here, so the pruning of old
        // judgments cannot delete an unjudged edit the moment the ORIGINAL judgment
        // turns old.
        row.judged_at = Utc::now();
        row.author_key = message.author_verifying_key.clone();
        let encoded = serde_json::to_vec(&row)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Every recorded judgment of `member_id`'s messages.
    pub fn judgments_of(&self, room_owner: &str, member_id: &str) -> Result<Vec<JudgmentRecord>> {
        let prefix = format!("{room_owner}:{member_id}:");
        let read = self.database.begin_read()?;
        let table = read.open_table(JUDGMENTS)?;
        let mut records = Vec::new();
        for entry in table.range(prefix.as_str()..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(&prefix) {
                break;
            }
            records.push(serde_json::from_slice(value.value()).context("invalid judgment record")?);
        }
        Ok(records)
    }

    /// Forget judgments recorded before `cutoff`. Returns how many went.
    pub fn prune_judgments_before(&self, cutoff: DateTime<Utc>) -> Result<usize> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(JUDGMENTS)?;
        let mut stale = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let record: JudgmentRecord = serde_json::from_slice(value.value())?;
            if record.judged_at < cutoff {
                stale.push(key.value().to_string());
            }
        }
        for key in &stale {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(stale.len())
    }

    /// The sponsorship record for this key (or short id), if the bot sponsored it.
    pub fn sponsored_key(
        &self,
        room_owner: &str,
        key_or_id: &str,
    ) -> Result<Option<SponsoredRecord>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(SPONSORED_KEYS)?;
        let value = table.get(member_key(room_owner, key_or_id).as_str())?;
        value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid sponsored record"))
            .transpose()
    }

    /// Every sponsorship record of this room.
    pub fn sponsored_keys_of_room(&self, room_owner: &str) -> Result<Vec<SponsoredRecord>> {
        let prefix = format!("{room_owner}:");
        let read = self.database.begin_read()?;
        let table = read.open_table(SPONSORED_KEYS)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            if key.value().starts_with(&prefix) {
                records.push(
                    serde_json::from_slice(value.value()).context("invalid sponsored record")?,
                );
            }
        }
        Ok(records)
    }

    /// Does anything of the bot's still stand against this member: a claimed
    /// or pending ban, a pending deadline or self-delete enforcement, an
    /// impersonation deadline, a name notice or a queued warning? Sponsorship
    /// leaves such a member alone. Reads everything; any error is the caller's
    /// to treat as "yes".
    pub fn member_has_action_in_flight(
        &self,
        room_owner: &str,
        member_id: &str,
        verifying_key: Option<&str>,
    ) -> Result<bool> {
        let read = self.database.begin_read()?;
        {
            let table = read.open_table(PENDING_BANS)?;
            if find_marker(&table, room_owner, member_id)?.is_some() {
                return Ok(true);
            }
            if let Some(key) = verifying_key {
                if table.get(member_key(room_owner, key).as_str())?.is_some() {
                    return Ok(true);
                }
            }
        }
        {
            let table = read.open_table(PENDING_TIMESTAMP)?;
            for entry in table.iter()? {
                let (_, value) = entry?;
                let pending: PendingTimestampEnforcement = serde_json::from_slice(value.value())?;
                if pending.room_owner == room_owner && pending.member_id == member_id {
                    return Ok(true);
                }
            }
        }
        {
            let table = read.open_table(PENDING_LOW_SEVERITY)?;
            for entry in table.iter()? {
                let (_, value) = entry?;
                let pending: PendingLowSeverity = serde_json::from_slice(value.value())?;
                if pending.room_owner == room_owner
                    && pending.target_member_id == member_id
                    && pending.cancelled_by_member_id.is_none()
                    && pending.completed_at.is_none()
                {
                    return Ok(true);
                }
            }
        }
        drop(read);
        let read = self.database.begin_read()?;
        let mut impersonating = false;
        for entry in read.open_table(PENDING_IMPERSONATION)?.iter()? {
            let (_, value) = entry?;
            let pending: PendingImpersonation = serde_json::from_slice(value.value())?;
            impersonating |= pending.room_owner == room_owner && pending.member_id == member_id;
        }
        Ok(impersonating || self.name_notice(room_owner, member_id)?.is_some())
    }

    /// Sponsorship attempts in the last hour.
    pub fn sponsorships_in_last_hour(&self, room_owner: &str, now: DateTime<Utc>) -> Result<u64> {
        let read = self.database.begin_read()?;
        let table = read.open_table(SPONSOR_ACTIONS)?;
        let prefix = format!("{room_owner}:");
        let mut count = 0;
        for entry in table.iter()? {
            let (key, value) = entry?;
            if !key.value().starts_with(&prefix) {
                continue;
            }
            let action: SponsorActionRecord = serde_json::from_slice(value.value())?;
            if action.at > now - Duration::hours(1) {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Whether a sponsorship of this key (or label, when keyless) was attempted
    /// in the hour before `now`: the same test `claim_sponsorship` refuses with
    /// `RecentAttempt`, readable without claiming anything.
    pub fn sponsor_attempted_within_hour(
        &self,
        room_owner: &str,
        marker: &str,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let read = self.database.begin_read()?;
        let table = read.open_table(SPONSOR_ACTIONS)?;
        let prefix = format!("{room_owner}:");
        for entry in table.iter()? {
            let (key, value) = entry?;
            if !key.value().starts_with(&prefix) {
                continue;
            }
            let action: SponsorActionRecord = serde_json::from_slice(value.value())?;
            if action.at > now - Duration::hours(1) && action.marker == marker {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Persist the sponsorship record and consume an hourly slot in one
    /// transaction, BEFORE riverctl is called: a crash mid-call leaves the
    /// record (a sponsorship that may have happened) rather than losing it.
    pub fn claim_sponsorship(
        &self,
        record: &SponsoredRecord,
        now: DateTime<Utc>,
        max_per_hour: u64,
    ) -> Result<SponsorClaim> {
        let marker = record
            .verifying_key
            .as_deref()
            .unwrap_or(&record.member_id)
            .to_string();
        let write = self.database.begin_write()?;
        let mut sponsored = write.open_table(SPONSORED_KEYS)?;
        let mut actions = write.open_table(SPONSOR_ACTIONS)?;
        let sponsored_key = member_key(&record.room_owner, &marker);
        if sponsored.get(sponsored_key.as_str())?.is_some() {
            return Ok(SponsorClaim::RecentAttempt);
        }
        let prefix = format!("{}:", record.room_owner);
        let mut in_hour = 0u64;
        for entry in actions.iter()? {
            let (key, value) = entry?;
            if !key.value().starts_with(&prefix) {
                continue;
            }
            let action: SponsorActionRecord = serde_json::from_slice(value.value())?;
            if action.at > now - Duration::hours(1) {
                if action.marker == marker {
                    return Ok(SponsorClaim::RecentAttempt);
                }
                in_hour += 1;
            }
        }
        if in_hour >= max_per_hour {
            return Ok(SponsorClaim::RateLimited);
        }
        let action = serde_json::to_vec(&SponsorActionRecord { at: now, marker })?;
        actions.insert(
            format!("{}:{}", record.room_owner, record.decision_id).as_str(),
            action.as_slice(),
        )?;
        sponsored.insert(
            sponsored_key.as_str(),
            serde_json::to_vec(record)?.as_slice(),
        )?;
        drop(actions);
        drop(sponsored);
        write.commit()?;
        Ok(SponsorClaim::Claimed)
    }

    /// Undo the sponsorship record of an attempt that provably changed nothing
    /// (riverctl refused). The hourly slot stays spent.
    pub fn release_sponsorship(&self, record: &SponsoredRecord) -> Result<()> {
        let key = record.verifying_key.as_deref().unwrap_or(&record.member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(SPONSORED_KEYS)?;
        table.remove(member_key(&record.room_owner, key).as_str())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// When `condition` was last recorded, as an epoch second (0 if never, or
    /// cleared).
    pub fn alarm_mark(&self, room_owner: &str, condition: &str) -> Result<u64> {
        let read = self.database.begin_read()?;
        let table = read.open_table(ALARM_MARKS)?;
        Ok(table
            .get(member_key(room_owner, condition).as_str())?
            .map_or(0, |v| v.value()))
    }

    pub fn set_alarm_mark(&self, room_owner: &str, condition: &str, at: u64) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(ALARM_MARKS)?;
        table.insert(member_key(room_owner, condition).as_str(), at)?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// The bans told in this inviter's alarms (see `TOLD_INVITEE_BANS`).
    pub fn told_invitee_bans(&self, room_owner: &str, inviter: &str) -> Result<ToldBans> {
        let read = self.database.begin_read()?;
        let table = read.open_table(TOLD_INVITEE_BANS)?;
        let value = table.get(member_key(room_owner, inviter).as_str())?;
        Ok(value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid told bans record"))
            .transpose()?
            .unwrap_or_default())
    }

    pub fn set_told_invitee_bans(
        &self,
        room_owner: &str,
        inviter: &str,
        told: &ToldBans,
    ) -> Result<()> {
        let encoded = serde_json::to_vec(told)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(TOLD_INVITEE_BANS)?;
        table.insert(member_key(room_owner, inviter).as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// The standing alarm conditions recorded for `scope` (see `STANDING_ALARMS`).
    pub fn standing_alarms(
        &self,
        room_owner: &str,
        scope: &str,
    ) -> Result<std::collections::BTreeSet<String>> {
        let prefix = format!("{room_owner}:{scope}:");
        let read = self.database.begin_read()?;
        let table = read.open_table(STANDING_ALARMS)?;
        let mut recorded = std::collections::BTreeSet::new();
        for entry in table.range(prefix.as_str()..)? {
            let (key, _) = entry?;
            let Some(detail) = key.value().strip_prefix(prefix.as_str()) else {
                break;
            };
            recorded.insert(detail.to_owned());
        }
        Ok(recorded)
    }

    /// Make the conditions recorded for `scope` exactly `current`: new ones are
    /// stamped `now`, ones no longer present are removed, and ones still present
    /// keep the time they were first seen.
    pub fn set_standing_alarms(
        &self,
        room_owner: &str,
        scope: &str,
        current: &std::collections::BTreeSet<String>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let prefix = format!("{room_owner}:{scope}:");
        let write = self.database.begin_write()?;
        let mut table = write.open_table(STANDING_ALARMS)?;
        let mut stale = Vec::new();
        for entry in table.range(prefix.as_str()..)? {
            let (key, _) = entry?;
            let Some(detail) = key.value().strip_prefix(prefix.as_str()) else {
                break;
            };
            if !current.contains(detail) {
                stale.push(key.value().to_owned());
            }
        }
        for key in stale {
            table.remove(key.as_str())?;
        }
        let first_seen = now.timestamp().max(1) as u64;
        for detail in current {
            let key = format!("{prefix}{detail}");
            if table.get(key.as_str())?.is_none() {
                table.insert(key.as_str(), first_seen)?;
            }
        }
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// The warning on this key, if it has not expired at `now`.
    pub fn active_warned_key(
        &self,
        room_owner: &str,
        key_or_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<WarnedKeyRecord>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(WARNED_KEYS)?;
        let value = table.get(member_key(room_owner, key_or_id).as_str())?;
        let record: Option<WarnedKeyRecord> = value
            .as_ref()
            .map(|entry| serde_json::from_slice(entry.value()).context("invalid warned key record"))
            .transpose()?;
        Ok(record.filter(|r| r.expires_at > now))
    }

    pub fn schedule_low_severity(&self, pending: &PendingLowSeverity) -> Result<bool> {
        let key = event_key(&pending.room_owner, &pending.target_message_id);
        let encoded = serde_json::to_vec(pending)?;
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        if table.get(key.as_str())?.is_some() {
            return Ok(false);
        }
        let mut unreadable = 0usize;
        let mut superseded = Vec::new();
        for entry in table.iter()? {
            let (existing_key, value) = entry?;
            // Skipped for the same reason as the scan in `claim_due_low_severity`,
            // but NOT with the same consequence, and the difference matters.
            //
            // There, skipping drops that one queued action, which is what the
            // grace period expiring already does. HERE, the cost lands on a
            // different event entirely: this scan is the per-member,
            // per-warning-group dedup, so skipping an unreadable record can let a
            // SECOND action be queued for a member who already has one
            // outstanding, and they get corrected twice.
            //
            // Still the right trade. The alternative is refusing to queue
            // anything for anyone while one bad record exists, which is the stall
            // this change exists to remove, and it under-moderates the whole room
            // rather than over-correcting one member. But it is not free, so it is
            // counted, and summarised once after the scan, rather than left silent.
            //
            // NARROWER THAN IT LOOKS, and this correction is worth keeping. The
            // rollback case that motivates the claim-scan change CANNOT reach
            // here: a record only blocks dedup while `completed_at` is None, and
            // `completed_at` is set at the same moment as `outcome` (see
            // `claim_due_low_severity`), so a dedup-blocking record has
            // `outcome: null` and contains no enum variant to fail on. Reaching
            // this needs real corruption, not a version skew. An earlier version
            // of this comment cited rollback and was wrong.
            let Ok(existing) = serde_json::from_slice::<PendingLowSeverity>(value.value()) else {
                unreadable += 1;
                continue;
            };
            if existing.room_owner != pending.room_owner
                || existing.target_member_id != pending.target_member_id
                || existing.cancelled_by_member_id.is_some()
                || existing.completed_at.is_some()
            {
                continue;
            }
            // A nudge never waits beside a warning, whichever came first and
            // whatever either is for. It must not turn the warning away, nor go
            // out first and take the room-wide slot, which can keep the warning
            // waiting until it is stale. Once the warning is claimed the cooldown
            // would hold the nudge anyway.
            match (existing.action, pending.action) {
                (LowSeverityAction::Nudge, LowSeverityAction::FormalWarning) => {
                    superseded.push((existing_key.value().to_owned(), existing.decision_id));
                }
                (LowSeverityAction::FormalWarning, LowSeverityAction::Nudge) => return Ok(false),
                _ if warning_group(existing.category) == warning_group(pending.category) => {
                    return Ok(false)
                }
                _ => {}
            }
        }
        if unreadable > 0 {
            // ONE summary per call, AFTER the scan. An earlier version sat inside
            // the loop, so it fired once per readable entry seen after the first
            // bad one, and did not fire at all when the bad record was the last
            // thing iterated. That second case is exactly what this change's own
            // residual test constructs, so the promise that a duplicate would be
            // explainable from the journal was false in the one scenario anyone
            // would actually look at.
            tracing::warn!(
                unreadable,
                member_id = %pending.target_member_id,
                "scheduling while some pending records are unreadable; the per-member dedup could not see them"
            );
        }
        // Removed rather than marked with an outcome of its own: an older binary
        // could not read a new `LowSeverityOutcome` after a rollback.
        for (nudge_key, _) in &superseded {
            table.remove(nudge_key.as_str())?;
        }
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        for (_, decision_id) in &superseded {
            tracing::info!(
                decision_id = %decision_id,
                member_id = %pending.target_member_id,
                warning_decision_id = %pending.decision_id,
                "queued nudge dropped unposted: the member is now due a warning"
            );
        }
        Ok(true)
    }

    /// Cancel only when a locally configured moderator authored an authenticated
    /// reply to the exact target message. Nicknames and preview text are ignored.
    pub fn cancel_if_handled_by_moderator(
        &self,
        room_owner: &str,
        reply_target_message_id: &str,
        responder_member_id: &str,
        moderator_member_ids: &[String],
    ) -> Result<bool> {
        if !moderator_member_ids
            .iter()
            .any(|member| member == responder_member_id)
        {
            return Ok(false);
        }
        let key = event_key(room_owner, reply_target_message_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        let existing = table.get(key.as_str())?;
        let Some(value) = existing.as_ref() else {
            return Ok(false);
        };
        let mut pending: PendingLowSeverity = serde_json::from_slice(value.value())?;
        drop(existing);
        pending.cancelled_by_member_id = Some(responder_member_id.to_owned());
        let encoded = serde_json::to_vec(&pending)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    pub fn due_low_severity(&self, now: DateTime<Utc>) -> Result<Vec<PendingLowSeverity>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(PENDING_LOW_SEVERITY)?;
        let mut due = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let pending: PendingLowSeverity = serde_json::from_slice(value.value())?;
            if pending.cancelled_by_member_id.is_none()
                && pending.completed_at.is_none()
                && pending.execute_after <= now
            {
                due.push(pending);
            }
        }
        Ok(due)
    }

    /// Insert raw bytes into the pending table, to simulate a record this binary
    /// cannot read (a rollback across an added enum variant, or corruption).
    #[cfg(test)]
    pub fn insert_unreadable_pending_for_test(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
            table.insert(key, bytes)?;
        }
        write.commit()?;
        Ok(())
    }

    /// Claim at most one due action transactionally. The claim consumes the
    /// global interval and the member's nudge cooldown before external I/O, and
    /// a claimed action is never claimed again, so a crash cannot post the same
    /// reply twice. Stale queued actions are suppressed.
    ///
    /// `member_interval` holds a nudge after any reply to the member, but a
    /// formal warning only after an earlier warning that still counts (see
    /// `live_warning_since`). A nudge used to hold warnings too: they aged out
    /// unposted and unrecorded, so the model never saw a prior warning and never
    /// escalated to a ban.
    pub fn claim_due_low_severity(
        &self,
        now: DateTime<Utc>,
        current_policy_version: &str,
        global_interval: Duration,
        member_interval: Duration,
        max_age: Duration,
    ) -> Result<Option<PendingLowSeverity>> {
        let write = self.database.begin_write()?;
        let mut pending_table = write.open_table(PENDING_LOW_SEVERITY)?;
        let mut due = Vec::new();
        for entry in pending_table.iter()? {
            let (key, value) = entry?;
            // Skip a record we cannot read rather than aborting the scan.
            //
            // The `?` that used to be here propagated out of the whole function,
            // so ONE unreadable record stalled the entire low-severity queue for
            // every member until someone removed it from the table by hand. That
            // is reachable on a ROLLBACK: a record written with an outcome variant
            // an older binary does not know deserializes fine going forward and
            // not at all going back, and `LowSeverityOutcome` has no catch-all.
            //
            // Skipping is the right failure: an unreadable record is one queued
            // nudge that never fires, which is the same as the grace period
            // expiring. Aborting is every queued action for everyone.
            let pending: PendingLowSeverity = match serde_json::from_slice(value.value()) {
                Ok(pending) => pending,
                Err(error) => {
                    tracing::error!(
                        key = %key.value(),
                        error = %error,
                        "skipping an unreadable pending low-severity record"
                    );
                    continue;
                }
            };
            if pending.cancelled_by_member_id.is_none()
                && pending.completed_at.is_none()
                && pending.execute_after <= now
            {
                due.push((key.value().to_owned(), pending));
            }
        }
        due.sort_by_key(|(_, pending)| pending.execute_after);

        for (key, mut pending) in due {
            if pending.policy_version != current_policy_version {
                pending.completed_at = Some(now);
                pending.outcome = Some(LowSeverityOutcome::SuppressedPolicyChanged);
                let encoded = serde_json::to_vec(&pending)?;
                pending_table.insert(key.as_str(), encoded.as_slice())?;
                continue;
            }
            if pending.created_at < now - max_age {
                // Logged because nothing else is: the reply is dropped without
                // ever being posted, usually because the action cooldowns below
                // held it until it aged out. A member's second
                // nudge vanished this way and the journal showed it queued and
                // then nothing at all.
                tracing::info!(
                    decision_id = %pending.decision_id,
                    member_id = %pending.target_member_id,
                    action = ?pending.action,
                    category = ?pending.category,
                    "queued reply dropped unposted: older than max_pending_action_age \
                     (held by the action cooldowns, or queued across downtime)"
                );
                pending.completed_at = Some(now);
                pending.outcome = Some(LowSeverityOutcome::SuppressedStale);
                let encoded = serde_json::to_vec(&pending)?;
                pending_table.insert(key.as_str(), encoded.as_slice())?;
                continue;
            }

            let mut limits = write.open_table(ACTION_LIMITS)?;
            let global_key = format!("{}:global", pending.room_owner);
            let member_key = format!("{}:member:{}", pending.room_owner, pending.target_member_id);
            let global_last = read_action_limit(&limits, &global_key)?;
            let member_held = match pending.action {
                LowSeverityAction::Nudge => read_action_limit(&limits, &member_key)?
                    .is_some_and(|last| last > now - member_interval),
                LowSeverityAction::FormalWarning => live_warning_since(
                    &write.open_table(WARNINGS)?,
                    &pending.room_owner,
                    &pending.target_member_id,
                    now - member_interval,
                    now,
                )?,
            };
            if member_held || global_last.is_some_and(|last| last > now - global_interval) {
                drop(limits);
                continue;
            }
            let limit = serde_json::to_vec(&ActionLimitRecord {
                last_action_at: now,
                provisional: false,
                marker: None,
            })?;
            limits.insert(global_key.as_str(), limit.as_slice())?;
            limits.insert(member_key.as_str(), limit.as_slice())?;
            drop(limits);

            pending.completed_at = Some(now);
            pending.outcome = Some(LowSeverityOutcome::Claimed);
            let encoded = serde_json::to_vec(&pending)?;
            pending_table.insert(key.as_str(), encoded.as_slice())?;
            drop(pending_table);
            write.commit()?;
            return Ok(Some(pending));
        }
        drop(pending_table);
        write.commit()?;
        Ok(None)
    }

    pub fn complete_low_severity(
        &self,
        pending: &PendingLowSeverity,
        outcome: LowSeverityOutcome,
        now: DateTime<Utc>,
    ) -> Result<()> {
        anyhow::ensure!(
            matches!(
                outcome,
                LowSeverityOutcome::Sent
                    | LowSeverityOutcome::Failed
                    | LowSeverityOutcome::SuppressedChangedOrDeleted
                    | LowSeverityOutcome::SuppressedNicknameChanged
            ),
            "invalid terminal low-severity outcome"
        );
        let key = event_key(&pending.room_owner, &pending.target_message_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        let existing = table
            .get(key.as_str())?
            .context("pending action disappeared")?;
        let mut stored: PendingLowSeverity = serde_json::from_slice(existing.value())?;
        drop(existing);
        anyhow::ensure!(
            stored.outcome == Some(LowSeverityOutcome::Claimed),
            "action was not claimed"
        );
        stored.outcome = Some(outcome);
        stored.completed_at = Some(now);
        let encoded = serde_json::to_vec(&stored)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }
}

impl ModerationState {
    /// The invitation `member` was last sent to `off_topic_room`, if any.
    pub fn off_topic_invite(
        &self,
        room_owner: &str,
        off_topic_room: &str,
        member: &str,
    ) -> Result<Option<OffTopicInvite>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(OFF_TOPIC_INVITES)?;
        let key = off_topic_invite_key(room_owner, off_topic_room, member);
        let Some(value) = table.get(key.as_str())? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(value.value())?))
    }

    /// Record the invitation `member` was just sent to `off_topic_room`,
    /// replacing any earlier one.
    pub fn record_off_topic_invite(
        &self,
        room_owner: &str,
        off_topic_room: &str,
        member: &str,
        invite: &OffTopicInvite,
    ) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(OFF_TOPIC_INVITES)?;
        let encoded = serde_json::to_vec(invite)?;
        table.insert(
            off_topic_invite_key(room_owner, off_topic_room, member).as_str(),
            encoded.as_slice(),
        )?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Add one invitation attempt to `member`'s record, read and written in a
    /// single transaction so that a removal sweep taking heads-ups meanwhile is
    /// not undone by writing back an earlier read: the heads-up (if any) is
    /// appended, and `confirmed_at` (if the card was confirmed sent) replaces
    /// `invited_at`.
    pub fn add_off_topic_invite_attempt(
        &self,
        room_owner: &str,
        off_topic_room: &str,
        member: &str,
        heads_up_message_id: Option<String>,
        confirmed_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let key = off_topic_invite_key(room_owner, off_topic_room, member);
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(OFF_TOPIC_INVITES)?;
            // An unreadable record is refused rather than replaced, so the
            // heads-up IDs it may hold are not lost.
            let mut invite: OffTopicInvite = match table.get(key.as_str())? {
                Some(value) => serde_json::from_slice(value.value())
                    .context("unreadable off-topic invitation record")?,
                None => OffTopicInvite::default(),
            };
            invite.heads_up_message_ids.extend(heads_up_message_id);
            if confirmed_at.is_some() {
                invite.invited_at = confirmed_at;
            }
            let encoded = serde_json::to_vec(&invite)?;
            table.insert(key.as_str(), encoded.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Take the heads-ups announcing removed members' invitations, marking each
    /// taken in the same transaction so it is deleted once.
    pub fn take_off_topic_heads_ups_for(
        &self,
        room_owner: &str,
        off_topic_room: &str,
        is_removed: impl Fn(&str) -> bool,
    ) -> Result<Vec<(String, String)>> {
        let prefix = off_topic_invite_key(room_owner, off_topic_room, "");
        let write = self.database.begin_write()?;
        let mut taken = Vec::new();
        {
            let mut table = write.open_table(OFF_TOPIC_INVITES)?;
            let mut updates = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let Some(member) = key.value().strip_prefix(prefix.as_str()) else {
                    continue;
                };
                if !is_removed(member) {
                    continue;
                }
                // One unreadable record must not stop every other member's
                // heads-up from being taken down.
                let mut invite: OffTopicInvite = match serde_json::from_slice(value.value()) {
                    Ok(invite) => invite,
                    Err(error) => {
                        tracing::error!(%error, member, "unreadable off-topic invitation record; skipped");
                        continue;
                    }
                };
                if invite.heads_up_message_ids.is_empty() {
                    continue;
                }
                for id in std::mem::take(&mut invite.heads_up_message_ids) {
                    taken.push((member.to_owned(), id));
                }
                updates.push((key.value().to_owned(), serde_json::to_vec(&invite)?));
            }
            for (key, encoded) in updates {
                table.insert(key.as_str(), encoded.as_slice())?;
            }
        }
        write.commit()?;
        Ok(taken)
    }

    /// Until when off-topic invitations to `off_topic_room` are paused after a
    /// definite failure, if they are.
    pub fn off_topic_invite_paused_until(
        &self,
        room_owner: &str,
        off_topic_room: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(OFF_TOPIC_INVITE_PAUSES)?;
        let key = event_key(room_owner, off_topic_room);
        let Some(value) = table.get(key.as_str())? else {
            return Ok(None);
        };
        Ok(Some(
            DateTime::parse_from_rfc3339(value.value())?.with_timezone(&Utc),
        ))
    }

    /// Pause off-topic invitations to `off_topic_room` until `until`.
    pub fn pause_off_topic_invites(
        &self,
        room_owner: &str,
        off_topic_room: &str,
        until: DateTime<Utc>,
    ) -> Result<()> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(OFF_TOPIC_INVITE_PAUSES)?;
        table.insert(
            event_key(room_owner, off_topic_room).as_str(),
            until.to_rfc3339().as_str(),
        )?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Record the ID of a reply the moderator has just posted for `pending`.
    pub fn record_low_severity_reply(
        &self,
        pending: &PendingLowSeverity,
        reply_message_id: &str,
    ) -> Result<()> {
        let key = event_key(&pending.room_owner, &pending.target_message_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        let existing = table
            .get(key.as_str())?
            .context("pending action disappeared")?;
        let mut stored: PendingLowSeverity = serde_json::from_slice(existing.value())?;
        drop(existing);
        stored.reply_message_id = Some(reply_message_id.to_owned());
        let encoded = serde_json::to_vec(&stored)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Take the moderator's reply to `target_message_id` for retraction, if one
    /// was posted and has not already been taken.
    ///
    /// Marks it taken in the same transaction, so a delete event and a roster
    /// read racing each other retract it once.
    pub fn take_low_severity_reply(
        &self,
        room_owner: &str,
        target_message_id: &str,
        target_author_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<String>> {
        let key = event_key(room_owner, target_message_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        let existing = table.get(key.as_str())?;
        let Some(value) = existing.as_ref() else {
            return Ok(None);
        };
        let mut stored: PendingLowSeverity = serde_json::from_slice(value.value())?;
        drop(existing);
        let Some(reply) = stored.reply_message_id.clone() else {
            return Ok(None);
        };
        // A delete event names the deleted message's author, and only the
        // author can delete a River message, so this always matches today. It
        // is kept so that a reply is never taken for an event about some other
        // member's message, whatever produced the event.
        if stored.reply_retracted_at.is_some() || stored.target_member_id != target_author_id {
            return Ok(None);
        }
        stored.reply_retracted_at = Some(now);
        let encoded = serde_json::to_vec(&stored)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(Some(reply))
    }

    /// Take every not-yet-retracted moderator reply whose target's author
    /// `is_removed`, for retraction, and close any still-queued reply to them
    /// unposted. Returns `(member_id, reply_id)` pairs of posted replies.
    ///
    /// Used when members leave the room by a ban. River sweeps a banned
    /// member's messages out of the room state without emitting a delete
    /// event, so the stream never says the target is gone; the caller learns it
    /// from a ban it performed itself or from the room's recorded bans.
    pub fn take_low_severity_replies_for(
        &self,
        room_owner: &str,
        is_removed: impl Fn(&str) -> bool,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, String)>> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_LOW_SEVERITY)?;
        let mut taken = Vec::new();
        let mut updates = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            // Unreadable records are skipped, as in the claim scan: one bad
            // record must not stop every other reply from being retracted.
            let Ok(mut stored) = serde_json::from_slice::<PendingLowSeverity>(value.value()) else {
                continue;
            };
            if stored.room_owner != room_owner
                || stored.reply_retracted_at.is_some()
                || !is_removed(&stored.target_member_id)
            {
                continue;
            }
            let Some(reply) = stored.reply_message_id.clone() else {
                // Still queued: a ban sweeps the target without a delete
                // event, so the preflight would find it current and post a
                // reply to a message that is gone. Close it unposted.
                if stored.completed_at.is_none() && stored.cancelled_by_member_id.is_none() {
                    stored.completed_at = Some(now);
                    stored.outcome = Some(LowSeverityOutcome::SuppressedChangedOrDeleted);
                    updates.push((key.value().to_owned(), serde_json::to_vec(&stored)?));
                }
                continue;
            };
            stored.reply_retracted_at = Some(now);
            taken.push((stored.target_member_id.clone(), reply));
            updates.push((key.value().to_owned(), serde_json::to_vec(&stored)?));
        }
        for (key, encoded) in updates {
            table.insert(key.as_str(), encoded.as_slice())?;
        }
        drop(table);
        write.commit()?;
        Ok(taken)
    }

    /// Remove and return every same-name deadline whose member `is_removed`
    /// says was banned. A banned member has nothing left to enforce, and the
    /// caller retracts any notice still standing (it would otherwise stay up
    /// until the deadline found the member gone).
    pub fn take_name_deadlines_for(
        &self,
        room_owner: &str,
        is_removed: impl Fn(&str) -> bool,
    ) -> Result<Vec<PendingImpersonation>> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(PENDING_IMPERSONATION)?;
        let mut taken = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let Ok(pending) = serde_json::from_slice::<PendingImpersonation>(value.value()) else {
                continue;
            };
            if pending.room_owner == room_owner && is_removed(&pending.member_id) {
                taken.push((key.value().to_owned(), pending));
            }
        }
        for (key, _) in &taken {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(taken.into_iter().map(|(_, pending)| pending).collect())
    }
}

impl ModerationState {
    /// Reserve a name notice. Returns `false`, writing nothing, when the
    /// member already has one, so concurrent messages produce one notice.
    pub fn reserve_name_notice(&self, notice: &NameNotice) -> Result<bool> {
        let key = member_key(&notice.room_owner, &notice.member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(NAME_NOTICES)?;
        if table.get(key.as_str())?.is_some() {
            return Ok(false);
        }
        let encoded = serde_json::to_vec(notice)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    /// Overwrite the member's notice, only if it is still the same one
    /// (same `noticed_at`). Returns `false` when it was closed meanwhile.
    pub fn update_name_notice(&self, notice: &NameNotice) -> Result<bool> {
        let key = member_key(&notice.room_owner, &notice.member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(NAME_NOTICES)?;
        let same = match table.get(key.as_str())? {
            Some(value) => {
                serde_json::from_slice::<NameNotice>(value.value())?.noticed_at == notice.noticed_at
            }
            None => false,
        };
        if !same {
            return Ok(false);
        }
        let encoded = serde_json::to_vec(notice)?;
        table.insert(key.as_str(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(true)
    }

    pub fn name_notice(&self, room_owner: &str, member_id: &str) -> Result<Option<NameNotice>> {
        let key = member_key(room_owner, member_id);
        let read = self.database.begin_read()?;
        let table = read.open_table(NAME_NOTICES)?;
        let value = table.get(key.as_str())?;
        value
            .map(|value| serde_json::from_slice(value.value()))
            .transpose()
            .map_err(Into::into)
    }

    /// Remove the member's notice if it is still the one identified by
    /// `noticed_at`, returning it. Whichever caller removes it owns retracting
    /// it, so a notice is never retracted twice.
    pub fn take_name_notice(
        &self,
        room_owner: &str,
        member_id: &str,
        noticed_at: DateTime<Utc>,
    ) -> Result<Option<NameNotice>> {
        let key = member_key(room_owner, member_id);
        let write = self.database.begin_write()?;
        let mut table = write.open_table(NAME_NOTICES)?;
        let existing: Option<NameNotice> = table
            .get(key.as_str())?
            .map(|value| serde_json::from_slice(value.value()))
            .transpose()?;
        let Some(existing) = existing.filter(|notice| notice.noticed_at == noticed_at) else {
            return Ok(None);
        };
        table.remove(key.as_str())?;
        drop(table);
        write.commit()?;
        Ok(Some(existing))
    }

    /// Remove and return every notice matching `matches`, for retraction.
    pub fn take_name_notices_where(
        &self,
        room_owner: &str,
        matches: impl Fn(&NameNotice) -> bool,
    ) -> Result<Vec<NameNotice>> {
        let write = self.database.begin_write()?;
        let mut table = write.open_table(NAME_NOTICES)?;
        let mut taken = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let Ok(notice) = serde_json::from_slice::<NameNotice>(value.value()) else {
                continue;
            };
            if notice.room_owner == room_owner && matches(&notice) {
                taken.push((key.value().to_owned(), notice));
            }
        }
        for (key, _) in &taken {
            table.remove(key.as_str())?;
        }
        drop(table);
        write.commit()?;
        Ok(taken.into_iter().map(|(_, notice)| notice).collect())
    }

    /// Reserve the room's single slot for posting a name notice, at most one
    /// per `interval`. A notice threatens removal, so a wave of joiners with
    /// bad names must not turn into a wave of threats. Returns `false`,
    /// writing nothing, while the previous notice is too recent.
    pub fn claim_name_notice_slot(
        &self,
        room_owner: &str,
        now: DateTime<Utc>,
        interval: Duration,
    ) -> Result<bool> {
        let write = self.database.begin_write()?;
        let mut limits = write.open_table(ACTION_LIMITS)?;
        let key = format!("{room_owner}:name-notice");
        if read_action_limit(&limits, &key)?.is_some_and(|last| last > now - interval) {
            return Ok(false);
        }
        let limit = serde_json::to_vec(&ActionLimitRecord {
            last_action_at: now,
            provisional: false,
            marker: None,
        })?;
        limits.insert(key.as_str(), limit.as_slice())?;
        drop(limits);
        write.commit()?;
        Ok(true)
    }
}

fn read_action_limit(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<DateTime<Utc>>> {
    table
        .get(key)?
        .map(|entry| {
            serde_json::from_slice::<ActionLimitRecord>(entry.value())
                .map(|record| record.last_action_at)
                .context("invalid action limit record")
        })
        .transpose()
}

/// Whether the member was warned after `since`, for anything, and the warning is
/// still in force at `now`.
///
/// Read from the warnings themselves, not from when one was last claimed: a
/// warning that was never posted, was cleared as unseen or has expired is not
/// shown to the model, and holding the next one for it would hide the member's
/// repeats from the ban decision.
fn live_warning_since(
    warnings: &impl ReadableTable<&'static str, &'static [u8]>,
    room_owner: &str,
    member_id: &str,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool> {
    let prefix = format!("{room_owner}:{member_id}:");
    for entry in warnings.range(prefix.as_str()..)? {
        let (key, value) = entry?;
        if !key.value().starts_with(prefix.as_str()) {
            break;
        }
        match serde_json::from_slice::<WarningRecord>(value.value()) {
            Ok(warning)
                if warning.warned_at > since
                    && warning.warned_at <= now
                    && warning.expires_at >= now =>
            {
                return Ok(true)
            }
            Ok(_) => {}
            // Skipped, as an unreadable queued reply is: an error here would
            // stall the queue for every member.
            Err(error) => tracing::error!(
                key = %key.value(),
                error = %error,
                "skipping an unreadable warning record"
            ),
        }
    }
    Ok(false)
}

fn off_topic_invite_key(room: &str, off_topic_room: &str, member: &str) -> String {
    format!("{room}:{off_topic_room}:{member}")
}

/// Attaches the author key stored for `key` (the dedicated table, then the
/// mentions row) and the spans stored for it to `message`: none for a message
/// recorded before spans were kept, for a row stored for different content (the
/// message was edited while spans were not being kept), or for a row that does
/// not decode (logged once). Never an error: the spans are only an aid to
/// judging the text, and a bad row must not stop moderation.
fn attach_mentions(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    author_keys: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
    message: &mut VerifiedMessage,
) {
    // The author key lives in its own table for every message recorded since
    // it was added; the mentions row carries it only for a message that has
    // mention spans. Read both, so a message reloaded for context keeps the
    // key it was signed with.
    if let Ok(Some(row)) = author_keys.get(key) {
        if let Ok((content_hash, author_key)) =
            serde_json::from_slice::<(String, String)>(row.value())
        {
            if content_hash == message.content_hash() {
                message.author_verifying_key = Some(author_key);
            }
        }
    }
    let Ok(Some(value)) = table.get(key) else {
        return;
    };
    match serde_json::from_slice::<StoredMentions>(value.value()) {
        Ok(row) if row.content_hash == message.content_hash() => {
            message.mentions = Some(row.spans);
            if message.author_verifying_key.is_none() {
                message.author_verifying_key = row.author_verifying_key;
            }
        }
        Ok(_) => {}
        Err(error) => {
            use std::sync::atomic::{AtomicBool, Ordering};
            static NOTED: AtomicBool = AtomicBool::new(false);
            if !NOTED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    error = %error,
                    "a stored mention-spans row did not decode; judging that message unmasked"
                );
            }
        }
    }
}

/// What `MENTIONS` holds for a message. If message records are ever pruned,
/// prune this table with them.
#[derive(Serialize, Deserialize)]
struct StoredMentions {
    content_hash: String,
    spans: Vec<crate::event::MentionSpan>,
    author_verifying_key: Option<String>,
}

fn event_key(room: &str, message: &str) -> String {
    format!("{room}:{message}")
}

/// What the `PENDING_TIMESTAMP` keys of all reactions on `message` start with.
fn reaction_key_prefix(room: &str, message: &str) -> String {
    format!("{}:reaction:", event_key(room, message))
}

/// The `PENDING_TIMESTAMP` key of `pending`. A reaction belongs to the member
/// who set it, not to the message's author, so it has a key of its own per
/// reactor; every other offence is the author's and is keyed by the message.
fn pending_key(pending: &PendingTimestampEnforcement) -> String {
    if pending.reason == SelfDeleteReason::BadReaction {
        let prefix = reaction_key_prefix(&pending.room_owner, &pending.target_message_id);
        format!("{prefix}{}", pending.member_id)
    } else {
        event_key(&pending.room_owner, &pending.target_message_id)
    }
}

/// Move reaction records written before reactions had their own key
/// (`pending_key`) to it; nothing would find them under the old one. A record
/// that does not decode is left for the sweep to report: it must not stop the
/// service from starting.
fn rekey_pending_reactions(table: &mut redb::Table<'_, &str, &[u8]>) -> Result<()> {
    let mut moved = Vec::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        let Ok(pending) = serde_json::from_slice::<PendingTimestampEnforcement>(value.value())
        else {
            continue;
        };
        let new_key = pending_key(&pending);
        if key.value() != new_key {
            moved.push((key.value().to_owned(), new_key, value.value().to_vec()));
        }
    }
    for (old_key, new_key, value) in moved {
        table.remove(old_key.as_str())?;
        table.insert(new_key.as_str(), value.as_slice())?;
    }
    Ok(())
}

/// The ban marker in `room` for `member_id` (a short id), whatever key it is
/// stored under. Scans the room's markers, which are few.
fn find_marker<T: ReadableTable<&'static str, &'static [u8]>>(
    table: &T,
    room: &str,
    member_id: &str,
) -> Result<Option<(String, PendingBan)>> {
    let prefix = format!("{room}:");
    for entry in table.range(prefix.as_str()..)? {
        let (key, value) = entry?;
        if !key.value().starts_with(prefix.as_str()) {
            break;
        }
        let pending: PendingBan = match serde_json::from_slice(value.value()) {
            Ok(pending) => pending,
            Err(_) => continue,
        };
        if pending.member_id == member_id {
            return Ok(Some((key.value().to_string(), pending)));
        }
    }
    Ok(None)
}

fn member_key(room: &str, member: &str) -> String {
    format!("{room}:{member}")
}

/// Deliberately NOT keyed by `POLICY_VERSION`.
///
/// It used to be, which meant every prompt reword silently reset every
/// member's escalation history: a lookup under the new version missed, so
/// `prior_category_observations` read 0 and everyone became a first
/// offender again. Live state carried rows under v2, v5, v6, v7 and v8, of
/// which exactly one was readable by the running binary.
///
/// Nothing ever justified that coupling -- the constant was in scope and the
/// key needed a prefix. A member's conduct history is a fact about the
/// member, not about which wording of the prompt happened to observe it.
fn observation_key(room: &str, member: &str, category: Category) -> String {
    format!("{}:{}:{}", room, member, warning_group(category))
}

fn warning_key(room: &str, member: &str, category: Category) -> String {
    format!("{}:{}:{}", room, member, warning_group(category))
}

/// Which of a member's warnings a new finding counts as a repeat of.
///
/// This is the category's own name. It used to be a separate 12-value taxonomy
/// mapped by hand from the 22 categories -- a third list of what the moderator
/// polices, maintained alongside the enum and the prompt, free to drift from
/// both. Collapsing the categories to the prompt's own clauses removed the
/// reason for it to exist: the categories are now already at the granularity a
/// repeat is judged at.
///
/// `Nsfw` still shares `OffTopic`'s group for storage and queue dedup, so a
/// member cannot hold one live warning of each and a second finding in the
/// pair does not queue a second reply. Since the off-topic rule change the MODEL is shown the
/// warning's own category instead (`build_payload`): the prompt bans carrying
/// on after an off_topic warning, and the group would have shown an nsfw
/// warning, a nickname one included, as that. An nsfw warning is still history
/// the model weighs; it is just not the off_topic warning the ban step names.
///
/// One-time cost of the rename: a warning written under an old group name is
/// not found by a lookup under the new one, so it stops counting as a repeat.
/// Exactly one warning was live when this shipped (a `conduct` finding from
/// 2026-08-29T07:01Z, expiring 24h later), and the failure is lenient -- the
/// member reads as unwarned rather than as more warned than they are.
pub fn warning_group(category: Category) -> &'static str {
    match category {
        Category::Nsfw => Category::OffTopic.wire(),
        other => other.wire(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ModerationState {
        /// `context` of a message of "room" that is still in its history.
        fn context_of(&self, id: &str, room: usize, author: usize) -> Result<Vec<VerifiedMessage>> {
            let history = self.room_history("room")?;
            let current = history.iter().find(|m| m.message_id == id);
            self.context(current.expect("in the history"), room, author)
        }
    }

    /// No log message in this file may carry a run of stray spaces.
    ///
    /// `cargo fmt` collapses a `\`-continued string literal onto one line and
    /// KEEPS the source indentation inside the quotes, so a message that looked
    /// fine in the editor reaches the journal with a gap in the middle of a
    /// sentence. That happened three separate times in one day's work here, each
    /// time in an operator-facing line, each time caught by eye rather than by
    /// anything automatic. This is the automatic thing.
    #[test]
    fn log_messages_do_not_contain_collapsed_indentation() {
        let source = include_str!("state.rs");
        for (number, line) in source.lines().enumerate() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with('"') {
                continue;
            }
            assert!(
                !trimmed.contains("   "),
                "line {} looks like a `cargo fmt`-collapsed continuation with the source \
                 indentation baked into the string: {trimmed}",
                number + 1
            );
        }
    }

    /// KNOWN RESIDUAL, pinned so it is a decision rather than a surprise.
    ///
    /// The dedup scan skips a record it cannot read, so it cannot see that the
    /// member already has an action outstanding, and a second one is queued. The
    /// member is corrected twice.
    ///
    /// This is accepted: the alternative is refusing to queue anything for anyone
    /// while one bad record exists, which under-moderates the whole room rather
    /// than over-correcting one member.
    ///
    /// Note what this test does NOT show. It injects arbitrary corruption. The
    /// rollback scenario that motivates the sibling change cannot produce this
    /// state, because a record only blocks dedup while it is unclaimed, and an
    /// unclaimed record has `outcome: null` with no enum variant to fail on. So
    /// the residual is real but needs genuine corruption to reach. `schedule_low_severity` logs a warning
    /// naming the member when it happens, so the duplicate is explainable from the
    /// journal. If this test ever fails, someone has made the dedup stricter and
    /// should check they have not reintroduced the stall.
    #[test]
    fn an_unreadable_record_makes_the_dedup_blind_and_that_is_known() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();

        let mut first = PendingLowSeverity {
            policy_version: "v1".to_owned(),
            decision_id: "d1".to_owned(),
            room_owner: "room".to_owned(),
            target_message_id: "m1".to_owned(),
            target_member_id: "MEMBER01".to_owned(),
            classified_content_hash: "h1".to_owned(),
            classified_nickname: String::new(),
            display_nickname: String::new(),
            about_nickname: false,
            action: LowSeverityAction::Nudge,
            category: Category::OffTopic,
            created_at: Utc::now(),
            execute_after: Utc::now(),
            cancelled_by_member_id: None,
            completed_at: None,
            outcome: None,
            reply_message_id: None,
            reply_retracted_at: None,
        };
        assert!(state.schedule_low_severity(&first).unwrap());

        // A second action for the same member and warning group is refused while
        // the first is readable.
        let mut second = first.clone();
        second.decision_id = "d2".to_owned();
        second.target_message_id = "m2".to_owned();
        assert!(
            !state.schedule_low_severity(&second).unwrap(),
            "the dedup must refuse a duplicate while it can SEE the first"
        );

        // Make the first unreadable, as a rollback across an added outcome
        // variant would. Now the dedup is blind and the duplicate goes through.
        first.target_message_id = "m1".to_owned();
        state
            .insert_unreadable_pending_for_test("room:m1", br#"{"outcome":"from_the_future"}"#)
            .unwrap();
        assert!(
            state.schedule_low_severity(&second).unwrap(),
            "this is the accepted residual: an unreadable record hides the duplicate"
        );
    }

    /// One unreadable record must not stall the queue for everyone else.
    ///
    /// The scan used `?`, so a single record this binary cannot deserialize
    /// aborted the whole claim and every queued nudge stopped firing, for every
    /// member, until someone removed it by hand. That is reachable on a rollback:
    /// an outcome variant written by a newer binary does not deserialize on an
    /// older one, and `LowSeverityOutcome` has no catch-all.
    #[test]
    fn an_unreadable_pending_record_does_not_stall_the_queue() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();

        state
            .insert_unreadable_pending_for_test("room:corrupt", br#"{"outcome":"from_the_future"}"#)
            .unwrap();

        let mut good = PendingLowSeverity {
            policy_version: "v1".to_owned(),
            decision_id: "d".to_owned(),
            room_owner: "room".to_owned(),
            target_message_id: "m1".to_owned(),
            target_member_id: "MEMBER01".to_owned(),
            classified_content_hash: "hash".to_owned(),
            classified_nickname: String::new(),
            display_nickname: String::new(),
            about_nickname: false,
            action: LowSeverityAction::Nudge,
            category: Category::OffTopic,
            created_at: Utc::now(),
            execute_after: Utc::now() - Duration::seconds(1),
            cancelled_by_member_id: None,
            completed_at: None,
            outcome: None,
            reply_message_id: None,
            reply_retracted_at: None,
        };
        good.execute_after = Utc::now() - Duration::seconds(1);
        state.schedule_low_severity(&good).unwrap();

        let claimed = state
            .claim_due_low_severity(
                Utc::now(),
                "v1",
                Duration::seconds(0),
                Duration::seconds(0),
                Duration::hours(1),
            )
            .expect("an unreadable record must not abort the scan")
            .expect("the readable due action must still be claimable");
        assert_eq!(claimed.target_message_id, "m1");
    }
    use chrono::TimeZone;
    use tempfile::tempdir;

    fn at(second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, 25, 12, 0, second).unwrap()
    }

    /// Counting must not be a write. A recorded observation escalates the
    /// member's NEXT nudge into a formal warning, so a classification the system
    /// declined to act on must leave no mark. Two members were
    /// marked by verdicts that replayed as `allow` 3/3.
    /// A member's conduct history must not be keyed by the prompt version.
    ///
    /// It was, until and nothing said so: `observation_key` simply
    /// took `POLICY_VERSION` because the constant was in scope. The effect was
    /// that rewording the prompt reset every member's escalation history --
    /// live state carried rows under v2, v5, v6, v7 and v8, of which exactly
    /// one was readable by the running binary.
    ///
    /// This asserts the key's exact shape rather than "it works", because the
    /// failure mode is silent: a versioned key still reads and writes fine, it
    /// just never finds what the previous version wrote.
    #[test]
    fn observation_key_is_not_versioned() {
        let key = observation_key("room", "member", Category::OffTopic);
        assert_eq!(key, "room:member:off_topic");
        assert!(
            !key.contains("policy-v"),
            "observation key must not embed the prompt version: {key}"
        );

        // The consequence, stated as behaviour: two categories in the same
        // warning group share a key, and nothing else may partition it.
        assert_eq!(
            observation_key("room", "member", Category::Nsfw),
            observation_key("room", "member", Category::OffTopic),
            "Nsfw and OffTopic share the topic group, so they share a key"
        );
    }

    #[test]
    fn counting_observations_does_not_record_one() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let window = Duration::hours(24);

        for _ in 0..5 {
            let seen = state
                .policy_observation_count("room", "member", Category::OffTopic, at(0), window)
                .unwrap();
            assert_eq!(seen, 0, "counting must never accumulate");
        }

        // The explicit write is what moves the count, and it still reports the
        // count as it stood BEFORE this observation.
        let prior = state
            .record_policy_observation("room", "member", Category::OffTopic, at(1), window)
            .unwrap();
        assert_eq!(prior, 0);
        assert_eq!(
            state
                .policy_observation_count("room", "member", Category::OffTopic, at(2), window)
                .unwrap(),
            1
        );

        // Categories are tracked separately, so an off-topic mark must not
        // escalate an unrelated incivility finding.
        assert_eq!(
            state
                .policy_observation_count("room", "member", Category::Hostility, at(2), window)
                .unwrap(),
            0
        );
    }

    /// Observations outside the window are not counted, so a mark cannot
    /// escalate a member indefinitely.
    #[test]
    fn observation_count_ignores_entries_outside_the_window() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        state
            .record_policy_observation(
                "room",
                "member",
                Category::OffTopic,
                at(0),
                Duration::hours(24),
            )
            .unwrap();
        let long_after = at(0) + Duration::hours(48);
        assert_eq!(
            state
                .policy_observation_count(
                    "room",
                    "member",
                    Category::OffTopic,
                    long_after,
                    Duration::hours(24)
                )
                .unwrap(),
            0
        );
    }

    /// A wrongly-set clock dates EVERY message ahead. Keying the reservation on
    /// the message alone produced one public warning per message -- USERAL22 got
    /// two 45 seconds apart. One deadline per member is enough,
    /// because the ban that follows sweeps all their messages anyway.
    /// Compliance must be actionable the moment it happens. Taking the record
    /// both hands it to the caller AND removes it, so the deadline sweep cannot
    /// afterwards ban someone who already complied.
    #[test]
    fn taking_an_enforcement_removes_it_so_the_sweep_cannot_double_act() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-1".into()),
            claimed_skew_seconds: 92,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: None,
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&pending).unwrap();

        let taken = state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap()
            .pop();
        assert_eq!(
            taken.expect("record must be returned").warning_message_id,
            Some("notice-1".into()),
            "the caller needs the notice ID to retract it"
        );

        // Gone for the sweep, so a complied-with offence cannot still ban.
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(600))
            .unwrap()
            .is_empty());
        assert!(state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap()
            .pop()
            .is_none());
    }

    /// A reason with an escalation stage (`ban_after: Some`) must not be due
    /// for the FINAL deadline before its escalation deadline (`enforce_after`)
    /// arrives, and once escalated must sit quietly until `ban_after`.
    #[test]
    fn escalation_stage_is_due_before_the_ban_stage_and_not_after() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-1".into()),
            claimed_skew_seconds: 406,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: Some(at(0) + Duration::seconds(240)),
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&pending).unwrap();

        // Not yet due for the escalation warning.
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(119))
            .unwrap()
            .is_empty());

        // Due for escalation at 120s.
        let due = state
            .due_timestamp_enforcements(at(0) + Duration::seconds(120))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert!(!due[0].escalated, "must not already be marked escalated");

        // The sweep escalates it: sterner warning sent, re-armed for the ban.
        let escalated = PendingTimestampEnforcement {
            warning_message_id: Some("notice-2".into()),
            escalated: true,
            enforce_after: at(0) + Duration::seconds(240),
            ..pending.clone()
        };
        assert!(state.advance_timestamp_enforcement(&escalated).unwrap());

        // Quiet in the gap between the two deadlines.
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(150))
            .unwrap()
            .is_empty());

        // Due for the ban at 240s, and still correctly marked escalated with
        // the sterner warning's ID (needed to retract it after the ban).
        let due = state
            .due_timestamp_enforcements(at(0) + Duration::seconds(240))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert!(due[0].escalated);
        assert_eq!(due[0].warning_message_id, Some("notice-2".into()));
    }

    /// If the author complies between the escalation sweep reading the record
    /// and writing the escalated version back, `advance_timestamp_enforcement`
    /// must refuse to resurrect a resolved offence -- otherwise a member who
    /// deleted their message in time could still be banned later at the ban
    /// deadline the resurrection reintroduced.
    #[test]
    fn advancing_a_taken_enforcement_does_not_resurrect_it() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-1".into()),
            claimed_skew_seconds: 406,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: Some(at(0) + Duration::seconds(240)),
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&pending).unwrap();

        // Author complies; the delete-event handler takes (removes) it.
        assert!(state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap()
            .pop()
            .is_some());

        // The sweep, racing against that compliance, tries to advance the
        // stale copy it already had in hand.
        let escalated = PendingTimestampEnforcement {
            escalated: true,
            enforce_after: at(0) + Duration::seconds(240),
            ..pending
        };
        assert!(!state.advance_timestamp_enforcement(&escalated).unwrap());

        // Must still be gone, not resurrected with a ban deadline armed.
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(600))
            .unwrap()
            .is_empty());
    }

    /// A first send slower than the deadline overlaps the repeat of its
    /// notice. Whichever write is out of date is refused, in either order.
    #[test]
    fn advancing_refuses_an_earlier_try_and_never_loses_a_notice() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let record = |resends, notice: Option<&str>| PendingTimestampEnforcement {
            reason: SelfDeleteReason::EmbeddedImage,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: notice.map(str::to_owned),
            claimed_skew_seconds: 0,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0),
            escalated: false,
            ban_after: None,
            final_notice_sent: false,
            notice_resends: resends,
        };
        let advance = |resends, notice| {
            state
                .advance_timestamp_enforcement(&record(resends, notice))
                .unwrap()
        };
        let stored = || {
            let record = state.due_timestamp_enforcements(at(0)).unwrap().remove(0);
            (record.notice_resends, record.warning_message_id)
        };
        state
            .schedule_timestamp_enforcement(&record(0, None))
            .unwrap();
        // The repeat is reserved; then the first send finishes.
        assert!(advance(1, None));
        assert!(!advance(0, Some("first")));
        assert_eq!(stored(), (1, None));
        // The notice is recorded; then a repeat decided before that arrives.
        assert!(advance(1, Some("repeat")));
        assert!(!advance(2, None));
        assert_eq!(stored(), (1, Some("repeat".into())));
    }

    /// `target_message_id` alone is not a stable identity for this key: a
    /// redelivered message can reserve a FRESH record the instant the delete
    /// handler frees the key. A presence-only check
    /// (any record exists at this key) cannot tell "my own record, still
    /// pending" from "a different record now occupies my key" -- it must
    /// check identity (member + warned_at), or the stale sweep clobbers
    /// someone else's live enforcement with its own out-of-date data.
    #[test]
    fn advancing_does_not_clobber_a_different_record_at_the_same_key() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let stale = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member-a".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-1".into()),
            claimed_skew_seconds: 406,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: Some(at(0) + Duration::seconds(240)),
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&stale).unwrap();

        // Compliance removes it, then a DIFFERENT offence on the same message
        // lands at the exact same key.
        assert!(state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap()
            .pop()
            .is_some());
        let fresh = PendingTimestampEnforcement {
            reason: SelfDeleteReason::EmbeddedImage,
            room_owner: "room".into(),
            member_id: "member-b".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-fresh".into()),
            claimed_skew_seconds: 0,
            reaction_emoji: None,
            warned_at: at(50),
            enforce_after: at(50) + Duration::seconds(120),
            escalated: false,
            ban_after: None,
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&fresh).unwrap();

        // The sweep, still holding its stale read of the FIRST offence,
        // tries to advance it -- must refuse rather than overwrite `fresh`.
        let stale_escalated = PendingTimestampEnforcement {
            escalated: true,
            enforce_after: at(0) + Duration::seconds(240),
            ..stale
        };
        assert!(!state
            .advance_timestamp_enforcement(&stale_escalated)
            .unwrap());

        // `fresh` must be completely untouched.
        let due = state
            .due_timestamp_enforcements(at(50) + Duration::seconds(120))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].member_id, "member-b");
        assert_eq!(due[0].reason, SelfDeleteReason::EmbeddedImage);
        assert!(!due[0].escalated, "must not have been marked escalated");
    }

    /// The previous test varies `member_id`, which alone already makes the
    /// identity check fail -- it cannot prove the `warned_at` half of the
    /// `member_id == .. && warned_at == ..` check is load-bearing. This is
    /// the redelivery scenario `advance_timestamp_enforcement`'s own doc
    /// comment names as the primary motivation: the SAME member's message
    /// gets redelivered and reserves a FRESH record (a new `warned_at`) the
    /// instant the delete handler frees the key, and a sweep still holding
    /// the stale `warned_at` must not advance onto it.
    #[test]
    fn advancing_does_not_clobber_a_redelivered_record_from_the_same_member() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let stale = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member-a".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("notice-1".into()),
            claimed_skew_seconds: 406,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: Some(at(0) + Duration::seconds(240)),
            final_notice_sent: false,
            notice_resends: 0,
        };
        state.schedule_timestamp_enforcement(&stale).unwrap();
        assert!(state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap()
            .pop()
            .is_some());

        // The message is redelivered and reserves a fresh record for the
        // SAME member, with a new `warned_at`.
        let redelivered = PendingTimestampEnforcement {
            warning_message_id: Some("notice-redelivered".into()),
            warned_at: at(50),
            enforce_after: at(50) + Duration::seconds(120),
            ban_after: Some(at(50) + Duration::seconds(240)),
            final_notice_sent: false,
            ..stale.clone()
        };
        state.schedule_timestamp_enforcement(&redelivered).unwrap();

        // The sweep, still holding its stale read (old warned_at), tries to
        // advance it -- must refuse even though member_id matches.
        let stale_escalated = PendingTimestampEnforcement {
            escalated: true,
            enforce_after: at(0) + Duration::seconds(240),
            ..stale
        };
        assert!(!state
            .advance_timestamp_enforcement(&stale_escalated)
            .unwrap());

        // The redelivered record must be completely untouched.
        let due = state
            .due_timestamp_enforcements(at(50) + Duration::seconds(120))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].warning_message_id, Some("notice-redelivered".into()));
        assert!(
            !due[0].escalated,
            "must not have been marked escalated by the stale sweep"
        );
    }

    /// A record written before escalation existed (no `escalated`/`ban_after`
    /// fields in its JSON) must deserialize as `escalated: false, ban_after:
    /// None` -- the single-deadline behavior every reason had before this
    /// change, and still has today for every reason except `FutureTimestamp`.
    /// Production has persisted records in the old shape; this is the
    /// contract that a deploy does not misfire against them.
    #[test]
    fn pre_escalation_record_deserializes_to_single_stage_behavior() {
        let old_format = serde_json::json!({
            "reason": "future_timestamp",
            "room_owner": "room",
            "member_id": "member",
            "target_message_id": "msg",
            "target_content_hash": "hash",
            "warning_message_id": "notice-1",
            "claimed_skew_seconds": 92,
            "warned_at": at(0),
            "enforce_after": at(0) + Duration::seconds(120),
        });
        let pending: PendingTimestampEnforcement =
            serde_json::from_value(old_format).expect("old-format record must still deserialize");
        assert!(!pending.escalated);
        assert_eq!(pending.ban_after, None);
    }

    const R: i64 = 10_000; // the reconnect, in seconds after `at(0)`

    fn secs(n: i64) -> DateTime<Utc> {
        at(0) + Duration::seconds(n)
    }

    fn inflated(
        disposition: EventDisposition,
        claimed: i64,
        received: i64,
        reconnect: Option<i64>,
    ) -> bool {
        counts_may_be_inflated_by_reconnect(
            disposition,
            secs(claimed),
            secs(received),
            reconnect.map(secs),
        )
    }

    fn observe_late(
        d: &LateBurstDetector,
        key: Option<&str>,
        claimed: i64,
        received: i64,
    ) -> Option<BacklogFlag> {
        d.observe(EventDisposition::New, secs(claimed), secs(received), key)
    }

    #[test]
    fn late_means_strictly_more_than_the_threshold() {
        let d = LateBurstDetector::default();
        assert!(observe_late(&d, Some("A"), 1000 - LATE_ARRIVAL_SECONDS, 1000).is_none());
        assert!(observe_late(&d, Some("A"), 1000 - LATE_ARRIVAL_SECONDS - 1, 1000).is_some());
    }

    #[test]
    fn three_keys_in_the_window_flag_all_including_earlier_ones() {
        let d = LateBurstDetector::default();
        let first = observe_late(&d, Some("A"), 0, 1000).unwrap();
        let second = observe_late(&d, Some("B"), 0, 1001).unwrap();
        assert!(!first.is_set() && !second.is_set());
        let third = observe_late(&d, Some("C"), 0, 1002).unwrap();
        assert!(first.is_set() && second.is_set() && third.is_set());
        // A late message with no key, or a repeat author, joins the burst.
        assert!(observe_late(&d, None, 0, 1003).unwrap().is_set());
        assert!(observe_late(&d, Some("A"), 0, 1004).unwrap().is_set());
    }

    #[test]
    fn keys_spread_beyond_the_window_do_not_accumulate() {
        let d = LateBurstDetector::default();
        let w = LATE_BURST_WINDOW_SECONDS;
        let a = observe_late(&d, Some("A"), 0, 1000).unwrap();
        let b = observe_late(&d, Some("B"), 0, 1000 + w + 1).unwrap();
        let c = observe_late(&d, Some("C"), 0, 1000 + 2 * (w + 1)).unwrap();
        assert!(!a.is_set() && !b.is_set() && !c.is_set());
        // Exactly at the window edge the earlier one still counts.
        let d = LateBurstDetector::default();
        observe_late(&d, Some("A"), 0, 1000);
        observe_late(&d, Some("B"), 0, 1000 + w / 2);
        assert!(observe_late(&d, Some("C"), 0, 1000 + w).unwrap().is_set());
    }

    #[test]
    fn replays_edits_and_one_author_never_trigger() {
        let d = LateBurstDetector::default();
        for n in 0..50 {
            assert!(!observe_late(&d, Some("A"), 0, 1000 + n % 5)
                .unwrap()
                .is_set());
        }
        for disposition in [EventDisposition::Duplicate, EventDisposition::Edited] {
            assert!(d
                .observe(disposition, secs(0), secs(1000), Some("B"))
                .is_none());
            assert!(d
                .observe(disposition, secs(0), secs(1000), Some("C"))
                .is_none());
        }
        assert!(!observe_late(&d, Some("D"), 0, 1001).unwrap().is_set());
    }

    #[test]
    fn the_late_burst_constants_are_the_design_values() {
        assert_eq!(LATE_ARRIVAL_SECONDS, 120);
        assert_eq!(LATE_BURST_AUTHORS, 3);
        assert_eq!(LATE_BURST_WINDOW_SECONDS, 30);
    }

    #[test]
    fn one_authors_flood_does_not_mask_a_burst_of_other_authors() {
        let d = LateBurstDetector::default();
        observe_late(&d, Some("B"), 0, 1000);
        observe_late(&d, Some("C"), 0, 1000);
        for _ in 0..2000 {
            observe_late(&d, Some("FLOOD"), 0, 1000);
        }
        assert!(d.tracked() <= 2 + LATE_BURST_MAX_PER_KEY);
        // B and C are still counted: FLOOD is the third key.
        assert!(observe_late(&d, Some("FLOOD"), 0, 1000).unwrap().is_set());
    }

    #[test]
    fn many_keys_cannot_grow_the_window_past_its_cap() {
        let d = LateBurstDetector::default();
        for n in 0..(LATE_BURST_MAX_ENTRIES * 3) {
            observe_late(&d, Some(&format!("K{n}")), 0, 1000);
        }
        assert!(d.tracked() <= LATE_BURST_MAX_ENTRIES);
    }

    #[test]
    fn keyless_messages_are_bounded_together() {
        let d = LateBurstDetector::default();
        for _ in 0..1000 {
            observe_late(&d, None, 0, 1000);
        }
        assert!(d.tracked() <= LATE_BURST_MAX_PER_KEY);
    }

    /// The shape: the reader stalled ~40 minutes, then reconnected
    /// and delivered everything typed during the stall in one second. Every
    /// one of them is flagged, the first included, and the live message typed
    /// after the reconnect is not.
    ///
    /// The incident's own figures are not on record: the reports
    /// give only "two stalls of about 40 minutes, no error logged, the
    /// subprocess never exited, two members flagged at the same recovery and a
    /// third warned". The 20 messages and their spacing here are illustrative.
    /// The real incident had no reconnect; that case is covered by the
    /// late-burst detector and its tests in `runtime.rs`. This test covers a
    /// stall long enough to end in a reconnect.
    #[test]
    fn the_2026_07_31_stall_backlog_is_flagged_message_by_message() {
        for n in 0..20 {
            let claimed = R - 40 * 60 + n * 115;
            assert!(
                inflated(EventDisposition::New, claimed, R, Some(R)),
                "backlog message {n} must be flagged"
            );
        }
        assert!(!inflated(EventDisposition::New, R + 5, R + 5, Some(R)));
    }

    #[test]
    fn a_quiet_gap_without_a_reconnect_is_never_flagged() {
        // A message after any length of silence, on the first connection or on
        // a reconnect long past.
        assert!(!inflated(EventDisposition::New, 1800, 1800, None));
        assert!(!inflated(EventDisposition::New, 1800, 1800, Some(0 - 5000)));
    }

    #[test]
    fn a_replay_of_known_messages_flags_nothing() {
        assert!(!inflated(EventDisposition::Duplicate, R - 600, R, Some(R)));
    }

    #[test]
    fn an_edit_does_not_count_as_backlog() {
        assert!(!inflated(EventDisposition::Edited, R - 600, R, Some(R)));
    }

    /// A replay that includes messages the database lacks: the known ones are
    /// not flagged, the missing ones are.
    #[test]
    fn a_mixed_replay_flags_only_the_messages_the_database_lacked() {
        let dispositions = [
            EventDisposition::Duplicate,
            EventDisposition::New,
            EventDisposition::Duplicate,
            EventDisposition::New,
        ];
        let flagged: Vec<bool> = dispositions
            .iter()
            .map(|d| inflated(*d, R - 900, R, Some(R)))
            .collect();
        assert_eq!(flagged, [false, true, false, true]);
    }

    #[test]
    fn the_claimed_time_boundary_is_the_skew_allowance() {
        let skew = BACKLOG_CLAIM_SKEW_SECONDS;
        assert!(inflated(EventDisposition::New, R - skew, R, Some(R)));
        assert!(!inflated(EventDisposition::New, R - skew + 1, R, Some(R)));
    }

    #[test]
    fn the_delivery_window_boundary_is_exact() {
        let window = BACKLOG_DELIVERY_SECONDS;
        assert!(inflated(
            EventDisposition::New,
            R - 600,
            R + window,
            Some(R)
        ));
        assert!(!inflated(
            EventDisposition::New,
            R - 600,
            R + window + 1,
            Some(R)
        ));
    }

    /// Three quick messages after a quiet spell, with no reconnect, used to
    /// arm a guard an author could trigger on purpose. They cannot now.
    #[test]
    fn an_authors_own_quick_burst_cannot_discount_its_counts() {
        for n in 0..5 {
            assert!(!inflated(
                EventDisposition::New,
                100 + n,
                100 + n,
                Some(0 - 5000)
            ));
        }
    }

    #[test]
    fn a_member_gets_one_warning_however_many_messages_they_post() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = |msg: &str| PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: msg.into(),
            target_content_hash: "hash".into(),
            warning_message_id: None,
            claimed_skew_seconds: 19812,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: None,
            final_notice_sent: false,
            notice_resends: 0,
        };
        assert!(state
            .schedule_timestamp_enforcement(&pending("first"))
            .unwrap());
        assert!(
            !state
                .schedule_timestamp_enforcement(&pending("second"))
                .unwrap(),
            "a second message from the same member must not earn a second warning"
        );

        // A DIFFERENT member is unaffected.
        let other = PendingTimestampEnforcement {
            member_id: "other-member".into(),
            target_message_id: "third".into(),
            ..pending("third")
        };
        assert!(state.schedule_timestamp_enforcement(&other).unwrap());

        // Once resolved, the member can be warned again for a later offence.
        state
            .take_timestamp_enforcements_for_message("room", "first")
            .unwrap();
        assert!(state
            .schedule_timestamp_enforcement(&pending("fourth"))
            .unwrap());
    }

    fn flagged_pending(msg: &str, reason: SelfDeleteReason) -> PendingTimestampEnforcement {
        PendingTimestampEnforcement {
            reason,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: msg.into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some(format!("notice-{msg}")),
            claimed_skew_seconds: 0,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(1800),
            escalated: false,
            ban_after: Some(at(0) + Duration::seconds(3600)),
            final_notice_sent: false,
            notice_resends: 0,
        }
    }

    /// One flagged-link notice cycle per member at a time (the next link is
    /// picked up when the first resolves), and flagged links neither block
    /// nor are blocked by any other reason.
    #[test]
    fn flagged_site_links_deduplicate_only_among_themselves() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let link = SelfDeleteReason::FlaggedSiteLink;
        assert!(state
            .schedule_timestamp_enforcement(&flagged_pending("a", link))
            .unwrap());
        assert!(
            !state
                .schedule_timestamp_enforcement(&flagged_pending("b", link))
                .unwrap(),
            "a second flagged link waits for the first to resolve"
        );
        assert!(
            state
                .schedule_timestamp_enforcement(&flagged_pending(
                    "c",
                    SelfDeleteReason::FutureTimestamp
                ))
                .unwrap(),
            "a pending flagged link must not block an unrelated offence"
        );
        assert!(
            !state
                .schedule_timestamp_enforcement(&flagged_pending(
                    "d",
                    SelfDeleteReason::EmbeddedImage
                ))
                .unwrap(),
            "other reasons still deduplicate among themselves"
        );
        state
            .take_timestamp_enforcements_for_message("room", "a")
            .unwrap();
        assert!(
            state
                .schedule_timestamp_enforcement(&flagged_pending("b", link))
                .unwrap(),
            "an unrelated pending offence must not let a flagged link through"
        );
    }

    /// The variant must round-trip through storage under its own name: the
    /// rollback note on `SelfDeleteReason::FlaggedSiteLink` depends on it.
    #[test]
    fn a_flagged_site_record_round_trips() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = flagged_pending("a", SelfDeleteReason::FlaggedSiteLink);
        state.schedule_timestamp_enforcement(&pending).unwrap();
        let due = state
            .due_timestamp_enforcements(at(0) + Duration::seconds(1800))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].reason, SelfDeleteReason::FlaggedSiteLink);
        assert_eq!(due[0].ban_after, pending.ban_after);
        assert_eq!(
            serde_json::to_value(SelfDeleteReason::FlaggedSiteLink).unwrap(),
            "flagged_site_link"
        );
    }

    /// A ban sweeps every message the member posted, so every record standing
    /// against them must come out with it, and only theirs.
    #[test]
    fn a_member_s_records_are_taken_together() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        state
            .schedule_timestamp_enforcement(&flagged_pending(
                "a",
                SelfDeleteReason::FlaggedSiteLink,
            ))
            .unwrap();
        state
            .schedule_timestamp_enforcement(&flagged_pending("b", SelfDeleteReason::EmbeddedImage))
            .unwrap();
        let other = PendingTimestampEnforcement {
            member_id: "other".into(),
            ..flagged_pending("c", SelfDeleteReason::EmbeddedImage)
        };
        state.schedule_timestamp_enforcement(&other).unwrap();
        let other_room = PendingTimestampEnforcement {
            room_owner: "other-room".into(),
            ..flagged_pending("d", SelfDeleteReason::EmbeddedImage)
        };
        state.schedule_timestamp_enforcement(&other_room).unwrap();

        let mut taken: Vec<_> = state
            .take_timestamp_enforcements_for_member("room", "member")
            .unwrap()
            .into_iter()
            .map(|pending| pending.warning_message_id.unwrap())
            .collect();
        taken.sort();
        assert_eq!(taken, ["notice-a", "notice-b"]);
        let left = state
            .due_timestamp_enforcements(at(0) + Duration::seconds(3600))
            .unwrap();
        let mut left: Vec<_> = left
            .iter()
            .map(|pending| (pending.room_owner.as_str(), pending.member_id.as_str()))
            .collect();
        left.sort();
        assert_eq!(left, [("other-room", "member"), ("room", "other")]);
    }

    /// The follow-up for a member's next link starts from the stored message
    /// as last edited, and never from a deleted one or another member's.
    #[test]
    fn current_message_follows_edits_and_deletion() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let current = |member: &str| {
            state
                .current_message("room", "m", member)
                .unwrap()
                .map(|message| message.content)
        };
        assert_eq!(current("member"), None);
        state
            .record_message(message("m", "one", at(1)), 100, 4096)
            .unwrap();
        assert_eq!(current("member").as_deref(), Some("one"));
        assert_eq!(
            current("someone-else"),
            None,
            "only the author's own message"
        );
        state
            .record_message(message("m", "two", at(2)), 100, 4096)
            .unwrap();
        assert_eq!(current("member").as_deref(), Some("two"));
        state.record_deletion("room", "m", at(3)).unwrap();
        assert_eq!(current("member"), None);
        assert_eq!(
            state.first_observed_at("room", "m").unwrap(),
            Some(at(1)),
            "the first observation survives edits and deletion"
        );
        assert_eq!(state.first_observed_at("room", "unknown").unwrap(), None);
    }

    /// A drop must not take out a different offence that has since taken the
    /// same key.
    #[test]
    fn clearing_by_identity_leaves_a_replacement_alone() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let original = flagged_pending("m", SelfDeleteReason::FlaggedSiteLink);
        state.schedule_timestamp_enforcement(&original).unwrap();
        let replacement = PendingTimestampEnforcement {
            warned_at: at(5),
            ..original.clone()
        };
        state
            .take_timestamp_enforcements_for_message("room", "m")
            .unwrap();
        state.schedule_timestamp_enforcement(&replacement).unwrap();
        assert!(!state
            .clear_timestamp_enforcement_if_same(&original)
            .unwrap());
        assert_eq!(
            state
                .due_timestamp_enforcements(at(0) + Duration::days(1))
                .unwrap()
                .len(),
            1,
            "the replacement stays"
        );
        assert!(state
            .clear_timestamp_enforcement_if_same(&replacement)
            .unwrap());
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::days(1))
            .unwrap()
            .is_empty());
    }

    fn reaction_pending(msg: &str, member: &str) -> PendingTimestampEnforcement {
        PendingTimestampEnforcement {
            member_id: member.into(),
            reaction_emoji: Some("text".into()),
            ban_after: None,
            ..flagged_pending(msg, SelfDeleteReason::BadReaction)
        }
    }

    fn pending_members(state: &ModerationState) -> Vec<(String, String)> {
        let mut all: Vec<_> = state
            .due_timestamp_enforcements(at(0) + Duration::days(1))
            .unwrap()
            .into_iter()
            .map(|pending| (pending.target_message_id, pending.member_id))
            .collect();
        all.sort();
        all
    }

    /// A reaction's record is its reactor's, so it is separate from the
    /// author's on the same message and from other reactors', each is advanced
    /// and cleared alone, and the message's deletion takes them all.
    #[test]
    fn reactions_are_tracked_per_reactor() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let first = reaction_pending("m", "reactor-1");
        let second = reaction_pending("m", "reactor-2");
        let own = flagged_pending("m", SelfDeleteReason::EmbeddedImage);
        // Other messages, whose keys sort before and after the reactions on m.
        let longer_id = reaction_pending("m2", "reactor-3");
        let later_id = reaction_pending("n", "reactor-4");
        for pending in [&first, &second, &own, &longer_id, &later_id] {
            assert!(state.schedule_timestamp_enforcement(pending).unwrap());
            assert!(!state.schedule_timestamp_enforcement(pending).unwrap());
        }
        // Still one notice per member, whatever they reacted to.
        assert!(!state
            .schedule_timestamp_enforcement(&reaction_pending("other", "reactor-1"))
            .unwrap());

        let advanced = PendingTimestampEnforcement {
            warning_message_id: Some("new-notice".into()),
            ..second.clone()
        };
        assert!(state.advance_timestamp_enforcement(&advanced).unwrap());
        assert!(state.clear_timestamp_enforcement_if_same(&first).unwrap());
        let pair = |message: &str, member: &str| (message.to_owned(), member.to_owned());
        assert_eq!(
            pending_members(&state),
            [
                pair("m", "member"),
                pair("m", "reactor-2"),
                pair("m2", "reactor-3"),
                pair("n", "reactor-4")
            ]
        );

        assert!(state.schedule_timestamp_enforcement(&first).unwrap());
        let mut notices: Vec<_> = state
            .take_timestamp_enforcements_for_message("room", "m")
            .unwrap()
            .into_iter()
            .map(|pending| (pending.member_id, pending.warning_message_id.unwrap()))
            .collect();
        notices.sort();
        assert_eq!(
            notices,
            [
                pair("member", "notice-m"),
                pair("reactor-1", "notice-m"),
                pair("reactor-2", "new-notice")
            ]
        );
        assert_eq!(
            pending_members(&state),
            [pair("m2", "reactor-3"), pair("n", "reactor-4")]
        );
    }

    /// A reaction record written under its message's key, as older versions
    /// did, is moved when the database is opened. Other records stay put, and
    /// one that does not decode does not stop the open.
    #[test]
    fn old_reaction_records_are_rekeyed_on_open() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let old = reaction_pending("m", "reactor-1");
        let image = flagged_pending("image", SelfDeleteReason::EmbeddedImage);
        {
            let state = ModerationState::open(&path).unwrap();
            state.schedule_timestamp_enforcement(&image).unwrap();
            let write = state.database.begin_write().unwrap();
            {
                let mut table = write.open_table(PENDING_TIMESTAMP).unwrap();
                let encoded = serde_json::to_vec(&old).unwrap();
                table.insert("room:m", encoded.as_slice()).unwrap();
                table.insert("room:z", b"not json".as_slice()).unwrap();
            }
            write.commit().unwrap();
        }
        // Twice: a second open finds nothing to move.
        for _ in 0..2 {
            let state = ModerationState::open(&path).unwrap();
            let read = state.database.begin_read().unwrap();
            let table = read.open_table(PENDING_TIMESTAMP).unwrap();
            let keys: Vec<String> = table
                .iter()
                .unwrap()
                .map(|entry| entry.unwrap().0.value().to_owned())
                .collect();
            assert_eq!(keys, ["room:image", "room:m:reaction:reactor-1", "room:z"]);
        }
        let state = ModerationState::open(&path).unwrap();
        assert!(state.clear_timestamp_enforcement_if_same(&old).unwrap());
        assert!(state.clear_timestamp_enforcement_if_same(&image).unwrap());
    }

    /// The history answers "did this author post anything earlier" by
    /// observation time, whatever order messages are processed in.
    #[test]
    fn earlier_messages_from_an_author_are_found_in_history() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert!(!state
            .has_earlier_message_from("room", "member", "j", at(10))
            .unwrap());
        state
            .record_message(message("j", "joined the room", at(10)), 100, 4096)
            .unwrap();
        state
            .record_message(message("x", "joined the room", at(20)), 100, 4096)
            .unwrap();
        assert!(!state
            .has_earlier_message_from("room", "member", "j", at(10))
            .unwrap());
        assert!(state
            .has_earlier_message_from("room", "member", "x", at(20))
            .unwrap());
        assert!(!state
            .has_earlier_message_from("room", "someone-else", "x", at(20))
            .unwrap());
    }

    #[test]
    fn timestamp_enforcement_is_idempotent_and_deadline_gated() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingTimestampEnforcement {
            reason: SelfDeleteReason::FutureTimestamp,
            room_owner: "room".into(),
            member_id: "member".into(),
            target_message_id: "msg".into(),
            target_content_hash: "hash".into(),
            warning_message_id: Some("warning-1".into()),
            claimed_skew_seconds: 3637,
            reaction_emoji: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(120),
            escalated: false,
            ban_after: None,
            final_notice_sent: false,
            notice_resends: 0,
        };

        assert!(state.schedule_timestamp_enforcement(&pending).unwrap());
        // A redelivery or restart must not stack a second deadline on one offence.
        assert!(!state.schedule_timestamp_enforcement(&pending).unwrap());

        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(119))
            .unwrap()
            .is_empty());
        let due = state
            .due_timestamp_enforcements(at(0) + Duration::seconds(121))
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].warning_message_id.as_deref(), Some("warning-1"));

        state
            .take_timestamp_enforcements_for_message("room", "msg")
            .unwrap();
        assert!(state
            .due_timestamp_enforcements(at(0) + Duration::seconds(600))
            .unwrap()
            .is_empty());
    }

    fn nickname_span(start: usize, end: usize) -> crate::event::MentionSpan {
        crate::event::MentionSpan {
            start,
            end,
            member_id: "OTHER000".into(),
            verifying_key: None,
            name_source: Some("nickname".into()),
        }
    }

    /// Spans are stored beside the message, come back with it, and are
    /// replaced (or dropped) when the message is edited.
    #[test]
    fn mention_spans_round_trip_through_the_state() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut first = message("m", "hi @Bob", at(1));
        first.mentions = Some(vec![nickname_span(3, 7)]);
        state.record_message(first, 100, 4096).unwrap();
        state
            .record_message(message("other", "later", at(2)), 100, 4096)
            .unwrap();
        let stored = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(stored.mentions, Some(vec![nickname_span(3, 7)]));
        let context = state.context_of("other", 10, 0).unwrap();
        assert_eq!(context[0].mentions, Some(vec![nickname_span(3, 7)]));
        assert_eq!(context[0].author_text(), "hi \u{FFFC}");
        // An edit without spans does not keep the old ones.
        state
            .record_message(message("m", "hi again", at(3)), 100, 4096)
            .unwrap();
        let edited = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(edited.mentions, None);
    }

    /// The stored message and history records are in the format a binary
    /// without the mention field reads, and a record with no spans stored (made
    /// before they were kept) loads with `None`.
    #[test]
    fn stored_records_keep_the_format_older_binaries_read() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OlderMessage {
            message_id: String,
            room_owner: String,
            author_id: String,
            nickname: String,
            content: String,
            author_claimed_at: DateTime<Utc>,
            first_observed_at: DateTime<Utc>,
            edited: bool,
            reply_to_message_id: Option<String>,
            reply_to_author_id: Option<String>,
        }
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OlderEvent {
            message: OlderMessage,
            content_hash: String,
            deleted_at: Option<DateTime<Utc>>,
        }
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut with_spans = message("m", "hi @Bob", at(1));
        with_spans.mentions = Some(vec![nickname_span(3, 7)]);
        state.record_message(with_spans, 100, 4096).unwrap();
        let read = state.database.begin_read().unwrap();
        let events = read.open_table(EVENTS).unwrap();
        let event: OlderEvent =
            serde_json::from_slice(events.get("room:m").unwrap().unwrap().value()).unwrap();
        assert_eq!(event.message.content, "hi @Bob");
        let history = read.open_table(HISTORY).unwrap();
        let older: Vec<OlderMessage> =
            serde_json::from_slice(history.get("room").unwrap().unwrap().value()).unwrap();
        assert_eq!(older.len(), 1);
        drop((events, history, read));
        // A record with no spans row loads without spans.
        let write = state.database.begin_write().unwrap();
        write
            .open_table(MENTIONS)
            .unwrap()
            .remove("room:m")
            .unwrap();
        write.commit().unwrap();
        let loaded = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.mentions, None);
    }

    /// A spans row that does not decode, or that was stored for other content,
    /// is ignored and never stops the read.
    #[test]
    fn a_bad_or_stale_spans_row_is_ignored() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut first = message("m", "hi @Bob", at(1));
        first.mentions = Some(vec![nickname_span(3, 7)]);
        state.record_message(first, 100, 4096).unwrap();
        let put = |bytes: &[u8]| {
            let write = state.database.begin_write().unwrap();
            write
                .open_table(MENTIONS)
                .unwrap()
                .insert("room:m", bytes)
                .unwrap();
            write.commit().unwrap();
        };
        put(b"not json");
        let loaded = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.mentions, None);
        // A row for other content (the message changed while spans were not kept).
        let stale = StoredMentions {
            content_hash: "other".into(),
            spans: vec![nickname_span(3, 7)],
            author_verifying_key: None,
        };
        put(&serde_json::to_vec(&stale).unwrap());
        let loaded = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.mentions, None);
        assert_eq!(loaded.content, "hi @Bob");
    }

    #[test]
    fn the_author_key_is_stored_with_the_spans() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut first = message("m", "hi @Bob", at(1));
        first.mentions = Some(vec![nickname_span(3, 7)]);
        first.author_verifying_key = Some("KEY1".into());
        state.record_message(first, 100, 4096).unwrap();
        let loaded = state
            .current_message("room", "m", "member")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.author_verifying_key.as_deref(), Some("KEY1"));
    }

    /// A message reloaded for context keeps the key it was signed with, from
    /// the dedicated key table, even when it has no mention spans (so no
    /// mentions row).
    #[test]
    fn a_reloaded_message_keeps_its_author_key_without_a_mentions_row() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut first = message("m1", "first", at(0));
        first.author_verifying_key = Some("KEYAUTHOR".into());
        first.mentions = None;
        let mut second = message("m2", "second", at(1));
        second.author_id = "other".into();
        state.record_message(first, 100, 4096).unwrap();
        state.record_message(second, 100, 4096).unwrap();
        let context = state.context_of("m2", 10, 10).unwrap();
        let reloaded = context.iter().find(|m| m.message_id == "m1").unwrap();
        assert_eq!(reloaded.author_verifying_key.as_deref(), Some("KEYAUTHOR"));
        let direct = state
            .current_message("room", "m1", "member")
            .unwrap()
            .unwrap();
        assert_eq!(direct.author_verifying_key.as_deref(), Some("KEYAUTHOR"));
    }

    fn message(id: &str, content: &str, observed: DateTime<Utc>) -> VerifiedMessage {
        VerifiedMessage {
            message_id: id.into(),
            room_owner: "room".into(),
            author_id: "member".into(),
            nickname: "nick".into(),
            content: content.into(),
            author_claimed_at: observed + Duration::days(100),
            first_observed_at: observed,
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    /// A message that is both among the room's newest and among the author's
    /// own must appear in the context once, even when other messages share its
    /// observation time (a backfill gives several the same instant). Counted
    /// twice it doubled the duplicate-text signal.
    #[test]
    fn context_lists_a_message_once_when_timestamps_tie() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut other = message("other", "hi", at(5));
        other.author_id = "someone".into();
        state.record_message(other, 100, 4096).unwrap();
        state
            .record_message(message("mine", "hi", at(5)), 100, 4096)
            .unwrap();
        state
            .record_message(message("now", "hi", at(9)), 100, 4096)
            .unwrap();
        let context = state.context_of("now", 10, 10).unwrap();
        let mine = context.iter().filter(|m| m.message_id == "mine").count();
        assert_eq!(mine, 1, "{context:?}");
    }

    #[test]
    fn dedup_and_edit_preserve_original_observed_time_across_restart() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        {
            let state = ModerationState::open(&path).unwrap();
            assert_eq!(
                state
                    .record_message(message("m", "one", at(1)), 100, 4096)
                    .unwrap()
                    .0,
                EventDisposition::New
            );
        }
        let state = ModerationState::open(&path).unwrap();
        let (duplicate, replay) = state
            .record_message(message("m", "one", at(20)), 100, 4096)
            .unwrap();
        assert_eq!(duplicate, EventDisposition::Duplicate);
        assert_eq!(replay.first_observed_at, at(1));
        let (edited, edit) = state
            .record_message(message("m", "two", at(30)), 100, 4096)
            .unwrap();
        assert_eq!(edited, EventDisposition::Edited);
        assert_eq!(edit.first_observed_at, at(1));
    }

    #[test]
    fn context_includes_room_and_same_author_without_duplicates() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        for second in 1..=10 {
            let mut item = message(&format!("m{second}"), "text", at(second));
            if second % 2 == 0 {
                item.author_id = "other".into();
            }
            state.record_message(item, 100, 4096).unwrap();
        }
        let context = state.context_of("m9", 3, 4).unwrap();
        assert!(context.len() >= 4);
        let mut ids: Vec<_> = context
            .iter()
            .map(|item| item.message_id.as_str())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), context.len());
    }

    /// A burst of joins must not push the recent conversation out of the
    /// window the model judges a message in.
    #[test]
    fn join_notices_do_not_evict_conversation_from_the_context() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        for (id, second) in [("talk1", 1), ("talk2", 2), ("talk3", 3)] {
            let mut talk = message(id, "earlier conversation", at(second));
            talk.author_id = "someone".into();
            state.record_message(talk, 100, 4096).unwrap();
        }
        for second in 4..=10 {
            let mut join = message(&format!("join{second}"), "joined the room", at(second));
            join.author_id = format!("joiner{second}");
            state.record_message(join, 100, 4096).unwrap();
        }
        // Only the exact notice is skipped: a longer message is conversation.
        let mut lookalike = message("talk4", "joined the room!", at(11));
        lookalike.author_id = "someone".into();
        state.record_message(lookalike, 100, 4096).unwrap();
        state
            .record_message(message("now", "hi", at(20)), 100, 4096)
            .unwrap();
        let context = state.context_of("now", 4, 2).unwrap();
        let ids: Vec<_> = context.iter().map(|m| m.message_id.as_str()).collect();
        assert_eq!(ids, ["talk1", "talk2", "talk3", "talk4"]);
    }

    /// In a long replay a held message can leave the history before it is
    /// judged. It is still judged, with the messages around that remain.
    #[test]
    fn a_message_pushed_out_of_the_history_still_has_context() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let held = message("held", "first", at(1));
        state.record_message(held.clone(), 2, 4096).unwrap();
        for (id, second) in [("a", 2), ("b", 3)] {
            state
                .record_message(message(id, id, at(second)), 2, 4096)
                .unwrap();
        }
        let context = state.context(&held, 10, 10).unwrap();
        let ids: Vec<_> = context.iter().map(|m| m.message_id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
    }

    /// Two join notices still reach the context: the author's own, because the
    /// flood counts read it, and the one being replied to, because a spam
    /// report finds its target there.
    #[test]
    fn the_authors_own_and_the_replied_to_join_notices_stay_in_the_context() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        for (id, author, second) in [
            ("reported", "badname", 1),
            ("own", "member", 2),
            ("other", "bystander", 3),
        ] {
            let mut join = message(id, "joined the room", at(second));
            join.author_id = author.into();
            state.record_message(join, 100, 4096).unwrap();
        }
        let mut report = message("now", "spam", at(20));
        report.reply_to_message_id = Some("reported".into());
        state.record_message(report, 100, 4096).unwrap();
        let context = state.context_of("now", 10, 10).unwrap();
        let ids: Vec<_> = context.iter().map(|m| m.message_id.as_str()).collect();
        assert_eq!(ids, ["reported", "own"]);
    }

    /// A deadline written before keys were tracked has no key field and is
    /// filed under its label; a keyed one blocks sponsorship of its label; an
    /// unreadable row is an error, not a skip.
    #[test]
    fn old_format_pending_records_load_and_keyed_ones_block_sponsorship() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let mut json = serde_json::json!({
            "room_owner": "room", "member_id": "SHARED01",
            "impersonated_member_id": "HOLDER22", "warned_name": "ravon",
            "target_message_id": "m1", "warning_message_id": null,
            "warned_at": at(0), "enforce_after": at(0) + Duration::seconds(600), "first_deadline": at(0) + Duration::seconds(600),
            "warning_sent": false, "dormant": false
        });
        let old: PendingImpersonation = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(old.subject(), "SHARED01");
        json["member_key"] = "KEYA".into();
        let keyed: PendingImpersonation = serde_json::from_value(json).unwrap();
        assert_eq!(keyed.subject(), "KEYA");
        assert!(!state
            .member_has_action_in_flight("room", "SHARED01", None)
            .unwrap());
        assert!(state.schedule_impersonation(&keyed).unwrap());
        assert!(state
            .member_has_action_in_flight("room", "SHARED01", None)
            .unwrap());
        // An unreadable row is an error.
        let write = state.database.begin_write().unwrap();
        write
            .open_table(PENDING_IMPERSONATION)
            .unwrap()
            .insert("room:BROKEN", b"not json".as_slice())
            .unwrap();
        write.commit().unwrap();
        assert!(state
            .member_has_action_in_flight("room", "OTHER001", None)
            .is_err());
    }

    /// Deadlines are filed under the signing key, so two keys sharing a label
    /// each get one, and one does not block or clear the other.
    #[test]
    fn impersonation_deadlines_are_per_key() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = |key: &str| PendingImpersonation {
            room_owner: "room".into(),
            member_id: "SHARED01".into(),
            member_key: key.into(),
            impersonated_member_id: "HOLDER22".into(),
            warned_name: "ravon".into(),
            target_message_id: "m1".into(),
            warning_message_id: None,
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(600),
            first_deadline: at(0) + Duration::seconds(600),
            warning_sent: false,
            dormant: false,
        };
        assert!(state.schedule_impersonation(&pending("KEYA")).unwrap());
        assert!(state.schedule_impersonation(&pending("KEYB")).unwrap());
        assert!(state
            .pending_impersonation("room", "KEYA")
            .unwrap()
            .is_some());
        assert!(state
            .pending_impersonation("room", "SHARED01")
            .unwrap()
            .is_none());
        assert!(state.clear_impersonation("room", "KEYA", at(0)).unwrap());
        assert!(state
            .pending_impersonation("room", "KEYB")
            .unwrap()
            .is_some());
    }

    /// A label row waiting to be adopted is not swept as absent, while an
    /// unrelated absent row is.
    #[test]
    fn an_unadopted_label_holding_is_not_swept_as_absent() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let obs = |id: &str, legacy: Option<&str>| NicknameObservation {
            member_id: id.to_owned(),
            comparable: "ravon".to_owned(),
            joined_after: t(-500),
            evidence_since: None,
            legacy_label: legacy.map(str::to_owned),
        };
        state
            .observe_nicknames(
                "room",
                &[obs("LABEL001", None), obs("GONE0001", None)],
                t(0),
                true,
            )
            .unwrap();
        state
            .observe_nicknames("room", &[obs("KEYREAL", Some("LABEL001"))], t(10), true)
            .unwrap();
        // Another key in the room, with the label row still unadopted by it.
        state
            .observe_nicknames("room", &[obs("KEYOTHER", Some("LABEL001"))], t(20), true)
            .unwrap();
        let label = state.nickname_holding("room", "LABEL001").unwrap().unwrap();
        assert_eq!(label.missing_since, None);
        let gone = state.nickname_holding("room", "GONE0001").unwrap().unwrap();
        assert!(gone.missing_since.is_some(), "the control row is swept");
    }

    /// One deadline per member, gated on time, and an update can never
    /// resurrect a cleared deadline or overwrite a different offence.
    #[test]
    fn impersonation_deadline_is_per_member_and_deadline_gated() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingImpersonation {
            room_owner: "room".into(),
            member_id: "THIEF222".into(),
            member_key: String::new(),
            impersonated_member_id: "HOLDER22".into(),
            warned_name: "ravon".into(),
            target_message_id: "m1".into(),
            warning_message_id: None,
            warned_at: (at(0) + Duration::seconds(0)),
            enforce_after: (at(0) + Duration::seconds(600)),
            first_deadline: (at(0) + Duration::seconds(600)),
            warning_sent: false,
            dormant: false,
        };
        assert!(state.schedule_impersonation(&pending).unwrap());
        // A second message from the same member does not start a second one.
        let second = PendingImpersonation {
            target_message_id: "m2".into(),
            warned_at: (at(0) + Duration::seconds(5)),
            enforce_after: (at(0) + Duration::seconds(605)),
            ..pending.clone()
        };
        assert!(!state.schedule_impersonation(&second).unwrap());
        assert_eq!(
            state.pending_impersonation("room", "THIEF222").unwrap(),
            Some(pending.clone())
        );
        assert!(!pending.warning_active(), "reserved but not yet sent");
        assert_eq!(
            state.pending_impersonation("room", "HOLDER22").unwrap(),
            None
        );

        assert!(state
            .due_impersonations(at(0) + Duration::seconds(599))
            .unwrap()
            .is_empty());
        assert_eq!(
            state
                .due_impersonations(at(0) + Duration::seconds(600))
                .unwrap(),
            vec![pending.clone()]
        );

        // The same offence can be updated; a different one cannot.
        let with_id = PendingImpersonation {
            warning_message_id: Some("w1".into()),
            warning_sent: true,
            ..pending.clone()
        };
        assert!(with_id.warning_active());
        assert!(!PendingImpersonation {
            dormant: true,
            ..with_id.clone()
        }
        .warning_active());
        assert!(state.update_impersonation(&with_id).unwrap());
        assert!(!state.update_impersonation(&second).unwrap());
        assert_eq!(
            state
                .due_impersonations(at(0) + Duration::seconds(600))
                .unwrap(),
            vec![with_id.clone()]
        );

        // A different offence's clear removes nothing; this one's does.
        assert!(!state
            .clear_impersonation("room", "THIEF222", at(0) + Duration::seconds(99))
            .unwrap());
        assert!(state
            .clear_impersonation("room", "THIEF222", pending.warned_at)
            .unwrap());
        assert_eq!(
            state.pending_impersonation("room", "THIEF222").unwrap(),
            None
        );
        // A late update after the deadline closed must not bring it back.
        assert!(!state.update_impersonation(&with_id).unwrap());
        assert!(state
            .due_impersonations(at(0) + Duration::seconds(10_000))
            .unwrap()
            .is_empty());

        // The warning history outlives the deadline, for the repeat rule.
        assert_eq!(
            state
                .last_impersonation_warning("room", "THIEF222")
                .unwrap(),
            None
        );
        let warning = ImpersonationWarning {
            warned_at: at(3),
            name: "ravon".into(),
            impersonated_member_id: "HOLDER22".into(),
            renamed_away: false,
        };
        state
            .record_impersonation_warning("room", "THIEF222", &warning)
            .unwrap();
        assert_eq!(
            state
                .last_impersonation_warning("room", "THIEF222")
                .unwrap(),
            Some(warning.clone())
        );
        // Marking a rename is scoped to that warning.
        assert!(!state
            .mark_impersonation_renamed("room", "THIEF222", at(4))
            .unwrap());
        assert!(state
            .mark_impersonation_renamed("room", "THIEF222", at(3))
            .unwrap());
        assert!(
            state
                .last_impersonation_warning("room", "THIEF222")
                .unwrap()
                .unwrap()
                .renamed_away
        );
    }

    /// Name history is kept per full key. A holding recorded under the label
    /// before keys were tracked is adopted by the one listed key, once; a
    /// second key under the label starts with no history.
    #[test]
    fn a_label_holding_is_adopted_by_one_key_only() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let obs = |id: &str, legacy: Option<&str>| NicknameObservation {
            member_id: id.to_owned(),
            comparable: "ravon".to_owned(),
            joined_after: t(500),
            evidence_since: Some(t(-1000)),
            legacy_label: legacy.map(str::to_owned),
        };
        // Bootstrap under the label alone, as the earlier format recorded it.
        state
            .observe_nicknames("room", &[obs("LABEL001", None)], t(0), true)
            .unwrap();
        state
            .observe_nicknames("room", &[obs("KEYREAL", Some("LABEL001"))], t(10), false)
            .unwrap();
        assert_eq!(
            state
                .nickname_holding("room", "KEYREAL")
                .unwrap()
                .unwrap()
                .since,
            t(-1000)
        );
        state
            .observe_nicknames("room", &[obs("KEYFAKE", Some("LABEL001"))], t(20), false)
            .unwrap();
        assert_eq!(
            state
                .nickname_holding("room", "KEYFAKE")
                .unwrap()
                .unwrap()
                .since,
            t(20),
            "a second key adopts nothing"
        );
        // Without the roster's say-so nothing is adopted either.
        state
            .observe_nicknames("room", &[obs("KEYNONE", None)], t(30), false)
            .unwrap();
        assert_eq!(
            state
                .nickname_holding("room", "KEYNONE")
                .unwrap()
                .unwrap()
                .since,
            t(30)
        );
    }

    /// A holding records the interval in which the member took the name: kept
    /// while the name is unchanged, restarted by a rename (bounded below by the
    /// last sighting under the old name), bounded below by tenure for a first
    /// sighting, and started from history evidence only by the one-time
    /// bootstrap. Single messages record nothing before that bootstrap.
    #[test]
    fn nickname_holdings_record_when_the_name_can_have_been_taken() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let seen =
            |member: &str, name: &str, joined: i64, evidence: Option<i64>| NicknameObservation {
                member_id: member.into(),
                comparable: name.into(),
                joined_after: t(joined),
                evidence_since: evidence.map(t),
                legacy_label: None,
            };
        let holding = |member: &str| {
            state
                .nickname_holding("room", member)
                .unwrap()
                .map(|held| (held.comparable, held.not_before, held.since, held.last_seen))
        };

        // Before the bootstrap, a single message records nothing.
        state
            .observe_nicknames("room", &[seen("EARLY", "ravon", 0, None)], t(10), false)
            .unwrap();
        assert!(!state.nickname_registry_bootstrapped("room").unwrap());
        assert_eq!(holding("EARLY"), None);

        // The first full roster bootstraps, using history evidence where there
        // is some (never later than now).
        state
            .observe_nicknames(
                "room",
                &[
                    seen("HOLDER22", "ravon", -5000, Some(-1000)),
                    seen("THIEF222", "ravon", -100, None),
                    seen("FUTURE", "future", 0, Some(999)),
                ],
                t(20),
                true,
            )
            .unwrap();
        assert!(state.nickname_registry_bootstrapped("room").unwrap());
        assert_eq!(
            holding("HOLDER22"),
            Some(("ravon".into(), t(-5000), t(-1000), t(20)))
        );
        assert_eq!(
            holding("THIEF222"),
            Some(("ravon".into(), t(-100), t(20), t(20)))
        );
        assert_eq!(
            holding("FUTURE"),
            Some(("future".into(), t(0), t(20), t(20)))
        );

        // The same name: only the last sighting moves.
        state
            .observe_nicknames("room", &[seen("HOLDER22", "ravon", 0, None)], t(30), false)
            .unwrap();
        assert_eq!(
            holding("HOLDER22"),
            Some(("ravon".into(), t(-5000), t(-1000), t(30)))
        );

        // After the bootstrap, evidence is ignored and a first sighting is
        // bounded below by tenure, even on a full roster read.
        state
            .observe_nicknames(
                "room",
                &[
                    seen("HOLDER22", "ravon", 0, None),
                    seen("THIEF222", "ravon", 0, None),
                    seen("FUTURE", "future", 0, None),
                    seen("NEW", "carol", 25, Some(-9000)),
                ],
                t(40),
                true,
            )
            .unwrap();
        assert_eq!(holding("NEW"), Some(("carol".into(), t(25), t(40), t(40))));

        // A rename starts a new holding, bounded below by the last sighting
        // under the old name.
        state
            .observe_nicknames("room", &[seen("HOLDER22", "ravon2", 0, None)], t(50), false)
            .unwrap();
        assert_eq!(
            holding("HOLDER22"),
            Some(("ravon2".into(), t(40), t(50), t(50)))
        );

        // An empty name is an ordinary sighting: it bounds the next name
        // from below like any other rename.
        state
            .observe_nicknames("room", &[seen("HOLDER22", "", 0, None)], t(60), false)
            .unwrap();
        assert_eq!(
            holding("HOLDER22"),
            Some((String::new(), t(50), t(60), t(60)))
        );
        state
            .observe_nicknames("room", &[seen("HOLDER22", "ravon", 0, None)], t(70), false)
            .unwrap();
        assert_eq!(
            holding("HOLDER22"),
            Some(("ravon".into(), t(60), t(70), t(70)))
        );
        // The earlier names are remembered with the earliest sighting of each;
        // the empty one is not a name.
        assert_eq!(
            state
                .nickname_holding("room", "HOLDER22")
                .unwrap()
                .unwrap()
                .earlier_names,
            vec![
                ("ravon".to_owned(), t(-5000), t(40)),
                ("ravon2".to_owned(), t(40), t(50))
            ]
        );

        // A run of short-lived renames evicts the youngest claims, never the
        // member's oldest one.
        for step in 0..9 {
            let name = format!("n{step}");
            state
                .observe_nicknames(
                    "room",
                    &[seen("HOLDER22", &name, 0, None)],
                    t(100 + step),
                    false,
                )
                .unwrap();
        }
        let earlier = state
            .nickname_holding("room", "HOLDER22")
            .unwrap()
            .unwrap()
            .earlier_names;
        assert_eq!(earlier.len(), EARLIER_NAMES_KEPT);
        assert!(earlier
            .iter()
            .any(|(name, lower, _)| name == "ravon" && *lower == t(-5000)));
        // The name just left is kept; the shortest-held, youngest ones went.
        assert!(earlier.iter().any(|(name, _, _)| name == "n7"));
        assert!(!earlier
            .iter()
            .any(|(name, _, _)| name == "n6" || name == "n5"));
    }

    fn observe(state: &ModerationState, member: &str, name: &str, at_seconds: i64, full: bool) {
        state
            .observe_nicknames(
                "room",
                &[NicknameObservation {
                    member_id: member.into(),
                    comparable: name.into(),
                    joined_after: at(0),
                    evidence_since: None,
                    legacy_label: None,
                }],
                at(0) + Duration::seconds(at_seconds),
                full,
            )
            .unwrap();
    }

    /// A long-held name survives a detour through throwaway names even with the
    /// list full of older short spells, so its holder can still take it back.
    #[test]
    fn a_long_held_name_survives_a_detour() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        observe(&state, "ALICE", "n1", 0, true);
        for step in 2..=8 {
            observe(&state, "ALICE", &format!("n{step}"), step, false);
        }
        observe(&state, "ALICE", "alex", 10, false);
        observe(&state, "ALICE", "alex", 10_000, false);
        observe(&state, "ALICE", "t1", 10_100, false);
        observe(&state, "ALICE", "t2", 10_200, false);
        observe(&state, "ALICE", "alex", 10_300, false);
        let held = state.nickname_holding("room", "ALICE").unwrap().unwrap();
        assert_eq!(held.earlier_names.len(), EARLIER_NAMES_KEPT);
        assert!(held
            .earlier_names
            .iter()
            .any(|(name, first, last)| name == "alex"
                && *first == at(0) + Duration::seconds(8)
                && *last == at(0) + Duration::seconds(10_000)));
    }

    /// Absence is confirmed over time: an empty read is ignored, a read that
    /// misses members only starts their clock, a sighting stops it, and only
    /// `ABSENCE_CONFIRM_SECONDS` of misses ends a spell. However much of the
    /// room a read lacks, nothing gets stuck.
    #[test]
    fn absence_is_confirmed_over_time() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let roster = |count: usize| -> Vec<NicknameObservation> {
            (0..count)
                .map(|index| NicknameObservation {
                    member_id: format!("M{index}"),
                    comparable: format!("name{index}"),
                    joined_after: t(-100),
                    evidence_since: None,
                    legacy_label: None,
                })
                .collect()
        };
        let holds_name = |index: usize| {
            !state
                .nickname_holding("room", &format!("M{index}"))
                .unwrap()
                .unwrap()
                .comparable
                .is_empty()
        };
        state
            .observe_nicknames("room", &roster(8), t(0), true)
            .unwrap();
        let missing = |index: usize| {
            state
                .nickname_holding("room", &format!("M{index}"))
                .unwrap()
                .unwrap()
                .missing_since
                .is_some()
        };
        state.observe_nicknames("room", &[], t(100), true).unwrap();
        assert!((0..8).all(holds_name), "an empty read ends nothing");
        assert!(!(0..8).any(missing), "an empty read starts no clock");
        // Three of eight missing (a mass departure) starts their clocks.
        state
            .observe_nicknames("room", &roster(5), t(200), true)
            .unwrap();
        assert!((0..8).all(holds_name));
        assert!((5..8).all(missing));
        // Seen again: the clocks stop.
        state
            .observe_nicknames("room", &roster(8), t(300), true)
            .unwrap();
        assert!(!(0..8).any(missing));
        // Missing again, now for long enough.
        state
            .observe_nicknames("room", &roster(5), t(400), true)
            .unwrap();
        state
            .observe_nicknames(
                "room",
                &roster(5),
                t(400 + ABSENCE_CONFIRM_SECONDS - 1),
                true,
            )
            .unwrap();
        assert!((0..8).all(holds_name), "not yet confirmed");
        state
            .observe_nicknames("room", &roster(5), t(400 + ABSENCE_CONFIRM_SECONDS), true)
            .unwrap();
        assert!((0..5).all(holds_name));
        assert!(!(5..8).any(holds_name), "confirmed absence ends the spells");
    }

    fn roster_of(count: usize) -> Vec<NicknameObservation> {
        (0..count)
            .map(|index| NicknameObservation {
                member_id: format!("M{index}"),
                comparable: format!("name{index}"),
                joined_after: at(0),
                evidence_since: None,
                legacy_label: None,
            })
            .collect()
    }

    /// A removal the room reported starts the absence with the full count of
    /// misses, so the spell ends `ABSENCE_CONFIRM_SECONDS` later on the clock
    /// (`confirm_departures`) without waiting for more full reads, and not
    /// before. A sighting in between (the member came back) keeps it.
    #[test]
    fn a_reported_departure_ends_the_spell_after_the_confirm_time() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let name = |index: usize| {
            state
                .nickname_holding("room", &format!("M{index}"))
                .unwrap()
                .unwrap()
                .comparable
        };
        state
            .observe_nicknames("room", &roster_of(3), t(0), true)
            .unwrap();
        assert!(state.note_member_departed("room", "M1", t(100)).unwrap());
        assert!(state.note_member_departed("room", "M2", t(100)).unwrap());
        assert!(!state
            .note_member_departed("room", "NOBODY", t(100))
            .unwrap());
        // A second report does not restart the clock.
        state.note_member_departed("room", "M1", t(500)).unwrap();
        assert_eq!(
            state
                .confirm_departures("room", t(100 + ABSENCE_CONFIRM_SECONDS - 1))
                .unwrap(),
            0
        );
        assert_eq!(name(1), "name1", "not yet");
        // M2 is seen again (a member_added and its nickname, or a message).
        state
            .observe_nicknames("room", &roster_of(3)[2..], t(200), false)
            .unwrap();
        assert_eq!(
            state
                .confirm_departures("room", t(100 + ABSENCE_CONFIRM_SECONDS))
                .unwrap(),
            1
        );
        assert_eq!(name(1), "", "the departed member's claim has ended");
        let ended = state.nickname_holding("room", "M1").unwrap().unwrap();
        assert_eq!(ended.last_seen, t(0), "last seen when really seen");
        assert_eq!(name(2), "name2", "back in time: kept");
        assert_eq!(name(0), "name0", "never reported: untouched");
        assert_eq!(
            state
                .confirm_departures("room", t(100 + 2 * ABSENCE_CONFIRM_SECONDS))
                .unwrap(),
            0,
            "an ended spell is not ended again"
        );
    }

    /// Two missed reads never end a spell, however far apart: a node restart
    /// produces exactly one degraded read before it and one after.
    #[test]
    fn two_missed_reads_never_end_a_spell() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        let name = |index: usize| {
            state
                .nickname_holding("room", &format!("M{index}"))
                .unwrap()
                .unwrap()
                .comparable
        };
        state
            .observe_nicknames("room", &roster_of(8), t(0), true)
            .unwrap();
        state
            .observe_nicknames("room", &roster_of(7), t(100), true)
            .unwrap();
        state
            .observe_nicknames(
                "room",
                &roster_of(7),
                t(100 + 10 * ABSENCE_CONFIRM_SECONDS),
                true,
            )
            .unwrap();
        assert_eq!(name(7), "name7", "two misses end nothing");
        state
            .observe_nicknames(
                "room",
                &roster_of(7),
                t(101 + 10 * ABSENCE_CONFIRM_SECONDS),
                true,
            )
            .unwrap();
        assert_eq!(
            name(7),
            "",
            "the third miss, long enough after the first, does"
        );
    }

    /// A message sighting stops the absence count, just as a roster read does.
    #[test]
    fn a_message_sighting_stops_the_absence_count() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        state
            .observe_nicknames("room", &roster_of(8), t(0), true)
            .unwrap();
        state
            .observe_nicknames("room", &roster_of(7), t(100), true)
            .unwrap();
        let missed = state.nickname_holding("room", "M7").unwrap().unwrap();
        assert_eq!(missed.missing_since, Some(t(100)));
        assert_eq!(missed.missed_reads, 1);
        observe(&state, "M7", "name7", 200, false);
        let seen = state.nickname_holding("room", "M7").unwrap().unwrap();
        assert_eq!(seen.missing_since, None);
        assert_eq!(seen.missed_reads, 0);
    }

    /// Missing from `ABSENCE_CONFIRM_READS` full roster reads spanning
    /// `ABSENCE_CONFIRM_SECONDS` ends a spell; a single message never ends
    /// anyone else's.
    #[test]
    fn a_member_missing_from_full_roster_reads_ends_their_spell() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let t = |seconds: i64| at(0) + Duration::seconds(seconds);
        state
            .observe_nicknames(
                "room",
                &[
                    NicknameObservation {
                        member_id: "ALICE".into(),
                        comparable: "alex".into(),
                        joined_after: t(-100),
                        evidence_since: None,
                        legacy_label: None,
                    },
                    NicknameObservation {
                        member_id: "BOB".into(),
                        comparable: "bobby".into(),
                        joined_after: t(-100),
                        evidence_since: None,
                        legacy_label: None,
                    },
                ],
                t(0),
                true,
            )
            .unwrap();
        // A single message from Bob ends nobody's spell.
        observe(&state, "BOB", "bobby", 50, false);
        assert_eq!(
            state
                .nickname_holding("room", "ALICE")
                .unwrap()
                .unwrap()
                .comparable,
            "alex"
        );
        // Full roster reads without Alice end her spell once she has been
        // missing for `ABSENCE_CONFIRM_SECONDS`.
        let read = |with_alice: bool| {
            let mut members = vec![("BOB".to_owned(), "bobby".to_owned())];
            members.extend((1..=6).map(|index| (format!("M{index}"), format!("m{index}"))));
            if with_alice {
                members.push(("ALICE".to_owned(), "alex".to_owned()));
            }
            members
                .into_iter()
                .map(|(member_id, comparable)| NicknameObservation {
                    member_id,
                    comparable,
                    joined_after: t(-100),
                    evidence_since: None,
                    legacy_label: None,
                })
                .collect::<Vec<_>>()
        };
        state
            .observe_nicknames("room", &read(true), t(60), true)
            .unwrap();
        state
            .observe_nicknames("room", &read(false), t(100), true)
            .unwrap();
        assert_eq!(
            state
                .nickname_holding("room", "ALICE")
                .unwrap()
                .unwrap()
                .comparable,
            "alex",
            "one missed read only starts the count"
        );
        state
            .observe_nicknames("room", &read(false), t(1000), true)
            .unwrap();
        state
            .observe_nicknames("room", &read(false), t(100 + ABSENCE_CONFIRM_SECONDS), true)
            .unwrap();
        let gone = state.nickname_holding("room", "ALICE").unwrap().unwrap();
        assert_eq!(gone.comparable, "");
        assert_eq!(gone.not_before, t(60));
        assert_eq!(gone.since, t(100 + ABSENCE_CONFIRM_SECONDS));
        assert!(gone
            .earlier_names
            .contains(&("alex".to_owned(), t(-100), t(60))));
        // Returning under the same name, the earlier spell is there to protect
        // her, and the new spell starts after the absence.
        observe(
            &state,
            "ALICE",
            "alex",
            200 + ABSENCE_CONFIRM_SECONDS,
            false,
        );
        let back = state.nickname_holding("room", "ALICE").unwrap().unwrap();
        assert_eq!(back.comparable, "alex");
        assert_eq!(
            back.not_before,
            t(60),
            "bounded by her real last sighting, not the confirmation time"
        );
        assert!(back.earlier_names.iter().any(|(name, _, _)| name == "alex"));
    }

    #[test]
    fn warning_preflight_refuses_edited_deleted_or_wrong_author_messages() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let original = message("m", "original", at(1));
        let original_hash = original.content_hash();
        state.record_message(original, 100, 4096).unwrap();
        assert!(state
            .message_is_current("room", "m", "member", &original_hash)
            .unwrap());
        assert!(!state
            .message_is_current("room", "m", "wrong-member", &original_hash)
            .unwrap());

        state
            .record_message(message("m", "edited", at(2)), 100, 4096)
            .unwrap();
        assert!(!state
            .message_is_current("room", "m", "member", &original_hash)
            .unwrap());
        let edited_hash = message("m", "edited", at(2)).content_hash();
        assert!(state
            .message_is_current("room", "m", "member", &edited_hash)
            .unwrap());

        state.record_deletion("room", "m", at(3)).unwrap();
        assert!(!state
            .message_is_current("room", "m", "member", &edited_hash)
            .unwrap());
    }

    /// `Nsfw` was split out of `OffTopic` to change what a member is TOLD, not
    /// what happens to them, and sharing a warning group is what keeps their
    /// escalation history continuous across the split. A regression here would
    /// silently reset the ladder for anyone whose findings mix the two, which
    /// no policy-level test can see.
    #[test]
    fn nsfw_and_off_topic_share_one_escalation_history() {
        assert_eq!(
            warning_group(Category::Nsfw),
            warning_group(Category::OffTopic)
        );
        assert_eq!(warning_group(Category::Nsfw), "off_topic");
        // And they are still distinct from an unrelated group.
        assert_ne!(
            warning_group(Category::Nsfw),
            warning_group(Category::Hostility)
        );
    }

    #[test]
    fn warning_groups_prevent_category_label_evasion() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let warning = WarningRecord {
            room_owner: "room".into(),
            member_id: "member".into(),
            category: Category::Hostility,
            warned_at: at(1),
            expires_at: at(1) + Duration::hours(24),
            triggering_message_id: "m1".into(),
        };
        state.record_warning(&warning).unwrap();
        assert!(state
            .active_warning("room", "member", Category::Hostility, at(2))
            .unwrap()
            .is_some());
    }

    #[test]
    fn deleting_the_warned_message_clears_only_its_warning() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let warning = |category, message: &str| WarningRecord {
            room_owner: "room".into(),
            member_id: "member".into(),
            category,
            warned_at: at(1),
            expires_at: at(1) + Duration::hours(24),
            triggering_message_id: message.into(),
        };
        state
            .record_warning(&warning(Category::OffTopic, "m1"))
            .unwrap();
        state
            .record_warning(&warning(Category::Hostility, "m2"))
            .unwrap();
        state
            .record_warning(&WarningRecord {
                member_id: "someone-else".into(),
                ..warning(Category::OffTopic, "m1")
            })
            .unwrap();
        for id in ["m1", "m2", "m3"] {
            state
                .record_message(message(id, "text", at(0)), 100, 4096)
                .unwrap();
        }

        let grace = Duration::minutes(5);
        let clear = |message: &str| {
            state
                .clear_unseen_warning("room", "member", message, grace)
                .unwrap()
        };
        // No recorded deletion, nothing cleared.
        assert!(!clear("m1"));
        assert!(!clear("m3"));

        // A seen hostility warning is never cleared, however prompt the
        // deletion: insult, delete, repeat must not wipe the strike.
        state.record_deletion("room", "m2", at(2)).unwrap();
        assert!(!clear("m2"));

        // Deleted long after the member could have seen it: the strike stands.
        state
            .record_warning(&WarningRecord {
                member_id: "late".into(),
                ..warning(Category::OffTopic, "m5")
            })
            .unwrap();
        state
            .record_message(message("m5", "text", at(0)), 100, 4096)
            .unwrap();
        state
            .record_deletion("room", "m5", at(1) + Duration::minutes(10))
            .unwrap();
        assert!(!state
            .clear_unseen_warning("room", "late", "m5", grace)
            .unwrap());
        assert!(state
            .active_warning("room", "late", Category::OffTopic, at(2))
            .unwrap()
            .is_some());
        // Observed deleted within the grace: most likely unseen, so cleared.
        state.record_deletion("room", "m1", at(1) + grace).unwrap();
        assert!(clear("m1"));
        assert!(state
            .active_warning("room", "member", Category::OffTopic, at(2))
            .unwrap()
            .is_none());
        assert!(
            state
                .active_warning("room", "member", Category::Hostility, at(2))
                .unwrap()
                .is_some(),
            "a hostility warning must survive"
        );
        assert!(
            state
                .active_warning("room", "someone-else", Category::OffTopic, at(2))
                .unwrap()
                .is_some(),
            "another member's warning must survive"
        );
    }

    #[test]
    fn pending_ban_suppresses_repeated_classification_after_restart() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        {
            let state = ModerationState::open(&path).unwrap();
            state
                .mark_pending_ban(&PendingBan {
                    verifying_key: None,
                    room_owner: "room".into(),
                    member_id: "member".into(),
                    decision_id: "decision".into(),
                    created_at: at(1),
                })
                .unwrap();
        }
        let state = ModerationState::open(&path).unwrap();
        assert_eq!(
            state
                .pending_ban("room", "member")
                .unwrap()
                .unwrap()
                .decision_id,
            "decision"
        );
    }

    #[test]
    fn ban_claim_is_persistent_rate_limited_and_never_retried() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let state = ModerationState::open(&path).unwrap();
        let pending = |member: &str, decision: &str, created_at| PendingBan {
            verifying_key: None,
            room_owner: "room".into(),
            member_id: member.into(),
            decision_id: decision.into(),
            created_at,
        };
        assert_eq!(
            state
                .claim_ban(
                    &pending("member-a", "decision-a", at(1)),
                    at(1),
                    Duration::seconds(60),
                    5,
                    20,
                )
                .unwrap(),
            BanClaim::Claimed
        );
        assert_eq!(
            state
                .claim_ban(
                    &pending("member-a", "decision-retry", at(2)),
                    at(2),
                    Duration::seconds(60),
                    5,
                    20,
                )
                .unwrap(),
            BanClaim::AlreadyPending
        );
        assert_eq!(
            state
                .claim_ban(
                    &pending("member-b", "decision-b", at(2)),
                    at(2),
                    Duration::seconds(60),
                    5,
                    20,
                )
                .unwrap(),
            BanClaim::Spaced {
                retry_at: at(1) + Duration::seconds(60)
            }
        );
        drop(state);
        let state = ModerationState::open(&path).unwrap();
        assert_eq!(
            state
                .claim_ban(
                    &pending("member-a", "decision-after-restart", at(2)),
                    at(2),
                    Duration::seconds(60),
                    5,
                    20,
                )
                .unwrap(),
            BanClaim::AlreadyPending
        );
    }

    /// A spent hourly or daily cap is reported as such even when the spacing
    /// would refuse too: waiting a minute would not help.
    #[test]
    fn a_spent_cap_outranks_the_spacing() {
        for (per_hour, per_day) in [(1, 20), (5, 1)] {
            let dir = tempdir().unwrap();
            let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
            let claim = |member: &str, second| {
                let pending = PendingBan {
                    verifying_key: None,
                    room_owner: "room".into(),
                    member_id: member.into(),
                    decision_id: format!("d-{member}"),
                    created_at: at(second),
                };
                state
                    .claim_ban(
                        &pending,
                        at(second),
                        Duration::seconds(60),
                        per_hour,
                        per_day,
                    )
                    .unwrap()
            };
            assert_eq!(claim("a", 1), BanClaim::Claimed);
            assert_eq!(claim("b", 2), BanClaim::RateLimited);
        }
    }

    #[test]
    fn provisional_bans_have_their_own_budget_and_no_spacing() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = |member: &str, at| PendingBan {
            verifying_key: None,
            room_owner: "room".into(),
            member_id: member.into(),
            decision_id: format!("d-{member}"),
            created_at: at,
        };
        // 30 provisional bans in the same second: no spacing, budget 30/hour.
        for n in 0..30 {
            assert_eq!(
                state
                    .claim_provisional_ban(&pending(&format!("p{n}"), at(1)), at(1), 30, 240)
                    .unwrap(),
                BanClaim::Claimed,
                "ban {n}"
            );
        }
        assert_eq!(
            state
                .claim_provisional_ban(&pending("p30", at(2)), at(2), 30, 240)
                .unwrap(),
            BanClaim::RateLimited
        );
        // A full member is untouched by the provisional bans: the full limits
        // (5/hour, 60 s spacing) count only full-member bans.
        assert_eq!(
            state
                .claim_ban(
                    &pending("full-a", at(3)),
                    at(3),
                    Duration::seconds(60),
                    5,
                    20
                )
                .unwrap(),
            BanClaim::Claimed
        );
        assert_eq!(
            state
                .claim_ban(
                    &pending("full-b", at(4)),
                    at(4),
                    Duration::seconds(60),
                    5,
                    20
                )
                .unwrap(),
            BanClaim::Spaced {
                retry_at: at(3) + Duration::seconds(60)
            }
        );
        // ... and a full-member ban does not eat provisional budget.
        let later = at(1) + Duration::hours(1) + Duration::seconds(10);
        assert_eq!(
            state
                .claim_provisional_ban(&pending("p-late", later), later, 30, 240)
                .unwrap(),
            BanClaim::Claimed
        );
    }

    #[test]
    fn released_ban_claim_frees_the_member_and_the_rate_slot() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let pending = PendingBan {
            verifying_key: None,
            room_owner: "room".into(),
            member_id: "m".into(),
            decision_id: "d".into(),
            created_at: at(1),
        };
        let claim = |s: &ModerationState| {
            s.claim_ban(&pending, at(1), Duration::seconds(60), 5, 20)
                .unwrap()
        };
        assert_eq!(claim(&state), BanClaim::Claimed);
        assert_eq!(claim(&state), BanClaim::AlreadyPending);
        state.release_ban(&pending).unwrap();
        assert!(state.pending_ban("room", "m").unwrap().is_none());
        assert_eq!(
            claim(&state),
            BanClaim::Claimed,
            "claimable again, slot freed"
        );
    }

    #[test]
    fn authenticated_moderator_reply_cancels_delayed_nudge() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert!(state
            .schedule_low_severity(&PendingLowSeverity {
                policy_version: "policy-v1".into(),
                decision_id: "d".into(),
                room_owner: "room".into(),
                target_message_id: "target-message".into(),
                target_member_id: "new-member".into(),
                classified_content_hash: "hash".into(),
                classified_nickname: String::new(),
                display_nickname: String::new(),
                about_nickname: false,
                action: LowSeverityAction::Nudge,
                category: Category::Hostility,
                created_at: at(1),
                execute_after: at(1) + Duration::seconds(60),
                cancelled_by_member_id: None,
                completed_at: None,
                outcome: None,
                reply_message_id: None,
                reply_retracted_at: None,
            })
            .unwrap());
        assert!(!state
            .cancel_if_handled_by_moderator(
                "room",
                "target-message",
                "nickname-spoofing-attacker",
                &["owner-id".into()],
            )
            .unwrap());
        assert!(state
            .cancel_if_handled_by_moderator(
                "room",
                "target-message",
                "owner-id",
                &["owner-id".into()],
            )
            .unwrap());
        assert!(state
            .due_low_severity(at(1) + Duration::seconds(120))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn claims_only_one_action_per_global_interval_and_never_replays_claim() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let state = ModerationState::open(&path).unwrap();
        for (id, member) in [("one", "member-a"), ("two", "member-b")] {
            assert!(state
                .schedule_low_severity(&PendingLowSeverity {
                    policy_version: "policy-v1".into(),
                    decision_id: id.into(),
                    room_owner: "room".into(),
                    target_message_id: id.into(),
                    target_member_id: member.into(),
                    classified_content_hash: "hash".into(),
                    classified_nickname: String::new(),
                    display_nickname: String::new(),
                    about_nickname: false,
                    action: LowSeverityAction::FormalWarning,
                    category: Category::OffTopic,
                    created_at: at(1),
                    execute_after: at(2),
                    cancelled_by_member_id: None,
                    completed_at: None,
                    outcome: None,
                    reply_message_id: None,
                    reply_retracted_at: None,
                })
                .unwrap());
        }
        let first = state
            .claim_due_low_severity(
                at(3),
                "policy-v1",
                Duration::seconds(300),
                Duration::hours(24),
                Duration::seconds(600),
            )
            .unwrap()
            .unwrap();
        assert_eq!(first.outcome, Some(LowSeverityOutcome::Claimed));
        drop(state);
        let state = ModerationState::open(&path).unwrap();
        assert!(state
            .claim_due_low_severity(
                at(4),
                "policy-v1",
                Duration::seconds(300),
                Duration::hours(24),
                Duration::seconds(600),
            )
            .unwrap()
            .is_none());
        state
            .complete_low_severity(&first, LowSeverityOutcome::Sent, at(4))
            .unwrap();
        assert!(state
            .claim_due_low_severity(
                at(4),
                "policy-v1",
                Duration::seconds(300),
                Duration::hours(24),
                Duration::seconds(600),
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn queued_action_from_an_old_policy_is_suppressed() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert!(state
            .schedule_low_severity(&PendingLowSeverity {
                policy_version: "old-policy".into(),
                decision_id: "old-decision".into(),
                room_owner: "room".into(),
                target_message_id: "old-message".into(),
                target_member_id: "member".into(),
                classified_content_hash: "hash".into(),
                classified_nickname: String::new(),
                display_nickname: String::new(),
                about_nickname: false,
                action: LowSeverityAction::Nudge,
                category: Category::Hostility,
                created_at: at(1),
                execute_after: at(2),
                cancelled_by_member_id: None,
                completed_at: None,
                outcome: None,
                reply_message_id: None,
                reply_retracted_at: None,
            })
            .unwrap());

        assert!(state
            .claim_due_low_severity(
                at(3),
                "new-policy",
                Duration::seconds(300),
                Duration::hours(24),
                Duration::seconds(600),
            )
            .unwrap()
            .is_none());
        assert!(state.due_low_severity(at(4)).unwrap().is_empty());
    }
}

#[cfg(test)]
mod reply_retraction_tests {
    use super::*;
    use tempfile::tempdir;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    /// A record queued by a binary that predates `display_nickname` decodes,
    /// and its heads-up then says "someone".
    #[test]
    fn pending_without_display_nickname_decodes_as_empty() {
        let mut value = serde_json::to_value(pending("m", "a")).unwrap();
        value.as_object_mut().unwrap().remove("display_nickname");
        let decoded: PendingLowSeverity = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.display_nickname, "");
    }

    #[test]
    fn off_topic_invite_pause_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert_eq!(
            state.off_topic_invite_paused_until("room", "ot").unwrap(),
            None
        );
        let until = Utc::now() + Duration::hours(1);
        state.pause_off_topic_invites("room", "ot", until).unwrap();
        let read = state
            .off_topic_invite_paused_until("room", "ot")
            .unwrap()
            .unwrap();
        assert_eq!(read.timestamp(), until.timestamp());
        assert_eq!(
            state.off_topic_invite("room", "ot", "MEMBER").unwrap(),
            None
        );
    }

    #[test]
    fn off_topic_heads_ups_are_taken_once_and_only_for_removed_members() {
        let dir = tempfile::tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        for (member, id) in [("GONE", Some("h1")), ("STAYS", Some("h2")), ("NOID", None)] {
            state
                .record_off_topic_invite(
                    "room",
                    "ot",
                    member,
                    &OffTopicInvite {
                        invited_at: Some(Utc::now()),
                        heads_up_message_ids: id.map(str::to_owned).into_iter().collect(),
                    },
                )
                .unwrap();
        }
        // Another room's records sharing a prefix are not touched.
        state
            .record_off_topic_invite(
                "room2",
                "ot",
                "GONE",
                &OffTopicInvite {
                    invited_at: Some(Utc::now()),
                    heads_up_message_ids: vec!["other".into(), "other2".into()],
                },
            )
            .unwrap();
        state
            .record_off_topic_invite(
                "room",
                "ot",
                "TWICE",
                &OffTopicInvite {
                    invited_at: None,
                    heads_up_message_ids: vec!["t1".into(), "t2".into()],
                },
            )
            .unwrap();
        let both = state
            .take_off_topic_heads_ups_for("room", "ot", |m| m == "TWICE")
            .unwrap();
        assert_eq!(
            both,
            vec![
                ("TWICE".to_owned(), "t1".to_owned()),
                ("TWICE".to_owned(), "t2".to_owned())
            ]
        );
        assert!(state
            .off_topic_invite("room", "ot", "TWICE")
            .unwrap()
            .unwrap()
            .heads_up_message_ids
            .is_empty());
        // An attempt added after a take keeps what the take left, and adds to it.
        state
            .add_off_topic_invite_attempt("room", "ot", "TWICE", Some("t3".into()), None)
            .unwrap();
        let after = state
            .off_topic_invite("room", "ot", "TWICE")
            .unwrap()
            .unwrap();
        assert_eq!(after.heads_up_message_ids, vec!["t3".to_owned()]);
        assert_eq!(after.invited_at, None);
        // A confirmed time survives a later attempt whose outcome is unknown.
        let confirmed = Utc::now() - Duration::hours(30);
        state
            .add_off_topic_invite_attempt("room", "ot", "TWICE", None, Some(confirmed))
            .unwrap();
        state
            .add_off_topic_invite_attempt("room", "ot", "TWICE", Some("t4".into()), None)
            .unwrap();
        let after = state
            .off_topic_invite("room", "ot", "TWICE")
            .unwrap()
            .unwrap();
        assert_eq!(
            after.invited_at.map(|at| at.timestamp()),
            Some(confirmed.timestamp())
        );
        assert_eq!(
            after.heads_up_message_ids,
            vec!["t3".to_owned(), "t4".to_owned()]
        );
        let removed = |m: &str| m == "GONE" || m == "NOID";
        let taken = state
            .take_off_topic_heads_ups_for("room", "ot", removed)
            .unwrap();
        assert_eq!(taken, vec![("GONE".to_owned(), "h1".to_owned())]);
        assert!(state
            .take_off_topic_heads_ups_for("room", "ot", removed)
            .unwrap()
            .is_empty());
        // The invitation itself stays recorded.
        assert!(state
            .off_topic_invite("room", "ot", "GONE")
            .unwrap()
            .is_some());
        assert_eq!(
            state
                .off_topic_invite("room2", "ot", "GONE")
                .unwrap()
                .unwrap()
                .heads_up_message_ids,
            vec!["other".to_owned(), "other2".to_owned()]
        );
    }

    /// A record queued by a binary that predates `about_nickname` decodes,
    /// and gets the ordinary reply text.
    #[test]
    fn pending_without_about_nickname_decodes_as_false() {
        let mut value = serde_json::to_value(pending("m", "a")).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("about_nickname")
            .unwrap();
        let decoded: PendingLowSeverity = serde_json::from_value(value).unwrap();
        assert!(!decoded.about_nickname);
    }

    fn pending(target_message_id: &str, member_id: &str) -> PendingLowSeverity {
        PendingLowSeverity {
            policy_version: "policy".into(),
            decision_id: format!("decision-{target_message_id}"),
            room_owner: "room".into(),
            target_message_id: target_message_id.into(),
            target_member_id: member_id.into(),
            classified_content_hash: "hash".into(),
            classified_nickname: String::new(),
            display_nickname: String::new(),
            about_nickname: false,
            action: LowSeverityAction::Nudge,
            category: Category::Nsfw,
            created_at: at(0),
            execute_after: at(0),
            cancelled_by_member_id: None,
            completed_at: None,
            outcome: None,
            reply_message_id: None,
            reply_retracted_at: None,
        }
    }

    /// Schedule, claim and send, as `warning_loop` does, returning the record.
    fn sent(state: &ModerationState, target: &str, member: &str) -> PendingLowSeverity {
        let record = pending(target, member);
        assert!(state.schedule_low_severity(&record).unwrap());
        let claimed = state
            .claim_due_low_severity(
                at(1),
                "policy",
                Duration::zero(),
                Duration::zero(),
                Duration::seconds(300),
            )
            .unwrap()
            .expect("the action is due and uncontended");
        state
            .complete_low_severity(&claimed, LowSeverityOutcome::Sent, at(1))
            .unwrap();
        claimed
    }

    #[test]
    fn a_reply_to_a_deleted_message_is_taken_exactly_once() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let record = sent(&state, "target", "member");
        state.record_low_severity_reply(&record, "reply-1").unwrap();

        // Only the target's author can delete it, so an event naming anyone
        // else is not about this reply.
        assert_eq!(
            state
                .take_low_severity_reply("room", "target", "someone-else", at(2))
                .unwrap(),
            None
        );
        assert_eq!(
            state
                .take_low_severity_reply("room", "target", "member", at(2))
                .unwrap(),
            Some("reply-1".into())
        );
        // A second trigger (the roster read, a redelivered delete) finds it taken.
        assert_eq!(
            state
                .take_low_severity_reply("room", "target", "member", at(3))
                .unwrap(),
            None
        );
        assert!(state
            .take_low_severity_replies_for("room", |_| true, at(3))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_reply_with_no_recorded_id_is_never_taken() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        sent(&state, "target", "member");
        assert_eq!(
            state
                .take_low_severity_reply("room", "target", "member", at(2))
                .unwrap(),
            None
        );
        assert_eq!(
            state
                .take_low_severity_reply("room", "unknown", "member", at(2))
                .unwrap(),
            None
        );
    }

    #[test]
    fn replies_are_taken_only_for_members_reported_removed() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let banned = sent(&state, "target-a", "banned");
        state.record_low_severity_reply(&banned, "reply-a").unwrap();
        // Both intervals are zero, so a second claim is allowed at once.
        let present = sent(&state, "target-b", "present");
        state
            .record_low_severity_reply(&present, "reply-b")
            .unwrap();

        let taken = state
            .take_low_severity_replies_for("room", |member| member == "banned", at(2))
            .unwrap();
        assert_eq!(taken, vec![("banned".into(), "reply-a".into())]);
        // Taken by the ban sweep means taken: a later delete event or sweep for
        // the same reply finds nothing to retract a second time.
        assert_eq!(
            state
                .take_low_severity_reply("room", "target-a", "banned", at(3))
                .unwrap(),
            None
        );
        assert!(state
            .take_low_severity_replies_for("room", |member| member == "banned", at(3))
            .unwrap()
            .is_empty());
        // Another room's records are never touched.
        assert!(state
            .take_low_severity_replies_for("other-room", |_| true, at(2))
            .unwrap()
            .is_empty());
        // The present member's reply is still there to be taken later.
        assert_eq!(
            state
                .take_low_severity_reply("room", "target-b", "present", at(3))
                .unwrap(),
            Some("reply-b".into())
        );
    }

    /// Records already on disk when this ships carry neither field. They must
    /// keep loading, or the claim scan skips them.
    #[test]
    fn records_written_before_reply_tracking_still_load() {
        let mut value = serde_json::to_value(pending("target", "member")).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("reply_message_id");
        object.remove("reply_retracted_at");
        let loaded: PendingLowSeverity = serde_json::from_value(value).unwrap();
        assert_eq!(loaded.reply_message_id, None);
        assert_eq!(loaded.reply_retracted_at, None);
    }

    #[test]
    fn only_a_delete_event_marks_a_message_deleted() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        let message = VerifiedMessage {
            message_id: "m1".into(),
            room_owner: "room".into(),
            author_id: "member".into(),
            nickname: "name".into(),
            content: "hello".into(),
            author_claimed_at: at(0),
            first_observed_at: at(0),
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        };
        assert!(!state.message_is_deleted("room", "m1").unwrap());
        state.record_message(message.clone(), 10, 4096).unwrap();
        assert!(!state.message_is_deleted("room", "m1").unwrap());
        // An edit is not a deletion.
        let edited = VerifiedMessage {
            content: "hello again".into(),
            edited: true,
            ..message
        };
        state.record_message(edited, 10, 4096).unwrap();
        assert!(!state.message_is_deleted("room", "m1").unwrap());
        state.record_deletion("room", "m1", at(5)).unwrap();
        assert!(state.message_is_deleted("room", "m1").unwrap());
    }

    fn name_deadline(member: &str, target: &str, notice: Option<&str>) -> PendingImpersonation {
        PendingImpersonation {
            room_owner: "room".into(),
            member_id: member.into(),
            member_key: String::new(),
            impersonated_member_id: "HOLDER".into(),
            warned_name: "name".into(),
            target_message_id: target.into(),
            warning_message_id: notice.map(str::to_owned),
            warned_at: at(0),
            enforce_after: at(0) + Duration::seconds(1800),
            first_deadline: at(0) + Duration::seconds(1800),
            warning_sent: true,
            dormant: false,
        }
    }

    /// A banned member's same-name deadline is closed with them, so its notice
    /// can come down at once instead of at the deadline.
    #[test]
    fn name_deadlines_are_taken_only_for_removed_members() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert!(state
            .schedule_impersonation(&name_deadline("banned", "t1", Some("n1")))
            .unwrap());
        assert!(state
            .schedule_impersonation(&name_deadline("present", "t2", Some("n2")))
            .unwrap());

        let taken = state
            .take_name_deadlines_for("room", |member| member == "banned")
            .unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].warning_message_id.as_deref(), Some("n1"));
        assert!(state
            .pending_impersonation("room", "banned")
            .unwrap()
            .is_none());
        assert!(state
            .pending_impersonation("room", "present")
            .unwrap()
            .is_some());
        assert!(state
            .take_name_deadlines_for("other-room", |_| true)
            .unwrap()
            .is_empty());
    }

    /// A ban sweeps the target with no delete event, so a reply still queued
    /// for a banned member would pass the preflight and be posted to nothing.
    #[test]
    fn a_queued_reply_to_a_removed_member_is_closed_unposted() {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        assert!(state
            .schedule_low_severity(&pending("target", "banned"))
            .unwrap());
        assert!(state
            .schedule_low_severity(&pending("other", "present"))
            .unwrap());

        let taken = state
            .take_low_severity_replies_for("room", |member| member == "banned", at(1))
            .unwrap();
        assert!(taken.is_empty(), "nothing was posted, so nothing to delete");
        let due = state.due_low_severity(at(1)).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].target_member_id, "present");
    }
}

#[cfg(test)]
mod name_notice_tests {
    use super::*;
    use tempfile::tempdir;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    fn notice(member: &str, target: &str, noticed: i64) -> NameNotice {
        NameNotice {
            room_owner: "room".into(),
            member_id: member.into(),
            warned_name: "name".into(),
            target_message_id: target.into(),
            notice_message_id: Some(format!("notice-{member}")),
            noticed_at: at(noticed),
            decision_id: "decision".into(),
            sent: true,
            seen: false,
            posted_at: Some(at(noticed)),
            renewals: 0,
            category: Some(Category::Nsfw),
        }
    }

    fn open() -> (tempfile::TempDir, ModerationState) {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        (dir, state)
    }

    #[test]
    fn one_notice_per_member_and_updates_only_the_same_one() {
        let (_dir, state) = open();
        assert!(state.reserve_name_notice(&notice("m", "t1", 0)).unwrap());
        assert!(!state.reserve_name_notice(&notice("m", "t2", 5)).unwrap());
        assert!(state
            .reserve_name_notice(&notice("other", "t3", 5))
            .unwrap());

        // An update for a notice that has since been replaced is refused.
        assert!(!state.update_name_notice(&notice("m", "t1", 9)).unwrap());
        let mut posted = notice("m", "t1", 0);
        posted.notice_message_id = Some("posted".into());
        assert!(state.update_name_notice(&posted).unwrap());
        assert_eq!(state.name_notice("room", "m").unwrap(), Some(posted));
    }

    #[test]
    fn a_notice_is_taken_once_and_only_by_its_own_identity() {
        let (_dir, state) = open();
        assert!(state.reserve_name_notice(&notice("m", "t1", 0)).unwrap());
        assert!(state
            .take_name_notice("room", "m", at(1))
            .unwrap()
            .is_none());
        assert!(state
            .take_name_notice("room", "m", at(0))
            .unwrap()
            .is_some());
        assert!(state
            .take_name_notice("room", "m", at(0))
            .unwrap()
            .is_none());
        assert!(state.name_notice("room", "m").unwrap().is_none());
    }

    #[test]
    fn notices_are_taken_by_predicate_within_one_room() {
        let (_dir, state) = open();
        assert!(state.reserve_name_notice(&notice("a", "t1", 0)).unwrap());
        assert!(state.reserve_name_notice(&notice("b", "t2", 100)).unwrap());
        let taken = state
            .take_name_notices_where("room", |n| n.target_message_id == "t1")
            .unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].member_id, "a");
        assert!(state
            .take_name_notices_where("elsewhere", |_| true)
            .unwrap()
            .is_empty());
        let expired = state
            .take_name_notices_where("room", |n| n.noticed_at < at(200))
            .unwrap();
        assert_eq!(expired.len(), 1);
        assert!(state.name_notice("room", "b").unwrap().is_none());
    }

    #[test]
    fn name_notices_are_rate_limited_room_wide() {
        let (_dir, state) = open();
        let interval = Duration::seconds(60);
        assert!(state
            .claim_name_notice_slot("room", at(0), interval)
            .unwrap());
        assert!(!state
            .claim_name_notice_slot("room", at(59), interval)
            .unwrap());
        assert!(state
            .claim_name_notice_slot("other", at(59), interval)
            .unwrap());
        assert!(state
            .claim_name_notice_slot("room", at(60), interval)
            .unwrap());
    }

    mod ban_markers {
        use super::*;

        fn pending(
            member: &str,
            key: Option<&str>,
            decision: &str,
            created: DateTime<Utc>,
        ) -> PendingBan {
            PendingBan {
                room_owner: "room".into(),
                member_id: member.into(),
                verifying_key: key.map(str::to_owned),
                decision_id: decision.into(),
                created_at: created,
            }
        }

        fn claim(state: &ModerationState, p: &PendingBan, now: DateTime<Utc>) -> BanClaim {
            state.claim_provisional_ban(p, now, 30, 240).unwrap()
        }

        /// Two keys sharing a short id are different targets. A marker keyed by
        /// the short id made the second invisible to the bot.
        #[test]
        fn markers_are_keyed_by_the_full_key_and_a_shared_short_id_is_skipped() {
            let (_dir, state) = open();
            let now = at(1000);
            assert_eq!(
                claim(&state, &pending("SAMEID01", Some("KEY-A"), "d1", now), now),
                BanClaim::Claimed
            );
            // Same key, or a different key with the same short id: fail safe.
            assert_eq!(
                claim(&state, &pending("SAMEID01", Some("KEY-A"), "d3", now), now),
                BanClaim::AlreadyPending
            );
            assert_eq!(
                claim(&state, &pending("SAMEID01", Some("KEY-B"), "d2", now), now),
                BanClaim::AlreadyPending
            );
            assert!(state.has_pending_ban("room", "SAMEID01", None).unwrap());
            // The marker itself is stored under the full key.
            assert!(state.pending_ban("room", "KEY-A").unwrap().is_some());
        }

        /// A full member claimed under the full key is seen by a keyless claim
        /// for the same short id (the roster was unreadable the second time).
        #[test]
        fn a_keyless_claim_sees_a_keyed_marker() {
            let (_dir, state) = open();
            let now = at(1000);
            let keyed = pending("FULL0001", Some("KEY-FULL"), "k1", now);
            assert_eq!(
                state
                    .claim_ban(&keyed, now, Duration::seconds(0), 5, 20)
                    .unwrap(),
                BanClaim::Claimed
            );
            let keyless = pending("FULL0001", None, "k2", now + Duration::seconds(5));
            assert_eq!(
                state
                    .claim_ban(
                        &keyless,
                        now + Duration::seconds(5),
                        Duration::seconds(0),
                        5,
                        20
                    )
                    .unwrap(),
                BanClaim::AlreadyPending
            );
        }

        /// A marker written before the key existed has no `verifying_key` in its
        /// JSON and is keyed by the short id. It still loads, and the two forms
        /// see each other: a keyed claim for the same short id is blocked by it,
        /// and a keyless claim is blocked by a keyed one.
        #[test]
        fn legacy_and_keyed_markers_see_each_other() {
            let (_dir, state) = open();
            let legacy = br#"{"room_owner":"room","member_id":"OLDID001","decision_id":"old","created_at":"2026-01-01T00:00:00Z"}"#;
            {
                let write = state.database.begin_write().unwrap();
                write
                    .open_table(PENDING_BANS)
                    .unwrap()
                    .insert("room:OLDID001", legacy.as_slice())
                    .unwrap();
                write.commit().unwrap();
            }
            let loaded = state.pending_ban("room", "OLDID001").unwrap().unwrap();
            assert_eq!(loaded.verifying_key, None);
            assert_eq!(loaded.marker_id(), "OLDID001");
            let now = at(5000);
            assert_eq!(
                claim(&state, &pending("OLDID001", None, "n1", now), now),
                BanClaim::AlreadyPending
            );
            assert_eq!(
                claim(
                    &state,
                    &pending("OLDID001", Some("KEY-NEW"), "n2", now),
                    now
                ),
                BanClaim::AlreadyPending
            );
            assert!(state
                .has_pending_ban("room", "OLDID001", Some("KEY-NEW"))
                .unwrap());

            // And the other way round.
            assert_eq!(
                claim(&state, &pending("NEWID002", Some("KEY-2"), "k1", now), now),
                BanClaim::Claimed
            );
            // A keyless claim cannot know the key, so it cannot see the keyed
            // marker; a reader that has the key finds it.
            assert!(state
                .has_pending_ban("room", "NEWID002", Some("KEY-2"))
                .unwrap());
            assert!(!state
                .has_pending_ban("room", "NOBODY", Some("KEY-X"))
                .unwrap());
        }

        /// Every SENT ban spends a slot that a release does not refund; only
        /// `release_ban` (nothing was sent) does.
        #[test]
        fn a_released_marker_keeps_its_budget_slot() {
            let (_dir, state) = open();
            let now = at(1000);
            let hourly = 2;
            for (i, key) in ["KEY-A", "KEY-B"].iter().enumerate() {
                let p = pending(&format!("M{i}"), Some(key), &format!("d{i}"), now);
                assert_eq!(
                    state.claim_provisional_ban(&p, now, hourly, 240).unwrap(),
                    BanClaim::Claimed
                );
                state.release_claim_marker(&p).unwrap();
            }
            let third = pending("M3", Some("KEY-C"), "d3", now);
            assert_eq!(
                state
                    .claim_provisional_ban(&third, now, hourly, 240)
                    .unwrap(),
                BanClaim::RateLimited,
                "two sent bans filled the hourly budget"
            );
            // A pre-send failure does refund.
            let sent = pending("M4", Some("KEY-D"), "d4", now);
            let later = now + Duration::hours(2);
            assert_eq!(
                state
                    .claim_provisional_ban(&sent, later, hourly, 240)
                    .unwrap(),
                BanClaim::Claimed
            );
            state.release_ban(&sent).unwrap();
            assert_eq!(
                state
                    .claim_provisional_ban(&sent, later, hourly, 240)
                    .unwrap(),
                BanClaim::Claimed
            );
        }

        #[test]
        fn one_key_is_sent_at_most_the_per_key_cap_in_a_day() {
            let (_dir, state) = open();
            let now = at(1000);
            for i in 0..MAX_SENDS_PER_KEY_PER_DAY {
                let p = pending("M", Some("KEY-M"), &format!("d{i}"), now);
                assert_eq!(
                    state.claim_provisional_ban(&p, now, 30, 240).unwrap(),
                    BanClaim::Claimed
                );
                state.release_claim_marker(&p).unwrap();
            }
            let over = pending("M", Some("KEY-M"), "over", now);
            assert_eq!(
                state.claim_provisional_ban(&over, now, 30, 240).unwrap(),
                BanClaim::RateLimited
            );
            // Another key is unaffected; a day later the cap resets.
            let other = pending("N", Some("KEY-N"), "n", now);
            assert_eq!(
                state.claim_provisional_ban(&other, now, 30, 240).unwrap(),
                BanClaim::Claimed
            );
            let next_day = now + Duration::days(1) + Duration::seconds(1);
            assert_eq!(
                state
                    .claim_provisional_ban(&over, next_day, 30, 240)
                    .unwrap(),
                BanClaim::Claimed
            );
        }

        #[test]
        fn a_stale_claim_is_released_only_after_the_settle_time_and_frees_its_slot() {
            let (_dir, state) = open();
            let t0 = at(1000);
            let first = pending("M", Some("KEY-M"), "d1", t0);
            assert_eq!(claim(&state, &first, t0), BanClaim::Claimed);
            let settle = Duration::seconds(180);
            // Too soon: the ban may still be landing.
            assert!(state
                .release_stale_claim(&first, t0 + Duration::seconds(60), settle)
                .unwrap()
                .is_none());
            assert_eq!(
                claim(&state, &pending("M", Some("KEY-M"), "d2", t0), t0),
                BanClaim::AlreadyPending
            );
            // Settled: released, and a new claim goes through.
            let later = t0 + Duration::seconds(600);
            let released = state.release_stale_claim(&first, later, settle).unwrap();
            assert_eq!(released.unwrap().decision_id, "d1");
            assert_eq!(
                claim(&state, &pending("M", Some("KEY-M"), "d3", later), later),
                BanClaim::Claimed
            );
            // Nothing to release for an unclaimed key.
            assert!(state
                .release_stale_claim(&pending("Z", Some("KEY-Z"), "dz", later), later, settle)
                .unwrap()
                .is_none());
        }

        #[test]
        fn the_full_key_of_every_banned_member_is_recorded() {
            let (_dir, state) = open();
            let record = BannedKeyRecord {
                room_owner: "room".into(),
                member_id: "M".into(),
                verifying_key: Some("KEY-M".into()),
                decision_id: "d1".into(),
                banned_at: at(1),
                provisional: true,
                invited_by: None,
                invited_by_key: None,
                cascade: false,
                full_member_inviter_key: None,
            };
            state.record_banned_key(&record).unwrap();
            assert_eq!(state.banned_key("room", "KEY-M").unwrap(), Some(record));
            assert_eq!(state.banned_key("room", "M").unwrap(), None);
            assert_eq!(state.banned_key("room", "KEY-OTHER").unwrap(), None);
        }

        /// Warnings are recorded with an expiry and are not permanent.
        #[test]
        fn a_recorded_warning_expires() {
            let (_dir, state) = open();
            let record = WarnedKeyRecord {
                room_owner: "room".into(),
                member_id: "M".into(),
                verifying_key: Some("KEY-M".into()),
                warned_at: at(0),
                expires_at: at(0) + Duration::days(30),
            };
            state.record_warned_key(&record).unwrap();
            assert!(state
                .active_warned_key("room", "KEY-M", at(0) + Duration::days(29))
                .unwrap()
                .is_some());
            assert!(state
                .active_warned_key("room", "KEY-M", at(0) + Duration::days(31))
                .unwrap()
                .is_none());
        }
    }
}

/// What holds back a queued reply: a nudge must never silence a warning, and a
/// warning is held only while the one before it is still counted.
#[cfg(test)]
mod reply_cooldown_tests {
    use super::*;
    use tempfile::tempdir;

    const POLICY: &str = "policy";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    fn hours(hours: i64) -> i64 {
        hours * 3600
    }

    fn open() -> (tempfile::TempDir, ModerationState) {
        let dir = tempdir().unwrap();
        let state = ModerationState::open(&dir.path().join("state.redb")).unwrap();
        (dir, state)
    }

    fn reply(id: &str, action: LowSeverityAction, seconds: i64) -> PendingLowSeverity {
        PendingLowSeverity {
            policy_version: POLICY.into(),
            decision_id: format!("decision-{id}"),
            room_owner: "room".into(),
            target_message_id: id.into(),
            target_member_id: "member".into(),
            classified_content_hash: "hash".into(),
            classified_nickname: String::new(),
            display_nickname: String::new(),
            about_nickname: false,
            action,
            category: Category::Hostility,
            created_at: at(seconds),
            execute_after: at(seconds),
            cancelled_by_member_id: None,
            completed_at: None,
            outcome: None,
            reply_message_id: None,
            reply_retracted_at: None,
        }
    }

    fn queue(state: &ModerationState, id: &str, action: LowSeverityAction, seconds: i64) -> bool {
        state
            .schedule_low_severity(&reply(id, action, seconds))
            .unwrap()
    }

    /// Claim with the live service's limits and the given member cooldown.
    fn claim_with(state: &ModerationState, seconds: i64, cooldown: i64) -> Option<String> {
        state
            .claim_due_low_severity(
                at(seconds),
                POLICY,
                Duration::seconds(60),
                Duration::hours(cooldown),
                Duration::seconds(900),
            )
            .unwrap()
            .map(|claimed| claimed.target_message_id)
    }

    fn claim(state: &ModerationState, seconds: i64) -> Option<String> {
        claim_with(state, seconds, 24)
    }

    fn warned(state: &ModerationState, room: &str, member: &str, category: Category, seconds: i64) {
        state
            .record_warning(&WarningRecord {
                room_owner: room.into(),
                member_id: member.into(),
                category,
                warned_at: at(seconds),
                expires_at: at(seconds) + Duration::hours(24),
                triggering_message_id: "warned".into(),
            })
            .unwrap();
    }

    /// Seen live: a member was nudged, then drew seven warning verdicts in 20
    /// minutes. None was posted, so none was recorded, and the model never saw
    /// a warning it could escalate from.
    #[test]
    fn a_nudge_does_not_hold_back_a_later_warning() {
        let (_dir, state) = open();
        assert!(queue(&state, "nudged", LowSeverityAction::Nudge, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("nudged"));

        assert!(queue(
            &state,
            "warned",
            LowSeverityAction::FormalWarning,
            30
        ));
        assert_eq!(
            claim(&state, 59),
            None,
            "the room-wide interval still holds"
        );
        assert_eq!(claim(&state, 60).as_deref(), Some("warned"));
    }

    /// A second nudge waits out the member cooldown in the queue until it goes
    /// stale. While it waited, every warning for the member was refused.
    #[test]
    fn a_waiting_nudge_does_not_stop_a_warning_being_queued() {
        let (_dir, state) = open();
        assert!(queue(&state, "nudged", LowSeverityAction::Nudge, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("nudged"));

        assert!(queue(&state, "held", LowSeverityAction::Nudge, 100));
        assert_eq!(claim(&state, 100), None, "a nudge is still one a day");
        assert!(queue(
            &state,
            "warned",
            LowSeverityAction::FormalWarning,
            200
        ));
        assert_eq!(claim(&state, 200).as_deref(), Some("warned"));

        // Only a nudge steps aside: one waiting reply per member otherwise.
        let (_dir, state) = open();
        assert!(queue(&state, "first", LowSeverityAction::FormalWarning, 0));
        assert!(!queue(
            &state,
            "second",
            LowSeverityAction::FormalWarning,
            0
        ));
        assert!(!queue(&state, "third", LowSeverityAction::Nudge, 0));
        let (_dir, state) = open();
        assert!(queue(&state, "first", LowSeverityAction::Nudge, 0));
        assert!(!queue(&state, "second", LowSeverityAction::Nudge, 0));
    }

    /// A member's first nudge, still in its grace period when a warning is
    /// queued, used to go out first and take the room-wide slot. With a slot as
    /// long as the queue's age limit, the warning then aged out unposted.
    #[test]
    fn a_first_nudge_still_queued_gives_way_to_a_warning() {
        for category in [Category::Hostility, Category::OffTopic] {
            let (_dir, state) = open();
            let in_grace = |id: &str, action, seconds| PendingLowSeverity {
                execute_after: at(seconds + 60),
                ..reply(id, action, seconds)
            };
            let nudge = PendingLowSeverity {
                category,
                ..in_grace("nudged", LowSeverityAction::Nudge, 0)
            };
            let others = [
                PendingLowSeverity {
                    target_member_id: "member2".into(),
                    ..in_grace("other-member", LowSeverityAction::Nudge, 200)
                },
                PendingLowSeverity {
                    room_owner: "room2".into(),
                    ..in_grace("other-room", LowSeverityAction::Nudge, 201)
                },
            ];
            assert!(state.schedule_low_severity(&nudge).unwrap());
            for other in &others {
                assert!(state.schedule_low_severity(other).unwrap());
            }
            let warning = in_grace("warned", LowSeverityAction::FormalWarning, 20);
            assert!(state.schedule_low_severity(&warning).unwrap());

            let claimed: Vec<_> = (0..=1000)
                .filter_map(|seconds| {
                    state
                        .claim_due_low_severity(
                            at(seconds),
                            POLICY,
                            Duration::seconds(300),
                            Duration::hours(24),
                            Duration::seconds(300),
                        )
                        .unwrap()
                        .map(|claimed| (seconds, claimed.target_message_id))
                })
                .collect();
            assert_eq!(
                claimed,
                [
                    (80, "warned".to_owned()),
                    (261, "other-room".to_owned()),
                    (380, "other-member".to_owned()),
                ],
                "{category:?}: only this member's nudge in this room is dropped"
            );
        }
    }

    /// Messages are judged concurrently, so an older message's nudge can be
    /// queued after a newer one's warning, and would be due before it.
    #[test]
    fn a_nudge_is_not_queued_beside_a_waiting_warning() {
        for category in [Category::Hostility, Category::OffTopic] {
            let (_dir, state) = open();
            let nudge = |id: &str| PendingLowSeverity {
                category,
                ..reply(id, LowSeverityAction::Nudge, 0)
            };
            assert!(queue(
                &state,
                "warned",
                LowSeverityAction::FormalWarning,
                20
            ));
            assert!(
                !state.schedule_low_severity(&nudge("older")).unwrap(),
                "{category:?}"
            );
            let other = PendingLowSeverity {
                target_member_id: "member2".into(),
                ..nudge("other-member")
            };
            assert!(state.schedule_low_severity(&other).unwrap());
        }
    }

    /// Only a nudge still waiting is dropped. One already posted stays on
    /// record, so it can be taken down if its message is deleted.
    #[test]
    fn a_posted_nudge_stays_on_record_when_a_warning_is_queued() {
        let (_dir, state) = open();
        assert!(queue(&state, "nudged", LowSeverityAction::Nudge, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("nudged"));
        state
            .record_low_severity_reply(&reply("nudged", LowSeverityAction::Nudge, 0), "posted")
            .unwrap();
        assert!(queue(
            &state,
            "warned",
            LowSeverityAction::FormalWarning,
            30
        ));
        assert_eq!(
            state
                .take_low_severity_reply("room", "nudged", "member", at(40))
                .unwrap()
                .as_deref(),
            Some("posted")
        );
    }

    /// After the clock steps back, a warning can be dated ahead of now. The
    /// model is not shown it, so it holds nothing.
    #[test]
    fn a_warning_dated_in_the_future_holds_nothing() {
        let (_dir, state) = open();
        warned(&state, "room", "member", Category::Hostility, 500);
        assert!(queue(&state, "next", LowSeverityAction::FormalWarning, 100));
        assert_eq!(claim(&state, 100).as_deref(), Some("next"));
    }

    /// A warning in force holds the next one, whatever either is for: the model
    /// is already shown it. Someone else's holds nothing.
    #[test]
    fn a_live_warning_holds_back_the_next_warning() {
        let (_dir, state) = open();
        warned(&state, "room", "member", Category::OffTopic, 0);
        assert!(queue(&state, "next", LowSeverityAction::FormalWarning, 100));
        assert_eq!(claim(&state, 100), None);

        let (_dir, state) = open();
        warned(&state, "room", "member2", Category::Hostility, 0);
        warned(&state, "room2", "member", Category::Hostility, 0);
        assert!(queue(&state, "next", LowSeverityAction::FormalWarning, 100));
        assert_eq!(claim(&state, 100).as_deref(), Some("next"));
    }

    /// Once a warning expires the model is no longer shown it, so holding the
    /// next one any longer would leave repeats with no warning on record.
    #[test]
    fn an_expired_warning_holds_nothing_even_under_a_longer_cooldown() {
        let (_dir, state) = open();
        warned(&state, "room", "member", Category::Hostility, 0);
        let expiry = hours(24);
        assert!(queue(
            &state,
            "next",
            LowSeverityAction::FormalWarning,
            expiry
        ));
        assert_eq!(claim_with(&state, expiry, 48), None);
        assert_eq!(claim_with(&state, expiry + 1, 48).as_deref(), Some("next"));

        // A cooldown shorter than the warning releases the next one sooner.
        let (_dir, state) = open();
        warned(&state, "room", "member", Category::Hostility, 0);
        assert!(queue(
            &state,
            "next",
            LowSeverityAction::FormalWarning,
            hours(1)
        ));
        assert_eq!(claim_with(&state, hours(1) - 1, 1), None);
        assert_eq!(claim_with(&state, hours(1), 1).as_deref(), Some("next"));
    }

    /// A claimed warning that was never posted (the send failed, the message
    /// was edited) left no record, so it must not count as a warning given.
    #[test]
    fn a_warning_that_was_never_posted_does_not_hold_back_the_next() {
        let (_dir, state) = open();
        assert!(queue(&state, "lost", LowSeverityAction::FormalWarning, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("lost"));
        assert!(queue(&state, "next", LowSeverityAction::FormalWarning, 60));
        assert_eq!(claim(&state, 60).as_deref(), Some("next"));
    }

    /// A nudge on top of a warning adds nothing.
    #[test]
    fn a_warning_still_holds_back_a_nudge() {
        let (_dir, state) = open();
        assert!(queue(&state, "warned", LowSeverityAction::FormalWarning, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("warned"));
        assert!(queue(&state, "nudge", LowSeverityAction::Nudge, 100));
        assert_eq!(claim(&state, 100), None);
    }

    /// One unreadable warning record must not stop the whole queue.
    #[test]
    fn an_unreadable_warning_does_not_stall_the_queue() {
        let (_dir, state) = open();
        let write = state.database.begin_write().unwrap();
        write
            .open_table(WARNINGS)
            .unwrap()
            .insert("room:member:hostility", b"not json".as_slice())
            .unwrap();
        write.commit().unwrap();
        assert!(queue(&state, "next", LowSeverityAction::FormalWarning, 0));
        assert_eq!(claim(&state, 0).as_deref(), Some("next"));
    }
}
