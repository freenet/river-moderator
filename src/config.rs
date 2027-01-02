use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub service: ServiceConfig,
    pub audit: AuditConfig,
    pub river: RiverConfig,
    pub room: RoomConfig,
    pub model: ModelConfig,
    pub limits: LimitConfig,
    pub policy: PolicyConfig,
    /// Automatic, silent sponsorship of newcomers. Off unless configured.
    #[serde(default)]
    pub sponsor: SponsorConfig,
    /// Removal of members invited from addresses gkapi has blocked since. Off
    /// unless configured.
    #[serde(default)]
    pub gkapi: Option<GkapiConfig>,
    /// Operator-editable prompt policy and bot display name.
    #[serde(default)]
    pub prompt: crate::room_policy::PromptPolicy,
    /// Whether the configuration file had a `[prompt]` table. Without one the
    /// generic policy runs, which is rarely what an existing deployment wants.
    #[serde(skip)]
    pub prompt_present: bool,
}

/// Whether the sponsor sweep acts. `Shadow` logs and audits what it WOULD do.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SponsorMode {
    #[default]
    Shadow,
    Enforce,
}

fn default_sponsor_min_present_minutes() -> u64 {
    30
}
fn default_sponsor_min_clean_messages() -> usize {
    3
}
fn default_sponsor_min_clean_distinct_minutes() -> usize {
    2
}
fn default_sponsor_member_cap_percent() -> u64 {
    90
}
fn default_sponsor_max_per_hour() -> u64 {
    10
}
fn default_sponsor_warning_expiry_days() -> u64 {
    14
}
fn default_sponsored_fast_budget_days() -> u64 {
    7
}
fn default_sponsor_inviter_alert_threshold() -> usize {
    2
}
fn default_sponsor_inviter_alert_window_days() -> u64 {
    30
}
fn default_sponsored_cascade_days() -> u64 {
    30
}
fn default_sponsor_failure_alarm_after() -> u32 {
    3
}

/// Automatic sponsorship of provisional (proof-of-work admitted) members.
///
/// Signed by a dedicated sponsor MEMBER, never the room owner key, so the
/// members it sponsors are all invited by that one identity. Silent: nothing is
/// ever posted to the room about it. See README, "Automatic sponsorship".
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SponsorConfig {
    #[serde(default)]
    pub enabled: bool,
    /// `shadow` (default) audits "would sponsor" and calls nothing.
    #[serde(default)]
    pub mode: SponsorMode,
    /// The sponsor member's signing key (a systemd credential in production).
    #[serde(default)]
    pub signing_key_file: Option<PathBuf>,
    /// The sponsor member's short id. It is the inviter recorded for every
    /// member this bot sponsors, and the sponsor is never itself sponsored.
    #[serde(default)]
    pub member_id: Option<String>,
    /// Minutes since the member was first seen before they can be sponsored.
    #[serde(default = "default_sponsor_min_present_minutes")]
    pub min_present_minutes: u64,
    /// Messages the bot positively judged clean, and how many distinct
    /// minutes they must be spread over.
    #[serde(default = "default_sponsor_min_clean_messages")]
    pub min_clean_messages: usize,
    #[serde(default = "default_sponsor_min_clean_distinct_minutes")]
    pub min_clean_distinct_minutes: usize,
    /// At or above this percentage of `max_members`, nothing is sponsored.
    #[serde(default = "default_sponsor_member_cap_percent")]
    pub member_cap_percent: u64,
    /// Sponsorships per hour, at most.
    #[serde(default = "default_sponsor_max_per_hour")]
    pub max_per_hour: u64,
    /// A formal warning stops counting against a candidate after this long.
    /// Bans never expire.
    #[serde(default = "default_sponsor_warning_expiry_days")]
    pub warning_expiry_days: u64,
    /// A ban of a member the bot sponsored uses the provisional ban budget for
    /// this many days after the sponsorship.
    #[serde(default = "default_sponsored_fast_budget_days")]
    pub sponsored_fast_budget_days: u64,
    /// Raise an operator alarm when this many members invited by one inviter
    /// have been banned by the bot. Never bans the inviter.
    #[serde(default = "default_sponsor_inviter_alert_threshold")]
    pub inviter_alert_threshold: usize,
    /// A ban may take a member's invitees with it (omit
    /// `--require-no-descendants`) only within this many days of the
    /// sponsorship of the bot-sponsored member at the root of that invite
    /// subtree, and only if no deputy, protected or service member is below
    /// the target.
    #[serde(default = "default_sponsored_cascade_days")]
    pub sponsored_cascade_days: u64,
    /// Only bans this recent count toward the inviter alert.
    #[serde(default = "default_sponsor_inviter_alert_window_days")]
    pub inviter_alert_window_days: u64,
    /// Alarm after this many sponsorship attempts fail in a row.
    #[serde(default = "default_sponsor_failure_alarm_after")]
    pub failure_alarm_after: u32,
}

impl Default for SponsorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: SponsorMode::Shadow,
            signing_key_file: None,
            member_id: None,
            min_present_minutes: default_sponsor_min_present_minutes(),
            min_clean_messages: default_sponsor_min_clean_messages(),
            min_clean_distinct_minutes: default_sponsor_min_clean_distinct_minutes(),
            member_cap_percent: default_sponsor_member_cap_percent(),
            max_per_hour: default_sponsor_max_per_hour(),
            warning_expiry_days: default_sponsor_warning_expiry_days(),
            sponsored_fast_budget_days: default_sponsored_fast_budget_days(),
            inviter_alert_threshold: default_sponsor_inviter_alert_threshold(),
            sponsored_cascade_days: default_sponsored_cascade_days(),
            inviter_alert_window_days: default_sponsor_inviter_alert_window_days(),
            failure_alarm_after: default_sponsor_failure_alarm_after(),
        }
    }
}

impl SponsorConfig {
    pub fn validate(&self) -> Result<()> {
        // Bounded so a duration built from them cannot overflow and panic.
        const MAX_DAYS: u64 = 36_500;
        for (name, value) in [
            ("warning_expiry_days", self.warning_expiry_days),
            (
                "sponsored_fast_budget_days",
                self.sponsored_fast_budget_days,
            ),
            ("sponsored_cascade_days", self.sponsored_cascade_days),
            ("inviter_alert_window_days", self.inviter_alert_window_days),
        ] {
            anyhow::ensure!(
                value <= MAX_DAYS,
                "sponsor.{name} must be at most {MAX_DAYS}"
            );
        }
        anyhow::ensure!(
            self.min_present_minutes <= MAX_DAYS * 24 * 60,
            "sponsor.min_present_minutes is too large"
        );
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            self.signing_key_file.is_some(),
            "sponsor.signing_key_file is required when sponsorship is enabled"
        );
        anyhow::ensure!(
            self.member_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty()),
            "sponsor.member_id is required when sponsorship is enabled"
        );
        anyhow::ensure!(
            self.max_per_hour > 0,
            "sponsor.max_per_hour must be positive"
        );
        anyhow::ensure!(
            self.failure_alarm_after > 0,
            "sponsor.failure_alarm_after must be positive"
        );
        anyhow::ensure!(
            self.min_clean_messages > 0 && self.min_clean_distinct_minutes > 0,
            "sponsor clean-message thresholds must be positive"
        );
        anyhow::ensure!(
            self.min_clean_distinct_minutes <= self.min_clean_messages,
            "sponsor.min_clean_distinct_minutes cannot exceed min_clean_messages"
        );
        // riverctl itself refuses at 90%, so a higher setting would only be
        // refused there.
        anyhow::ensure!(
            (1..=90).contains(&self.member_cap_percent),
            "sponsor.member_cap_percent must be 1-90"
        );

        anyhow::ensure!(
            self.inviter_alert_threshold > 0,
            "sponsor.inviter_alert_threshold must be positive"
        );
        Ok(())
    }
}

fn default_invite_bans_per_hour() -> usize {
    10
}

/// The files of gkapi, the service that hands out this room's invites. Only read.
/// See `crate::invite_block`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GkapiConfig {
    pub invite_blocklist_path: PathBuf,
    pub invite_members_path: PathBuf,
    /// Without it, `vpn:<name>` entries of the blocklist ban nobody.
    #[serde(default)]
    pub vpn_ranges_path: Option<PathBuf>,
    /// At most this many bans in any hour come from these files, so that a wrong
    /// blocklist cannot empty the room. The ordinary ban limits apply as well.
    #[serde(default = "default_invite_bans_per_hour")]
    pub max_bans_per_hour: usize,
}

impl GkapiConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.invite_blocklist_path.is_absolute()
                && self.invite_members_path.is_absolute()
                && self
                    .vpn_ranges_path
                    .as_ref()
                    .is_none_or(|path| path.is_absolute()),
            "gkapi paths must be absolute"
        );
        anyhow::ensure!(
            self.max_bans_per_hour > 0,
            "gkapi.max_bans_per_hour must be positive; remove [gkapi] to turn these bans off"
        );
        Ok(())
    }
}

/// Bytes reserved in every model request for the prompt, schema and envelope.
pub const MODEL_REQUEST_OVERHEAD_BYTES: u64 = 6_000;

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let text = std::str::from_utf8(&bytes).context("configuration is not UTF-8")?;
        let mut config: Self = toml::from_str(text).context("invalid TOML configuration")?;
        config.room.normalize();
        config.prompt_present = text
            .parse::<toml::Table>()
            .is_ok_and(|table| table.contains_key("prompt"));
        // The bot's own display name is a protected nickname by default.
        let bot_name = config.prompt.bot_name.clone();
        if !config
            .room
            .protected_nicknames
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&bot_name))
        {
            config.room.protected_nicknames.push(bot_name);
        }
        for name in config.room.generic_protected_overlap() {
            tracing::warn!(
                nickname = %name,
                "generic_nicknames entry is also a protected nickname; it stays protected \
                 and is not treated as generic"
            );
        }
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.room.owner_verifying_key.trim().is_empty(),
            "room owner key is empty"
        );
        anyhow::ensure!(!self.room.topic.trim().is_empty(), "room topic is empty");
        crate::room_policy::validate(&self.prompt)?;
        anyhow::ensure!(
            !self.model.classifier_name.trim().is_empty(),
            "classifier model name is empty"
        );
        anyhow::ensure!(
            !self.model.verifier_name.trim().is_empty(),
            "verifier model name is empty"
        );
        match self.model.provider {
            ModelProvider::Local => anyhow::ensure!(
                self.model
                    .unix_socket
                    .as_ref()
                    .is_some_and(|path| path.is_absolute()),
                "local model unix_socket must be absolute"
            ),
            ModelProvider::OpenAi => anyhow::ensure!(
                self.model
                    .api_key_file
                    .as_ref()
                    .is_some_and(|path| path.is_absolute()),
                "OpenAI api_key_file must be absolute"
            ),
        }
        anyhow::ensure!(
            self.model.request_timeout_seconds > 0,
            "model request timeout must be positive"
        );
        anyhow::ensure!(
            (1024..=1_048_576).contains(&self.model.max_response_bytes),
            "model max_response_bytes is invalid"
        );
        anyhow::ensure!(
            self.model.max_input_bytes >= MODEL_REQUEST_OVERHEAD_BYTES,
            "max_input_bytes must be at least {MODEL_REQUEST_OVERHEAD_BYTES}, the fixed part of every request"
        );
        anyhow::ensure!(
            self.model.max_output_tokens > 0,
            "max_output_tokens must be positive"
        );
        anyhow::ensure!(
            self.limits.daily_budget_microusd > 0,
            "daily budget must be positive"
        );
        anyhow::ensure!(
            self.limits.monthly_budget_microusd >= self.limits.daily_budget_microusd,
            "monthly budget must be at least daily budget"
        );
        anyhow::ensure!(
            self.limits.requests_per_minute > 0,
            "requests_per_minute must be positive"
        );
        anyhow::ensure!(
            self.limits.requests_per_hour >= self.limits.requests_per_minute,
            "hourly request limit is below minute limit"
        );
        anyhow::ensure!(
            self.limits.requests_per_day >= self.limits.requests_per_hour,
            "daily request limit is below hourly limit"
        );
        anyhow::ensure!(
            self.limits.requests_per_author_hour > 0,
            "per-author request limit must be positive"
        );
        anyhow::ensure!(self.limits.concurrency > 0, "concurrency must be positive");
        anyhow::ensure!(
            self.limits.queue_depth >= self.limits.concurrency,
            "queue depth must be at least concurrency"
        );
        anyhow::ensure!(
            self.audit.retention_days > 0,
            "audit retention must be positive"
        );
        anyhow::ensure!(
            self.audit.max_context_messages > 0,
            "audit context limit must be positive"
        );
        anyhow::ensure!(
            self.audit.max_message_bytes > 0,
            "audit message size must be positive"
        );
        anyhow::ensure!(
            self.audit.path.is_absolute() && self.audit.decision_path.is_absolute(),
            "audit paths must be absolute"
        );
        // Absolute, like every other path the service owns. Without this a
        // RELATIVE `state.redb` validates fine and then slips every
        // `starts_with` guard written against it, because a relative path can
        // never start with an absolute prefix. `evaluate` run from a shell
        // sitting in the state directory would then open the production ledger
        // and contend for the running daemon's lock.
        anyhow::ensure!(
            self.service.state_database.is_absolute(),
            "state_database must be absolute"
        );
        anyhow::ensure!(
            self.river.riverctl_path.is_absolute(),
            "riverctl_path must be absolute"
        );
        anyhow::ensure!(
            self.river.config_dir.is_absolute(),
            "River config_dir must be absolute"
        );
        if !self.river.expected_contract_key.trim().is_empty() {
            tracing::warn!(concat!(
                "river.expected_contract_key is set but IGNORED. riverctl resolves the ",
                "live generation from River's pointer record and refuses to write against ",
                "one it does not know. Remove the setting."
            ));
        }
        anyhow::ensure!(
            self.river.ban_signing_key_file.is_absolute()
                && self
                    .river
                    .ban_signing_key_file
                    .starts_with("/run/credentials/"),
            "ban signing key must be a systemd credential path"
        );
        if self.service.mode == Mode::Warn {
            anyhow::ensure!(
                self.service.activation_at.is_some(),
                "warn mode requires an explicit activation_at cutoff"
            );
            anyhow::ensure!(
                !self.room.service_member_ids.is_empty(),
                "warn mode requires at least one service member ID"
            );
        }
        anyhow::ensure!(
            self.river.max_event_bytes > 0 && self.river.max_event_bytes <= 1_048_576,
            "max_event_bytes is invalid"
        );
        if !self.river.allow_remote_node {
            anyhow::ensure!(
                self.river.node_url.starts_with("ws://127.0.0.1:")
                    || self.river.node_url.starts_with("ws://[::1]:"),
                "River node must be loopback unless allow_remote_node is true"
            );
        }
        // The bot never takes descendants in enforce mode, with one exception
        // made at the ban call rather than here: a member it sponsored itself.
        anyhow::ensure!(
            self.policy.max_ban_descendants == 0 || !self.service.mode.is_enforce(),
            "nonzero descendant collateral is forbidden in enforcement mode"
        );
        // The local provider has no second opinion. `LocalModelClient` holds
        // only `classifier_name` and returns `classifier_instructions()` for both
        // passes, so `verifier_name` is validated at startup and then never
        // used: the "second, stronger model" is the same model re-reading the
        // same prompt.
        //
        // That was a documentation gap until the ban bound in
        // `policy::permitted` was removed and the second opinion became the
        // check that a public action is re-decided at all. It cannot be that
        // check here. Refusing the combination is the honest response --
        // pretending otherwise is how a safety argument survives the thing it
        // rested on being deleted. Local remains fine for `observe` and
        // `dry_run`, which is what it is for.
        anyhow::ensure!(
            !matches!(self.model.provider, ModelProvider::Local) || !self.service.mode.is_enforce(),
            "the local provider cannot enforce: it runs one model for both passes, \
             so there is no independent second opinion before a public action"
        );
        anyhow::ensure!(
            self.policy.ban_global_interval_seconds > 0
                && self.policy.bans_per_hour > 0
                && self.policy.bans_per_day >= self.policy.bans_per_hour,
            "automatic ban rate limits are invalid"
        );
        self.limits.newcomer.validate()?;
        self.sponsor.validate()?;
        if let Some(gkapi) = &self.gkapi {
            gkapi.validate()?;
        }
        // The bot's own messages are recognised by key. A service id with no
        // pinned key would leave the bot classifying its own replies.
        for id in &self.room.service_member_ids {
            anyhow::ensure!(
                self.room.service_pinned.iter().any(|p| &p.id == id),
                "service member {id} has no pinned key; add [[room.service]] id = \"{id}\", key = \"...\""
            );
        }
        let mut seen: std::collections::HashMap<&str, &str> = Default::default();
        for pinned in self
            .room
            .protected_pinned
            .iter()
            .chain(&self.room.service_pinned)
        {
            anyhow::ensure!(
                !pinned.key.trim().is_empty() && !pinned.id.trim().is_empty(),
                "a pinned identity has a blank id or key ({:?})",
                pinned.id
            );
            if let Some(other) = seen.insert(&pinned.id, &pinned.key) {
                anyhow::ensure!(
                    other == pinned.key,
                    "member {} is pinned to two different keys",
                    pinned.id
                );
            }
        }
        for id in &self.room.protected_member_ids {
            if !self.room.protected_pinned.iter().any(|p| &p.id == id) {
                tracing::error!(
                    member_id = %id,
                    "protected member has no pinned key; it is protected by label only. \
                     Add [[room.protected]] id = \"{id}\", key = \"...\""
                );
            }
        }
        if self.sponsor.enabled {
            // A ban decision against the sponsor identity would remove every
            // member it sponsored (they all share it as inviter).
            anyhow::ensure!(
                self.sponsor
                    .member_id
                    .as_ref()
                    .is_some_and(|id| self.room.protected_member_ids.contains(id)),
                "sponsor.member_id must be listed in room.protected_member_ids"
            );
            anyhow::ensure!(
                self.sponsor.signing_key_file.as_deref()
                    != Some(self.river.ban_signing_key_file.as_path()),
                "sponsor.signing_key_file must not be the room-owner ban key"
            );
        }
        anyhow::ensure!(
            self.policy.provisional_bans_per_hour > 0
                && self.policy.provisional_bans_per_day >= self.policy.provisional_bans_per_hour,
            "provisional ban rate limits are invalid"
        );
        anyhow::ensure!(
            self.policy.regular_after_days <= self.policy.established_after_days,
            "established tenure must not be shorter than regular tenure"
        );
        anyhow::ensure!(
            self.policy.regular_after_messages <= self.policy.established_after_messages,
            "established message count must not be below regular message count"
        );
        anyhow::ensure!(
            self.policy.global_action_interval_seconds > 0
                && self.policy.member_action_cooldown_hours > 0
                && self.policy.max_pending_action_age_seconds > 0,
            "action cooldowns and maximum pending age must be positive"
        );
        anyhow::ensure!(
            self.policy.future_timestamp_ban_grace_seconds
                >= self.policy.future_timestamp_grace_seconds + MIN_STERN_WARNING_WINDOW_SECONDS,
            "future-timestamp ban deadline must leave at least the window \
             FUTURE_TIMESTAMP_STERN_WARNING promises (\"2 minutes\") after the escalation \
             deadline -- a merely-positive gap (e.g. grace + 1) would validate while silently \
             giving the member a 1-second window the warning text claims is 2 minutes"
        );
        anyhow::ensure!(
            self.policy.impersonation_grace_seconds >= MIN_IMPERSONATION_GRACE_SECONDS
                && self.policy.impersonation_grace_seconds.is_multiple_of(60),
            "impersonation_grace_seconds must be whole minutes and at least 5 minutes: the \
             warning states the deadline in minutes"
        );
        let first_window = self.policy.flagged_site_grace_seconds;
        let final_window = self
            .policy
            .flagged_site_ban_grace_seconds
            .saturating_sub(first_window);
        anyhow::ensure!(
            [first_window, final_window].iter().all(|window| {
                (MIN_FLAGGED_SITE_WINDOW_SECONDS..=MAX_FLAGGED_SITE_WINDOW_SECONDS).contains(window)
                    && window.is_multiple_of(60)
            }),
            "flagged_site_grace_seconds and the gap to flagged_site_ban_grace_seconds must each \
             be whole minutes, at least 5 minutes and at most a week: both notices state their \
             deadline in minutes"
        );
        for site in &self.policy.flagged_sites {
            anyhow::ensure!(
                is_full_contract_id(&site.contract_id),
                "flagged site {:?} needs its full base58 contract ID, got {:?}: a typo \
                 that keeps the length would otherwise silently match nothing",
                site.name,
                site.contract_id
            );
        }
        if let Some(room) = &self.policy.off_topic_room {
            anyhow::ensure!(
                base58_decoded_len(&room.owner_verifying_key) == Some(32),
                "off_topic_room needs the room's full base58 owner key, got {:?}",
                room.owner_verifying_key
            );
            anyhow::ensure!(
                room.owner_verifying_key != self.room.owner_verifying_key,
                "off_topic_room must be a different room from the one being moderated: \
                 its members are already in it, so the invitation could not be accepted"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Shadow,
    Warn,
    Enforce,
}

impl Mode {
    pub fn is_shadow(self) -> bool {
        self == Self::Shadow
    }
    pub fn is_enforce(self) -> bool {
        self == Self::Enforce
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    pub mode: Mode,
    pub state_database: PathBuf,
    #[serde(default)]
    pub activation_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub path: PathBuf,
    pub decision_path: PathBuf,
    pub retention_days: u32,
    pub max_context_messages: usize,
    pub max_message_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RiverConfig {
    pub riverctl_path: PathBuf,
    pub config_dir: PathBuf,
    pub node_url: String,
    /// Accepted and IGNORED. Retained only so an existing config keeps parsing.
    ///
    /// This was a literal contract key that `ban_preflight` compared against
    /// what riverctl derived, meant to stop a stale riverctl from banning on a
    /// superseded generation. riverctl now enforces that property itself, and
    /// better: `contract_key_for(.., KeyIntent::Write)` resolves River's
    /// signature-verified on-network pointer record and refuses to write when it
    /// names a generation the binary does not know.
    ///
    /// The constant could only ever go stale, and did. The room re-keyed on
    /// this value was not updated, and every ban
    /// failed the preflight while warnings kept working, so the room was told
    /// "next one and you're out" by a bot that could not deliver. Before that,
    /// 09-07 to 09-10, an equally stale riverctl agreed with it and bans were
    /// signed against a DEAD contract, which is the worse half: the guard's two
    /// inputs shared a failure mode, so they rotted together and agreed.
    ///
    /// Setting it now logs a warning at startup. Remove it from the config.
    #[serde(default)]
    pub expected_contract_key: String,
    /// Room-owner key exposed only through a systemd credential mount.
    pub ban_signing_key_file: PathBuf,
    #[serde(default)]
    pub allow_remote_node: bool,
    pub max_event_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoomConfig {
    pub owner_verifying_key: String,
    pub topic: String,
    #[serde(default)]
    pub protected_member_ids: Vec<String>,
    #[serde(default)]
    pub service_member_ids: Vec<String>,
    /// Protected and service identities pinned by full verifying key, as
    /// `[[room.protected]] id = "...", key = "..."` (same for `service`). Pinning
    /// pairs the label with its key. Anything that GRANTS standing (skipping
    /// the service identities, leaving the bot's messages out of context, the
    /// classifier's moderator flag, a reply cancelling a pending action) needs
    /// the message's key to be a pinned key. A protection (refusing a ban,
    /// cascade blockers, deadline immunity) holds on a pinned key; an author
    /// whose key is KNOWN and differs from the pinned key is not protected, and
    /// one with no key falls back to the label. An id in the plain lists above
    /// has no pinned key: it stays protected by label alone. That older form
    /// loads only for PROTECTED ids, with an error logged at startup; a service
    /// id must be pinned or `Config::validate` fails. A pinned key must not be
    /// blank, and one id must not be pinned to two different keys.
    #[serde(default, rename = "protected")]
    pub protected_pinned: Vec<PinnedIdentity>,
    #[serde(default, rename = "service")]
    pub service_pinned: Vec<PinnedIdentity>,
    /// Exact normalized names whose use impersonates a protected identity.
    #[serde(default)]
    pub protected_nicknames: Vec<String>,
    /// Default or placeholder names ("Anon") that several unrelated members
    /// legitimately wear. Two members sharing one are not impersonating each
    /// other. Compared in the same form as the impersonation check, so case and
    /// look-alike variants match. A generic name that is also in
    /// `protected_nicknames` stays fully protected (see
    /// `effective_generic_nicknames`), and a generic name worn by a protected
    /// or deputy member still counts as impersonation by anyone else.
    #[serde(default)]
    pub generic_nicknames: Vec<String>,
    /// The room admits members by proof of work (provisional members). In
    /// enforce mode the service logs an error (at startup, on each roster
    /// refresh and once per riverctl binary) when riverctl is older than 0.2.29
    /// and lacks the provisional ban support. It never stops moderating. The
    /// room also counts as public-admission once a roster has listed a
    /// provisional member, so a forgotten flag does not disable the warning.
    #[serde(default)]
    pub public_admission: bool,
}

/// A configured identity: its short label and its full verifying key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PinnedIdentity {
    pub id: String,
    pub key: String,
}

fn known(key: Option<&str>) -> Option<&str> {
    key.filter(|key| !key.is_empty())
}

fn pinned_key(pinned: &[PinnedIdentity], key: Option<&str>) -> bool {
    known(key).is_some_and(|key| pinned.iter().any(|p| p.key == key))
}

/// A protection. Holds when `key` is a pinned key. An author whose key is
/// known and differs from the pinned key of its label is not protected by that
/// label; an id with no pinned key (the older list form), and an author with no
/// key at all, are protected by label.
fn protects(ids: &[String], pinned: &[PinnedIdentity], label: &str, key: Option<&str>) -> bool {
    if pinned_key(pinned, key) {
        return true;
    }
    let paired = pinned.iter().any(|p| p.id == label);
    let listed = ids.iter().any(|id| id == label) || paired;
    match known(key) {
        Some(_) => listed && !paired,
        None => listed,
    }
}

impl RoomConfig {
    /// Merge each pinned id into the label lists, which the label-based checks
    /// read. Called when a config is loaded.
    pub fn normalize(&mut self) {
        for p in &self.protected_pinned {
            if !self.protected_member_ids.contains(&p.id) {
                self.protected_member_ids.push(p.id.clone());
            }
        }
        for p in &self.service_pinned {
            if !self.service_member_ids.contains(&p.id) {
                self.service_member_ids.push(p.id.clone());
            }
        }
    }

    /// `generic_nicknames` minus any name that is also a protected nickname:
    /// protection wins.
    pub fn effective_generic_nicknames(&self) -> Vec<String> {
        let protected: std::collections::HashSet<String> = self
            .protected_nicknames
            .iter()
            .map(|name| crate::impersonation::comparable(name))
            .collect();
        self.generic_nicknames
            .iter()
            .filter(|name| !protected.contains(&crate::impersonation::comparable(name)))
            .cloned()
            .collect()
    }

    /// Generic names dropped because they are protected nicknames.
    pub fn generic_protected_overlap(&self) -> Vec<String> {
        let effective = self.effective_generic_nicknames();
        self.generic_nicknames
            .iter()
            .filter(|name| !effective.contains(name))
            .cloned()
            .collect()
    }

    /// Every configured label once, whichever list names it.
    pub fn configured_labels(&self) -> Vec<&str> {
        let mut labels: Vec<&str> = self
            .protected_member_ids
            .iter()
            .chain(&self.service_member_ids)
            .map(String::as_str)
            .collect();
        labels.sort_unstable();
        labels.dedup();
        labels
    }

    /// Every pinned (id, key) pair once, whichever list pins it.
    pub fn pinned_pairs(&self) -> Vec<(&str, &str)> {
        let mut pairs: Vec<(&str, &str)> = self
            .protected_pinned
            .iter()
            .chain(&self.service_pinned)
            .map(|p| (p.id.as_str(), p.key.as_str()))
            .collect();
        pairs.sort_unstable();
        pairs.dedup();
        pairs
    }

    /// The pinned protected and service keys, for the classifier payload.
    pub fn protected_keys(&self) -> Vec<String> {
        self.protected_pinned
            .iter()
            .map(|p| p.key.clone())
            .collect()
    }

    pub fn service_keys(&self) -> Vec<String> {
        self.service_pinned.iter().map(|p| p.key.clone()).collect()
    }

    /// GRANT: the key that signed a message is a pinned protected key.
    pub fn protected_grant(&self, key: Option<&str>) -> bool {
        pinned_key(&self.protected_pinned, key)
    }

    /// GRANT: the key that signed a message is a pinned service key.
    pub fn service_grant(&self, key: Option<&str>) -> bool {
        pinned_key(&self.service_pinned, key)
    }

    /// PROTECTION: the member is a protected identity (see `protects`).
    pub fn protected_block(&self, label: &str, key: Option<&str>) -> bool {
        protects(
            &self.protected_member_ids,
            &self.protected_pinned,
            label,
            key,
        )
    }

    /// PROTECTION: as `protected_block`, for the service identities.
    pub fn service_block(&self, label: &str, key: Option<&str>) -> bool {
        protects(&self.service_member_ids, &self.service_pinned, label, key)
    }

    /// Whether a known `key` under `label` contradicts the key pinned for that
    /// label, which is worth an alarm.
    pub fn key_contradicts_pin(&self, label: &str, key: Option<&str>) -> bool {
        let Some(key) = known(key) else {
            return false;
        };
        self.protected_pinned
            .iter()
            .chain(&self.service_pinned)
            .any(|p| p.id == label && p.key != key)
    }

    /// Configured ids with no pinned key, which are protected by label alone.
    pub fn unpinned_ids(&self) -> usize {
        let unpinned = |ids: &[String], pinned: &[PinnedIdentity]| {
            ids.iter()
                .filter(|id| !pinned.iter().any(|p| &p.id == *id))
                .count()
        };
        unpinned(&self.protected_member_ids, &self.protected_pinned)
            + unpinned(&self.service_member_ids, &self.service_pinned)
    }
}

fn default_provisional_bans_per_hour() -> u64 {
    30
}

fn default_provisional_bans_per_day() -> u64 {
    240
}

fn default_provisional_future_skew_seconds() -> i64 {
    300
}

fn default_provisional_future_ban_seconds() -> i64 {
    24 * 3600
}

fn default_warned_key_expiry_days() -> u64 {
    30
}

fn default_alarm_interval_seconds() -> u64 {
    300
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub provider: ModelProvider,
    pub classifier_name: String,
    pub verifier_name: String,
    /// llama.cpp's Unix-domain socket. Used only by the local provider.
    pub unix_socket: Option<PathBuf>,
    /// A file containing only the API key. Used only by the OpenAI provider.
    pub api_key_file: Option<PathBuf>,
    pub request_timeout_seconds: u64,
    pub max_response_bytes: usize,
    /// How large a request may grow by adding earlier messages as context. A
    /// message that is larger than this by itself is still sent, whole.
    pub max_input_bytes: u64,
    pub max_output_tokens: u64,
    pub classifier_input_microusd_per_million_tokens: u64,
    pub classifier_output_microusd_per_million_tokens: u64,
    pub verifier_input_microusd_per_million_tokens: u64,
    pub verifier_output_microusd_per_million_tokens: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvider {
    Local,
    OpenAi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelRole {
    Classifier,
    Verifier,
}

impl ModelConfig {
    /// A UTF-8 byte cannot encode more than one token. Reserving one input token
    /// per request byte is deliberately conservative and independent of tokenizer drift.
    pub fn maximum_request_cost_microusd(
        &self,
        request_bytes: u64,
        role: ModelRole,
    ) -> Result<u64> {
        self.maximum_request_cost_with_output_microusd(request_bytes, self.max_output_tokens, role)
    }

    /// The output budget for asking again after a second opinion that ran out of
    /// room: double the configured budget, never more than 4096 (and never less
    /// than the configured budget itself).
    pub fn retry_output_tokens(&self) -> u64 {
        self.max_output_tokens
            .saturating_mul(2)
            .min(4096)
            .max(self.max_output_tokens)
    }

    /// The worst-case cost of a request with an explicit output-token budget.
    /// Any size is priced, never refused: `max_input_bytes` bounds context, not
    /// the judged message, and the budget is what limits spending.
    pub fn maximum_request_cost_with_output_microusd(
        &self,
        request_bytes: u64,
        output_tokens: u64,
        role: ModelRole,
    ) -> Result<u64> {
        self.token_cost_microusd(request_bytes, output_tokens, role)
    }

    pub fn token_cost_microusd(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        role: ModelRole,
    ) -> Result<u64> {
        let (input_price, output_price) = match role {
            ModelRole::Classifier => (
                self.classifier_input_microusd_per_million_tokens,
                self.classifier_output_microusd_per_million_tokens,
            ),
            ModelRole::Verifier => (
                self.verifier_input_microusd_per_million_tokens,
                self.verifier_output_microusd_per_million_tokens,
            ),
        };
        let input = input_tokens
            .checked_mul(input_price)
            .context("input price overflow")?;
        let output = output_tokens
            .checked_mul(output_price)
            .context("output price overflow")?;
        input
            .checked_add(output)
            .and_then(|v| v.checked_add(999_999))
            .map(|v| v / 1_000_000)
            .context("total price overflow")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitConfig {
    /// One USD is 1,000,000 micro-USD.
    pub daily_budget_microusd: u64,
    pub monthly_budget_microusd: u64,
    pub requests_per_minute: u64,
    pub requests_per_hour: u64,
    pub requests_per_day: u64,
    pub requests_per_author_hour: u64,
    pub queue_depth: usize,
    pub concurrency: usize,
    /// The separate budget for classifying newcomers' ordinary messages, and
    /// the zero-cost rule that applies when it is spent. Absent from every
    /// existing config, so it takes these defaults.
    #[serde(default)]
    pub newcomer: NewcomerLimits,
}

/// How many of an author's own recent messages the stored context holds, so
/// the most any per-author count can reach is this plus the current message.
pub const AUTHOR_CONTEXT_MESSAGES: usize = 8;

/// Budget lane for classifying newcomers (probationary-tier authors), kept
/// apart from the general lane so a report flood cannot leave newcomers
/// unclassified and a newcomer flood cannot leave reports unclassified.
///
/// When this lane is spent the service FAILS CLOSED for provisional authors:
/// no model call is made, and a deterministic rule bans one that exceeds a
/// message-rate or duplicate-text threshold (see `newcomer_fallback`). It also
/// raises `NewcomerBudgetExhausted`. It never locks the room.
///
/// The caps are metered in the same units as the general lane (requests and
/// worst-case reserved micro-USD) and add to it: the most the model can cost a
/// day is the sum of the two daily caps.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct NewcomerLimits {
    pub daily_budget_microusd: u64,
    pub monthly_budget_microusd: u64,
    pub requests_per_minute: u64,
    pub requests_per_hour: u64,
    pub requests_per_day: u64,
    pub requests_per_author_hour: u64,
    /// Fallback: a provisional author with at least this many messages in 10
    /// seconds (counting the current one) is banned without a model call.
    pub fallback_messages_10_seconds: u32,
    /// Fallback: at least this many EARLIER exact copies of the message text
    /// within 5 minutes.
    pub fallback_duplicates_5_minutes: u32,
    /// Fallback: repeated text only counts when it is at least this many
    /// characters (greetings and "?" repeat innocently).
    pub fallback_duplicate_min_chars: u32,
    /// Burst thresholds used when the model FAILED (an outage) rather than the
    /// budget being spent: higher, so a provider outage does not remove real
    /// newcomers typing short lines.
    pub fallback_outage_messages_10_seconds: u32,
    /// At most this many fallback bans an hour while the model is FAILING
    /// (not when the budget is spent: the provisional ban budget bounds that).
    pub fallback_bans_per_hour: u32,
}

impl Default for NewcomerLimits {
    fn default() -> Self {
        Self {
            daily_budget_microusd: 5_000_000,
            monthly_budget_microusd: 60_000_000,
            // Above what the classification slots can send, so a replay after a
            // reconnect is not refused; the hourly cap is the real limit.
            requests_per_minute: 300,
            requests_per_hour: 600,
            requests_per_day: 5_000,
            requests_per_author_hour: 60,
            fallback_messages_10_seconds: 4,
            fallback_duplicates_5_minutes: 2,
            fallback_duplicate_min_chars: 12,
            fallback_outage_messages_10_seconds: 6,
            fallback_bans_per_hour: 10,
        }
    }
}

impl NewcomerLimits {
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.requests_per_minute > 0
                && self.requests_per_hour >= self.requests_per_minute
                && self.requests_per_day >= self.requests_per_hour
                && self.requests_per_author_hour > 0
                && self.daily_budget_microusd > 0
                && self.monthly_budget_microusd >= self.daily_budget_microusd,
            "newcomer budget limits are invalid"
        );
        // A threshold above what the stored context can ever count would
        // silently never fire.
        let reachable = AUTHOR_CONTEXT_MESSAGES as u32 + 1;
        anyhow::ensure!(
            self.fallback_outage_messages_10_seconds <= reachable
                && self.fallback_duplicates_5_minutes < reachable,
            "newcomer fallback thresholds above {reachable} can never trigger: the stored context holds {AUTHOR_CONTEXT_MESSAGES} earlier messages per author"
        );
        anyhow::ensure!(
            self.fallback_messages_10_seconds >= 2
                && self.fallback_duplicates_5_minutes >= 1
                && self.fallback_duplicate_min_chars >= 1
                && self.fallback_outage_messages_10_seconds >= self.fallback_messages_10_seconds
                && self.fallback_bans_per_hour >= 1,
            "newcomer fallback thresholds are invalid: a threshold of 1 would ban every first message"
        );
        Ok(())
    }
}

fn default_future_timestamp_seconds() -> i64 {
    300
}

fn default_future_timestamp_grace_seconds() -> u64 {
    120
}

fn default_future_timestamp_ban_grace_seconds() -> u64 {
    240
}

/// `crate::warnings::FUTURE_TIMESTAMP_STERN_WARNING` literally promises "2
/// minutes". `validate()` enforces the escalate-to-ban gap is at least this,
/// not merely positive -- otherwise a config like `grace = 120, ban_grace =
/// 121` would pass validation while silently giving the member a 1-second
/// window the warning text claims is 2 minutes.
const MIN_STERN_WARNING_WINDOW_SECONDS: u64 = 120;

fn default_embedded_image_grace_seconds() -> u64 {
    60
}

fn default_bad_reaction_grace_seconds() -> u64 {
    120
}

fn default_leaked_invitation_grace_seconds() -> u64 {
    300
}

/// Half an hour. The poster most likely did not know the site was flagged,
/// and may have posted and looked away; removal sweeps every message they
/// ever posted, so the notice has to have a real chance of being seen.
fn default_flagged_site_grace_seconds() -> u64 {
    1800
}

/// Another half hour after the first window, for the final notice.
fn default_flagged_site_ban_grace_seconds() -> u64 {
    3600
}

/// The flagged-site notices state both windows in whole minutes, so each must
/// be a whole number of minutes and at least this long.
pub(crate) const MIN_FLAGGED_SITE_WINDOW_SECONDS: u64 = 300;

/// A week. Keeps the deadline arithmetic far from overflow, and a link left up
/// longer than this is not being moderated.
pub(crate) const MAX_FLAGGED_SITE_WINDOW_SECONDS: u64 = 7 * 24 * 3600;

/// A site whose links members are asked to delete, because it lacks adequate
/// protection against abusive material. A link to it is recognised by its
/// contract ID in any of the forms in `runtime::LINK_PREFIXES` (`freenet:`,
/// share links, gateway URLs, deep links to one page).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlaggedSite {
    /// For logs and the operator. Never posted in the room.
    pub name: String,
    /// The site's full base58 contract ID.
    pub contract_id: String,
}

/// The room off-topic posters are invited to (see `PolicyConfig::off_topic_room`).
///
/// The moderator's riverctl identity must already be a member of it: the
/// invitation is minted from that membership. The public reply calls it "Off
/// Topic" whatever the room is named, so point this only at a room that is one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OffTopicRoom {
    /// The room's owner verifying key, base58, as `riverctl room list` prints it.
    pub owner_verifying_key: String,
}

/// A contract ID is 32 bytes, written in base58. Checked by decoding, not by
/// length alone: a typo that is still 43-44 base58 characters would pass a
/// length check and then silently match nothing.
fn is_full_contract_id(id: &str) -> bool {
    // At least 43 characters as well: a 32-byte value with leading zero bytes
    // encodes shorter, and the link matcher's nickname argument rests on every
    // `freenet:<id>` being longer than the 50-character nickname limit.
    id.len() >= 43 && base58_decoded_len(id) == Some(32)
}

/// The number of bytes `text` decodes to as Bitcoin-alphabet base58, or
/// `None` if it is not base58. Leading `1`s are leading zero bytes.
fn base58_decoded_len(text: &str) -> Option<usize> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if text.is_empty() {
        return None;
    }
    // Big-endian bytes of the value, built one digit at a time.
    let mut bytes: Vec<u8> = Vec::new();
    for c in text.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = text.bytes().take_while(|&c| c == b'1').count();
    Some(leading_zeros + bytes.iter().skip_while(|&&b| b == 0).count())
}

/// Half an hour. A permanent ban follows an unmet deadline, and someone who
/// posts once and walks away needs a real chance to see the warning.
fn default_impersonation_grace_seconds() -> u64 {
    1800
}

/// `crate::warnings::impersonation_warning` states the deadline in whole
/// minutes, so anything shorter than this, or not a whole number of minutes,
/// would promise a window different from the one enforced.
pub(crate) const MIN_IMPERSONATION_GRACE_SECONDS: u64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// How far ahead of local observation a claimed timestamp may be before the
    /// message is treated as pinning itself to the bottom of the room.
    ///
    /// Of 2523 production messages, 97.7% were within a minute of the local
    /// clock and the 99th percentile was 5 seconds ahead.
    ///
    /// A message dated five minutes ahead or less is out of order only until
    /// that time comes, about when its author would be removed for not deleting
    /// it. At 60 seconds, the earlier bound, newcomers whose clock was two
    /// minutes fast were told to delete their first message within two minutes
    /// or lose access.
    #[serde(default = "default_future_timestamp_seconds")]
    pub future_timestamp_seconds: i64,
    /// How long the author has to delete a future-dated message before a
    /// sterner second warning is posted. Their own deletion is the only
    /// remedy: the contract lets only the author delete, so the moderator
    /// cannot clear it for them.
    #[serde(default = "default_future_timestamp_grace_seconds")]
    pub future_timestamp_grace_seconds: u64,
    /// How long, from the original warning, the author has before the
    /// message is enforced (the account removed). Measured budget was
    /// 26 of 34 bans over two weeks were this reason, and content
    /// was routinely benign (a new member's first "Hello") -- a single
    /// 120-second window gives no room for a newcomer to miss one notice.
    /// Must be at least `future_timestamp_grace_seconds +
    /// MIN_STERN_WARNING_WINDOW_SECONDS`; the gap between the two is the
    /// stern-warning window, and it must cover what
    /// `FUTURE_TIMESTAMP_STERN_WARNING` literally promises ("2 minutes").
    #[serde(default = "default_future_timestamp_ban_grace_seconds")]
    pub future_timestamp_ban_grace_seconds: u64,
    /// Deletion window for an embedded image. Shorter than the timestamp case:
    /// a future-dated "hlo" is usually a broken clock, whereas an embedded image
    /// is always deliberate, and what it shows is visible to everyone meanwhile.
    #[serde(default = "default_embedded_image_grace_seconds")]
    pub embedded_image_grace_seconds: u64,
    /// Deletion window for a non-emoji reaction.
    #[serde(default = "default_bad_reaction_grace_seconds")]
    pub bad_reaction_grace_seconds: u64,
    /// Deletion window for a publicly-posted invitation link. Longer than the
    /// other self-delete cases: the poster likely does not realize the link is
    /// a live keypair rather than an inert code, so they need real time to see
    /// the notice and act, not just a moment to notice a formatting problem.
    #[serde(default = "default_leaked_invitation_grace_seconds")]
    pub leaked_invitation_grace_seconds: u64,
    /// Sites whose links must be deleted. Empty by default; entries are added
    /// and removed by the operator as sites are found lacking, or fixed.
    #[serde(default)]
    pub flagged_sites: Vec<FlaggedSite>,
    /// The room an off-topic poster is invited to. When set, an off-topic
    /// nudge or warning also sends the member an invitation card by DM and
    /// posts a heads-up in that room, and the public reply says so (see
    /// `runtime::invite_off_topic`). Unset (the default) keeps the plain
    /// off-topic reply.
    #[serde(default)]
    pub off_topic_room: Option<OffTopicRoom>,
    /// How long the author of a link to a flagged site has to delete it before
    /// the second and final notice. Whole minutes, at least 5.
    #[serde(default = "default_flagged_site_grace_seconds")]
    pub flagged_site_grace_seconds: u64,
    /// How long, from the first notice, before the account is removed. The gap
    /// after `flagged_site_grace_seconds` is the final notice's window, and
    /// must also be whole minutes and at least 5.
    #[serde(default = "default_flagged_site_ban_grace_seconds")]
    pub flagged_site_ban_grace_seconds: u64,
    /// How long a member whose nickname is the same as an earlier holder's has
    /// to change it before being removed. Longer than the self-delete cases:
    /// the member has to find where River lets them change their nickname, and
    /// a real person on a second device may not know the name was taken.
    /// Whole minutes, at least 5 (see `validate`).
    #[serde(default = "default_impersonation_grace_seconds")]
    pub impersonation_grace_seconds: u64,
    pub warning_window_hours: u64,
    pub low_severity_grace_seconds: u64,
    pub global_action_interval_seconds: u64,
    pub member_action_cooldown_hours: u64,
    pub max_pending_action_age_seconds: u64,
    pub max_ban_descendants: usize,
    pub ban_global_interval_seconds: u64,
    pub bans_per_hour: u64,
    pub bans_per_day: u64,
    /// Bans of newcomers have their own budget, counted only against each other,
    /// with no spacing between bans: PROVISIONAL (proof-of-work admitted)
    /// members, recently sponsored ones, and accounts the bot first saw less
    /// than a day ago (`runtime::claim_for_target`). `bans_per_hour`,
    /// `bans_per_day` and `ban_global_interval_seconds` govern everyone else.
    #[serde(default = "default_provisional_bans_per_hour")]
    pub provisional_bans_per_hour: u64,
    #[serde(default = "default_provisional_bans_per_day")]
    pub provisional_bans_per_day: u64,
    /// How far ahead of local observation a PROVISIONAL member's message may be
    /// dated before the member is banned at once, with no grace period and no
    /// model call. A future-dated newcomer message holds a slot in the room's
    /// small provisional pool (river H8). Full members keep the warn-then-ban
    /// handling driven by `future_timestamp_seconds`.
    #[serde(default = "default_provisional_future_skew_seconds")]
    pub provisional_future_skew_seconds: i64,
    /// A provisional member's future-dated message is banned immediately only
    /// when dated more than this far ahead (a wrong clock is usually minutes or
    /// hours off, an attack is days or years). Between
    /// `provisional_future_skew_seconds` and this, the event is alarmed and
    /// audit-recorded and the member is not banned (the existing wrong-clock
    /// notice handling applies).
    #[serde(default = "default_provisional_future_ban_seconds")]
    pub provisional_future_ban_seconds: i64,
    /// Keys the bot must not re-ban although its record says it banned them
    /// (the owner unbanned, re-invited or sponsored them). The sweep clears
    /// these from the banned-key record. A full member listed here whom the bot
    /// once banned is not banned for a later offence either: that raises
    /// `returned_member_not_banned` instead.
    #[serde(default)]
    pub banned_key_overrides: Vec<String>,
    /// How long a formal warning to a member stays in the durable warned-key
    /// record. Warnings are not permanent.
    #[serde(default = "default_warned_key_expiry_days")]
    pub warned_key_expiry_days: u64,
    /// The least time between two alarms of the same kind. Further alarms of
    /// that kind inside the window are counted but not logged or recorded.
    #[serde(default = "default_alarm_interval_seconds")]
    pub alarm_interval_seconds: u64,
    /// An executable run for each alarm that is WRITTEN, as a rule at most
    /// once per kind per `alarm_interval_seconds` (distinct conditions and
    /// events that must each be told run it every time; see `alarm.rs`), as
    /// `<hook> <alarm_kind> <detail>`
    /// with `ALARM_KIND` and `ALARM_DETAIL` in its environment. Fire and
    /// forget: it is killed after 30 seconds and its failure only logs. It
    /// runs inside the service's sandbox, so it must be self-contained.
    #[serde(default)]
    pub alarm_hook: Option<PathBuf>,
    /// RETIRED: accepted but ignored.
    ///
    /// The classifier no longer reports a confidence scalar, so nothing
    /// thresholds one. See `verdict::Clarity` for the measurements that
    /// retired it. The fields are kept, defaulted, and unread ONLY so a
    /// deployment whose config still sets them keeps loading: `PolicyConfig`
    /// is `deny_unknown_fields`, and the documented deploy order installs the
    /// new binary BEFORE the new config, so a binary that rejected these keys
    /// would fail to start against the config already on disk. Delete them
    /// once no deployed config mentions them.
    #[serde(default)]
    pub ban_confidence_millionths: u32,
    /// RETIRED: the concurrence bar. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub concurring_ban_confidence_millionths: Option<u32>,
    /// RETIRED: the classifier-side borderline-severe bar. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub borderline_severe_classifier_confidence_millionths: Option<u32>,
    /// RETIRED: the verifier-side borderline-severe bar. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub borderline_severe_verifier_confidence_millionths: Option<u32>,
    /// RETIRED: the deputy immediate-ban bar. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub deputy_ban_confidence_millionths: u32,
    /// RETIRED: the public-nudge floor. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub nudge_confidence_millionths: u32,
    /// RETIRED: the formal-warning floor. Parsed and ignored; see the note above
    /// `ban_confidence_millionths`.
    #[serde(default)]
    pub warning_confidence_millionths: u32,
    pub regular_after_days: u32,
    pub regular_after_messages: u64,
    pub established_after_days: u32,
    pub established_after_active_days: u32,
    pub established_after_messages: u64,
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_retry_output_budget_doubles_and_is_capped() {
        let mut config = Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap();
        for (configured, retry) in [
            (64, 128),
            (1024, 2048),
            (2048, 4096),
            (3000, 4096),
            (5000, 5000),
        ] {
            config.model.max_output_tokens = configured;
            assert_eq!(config.model.retry_output_tokens(), retry, "{configured}");
        }
        // The reservation for the retry is the larger worst case.
        config.model.max_output_tokens = 2048;
        let normal = config
            .model
            .maximum_request_cost_microusd(10_000, ModelRole::Verifier)
            .unwrap();
        let retry = config
            .model
            .maximum_request_cost_with_output_microusd(
                10_000,
                config.model.retry_output_tokens(),
                ModelRole::Verifier,
            )
            .unwrap();
        assert!(retry > normal);
    }

    use super::*;

    #[test]
    fn gkapi_files_are_off_by_default_and_checked_when_set() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .unwrap();
        let load = |section: &str| {
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), format!("{example}\n{section}")).unwrap();
            Config::load(file.path())
        };
        assert_eq!(load("").unwrap().gkapi, None);
        let paths = "[gkapi]\ninvite_blocklist_path = \"/a\"\ninvite_members_path = \"/b\"\n";
        let config = load(paths).unwrap();
        config.validate().unwrap();
        let gkapi = config.gkapi.unwrap();
        assert_eq!(
            (gkapi.max_bans_per_hour, &gkapi.vpn_ranges_path),
            (10, &None)
        );
        for bad in [
            paths.replace("/a", "a"),
            paths.replace("/b", "b"),
            format!("{paths}vpn_ranges_path = \"c\""),
            format!("{paths}max_bans_per_hour = 0"),
        ] {
            let error = load(&bad).unwrap().validate().unwrap_err();
            assert!(error.to_string().contains("gkapi"), "{bad}: {error}");
        }
        assert!(load("[gkapi]\ninvite_members_path = \"/b\"").is_err());
    }

    /// A relative `state_database` must be rejected at validation.
    ///
    /// Every guard written against this path uses `starts_with`, and a relative
    /// path can never start with an absolute prefix, so without this requirement
    /// the guards are silently vacuous for a relative value: `state.redb` would
    /// validate, pass the service-owned-path refusal, and then resolve against
    /// whatever directory the process happened to be started in.
    #[test]
    fn a_relative_state_database_is_rejected() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let relative = example.replace(
            r#"state_database = "/var/lib/river-moderator/state.redb""#,
            r#"state_database = "state.redb""#,
        );
        assert_ne!(relative, example, "the substitution must actually apply");
        let parsed: Config = toml::from_str(&relative).expect("it still parses");
        let error = parsed
            .validate()
            .expect_err("a relative state_database must be refused");
        assert!(
            format!("{error:#}").contains("state_database must be absolute"),
            "unexpected error: {error:#}"
        );
    }

    /// Deploying the new binary must not wedge the service against a config that
    /// is already on disk and still carries the retired setting.
    ///
    /// `RiverConfig` is `deny_unknown_fields`, so deleting the field outright
    /// would stop such a config parsing. The service is `Restart=on-failure`
    /// behind `ProtectSystem=strict`, so a config that does not parse is not a
    /// degraded moderator, it is no moderator at all.
    ///
    /// Reads `tests/config.synthetic.toml`, which is a REAL config file (it is
    /// passed to `river-moderator --config <it> evaluate`) that still carries
    /// `expected_contract_key`. Deliberately not a string-edited copy of the
    /// example: a synthetic fixture proves the parser accepts a shape this test
    /// invented, which is not the claim being made.
    #[test]
    fn a_config_still_carrying_the_retired_contract_key_parses() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/config.synthetic.toml");
        let raw = std::fs::read_to_string(path).expect("the synthetic config is readable");
        assert!(
            raw.contains("expected_contract_key"),
            "this test is only meaningful while the fixture still carries the retired setting; \
             if it was cleaned up, point this test at another config that still has it"
        );

        let parsed: Config =
            toml::from_str(&raw).expect("a config carrying the retired key parses");
        parsed
            .validate()
            .expect("the retired key is ignored, not rejected");
    }

    /// The provisional ban budget is validated like the full-member one, and the
    /// shipped example (which sets neither key) validates with the defaults.
    #[test]
    fn provisional_ban_limits_are_validated() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let mut parsed: Config = toml::from_str(&example).expect("the example config parses");
        assert_eq!(parsed.policy.provisional_bans_per_hour, 30);
        assert_eq!(parsed.policy.provisional_bans_per_day, 240);
        parsed.validate().expect("the defaults are valid");
        parsed.policy.provisional_bans_per_hour = 0;
        assert!(
            parsed.validate().is_err(),
            "a zero hourly budget is refused"
        );
        parsed.policy.provisional_bans_per_hour = 30;
        parsed.policy.provisional_bans_per_day = 29;
        assert!(
            parsed.validate().is_err(),
            "a day below the hour is refused"
        );
    }

    /// The inverse: omitting it is now the correct shape, where it used to be a
    /// startup error.
    #[test]
    fn a_config_without_the_retired_contract_key_validates() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let parsed: Config = toml::from_str(&example).expect("the example config parses");
        parsed.validate().expect("no contract key is required");
    }

    /// The local provider may not enforce.
    ///
    /// `LocalModelClient` holds only `classifier_name` and returns
    /// `classifier_instructions()` for both passes, so under `provider = local`
    /// the "second, stronger model" is the same model re-reading the same
    /// prompt, and `verifier_name` is validated at startup then never used.
    ///
    /// That was a documentation gap until the ban bound was removed from
    /// `policy::permitted`. After it, the second opinion is the
    /// only thing standing between the model and an irreversible action, and
    /// under this provider it does not exist. `observe` and `dry_run` take no
    /// action, so they stay allowed.
    #[test]
    fn the_local_provider_cannot_be_used_to_enforce() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");

        // The example ships as OpenAI with no socket, so give it a valid local
        // setup first -- otherwise the socket check fires and the test passes
        // for the wrong reason, which it did on the first run.
        let as_local = example.replace(
            "provider = \"open_ai\"",
            "provider = \"local\"\nunix_socket = \"/run/llama/llama.sock\"",
        );
        let local_enforce = as_local.replace("mode = \"shadow\"", "mode = \"enforce\"");
        let parsed: Config =
            toml::from_str(&local_enforce).expect("the example config still parses");

        let error = parsed
            .validate()
            .expect_err("local + enforce must be refused: there is no second opinion");
        assert!(
            error.to_string().contains("cannot enforce"),
            "refused for the wrong reason: {error}"
        );

        // The same provider is fine where nothing is acted on.
        let local_observe = as_local;
        let parsed: Config =
            toml::from_str(&local_observe).expect("the example config still parses");
        assert!(
            parsed.validate().is_ok(),
            "local must stay usable for the non-acting modes, which is what it is for"
        );
    }

    #[test]
    fn maximum_cost_is_conservative_and_bounded() {
        let model = ModelConfig {
            provider: ModelProvider::OpenAi,
            classifier_name: "classifier".into(),
            verifier_name: "verifier".into(),
            unix_socket: None,
            api_key_file: Some("/run/credentials/openai_api_key".into()),
            request_timeout_seconds: 30,
            max_response_bytes: 65_536,
            max_input_bytes: 4_000,
            max_output_tokens: 100,
            classifier_input_microusd_per_million_tokens: 50_000,
            classifier_output_microusd_per_million_tokens: 400_000,
            verifier_input_microusd_per_million_tokens: 1_000_000,
            verifier_output_microusd_per_million_tokens: 2_000_000,
        };
        assert_eq!(
            model
                .maximum_request_cost_microusd(4_000, ModelRole::Classifier)
                .unwrap(),
            240
        );
        assert_eq!(
            model
                .maximum_request_cost_microusd(4_000, ModelRole::Verifier)
                .unwrap(),
            4_200
        );
        // A message larger than the context limit is priced at its full size.
        assert_eq!(
            model
                .maximum_request_cost_microusd(8_000, ModelRole::Classifier)
                .unwrap(),
            440
        );
    }

    #[test]
    fn price_overflow_is_rejected() {
        let model = ModelConfig {
            provider: ModelProvider::OpenAi,
            classifier_name: "classifier".into(),
            verifier_name: "verifier".into(),
            unix_socket: None,
            api_key_file: Some("/run/credentials/openai_api_key".into()),
            request_timeout_seconds: 30,
            max_response_bytes: 65_536,
            max_input_bytes: u64::MAX,
            max_output_tokens: 1,
            classifier_input_microusd_per_million_tokens: u64::MAX,
            classifier_output_microusd_per_million_tokens: 1,
            verifier_input_microusd_per_million_tokens: 1,
            verifier_output_microusd_per_million_tokens: 1,
        };
        assert!(model
            .maximum_request_cost_microusd(2, ModelRole::Classifier)
            .is_err());
    }

    /// The deploy order is BINARY FIRST, then config. That only works if the
    /// new binary loads the config already sitting on disk -- which still sets
    /// the seven retired `*_confidence_millionths` keys. `PolicyConfig` is
    /// `deny_unknown_fields`, so a binary that rejected them would fail to
    /// start against the live config and take the room unmoderated. This is
    /// the test that proves the deploy is safe in both directions.
    #[test]
    fn configs_with_and_without_the_retired_confidence_keys_both_load() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        assert!(
            example.contains("confidence_millionths"),
            "example config no longer sets the retired keys; once every deployed \
             config has dropped them the fields can be deleted outright, and this \
             test should be updated deliberately rather than silently"
        );

        // 1. OLD-shaped config: retired keys present. Must still load.
        let dir = tempfile::tempdir().expect("tempdir");
        let old_path = dir.path().join("old.toml");
        std::fs::write(&old_path, &example).expect("write old config");
        Config::load(&old_path).expect("a config SETTING the retired keys must still load");

        // 2. NEW-shaped config: every retired key stripped. Must also load.
        let stripped: String = example
            .lines()
            .filter(|line| {
                let t = line.trim_start();
                !(t.starts_with(|c: char| c.is_ascii_alphabetic())
                    && t.contains("confidence_millionths")
                    && t.contains('='))
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !stripped
                .lines()
                .any(|l| l.trim_start().starts_with("ban_confidence_millionths")),
            "the strip filter did not actually remove the keys, so case 2 is vacuous"
        );
        let new_path = dir.path().join("new.toml");
        std::fs::write(&new_path, stripped).expect("write new config");
        let loaded = Config::load(&new_path).expect("a config OMITTING the retired keys must load");
        loaded
            .validate()
            .expect("a config omitting the retired keys must also validate");
    }

    /// Loads the repo's own shipped example config rather than hand-building
    /// a full `Config` literal, since nothing else in this file does that.
    #[test]
    fn future_timestamp_ban_deadline_must_be_after_the_escalation_deadline() {
        let mut config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .expect("the shipped example config must parse");
        config
            .validate()
            .expect("the shipped example config must be valid as shipped");

        config.policy.future_timestamp_ban_grace_seconds =
            config.policy.future_timestamp_grace_seconds;
        assert!(
            config.validate().is_err(),
            "a ban deadline equal to the escalation deadline must be rejected"
        );

        config.policy.future_timestamp_ban_grace_seconds =
            config.policy.future_timestamp_grace_seconds - 1;
        assert!(
            config.validate().is_err(),
            "a ban deadline before the escalation deadline must be rejected"
        );

        // A merely-positive gap is not enough: FUTURE_TIMESTAMP_STERN_WARNING
        // literally promises "2 minutes", so a 1-second gap must be rejected
        // even though it satisfies "after".
        config.policy.future_timestamp_ban_grace_seconds =
            config.policy.future_timestamp_grace_seconds + 1;
        assert!(
            config.validate().is_err(),
            "a gap smaller than the window the warning text promises must be rejected"
        );

        // Exactly the promised window must be accepted.
        config.policy.future_timestamp_ban_grace_seconds =
            config.policy.future_timestamp_grace_seconds + MIN_STERN_WARNING_WINDOW_SECONDS;
        assert!(
            config.validate().is_ok(),
            "a gap exactly matching the promised window must be accepted"
        );

        // The impersonation warning states its deadline in whole minutes.
        assert_eq!(config.policy.impersonation_grace_seconds, 1800);
        for (grace, valid) in [
            (1800, true),
            (300, true),
            (299, false),
            (240, false),
            (1830, false),
        ] {
            config.policy.impersonation_grace_seconds = grace;
            assert_eq!(
                config.validate().is_ok(),
                valid,
                "impersonation_grace_seconds = {grace}"
            );
        }
    }

    /// Both flagged-site notices state their deadline in whole minutes, so
    /// each window must be whole minutes and at least five.
    #[test]
    fn flagged_site_windows_are_validated() {
        let mut config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .expect("the shipped example config must parse");
        assert!(
            config.policy.flagged_sites.is_empty(),
            "no site is flagged by default"
        );
        assert_eq!(config.policy.flagged_site_grace_seconds, 1800);
        assert_eq!(config.policy.flagged_site_ban_grace_seconds, 3600);
        config.validate().expect("defaults are valid");

        for (grace, ban_grace, valid) in [
            (1800, 3600, true),
            (300, 600, true),
            (240, 1200, false),
            (600, 840, false),
            (600, 600, false),
            (600, 300, false),
            (630, 1230, false),
            (600, 1230, false),
            (604_800, 1_209_600, true),
            (604_860, 1_209_720, false),
            (u64::MAX - 60, u64::MAX, false),
        ] {
            config.policy.flagged_site_grace_seconds = grace;
            config.policy.flagged_site_ban_grace_seconds = ban_grace;
            assert_eq!(
                config.validate().is_ok(),
                valid,
                "flagged_site_grace_seconds = {grace}, ban_grace = {ban_grace}"
            );
        }
    }

    /// A flagged-site ID must be a whole 32-byte contract ID: a typo that keeps
    /// the length would silently match nothing.
    #[test]
    fn flagged_site_ids_must_decode_to_32_bytes() {
        let mut config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .expect("the shipped example config must parse");
        for (id, valid) in [
            ("4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU", true),
            // 43 characters; real IDs come in both lengths.
            ("raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv", true),
            ("4jVeWtSr", false),
            ("", false),
            ("4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPH0", false),
            ("4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYz", false),
            ("4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHUH", false),
            // 32 bytes, but encoded short by leading zero bytes.
            ("1111111111111111111111111111111z", false),
            // Right length and alphabet, but 33 bytes.
            ("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", false),
        ] {
            config.policy.flagged_sites = vec![FlaggedSite {
                name: "test".into(),
                contract_id: id.into(),
            }];
            assert_eq!(config.validate().is_ok(), valid, "contract_id = {id:?}");
        }
    }

    #[test]
    fn base58_lengths_decode_correctly() {
        assert_eq!(base58_decoded_len("1"), Some(1));
        assert_eq!(base58_decoded_len("11"), Some(2));
        assert_eq!(base58_decoded_len("2"), Some(1));
        assert_eq!(base58_decoded_len("5Q"), Some(1), "255");
        assert_eq!(base58_decoded_len("LUv"), Some(2), "65535");
        assert_eq!(base58_decoded_len("LUw"), Some(3), "65536");
        assert_eq!(base58_decoded_len("0"), None);
        assert_eq!(base58_decoded_len(""), None);
    }

    /// The live config sets the list as an array of tables under `[policy]`.
    #[test]
    fn flagged_sites_parse_from_toml() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let with_site = format!(
            "{example}\n[[policy.flagged_sites]]\nname = \"Quillboard\"\n\
             contract_id = \"4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU\"\n"
        );
        let config: Config = toml::from_str(&with_site).expect("flagged site parses");
        assert_eq!(
            config.policy.flagged_sites,
            vec![FlaggedSite {
                name: "Quillboard".into(),
                contract_id: "4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU".into(),
            }]
        );
        config.validate().expect("a full contract ID is valid");

        // A misspelt key must be refused, not silently ignored: it would
        // leave the site unflagged.
        let misspelt = with_site.replace("contract_id =", "contractid =");
        assert!(toml::from_str::<Config>(&misspelt).is_err());
    }

    /// The off-topic room is optional, parses as a table under `[policy]`, and
    /// is refused when its key is not a full owner key or is the moderated
    /// room itself (its members are already in it, so the card could never be
    /// accepted).
    #[test]
    fn off_topic_room_parses_and_validates() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let plain: Config = toml::from_str(&example).unwrap();
        assert_eq!(plain.policy.off_topic_room, None, "off by default");

        let key = "gV991x1ErEBxBKMDbykhECmDzRL2QTBAH5NLufe1fkn";
        let with_room =
            format!("{example}\n[policy.off_topic_room]\nowner_verifying_key = \"{key}\"\n");
        let config: Config = toml::from_str(&with_room).expect("off-topic room parses");
        assert_eq!(
            config.policy.off_topic_room,
            Some(OffTopicRoom {
                owner_verifying_key: key.into()
            })
        );
        config.validate().expect("a full owner key is valid");

        let short: Config = toml::from_str(&with_room.replace(key, &key[..20])).unwrap();
        assert!(short.validate().is_err(), "a truncated key is refused");

        let mut same = config.clone();
        same.room.owner_verifying_key = key.into();
        assert!(
            same.validate().is_err(),
            "the moderated room itself is refused"
        );

        let misspelt = with_room.replace("owner_verifying_key =", "owner_key =");
        assert!(toml::from_str::<Config>(&misspelt).is_err());
    }

    /// The production template is the version-controlled record of which sites
    /// are flagged, so it must load and validate.
    #[test]
    fn the_production_template_validates() {
        if !crate::test_support::present("packaging/systemd/config.production.toml") {
            return;
        }
        let config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/packaging/systemd/config.production.toml"
        )))
        .expect("the production template must parse");
        // Validation covers every listed site's ID, so a typo fails here
        // rather than silently flagging nothing in production. The list itself
        // is operational data and is not pinned: sites come and go.
        config
            .validate()
            .expect("the production template must validate");
    }

    /// An existing config with no `[limits.newcomer]` table takes the defaults,
    /// and the defaults validate.
    #[test]
    fn newcomer_limits_default_when_absent_and_are_validated() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let mut parsed: Config = toml::from_str(&example).expect("the example config parses");
        assert_eq!(parsed.limits.newcomer, NewcomerLimits::default());
        parsed.validate().expect("the defaults are valid");

        parsed.limits.newcomer.fallback_messages_10_seconds = 1;
        assert!(parsed.validate().is_err(), "a threshold of 1 bans everyone");
        parsed.limits.newcomer = NewcomerLimits::default();
        parsed.limits.newcomer.requests_per_hour = 0;
        assert!(
            parsed.validate().is_err(),
            "a zero cap is a typo, not a policy"
        );
        parsed.limits.newcomer = NewcomerLimits::default();
        parsed.limits.newcomer.monthly_budget_microusd = 1;
        assert!(parsed.validate().is_err(), "month below day is refused");
    }

    /// The table is accepted when written, and a typo in it is refused rather
    /// than silently falling back to defaults.
    #[test]
    fn a_newcomer_table_parses_and_rejects_unknown_keys() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let with = |extra: &str| {
            let mut value: toml::Table = toml::from_str(&example).unwrap();
            let limits = value.get_mut("limits").unwrap().as_table_mut().unwrap();
            limits.insert(
                "newcomer".into(),
                toml::from_str::<toml::Value>(extra).unwrap(),
            );
            toml::to_string(&value).unwrap()
        };
        let ok: Config = toml::from_str(&with("requests_per_hour = 300")).unwrap();
        assert_eq!(ok.limits.newcomer.requests_per_hour, 300);
        assert_eq!(
            ok.limits.newcomer.requests_per_day,
            NewcomerLimits::default().requests_per_day
        );
        assert!(toml::from_str::<Config>(&with("requests_per_hr = 300")).is_err());
    }

    /// A threshold the stored context can never reach would silently never
    /// fire, so it is refused at load.
    #[test]
    fn thresholds_that_can_never_trigger_are_refused() {
        let example =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .expect("the shipped example config is readable");
        let mut parsed: Config = toml::from_str(&example).unwrap();
        parsed.limits.newcomer.fallback_outage_messages_10_seconds = 9;
        parsed
            .validate()
            .expect("the largest reachable value is fine");
        parsed.limits.newcomer.fallback_outage_messages_10_seconds = 10;
        assert!(parsed.validate().is_err());
        parsed.limits.newcomer = NewcomerLimits::default();
        parsed.limits.newcomer.fallback_duplicates_5_minutes = 9;
        assert!(parsed.validate().is_err());
    }

    fn example() -> Config {
        toml::from_str(
            &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn grants_need_a_pinned_key_and_protections_follow_the_pairing() {
        let mut config = example();
        config.room.protected_pinned = vec![PinnedIdentity {
            id: "PROTECT1".into(),
            key: "KEYPRO".into(),
        }];
        config.room.service_pinned = vec![PinnedIdentity {
            id: "SERVICE1".into(),
            key: "KEYSVC".into(),
        }];
        config.room.protected_member_ids = vec!["LEGACY01".into()];
        config.room.normalize();
        let room = &config.room;
        assert!(room.protected_grant(Some("KEYPRO")));
        assert!(!room.protected_grant(Some("KEYOTHER")));
        assert!(!room.protected_grant(None));
        assert!(!room.protected_grant(Some("")));
        assert!(room.service_grant(Some("KEYSVC")));
        assert!(!room.service_grant(Some("KEYPRO")));
        // Protected by the pinned key whatever the label.
        assert!(room.protected_block("ANYONE00", Some("KEYPRO")));
        // A known key that is not the pinned one is not protected by the label.
        assert!(!room.protected_block("PROTECT1", Some("KEYOTHER")));
        assert!(room.key_contradicts_pin("PROTECT1", Some("KEYOTHER")));
        assert!(!room.key_contradicts_pin("PROTECT1", Some("KEYPRO")));
        // No key: the label protects.
        assert!(room.protected_block("PROTECT1", None));
        assert!(room.service_block("SERVICE1", None));
        assert!(!room.service_block("SERVICE1", Some("KEYOTHER")));
        // An id with no pinned key (the older form) is protected by label.
        assert!(room.protected_block("LEGACY01", Some("KEYOTHER")));
        assert!(!room.protected_block("ANYONE00", Some("KEYOTHER")));
        assert_eq!(room.unpinned_ids(), 1);
        // A service id with no pinned key counts too, whatever the other
        // list lengths.
        let mut other = config.clone();
        other.room.service_member_ids.push("SVCLEG01".into());
        assert_eq!(other.room.unpinned_ids(), 2);
        assert_eq!(room.protected_keys(), vec!["KEYPRO".to_string()]);
    }

    /// A service id without a pinned key fails validation; a protected id
    /// without one still loads (it is logged).
    #[test]
    fn validation_checks_pinned_keys_and_the_input_limit() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/config.synthetic.toml"
        ))
        .unwrap();
        let load = |text: &str| -> Result<Config> {
            let mut config: Config = toml::from_str(text).unwrap();
            config.room.normalize();
            config.validate().map(|()| config)
        };
        let config = load(&text).expect("the production config is valid");
        assert!(config
            .room
            .service_grant(Some("ExampleServiceKey1111111111111111111111111")));
        // Dropping the pin for a service id fails.
        let unpinned = text.replace(
            "[[room.service]]\nid = \"SVCBOT22\"\nkey = \"ExampleServiceKey1111111111111111111111111\"\n",
            "",
        );
        assert_ne!(unpinned, text, "the fixture changed");
        let mut config: Config = toml::from_str(&unpinned).unwrap();
        config.room.service_member_ids = vec!["SVCBOT22".into()];
        assert!(config.validate().is_err());
        // A blank key, and one id pinned to two different keys, fail.
        let mut blank = load(&text).unwrap();
        blank.room.protected_pinned[0].key = "  ".into();
        assert!(blank.validate().is_err());
        let mut conflict = load(&text).unwrap();
        conflict.room.service_pinned[0].key = "SOMEOTHERKEY".into();
        assert!(
            conflict.validate().is_err(),
            "SVCBOT22 is pinned to two keys"
        );
        // The same id pinned to the same key in both lists is fine (the synthetic config does it).
        assert!(load(&text).is_ok());
        // An input limit below the fixed part of every request is a mistake.
        let mut config = load(&text).unwrap();
        config.model.max_input_bytes = MODEL_REQUEST_OVERHEAD_BYTES;
        assert!(config.validate().is_ok());
        config.model.max_input_bytes -= 1;
        assert!(config.validate().is_err());
        // A protected id with no key still loads.
        let mut config = load(&text).unwrap();
        config.room.protected_member_ids.push("NOKEY001".into());
        assert!(config.validate().is_ok());
    }
}
