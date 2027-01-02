#[cfg(not(test))]
use std::os::unix::fs::MetadataExt;
use std::{os::unix::fs::PermissionsExt, time::Duration};

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::process::Command;

use crate::config::RiverConfig;

const ACTION_TIMEOUT: Duration = Duration::from_secs(30);
const BAN_TIMEOUT: Duration = Duration::from_secs(70);
/// `dm invite` reads two rooms from the network and then waits up to 60s for
/// the update, so it gets longer than `ACTION_TIMEOUT`, so that riverctl
/// usually reports the outcome itself. Slow reads can still run past it; the
/// kill is then an unknown outcome, which is the safe branch.
const INVITE_TIMEOUT: Duration = Duration::from_secs(75);
/// Cap for commands whose output is a fixed-size confirmation -- reply, send,
/// delete. A line or two of JSON; 16 KiB is far beyond any of them.
const MAX_OUTPUT_BYTES: usize = 16 * 1024;

/// Cap for commands that LIST room contents, whose size is a function of how
/// many members or messages exist rather than of the command.
///
/// Kept separate because the two are guarding different things. Against a fixed
/// output, a small cap catches a runaway. Against a listing, a small cap is a
/// countdown: it holds until the room grows past it and then fails forever. That
/// is not hypothetical -- `member list` passed 16 KiB at 17,035
/// bytes, and deputy refresh failed every ten minutes from then on, with the
/// startup path set to continue with NO deputies if it cannot read them.
///
/// 1 MiB is roughly 60x the current member list, so it is a bound on something
/// having gone wrong rather than on the room being popular. Revisit it by
/// measuring the real output, not by guessing -- the 16 KiB it replaces was
/// almost certainly fine when it was written.
const MAX_LIST_OUTPUT_BYTES: usize = 1024 * 1024;

/// A `member list` output size observed when it outgrew the
/// fixed-output cap and broke deputy refresh permanently.
const OBSERVED_MEMBER_LIST_BYTES: usize = 17_035;

// Compile-time, not a test: these compare two constants, so a runtime assertion
// would fold to a constant anyway (clippy says so) and could be skipped. Failing
// the build is the point -- the failure this guards took hours to surface,
// because a cap that is merely too small behaves perfectly until the room grows.
const _: () = assert!(
    MAX_LIST_OUTPUT_BYTES > MAX_OUTPUT_BYTES,
    "a listing scales with the room and a confirmation does not; one cap for \
     both is what broke deputy refresh"
);
const _: () = assert!(
    MAX_LIST_OUTPUT_BYTES >= OBSERVED_MEMBER_LIST_BYTES * 10,
    "the listing cap must leave room for the room to grow, not sit just above \
     today's size"
);
const _: () = assert!(
    OBSERVED_MEMBER_LIST_BYTES > MAX_OUTPUT_BYTES,
    "the premise of the measurement is that the member list already exceeds the \
     fixed-output cap; if that is no longer true, re-measure rather than adjust"
);

#[derive(Debug, Deserialize)]
struct ActionResponse {
    status: String,
    /// `message reply` and `message delete` print it. `message send` does not
    /// (`{"status":"success","message":"sent","message_id":...}`), so it is
    /// optional; requiring it made every send report failure after posting.
    #[serde(default)]
    action: String,
    /// Present from riverctl 0.2.8 onward for `message reply`. Optional so an
    /// older riverctl still parses: callers that need the ID check for `None`
    /// rather than failing the reply itself.
    #[serde(default)]
    message_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ContractKeyResponse {
    room_owner_key: String,
    contract_key: String,
}

#[derive(Debug, Deserialize)]
struct BanResponse {
    success: bool,
    banned_member_id: String,
    /// `"provisional"` or `"user"`, from riverctl 0.2.30.
    #[serde(default)]
    ban_kind: Option<String>,
    /// Whether riverctl read the room back and found the ban held.
    #[serde(default)]
    ban_held: Option<bool>,
}

pub async fn send_fixed_reply(
    config: &RiverConfig,
    room_owner: &str,
    message_id: &str,
    text: &'static str,
) -> Result<Option<String>> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json")
        .arg("message")
        .arg("reply")
        .arg(room_owner)
        // River message IDs are signed i64 values. `--` prevents a negative
        // ID from being parsed as a command-line option by older riverctl
        // builds, even after riverctl itself gains allow_hyphen_values.
        .arg("--")
        .arg(message_id)
        .arg(text)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River reply timed out and was not retried")??;
    anyhow::ensure!(
        output.stdout.len() <= MAX_OUTPUT_BYTES,
        "River reply output is oversized"
    );
    anyhow::ensure!(
        output.stderr.len() <= MAX_OUTPUT_BYTES,
        "River reply error is oversized"
    );
    anyhow::ensure!(
        output.status.success(),
        "River reply failed with status {}; stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let response: ActionResponse =
        serde_json::from_slice(&output.stdout).context("invalid River reply response")?;
    anyhow::ensure!(
        response.status == "success" && response.action == "reply",
        "unexpected River reply response"
    );
    // `None` only from a riverctl older than 0.2.8, which startup refuses. The
    // caller could not clean the reply up, nor prove that it was delivered.
    Ok(response.message_id)
}

/// Post a top-level message and return its ID.
///
/// A reaction has no message of its own to reply to, and replying to the
/// REACTED-TO message would render the notice under an innocent party's post.
/// So the notice is posted at top level and names the offender with an
/// `@[name](rv:id)` mention, which also notifies them.
///
/// The text is caller-built rather than `&'static str` because it must carry
/// that mention. The invariant being preserved is that no MODEL-generated
/// content reaches the room; a member ID the runtime derived deterministically
/// is not model output. Callers must not interpolate anything else.
pub async fn send_room_message(
    config: &RiverConfig,
    room_owner: &str,
    text: &str,
) -> Result<Option<String>> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json")
        .arg("message")
        .arg("send")
        .arg(room_owner)
        .arg(text)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River send timed out and was not retried")??;
    anyhow::ensure!(
        output.stdout.len() <= MAX_OUTPUT_BYTES && output.stderr.len() <= MAX_OUTPUT_BYTES,
        "River send output is oversized"
    );
    anyhow::ensure!(
        output.status.success(),
        "River send failed with status {}; stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let response: ActionResponse =
        serde_json::from_slice(&output.stdout).context("invalid River send response")?;
    anyhow::ensure!(
        response.status == "success",
        "unexpected River send response"
    );
    Ok(response.message_id)
}

/// Whose problem a refused invitation was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The inviting identity cannot invite to the target room (not a member of
    /// it, or the room cannot be read). Worth one retry after the heads-up's
    /// re-add, and then a pause, since every other invitation would fail too.
    Inviter,
    /// This recipient cannot be sent the card (no longer a member of the
    /// carrier room, or the DM was refused for them). Says nothing about
    /// anyone else.
    Recipient,
}

/// riverctl's own texts for refusals it raises BEFORE submitting anything
/// (river `cli/src/commands/dm.rs`, `execute_invite` and `deliver_dm`, as of
/// riverctl 0.2.24; `main.rs` prints them as `Error: <text>`). A
/// non-zero exit can also come AFTER the delta was submitted (the node
/// reporting a forwarding error once it has committed locally, or the socket
/// dropping), when a card may exist, so only these count as refusals and any
/// other failure is an unknown outcome. A future riverctl rewording falls into
/// unknown, which retries, deletes and pauses nothing.
///
/// "Local pre-flight" counts against the inviter: riverctl checks the
/// recipient's membership before that step, so a pre-flight drop most likely
/// means the sending identity is not a current member, which would fail every
/// invitation. "Could not fetch the target room" can be a passing network
/// error; it is retried once, and only a second failure pauses.
const INVITER_REFUSALS: &[&str] = &[
    "Your identity is not a current member of the target room",
    "Target room (--room) not found in local storage",
    "Could not fetch the target room (--room) state",
    "Local pre-flight",
    "Your member entry is not in the room and no stored rejoin credentials",
    "Carrier room not found",
    "Could not build an invitation for the target room",
];
/// The moderator passes an 8-character member ID, which riverctl resolves as a
/// prefix, so a recipient who has left is reported as "No member matched".
const RECIPIENT_REFUSALS: &[&str] = &[
    "No member matched",
    "Recipient prefix '",
    "Recipient is not currently a member of the room",
    "No member with verifying key",
    "Cannot send a DM to yourself",
];

fn classify_refusal(stderr: &str) -> Option<Refusal> {
    if INVITER_REFUSALS.iter().any(|text| stderr.contains(text)) {
        Some(Refusal::Inviter)
    } else if RECIPIENT_REFUSALS.iter().any(|text| stderr.contains(text)) {
        Some(Refusal::Recipient)
    } else {
        None
    }
}

/// riverctl refused the invitation before sending anything, so no card exists.
#[derive(Debug)]
pub struct InviteRefused {
    pub refusal: Refusal,
    pub detail: String,
}

impl std::fmt::Display for InviteRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "riverctl refused the invitation DM ({:?}): {}",
            self.refusal, self.detail
        )
    }
}

impl std::error::Error for InviteRefused {}

/// Whether, and for whom, `error` is riverctl refusing the invitation before
/// sending anything. `None` means it is unknown whether a card was delivered.
pub fn refusal(error: &anyhow::Error) -> Option<Refusal> {
    error
        .downcast_ref::<InviteRefused>()
        .map(|refused| refused.refusal)
}

#[derive(Debug, Deserialize)]
struct DmInviteResponse {
    status: String,
}

/// Send `recipient` an invitation to `target_room` as a DM in `carrier_room`.
///
/// The recipient's River UI renders it as an invitation card with an Accept
/// button. riverctl mints a fresh single-use invitation from this identity's
/// membership of `target_room`, and refuses (an error here) when that identity
/// is not a current member of it. Only an `InviteRefused` error (`refusal`)
/// means no card was sent; after any other error riverctl may still have
/// delivered it.
///
/// `note` is shown above the Accept button. Like every other text this module
/// posts it is runtime-built, never model output.
pub async fn send_dm_invite(
    config: &RiverConfig,
    carrier_room: &str,
    recipient: &str,
    target_room: &str,
    note: &str,
) -> Result<()> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json")
        .arg("dm")
        .arg("invite")
        .arg("--room")
        .arg(target_room)
        .arg("--message")
        .arg(note)
        .arg("--")
        .arg(carrier_room)
        .arg(recipient)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(INVITE_TIMEOUT, command.output())
        .await
        .context("River invite DM timed out and was not retried")??;
    anyhow::ensure!(
        output.stdout.len() <= MAX_OUTPUT_BYTES && output.stderr.len() <= MAX_OUTPUT_BYTES,
        "River invite DM output is oversized"
    );
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = format!("status {}; stderr={stderr:?}", output.status);
        return Err(match classify_refusal(&stderr) {
            Some(refusal) => InviteRefused { refusal, detail }.into(),
            None => anyhow::anyhow!("River invite DM failed, outcome unknown: {detail}"),
        });
    }
    let response: DmInviteResponse =
        serde_json::from_slice(&output.stdout).context("invalid River invite DM response")?;
    anyhow::ensure!(
        response.status == "success",
        "unexpected River invite DM response"
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ListedMessage {
    message_id: String,
    #[serde(default)]
    reactors: std::collections::HashMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct ListedMember {
    member_id: String,
    #[serde(default)]
    nickname: String,
    #[serde(default)]
    deputized_by: Vec<String>,
    /// A riverctl with provisional support: the member was admitted by proof of
    /// work (open admission) rather than invited. Absent from older riverctl,
    /// which also does not list such members at all.
    #[serde(default)]
    provisional: bool,
    /// The base58 ed25519 key, the collision-proof identity. `null` when the
    /// room state holds no key for the member, and absent from older riverctl.
    #[serde(default)]
    verifying_key: Option<String>,
    /// Short id of who invited the member. riverctl before the release containing river#1149 does not emit it;
    /// read when a later release does, and absent otherwise.
    #[serde(default)]
    invited_by: Option<String>,
    /// The inviter's full key (the riverctl release containing river#1149). Invite chains are
    /// walked by this, never by the 40-bit `invited_by` label.
    #[serde(default)]
    invited_by_verifying_key: Option<String>,
}

/// What the room itself says about its current members.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomRoster {
    /// Members the room recognises as deputies.
    pub deputies: std::collections::HashSet<String>,
    /// `(member_id, nickname)` for every current member, for the same-name
    /// impersonation check (`crate::impersonation`).
    pub nicknames: Vec<(String, String)>,
    /// Ids of the listed members admitted by proof of work. Their bans have a
    /// separate rate-limit budget (`policy.provisional_bans_per_hour`). The bot
    /// learns this from the `member list` row, not from the ban response.
    pub provisional_ids: std::collections::HashSet<String>,
    /// Full verifying key by short id, for the ids the roster pins down. Where a
    /// short id is listed as both a full and a provisional member the full
    /// member's key wins, which is the member riverctl resolves a ban of that
    /// id to.
    pub verifying_keys: std::collections::HashMap<String, String>,
    /// Inviter's short id by member short id, for rows that carry one. Empty
    /// with a riverctl that does not report inviters.
    pub invited_by: std::collections::HashMap<String, String>,
    /// Inviter's full key by member full key, for rows that carry both. The
    /// invite tree is read from this and nothing else.
    pub invited_by_key: std::collections::HashMap<String, String>,
    /// The short id each listed full key was listed under, from its own row.
    pub label_of_key: std::collections::HashMap<String, String>,
    /// Short ids listed under more than one distinct key (a ground collision,
    /// or chance). A ban or cascade never relies on a label that is here.
    pub ambiguous_labels: std::collections::HashSet<String>,
    /// Full keys of the rows listed as provisional (proof-of-work) members.
    pub provisional_keys: std::collections::HashSet<String>,
    /// Full keys of the listed members someone has deputized, and each listed
    /// member's current nickname by full key: a deadline decides standing and
    /// name from the author's OWN row, not a row that merely shares its label.
    pub deputy_keys: std::collections::HashSet<String>,
    pub nickname_of_key: std::collections::HashMap<String, String>,
}

impl RoomRoster {
    /// Whether `label` is listed under exactly one key and it is `key`. Only
    /// then may a record kept by label alone be adopted for that key.
    pub fn sole_key_for_label(&self, label: &str, key: Option<&str>) -> bool {
        key.is_some_and(|key| {
            !key.is_empty()
                && !self.ambiguous_labels.contains(label)
                && self.verifying_keys.get(label).map(String::as_str) == Some(key)
        })
    }

    /// The `(label, key)` pairs for labels listed under exactly one key: what
    /// the registry's adoption snapshot is made of.
    pub fn snapshot_pairs(&self) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = self
            .nicknames
            .iter()
            .filter_map(|(label, _)| {
                let key = self.verifying_keys.get(label)?;
                self.sole_key_for_label(label, Some(key))
                    .then(|| (label.clone(), key.clone()))
            })
            .collect();
        pairs.sort();
        pairs.dedup();
        pairs
    }

    /// GRANT: the key that signed a message belongs to a listed deputy.
    pub fn deputy_grant(&self, key: Option<&str>) -> bool {
        key.is_some_and(|key| !key.is_empty() && self.deputy_keys.contains(key))
    }

    /// PROTECTION: the member is a deputy by listed key OR by label. When
    /// unsure (key unknown, label shared) this is true.
    pub fn deputy_block(&self, label: &str, key: Option<&str>) -> bool {
        self.deputy_grant(key) || self.deputies.contains(label)
    }
}

/// Deputy standing and nicknames, read from the room.
///
/// Deputy standing used to be asserted by `room.protected_member_ids` in the
/// config, which the code passed straight into `MemberTenure::trust_tier` as
/// `is_current_deputy`. That was a hardcoded claim about room state, so it
/// could drift from the room -- and had: one entry on that list was no longer
/// a member at all, while the list also granted three unrelated powers whose
/// names it did not mention.
///
/// Read it from the room instead. `member list --format json` reports
/// `deputized_by` and `nickname` per member, so one call yields both.
pub async fn fetch_roster(config: &RiverConfig, room_owner: &str) -> Result<RoomRoster> {
    Ok(fetch_roster_snapshot(config, room_owner).await?.roster())
}

/// The member list as `member list` printed it, kept row by row so room events
/// can be applied to it (`RosterSnapshot::apply`) and the `RoomRoster` derived
/// again as a fresh read would derive it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RosterSnapshot {
    rows: Vec<ListedMember>,
    /// Invited members who joined with no nickname record. `member list` lists
    /// an invited member only once their nickname record exists (river#304:
    /// it can arrive in a later update), so these are held back until a
    /// `nickname_changed` for their key, and then listed.
    unlisted: Vec<ListedMember>,
    /// Keys a room event has changed since the last full read replaced the
    /// rows. For these keys the events are newer than any later read can be
    /// shown to be, so a read merged in (`merged_with`) never overrides them.
    touched: std::collections::BTreeSet<String>,
}

/// What applying one room event changed in a `RosterSnapshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RosterApplied {
    /// A row was added, removed or had its nickname, class or deputy
    /// grants changed.
    pub changed: bool,
    /// A member held back for want of a nickname record is now listed.
    pub listed: bool,
    /// The event names a key the snapshot does not hold at all (a rename of
    /// someone it never saw join): it is missing a change, so read the room.
    pub unknown_member: bool,
}

impl RosterSnapshot {
    /// Parse `member list --format json` output.
    pub fn from_member_list(json: &[u8]) -> Result<Self> {
        let rows: Vec<ListedMember> =
            serde_json::from_slice(json).context("invalid River member list response")?;
        Ok(Self {
            rows,
            ..Self::default()
        })
    }

    /// Every key the snapshot holds, listed or held back.
    pub fn keys(&self) -> std::collections::BTreeSet<String> {
        self.rows
            .iter()
            .chain(&self.unlisted)
            .filter_map(|row| row.verifying_key.clone())
            .collect()
    }

    /// Merge a later read into the snapshot without letting it undo an event.
    ///
    /// A read can be served from an older copy of the room. Replacing the rows
    /// with it could then drop a member an event added (a banned key that
    /// rejoined would never be seen again, since riverctl does not report the
    /// same join twice) or restore one an event removed. So for every key an
    /// event changed since the last full replacement, the snapshot's rows
    /// stand, taking only deputy grants from the read (no event carries
    /// those); for every other key the read stands.
    ///
    /// `add_only` also keeps every row the read does not list: such a read
    /// can add members and update rows, never drop one.
    pub fn merged_with(&self, fresh: &Self, add_only: bool) -> Self {
        let touched = |row: &ListedMember| {
            row.verifying_key
                .as_ref()
                .is_some_and(|key| self.touched.contains(key))
        };
        let mut rows: Vec<ListedMember> = fresh
            .rows
            .iter()
            .filter(|row| !touched(row))
            .cloned()
            .collect();
        for row in self.rows.iter().filter(|row| touched(row)) {
            let mut row = row.clone();
            if let Some(read) = fresh.rows.iter().find(|candidate| {
                candidate.verifying_key == row.verifying_key
                    && candidate.provisional == row.provisional
                    && candidate.member_id == row.member_id
            }) {
                row.deputized_by = read.deputized_by.clone();
            }
            rows.push(row);
        }
        if add_only {
            let read = fresh.keys();
            rows.extend(
                self.rows
                    .iter()
                    .filter(|row| {
                        !touched(row)
                            && row
                                .verifying_key
                                .as_ref()
                                .is_some_and(|key| !read.contains(key))
                    })
                    .cloned(),
            );
        }
        Self {
            rows,
            unlisted: self.unlisted.clone(),
            touched: self.touched.clone(),
        }
    }

    /// `same_rows`, leaving deputy grants out of the comparison.
    pub fn same_rows_except_deputies(&self, other: &Self) -> bool {
        let strip = |snapshot: &Self| Self {
            rows: snapshot
                .rows
                .iter()
                .cloned()
                .map(|mut row| {
                    row.deputized_by.clear();
                    row
                })
                .collect(),
            ..Self::default()
        };
        strip(self).same_rows(&strip(other))
    }

    pub fn roster(&self) -> RoomRoster {
        roster_from(&self.rows)
    }

    /// Whether `other` lists the same members with the same details, in any
    /// order. Rows applied from events go to the end, where a fresh read has
    /// River's own order, so plain equality would call a reordering a change.
    /// Held-back members are left out: a fresh read never has any.
    pub fn same_rows(&self, other: &Self) -> bool {
        fn sorted(rows: &[ListedMember]) -> Vec<ListedMember> {
            let mut rows: Vec<ListedMember> = rows
                .iter()
                .cloned()
                .map(|mut row| {
                    row.deputized_by.sort();
                    row
                })
                .collect();
            rows.sort_by(|a, b| {
                (&a.verifying_key, a.provisional, &a.member_id).cmp(&(
                    &b.verifying_key,
                    b.provisional,
                    &b.member_id,
                ))
            });
            rows
        }
        sorted(&self.rows) == sorted(&other.rows)
    }

    /// Whether the snapshot holds this key, listed or held back.
    pub fn holds_key(&self, key: &str) -> bool {
        self.rows
            .iter()
            .chain(&self.unlisted)
            .any(|row| row.verifying_key.as_deref() == Some(key))
    }

    /// Apply one room event, as `member list` would show it after the change.
    ///
    /// Rows are matched by full key, never by the 40-bit label. What an event
    /// does not carry is kept from the existing row. No stream event reports
    /// deputy grants, so `deputized_by` changes in one direction only: a
    /// member who leaves is struck from every row's `deputized_by`, as River
    /// does (grants live in the granter's `member_info` record, which goes
    /// when they leave). A grant MADE is seen only at the next full read. Ban
    /// and configuration events change no row: a ban that removes someone
    /// also produces `member_removed`.
    pub fn apply(&mut self, change: &crate::river_stream::RoomChange) -> RosterApplied {
        use crate::river_stream::{JoinMethod, RoomChange};
        let before = self.rows.clone();
        let mut listed = false;
        let mut unknown_member = false;
        match change {
            RoomChange::MemberAdded {
                member,
                member_verifying_key,
                nickname,
                how,
                provisional,
                invited_by,
                invited_by_verifying_key,
                ..
            } => {
                let key = member_verifying_key.as_str();
                self.touched.insert(key.to_owned());
                // A sponsored member was provisional and is now a full member:
                // every row of the key goes. Any other join replaces the row of
                // the same key and class (a replay after a reconnect).
                let sponsored = *how == JoinMethod::Sponsored;
                let provisional = *provisional && !sponsored;
                let existing = self
                    .rows
                    .iter()
                    .find(|row| row.verifying_key.as_deref() == Some(key))
                    .cloned();
                self.rows.retain(|row| {
                    row.verifying_key.as_deref() != Some(key)
                        || (!sponsored && row.provisional != provisional)
                });
                self.unlisted
                    .retain(|row| row.verifying_key.as_deref() != Some(key));
                let kept_nickname = existing.as_ref().map(|row| row.nickname.clone());
                let kept_deputies = existing
                    .as_ref()
                    .filter(|row| row.provisional == provisional)
                    .map(|row| row.deputized_by.clone())
                    .unwrap_or_default();
                let row = ListedMember {
                    member_id: member.clone(),
                    nickname: nickname
                        .clone()
                        .or(kept_nickname.clone())
                        .unwrap_or_default(),
                    deputized_by: kept_deputies,
                    provisional,
                    verifying_key: Some(member_verifying_key.clone()),
                    invited_by: (!provisional).then(|| invited_by.clone()).flatten(),
                    invited_by_verifying_key: (!provisional)
                        .then(|| invited_by_verifying_key.clone())
                        .flatten(),
                };
                // An invited member with no nickname record is not in
                // `member list` yet. A provisional member is listed either
                // way, and a sponsored one already had a record as a
                // provisional member.
                if *how == JoinMethod::Invited && nickname.is_none() && kept_nickname.is_none() {
                    self.unlisted.push(row);
                } else {
                    self.rows.push(row);
                }
            }
            RoomChange::MemberRemoved {
                member,
                member_verifying_key,
                provisional,
                ..
            } => {
                let key = member_verifying_key.as_str();
                self.touched.insert(key.to_owned());
                self.rows.retain(|row| {
                    row.verifying_key.as_deref() != Some(key) || row.provisional != *provisional
                });
                self.unlisted
                    .retain(|row| row.verifying_key.as_deref() != Some(key));
                // Grants are recorded by label. Another full member listed
                // under the same label (a 40-bit collision) could be the
                // granter: leave them for the next full read.
                let label_still_listed = self
                    .rows
                    .iter()
                    .any(|row| row.member_id == *member && !row.provisional);
                if !*provisional && !label_still_listed {
                    for row in &mut self.rows {
                        row.deputized_by.retain(|deputizer| deputizer != member);
                    }
                }
            }
            RoomChange::NicknameChanged {
                member_verifying_key: Some(key),
                nickname,
                ..
            } => {
                let mut held = false;
                for row in &mut self.rows {
                    if row.verifying_key.as_deref() == Some(key.as_str()) {
                        row.nickname = nickname.clone();
                        held = true;
                    }
                }
                // The nickname record arrived: the member is now listed.
                if let Some(index) = self
                    .unlisted
                    .iter()
                    .position(|row| row.verifying_key.as_deref() == Some(key.as_str()))
                {
                    let mut row = self.unlisted.remove(index);
                    row.nickname = nickname.clone();
                    self.rows.push(row);
                    listed = true;
                    held = true;
                } else if !held {
                    unknown_member = true;
                }
                if held {
                    self.touched.insert(key.clone());
                }
            }
            // No key: the label alone could name another member. Left to the
            // next full read.
            RoomChange::NicknameChanged {
                member_verifying_key: None,
                ..
            }
            | RoomChange::BanAdded(_)
            | RoomChange::BanRemoved(_)
            | RoomChange::ConfigChanged { .. } => {}
        }
        RosterApplied {
            changed: self.rows != before,
            listed,
            unknown_member,
        }
    }
}

/// `fetch_roster`, keeping the rows so room events can be applied to them.
/// Refreshes the short-lived roster cache like `fetch_roster`.
pub async fn fetch_roster_snapshot(
    config: &RiverConfig,
    room_owner: &str,
) -> Result<RosterSnapshot> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = base_command(config);
    // `base_command` already sets `--format json`, and riverctl refuses the
    // flag twice: "the argument '--format <FORMAT>' cannot be used multiple
    // times". The startup fetch propagates with `?`, so this stopped the
    // daemon booting at all.
    command
        .arg("member")
        .arg("list")
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River member list timed out")??;
    validate_list_output(&output, "River member list")?;
    let snapshot = RosterSnapshot::from_member_list(&output.stdout)?;
    store_roster(roster_key(config, room_owner), &snapshot.roster());
    Ok(snapshot)
}

/// Members the room records as banned, read from `riverctl debug bans`.
///
/// Positive evidence of removal, which is what retracting the moderator's
/// replies needs: absence from one member listing is not, because a stale or
/// partial read omits members who are still present, and the nickname
/// registry already treats a single absence as unreliable for that reason. A
/// partial ban list only means fewer retractions this round.
pub async fn fetch_banned_ids(
    config: &RiverConfig,
    room_owner: &str,
) -> Result<std::collections::HashSet<String>> {
    banned_ids_from(&read_ban_list(config, room_owner).await?, true)
}

/// As `fetch_banned_ids`, without the provisional bans: those keep a key out
/// only as a provisional member, and say nothing about a full one.
pub async fn fetch_full_member_banned_ids(
    config: &RiverConfig,
    room_owner: &str,
) -> Result<std::collections::HashSet<String>> {
    banned_ids_from(&read_ban_list(config, room_owner).await?, false)
}

async fn read_ban_list(config: &RiverConfig, room_owner: &str) -> Result<Vec<u8>> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = base_command(config);
    command
        .arg("debug")
        .arg("bans")
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River ban list timed out")??;
    validate_list_output(&output, "River ban list")?;
    Ok(output.stdout)
}

#[derive(Debug, Deserialize)]
struct ListedBan {
    banned_user_id: String,
    /// riverctl's judgement of whether the ban is excluding anyone now:
    /// `enforcing`, `undetermined` (the usual state once the target is gone),
    /// or `inert`. An inert ban keeps no one out (its banner was pruned, say,
    /// and the target may be back in the room), so it is not evidence of
    /// removal, and neither is an absent or unrecognised value.
    #[serde(default)]
    enforcement: String,
    /// On the room's separate list of bans of provisional members. Absent for an
    /// ordinary ban.
    #[serde(default)]
    provisional: bool,
}

fn banned_ids_from(
    stdout: &[u8],
    with_provisional: bool,
) -> Result<std::collections::HashSet<String>> {
    let listed: Vec<ListedBan> =
        serde_json::from_slice(stdout).context("invalid River ban list response")?;
    // If no row carries a value this code recognises (the field is missing, or
    // a riverctl release renamed it), nothing counts, which turns retraction
    // for bans made outside this service off; say so rather than doing nothing
    // silently. A room whose every ban is genuinely inert also lands here,
    // which is rare and harmless to report.
    if !listed.is_empty()
        && !listed.iter().any(|ban| {
            matches!(
                ban.enforcement.as_str(),
                "enforcing" | "undetermined" | "inert"
            )
        })
    {
        tracing::warn!(
            bans = listed.len(),
            "riverctl reported no recognised ban enforcement state; replies to banned members not retracted"
        );
    }
    Ok(listed
        .into_iter()
        // Only the two values that mean the ban is (or may be) keeping the
        // member out. An inert ban does not, and a missing or unrecognised
        // value (an older or newer riverctl) is not evidence either way.
        // `undetermined` is what a removed target normally shows; the caller
        // also requires the member to be absent from the member list, and
        // River prunes a member only together with their messages, so the
        // replies being retracted already answer nothing.
        .filter(|ban| matches!(ban.enforcement.as_str(), "enforcing" | "undetermined"))
        .filter(|ban| with_provisional || !ban.provisional)
        .map(|ban| ban.banned_user_id)
        .collect())
}

fn ambiguous_labels_of(listed: &[ListedMember]) -> std::collections::HashSet<String> {
    let mut keys: std::collections::HashMap<&str, std::collections::HashSet<&str>> =
        Default::default();
    for member in listed {
        if let Some(key) = member.verifying_key.as_deref().filter(|k| !k.is_empty()) {
            keys.entry(member.member_id.as_str())
                .or_default()
                .insert(key);
        }
    }
    keys.into_iter()
        .filter(|(_, set)| set.len() > 1)
        .map(|(label, _)| label.to_string())
        .collect()
}

fn roster_from(listed: &[ListedMember]) -> RoomRoster {
    RoomRoster {
        ambiguous_labels: ambiguous_labels_of(listed),
        deputy_keys: listed
            .iter()
            .filter(|m| !m.deputized_by.is_empty())
            .filter_map(|m| m.verifying_key.clone().filter(|k| !k.is_empty()))
            .collect(),
        nickname_of_key: listed
            .iter()
            .filter_map(|m| {
                Some((
                    m.verifying_key.clone().filter(|k| !k.is_empty())?,
                    m.nickname.clone(),
                ))
            })
            .collect(),
        provisional_keys: listed
            .iter()
            .filter(|m| m.provisional)
            .filter_map(|m| m.verifying_key.clone().filter(|k| !k.is_empty()))
            .collect(),
        deputies: deputy_ids(listed),
        nicknames: listed
            .iter()
            .map(|member| (member.member_id.clone(), member.nickname.clone()))
            .collect(),
        provisional_ids: provisional_only_ids(listed),
        verifying_keys: verifying_keys_of(listed),
        invited_by: listed
            .iter()
            .filter(|m| !m.provisional)
            .filter_map(|m| Some((m.member_id.clone(), m.invited_by.clone()?)))
            .collect(),
        invited_by_key: listed
            .iter()
            .filter(|m| !m.provisional)
            .filter_map(|m| {
                let key = m.verifying_key.clone().filter(|k| !k.is_empty())?;
                let inviter = m
                    .invited_by_verifying_key
                    .clone()
                    .filter(|k| !k.is_empty())?;
                Some((key, inviter))
            })
            .collect(),
        label_of_key: listed
            .iter()
            .filter(|m| !m.provisional)
            .filter_map(|m| {
                Some((
                    m.verifying_key.clone().filter(|k| !k.is_empty())?,
                    m.member_id.clone(),
                ))
            })
            .collect(),
    }
}

fn verifying_keys_of(listed: &[ListedMember]) -> std::collections::HashMap<String, String> {
    let mut keys = std::collections::HashMap::new();
    // Provisional rows first so that a full member's row, inserted after,
    // replaces a provisional row with the same short id.
    for member in listed
        .iter()
        .filter(|m| m.provisional)
        .chain(listed.iter().filter(|m| !m.provisional))
    {
        if let Some(key) = member.verifying_key.as_deref().filter(|k| !k.is_empty()) {
            keys.insert(member.member_id.clone(), key.to_string());
        }
    }
    keys
}

/// Ids listed ONLY as provisional. A short id is 40 bits, so an outsider can
/// grind a proof-of-work key whose id equals an invited member's; riverctl then
/// resolves a ban of that id to the present (invited) member. An id that also
/// has a non-provisional row is therefore treated as a full member, which keeps
/// the stricter full-member budget on the one target a ban would really hit.
fn provisional_only_ids(listed: &[ListedMember]) -> std::collections::HashSet<String> {
    let full: std::collections::HashSet<&str> = listed
        .iter()
        .filter(|member| !member.provisional)
        .map(|member| member.member_id.as_str())
        .collect();
    listed
        .iter()
        .filter(|member| member.provisional && !full.contains(member.member_id.as_str()))
        .map(|member| member.member_id.clone())
        .collect()
}

/// A roster read within this long ago is reused instead of running another
/// `member list`. During a burst each ban would otherwise add a full list
/// (up to 1 MiB, 30 s timeout) in front of the ban.
const ROSTER_REUSE: Duration = Duration::from_secs(5);

/// If a fresh read fails, the last good roster is used when it is no older than
/// this. Classification only picks a rate-limit budget, and a member's class
/// changes rarely, so a recent roster beats falling back to the strict limits.
const ROSTER_STALE_OK: Duration = Duration::from_secs(120);

type RosterCache = std::collections::HashMap<String, (std::time::Instant, RoomRoster)>;

static ROSTER_CACHE: std::sync::LazyLock<std::sync::Mutex<RosterCache>> =
    std::sync::LazyLock::new(Default::default);

/// Serialises roster reads made for classification, so a burst of bans shares
/// one `member list` instead of starting one each.
static ROSTER_READ: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(Default::default);

/// Per-room override of `ROSTER_REUSE`, set only by tests (see
/// `hold_cached_roster_for_tests`). Keyed like the cache, so one test's
/// override never reaches another test's room.
static ROSTER_REUSE_OVERRIDE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Duration>>,
> = std::sync::LazyLock::new(Default::default);

/// How old a cached roster may be for `key` and still be reused.
fn roster_reuse(key: &str) -> Duration {
    ROSTER_REUSE_OVERRIDE
        .lock()
        .ok()
        .and_then(|overrides| overrides.get(key).copied())
        .unwrap_or(ROSTER_REUSE)
}

/// Make this room's cached roster reusable for a day, so a test that runs a
/// burst of bans does not depend on how long the burst takes on a loaded
/// machine. Used by tests; no cfg attribute, for the reason given on
/// `forget_cached_roster`. Production never calls it.
#[doc(hidden)]
pub fn hold_cached_roster_for_tests(config: &RiverConfig, room_owner: &str) {
    if let Ok(mut overrides) = ROSTER_REUSE_OVERRIDE.lock() {
        overrides.insert(
            roster_key(config, room_owner),
            Duration::from_secs(24 * 3600),
        );
    }
}

fn roster_key(config: &RiverConfig, room_owner: &str) -> String {
    format!(
        "{}|{}|{}|{room_owner}",
        config.riverctl_path.display(),
        config.config_dir.display(),
        config.node_url
    )
}

/// Drop this room's cached roster so the next read is fresh. The roster task
/// calls it when a room event changes the roster, since the cache then
/// predates the change.
#[doc(hidden)]
pub fn forget_cached_roster(config: &RiverConfig, room_owner: &str) {
    if let Ok(mut cache) = ROSTER_CACHE.lock() {
        cache.remove(&roster_key(config, room_owner));
    }
}

fn store_roster(key: String, roster: &RoomRoster) {
    if let Ok(mut cache) = ROSTER_CACHE.lock() {
        cache.insert(key, (std::time::Instant::now(), roster.clone()));
    }
}

fn cached_roster(key: &str, max_age: Duration) -> Option<RoomRoster> {
    let cache = ROSTER_CACHE.lock().ok()?;
    let (at, roster) = cache.get(key)?;
    (at.elapsed() <= max_age).then(|| roster.clone())
}

/// What the room says a ban target is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanTargetClass {
    /// Listed only as a proof-of-work admitted member.
    Provisional,
    /// Anything else the roster could be read for.
    Full,
    /// No usable roster. The caller applies the strict full-member limits, and
    /// may retry, because the answer is likely to improve.
    Unknown,
}

/// Is `member_id` a provisional (open-admission) member right now?
///
/// The answer picks the rate-limit budget for a ban. Reads a roster at most
/// `ROSTER_REUSE` old, or fetches one. If the fetch fails it uses the last good
/// roster (at most `ROSTER_STALE_OK` old) and otherwise answers `Unknown`.
pub async fn classify_ban_target(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
) -> BanTargetClass {
    resolve_ban_target(config, room_owner, member_id)
        .await
        .class
}

/// A ban target as the roster describes it: which budget applies, and its full
/// key when the roster supplied one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanTarget {
    pub class: BanTargetClass,
    pub verifying_key: Option<String>,
    /// The inviter's short id when the roster reports one.
    pub invited_by: Option<String>,
    /// The inviter's full key when the roster reports one.
    pub invited_by_key: Option<String>,
    /// No key was given and the label is listed under two keys, so the roster
    /// cannot say who the label means.
    pub ambiguous: bool,
}

/// `classify_ban_target`, also returning the target's full verifying key.
pub async fn resolve_ban_target(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
) -> BanTarget {
    resolve_ban_target_by(config, room_owner, member_id, None).await
}

/// As `resolve_ban_target`, classifying and attributing by the target's full
/// KEY when it is known and listed (class from the key's own row, inviter from
/// `invited_by_verifying_key`), and by the label only when it is not. A label
/// listed under two keys, with no key given, is reported `ambiguous` and gives
/// no key.
pub async fn resolve_ban_target_by(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
    target_key: Option<&str>,
) -> BanTarget {
    let key = roster_key(config, room_owner);
    let class_of = |roster: &RoomRoster| {
        if let Some(k) = target_key.filter(|k| !k.is_empty()) {
            let class = if roster.label_of_key.contains_key(k) {
                Some(BanTargetClass::Full)
            } else if roster.provisional_keys.contains(k) {
                Some(BanTargetClass::Provisional)
            } else {
                None
            };
            if let Some(class) = class {
                let inviter_key = roster.invited_by_key.get(k).cloned();
                return BanTarget {
                    class,
                    verifying_key: Some(k.to_string()),
                    invited_by: inviter_key
                        .as_ref()
                        .and_then(|ik| roster.label_of_key.get(ik))
                        .cloned(),
                    invited_by_key: inviter_key,
                    ambiguous: false,
                };
            }
        }
        // A key that was GIVEN but is not listed takes neither class nor inviter
        // from the label (which may now belong to someone else): the strict
        // full-member class, no inviter.
        if let Some(k) = target_key.filter(|k| !k.is_empty()) {
            return BanTarget {
                class: BanTargetClass::Full,
                verifying_key: Some(k.to_string()),
                invited_by: None,
                invited_by_key: None,
                ambiguous: false,
            };
        }
        let ambiguous = roster.ambiguous_labels.contains(member_id);
        BanTarget {
            class: if roster.provisional_ids.contains(member_id) {
                BanTargetClass::Provisional
            } else {
                BanTargetClass::Full
            },
            // A label listed under two keys names no one: no key, so the ban
            // falls back to the label as it always did and never cascades.
            verifying_key: match target_key {
                Some(k) if !k.is_empty() => Some(k.to_string()),
                _ if roster.ambiguous_labels.contains(member_id) => None,
                _ => roster.verifying_keys.get(member_id).cloned(),
            },
            // A label that names two keys has no inviter to attribute.
            invited_by: if roster.ambiguous_labels.contains(member_id) {
                None
            } else {
                roster.invited_by.get(member_id).cloned()
            },
            invited_by_key: if roster.ambiguous_labels.contains(member_id) {
                None
            } else {
                roster
                    .verifying_keys
                    .get(member_id)
                    .and_then(|k| roster.invited_by_key.get(k))
                    .cloned()
            },
            ambiguous,
        }
    };
    if let Some(roster) = cached_roster(&key, roster_reuse(&key)) {
        return class_of(&roster);
    }
    let _read = ROSTER_READ.lock().await;
    // Another ban in the burst may have read it while this one waited.
    if let Some(roster) = cached_roster(&key, roster_reuse(&key)) {
        return class_of(&roster);
    }
    match fetch_roster(config, room_owner).await {
        Ok(roster) => class_of(&roster),
        Err(error) => match cached_roster(&key, ROSTER_STALE_OK) {
            Some(roster) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    member_id,
                    "could not read the roster to classify the ban target; using the last good one"
                );
                class_of(&roster)
            }
            None => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    member_id,
                    "could not read the roster to classify the ban target; using full-member limits"
                );
                BanTarget {
                    class: BanTargetClass::Unknown,
                    verifying_key: target_key.map(str::to_string),
                    invited_by: None,
                    invited_by_key: None,
                    ambiguous: false,
                }
            }
        },
    }
}

/// The room roster, from the same short-lived cache `resolve_ban_target` uses
/// (at most `ROSTER_REUSE` old, else a fresh read, else the last good one if
/// no older than `ROSTER_STALE_OK`). `None` when none can be had: the caller
/// then knows nothing about the room's invite tree and must not act on it.
pub async fn current_roster(config: &RiverConfig, room_owner: &str) -> Option<RoomRoster> {
    let key = roster_key(config, room_owner);
    if let Some(roster) = cached_roster(&key, roster_reuse(&key)) {
        return Some(roster);
    }
    let _read = ROSTER_READ.lock().await;
    if let Some(roster) = cached_roster(&key, roster_reuse(&key)) {
        return Some(roster);
    }
    match fetch_roster(config, room_owner).await {
        Ok(roster) => Some(roster),
        Err(_) => cached_roster(&key, ROSTER_STALE_OK),
    }
}

/// A roster read RIGHT NOW (never the cache), which also refreshes the cache.
/// What a cascade ban is decided on.
pub async fn fresh_roster(config: &RiverConfig, room_owner: &str) -> Option<RoomRoster> {
    fetch_roster(config, room_owner).await.ok()
}

/// Is `target` listed in the room RIGHT NOW? Always reads a fresh roster (never
/// the cache), because it decides whether a recorded ban held. Matches by full
/// key when the target has one, else by short id. `Err` when the roster cannot
/// be read, which the caller must treat as "unknown", never as "gone".
pub async fn target_is_present(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
    verifying_key: Option<&str>,
) -> Result<bool> {
    let roster = fetch_roster(config, room_owner).await?;
    Ok(match verifying_key {
        Some(key) => roster.verifying_keys.values().any(|k| k == key),
        None => roster.nicknames.iter().any(|(id, _)| id == member_id),
    })
}

/// Whether the room is known to hold provisional members, from the last roster
/// read. Combined with the `room.public_admission` flag so that a forgotten
/// flag does not disable the capability gate once such members have been seen.
pub fn roster_shows_provisional_members(config: &RiverConfig, room_owner: &str) -> bool {
    let key = roster_key(config, room_owner);
    ROSTER_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&key).map(|(_, r)| !r.provisional_ids.is_empty()))
        .unwrap_or(false)
}

/// The oldest riverctl version that bans provisional members correctly. The
/// primary signal: the auto-update installs only released versions. 0.2.29
/// listed and banned them, but with a user ban that spends the capped
/// member-ban list; 0.2.30 signs a provisional-list ban, reports
/// `ban_kind` and `ban_held`, and fails when the room did not keep the ban. A
/// build from main can have the support under an older number, which is why the
/// binary scan below is the fallback.
pub const MIN_PROVISIONAL_RIVERCTL: (u64, u64, u64) = (0, 2, 30);

/// Text riverctl's `member ban` is built with only from river #1026, the
/// post-ban check that the room kept the ban.
const PROVISIONAL_BAN_MARKER: &[u8] = b"ban was not retained by the room";

/// What riverctl prints (and exits non-zero with) when it sent a ban and read
/// the room back and the ban was not there.
const BAN_NOT_RETAINED_TEXT: &str = "ban was not retained by the room";

/// Parse the version out of `riverctl --version` output such as `river 0.2.29`.
fn parse_riverctl_version(output: &str) -> Option<(u64, u64, u64)> {
    let token = output
        .split_whitespace()
        .find(|token| token.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = token
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse::<u64>());
    Some((
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    ))
}

/// What the capability check found for one riverctl binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    /// Provisional support is present: a new enough version, or failing that
    /// the marker text in the binary.
    pub capable: bool,
    /// `riverctl --version` could not be run or read.
    pub version_problem: Option<String>,
}

struct CapabilityEntry {
    stamp: (std::time::SystemTime, u64),
    capability: Capability,
    /// Already logged for this binary, so the per-ban check logs once per change.
    warned: bool,
}

static CAPABILITY_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, CapabilityEntry>>,
> = std::sync::LazyLock::new(Default::default);

/// The version `riverctl --version` reports.
pub async fn riverctl_version(config: &RiverConfig) -> Result<(u64, u64, u64)> {
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("riverctl --version timed out")??;
    validate_output(&output, "riverctl --version")?;
    let text = String::from_utf8_lossy(&output.stdout);
    parse_riverctl_version(&text)
        .with_context(|| format!("cannot read a version from riverctl --version: {text:?}"))
}

/// Does this riverctl list and ban provisional members? Never fails: anything
/// that cannot be determined reads as "not capable", with the reason noted.
/// Cached per (path, mtime, size), so it costs nothing until the binary changes.
pub async fn riverctl_capability(config: &RiverConfig) -> Capability {
    capability_entry(config, false).await.0
}

/// The capability, and whether this call is the first to see this binary's
/// result unwarned (when `mark_warned`, the entry is marked as warned).
async fn capability_entry(config: &RiverConfig, mark_warned: bool) -> (Capability, bool) {
    let path = config.riverctl_path.clone();
    let stamp = std::fs::metadata(&path)
        .and_then(|m| Ok((m.modified()?, m.len())))
        .ok();
    if let Some(stamp) = stamp {
        if let Ok(mut cache) = CAPABILITY_CACHE.lock() {
            if let Some(entry) = cache.get_mut(&path) {
                if entry.stamp == stamp {
                    let first = !entry.warned;
                    if mark_warned {
                        entry.warned = true;
                    }
                    return (entry.capability.clone(), first);
                }
            }
        }
    }
    let mut version_problem = None;
    let by_version = match riverctl_version(config).await {
        Ok(version) => version >= MIN_PROVISIONAL_RIVERCTL,
        Err(error) => {
            version_problem = Some(format!("{error:#}"));
            false
        }
    };
    let capable = by_version || {
        let scan_path = path.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::read(&scan_path)
                .map(|bytes| contains_bytes(&bytes, PROVISIONAL_BAN_MARKER))
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    };
    let capability = Capability {
        capable,
        version_problem,
    };
    if let (Some(stamp), Ok(mut cache)) = (stamp, CAPABILITY_CACHE.lock()) {
        cache.insert(
            path,
            CapabilityEntry {
                stamp,
                capability: capability.clone(),
                warned: mark_warned,
            },
        );
    }
    (capability, true)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    let mut from = 0;
    while let Some(offset) = haystack[from..].iter().position(|&b| b == first) {
        let start = from + offset + 1;
        if haystack[start..].starts_with(rest) {
            return true;
        }
        from = start;
    }
    false
}

/// The warning for a public-admission room whose riverctl may not list or ban
/// provisional members, or `None` when there is nothing to warn about. The room
/// counts as public-admission when `declared` (`room.public_admission`) or once
/// a roster has listed a provisional member. Never an error and never a reason
/// to stop moderating: bans of invited members work with any riverctl.
pub async fn provisional_capability_warning(
    config: &RiverConfig,
    room_owner: &str,
    declared: bool,
) -> Option<String> {
    if !(declared || roster_shows_provisional_members(config, room_owner)) {
        return None;
    }
    let capability = riverctl_capability(config).await;
    capability_message(config, &capability)
}

fn capability_message(config: &RiverConfig, capability: &Capability) -> Option<String> {
    let mut problems = Vec::new();
    if !capability.capable {
        problems.push(format!(
            "{} is older than riverctl 0.2.30 (river #1026): bans of provisional members may \
             spend the member-ban list or be dropped unnoticed; upgrade riverctl",
            config.riverctl_path.display()
        ));
    }
    if let Some(problem) = &capability.version_problem {
        problems.push(format!("could not read the riverctl version: {problem}"));
    }
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// Log the capability warning at error level. With `once_per_binary` it logs
/// only the first time for a given riverctl binary (for the per-ban path);
/// otherwise every call logs (startup and each roster resync). Returns the
/// warning text. Never fails.
pub async fn warn_if_provisional_unsupported(
    config: &RiverConfig,
    room_owner: &str,
    declared: bool,
    once_per_binary: bool,
) -> Option<String> {
    if !(declared || roster_shows_provisional_members(config, room_owner)) {
        return None;
    }
    let (capability, first) = capability_entry(config, once_per_binary).await;
    let message = capability_message(config, &capability)?;
    if first || !once_per_binary {
        tracing::error!(
            warning = %message,
            "public-admission room: provisional members may not be moderated"
        );
    }
    Some(message)
}

/// A ban that provably changed nothing in the room: riverctl refused before
/// signing (target not in its member lookup) or a pre-ban check failed. The
/// caller may release the one-shot ban claim so the member stays bannable.
/// A timeout or any other failure is NOT this: it may have reached the room.
#[derive(Debug)]
pub struct BanNotApplied(pub String);

impl std::fmt::Display for BanNotApplied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ban not applied: {}", self.0)
    }
}

impl std::error::Error for BanNotApplied {}

/// Context attached to a `BanNotApplied` that is a refusal on a safety
/// precondition (the target has invitees, is a deputy, or is not the exact
/// current member), as opposed to a transient failure. Nothing changed in the
/// room and retrying at once would be refused the same way, so the caller puts
/// the member on a ban cooldown and raises one alarm for a human.
#[derive(Debug)]
pub struct BanPreconditionRefused;

impl std::fmt::Display for BanPreconditionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ban refused on a safety precondition")
    }
}

impl std::error::Error for BanPreconditionRefused {}

/// riverctl sent the ban, read the room back, and the ban was not there (the
/// capped provisional list dropped it, or the member is still present). Unlike
/// a timeout this is definitely NOT applied, so the claim may be released and
/// the ban tried again.
#[derive(Debug)]
pub struct BanNotRetained(pub String);

impl std::fmt::Display for BanNotRetained {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{BAN_NOT_RETAINED_TEXT}: {}", self.0)
    }
}

impl std::error::Error for BanNotRetained {}

/// Pulled out so the membership rule is testable against real
/// `riverctl member list` JSON rather than only through a test that re-derives
/// the same filter expression.
fn deputy_ids(listed: &[ListedMember]) -> std::collections::HashSet<String> {
    listed
        .iter()
        .filter(|member| !member.deputized_by.is_empty())
        .map(|member| member.member_id.clone())
        .collect()
}

/// Is `member` still reacting to `message_id` with `emoji`?
///
/// Read fresh from the room rather than from local state: the whole point of
/// the deadline is to see whether they complied, and only the room can answer
/// that. A message that has aged out of the retained window counts as NOT
/// present -- the reaction is gone from everyone's view either way, so there is
/// nothing left to enforce.
pub async fn reaction_is_present(
    config: &RiverConfig,
    room_owner: &str,
    message_id: &str,
    emoji: &str,
    member_id: &str,
) -> Result<bool> {
    let listed = list_presence(config, room_owner).await?;
    Ok(listed
        .iter()
        .find(|m| m.message_id == message_id)
        .and_then(|m| m.reactors.get(emoji))
        .is_some_and(|ids| ids.iter().any(|id| id == member_id)))
}

/// Is `message_id` still present in the room, read fresh rather than from
/// local state?
///
/// The self-delete enforcement loop (`timestamp_enforcement_loop`) used to
/// answer this from `ModerationState::message_is_current`, which reads a
/// `deleted_at` flag set only when a `RoomEvent::Delete` reaches the reader.
/// The reader stalls and force-reconnects routinely (`READER_IDLE_TIMEOUT`),
/// and a reconnect does not replay anything posted or deleted during
/// the gap -- so a member who deleted their flagged message during a stall
/// left local state permanently showing it as present, and the deadline
/// sweep escalated and ultimately banned them for non-compliance that had, in
/// fact, happened: a member could delete their future-dated message while
/// consecutive "reader stall detected" gaps bracketed the warn/stern-warn/ban
/// steps, and they were banned anyway.
///
/// This mirrors `reaction_is_present`'s reasoning exactly: only the room can
/// answer whether an offence was cured, so read it fresh at the moment that
/// answer is acted on. A message that has aged out of the retained window
/// counts as NOT present, same as `reaction_is_present` -- it is gone from
/// everyone's view either way.
///
/// This also drops the author/content-hash comparison
/// `ModerationState::message_is_current` used to make, so it narrows
/// compliance to "deleted" only, not "deleted or edited away" -- correct for
/// `FutureTimestamp` specifically, since an edit that leaves the claimed
/// timestamp untouched does not cure a clock-skew offence, so treating an
/// edit as compliance (as the old check did, via a changed content hash) was
/// itself wrong for this one reason.
pub async fn message_is_present_live(
    config: &RiverConfig,
    room_owner: &str,
    message_id: &str,
) -> Result<bool> {
    let listed = list_presence(config, room_owner).await?;
    Ok(message_id_present(&listed, message_id))
}

/// A message as the room itself currently holds it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct LiveMessage {
    pub message_id: String,
    /// The author's member ID. Required, as is `content`: a missing field must
    /// be an error, not an empty string that silently reads as "complied".
    pub author: String,
    pub content: String,
    /// Mention spans of `content`; absent on a riverctl that does not report them.
    #[serde(default)]
    pub mentions: Option<Vec<crate::event::MentionSpan>>,
    /// The author's full verifying key, when River reports it.
    #[serde(default)]
    pub author_verifying_key: Option<String>,
    /// Who set each reaction on the message, by member ID.
    #[serde(default)]
    pub reactors: std::collections::BTreeMap<String, Vec<String>>,
}

impl LiveMessage {
    /// `content` as the author wrote it (see `event::author_text`).
    pub fn author_text(&self) -> String {
        crate::event::author_text(
            &self.content,
            self.mentions.as_deref(),
            &self.author,
            self.author_verifying_key.as_deref(),
        )
    }
}

/// Far more than any room retains (River keeps `max_recent_messages`, 200 in
/// a large public room), so a message missing from the list is gone from
/// everyone's view, not merely scrolled past a shorter limit.
const FULL_ROOM_LIST_LIMIT: &str = "1000000";

/// A full room at River's message-size cap is well under this; a room set to
/// keep thousands of messages may not be, and is then refused rather than read
/// without bound.
const MAX_ROOM_LIST_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Parse `riverctl message list --format json` output.
pub(crate) fn parse_live_messages(stdout: &[u8]) -> Result<Vec<LiveMessage>> {
    let listed: Vec<LiveMessage> =
        serde_json::from_slice(stdout).context("invalid River list response")?;
    anyhow::ensure!(
        listed
            .iter()
            .all(|message| !message.message_id.is_empty() && !message.author.is_empty()),
        "River list response has a message without an ID or author"
    );
    if listed.iter().any(|message| message.mentions.is_none()) {
        crate::event::note_missing_mentions_once();
    }
    Ok(listed)
}

/// Every message the room currently holds, read fresh.
///
/// For decisions that must not rest on local state, which misses deletions
/// made during a reader stall or a restart (see `message_is_present_live`).
pub async fn list_room_messages_live(
    config: &RiverConfig,
    room_owner: &str,
) -> Result<Vec<LiveMessage>> {
    parse_live_messages(&list_whole_room(config, room_owner).await?)
}

/// The whole room, as far as telling what is still there needs it.
async fn list_presence(config: &RiverConfig, room_owner: &str) -> Result<Vec<ListedMessage>> {
    serde_json::from_slice(&list_whole_room(config, room_owner).await?)
        .context("invalid River list response")
}

/// The output of `riverctl message list` for every message the room holds.
async fn list_whole_room(config: &RiverConfig, room_owner: &str) -> Result<Vec<u8>> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json")
        .arg("message")
        .arg("list")
        .arg("--limit")
        .arg(FULL_ROOM_LIST_LIMIT)
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River list timed out")??;
    validate_output_with_limit(&output, "River room list", MAX_ROOM_LIST_OUTPUT_BYTES)?;
    Ok(output.stdout)
}

/// Pulled out of `message_is_present_live` so its matching logic is directly
/// testable against real `riverctl message list` JSON shapes, rather than
/// only through a test that re-derives the same `.any(...)` expression (which
/// would pin nothing -- it would just check itself).
fn message_id_present(listed: &[ListedMessage], message_id: &str) -> bool {
    listed.iter().any(|m| m.message_id == message_id)
}

/// Delete a message the moderator itself authored.
///
/// The room contract permits deletion only by the original author
/// (`room_state/message.rs`), so this can never remove a member's message. It
/// exists to retract the moderator's own reply once the message it referred to
/// is gone, rather than leaving a public warning pointing at nothing.
pub async fn delete_own_message(
    config: &RiverConfig,
    room_owner: &str,
    message_id: &str,
) -> Result<()> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json")
        .arg("message")
        .arg("delete")
        .arg(room_owner)
        // River message IDs are signed i64 values; `--` keeps a negative ID
        // from being parsed as an option.
        .arg("--")
        .arg(message_id)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River delete timed out and was not retried")??;
    anyhow::ensure!(
        output.stdout.len() <= MAX_OUTPUT_BYTES && output.stderr.len() <= MAX_OUTPUT_BYTES,
        "River delete output is oversized"
    );
    anyhow::ensure!(
        output.status.success(),
        "River delete failed with status {}; stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let response: ActionResponse =
        serde_json::from_slice(&output.stdout).context("invalid River delete response")?;
    anyhow::ensure!(
        response.status == "success" && response.action == "delete",
        "unexpected River delete response"
    );
    Ok(())
}

/// Read-only checks that must pass before a ban is attempted.
///
/// Riverctl repeats all membership predicates on the fresh state it fetches
/// immediately before signing the ban.
///
/// Split out so the caller can run it BEFORE consuming the member's one-shot
/// ban claim. Every failure here happens with nothing yet changed on the River
/// side, so it is safe to retry -- but `claim_ban` writes a permanent marker
/// and `enforce_severe_ban` never retries, so a preflight failure occurring
/// after the claim disables automatic moderation for that member forever.
///
/// Not hypothetical: two members both burned their claim on
/// to "ban signing credential permissions are not private" and
/// neither can be auto-banned again. The stale contract-key constant this
/// function used to check would have done the same to every member it fired on,
/// had the split not already been in place when it started failing on
/// as it was, those bans failed with the claim intact.
pub async fn ban_preflight(config: &RiverConfig, room_owner: &str) -> Result<()> {
    validate_executable(config.riverctl_path.as_path())?;
    validate_secret_file(config.ban_signing_key_file.as_path())?;

    let mut key_command = base_command(config);
    key_command
        .arg("debug")
        .arg("contract-key")
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let key_output = tokio::time::timeout(ACTION_TIMEOUT, key_command.output())
        .await
        .context("River contract-key preflight timed out")??;
    validate_output(&key_output, "River contract-key preflight")?;
    let derived: ContractKeyResponse = serde_json::from_slice(&key_output.stdout)
        .context("invalid River contract-key response")?;
    // Deliberately NOT compared against a configured key. riverctl resolves the
    // live generation from River's signed pointer record and, for a write,
    // refuses outright when that record names a generation it does not bundle or
    // know as legacy (river's `RoomAnchor::authorize`, and `ban_member_with_safety`
    // resolves with `KeyIntent::Write`). That is the same "do not act on a
    // superseded contract" property this preflight used to assert, enforced
    // against the network rather than against a constant a human must remember
    // to edit on every re-key.
    //
    // What remains here is the part riverctl cannot check for us: that the answer
    // is about the room we asked about.
    //
    // Known residual, and it is broader than "a fresh install". `authorize` gates
    // on Generation only, never on AnchorSource, and Bundled and Legacy both
    // permit a write. So whenever `resolve_app_pointer` fails, riverctl falls back
    // to the last hash it resolved on this install (`ResolveReport::Failed` ->
    // `RoomAnchor::unvouched(last_known(), ..)`), and if that hash predates a
    // re-key it still classifies as Legacy and the write is allowed. The only
    // signal is an advisory on stderr.
    //
    // Two things bound it. A riverctl that CAN resolve the pointer derives the key
    // from the resolved code hash, so it returns the current key even when its own
    // bundled WASM is old, which is why the constant removed here would not have
    // caught that case either. And the floor is refreshed on every riverctl
    // invocation, so reaching a stale floor takes resolution failing continuously
    // across a re-key.
    //
    // What is left uncovered is a riverctl old enough to predate the pointer
    // mechanism entirely (0.2.10 did, so a re-key there fails silently rather
    // than loudly). Nothing in this process can see that; the continuous detector is
    // an external health probe's stale-binary check, which compares
    // this binary's derivation against a separately-maintained one.
    //
    // Closing it here needs anchor provenance in `debug contract-key --format
    // json`, which is a change in river, tracked separately.
    // riverctl puts its anchor advisory on stderr and exits 0, and
    // `validate_output` only surfaces stderr when the status is NON-zero, so this
    // was being captured and dropped. That is what made the residual above
    // invisible rather than merely accepted: the one signal that the anchor was
    // unverified never reached the journal. It cannot be a gate, because the
    // legitimate "network is on an older generation than this binary bundles"
    // case emits an advisory too and is the correct contract to write to.
    let advisory = String::from_utf8_lossy(&key_output.stderr);
    let advisory = advisory.trim();
    if !advisory.is_empty() {
        tracing::warn!(
            advisory = %advisory,
            "riverctl emitted an advisory while resolving the room contract"
        );
    }

    preflight_answer_is_for_room(&derived, room_owner)?;
    // Recorded so a later investigation has SOME generation to compare against.
    // bans have been signed against a superseded contract
    // and nothing in the journal said so; the key was known at exactly this point
    // and thrown away.
    //
    // Honest about what it is: the preflight and the ban are two separate riverctl
    // invocations that each resolve the anchor independently, so this records what
    // the PREFLIGHT resolved, which is evidence about the ban and not proof. Under
    // the pointer-flakiness window described above the two can differ.
    tracing::info!(
        contract_key = %derived.contract_key,
        "ban preflight resolved the room contract"
    );
    Ok(())
}

/// A cheap sanity check on the subprocess's own output. It is deliberately NOT
/// described as verifying the room, because it does not.
///
/// `debug contract-key` prints `room_owner_key` by echoing back the argument it
/// was handed (river's `commands/debug.rs`), not by deriving it from resolved
/// material. So this catches a garbled, truncated or interleaved response, or the
/// wrong process answering, and nothing cryptographic. It is kept because those
/// are real ways for a subprocess to lie and it costs nothing, not because it
/// carries the safety of the ban.
///
/// What actually gates the ban is riverctl's own refusal inside `member ban`; see
/// the comment in `ban_preflight`. Split out so it can be tested directly.
fn preflight_answer_is_for_room(derived: &ContractKeyResponse, room_owner: &str) -> Result<()> {
    anyhow::ensure!(
        derived.room_owner_key == room_owner,
        "River contract-key preflight answered for the wrong room owner"
    );
    Ok(())
}

pub async fn ban_member_safely(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
) -> Result<String> {
    ban_member_expecting(config, room_owner, member_id, None, false).await
}

/// `ban_member_safely`, checking the response's `ban_kind` against what the
/// roster said the target was (`Some(true)` provisional, `Some(false)` a full
/// member). A mismatch alarms but does not fail: the ban was sent and landed on
/// some list.
///
/// Raises an alarm for a riverctl failure on the ban path (a routine "member is
/// already gone" lookup miss excepted) and for a room that cannot hold
/// provisional bans. A ban the room did not keep is left to the caller.
pub async fn ban_member_expecting(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
    expect_provisional: Option<bool>,
    allow_descendants: bool,
) -> Result<String> {
    let result = ban_member_inner(
        config,
        room_owner,
        member_id,
        expect_provisional,
        allow_descendants,
    )
    .await;
    if let Err(error) = &result {
        let text = format!("{error:#}");
        // A ban the room did not keep is the caller's to retry and alarm on
        // (`runtime::send_ban`), not an immediate alarm.
        if error.downcast_ref::<BanNotRetained>().is_some()
            || error.downcast_ref::<BanPreconditionRefused>().is_some()
        {
            // A precondition refusal is alarmed once per member by the caller
            // (`runtime::send_ban`), not on every attempt.
        } else if text.contains(MAX_PROVISIONAL_BANS_ZERO) {
            crate::alarm::raise(
                crate::alarm::AlarmKind::ProvisionalBansDisabled,
                "the room's max_provisional_bans is 0; newcomers cannot be banned until the owner sets it",
            );
        } else if !text.contains("not found. Use 'member list'") {
            crate::alarm::raise(
                crate::alarm::AlarmKind::RiverctlBanFailure,
                &format!("member {member_id}: {text}"),
            );
        }
    }
    result
}

async fn ban_member_inner(
    config: &RiverConfig,
    room_owner: &str,
    member_id: &str,
    expect_provisional: Option<bool>,
    allow_descendants: bool,
) -> Result<String> {
    // Re-run rather than trust the caller: this must stay safe to call
    // directly, and the checks are cheap next to a permanent ban.
    ban_preflight(config, room_owner)
        .await
        .map_err(|error| anyhow::Error::new(BanNotApplied(format!("{error:#}"))))?;

    let mut command = base_command(config);
    command
        .arg("--signing-key-file")
        .arg(&config.ban_signing_key_file)
        .arg("member")
        .arg("ban")
        .arg(room_owner)
        .arg(member_id)
        .arg("--require-exact-member-id");
    // Only a member the bot itself sponsored may be removed together with the
    // members they invited: `runtime::send_ban` passes `allow_descendants` for a
    // target in the bot's sponsorship record.
    if !allow_descendants {
        command.arg("--require-no-descendants");
    }
    command
        .arg("--require-not-deputy")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(BAN_TIMEOUT, command.output())
        .await
        .context("River ban timed out and was not retried")??;
    if let Some(reason) = ban_refused_before_sending(&output, member_id) {
        let error = anyhow::Error::new(BanNotApplied(reason));
        return Err(if is_safety_refusal(&output) {
            error.context(BanPreconditionRefused)
        } else {
            error
        });
    }
    // The ban was SENT and riverctl read the room back and did not find it.
    // Definitely not applied, unlike a timeout: the caller may release the
    // claim and ban again.
    if !output.status.success()
        && output.stderr.len() <= MAX_OUTPUT_BYTES
        && String::from_utf8_lossy(&output.stderr).contains(BAN_NOT_RETAINED_TEXT)
    {
        return Err(anyhow::Error::new(BanNotRetained(format!(
            "stderr={:?}",
            String::from_utf8_lossy(&output.stderr)
        ))));
    }
    validate_output(&output, "River ban")?;
    let response: BanResponse =
        serde_json::from_slice(&output.stdout).context("invalid River ban response")?;
    anyhow::ensure!(
        response.success && response.banned_member_id == member_id,
        "unexpected River ban response"
    );
    if response.ban_held == Some(false) {
        return Err(anyhow::Error::new(BanNotRetained(
            "riverctl reported ban_held false".into(),
        )));
    }
    if let (Some(expect), Some(kind)) = (expect_provisional, response.ban_kind.as_deref()) {
        if expect != (kind == "provisional") {
            crate::alarm::raise(
                crate::alarm::AlarmKind::BanKindMismatch,
                &format!(
                    "member {member_id} was expected on the {} list but riverctl banned it as {kind:?}",
                    if expect { "provisional" } else { "user" }
                ),
            );
        }
    } else if expect_provisional == Some(true) && response.ban_kind.is_none() {
        // A riverctl before 0.2.30 does not say. For a provisional target that
        // means the ban may have spent the member-ban list.
        crate::alarm::raise(
            crate::alarm::AlarmKind::BanKindMismatch,
            &format!("riverctl did not report ban_kind for provisional target {member_id}; it is older than 0.2.30"),
        );
    }
    String::from_utf8(output.stdout).context("River ban response is not UTF-8")
}

/// Sponsor a provisional member with the sponsor identity's key (never the
/// owner key), naming them by FULL verifying key. Returns riverctl's JSON.
pub async fn sponsor_member(
    config: &RiverConfig,
    room_owner: &str,
    sponsor_key_file: &std::path::Path,
    member_verifying_key: &str,
) -> Result<String> {
    validate_executable(config.riverctl_path.as_path())?;
    validate_secret_file(sponsor_key_file)?;
    let mut command = base_command(config);
    command
        .arg("--signing-key-file")
        .arg(sponsor_key_file)
        .arg("member")
        .arg("sponsor")
        .arg(room_owner)
        .arg(member_verifying_key)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(BAN_TIMEOUT, command.output())
        .await
        .context("River sponsor timed out and was not retried")??;
    if !output.status.success() && output.stderr.len() <= MAX_OUTPUT_BYTES {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if SPONSOR_REFUSALS.iter().any(|phrase| {
            stderr
                .lines()
                .any(|l| l.starts_with("Error:") && l.contains(phrase))
        }) {
            return Err(anyhow::Error::new(SponsorRefused(
                stderr.trim().to_string(),
            )));
        }
    }
    validate_output(&output, "River sponsor")?;
    let response: SponsorResponse =
        serde_json::from_slice(&output.stdout).context("invalid River sponsor response")?;
    anyhow::ensure!(response.success, "River sponsor reported failure");
    String::from_utf8(output.stdout).context("River sponsor response is not UTF-8")
}

/// riverctl refused BEFORE signing (its preflight: target banned, not
/// provisional, room at the member cap, signer not a member). Nothing changed.
/// Any other failure may have happened after the update was sent.
#[derive(Debug)]
pub struct SponsorRefused(pub String);

impl std::fmt::Display for SponsorRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "riverctl refused to sponsor: {}", self.0)
    }
}

impl std::error::Error for SponsorRefused {}

/// Top-level `Error:` texts of `member sponsor`'s preflight (river
/// `sponsor_preflight`).
const SPONSOR_REFUSALS: &[&str] = &[
    "not sponsoring",
    "can sponsor a provisional member",
    "is not a provisional member",
    "no single provisional key to sponsor",
];

/// The member id the sponsor key would act as, and whether it is the room
/// owner's key. Offline: the key goes in the environment, never in argv.
pub async fn sponsor_identity(
    config: &RiverConfig,
    room_owner: &str,
    sponsor_key_file: &std::path::Path,
) -> Result<(String, bool, String)> {
    validate_executable(config.riverctl_path.as_path())?;
    validate_secret_file(sponsor_key_file)?;
    let raw = std::fs::read(sponsor_key_file).context("cannot read the sponsor key")?;
    anyhow::ensure!(raw.len() == 32, "the sponsor key is not a raw 32-byte key");
    let mut command = base_command(config);
    command
        .env("RIVER_SIGNING_KEY", base64_encode(&raw))
        .arg("identity")
        .arg("whoami")
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River whoami timed out")??;
    validate_output(&output, "River whoami")?;
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("invalid River whoami response")?;
    let id = value["member_id"]
        .as_str()
        .context("whoami reported no member_id")?
        .to_string();
    let key = value["verifying_key"]
        .as_str()
        .filter(|k| !k.is_empty())
        .context("whoami reported no verifying_key")?
        .to_string();
    Ok((id, value["is_owner"].as_bool().unwrap_or(false), key))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct SponsorResponse {
    success: bool,
}

/// Members held and the room's member limit, from `debug room-state`.
#[derive(Debug, Deserialize)]
pub struct RoomCapacity {
    pub member_count: u64,
    pub max_members: u64,
}

pub async fn fetch_room_capacity(config: &RiverConfig, room_owner: &str) -> Result<RoomCapacity> {
    validate_executable(config.riverctl_path.as_path())?;
    let mut command = base_command(config);
    command
        .arg("debug")
        .arg("room-state")
        .arg(room_owner)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(ACTION_TIMEOUT, command.output())
        .await
        .context("River room-state timed out")??;
    validate_list_output(&output, "River room-state")?;
    serde_json::from_slice(&output.stdout).context("invalid River room-state response")
}

/// `riverctl` exits with this status when River re-keyed the room contract and
/// it refused to write against the old one (river `EXIT_ROOM_CONTRACT_REKEYED`).
const RIVERCTL_EXIT_REKEYED: i32 = 75;

/// Top-level `Error:` messages riverctl's `member ban` prints for a failure that
/// happens BEFORE it sends the update: reading the room or resolving the target
/// or a safety refusal. Matched at the start of the line, so text a node error
/// carries inside a later `Failed to receive response: ...` cannot match.
/// riverctl's refusal for a room whose `max_provisional_bans` is 0. Refused
/// before sending: the room holds no provisional bans until the owner sets it.
const MAX_PROVISIONAL_BANS_ZERO: &str = "max_provisional_bans is 0";

const PRE_SEND_ERRORS: &[&str] = &[
    "This room's max_provisional_bans is 0",
    "Room not found. You must be a member of the room to ban members.",
    "Room not found on the current contract or any of the",
    "Timeout waiting for GET response",
    "The node could not find contract",
    "Safety preflight refused:",
    "Cannot ban the room owner",
    "Not authorized to ban",
];

/// `Some(reason)` when a failed `member ban` provably sent nothing, so the
/// one-shot ban claim may be released. Anything not positively recognised
/// returns `None` and keeps the claim: a second ban of a member the first one
/// already removed is the failure this guards against.
fn ban_refused_before_sending(output: &std::process::Output, member_id: &str) -> Option<String> {
    if output.status.success() || output.stderr.len() > MAX_OUTPUT_BYTES {
        return None;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lookup_miss =
        format!("Error: Member '{member_id}' not found. Use 'member list' to see member IDs.");
    let recognised = output.status.code() == Some(RIVERCTL_EXIT_REKEYED)
        || stderr.lines().any(|line| {
            let line = line.trim_end();
            line == lookup_miss
                || line
                    .strip_prefix("Error: ")
                    .is_some_and(|message| PRE_SEND_ERRORS.iter().any(|p| message.starts_with(p)))
        });
    recognised.then(|| {
        format!(
            "River ban refused before sending; status {}; stderr={stderr:?}",
            output.status
        )
    })
}

/// A failed `member ban` whose top-level error is riverctl's safety refusal:
/// the target has descendants, is a deputy, or is not the exact member.
fn is_safety_refusal(output: &std::process::Output) -> bool {
    !output.status.success()
        && output.stderr.len() <= MAX_OUTPUT_BYTES
        && String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line.starts_with("Error: Safety preflight refused:"))
}

fn base_command(config: &RiverConfig) -> Command {
    let mut command = Command::new(&config.riverctl_path);
    command
        .env_clear()
        .env("RIVERCTL_NO_VERSION_CHECK", "1")
        .arg("--no-version-check")
        .arg("--node-url")
        .arg(&config.node_url)
        .arg("--config-dir")
        .arg(&config.config_dir)
        .arg("--format")
        .arg("json");
    command
}

fn validate_output(output: &std::process::Output, operation: &str) -> Result<()> {
    validate_output_with_limit(output, operation, MAX_OUTPUT_BYTES)
}

/// As `validate_output`, for commands whose output scales with the room.
fn validate_list_output(output: &std::process::Output, operation: &str) -> Result<()> {
    validate_output_with_limit(output, operation, MAX_LIST_OUTPUT_BYTES)
}

fn validate_output_with_limit(
    output: &std::process::Output,
    operation: &str,
    max_stdout: usize,
) -> Result<()> {
    anyhow::ensure!(
        output.stdout.len() <= max_stdout,
        "{operation} output is oversized"
    );
    anyhow::ensure!(
        output.stderr.len() <= MAX_OUTPUT_BYTES,
        "{operation} error is oversized"
    );
    anyhow::ensure!(
        output.status.success(),
        "{operation} failed with status {}; stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn validate_executable(path: &std::path::Path) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "riverctl path is not absolute");
    let metadata = std::fs::metadata(path).context("cannot stat riverctl")?;
    anyhow::ensure!(metadata.is_file(), "riverctl path is not a file");
    // Waived only in this crate's own test build, so a fake riverctl the test
    // user wrote can stand in for the real one. Every other check still runs.
    #[cfg(not(test))]
    anyhow::ensure!(metadata.uid() == 0, "riverctl must be owned by root");
    anyhow::ensure!(
        metadata.permissions().mode() & 0o022 == 0,
        "riverctl must not be group/world writable"
    );
    Ok(())
}

fn validate_secret_file(path: &std::path::Path) -> Result<()> {
    // The location and owner checks are waived only in this crate's own test
    // build, where a test cannot write under /run/credentials or as root. The
    // file and permission checks still run.
    #[cfg(not(test))]
    anyhow::ensure!(
        path.starts_with("/run/credentials/"),
        "ban signing key is outside systemd credentials"
    );
    let metadata = std::fs::metadata(path).context("cannot stat ban signing credential")?;
    anyhow::ensure!(metadata.is_file(), "ban signing credential is not a file");
    #[cfg(not(test))]
    anyhow::ensure!(
        metadata.uid() == 0,
        "ban signing credential must be owned by root"
    );
    anyhow::ensure!(
        metadata.permissions().mode() & 0o007 == 0 && metadata.permissions().mode() & 0o022 == 0,
        "ban signing credential must not be world-readable or writable"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod roster_events {
        use super::*;
        use crate::river_stream::{parse_event, RoomChange, RoomEvent};

        /// A `member list` read: an owner-invited deputy, a full member and a
        /// provisional one.
        fn listed() -> RosterSnapshot {
            RosterSnapshot::from_member_list(
                br#"[
                {"member_id":"DEPUTYAA","nickname":"Dep","deputized_by":["OWNER001"],"provisional":false,"verifying_key":"KEYDEP","invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER"},
                {"member_id":"FULLAAAA","nickname":"Full","deputized_by":[],"provisional":false,"verifying_key":"KEYFULL","invited_by":"DEPUTYAA","invited_by_verifying_key":"KEYDEP"},
                {"member_id":"PROVAAAA","nickname":"Prov","deputized_by":[],"provisional":true,"verifying_key":"KEYPROV"}
            ]"#,
            )
            .unwrap()
        }

        fn change(json: &str) -> RoomChange {
            match parse_event(json.as_bytes(), chrono::Utc::now()).unwrap() {
                RoomEvent::Change(change) => change,
                other => panic!("{other:?}"),
            }
        }

        /// Applying events gives exactly the roster a fresh `member list`
        /// would: the snapshot after the event is compared with one read from
        /// the rows the room would then list.
        #[test]
        fn each_event_gives_the_roster_a_fresh_read_would() {
            let mut snapshot = listed();
            // An invited member joins, with their inviter.
            let applied = snapshot.apply(&change(
                r#"{"type":"member_added","room":"O","member":"NEWBBBBB","member_verifying_key":"KEYNEW","nickname":"New","how":"invited","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
            ));
            assert!(applied.changed);
            let roster = snapshot.roster();
            assert_eq!(
                roster.label_of_key.get("KEYNEW").map(String::as_str),
                Some("NEWBBBBB")
            );
            assert_eq!(
                roster.invited_by_key.get("KEYNEW").map(String::as_str),
                Some("KEYFULL")
            );
            assert_eq!(
                roster.nickname_of_key.get("KEYNEW").map(String::as_str),
                Some("New")
            );
            assert!(!roster.provisional_ids.contains("NEWBBBBB"));

            // The provisional member is sponsored: one full row, no provisional
            // row left, the sponsor as inviter.
            snapshot.apply(&change(
                r#"{"type":"member_added","room":"O","member":"PROVAAAA","member_verifying_key":"KEYPROV","nickname":"Prov","how":"sponsored","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
            ));
            let roster = snapshot.roster();
            assert!(!roster.provisional_ids.contains("PROVAAAA"));
            assert!(!roster.provisional_keys.contains("KEYPROV"));
            assert_eq!(
                roster.label_of_key.get("KEYPROV").map(String::as_str),
                Some("PROVAAAA")
            );
            assert_eq!(
                roster.invited_by_key.get("KEYPROV").map(String::as_str),
                Some("KEYFULL")
            );
            assert_eq!(
                roster
                    .nicknames
                    .iter()
                    .filter(|(id, _)| id == "PROVAAAA")
                    .count(),
                1
            );

            // A newcomer admitted by proof of work: provisional, no inviter.
            snapshot.apply(&change(
                r#"{"type":"member_added","room":"O","member":"POWCCCCC","member_verifying_key":"KEYPOW","nickname":null,"how":"proof_of_work","provisional":true,"invited_by":null,"invited_by_verifying_key":null}"#,
            ));
            let roster = snapshot.roster();
            assert!(roster.provisional_ids.contains("POWCCCCC"));
            assert!(roster.provisional_keys.contains("KEYPOW"));
            assert!(!roster.invited_by_key.contains_key("KEYPOW"));
            // Its nickname record arrives in a later update (river#304).
            snapshot.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"POWCCCCC","member_verifying_key":"KEYPOW","previous_nickname":null,"nickname":"Pow"}"#,
            ));
            assert_eq!(
                snapshot
                    .roster()
                    .nickname_of_key
                    .get("KEYPOW")
                    .map(String::as_str),
                Some("Pow")
            );

            // The deputy renames: standing is kept (no event reports grants).
            snapshot.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"DEPUTYAA","member_verifying_key":"KEYDEP","previous_nickname":"Dep","nickname":"Deputy"}"#,
            ));
            let roster = snapshot.roster();
            assert!(roster.deputies.contains("DEPUTYAA"));
            assert!(roster.deputy_keys.contains("KEYDEP"));
            assert!(roster
                .nicknames
                .contains(&("DEPUTYAA".into(), "Deputy".into())));

            // Banned: the ban event changes no row, the removal does.
            let ban = change(
                r#"{"type":"ban_added","room":"O","ban_id":"b","banned_member":"FULLAAAA","banned_member_verifying_key":"KEYFULL","banned_by":"DEPUTYAA","banned_by_verifying_key":"KEYDEP","banned_at":"2026-12-06T00:00:00Z","provisional":false,"effective":true}"#,
            );
            assert!(!snapshot.apply(&ban).changed);
            assert!(snapshot.apply(&change(
                r#"{"type":"member_removed","room":"O","member":"FULLAAAA","member_verifying_key":"KEYFULL","nickname":"Full","provisional":false,"reason":"banned"}"#,
            )).changed);
            let roster = snapshot.roster();
            assert!(!roster.label_of_key.contains_key("KEYFULL"));
            assert!(!roster.nicknames.iter().any(|(id, _)| id == "FULLAAAA"));
            assert!(!roster.verifying_keys.contains_key("FULLAAAA"));
        }

        /// An invited member who joins with no nickname record is not in
        /// `member list` until the record arrives (river#304), and is not in
        /// the roster until then either. A provisional member is listed at
        /// once.
        #[test]
        fn a_join_without_a_nickname_is_listed_when_its_nickname_arrives() {
            let mut snapshot = listed();
            assert!(!snapshot
                .apply(&change(
                    r#"{"type":"member_added","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","nickname":null,"how":"invited","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
                ))
                .changed);
            assert!(!snapshot.roster().label_of_key.contains_key("KEYQUIET"));
            assert!(snapshot.holds_key("KEYQUIET"));
            let applied = snapshot.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","previous_nickname":null,"nickname":"Quiet"}"#,
            ));
            assert!(applied.changed && applied.listed && !applied.unknown_member);
            let roster = snapshot.roster();
            assert_eq!(
                roster.label_of_key.get("KEYQUIET").map(String::as_str),
                Some("QUIETAAA")
            );
            assert_eq!(
                roster.invited_by_key.get("KEYQUIET").map(String::as_str),
                Some("KEYFULL")
            );
            assert_eq!(
                roster.nickname_of_key.get("KEYQUIET").map(String::as_str),
                Some("Quiet")
            );
            // Removed before it was ever listed: nothing lingers.
            let mut other = listed();
            other.apply(&change(
                r#"{"type":"member_added","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","nickname":null,"how":"invited","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
            ));
            other.apply(&change(
                r#"{"type":"member_removed","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","nickname":null,"provisional":false,"reason":"pruned"}"#,
            ));
            other.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","previous_nickname":null,"nickname":"Quiet"}"#,
            ));
            assert!(other.same_rows(&listed()) && !other.holds_key("KEYQUIET"));
            // ...and the rename of a member it no longer holds says so.
            let unknown = other.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","previous_nickname":"Quiet","nickname":"Again"}"#,
            ));
            assert!(unknown.unknown_member && !unknown.changed);
            // Provisional with no nickname: listed at once.
            let mut pow = listed();
            assert!(pow
                .apply(&change(
                    r#"{"type":"member_added","room":"O","member":"POWCCCCC","member_verifying_key":"KEYPOW","nickname":null,"how":"proof_of_work","provisional":true,"invited_by":null,"invited_by_verifying_key":null}"#,
                ))
                .changed);
        }

        /// A merged read keeps every key an event touched as the events left
        /// it (taking only deputy grants from the read), and takes every
        /// other key from the read.
        #[test]
        fn a_merged_read_keeps_what_events_reported() {
            let mut snapshot = listed();
            snapshot.apply(&change(
                r#"{"type":"member_added","room":"O","member":"NEWBBBBB","member_verifying_key":"KEYNEW","nickname":"New","how":"proof_of_work","provisional":true,"invited_by":null,"invited_by_verifying_key":null}"#,
            ));
            snapshot.apply(&change(
                r#"{"type":"nickname_changed","room":"O","member":"FULLAAAA","member_verifying_key":"KEYFULL","previous_nickname":"Full","nickname":"Renamed"}"#,
            ));
            // An older read: no NEWBBBBB, FULLAAAA's old name but a new grant,
            // and PROVAAAA (untouched) gone.
            let older = RosterSnapshot::from_member_list(
                br#"[
                {"member_id":"DEPUTYAA","nickname":"Dep","deputized_by":[],"provisional":false,"verifying_key":"KEYDEP","invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER"},
                {"member_id":"FULLAAAA","nickname":"Full","deputized_by":["OWNER001"],"provisional":false,"verifying_key":"KEYFULL","invited_by":"DEPUTYAA","invited_by_verifying_key":"KEYDEP"}
            ]"#,
            )
            .unwrap();
            let merged = snapshot.merged_with(&older, false);
            let roster = merged.roster();
            assert!(
                roster.provisional_keys.contains("KEYNEW"),
                "the join stands"
            );
            assert_eq!(
                roster.nickname_of_key.get("KEYFULL").map(String::as_str),
                Some("Renamed"),
                "the rename stands"
            );
            assert!(
                roster.deputy_keys.contains("KEYFULL"),
                "the read's grant is taken"
            );
            assert!(!roster.deputies.contains("DEPUTYAA"), "and its revocation");
            assert!(
                !roster.provisional_keys.contains("KEYPROV"),
                "an untouched key follows the read"
            );
            assert!(!merged.same_rows_except_deputies(&snapshot));
            // A read that differs only in grants differs only in grants.
            let mut granted = snapshot.clone();
            granted.rows[0].deputized_by.clear();
            assert!(granted.same_rows_except_deputies(&snapshot));
            assert!(!granted.same_rows(&snapshot));
            // An add-only read keeps the untouched key it does not list, and
            // still takes its grants.
            let added = snapshot.merged_with(&older, true);
            assert!(added.roster().provisional_keys.contains("KEYPROV"));
            assert!(added.roster().deputy_keys.contains("KEYFULL"));
            assert!(!added.roster().deputies.contains("DEPUTYAA"));
        }

        /// The confirming read compares members, not row order.
        #[test]
        fn same_rows_ignores_order_and_held_back_joins() {
            let a = listed();
            let mut reversed = a.clone();
            reversed.rows.reverse();
            assert_ne!(a, reversed);
            assert!(a.same_rows(&reversed));
            let mut held = a.clone();
            held.apply(&change(
                r#"{"type":"member_added","room":"O","member":"QUIETAAA","member_verifying_key":"KEYQUIET","nickname":null,"how":"invited","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
            ));
            assert!(held.same_rows(&a));
            let mut renamed = a.clone();
            renamed.rows[0].nickname = "Else".into();
            assert!(!renamed.same_rows(&a));
        }

        /// A deputizer who leaves takes their grants with them at once (the
        /// safe direction); no event reports a grant made, so one only
        /// appears at the next full read.
        #[test]
        fn a_departed_deputizers_grants_stop_counting() {
            let mut snapshot = RosterSnapshot::from_member_list(
                br#"[
                {"member_id":"ROGUEAAA","nickname":"Rogue","deputized_by":["OWNER001"],"provisional":false,"verifying_key":"KEYROGUE","invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER"},
                {"member_id":"SOCKBBBB","nickname":"Sock","deputized_by":["ROGUEAAA"],"provisional":false,"verifying_key":"KEYSOCK","invited_by":"ROGUEAAA","invited_by_verifying_key":"KEYROGUE"},
                {"member_id":"BOTHCCCC","nickname":"Both","deputized_by":["ROGUEAAA","OWNER001"],"provisional":false,"verifying_key":"KEYBOTH","invited_by":"OWNER001","invited_by_verifying_key":"KEYOWNER"}
            ]"#,
            )
            .unwrap();
            assert!(snapshot.roster().deputies.contains("SOCKBBBB"));
            // A provisional row with the rogue's key leaving changes nothing.
            assert!(!snapshot
                .apply(&change(
                    r#"{"type":"member_removed","room":"O","member":"ROGUEAAA","member_verifying_key":"KEYROGUE","nickname":null,"provisional":true,"reason":"pruned"}"#,
                ))
                .changed);
            assert!(snapshot
                .apply(&change(
                    r#"{"type":"member_removed","room":"O","member":"ROGUEAAA","member_verifying_key":"KEYROGUE","nickname":"Rogue","provisional":false,"reason":"banned"}"#,
                ))
                .changed);
            let roster = snapshot.roster();
            assert!(!roster.deputies.contains("SOCKBBBB"));
            assert!(!roster.deputy_keys.contains("KEYSOCK"));
            assert!(
                roster.deputies.contains("BOTHCCCC"),
                "the owner's grant stands"
            );
        }

        /// The same event twice (a replay across a reconnect) changes nothing
        /// the second time, and a nickname change keyed only by label is left
        /// for the next full read.
        #[test]
        fn replays_are_idempotent_and_a_keyless_rename_changes_nothing() {
            let mut snapshot = listed();
            let join = change(
                r#"{"type":"member_added","room":"O","member":"NEWBBBBB","member_verifying_key":"KEYNEW","nickname":"New","how":"invited","provisional":false,"invited_by":"FULLAAAA","invited_by_verifying_key":"KEYFULL"}"#,
            );
            assert!(snapshot.apply(&join).changed);
            let once = snapshot.clone();
            assert!(!snapshot.apply(&join).changed);
            assert_eq!(snapshot, once);
            assert!(!snapshot
                .apply(&change(
                    r#"{"type":"nickname_changed","room":"O","member":"FULLAAAA","member_verifying_key":null,"previous_nickname":"Full","nickname":"Other"}"#,
                ))
                .changed);
            // Removing a member who is not listed changes nothing.
            assert!(!snapshot
                .apply(&change(
                    r#"{"type":"member_removed","room":"O","member":"GONEGONE","member_verifying_key":"KEYGONE","nickname":null,"provisional":true,"reason":"pruned"}"#,
                ))
                .changed);
        }

        /// A provisional member whose label collides with a full member's:
        /// removing the provisional one keeps the full member, matched by key.
        #[test]
        fn rows_are_matched_by_key_not_label() {
            let mut snapshot = listed();
            snapshot.apply(&change(
                r#"{"type":"member_added","room":"O","member":"FULLAAAA","member_verifying_key":"KEYGROUND","nickname":"Full","how":"proof_of_work","provisional":true,"invited_by":null,"invited_by_verifying_key":null}"#,
            ));
            assert!(snapshot.roster().ambiguous_labels.contains("FULLAAAA"));
            snapshot.apply(&change(
                r#"{"type":"member_removed","room":"O","member":"FULLAAAA","member_verifying_key":"KEYGROUND","nickname":"Full","provisional":true,"reason":"banned"}"#,
            ));
            let roster = snapshot.roster();
            assert!(!roster.ambiguous_labels.contains("FULLAAAA"));
            assert_eq!(
                roster.label_of_key.get("KEYFULL").map(String::as_str),
                Some("FULLAAAA")
            );
            assert_eq!(snapshot.roster(), listed().roster());
        }
    }

    #[test]
    fn refusals_are_read_from_riverctls_pre_send_errors() {
        // Texts as riverctl 0.2.24 prints them (`Error: ...` from main.rs).
        assert_eq!(
            classify_refusal(
                "Error: Your identity is not a current member of the target room (--room), so an \
                 invitation signed by it could not be accepted."
            ),
            Some(Refusal::Inviter)
        );
        assert_eq!(
            classify_refusal("Error: Recipient is not currently a member of the room."),
            Some(Refusal::Recipient)
        );
        // Every listed text, as riverctl 0.2.24 words it in full.
        for (text, expected) in [
            ("Error: Your identity is not a current member of the target room (--room), so an invitation signed by it could not be accepted.", Refusal::Inviter),
            ("Error: Target room (--room) not found in local storage. You must be a member of it to invite others to it.", Refusal::Inviter),
            ("Error: Could not fetch the target room (--room) state to build the invitation: timeout", Refusal::Inviter),
            ("Error: Local pre-flight: the DM was silently dropped by the contract (likely because the sender or recipient is not a current member).", Refusal::Inviter),
            ("Error: Local pre-flight apply_delta failed: X", Refusal::Inviter),
            ("Error: Recipient is not currently a member of the room.", Refusal::Recipient),
            ("Error: No member with verifying key 'abc' is in this room (try `riverctl member list`).", Refusal::Recipient),
            ("Error: Cannot send a DM to yourself.", Refusal::Recipient),
            ("Error: No member matched 'ABCD1234' in this room. Pass a longer prefix (try `riverctl member list`).", Refusal::Recipient),
            ("Error: Recipient prefix 'AB' is ambiguous \u{2014} matches 2 distinct members: ABC, ABD. Pass a longer prefix.", Refusal::Recipient),
            ("Error: Could not build an invitation for the target room: bad state", Refusal::Inviter),
            ("Error: Your member entry is not in the room and no stored rejoin credentials are available.", Refusal::Inviter),
            ("Error: Carrier room not found. You must be a member of it to send an invite DM.", Refusal::Inviter),
        ] {
            assert_eq!(classify_refusal(text), Some(expected), "{text}");
        }
        assert_eq!(
            INVITER_REFUSALS.len() + RECIPIENT_REFUSALS.len(),
            12,
            "a new listed text needs a line above"
        );
        // After the submit: the node's forwarding error, or a dropped socket.
        assert_eq!(
            classify_refusal("Error: Failed to receive response: UPDATE failed"),
            None
        );
        assert_eq!(classify_refusal(""), None);

        let refused = anyhow::Error::from(InviteRefused {
            refusal: Refusal::Inviter,
            detail: "x".into(),
        });
        let wrapped: Result<()> = Err(refused);
        assert_eq!(
            refusal(&wrapped.context("while inviting").unwrap_err()),
            Some(Refusal::Inviter)
        );
        assert_eq!(refusal(&anyhow::anyhow!("River invite DM timed out")), None);
    }

    /// The shape real riverctl prints for `message send` (river
    /// cli/src/commands/message.rs), which has no `action`.
    #[test]
    fn send_response_without_action_parses() {
        let response: ActionResponse =
            serde_json::from_slice(br#"{"status":"success","message":"sent","message_id":"-42"}"#)
                .unwrap();
        assert_eq!(response.status, "success");
        assert_eq!(response.message_id.as_deref(), Some("-42"));
    }

    /// Parsed from the shape `riverctl -f json debug bans` printed for the live
    /// room, which repeats entries and carries fields the parser
    /// does not need.
    #[test]
    fn banned_ids_are_read_from_the_real_ban_list_shape() {
        let output = br#"[
          {"banned_user_id": "USERAH22", "banned_by_id": "USERAB22", "banned_at_secs": 1785027294, "enforcement": "undetermined"},
          {"banned_user_id": "USERAH22", "banned_by_id": "USERAB22", "banned_at_secs": 1785027294, "enforcement": "undetermined"},
          {"banned_user_id": "USERAK22", "banned_by_id": "USERAB22", "banned_at_secs": 1791051000, "enforcement": "undetermined"},
          {"banned_user_id": "BACKAGAIN", "banned_by_id": "PRUNEDDEP", "banned_at_secs": 1791051000, "enforcement": "inert"}
        ]"#;
        let banned = banned_ids_from(output, true).unwrap();
        // An inert ban keeps no one out, so it is not evidence of removal.
        assert!(!banned.contains("BACKAGAIN"));
        assert_eq!(banned.len(), 2);
        // Neither is a row without the field (an older riverctl) or with a
        // value this code does not know.
        let unknown = br#"[
          {"banned_user_id": "NOFIELD1"},
          {"banned_user_id": "FUTURE01", "enforcement": "reinstated"},
          {"banned_user_id": "ENFORCED", "enforcement": "enforcing"}
        ]"#;
        let only_known = banned_ids_from(unknown, true).unwrap();
        assert_eq!(only_known.len(), 1);
        assert!(only_known.contains("ENFORCED"));
        assert!(banned.contains("USERAK22"));
        assert!(banned.contains("USERAH22"));
        assert!(banned_ids_from(b"[]", true).unwrap().is_empty());
        // A malformed answer is an error, never "nobody is banned".
        assert!(banned_ids_from(b"not json", true).is_err());
    }

    /// The ban path must not regain a comparison against a pinned contract key.
    ///
    /// Honest about its own reach: the first assertion matches the literal token
    /// `expected_contract_key`, so a comparison introduced under a DIFFERENT name
    /// (a new config field, a `const`) would slip past it. The second assertion is
    /// the naming-agnostic half: in the production section the derived key is used
    /// exactly once, by the log line, so any new code that reads it in order to
    /// compare it fails this test whatever the other operand is called.
    ///
    /// Neither is the primary defence. That is
    /// `preflight_does_not_judge_which_contract_key_came_back`, which pins the
    /// behaviour directly and does not care what anything is named.
    ///
    /// The static pin that used to live here is what broke bans after a room
    /// re-key: the room re-keyed, the constant did not, and because an
    /// equally stale riverctl agreed with the constant the guard first passed
    /// while banning on a DEAD contract, then failed closed once the binary was
    /// fixed. riverctl enforces the same property against River's signed pointer
    /// record, so re-adding a constant here can only reintroduce that failure.
    ///
    /// Scoped to the whole non-test source on purpose. An earlier version of this
    /// test sliced only the bytes of `ban_preflight`, which a reviewer pointed out
    /// would be silently defeated by the most natural refactor there is: moving
    /// the comparison into a helper and calling it from `ban_preflight`. The
    /// string would sit outside the slice and the test would stay green while the
    /// regression was fully reintroduced.
    #[test]
    fn the_ban_path_does_not_consult_a_configured_contract_key() {
        let source = include_str!("river_action.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("the file has a production section above its tests");
        assert!(
            production.contains("pub async fn ban_preflight("),
            "sanity: the production slice must actually contain the ban path, or this \
             test passes by looking at nothing"
        );
        assert!(
            !production.contains("expected_contract_key"),
            "the ban path must not compare against a configured contract key; riverctl \
             already refuses to write against a generation it does not know"
        );
        // Naming-agnostic half. The derived key is read exactly once in production,
        // by the `tracing::info!` that records which generation the preflight saw.
        // A second read is code that wants to DO something with it, and the only
        // thing this path has ever done with it is the comparison being removed.
        let derived_key_uses = production.matches("derived.contract_key").count();
        assert_eq!(
            derived_key_uses, 1,
            "the derived contract key should be read exactly once in production (the \
             log line); {derived_key_uses} reads means something is acting on it again"
        );
    }

    fn contract_key_response(room_owner: &str, contract_key: &str) -> ContractKeyResponse {
        serde_json::from_value(serde_json::json!({
            "room_owner_key": room_owner,
            "contract_key": contract_key,
        }))
        .expect("fixture matches riverctl's contract-key response shape")
    }

    /// The room-owner check is the part of the preflight that survives, so it has
    /// a direct test rather than only a source scrape.
    #[test]
    fn preflight_accepts_an_answer_for_the_room_it_asked_about() {
        let response =
            contract_key_response("OWNER", "R52wk1EE4XRnST5dhDrkJN6LN1Tq89Gn714WtYCkcDVZ");
        preflight_answer_is_for_room(&response, "OWNER").expect("same room owner is accepted");
    }

    /// And it still refuses an answer about a different room.
    #[test]
    fn preflight_refuses_an_answer_about_a_different_room() {
        let response = contract_key_response(
            "SOMEONE_ELSE",
            "R52wk1EE4XRnST5dhDrkJN6LN1Tq89Gn714WtYCkcDVZ",
        );
        preflight_answer_is_for_room(&response, "OWNER")
            .expect_err("an answer about another room must be refused");
    }

    /// The contract key itself is deliberately NOT judged here. This is the
    /// behaviour change the PR makes, so it is pinned explicitly: two different
    /// contract keys are both acceptable, because deciding which generation is
    /// live is riverctl's job and it does it against the network.
    #[test]
    fn preflight_does_not_judge_which_contract_key_came_back() {
        for key in [
            "R52wk1EE4XRnST5dhDrkJN6LN1Tq89Gn714WtYCkcDVZ",
            "FJJY2cmk5mUB88eWNxpowJgJK9QHwY5CXTV9YkbykoFW",
            "",
        ] {
            preflight_answer_is_for_room(&contract_key_response("OWNER", key), "OWNER")
                .expect("the contract key is riverctl's business, not this preflight's");
        }
    }

    #[test]
    fn response_has_closed_success_shape() {
        let response: ActionResponse =
            serde_json::from_slice(br#"{"status":"success","action":"reply"}"#).unwrap();
        assert_eq!(response.status, "success");
        assert_eq!(response.action, "reply");
    }

    /// Fixture shape transcribed from `riverctl message list --format json`'s
    /// actual field names (`river/cli/src/commands/message.rs`'s `json_messages`
    /// builder: `message_id`, `reactors`), independently of the production
    /// `ListedMessage` struct -- so this pins riverctl's real wire shape rather
    /// than self-checking whatever `ListedMessage` happens to declare.
    fn two_listed_messages() -> Vec<ListedMessage> {
        serde_json::from_str(
            r#"[
                {"message_id": "111", "reactors": {}},
                {"message_id": "222", "reactors": {"👍": ["ABCDEFGH"]}}
            ]"#,
        )
        .unwrap()
    }

    /// The member-list call site must use the listing validator.
    ///
    /// The constant being large is half of it. The other half is that the one
    /// caller whose output grows with the room actually reaches it -- and a
    /// mistake there is silent until the room grows, which is exactly how long
    /// this took to surface the first time.
    #[test]
    fn member_list_is_validated_against_the_listing_cap() {
        let source = include_str!("river_action.rs");
        let production = source
            .split_once("mod tests")
            .map(|(before, _)| before)
            .expect("test module marker missing; the cut would scan everything");
        let squashed: String = production.chars().filter(|c| !c.is_whitespace()).collect();

        assert!(
            squashed.contains(r#"validate_list_output(&output,"Rivermemberlist")"#),
            "member list must be validated against MAX_LIST_OUTPUT_BYTES; against \
             the fixed-output cap it fails permanently once the room outgrows it"
        );
    }

    /// `riverctl member list --format json` output (invented members, verifying
    /// keys shortened), run through the parse AND the impersonation check
    /// together. The autoban sweep once matched nothing for weeks because its
    /// parser was only ever tested against a hand-written fixture that did not
    /// look like riverctl's output, so the sample here has riverctl's shape.
    #[test]
    fn member_list_flags_the_newer_holder_of_a_name() {
        let listed: Vec<ListedMember> = serde_json::from_str(
            r#"[
                {"deputies":[],"deputized_by":[],"member_id":"THIEF222","nickname":"Ravon","verifying_key":"KeyAAA01"},
                {"deputies":[],"deputized_by":[],"member_id":"USERAC22","nickname":"Ravon3","verifying_key":"KeyAAA02"},
                {"deputies":[],"deputized_by":["USERAD22"],"member_id":"HOLDER22","nickname":"Ravon","verifying_key":"KeyAAA03"},
                {"deputies":[],"deputized_by":[],"member_id":"HOLDER33","nickname":"Ravon2","verifying_key":"KeyAAA04"}
            ]"#,
        )
        .unwrap();
        let roster = roster_from(&listed);
        assert!(roster.deputies.contains("HOLDER22"));
        let members = || {
            roster
                .nicknames
                .iter()
                .map(|(id, nick)| (id.as_str(), nick.as_str()))
        };
        // HOLDER22 held "Ravon" long before THIEF222 took it.
        let held_first = |id: &str| id == "HOLDER22";
        let deputy = |id: &str| roster.deputies.contains(id);
        assert_eq!(
            crate::impersonation::impersonated(
                "THIEF222",
                "Ravon",
                members(),
                held_first,
                deputy,
                &[]
            ),
            Some("HOLDER22")
        );
        assert_eq!(
            crate::impersonation::impersonated(
                "HOLDER22",
                "Ravon",
                members(),
                held_first,
                deputy,
                &[]
            ),
            None
        );
        assert_eq!(
            crate::impersonation::impersonated(
                "USERAC22",
                "Ravon3",
                members(),
                |_| true,
                deputy,
                &[]
            ),
            None
        );
    }

    #[test]
    fn message_id_present_finds_a_present_id() {
        assert!(message_id_present(&two_listed_messages(), "111"));
        assert!(message_id_present(&two_listed_messages(), "222"));
    }

    /// The one property `message_is_present_live`'s callers actually depend
    /// on: a message that is genuinely absent (deleted, or never existed)
    /// must read as NOT present. Getting this backwards would ban a member
    /// who complied -- the exact incident this module exists to prevent.
    #[test]
    fn message_id_present_is_false_for_an_absent_id() {
        assert!(!message_id_present(&two_listed_messages(), "333"));
        assert!(!message_id_present(&[], "111"));
    }

    /// `riverctl message list --format json` shape (river cli 0.2.18, trimmed,
    /// invented message): the fields the flagged-link rule reads must populate, and a
    /// response missing one must be an error rather than read as compliance.
    #[test]
    fn live_messages_parse_from_riverctl_output() {
        let real = br#"[{"author":"USERAI22","author_verifying_key":"gHpPsmvpia2vWrGi4zB8QXxGRb7dG1oETJCxrRBqt59g","content":"see https://try.freenet.org/v1/contract/web/4jVeWtSrkEvDLU1HnXZ4vXNCm2nMApbD5KdaMYtZYPHU/","edited":true,"message_id":"1000000000000000001","nickname":"Example Poster","reactions":{"x":1},"reactors":{"x":["USERAI22"]},"reply_to":null,"timestamp":"2026-01-02T03:04:05.678+00:00"}]"#;
        let listed = parse_live_messages(real).expect("output parses");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].author, "USERAI22");
        assert_eq!(listed[0].message_id, "1000000000000000001");
        assert!(listed[0].content.contains("contract/web/4jVeWtSr"));

        let no_author = br#"[{"content":"x","message_id":"1"}]"#;
        assert!(parse_live_messages(no_author).is_err());
        let empty_author = br#"[{"author":"","content":"x","message_id":"1"}]"#;
        assert!(parse_live_messages(empty_author).is_err());
        assert!(parse_live_messages(b"[]").unwrap().is_empty());
    }

    #[test]
    fn roster_carries_provisional_rows_and_tolerates_older_riverctl() {
        let listed: Vec<ListedMember> = serde_json::from_str(
            r#"[
                {"member_id":"AAAAAAAA","nickname":"Invited","deputized_by":[]},
                {"member_id":"BBBBBBBB","nickname":"Pow","deputized_by":[],"provisional":true},
                {"member_id":"CCCCCCCC","nickname":"Pow2","provisional":true}
            ]"#,
        )
        .unwrap();
        let roster = roster_from(&listed);
        assert_eq!(
            roster.nicknames.len(),
            3,
            "provisional members are in the roster"
        );
        assert!(roster.provisional_ids.contains("BBBBBBBB"));
        assert!(roster.provisional_ids.contains("CCCCCCCC"));
        assert!(!roster.provisional_ids.contains("AAAAAAAA"));
        // An older riverctl has no such field and no such rows.
        let old: Vec<ListedMember> =
            serde_json::from_str(r#"[{"member_id":"AAAAAAAA","nickname":"x","deputized_by":[]}]"#)
                .unwrap();
        assert!(roster_from(&old).provisional_ids.is_empty());
    }

    #[test]
    fn an_id_listed_as_both_invited_and_provisional_is_not_provisional() {
        let listed: Vec<ListedMember> = serde_json::from_str(
            r#"[
                {"member_id":"COLLIDE1","nickname":"Invited","deputized_by":[]},
                {"member_id":"COLLIDE1","nickname":"Ground","deputized_by":[],"provisional":true},
                {"member_id":"ONLYPOW1","nickname":"Pow","deputized_by":[],"provisional":true}
            ]"#,
        )
        .unwrap();
        let roster = roster_from(&listed);
        assert!(!roster.provisional_ids.contains("COLLIDE1"));
        assert!(roster.provisional_ids.contains("ONLYPOW1"));
    }

    #[test]
    fn capability_probe_finds_the_provisional_ban_text_in_a_binary() {
        assert!(contains_bytes(
            b"xx\0ban was not retained by the room: yy",
            PROVISIONAL_BAN_MARKER
        ));
        assert!(!contains_bytes(
            b"ban was not retained by the roo",
            PROVISIONAL_BAN_MARKER
        ));
        assert!(!contains_bytes(b"", PROVISIONAL_BAN_MARKER));
        // A first byte repeated just before the real match must not skip it.
        assert!(contains_bytes(b"ccan", b"can"));
    }

    fn riverctl_config(binary: &std::path::Path) -> RiverConfig {
        let mut config = test_river_config();
        config.riverctl_path = binary.to_path_buf();
        config
    }

    fn test_river_config() -> RiverConfig {
        crate::config::Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap()
        .river
    }

    fn write_binary(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn riverctl_version_is_parsed() {
        assert_eq!(parse_riverctl_version("river 0.2.29\n"), Some((0, 2, 29)));
        assert_eq!(
            parse_riverctl_version("riverctl 1.10.3-beta"),
            Some((1, 10, 3))
        );
        assert_eq!(parse_riverctl_version("garbage"), None);
        assert!((0, 2, 29) < MIN_PROVISIONAL_RIVERCTL && (0, 3, 0) >= MIN_PROVISIONAL_RIVERCTL);
    }

    /// A busy room: the message that matters is older than the newest 100.
    #[tokio::test]
    async fn presence_is_read_from_the_whole_room() {
        let dir = tempfile::tempdir().unwrap();
        let rows: Vec<String> = (0..150)
            .map(|n| match n {
                0 => r#"{"message_id":"0","reactors":{"x":["MEMBER"]}}"#.to_owned(),
                n => format!(r#"{{"message_id":"{n}"}}"#),
            })
            .collect();
        std::fs::write(dir.path().join("rows"), rows.join("\n") + "\n").unwrap();
        // Like riverctl: oldest first, cut to the newest `--limit`.
        let bin = write_binary(
            dir.path(),
            "riverctl",
            &format!(
                "#!/bin/sh\nPATH=/usr/bin:/bin\nwhile [ \"$1\" != --limit ]; do shift; done\n\
                 echo \"[$(tail -n \"$2\" '{}' | paste -sd, -)]\"\n",
                dir.path().join("rows").display()
            ),
        );
        let config = riverctl_config(&bin);
        let reacting = |id: &'static str, emoji: &'static str, member: &'static str| {
            let config = config.clone();
            async move {
                reaction_is_present(&config, "OWNERX", id, emoji, member)
                    .await
                    .unwrap()
            }
        };
        assert!(reacting("0", "x", "MEMBER").await);
        assert!(!reacting("0", "x", "OTHER").await);
        assert!(!reacting("0", "y", "MEMBER").await);
        assert!(!reacting("149", "x", "MEMBER").await);
        for (id, present) in [("0", true), ("149", true), ("150", false)] {
            assert_eq!(
                message_is_present_live(&config, "OWNERX", id)
                    .await
                    .unwrap(),
                present,
                "message {id}"
            );
        }
    }

    /// Version is the primary signal and the marker text the fallback; neither
    /// can ever turn into an error.
    #[tokio::test]
    async fn capability_uses_version_then_marker_and_never_errors() {
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, version: &str, marker: bool| {
            write_binary(
                dir.path(),
                name,
                &format!(
                    "#!/bin/sh\n{}[ \"$1\" = --version ] && {{ echo '{version}'; exit 0; }}\nexit 0\n",
                    if marker { "# ban was not retained by the room\n" } else { "" }
                ),
            )
        };
        let cap = |p: &std::path::Path| {
            let config = riverctl_config(p);
            async move { riverctl_capability(&config).await }
        };
        // New enough by version alone.
        let c = cap(&script("v_new", "river 0.2.30", false)).await;
        assert!(c.capable && c.version_problem.is_none());
        // 0.2.29 lacks the post-ban check and the provisional-list ban.
        let c = cap(&script("v_029", "river 0.2.29", false)).await;
        assert!(!c.capable);
        // Old version, but the binary has the marker (a build from main).
        assert!(
            cap(&script("v_old_marker", "river 0.2.28", true))
                .await
                .capable
        );
        // Old version, no marker: not capable.
        let c = cap(&script("v_old", "river 0.2.28", false)).await;
        assert!(!c.capable && c.version_problem.is_none());
        // Unreadable version: noted, and the marker still decides.
        let c = cap(&script("v_garbage", "garbage", true)).await;
        assert!(c.capable && c.version_problem.is_some());
        let c = cap(&script("v_garbage_nomarker", "garbage", false)).await;
        assert!(!c.capable && c.version_problem.is_some());
        // A riverctl that does not exist: not capable, no panic, no error.
        let c = cap(&dir.path().join("missing")).await;
        assert!(!c.capable && c.version_problem.is_some());
    }

    /// The warning appears for a declared or observed public-admission room with
    /// a riverctl lacking the support, and only then.
    #[tokio::test]
    async fn warning_is_emitted_for_a_public_room_without_the_capability() {
        let dir = tempfile::tempdir().unwrap();
        let old = write_binary(
            dir.path(),
            "old",
            "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'river 0.2.28'; exit 0; }\nexit 0\n",
        );
        let new = write_binary(
            dir.path(),
            "new",
            "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'river 0.2.30'; exit 0; }\nexit 0\n",
        );
        let (old_cfg, new_cfg) = (riverctl_config(&old), riverctl_config(&new));
        let warn = |c: &RiverConfig, declared| {
            let c = c.clone();
            async move { provisional_capability_warning(&c, "OWNERX", declared).await }
        };
        assert!(warn(&old_cfg, true).await.unwrap().contains("provisional"));
        assert!(warn(&new_cfg, true).await.is_none());
        // Not declared and nothing observed: not a public room.
        assert!(warn(&old_cfg, false).await.is_none());
        // Not declared, but a roster has listed a provisional member.
        let observed: Vec<ListedMember> =
            serde_json::from_str(r#"[{"member_id":"POW00001","nickname":"p","provisional":true}]"#)
                .unwrap();
        store_roster(roster_key(&old_cfg, "OWNERX"), &roster_from(&observed));
        assert!(warn(&old_cfg, false).await.is_some());
        // The per-ban path logs once per binary but still reports the problem.
        assert!(
            warn_if_provisional_unsupported(&old_cfg, "OWNERX", false, true)
                .await
                .is_some()
        );
        assert!(
            warn_if_provisional_unsupported(&old_cfg, "OWNERX", false, true)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn classification_reuses_a_recent_roster_and_falls_back_to_the_last_good_one() {
        let dir = tempfile::tempdir().unwrap();
        // `member list` prints a provisional and a full member, or fails.
        let bin = write_binary(
            dir.path(),
            "riverctl",
            &format!(
                "#!/bin/sh\necho x >> {0}/calls\n[ -f {0}/fail ] && exit 1\n\
                 echo '[{{\"member_id\":\"FULL0001\",\"nickname\":\"f\",\"deputized_by\":[]}},\
                 {{\"member_id\":\"POW00001\",\"nickname\":\"p\",\"provisional\":true}}]'\n",
                dir.path().display()
            ),
        );
        let mut config = riverctl_config(&bin);
        config.config_dir = dir.path().to_path_buf();
        let calls = || {
            std::fs::read_to_string(dir.path().join("calls"))
                .unwrap_or_default()
                .lines()
                .count()
        };

        assert_eq!(
            classify_ban_target(&config, "O", "POW00001").await,
            BanTargetClass::Provisional
        );
        assert_eq!(
            classify_ban_target(&config, "O", "FULL0001").await,
            BanTargetClass::Full
        );
        assert_eq!(
            classify_ban_target(&config, "O", "NOBODY00").await,
            BanTargetClass::Full
        );
        assert_eq!(calls(), 1, "a roster read seconds ago is reused");

        // Age the cached roster past the reuse window; the list now fails.
        let key = roster_key(&config, "O");
        let age = |by: Duration| {
            let mut cache = ROSTER_CACHE.lock().unwrap();
            let entry = cache.get_mut(&key).unwrap();
            entry.0 = std::time::Instant::now() - by;
        };
        std::fs::write(dir.path().join("fail"), "").unwrap();
        age(ROSTER_REUSE + Duration::from_secs(1));
        assert_eq!(
            classify_ban_target(&config, "O", "POW00001").await,
            BanTargetClass::Provisional,
            "a failed read uses the last good roster"
        );
        assert_eq!(
            calls(),
            2,
            "the stale roster was tried for a fresh read first"
        );

        // Too old to trust: unknown, so the caller uses full limits and may retry.
        age(ROSTER_STALE_OK + Duration::from_secs(1));
        assert_eq!(
            classify_ban_target(&config, "O", "POW00001").await,
            BanTargetClass::Unknown
        );
    }

    fn failed(code: i32, stderr: &str) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn only_a_refusal_before_sending_releases_the_claim() {
        let id = "ABCD1234";
        let miss =
            format!("Error: Member '{id}' not found. Use 'member list' to see member IDs.\n");
        assert!(ban_refused_before_sending(&failed(1, &miss), id).is_some());
        // Log lines before the error line do not hide it.
        let noisy = format!("2026-11-24T00:00:00Z INFO Banning member\n{miss}");
        assert!(ban_refused_before_sending(&failed(1, &noisy), id).is_some());
        for refusal in [
            "Error: Safety preflight refused: 'X' is not the exact current member ID 'Y'.\n",
            "Error: Timeout waiting for GET response after 30s; the node sent nothing\n",
            "Error: Room not found on the current contract or any of the 3 known previous\n",
        ] {
            assert!(
                ban_refused_before_sending(&failed(1, refusal), id).is_some(),
                "{refusal}"
            );
        }
        assert!(ban_refused_before_sending(&failed(75, "restart me\n"), id).is_some());

        // After the update was sent: must keep the claim, even if the text
        // carried from the node mentions "not found" or this very message.
        for after_send in [
            format!("Error: Failed to receive response: {miss}"),
            "Error: Failed to receive response: contract not found\n".to_string(),
            "Error: Timeout waiting for update response after 60s; the node sent nothing\n"
                .to_string(),
            format!("Error: Failed to send update request: x\n\nCaused by:\n    {miss}"),
            // The id of a different member is not this lookup failing.
            "Error: Member 'OTHER000' not found. Use 'member list' to see member IDs.\n"
                .to_string(),
        ] {
            assert!(
                ban_refused_before_sending(&failed(1, &after_send), id).is_none(),
                "{after_send}"
            );
        }
        // A success never releases anything.
        use std::os::unix::process::ExitStatusExt;
        let ok = std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: Vec::new(),
            stderr: miss.into_bytes(),
        };
        assert!(ban_refused_before_sending(&ok, id).is_none());
    }

    #[test]
    fn the_roster_carries_full_keys_and_a_full_member_wins_a_shared_short_id() {
        let listed: Vec<ListedMember> = serde_json::from_str(
            r#"[
                {"member_id":"SAMEID01","nickname":"Full","verifying_key":"FULLKEY","deputized_by":[]},
                {"member_id":"SAMEID01","nickname":"Pow","verifying_key":"POWKEY","provisional":true},
                {"member_id":"ONLYPOW1","nickname":"Pow2","verifying_key":"POWKEY2","provisional":true},
                {"member_id":"NOKEY001","nickname":"x","verifying_key":null},
                {"member_id":"OLDRCTL1","nickname":"y"}
            ]"#,
        )
        .unwrap();
        let roster = roster_from(&listed);
        assert_eq!(
            roster.verifying_keys.get("SAMEID01").map(String::as_str),
            Some("FULLKEY")
        );
        assert_eq!(
            roster.verifying_keys.get("ONLYPOW1").map(String::as_str),
            Some("POWKEY2")
        );
        assert!(!roster.verifying_keys.contains_key("NOKEY001"));
        assert!(!roster.verifying_keys.contains_key("OLDRCTL1"));
    }

    #[test]
    fn a_ban_response_reports_its_kind_and_whether_it_held() {
        let held: BanResponse = serde_json::from_str(
            r#"{"success":true,"banned_member_id":"A","ban_kind":"provisional","ban_held":true}"#,
        )
        .unwrap();
        assert_eq!(held.ban_kind.as_deref(), Some("provisional"));
        assert_eq!(held.ban_held, Some(true));
        // A riverctl before 0.2.30 says neither.
        let old: BanResponse =
            serde_json::from_str(r#"{"success":true,"banned_member_id":"A"}"#).unwrap();
        assert_eq!((old.ban_kind, old.ban_held), (None, None));
    }

    /// riverctl's refusal for a room with no provisional ban list is recognised
    /// as sent-nothing, so the claim is released.
    #[test]
    fn the_zero_provisional_ban_refusal_is_a_pre_send_error() {
        use std::os::unix::process::ExitStatusExt;
        let output = std::process::Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: b"Error: This room's max_provisional_bans is 0, so it holds no provisional bans. Set it first.\n".to_vec(),
        };
        assert!(ban_refused_before_sending(&output, "M").is_some());
    }

    #[test]
    fn base64_matches_the_standard_alphabet_and_padding() {
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        assert_eq!(base64_encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

    #[test]
    fn snapshot_pairs_hold_only_labels_listed_under_one_key() {
        let mut roster = RoomRoster {
            nicknames: vec![
                ("ONE".into(), "a".into()),
                ("TWO".into(), "b".into()),
                ("TWO".into(), "b".into()),
                ("NOKEY".into(), "c".into()),
            ],
            ..Default::default()
        };
        roster.verifying_keys.insert("ONE".into(), "K1".into());
        roster.verifying_keys.insert("TWO".into(), "K2".into());
        roster.ambiguous_labels.insert("TWO".into());
        assert_eq!(
            roster.snapshot_pairs(),
            vec![("ONE".to_owned(), "K1".to_owned())]
        );
        assert!(roster.sole_key_for_label("ONE", Some("K1")));
        assert!(!roster.sole_key_for_label("ONE", Some("K2")), "another key");
        assert!(!roster.sole_key_for_label("TWO", Some("K2")), "ambiguous");
        assert!(!roster.sole_key_for_label("NOKEY", Some("K1")), "unlisted");
        assert!(!roster.sole_key_for_label("ONE", None));
        assert!(!roster.sole_key_for_label("ONE", Some("")));
        assert!(RoomRoster::default().snapshot_pairs().is_empty());
    }

    fn failed_output(stderr: &str) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    /// Only riverctl's own top-level safety refusal counts as a precondition
    /// refusal; the same words inside another error, or a transient pre-send
    /// failure, do not.
    #[test]
    fn only_a_top_level_safety_refusal_is_a_precondition_refusal() {
        assert!(is_safety_refusal(&failed_output(
            "Error: Safety preflight refused: banning 'x' would remove 2 descendants.\n"
        )));
        assert!(!is_safety_refusal(&failed_output(
            "Error: Failed to receive response: Safety preflight refused: x\n"
        )));
        assert!(!is_safety_refusal(&failed_output(
            "Error: Timeout waiting for GET response after 30s\n"
        )));
        assert!(!is_safety_refusal(&failed_output("")));
    }
}
