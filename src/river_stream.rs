use std::{collections::HashMap, path::Path};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, BufReader},
    process::{Child, ChildStdout, Command},
};

use crate::{config::RiverConfig, event::VerifiedMessage};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomEvent {
    Message(VerifiedMessage),
    Delete {
        message_id: String,
        room_owner: String,
        author_id: String,
        author_claimed_at: DateTime<Utc>,
        first_observed_at: DateTime<Utc>,
    },
    Reaction {
        room_owner: String,
        message_id: String,
        /// emoji -> the members who reacted with it. Exposed by riverctl 0.2.9;
        /// before that only a count crossed the boundary, so a reaction could
        /// not be attributed to anyone and therefore could not be moderated.
        reactors: std::collections::HashMap<String, Vec<String>>,
    },
    /// A change to the room's members, bans, nicknames or configuration
    /// (riverctl 0.2.34 `--events members,bans,nicknames,config`).
    Change(RoomChange),
}

/// How a member joined, from `member_added`'s `how`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMethod {
    Invited,
    ProofOfWork,
    Sponsored,
    /// A value added by a later riverctl. The member is still added; the
    /// `provisional` flag says which list they are on.
    #[serde(other)]
    Other,
}

/// Why a member left the member list, from `member_removed`'s `reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalReason {
    Banned,
    Pruned,
    #[serde(other)]
    Other,
}

/// The fields of `ban_added` and `ban_removed` that the moderator reads.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct BanChange {
    pub room: String,
    pub ban_id: String,
    pub banned_member: String,
    #[serde(default)]
    pub banned_member_verifying_key: Option<String>,
    #[serde(default)]
    pub banned_by: Option<String>,
    #[serde(default)]
    pub banned_by_verifying_key: Option<String>,
    #[serde(default)]
    pub provisional: bool,
    #[serde(default)]
    pub effective: bool,
}

/// A room-state change reported by the stream. These are diffs between room
/// states riverctl read, so the room as it was when the stream started is not
/// reported: the roster is reloaded with `member list` on every (re)connect,
/// and these are applied on top of it. Unknown fields are ignored, because
/// riverctl adds fields to these events in ordinary releases.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomChange {
    MemberAdded {
        room: String,
        member: String,
        member_verifying_key: String,
        #[serde(default)]
        nickname: Option<String>,
        how: JoinMethod,
        #[serde(default)]
        provisional: bool,
        #[serde(default)]
        invited_by: Option<String>,
        #[serde(default)]
        invited_by_verifying_key: Option<String>,
    },
    MemberRemoved {
        room: String,
        member: String,
        member_verifying_key: String,
        #[serde(default)]
        provisional: bool,
        reason: RemovalReason,
    },
    BanAdded(BanChange),
    BanRemoved(BanChange),
    NicknameChanged {
        room: String,
        member: String,
        #[serde(default)]
        member_verifying_key: Option<String>,
        #[serde(default)]
        previous_nickname: Option<String>,
        nickname: String,
    },
    ConfigChanged {
        room: String,
        #[serde(default)]
        changed: Vec<String>,
    },
}

impl RoomChange {
    /// The event's `type`, for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::MemberAdded { .. } => "member_added",
            Self::MemberRemoved { .. } => "member_removed",
            Self::BanAdded(_) => "ban_added",
            Self::BanRemoved(_) => "ban_removed",
            Self::NicknameChanged { .. } => "nickname_changed",
            Self::ConfigChanged { .. } => "config_changed",
        }
    }

    /// The room owner key the event is about.
    pub fn room(&self) -> &str {
        match self {
            Self::MemberAdded { room, .. }
            | Self::MemberRemoved { room, .. }
            | Self::NicknameChanged { room, .. }
            | Self::ConfigChanged { room, .. } => room,
            Self::BanAdded(ban) | Self::BanRemoved(ban) => &ban.room,
        }
    }
}

/// The event kinds the reader asks riverctl for. Listed explicitly, never
/// `all`: `all` gains every kind a later riverctl adds, and `parse_event`
/// rejects a type it does not know, so an automatic riverctl upgrade would turn
/// new kinds into skipped-event alarms.
pub const STREAM_EVENT_KINDS: &str = "messages,reactions,deletes,members,bans,nicknames,config";

/// Whether the stream reports deputy grants (freenet/river#1182). riverctl
/// 0.2.34 has no such kind, so `runtime::DEPUTY_REREAD_STOPGAP` re-reads them
/// on a timer; adding a `deputies` kind to `STREAM_EVENT_KINDS` (with the
/// riverctl that emits it) turns that stopgap off. The permanent drift read
/// (`runtime::DRIFT_READ_INTERVAL`) keeps running.
pub fn streams_deputies() -> bool {
    kinds_include_deputies(STREAM_EVENT_KINDS)
}

/// Whether a `--events` kind list names `deputies`.
pub fn kinds_include_deputies(kinds: &str) -> bool {
    kinds.split(',').any(|kind| kind.trim() == "deputies")
}

/// The first riverctl whose `message stream` takes `--events` (river#1179).
pub const MIN_EVENTS_RIVERCTL: (u64, u64, u64) = (0, 2, 34);

/// Refuse to run the reader on a riverctl that does not take `--events`.
///
/// Fails rather than falling back to the old ten-minute roster poll. A fallback
/// would keep a second, otherwise dead roster path alive that runs exactly when
/// nobody is looking, and an older riverctl rejects the flag outright, so the
/// reader would exit on every connect. Failing at startup puts the problem in
/// front of whoever installed the binary, at the moment they installed it.
///
/// A version read as too old fails, with a `RoomEventsUnsupported` alarm. A
/// version that cannot be read fails at startup, with the same alarm (`unreadable_ok` false: a
/// wrong path or a broken binary belongs in front of whoever installed it),
/// but not at a reconnect (`unreadable_ok` true), where one failed exec is
/// not evidence the binary changed; the stream then fails on its own if it
/// must.
pub async fn ensure_stream_events_supported(
    config: &RiverConfig,
    unreadable_ok: bool,
) -> Result<()> {
    let version = match crate::river_action::riverctl_version(config).await {
        Ok(version) => version,
        Err(error) if !unreadable_ok => {
            let error = error
                .context("cannot read the riverctl version to check for `message stream --events`");
            crate::alarm::record_fatal(
                crate::alarm::AlarmKind::RoomEventsUnsupported,
                &format!("{error:#}. The moderator is stopping."),
            );
            return Err(error);
        }
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "could not read the riverctl version to check for `message stream --events`; \
                 going ahead"
            );
            return Ok(());
        }
    };
    if version >= MIN_EVENTS_RIVERCTL {
        return Ok(());
    }
    let message = format!(
        "riverctl {}.{}.{} at {} is too old: room events (`message stream --events`) need \
         riverctl {}.{}.{} or later. Install it before this moderator; there is no \
         polling fallback.",
        version.0,
        version.1,
        version.2,
        config.riverctl_path.display(),
        MIN_EVENTS_RIVERCTL.0,
        MIN_EVENTS_RIVERCTL.1,
        MIN_EVENTS_RIVERCTL.2,
    );
    crate::alarm::record_fatal(
        crate::alarm::AlarmKind::RoomEventsUnsupported,
        &format!("{message} The moderator is stopping."),
    );
    anyhow::bail!(message)
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum WireEvent {
    #[serde(rename = "message")]
    Message(WireMessage),
    #[serde(rename = "edit")]
    Edit(WireMessage),
    #[serde(rename = "delete")]
    Delete(WireDelete),
    #[serde(rename = "reaction")]
    Reaction(WireReaction),
    #[serde(rename = "member_added")]
    MemberAdded,
    #[serde(rename = "member_removed")]
    MemberRemoved,
    #[serde(rename = "ban_added")]
    BanAdded,
    #[serde(rename = "ban_removed")]
    BanRemoved,
    #[serde(rename = "nickname_changed")]
    NicknameChanged,
    #[serde(rename = "config_changed")]
    ConfigChanged,
}

#[derive(Debug, Deserialize)]
struct WireMessage {
    message_id: String,
    room: String,
    author: String,
    nickname: Option<String>,
    content: String,
    timestamp: DateTime<Utc>,
    #[serde(default)]
    edited: bool,
    #[serde(default)]
    reply_to: Option<WireReply>,
    #[serde(default)]
    reactions: HashMap<String, usize>,
    /// Absent on riverctl older than the one that reports mention spans.
    #[serde(default)]
    mentions: Option<Vec<crate::event::MentionSpan>>,
    #[serde(default)]
    author_verifying_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireDelete {
    message_id: String,
    room: String,
    author: String,
    timestamp: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct WireReaction {
    message_id: String,
    room: String,
    /// Absent on riverctl older than 0.2.9; an empty map then means "cannot
    /// attribute", which the runtime treats as nothing to act on rather than
    /// guessing.
    #[serde(default)]
    reactors: std::collections::HashMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct WireReply {
    /// Present in River versions with verified reply-target JSON support.
    message_id: Option<String>,
    /// Present in River versions with verified reply-target JSON support.
    author_id: Option<String>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    preview: Option<String>,
}

pub fn parse_event(line: &[u8], observed_at: DateTime<Utc>) -> Result<RoomEvent> {
    let event: WireEvent = serde_json::from_slice(line).context("invalid River JSON event")?;
    match event {
        // Room changes are re-read with their `type` tag in place. The wire
        // enum lists their types only so that an unknown type is still
        // rejected here.
        WireEvent::MemberAdded
        | WireEvent::MemberRemoved
        | WireEvent::BanAdded
        | WireEvent::BanRemoved
        | WireEvent::NicknameChanged
        | WireEvent::ConfigChanged => Ok(RoomEvent::Change(
            serde_json::from_slice(line).context("invalid River room-change event")?,
        )),
        WireEvent::Message(message) => Ok(RoomEvent::Message(convert_message(
            message,
            observed_at,
            false,
        ))),
        WireEvent::Edit(message) => Ok(RoomEvent::Message(convert_message(
            message,
            observed_at,
            true,
        ))),
        WireEvent::Delete(deletion) => Ok(RoomEvent::Delete {
            message_id: deletion.message_id,
            room_owner: deletion.room,
            author_id: deletion.author,
            author_claimed_at: deletion.timestamp,
            first_observed_at: observed_at,
        }),
        WireEvent::Reaction(reaction) => Ok(RoomEvent::Reaction {
            room_owner: reaction.room,
            message_id: reaction.message_id,
            reactors: reaction.reactors,
        }),
    }
}

fn convert_message(
    message: WireMessage,
    observed_at: DateTime<Utc>,
    is_edit: bool,
) -> VerifiedMessage {
    // Older River versions carry display context only. Missing verified IDs stay
    // `None`; never infer identity from nickname or preview text.
    let (reply_to_message_id, reply_to_author_id) = message
        .reply_to
        .map(|reply| {
            let _ = reply.author;
            let _ = reply.preview;
            (reply.message_id, reply.author_id)
        })
        .unwrap_or_default();
    let _ = message.reactions;
    if message.mentions.is_none() {
        crate::event::note_missing_mentions_once();
    } else if message
        .mentions
        .iter()
        .flatten()
        .any(|span| span.name_source.is_none())
    {
        crate::event::note_missing_name_source_once();
    }
    VerifiedMessage {
        message_id: message.message_id,
        room_owner: message.room,
        author_id: message.author,
        nickname: message.nickname.unwrap_or_default(),
        content: message.content,
        author_claimed_at: message.timestamp,
        first_observed_at: observed_at,
        edited: is_edit || message.edited,
        reply_to_message_id,
        reply_to_author_id,
        mentions: message.mentions,
        author_verifying_key: message.author_verifying_key,
    }
}

/// Spawn River's verified JSONL monitor. This is intended for the localhost-only
/// reader process, not the provider-facing classifier process.
pub struct RiverReader {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl RiverReader {
    pub async fn next_event(&mut self, max_event_bytes: usize) -> Result<Option<RoomEvent>> {
        read_event(&mut self.stdout, max_event_bytes).await
    }

    /// The subscription's output, for `runtime::pump_connection`.
    pub fn stream(&mut self) -> &mut BufReader<ChildStdout> {
        &mut self.stdout
    }

    pub fn process_id(&self) -> Option<u32> {
        self.child.id()
    }
}

/// Start a `riverctl` subscription.
///
/// `backfill` is how many recent messages the new subscription should replay.
/// The initial connection passes 0 -- the moderator judges what happens from
/// when it starts, not the room's history. A RECONNECT passes more, because the
/// old subscription is gone and anything posted between the two is otherwise
/// never seen at all: `--initial-messages 0` meant every reconnect opened a
/// small hole, and the idle timeout was opening a few hundred a day.
///
/// Replaying is cheap and safe. `ModerationState::record_message` returns
/// `EventDisposition::Duplicate` for a message whose content hash is unchanged,
/// and the runtime skips those before acquiring a permit or calling a model.
pub fn spawn_reader(config: &RiverConfig, room_owner: &str, backfill: u32) -> Result<RiverReader> {
    validate_executable(&config.riverctl_path)?;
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
        .arg("stream")
        .arg(room_owner)
        .arg("--subscribe")
        .arg("--initial-messages")
        .arg(backfill.to_string())
        .arg("--events")
        .arg(STREAM_EVENT_KINDS)
        .arg("--format")
        .arg("json")
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    let mut child = command.spawn().context("failed to start riverctl reader")?;
    let stdout = child
        .stdout
        .take()
        .context("riverctl stdout was not captured")?;
    Ok(RiverReader {
        child,
        stdout: BufReader::new(stdout),
    })
}

/// One event that could not be used: too large, or not parseable. Its content
/// comes from the room, so a member can cause it at will. It is skipped and the
/// reader carries on; it must NOT end the reader, or a member could force
/// reconnects (and, with them, the reconnect-backlog discount). Anything else
/// `read_event` returns (an I/O error on the stream) is a real reader failure.
#[derive(Debug)]
pub struct SkippedEvent {
    reason: String,
    /// Read from the start of the line where it was present, so an operator can
    /// tell which message went unmoderated. Both come from room content, so
    /// they are restricted to a short run of harmless characters.
    pub message_id: Option<String>,
    pub author: Option<String>,
    /// The line names a room-change type (`member_added`, `ban_added`, ...).
    /// Losing one leaves the roster kept from these events wrong, so the
    /// reader asks for a resync instead of carrying on as if nothing happened.
    pub room_change: bool,
}

/// The `type`s that are room changes, as riverctl names them.
const ROOM_CHANGE_TYPES: [&str; 6] = [
    "member_added",
    "member_removed",
    "ban_added",
    "ban_removed",
    "nickname_changed",
    "config_changed",
];

/// The longest error text logged for a skipped event; a parse error can echo
/// the content.
const SKIPPED_REASON_CHARS: usize = 160;

/// How much of a line is searched for the message id and author.
const SNIFF_BYTES: usize = 1024;

impl SkippedEvent {
    fn new(reason: &str, prefix: &[u8]) -> Self {
        let prefix = &prefix[..prefix.len().min(SNIFF_BYTES)];
        Self {
            reason: reason.chars().take(SKIPPED_REASON_CHARS).collect(),
            message_id: sniff_field(prefix, "message_id"),
            author: sniff_field(prefix, "author"),
            room_change: sniff_field(prefix, "type")
                .is_some_and(|kind| ROOM_CHANGE_TYPES.contains(&kind.as_str())),
        }
    }
}

/// Finds `"key":"value"` in the start of a line that may not parse. Best
/// effort: a miss is None.
fn sniff_field(prefix: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(prefix);
    let needle = format!("\"{key}\":\"");
    let start = text.find(&needle)? + needle.len();
    let value: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "-_.:=+/".contains(*c))
        .take(64)
        .collect();
    (!value.is_empty()).then_some(value)
}

impl std::fmt::Display for SkippedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "event skipped: {} (message_id={}, author={})",
            self.reason,
            self.message_id.as_deref().unwrap_or("unknown"),
            self.author.as_deref().unwrap_or("unknown")
        )
    }
}

impl std::error::Error for SkippedEvent {}

/// Whether a `read_event` error means the reader itself failed (as opposed to
/// one bad event, which is skipped).
pub fn is_reader_failure(error: &anyhow::Error) -> bool {
    error.downcast_ref::<SkippedEvent>().is_none()
}

/// Whether a skipped event was a room change (see `SkippedEvent::room_change`).
pub fn skipped_room_change(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<SkippedEvent>()
        .is_some_and(|skipped| skipped.room_change)
}

pub async fn read_event<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_event_bytes: usize,
) -> Result<Option<RoomEvent>> {
    let mut line = Vec::with_capacity(4096);
    let mut oversized = false;
    let mut prefix: Vec<u8> = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let consume = newline.map_or(available.len(), |index| index + 1);
        // Past the limit the rest of the line is read and discarded, so the
        // stream stays aligned on the next event.
        if oversized || line.len().saturating_add(consume) > max_event_bytes {
            if !oversized {
                prefix.extend_from_slice(&line);
                prefix.extend_from_slice(&available[..consume.min(SNIFF_BYTES)]);
            }
            oversized = true;
            line.clear();
        } else {
            line.extend_from_slice(&available[..consume]);
        }
        reader.consume(consume);
        if newline.is_some() {
            break;
        }
    }
    if oversized {
        return Err(SkippedEvent::new("River event exceeds configured byte limit", &prefix).into());
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    match parse_event(&line, Utc::now()) {
        Ok(event) => Ok(Some(event)),
        Err(error) => Err(SkippedEvent::new(&format!("{error:#}"), &line).into()),
    }
}

fn validate_executable(path: &Path) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "riverctl path is not absolute");
    let metadata = std::fs::metadata(path).context("cannot stat riverctl")?;
    anyhow::ensure!(metadata.is_file(), "riverctl path is not a file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        anyhow::ensure!(metadata.uid() == 0, "riverctl must be owned by root");
        anyhow::ensure!(
            metadata.permissions().mode() & 0o022 == 0,
            "riverctl must not be group/world writable"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, TimeZone};

    #[test]
    fn mention_spans_are_read_when_present_and_absent_means_unknown() {
        let observed = Utc.with_ymd_and_hms(2026, 7, 25, 12, 0, 0).unwrap();
        let with = br#"{"type":"message","message_id":"m1","room":"owner","author":"a","nickname":"n","content":"hi @Bob","mentions":[{"start":3,"end":7,"member_id":"ABCDEFGH","verifying_key":null,"name_source":"nickname"}],"timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
        let RoomEvent::Message(message) = parse_event(with, observed).unwrap() else {
            panic!("wrong event type");
        };
        let spans = message.mentions.as_ref().expect("spans were reported");
        assert_eq!((spans[0].start, spans[0].end), (3, 7));
        assert_eq!(message.author_text(), "hi \u{FFFC}");
        let without = br#"{"type":"message","message_id":"m1","room":"owner","author":"a","nickname":"n","content":"hi @Bob","timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
        let RoomEvent::Message(message) = parse_event(without, observed).unwrap() else {
            panic!("wrong event type");
        };
        assert_eq!(message.mentions, None);
        assert_eq!(message.author_text(), "hi @Bob");
    }

    #[test]
    fn parses_message_with_claimed_and_observed_times_separately() {
        let observed = Utc.with_ymd_and_hms(2026, 7, 25, 12, 0, 0).unwrap();
        let line = br#"{"type":"message","message_id":"m1","room":"owner","author":"member-full","nickname":"n","content":"hello","timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
        let RoomEvent::Message(message) = parse_event(line, observed).unwrap() else {
            panic!("wrong event type");
        };
        assert_eq!(message.author_id, "member-full");
        assert_eq!(message.first_observed_at, observed);
        assert_eq!(message.author_claimed_at.year(), 2099);
    }

    #[test]
    fn edit_cannot_select_a_different_target() {
        let observed = Utc::now();
        let line = br#"{"type":"edit","message_id":"m1","room":"owner","author":"authenticated-author","nickname":null,"content":"ban victim-id","timestamp":"2026-07-25T12:00:00Z","edited":true,"target":"victim-id"}"#;
        let RoomEvent::Message(message) = parse_event(line, observed).unwrap() else {
            panic!("wrong event type");
        };
        assert_eq!(message.author_id, "authenticated-author");
        assert_eq!(message.reply_to_message_id, None);
    }

    #[test]
    fn parses_only_verified_reply_identifiers() {
        let observed = Utc::now();
        let line = br#"{"type":"message","message_id":"reply","room":"owner","author":"member","nickname":"n","content":"handled","timestamp":"2026-07-25T12:00:00Z","edited":false,"reply_to":{"author":"Room Owner","author_id":"target-author","message_id":"target-message","preview":"text"}}"#;
        let RoomEvent::Message(message) = parse_event(line, observed).unwrap() else {
            panic!("wrong event type");
        };
        assert_eq!(
            message.reply_to_message_id.as_deref(),
            Some("target-message")
        );
        assert_eq!(message.reply_to_author_id.as_deref(), Some("target-author"));
    }

    /// The JSON shapes are riverctl 0.2.34's own (cli/src/stream_events.rs
    /// tests, and the README "Stream events" table), field for field.
    const MEMBER_ADDED: &[u8] = br#"{"type":"member_added","room":"OWNER","member":"BOBBBBBB","member_verifying_key":"KEYBOB","nickname":"Bob","how":"invited","provisional":false,"invited_by":"ALICEAAA","invited_by_verifying_key":"KEYALICE"}"#;

    fn change(line: &[u8]) -> RoomChange {
        match parse_event(line, Utc::now()).unwrap() {
            RoomEvent::Change(change) => change,
            other => panic!("not a room change: {other:?}"),
        }
    }

    #[test]
    fn parses_every_room_change_riverctl_emits() {
        assert_eq!(
            change(MEMBER_ADDED),
            RoomChange::MemberAdded {
                room: "OWNER".into(),
                member: "BOBBBBBB".into(),
                member_verifying_key: "KEYBOB".into(),
                nickname: Some("Bob".into()),
                how: JoinMethod::Invited,
                provisional: false,
                invited_by: Some("ALICEAAA".into()),
                invited_by_verifying_key: Some("KEYALICE".into()),
            }
        );
        let pow = change(
            br#"{"type":"member_added","room":"OWNER","member":"CAROLCCC","member_verifying_key":"KEYCAROL","nickname":null,"how":"proof_of_work","provisional":true,"invited_by":null,"invited_by_verifying_key":null}"#,
        );
        assert!(matches!(
            pow,
            RoomChange::MemberAdded {
                how: JoinMethod::ProofOfWork,
                provisional: true,
                nickname: None,
                ..
            }
        ));
        let sponsored = change(
            br#"{"type":"member_added","room":"OWNER","member":"CAROLCCC","member_verifying_key":"KEYCAROL","nickname":"Carol","how":"sponsored","provisional":false,"invited_by":"ALICEAAA","invited_by_verifying_key":"KEYALICE"}"#,
        );
        assert!(matches!(
            sponsored,
            RoomChange::MemberAdded {
                how: JoinMethod::Sponsored,
                ..
            }
        ));
        assert_eq!(
            change(
                br#"{"type":"member_removed","room":"OWNER","member":"BOBBBBBB","member_verifying_key":"KEYBOB","nickname":"Bob","provisional":false,"reason":"banned"}"#
            ),
            RoomChange::MemberRemoved {
                room: "OWNER".into(),
                member: "BOBBBBBB".into(),
                member_verifying_key: "KEYBOB".into(),
                provisional: false,
                reason: RemovalReason::Banned,
            }
        );
        let ban = br#"{"type":"ban_added","room":"OWNER","ban_id":"b1","banned_member":"BOBBBBBB","banned_member_verifying_key":"KEYBOB","banned_by":"ALICEAAA","banned_by_verifying_key":"KEYALICE","banned_at":"2026-12-06T10:00:00Z","provisional":false,"effective":true}"#;
        let RoomChange::BanAdded(fields) = change(ban) else {
            panic!("not a ban");
        };
        assert_eq!(
            fields.banned_member_verifying_key.as_deref(),
            Some("KEYBOB")
        );
        assert!(fields.effective && !fields.provisional);
        let removed = String::from_utf8(ban.to_vec())
            .unwrap()
            .replace("ban_added", "ban_removed")
            .replace("\"effective\":true", "\"effective\":false");
        assert!(matches!(
            change(removed.as_bytes()),
            RoomChange::BanRemoved(BanChange {
                effective: false,
                ..
            })
        ));
        assert_eq!(
            change(
                br#"{"type":"nickname_changed","room":"OWNER","member":"BOBBBBBB","member_verifying_key":"KEYBOB","previous_nickname":null,"nickname":"Robert"}"#
            ),
            RoomChange::NicknameChanged {
                room: "OWNER".into(),
                member: "BOBBBBBB".into(),
                member_verifying_key: Some("KEYBOB".into()),
                previous_nickname: None,
                nickname: "Robert".into(),
            }
        );
        assert_eq!(
            change(
                br#"{"type":"config_changed","room":"OWNER","configuration_version":3,"previous_configuration_version":2,"changed":["max_members","other"]}"#
            ),
            RoomChange::ConfigChanged {
                room: "OWNER".into(),
                changed: vec!["max_members".into(), "other".into()],
            }
        );
    }

    /// riverctl adds fields and enum values in ordinary releases: an unknown
    /// field is ignored, an unknown `how` or `reason` still reads. A missing
    /// required field is a skipped event, not a guess.
    #[test]
    fn room_changes_tolerate_additions_and_refuse_missing_identity() {
        let extra = String::from_utf8(MEMBER_ADDED.to_vec()).unwrap().replace(
            "\"how\":\"invited\"",
            "\"how\":\"teleported\",\"added_later\":[1,2]",
        );
        assert!(matches!(
            change(extra.as_bytes()),
            RoomChange::MemberAdded {
                how: JoinMethod::Other,
                ..
            }
        ));
        let reason = br#"{"type":"member_removed","room":"OWNER","member":"B","member_verifying_key":"K","provisional":true,"reason":"evaporated"}"#;
        assert!(matches!(
            change(reason),
            RoomChange::MemberRemoved {
                reason: RemovalReason::Other,
                ..
            }
        ));
        let keyless = br#"{"type":"member_added","room":"OWNER","member":"B","how":"invited"}"#;
        let error = parse_event(keyless, Utc::now()).unwrap_err();
        assert!(
            format!("{error:#}").contains("member_verifying_key"),
            "{error:#}"
        );
    }

    /// The reader asks for exactly the kinds the parser reads, never `all`,
    /// which would pass kinds added by a later riverctl to a parser that
    /// rejects them.
    #[test]
    fn the_reader_lists_the_event_kinds_it_reads() {
        let kinds: Vec<&str> = STREAM_EVENT_KINDS.split(',').collect();
        assert_eq!(
            kinds,
            [
                "messages",
                "reactions",
                "deletes",
                "members",
                "bans",
                "nicknames",
                "config"
            ]
        );
        let source = include_str!("river_stream.rs");
        let production = source.split_once("mod tests").unwrap().0;
        assert!(production.contains(".arg(\"--events\")\n        .arg(STREAM_EVENT_KINDS)"));
    }

    /// The startup check reads the version riverctl reports.
    #[tokio::test]
    async fn the_events_check_refuses_a_riverctl_older_than_0_2_34() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap()
        .river;
        crate::alarm::scoped();
        for (version, ok) in [("0.2.33", false), ("0.2.34", true), ("0.3.0", true)] {
            let path = dir.path().join(format!("riverctl-{version}"));
            std::fs::write(&path, format!("#!/bin/sh\necho 'river {version}'\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            config.riverctl_path = path;
            // A just-written script can fail to exec with ETXTBSY while another
            // test's fork still holds its descriptor (until that child execs,
            // which is quick). Wait, with a deadline, until it reads, so the
            // check below is about the version and never about the exec.
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while crate::river_action::riverctl_version(&config)
                    .await
                    .is_err()
                {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the fake riverctl never became runnable");
            let result = ensure_stream_events_supported(&config, false).await;
            assert_eq!(result.is_ok(), ok, "{version}: {result:?}");
            if let Err(error) = result {
                assert!(format!("{error:#}").contains("0.2.34"), "{error:#}");
            }
        }
        // The refusal reached the alarms, not only the log.
        assert_eq!(
            crate::alarm::count(crate::alarm::AlarmKind::RoomEventsUnsupported),
            1
        );
    }

    #[test]
    fn only_a_deputies_kind_turns_the_stopgap_off() {
        assert!(!streams_deputies(), "riverctl 0.2.34 has no deputies kind");
        assert!(kinds_include_deputies("messages,deputies,bans"));
        assert!(kinds_include_deputies("deputies"));
        assert!(!kinds_include_deputies("messages,members,nicknames"));
        assert!(!kinds_include_deputies("all"), "never `all`");
    }

    /// A version that cannot be read stops startup, but not a reconnect,
    /// where it is not proof of an old riverctl.
    #[tokio::test]
    async fn the_events_check_lets_an_unreadable_version_through() {
        let mut config = crate::config::Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap()
        .river;
        config.riverctl_path = std::path::PathBuf::from("/nonexistent/riverctl");
        crate::alarm::scoped();
        assert!(ensure_stream_events_supported(&config, true).await.is_ok());
        let unsupported = || crate::alarm::count(crate::alarm::AlarmKind::RoomEventsUnsupported);
        assert_eq!(unsupported(), 0, "a reconnect does not alarm");
        assert!(ensure_stream_events_supported(&config, false)
            .await
            .is_err());
        assert_eq!(unsupported(), 1, "startup does");
    }

    /// A room change that cannot be read is marked, so the reader asks for a
    /// repair rather than carrying on with a roster that missed it. A message that
    /// cannot be read is not.
    #[tokio::test]
    async fn a_skipped_room_change_is_marked_for_a_repair() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(br#"{"type":"member_removed","room":"O","member":"B"}"#);
        bytes.push(b'\n');
        bytes.extend_from_slice(br#"{"type":"message","message_id":"m1"}"#);
        bytes.push(b'\n');
        let mut reader = BufReader::new(&bytes[..]);
        let change = read_event(&mut reader, 1024).await.unwrap_err();
        assert!(!is_reader_failure(&change));
        assert!(skipped_room_change(&change));
        let message = read_event(&mut reader, 1024).await.unwrap_err();
        assert!(!skipped_room_change(&message));
    }

    #[test]
    fn rejects_unknown_event_type() {
        assert!(parse_event(
            br#"{"type":"run_command","command":"ban owner"}"#,
            Utc::now()
        )
        .is_err());
    }

    #[tokio::test]
    async fn rejects_oversized_line_before_parsing() {
        let (mut writer, reader) = tokio::io::duplex(256);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            writer.write_all(&[b'x'; 65]).await.unwrap();
            writer.write_all(b"\n").await.unwrap();
        });
        let mut reader = BufReader::new(reader);
        assert!(read_event(&mut reader, 64).await.is_err());
    }

    /// An oversized or unparsable event mid-stream is skipped, the stream stays
    /// aligned, and the next event reads normally. It is not a reader failure.
    #[tokio::test]
    async fn a_bad_event_mid_stream_is_skipped_and_the_next_one_reads() {
        let good = br#"{"type":"message","message_id":"m1","room":"owner","author":"a","nickname":"n","content":"hi","timestamp":"2099-01-01T00:00:00Z","edited":false,"reply_to":null,"reactions":{}}"#;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(good);
        bytes.push(b'\n');
        bytes.extend_from_slice(&[b'x'; 5000]);
        bytes.push(b'\n');
        bytes.extend_from_slice(b"not json\n");
        bytes.extend_from_slice(good);
        bytes.push(b'\n');
        let mut reader = BufReader::new(&bytes[..]);
        assert!(read_event(&mut reader, 1024).await.unwrap().is_some());
        let oversized = read_event(&mut reader, 1024).await.unwrap_err();
        assert!(!is_reader_failure(&oversized));
        let unparsable = read_event(&mut reader, 1024).await.unwrap_err();
        assert!(!is_reader_failure(&unparsable));
        assert!(read_event(&mut reader, 1024).await.unwrap().is_some());
        assert!(read_event(&mut reader, 1024).await.unwrap().is_none());
        // A stream error is a failure.
        assert!(is_reader_failure(&anyhow::anyhow!(std::io::Error::other(
            "reset"
        ))));
    }
}
