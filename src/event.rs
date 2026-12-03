use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedMessage {
    pub message_id: String,
    pub room_owner: String,
    pub author_id: String,
    pub nickname: String,
    pub content: String,
    /// Signed by the author but not a trustworthy rate-limit clock.
    pub author_claimed_at: DateTime<Utc>,
    /// Assigned and persisted on first local observation.
    pub first_observed_at: DateTime<Utc>,
    pub edited: bool,
    pub reply_to_message_id: Option<String>,
    pub reply_to_author_id: Option<String>,
    /// Where River filled a mention into `content`. `None` when River did not
    /// report mention spans, which is not the same as "no mentions"
    /// (`Some(vec![])`). Never serialised with the message: the state keeps it
    /// in its own table (`ModerationState`), so the stored message format is
    /// the one older binaries read.
    #[serde(skip)]
    pub mentions: Option<Vec<MentionSpan>>,
    /// The author's full verifying key, when River reported it. Kept with the
    /// spans (never serialised with the message) to tell which spans name the
    /// author.
    #[serde(skip)]
    pub author_verifying_key: Option<String>,
}

/// One mention in a message's `content`, as byte offsets into that string.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MentionSpan {
    pub start: usize,
    pub end: usize,
    #[serde(default)]
    pub member_id: String,
    #[serde(default)]
    pub verifying_key: Option<String>,
    /// `"nickname"` when the rendered name is the member's current public
    /// nickname, `"snapshot"` when it is text the message's author wrote.
    /// Absent (an older riverctl) is treated as not a nickname.
    #[serde(default)]
    pub name_source: Option<String>,
}

/// Logs, once per process, that a message arrived from River without mention
/// spans, so the deterministic rules judged it without masking anything.
pub fn note_missing_mentions_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static NOTED: AtomicBool = AtomicBool::new(false);
    if !NOTED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "a message arrived without mention spans (riverctl too old?); it is judged unmasked"
        );
    }
}

fn names_the_author(
    span: &MentionSpan,
    author_id: &str,
    author_verifying_key: Option<&str>,
) -> bool {
    match (span.verifying_key.as_deref(), author_verifying_key) {
        (Some(span_key), Some(author_key)) => span_key == author_key,
        (None, Some(_)) => false,
        (_, None) => span.member_id == author_id,
    }
}

/// Most spans honoured for one message; more than this is not a real message
/// (a mention token is longer than 14 bytes and content is capped), so the
/// spans are ignored.
const MAX_MENTION_SPANS: usize = 512;

/// Logs the first few rejected spans of the process, then goes quiet.
fn warn_limited(start: usize, end: usize, content_len: usize, why: &str) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static LOGGED: AtomicU32 = AtomicU32::new(0);
    if LOGGED.fetch_add(1, Ordering::Relaxed) < 20 {
        tracing::warn!(start, end, content_len, "ignoring mention span(s): {why}");
    }
}

/// Logs, once per process, a span that carries no `name_source`.
pub fn note_missing_name_source_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static NOTED: AtomicBool = AtomicBool::new(false);
    if !NOTED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "a mention span arrived without a name_source (riverctl too old?); it is judged as \
             the author's text"
        );
    }
}

/// `content` with the nickname text River filled in for other members replaced
/// by a fixed placeholder, and that replaced text.
///
/// Only a span whose `name_source` is `"nickname"` and whose member is not the
/// author is masked. A snapshot is text the author wrote; the author's own
/// nickname is judged as theirs. A span names the author when both verifying
/// keys are known and equal; when the author's key is unknown the member ids
/// are compared; a span with no key is a member who is not the author when the
/// author's key is known, else the ids are compared. `None`
/// spans leave the text as it is. A span that does not fit the text (out of
/// range, not on character boundaries, overlapping an earlier one), or more
/// than [`MAX_MENTION_SPANS`] spans, is left unmasked and logged.
fn mask(
    content: &str,
    mentions: Option<&[MentionSpan]>,
    author_id: &str,
    author_verifying_key: Option<&str>,
) -> (String, Vec<String>) {
    const PLACEHOLDER: char = '\u{FFFC}';
    let Some(mentions) = mentions else {
        return (content.to_owned(), Vec::new());
    };
    if mentions.len() > MAX_MENTION_SPANS {
        warn_limited(0, 0, content.len(), "too many spans");
        return (content.to_owned(), Vec::new());
    }
    let mut spans: Vec<&MentionSpan> = mentions
        .iter()
        .filter(|span| {
            span.name_source.as_deref() == Some("nickname")
                && !names_the_author(span, author_id, author_verifying_key)
        })
        .collect();
    spans.sort_by_key(|span| span.start);
    let mut out = String::with_capacity(content.len());
    let mut masked = Vec::new();
    let mut cursor = 0usize;
    for span in spans {
        let fits = span.start >= cursor
            && span.start < span.end
            && span.end <= content.len()
            && content.is_char_boundary(span.start)
            && content.is_char_boundary(span.end);
        if !fits {
            warn_limited(span.start, span.end, content.len(), "does not fit the text");
            continue;
        }
        out.push_str(&content[cursor..span.start]);
        out.push(PLACEHOLDER);
        // Without the `@`, so the text reads as the nickname was written.
        masked.push(
            content[span.start..span.end]
                .trim_start_matches('@')
                .to_owned(),
        );
        cursor = span.end;
    }
    out.push_str(&content[cursor..]);
    (out, masked)
}

/// The text the deterministic rules judge (see [`mask`]).
pub fn author_text(
    content: &str,
    mentions: Option<&[MentionSpan]>,
    author_id: &str,
    author_verifying_key: Option<&str>,
) -> String {
    mask(content, mentions, author_id, author_verifying_key).0
}

/// The text [`author_text`] masked, joined by newlines. It is not the author's
/// text, so no rule may act on it; a caller can still route the message to the
/// model when it looks like something a rule would act on.
pub fn masked_text(
    content: &str,
    mentions: Option<&[MentionSpan]>,
    author_id: &str,
    author_verifying_key: Option<&str>,
) -> String {
    mask(content, mentions, author_id, author_verifying_key)
        .1
        .join("\n")
}

impl VerifiedMessage {
    /// This message's content as the author wrote it (see [`author_text`]).
    pub fn author_text(&self) -> String {
        author_text(
            &self.content,
            self.mentions.as_deref(),
            &self.author_id,
            self.author_verifying_key.as_deref(),
        )
    }

    /// The text of this message that was masked out of `author_text`.
    pub fn masked_text(&self) -> String {
        masked_text(
            &self.content,
            self.mentions.as_deref(),
            &self.author_id,
            self.author_verifying_key.as_deref(),
        )
    }

    pub fn content_hash(&self) -> String {
        blake3::hash(self.content.as_bytes()).to_hex().to_string()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TemporalSignals {
    pub author_messages_10_seconds: u32,
    pub author_messages_1_minute: u32,
    pub author_messages_5_minutes: u32,
    pub milliseconds_since_author_previous: Option<u64>,
    pub exact_duplicate_count_5_minutes: u32,
    pub claimed_clock_skew_seconds: i64,
    /// The room reader stalled recently, so the counts above may be inflated.
    ///
    /// A stall compresses unrelated messages' observed timestamps together, so
    /// a member who posted three times across an hour can look like a burst.
    /// Two members were falsely flagged this way.
    ///
    /// This is told to the model rather than acted on in code. It used to be a
    /// filter on the model's ANSWER (`stall_should_suppress`), which worked
    /// only while flooding had a category of its own to recognise it by: once
    /// flooding folded into `abuse`, the same filter began discarding scam,
    /// malware, phishing and injection findings, because its other condition
    /// (`could_be_rate_driven`) is satisfied by two messages in a minute. The
    /// model is better placed to weigh "these numbers may be wrong" against
    /// what the message actually says than any rule reading a category label.
    #[serde(default)]
    pub counts_may_be_inflated: bool,
}

impl TemporalSignals {
    /// Whether a flooding finding on these signals could plausibly have been
    /// driven by the RATE counts rather than by the message's own content.
    ///
    /// The reconnect-backlog flag exists because a reader stall compresses
    /// unrelated messages' observed timestamps together, inflating these counts
    /// and producing rate-based flooding false positives. That reasoning only
    /// applies to a finding the counts could have caused.
    ///
    /// A single-message wall (a block of ASCII art or decorative characters that
    /// dominates the room display) is flooding on its content, and the prompt
    /// classifies it as such. Its evidence is the message itself, so unreliable
    /// timing is no reason to discard it.
    ///
    /// The lookback is deliberately SHORT. A reconnect's backlog is delivered
    /// at once, so a burst shows up in the 10-second and 1-minute counts; a 5-minute count instead picks up
    /// ordinary quiet-room spacing. Including it was measured to cost real
    /// cases: of the eight walls above, the 20:22 one carried
    /// `author_messages_5_minutes = 2` purely because the member had posted
    /// 3.3 minutes earlier, and stayed suppressed. Two more real walls
    /// had the same shape.
    ///
    /// Dropping it is safe against the case the guard exists for: all five
    /// `flooding` findings from the false-positive incident carried
    /// 10s = 1m = 5m = 9, so the two short counts still suppress them with a
    /// wide margin. Across all history every one of the 56 severe flooding
    /// findings is inflated on the short counts too.
    ///
    /// `exact_duplicate_count_5_minutes` is kept despite its 5-minute window:
    /// a stall CAN inflate it, and the trade is accepted knowingly -- it means
    /// a member posting the identical wall twice inside five minutes stays
    /// suppressed, which is the most obviously actionable case. Revisit it with
    /// the backlog triggers, not on its own.
    pub fn could_be_rate_driven(&self) -> bool {
        self.author_messages_10_seconds > 1
            || self.author_messages_1_minute > 1
            || self.exact_duplicate_count_5_minutes > 0
    }
}

pub fn temporal_signals(current: &VerifiedMessage, history: &[VerifiedMessage]) -> TemporalSignals {
    let same_author = history.iter().filter(|m| m.author_id == current.author_id);
    let mut in_10s = 1u32;
    let mut in_1m = 1u32;
    let mut in_5m = 1u32;
    let mut duplicates = 0u32;
    let mut previous_gap = None;
    let mut newest_prior: Option<DateTime<Utc>> = None;

    for message in same_author {
        let age = current
            .first_observed_at
            .signed_duration_since(message.first_observed_at);
        if age.num_milliseconds() < 0 {
            continue;
        }
        if age.num_seconds() <= 10 {
            in_10s = in_10s.saturating_add(1);
        }
        if age.num_seconds() <= 60 {
            in_1m = in_1m.saturating_add(1);
        }
        if age.num_seconds() <= 300 {
            in_5m = in_5m.saturating_add(1);
            if message.content_hash() == current.content_hash() {
                duplicates = duplicates.saturating_add(1);
            }
        }
        if newest_prior.is_none_or(|value| message.first_observed_at > value) {
            newest_prior = Some(message.first_observed_at);
        }
    }

    if let Some(previous) = newest_prior {
        previous_gap = current
            .first_observed_at
            .signed_duration_since(previous)
            .num_milliseconds()
            .try_into()
            .ok();
    }

    TemporalSignals {
        author_messages_10_seconds: in_10s,
        author_messages_1_minute: in_1m,
        author_messages_5_minutes: in_5m,
        milliseconds_since_author_previous: previous_gap,
        // Set by the caller, which is where the reconnect decision is made.
        counts_may_be_inflated: false,
        exact_duplicate_count_5_minutes: duplicates,
        claimed_clock_skew_seconds: current
            .author_claimed_at
            .signed_duration_since(current.first_observed_at)
            .num_seconds(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn message(id: &str, claimed: DateTime<Utc>, observed: DateTime<Utc>) -> VerifiedMessage {
        VerifiedMessage {
            message_id: id.into(),
            room_owner: "owner".into(),
            author_id: "author".into(),
            nickname: "nick".into(),
            content: "ordinary-looking message".into(),
            author_claimed_at: claimed,
            first_observed_at: observed,
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    /// Covers the gate itself, not just its predicate.
    ///
    /// A stall makes the model DOUBT the counts; it does not delete its answer.
    ///
    /// This replaces `the_stall_gate_suppresses_only_rate_driven_flooding_during_a_stall`
    /// and `a_single_message_wall_is_not_rate_driven`, which pinned a filter on
    /// the model's OUTPUT (`stall_should_suppress`). That filter recognised a
    /// rate-driven finding by its category, so it stopped working the moment
    /// flooding folded into `abuse`: its other condition, `could_be_rate_driven`,
    /// is satisfied by two messages in a minute, so it began silently converting
    /// scam, malware, phishing and injection findings to `allow`.
    ///
    /// What the two old tests were really protecting is preserved, and is now
    /// the model's to weigh:
    ///
    /// * A catch-up burst inflated the counts and two members were
    ///   falsely flagged. The flag is what tells the model not to trust them.
    /// * Eight ASCII-art walls were each dropped, because the
    ///   filter discarded every flooding finding during a stall even though all
    ///   eight carried rate counts of exactly 1 and were findings about
    ///   CONTENT. Nothing is dropped now, so a wall survives a stall.
    ///
    /// The code-level guarantee left is narrow and this is it: the flag must
    /// carry the reconnect-backlog decision, and must reach the payload the model
    /// actually reads. A flag that never reaches the model is worse than no
    /// flag, because the reason for deleting the filter was that the model
    /// would be told instead.
    #[test]
    fn a_stall_marks_the_counts_in_the_payload_the_model_reads() {
        let mut signals = TemporalSignals {
            author_messages_10_seconds: 9,
            author_messages_1_minute: 9,
            author_messages_5_minutes: 9,
            milliseconds_since_author_previous: Some(300),
            exact_duplicate_count_5_minutes: 0,
            claimed_clock_skew_seconds: 0,
            counts_may_be_inflated: false,
        };

        let clean = serde_json::to_value(&signals).expect("signals serialize");
        assert_eq!(
            clean["counts_may_be_inflated"], false,
            "with no stall the model must be told the counts are trustworthy"
        );

        signals.counts_may_be_inflated = true;
        let stalled = serde_json::to_value(&signals).expect("signals serialize");
        assert_eq!(
            stalled["counts_may_be_inflated"], true,
            "the doubt must be visible in the JSON, not just in Rust"
        );

        // And the prompt has to say what the field means, or it is inert.
        assert!(
            crate::classifier::classifier_instructions().contains("counts_may_be_inflated"),
            "the model is sent a field the prompt never explains"
        );
    }

    #[test]
    fn burst_uses_observation_time_not_attacker_clock() {
        let now = Utc::now();
        let history = vec![
            message("1", now - Duration::days(30), now - Duration::seconds(2)),
            message("2", now + Duration::days(30), now - Duration::seconds(1)),
        ];
        let current = message("3", now + Duration::days(365), now);
        let signals = temporal_signals(&current, &history);
        assert_eq!(signals.author_messages_10_seconds, 3);
        assert_eq!(signals.milliseconds_since_author_previous, Some(1_000));
        assert!(signals.claimed_clock_skew_seconds > 31_000_000);
    }
}

#[cfg(test)]
mod author_text_tests {
    use super::*;

    fn span(start: usize, end: usize, source: Option<&str>, member: &str) -> MentionSpan {
        MentionSpan {
            start,
            end,
            member_id: member.into(),
            verifying_key: None,
            name_source: source.map(str::to_owned),
        }
    }

    fn nick(start: usize, end: usize) -> MentionSpan {
        span(start, end, Some("nickname"), "OTHER000")
    }

    #[test]
    fn nickname_spans_are_replaced_including_multibyte_names() {
        let content = "h\u{e9} @Zo\u{eb} and @Bob!";
        let first = content.find("@Zo").unwrap();
        let second = content.find("@Bob").unwrap();
        let spans = [
            nick(first, first + "@Zo\u{eb}".len()),
            nick(second, second + 4),
        ];
        assert_eq!(
            author_text(content, Some(&spans), "AUTHOR00", None),
            "h\u{e9} \u{FFFC} and \u{FFFC}!"
        );
    }

    #[test]
    fn only_nickname_spans_of_other_members_are_masked() {
        let content = "x @abc y";
        // A snapshot is text the author wrote; a missing source is unknown.
        for source in [Some("snapshot"), None, Some("other")] {
            assert_eq!(
                author_text(
                    content,
                    Some(&[span(2, 6, source, "OTHER000")]),
                    "AUTHOR00",
                    None
                ),
                content,
                "{source:?}"
            );
        }
        // The author's own nickname is judged as theirs.
        assert_eq!(
            author_text(
                content,
                Some(&[MentionSpan {
                    verifying_key: Some("K1".into()),
                    ..span(2, 6, Some("nickname"), "AUTHOR00")
                }]),
                "AUTHOR00",
                None
            ),
            content
        );
        assert_eq!(
            author_text(content, Some(&[nick(2, 6)]), "AUTHOR00", None),
            "x \u{FFFC} y"
        );
    }

    #[test]
    fn the_author_is_recognised_by_key_when_known_else_by_member_id() {
        let keyed = |key: Option<&str>, member: &str| MentionSpan {
            verifying_key: key.map(str::to_owned),
            ..span(2, 6, Some("nickname"), member)
        };
        let content = "x @abc y";
        let masked = "x \u{FFFC} y";
        let judge = |span: MentionSpan, author_key: Option<&str>| {
            author_text(content, Some(&[span]), "AUTHOR00", author_key)
        };
        // Both keys known: the keys decide, whatever the ids say.
        assert_eq!(judge(keyed(Some("K1"), "AUTHOR00"), Some("K2")), masked);
        assert_eq!(judge(keyed(Some("K1"), "OTHER000"), Some("K1")), content);
        // Author key unknown: member ids decide.
        assert_eq!(judge(keyed(Some("K1"), "AUTHOR00"), None), content);
        assert_eq!(judge(keyed(Some("K1"), "OTHER000"), None), masked);
        // A span with no key is not the author, even with the author's id.
        assert_eq!(judge(keyed(None, "AUTHOR00"), Some("K1")), masked);
    }

    #[test]
    fn both_keys_unknown_compares_member_ids() {
        let judge = |member: &str| {
            author_text(
                "x @abc y",
                Some(&[span(2, 6, Some("nickname"), member)]),
                "AUTHOR00",
                None,
            )
        };
        assert_eq!(judge("AUTHOR00"), "x @abc y");
        assert_eq!(judge("OTHER000"), "x \u{FFFC} y");
    }

    #[test]
    fn more_than_the_cap_of_spans_masks_nothing() {
        let content = "@a".repeat(MAX_MENTION_SPANS + 1);
        let spans: Vec<MentionSpan> = (0..=MAX_MENTION_SPANS)
            .map(|i| nick(i * 2, i * 2 + 2))
            .collect();
        assert_eq!(spans.len(), 513);
        assert_eq!(author_text(&content, Some(&spans), "A", None), content);
        assert_eq!(masked_text(&content, Some(&spans), "A", None), "");
        // At the cap they are honoured.
        let spans = &spans[..MAX_MENTION_SPANS];
        assert!(author_text(&content, Some(spans), "A", None).contains('\u{FFFC}'));
    }

    #[test]
    fn masked_pieces_drop_the_leading_at() {
        assert_eq!(
            masked_text("x @child porn y", Some(&[nick(2, 13)]), "A", None),
            "child porn"
        );
    }

    #[test]
    fn unreported_spans_leave_the_text_and_bad_spans_are_ignored() {
        assert_eq!(author_text("hi @x", None, "A", None), "hi @x");
        let content = "caf\u{e9} @x";
        // Out of range, inside a character, backwards and zero-length spans.
        for bad in [nick(0, 99), nick(4, 5), nick(5, 3), nick(6, 6)] {
            assert_eq!(author_text(content, Some(&[bad]), "A", None), content);
        }
        // Overlapping spans: the second is ignored.
        assert_eq!(
            author_text(content, Some(&[nick(6, 8), nick(7, 8)]), "A", None),
            "caf\u{e9} \u{FFFC}"
        );
    }

    #[test]
    fn adjacent_unsorted_and_equal_start_spans() {
        let content = "@a@b@c";
        // Unsorted input is handled in order of position.
        let spans = [nick(4, 6), nick(0, 2), nick(2, 4)];
        assert_eq!(
            author_text(content, Some(&spans), "A", None),
            "\u{FFFC}\u{FFFC}\u{FFFC}"
        );
        // Equal starts: one span is masked, the other is ignored.
        assert_eq!(
            author_text(content, Some(&[nick(0, 2), nick(0, 4)]), "A", None),
            format!("\u{FFFC}{}", &content[2..])
        );
    }

    #[test]
    fn text_around_a_mask_is_still_judged() {
        // `![@Bob](u)`: the span covers only `@Bob`.
        let content = "![@Bob](u)";
        let masked = author_text(content, Some(&[nick(2, 6)]), "A", None);
        assert_eq!(masked, "![\u{FFFC}](u)");
    }
}
