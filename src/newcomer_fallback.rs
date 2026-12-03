//! The zero-cost rule that stands in for the model when the newcomer
//! classification budget is spent.
//!
//! It reads only the signals the service already computes for every message
//! (`TemporalSignals`), makes no model call, and applies to PROVISIONAL authors
//! only (the caller decides that). It can only say "ban": a provisional member
//! has no standing to lose, and the provisional ban budget bounds how often it
//! can act. Anything it does not flag is left unmoderated, which is the same
//! as before the budget ran out, so the rule is strictly an addition.
//!
//! It is deliberately blunt. It looks at how a key posts, never at what it
//! says, so it cannot be steered by wording and cannot misjudge an honest
//! newcomer who writes one message.

use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::{config::NewcomerLimits, event::VerifiedMessage};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    /// Too many messages in 10 seconds.
    Burst10Seconds,
    /// The same text posted again and again.
    DuplicateText,
    /// The author's name is exactly a protected identity's.
    ProtectedName,
}

impl FallbackReason {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Burst10Seconds => "message rate over the 10-second newcomer threshold",
            Self::DuplicateText => "repeated identical text over the newcomer threshold",
            Self::ProtectedName => {
                "provisional member wearing the exact name of a protected identity"
            }
        }
    }
}

/// Why there is no model verdict. An outage gets higher burst thresholds: a
/// real newcomer typing short lines must not be removed because a provider is
/// down, whereas a spent budget says nothing about the newcomer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    BudgetSpent,
    ModelFailure,
}

/// An author's recent message counts, computed from the stored message list
/// (unique message ids, never `TemporalSignals`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Messages in the last 10 s, counting the current one.
    pub in_10_seconds: u32,
    /// Messages in the last minute, counting the current one.
    pub in_1_minute: u32,
    /// Earlier exact copies of the current text in the last 5 minutes.
    pub duplicates: u32,
}

/// Count `current`'s author's messages in `context`, by the bot's OWN
/// observation times and unique message ids. Claimed times are never used:
/// River puts no bound on how far back a sender may claim, so anything keyed
/// on them is evaded by claiming old times. Cost of that choice: if a reader
/// catch-up delivers four or more messages of one provisional author at once
/// while the model also has no verdict, they look like a burst.
pub fn count_author_messages(current: &VerifiedMessage, context: &[VerifiedMessage]) -> Counts {
    let mut seen = HashSet::new();
    let mut counts = Counts {
        in_10_seconds: 1,
        in_1_minute: 1,
        duplicates: 0,
    };
    let current_hash = current.content_hash();
    for message in context {
        if message.author_id != current.author_id
            || message.message_id == current.message_id
            || !seen.insert(message.message_id.as_str())
        {
            continue;
        }
        let observed = current
            .first_observed_at
            .signed_duration_since(message.first_observed_at)
            .num_milliseconds();
        if observed < 0 {
            continue;
        }
        if observed <= 10_000 {
            counts.in_10_seconds += 1;
        }
        if observed <= 60_000 {
            counts.in_1_minute += 1;
        }
        if observed <= 300_000 && message.content_hash() == current_hash {
            counts.duplicates += 1;
        }
    }
    counts
}

/// What the rule looks at.
pub struct FallbackInput<'a> {
    pub counts: Counts,
    /// The message text, used only for its length (never its meaning).
    pub content: &'a str,
    /// The author's name is exactly a protected identity's.
    pub name_is_protected_identity: bool,
    pub cause: Cause,
}

/// Whether a provisional author's message crosses a fallback threshold.
///
/// Repeated text only counts when it is long enough to be a message rather
/// than a greeting ("hi", "?"), and when the copies came close together (at
/// least three messages within a minute); a newcomer who re-sends a sentence
/// because the first did not appear to go through is not a flood.
pub fn fallback_reason(input: &FallbackInput, limits: &NewcomerLimits) -> Option<FallbackReason> {
    if input.name_is_protected_identity {
        return Some(FallbackReason::ProtectedName);
    }
    let counts = input.counts;
    if counts.duplicates >= limits.fallback_duplicates_5_minutes
        && counts.in_1_minute >= 3
        && input.content.trim().chars().count() >= limits.fallback_duplicate_min_chars as usize
    {
        return Some(FallbackReason::DuplicateText);
    }
    let ten = match input.cause {
        Cause::BudgetSpent => limits.fallback_messages_10_seconds,
        Cause::ModelFailure => limits.fallback_outage_messages_10_seconds,
    };
    // Only the 10-second rule counts bursts. A one-minute rule cannot be
    // reliably evaluated: the stored context holds about nine messages per
    // author, so against several interleaved keys it never fires.
    if counts.in_10_seconds >= ten {
        return Some(FallbackReason::Burst10Seconds);
    }
    None
}

/// Bounds on removals made by the fallback, in memory (a restart forgets,
/// which only ever allows a few more).
///
/// - At most N removals an hour while the model is failing. A slot is RESERVED
///   before the ban is awaited, so authors removed concurrently cannot
///   overshoot, and refunded unless the ban happened.
/// - One removal at a time per author, so an author's messages that are in
///   flight while the first removes them do nothing.
#[derive(Default)]
pub struct FallbackBanLimiter {
    times: Mutex<VecDeque<Instant>>,
    removing: Mutex<HashSet<String>>,
}

impl FallbackBanLimiter {
    fn prune(times: &mut VecDeque<Instant>, now: Instant) {
        while times
            .front()
            .is_some_and(|first| now.duration_since(*first) >= Duration::from_secs(3600))
        {
            times.pop_front();
        }
    }

    /// Take a slot if one is free. Pass the result to `refund` if the removal
    /// does not happen.
    pub fn reserve(&self, per_hour: u32) -> Option<Instant> {
        let mut times = self.times.lock().ok()?;
        let now = Instant::now();
        Self::prune(&mut times, now);
        if times.len() >= per_hour as usize {
            return None;
        }
        // Distinct even when two reservations share a clock tick.
        let slot = times
            .back()
            .map_or(now, |last| now.max(*last + Duration::from_nanos(1)));
        times.push_back(slot);
        Some(slot)
    }

    pub fn refund(&self, slot: Instant) {
        if let Ok(mut times) = self.times.lock() {
            if let Some(position) = times.iter().position(|taken| *taken == slot) {
                times.remove(position);
            }
        }
    }

    /// Whether this call is the one removing `author` right now.
    pub fn begin_removal(&self, author: &str) -> bool {
        self.removing
            .lock()
            .map(|mut removing| removing.insert(author.to_owned()))
            .unwrap_or(false)
    }

    pub fn end_removal(&self, author: &str) {
        if let Ok(mut removing) = self.removing.lock() {
            removing.remove(author);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration as D, Utc};

    const LONG: &str = "check out my great offer today";

    fn message(id: &str, observed: DateTime<Utc>, text: &str) -> VerifiedMessage {
        VerifiedMessage {
            message_id: id.into(),
            room_owner: "room".into(),
            author_id: "AUTHOR".into(),
            nickname: "n".into(),
            content: text.into(),
            author_claimed_at: observed - D::days(30),
            first_observed_at: observed,
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    fn counts(ten: u32, minute: u32, dups: u32) -> Counts {
        Counts {
            in_10_seconds: ten,
            in_1_minute: minute,
            duplicates: dups,
        }
    }

    fn reason(c: Counts, content: &str, cause: Cause) -> Option<FallbackReason> {
        fallback_reason(
            &FallbackInput {
                counts: c,
                content,
                name_is_protected_identity: false,
                cause,
            },
            &NewcomerLimits::default(),
        )
    }

    #[test]
    fn an_ordinary_newcomer_is_left_alone() {
        assert_eq!(reason(counts(1, 1, 0), LONG, Cause::BudgetSpent), None);
        assert_eq!(reason(counts(3, 7, 1), LONG, Cause::BudgetSpent), None);
    }

    #[test]
    fn each_threshold_trips_exactly_at_its_value() {
        let spent = Cause::BudgetSpent;
        assert_eq!(
            reason(counts(4, 4, 0), LONG, spent),
            Some(FallbackReason::Burst10Seconds)
        );
        assert_eq!(
            reason(counts(3, 30, 0), LONG, spent),
            None,
            "no one-minute rule"
        );
        assert_eq!(
            reason(counts(1, 3, 2), LONG, spent),
            Some(FallbackReason::DuplicateText)
        );
        assert_eq!(reason(counts(1, 3, 1), LONG, spent), None);
    }

    /// An outage is not the newcomer's doing: the burst threshold is higher.
    #[test]
    fn an_outage_uses_a_higher_burst_threshold() {
        let out = Cause::ModelFailure;
        assert_eq!(reason(counts(4, 4, 0), LONG, out), None);
        assert_eq!(reason(counts(5, 5, 0), LONG, out), None);
        assert_eq!(
            reason(counts(6, 6, 0), LONG, out),
            Some(FallbackReason::Burst10Seconds)
        );
    }

    #[test]
    fn short_or_isolated_repeats_are_not_spam() {
        for greeting in ["hi", "?", "hello?", "  ok  "] {
            assert_eq!(
                reason(counts(1, 3, 5), greeting, Cause::BudgetSpent),
                None,
                "{greeting:?}"
            );
        }
        assert_eq!(reason(counts(1, 2, 2), LONG, Cause::BudgetSpent), None);
    }

    #[test]
    fn a_protected_name_is_enough_on_its_own() {
        let input = FallbackInput {
            counts: counts(1, 1, 0),
            content: "hello",
            name_is_protected_identity: true,
            cause: Cause::ModelFailure,
        };
        assert_eq!(
            fallback_reason(&input, &NewcomerLimits::default()),
            Some(FallbackReason::ProtectedName)
        );
    }

    /// Claimed times play no part: a flood claiming a month-old time counts
    /// like any other.
    #[test]
    fn forged_claimed_times_do_not_hide_a_flood() {
        let t = Utc::now();
        let ctx: Vec<_> = (0..3)
            .map(|i| {
                let mut m = message(&format!("m{i}"), t + D::seconds(i), LONG);
                m.author_claimed_at = t - D::days(40 * (i + 1));
                m
            })
            .collect();
        let current = message("m3", t + D::seconds(3), LONG);
        let c = count_author_messages(&current, &ctx);
        assert_eq!((c.in_10_seconds, c.duplicates), (4, 3));
    }

    /// One message listed twice is one message, and other authors' messages
    /// are not counted.
    #[test]
    fn counts_use_unique_message_ids_of_the_same_author() {
        let t = Utc::now();
        let a = message("a", t, LONG);
        let mut other = message("b", t, LONG);
        other.author_id = "SOMEONE".into();
        let ctx = vec![a.clone(), a, other];
        let current = message("c", t + D::seconds(1), LONG);
        let c = count_author_messages(&current, &ctx);
        assert_eq!((c.in_10_seconds, c.duplicates), (2, 1));
    }

    #[test]
    fn a_reserved_slot_counts_at_once_and_a_refund_frees_it() {
        let limiter = FallbackBanLimiter::default();
        let first = limiter.reserve(2).unwrap();
        let _second = limiter.reserve(2).unwrap();
        assert!(
            limiter.reserve(2).is_none(),
            "reserved slots count immediately"
        );
        limiter.refund(first);
        assert!(limiter.reserve(2).is_some());
    }

    #[test]
    fn one_removal_at_a_time_per_author() {
        let limiter = FallbackBanLimiter::default();
        assert!(limiter.begin_removal("A"));
        assert!(!limiter.begin_removal("A"));
        assert!(limiter.begin_removal("B"));
        limiter.end_removal("A");
        assert!(limiter.begin_removal("A"));
    }
}
