//! Operator alarms for the conditions under which the moderator silently stops
//! protecting the room: dropped events, exhausted model or ban budgets, and a
//! failed ban. Each alarm is logged at ERROR, appended to a dedicated JSONL
//! record, and counted. The counters are included in the periodic status line
//! and mirrored to a small JSON file beside the record.
//!
//! The bot has no other operator alert channel, so the alarm record is what an
//! external check should watch. Alarms are rate limited per kind so that the
//! failure being reported cannot also flood the journal: every occurrence is
//! counted, only the first in each window is written.

use std::{
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmKind {
    /// The event queue was full and an event was dropped unmoderated.
    DroppedEvent,
    /// After a reconnect, the messages replayed did not reach back to any seen
    /// before: some posted while the connection was down may never be judged.
    MessagesMaybeMissed,
    /// The model spend budget refused a call.
    ModelBudgetExhausted,
    /// A model request-rate limit (hourly or per-author) refused a call.
    ModelRateLimited,
    /// The ban budget refused a ban.
    BanBudgetExhausted,
    /// riverctl failed on the ban path.
    RiverctlBanFailure,
    /// riverctl reported the room did not keep a ban.
    BanNotRetained,
    /// The ban landed on a different list than the roster predicted.
    BanKindMismatch,
    /// The room cannot hold provisional bans (`max_provisional_bans` is 0).
    ProvisionalBansDisabled,
    /// A provisional member sent a message dated ahead of the clock.
    FutureDatedNewcomer,
    /// The newcomer classification budget is spent. Provisional authors are no
    /// longer screened by the model; the zero-cost fallback rule is all that
    /// is protecting the room from them. The room is NOT locked.
    NewcomerBudgetExhausted,
    /// The zero-cost fallback banned a provisional author.
    NewcomerFallbackBan,
    /// A model call failed for a reason other than the budget (timeout, 5xx,
    /// 429). Raised on the first failure (for the second opinion on a warning
    /// or ban, once its retries have failed too), before any fallback ban, so
    /// an outage is heard about by itself.
    ModelCallFailing,
    /// A model call worked again after `ModelCallFailing`.
    ModelCallRecovered,
    /// The hourly fallback ban cap was reached while the model is failing: the
    /// fallback removes nobody until the hour passes. Always written (never
    /// swallowed by the per-kind rate limit), and its own kind so it cannot
    /// be hidden behind another alarm.
    FallbackBanCapReached,
    /// A decision record could not be written; the fallback then removes
    /// nobody (nothing is removed without its record).
    DecisionAuditWriteFailed,
    /// A severe first-pass decision (a warning or ban) stood because its
    /// second opinion could not be obtained, even after the retries. The
    /// decision is recorded as unconfirmed.
    SecondOpinionUnconfirmed,
    /// A newcomer's ban was decided on the first model's word alone, because the
    /// second opinion could not be obtained. A human should check it: River has
    /// no unban. Every one is written; the hook keeps its per-kind interval,
    /// because anyone can make new identities.
    UnconfirmedBan,
    /// An unconfirmed ban of a full member was reduced to a warning. Unlike
    /// every other kind, the hook runs for EVERY event ([`Alarms::raise_each`]);
    /// the hook only spools, and its consumer does the limiting and batching.
    FullMemberBanReduced,
    /// Several members invited by one inviter have been banned by the bot. An
    /// alert for a human to consider the inviter; nothing is done to them.
    InviterBansThreshold,
    /// A judgment of a message could not be written. The member's message then
    /// counts as unjudged and blocks their sponsorship.
    JudgmentWriteFailed,
    /// Sponsorship calls have failed several times in a row.
    SponsorFailing,
    /// A sponsorship the bot recorded did not take effect: the member is still
    /// provisional an hour later.
    SponsorNotApplied,
    /// A ban was refused because it would take invitees the bot may not take
    /// (outside the cascade window, or a deputy or protected member below).
    CascadeBanRefused,
    /// A banned key came back as a full member invited through a member the bot
    /// sponsored; its abuse record was kept.
    BannedKeyReinvitedBySponsored,
    /// A full member the bot banned before is in the room, with no ban on the
    /// room's list, and is up for moderation again, and the bot cannot tell whether
    /// someone let them back in on purpose. It does not ban them; a human must.
    ReturnedMemberNotBanned,
    /// A configured protected or service id or key does not match the room: no
    /// row for it, a label listed under more than one key, or a pinned key that
    /// is not listed. The identity stays protected.
    ConfiguredIdentityMismatch,
    /// A message under a pinned id was signed by a different key (a look-alike,
    /// or the member re-keyed). Its own kind, so a flood of them cannot
    /// rate-limit the `ConfiguredIdentityMismatch` alarms away.
    PinnedKeyContradicted,
    /// A message arrived with no author key. Standing is granted by key, so
    /// every such author is treated as having none; riverctl is probably older
    /// than 0.2.14.
    AuthorKeyMissing,
    /// The first full roster read listed no label under exactly one key, so no
    /// label record can be adopted by a key yet. Established members are
    /// treated as newcomers until `extend-snapshot` is run against a roster
    /// that lists keys.
    RosterSnapshotEmpty,
    /// The sponsor identity could not be verified at startup. Sponsorship is
    /// disabled for this run; moderation continues.
    SponsorIdentityFailed,
    /// Sponsorship is enabled but riverctl does not report inviter keys, so it
    /// refuses to sponsor.
    SponsorNoInviteData,
    /// A ban was refused because its target cannot be named: the label is shared
    /// by two keys and the message carries no author key.
    BanTargetAmbiguous,
    /// A flagged-link deadline could not read the signing key of its message for
    /// over an hour past the deadline and was given up: the notice was withdrawn.
    DeadlineKeyUnreadable,
    /// The notice asking a member to take something down could not be posted in
    /// several tries. The offence was dropped and nobody was removed.
    FirstNoticeUndelivered,
    /// riverctl refused a ban on a safety precondition (the member has
    /// invitees of their own, or is a deputy). Nothing changed in the room; the
    /// claim was released and the member is not retried for a cooldown. Only a
    /// human, or a permitted cascade, can remove such a member.
    BanRefusedPrecondition,
    /// The installed riverctl cannot stream room events (`message stream
    /// --events`), so the roster cannot be kept. The service stops.
    RoomEventsUnsupported,
    /// Reloading the roster after the reader (re)connected failed. Room events
    /// are applied to the last good roster until a retry succeeds.
    RosterResyncFailed,
    /// A room-change pass (retraction, re-ban, sponsor sweep) failed, most
    /// likely on a panic. It is retried on the pass's backoff.
    RosterPassesStopped,
    /// gkapi's invite files could not be read for a while. Nobody invited from a
    /// blocked address is removed meanwhile.
    InviteListsUnreadable,
    /// The bans for invites from blocked addresses reached their hourly limit.
    /// The rest wait. A wrong blocklist entry looks the same as an attack.
    InviteBanCapReached,
    /// The roster task stopped, most likely on a panic. The service exits
    /// non-zero so it restarts with a fresh roster.
    RosterTaskStopped,
}

#[derive(Default)]
struct Inner {
    counts: BTreeMap<AlarmKind, u64>,
    last_written: BTreeMap<AlarmKind, Instant>,
    interval: Option<Duration>,
    sink: Option<PathBuf>,
    hook: Option<PathBuf>,
    /// When the hook last ran for each kind. Separate from `last_written`
    /// because `record` always writes, and a message an attacker can send at
    /// will must not be able to spawn a process per message.
    last_hooked: BTreeMap<AlarmKind, Instant>,
    /// `ModelCallFailing` was raised and no call has worked since.
    model_failing: bool,
    /// The current outage's alarm has reached the hook.
    outage_hooked: bool,
    /// Bumped by every working call, so a failure that raced a success cannot
    /// mark the NEXT outage as already hooked.
    outage_epoch: u64,
    /// When each `(kind, key)` passed to `raise_keyed` was last written.
    keyed: BTreeMap<(AlarmKind, String), Instant>,
    /// The hook threads started, so a test can wait for them instead of
    /// sleeping on a clock.
    #[cfg(test)]
    hook_threads: Vec<std::thread::JoinHandle<bool>>,
}

/// Most `(kind, key)` entries `raise_keyed` remembers at once.
const MAX_KEYED: usize = 10_000;

/// Longest an alarm hook may run before it is killed.
const HOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// One set of alarm counters and its rate limiter. The process uses the global
/// instance through [`raise`]; tests build their own.
pub struct Alarms {
    inner: Mutex<Inner>,
}

impl Alarms {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Set the minimum time between two written alarms of one kind and the
    /// JSONL record they are appended to (`None` writes only the log line).
    pub fn configure(&self, interval: Duration, sink: Option<PathBuf>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.interval = Some(interval);
            inner.sink = sink;
        }
    }

    /// Set the executable run for every alarm that is written. See
    /// `PolicyConfig::alarm_hook`.
    pub fn set_hook(&self, hook: Option<PathBuf>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.hook = hook;
        }
    }

    /// A model call failed. The first failure of an outage is written; later
    /// ones are counted only, except that while the outage has not yet reached
    /// the hook (the per-kind hook interval was still running from an earlier
    /// outage) each failure tries again through the rate-limited path. The next
    /// working call ends the outage (`model_call_succeeded`).
    pub fn model_call_failed(&self, detail: &str) {
        let kind = AlarmKind::ModelCallFailing;
        let (failing, hooked, epoch) = self
            .inner
            .lock()
            .map(|inner| (inner.model_failing, inner.outage_hooked, inner.outage_epoch))
            .unwrap_or((false, false, 0));
        if failing && hooked {
            self.bump(kind);
            return;
        }
        let (written, _, handled) = self.emit_full(kind, detail, !failing, false, false);
        if written && handled {
            if let Ok(mut inner) = self.inner.lock() {
                // Only if no call worked meanwhile: that ended this outage.
                if inner.outage_epoch == epoch {
                    inner.outage_hooked = true;
                }
            }
        }
    }

    /// For a condition that a message or call can repeat many times while it
    /// lasts (a spent budget, one member's wrong clock): written, and handed to
    /// the hook, once per `key` per `window`; every repeat is still counted.
    /// Held in memory, so a restart writes it once more. A different key is
    /// its own alarm, so one condition cannot rate-limit another away.
    /// `window` is at most a day: older entries are pruned.
    ///
    /// `each_hooked`: every written one runs the hook. Pass it only for a key
    /// set the code bounds (a refusal kind, a budget period); for keys a
    /// member can mint (their own id) the hook keeps its per-kind interval, so
    /// many identities cannot start a hook process each.
    pub fn raise_keyed(
        &self,
        kind: AlarmKind,
        key: &str,
        window: Duration,
        each_hooked: bool,
        detail: &str,
    ) {
        let due = self
            .inner
            .lock()
            .map(|mut inner| {
                let now = Instant::now();
                inner
                    .keyed
                    .retain(|_, last| now.duration_since(*last) < Duration::from_secs(86_400));
                if inner.keyed.len() >= MAX_KEYED {
                    // Past the cap: the per-kind limiter decides, as `raise`.
                    return None;
                }
                let entry = (kind, key.to_owned());
                let due = inner
                    .keyed
                    .get(&entry)
                    .is_none_or(|last| now.duration_since(*last) >= window);
                if due {
                    inner.keyed.insert(entry, now);
                }
                Some(due)
            })
            .unwrap_or(Some(true));
        match due {
            Some(true) => {
                self.emit_with(kind, detail, true, each_hooked, false);
            }
            Some(false) => self.bump(kind),
            None => {
                self.raise(kind, detail);
            }
        }
    }

    /// Count an occurrence without writing it.
    fn bump(&self, kind: AlarmKind) {
        let (sink, counts) = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            *inner.counts.entry(kind).or_insert(0) += 1;
            (inner.sink.clone(), inner.counts.clone())
        };
        if let Some(path) = &sink {
            let counters = path.with_extension("counters.json");
            if let Err(error) =
                std::fs::write(&counters, serde_json::to_vec(&counts).unwrap_or_default())
            {
                tracing::error!(error = %error, "could not write the alarm counters");
            }
        }
    }

    /// A model call worked. If an outage was announced, say it is over.
    pub fn model_call_succeeded(&self) {
        let was_failing = self
            .inner
            .lock()
            .map(|mut inner| {
                inner.outage_hooked = false;
                inner.outage_epoch = inner.outage_epoch.wrapping_add(1);
                std::mem::take(&mut inner.model_failing)
            })
            .unwrap_or(false);
        if was_failing {
            self.record(
                AlarmKind::ModelCallRecovered,
                "model calls are working again",
            );
        }
    }

    /// Count the alarm and, unless one of this kind was written inside the
    /// interval, log it at ERROR and append it to the record. The counters file
    /// is rewritten on EVERY alarm, rate limited or not, so it never lags the
    /// in-memory counts. Returns whether the alarm was written. Never fails.
    pub fn raise(&self, kind: AlarmKind, detail: &str) -> bool {
        self.emit(kind, detail, false)
    }

    /// As `raise`, but never rate limited: for an event that must be in the
    /// audit record every time it happens.
    pub fn record(&self, kind: AlarmKind, detail: &str) {
        self.emit(kind, detail, true);
    }

    fn emit(&self, kind: AlarmKind, detail: &str, always: bool) -> bool {
        self.emit_with(kind, detail, always, false, false).0
    }

    /// `wait_hook`: wait for the hook (up to `HOOK_TIMEOUT`) before returning,
    /// for an alarm the process exits right after. Returns whether the alarm
    /// was written and, when the hook was waited for, whether it succeeded
    /// (`None`: no hook ran or it was not waited for; a hook that is configured
    /// but could not be started is `Some(false)`).
    fn emit_with(
        &self,
        kind: AlarmKind,
        detail: &str,
        always: bool,
        always_hook: bool,
        wait_hook: bool,
    ) -> (bool, Option<bool>) {
        let (written, hook_ok, _) = self.emit_full(kind, detail, always, always_hook, wait_hook);
        (written, hook_ok)
    }

    /// As `emit_with`, and also whether the operator's hook was dealt with:
    /// started (or there is none configured).
    fn emit_full(
        &self,
        kind: AlarmKind,
        detail: &str,
        always: bool,
        always_hook: bool,
        wait_hook: bool,
    ) -> (bool, Option<bool>, bool) {
        let (written, sink, counts, hook, hook_configured) = {
            let Ok(mut inner) = self.inner.lock() else {
                return (false, None, false);
            };
            *inner.counts.entry(kind).or_insert(0) += 1;
            if kind == AlarmKind::ModelCallFailing {
                inner.model_failing = true;
            }
            let interval = inner.interval.unwrap_or(Duration::from_secs(300));
            let now = Instant::now();
            let due = always
                || inner
                    .last_written
                    .get(&kind)
                    .is_none_or(|last| now.duration_since(*last) >= interval);
            if due {
                inner.last_written.insert(kind, now);
            }
            // `SecondOpinionUnconfirmed` is recorded and counted but never runs the
            // hook: the human notifications for the cases that matter are
            // `UnconfirmedBan` and the batched `FullMemberBanReduced`.
            // Only a written alarm runs the hook, so only a written one may use up
            // its turn: otherwise the two limiters can drift out of step and
            // the hook never runs again while the alarms keep coming.
            let hook_due = due
                && inner.hook.is_some()
                && kind != AlarmKind::SecondOpinionUnconfirmed
                && (always_hook
                    || inner
                        .last_hooked
                        .get(&kind)
                        .is_none_or(|last| now.duration_since(*last) >= interval));
            if hook_due {
                inner.last_hooked.insert(kind, now);
            }
            let hook = if hook_due { inner.hook.clone() } else { None };
            let hook_configured = inner.hook.is_some();
            (
                due,
                inner.sink.clone(),
                inner.counts.clone(),
                hook,
                hook_configured,
            )
        };
        if let Some(path) = &sink {
            let counters = path.with_extension("counters.json");
            if let Err(error) =
                std::fs::write(&counters, serde_json::to_vec(&counts).unwrap_or_default())
            {
                tracing::error!(error = %error, "could not write the alarm counters");
            }
        }
        if !written {
            return (false, None, false);
        }
        tracing::error!(alarm = ?kind, detail, count = counts.get(&kind).copied().unwrap_or(0), "ALARM");
        let hook_ran = hook.is_some();
        let thread = hook.and_then(|hook| run_hook(hook, kind, detail, HOOK_TIMEOUT));
        let hook_handled = !hook_configured || thread.is_some();
        let mut hook_ok = (wait_hook && hook_ran && thread.is_none()).then_some(false);
        if let Some(path) = sink {
            let line = serde_json::json!({
                "recorded_at": chrono::Utc::now(),
                "alarm": kind,
                "detail": detail,
                "counts": counts,
            });
            let result = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut file| writeln!(file, "{line}"));
            if let Err(error) = result {
                tracing::error!(error = %error, path = %path.display(), "could not write the alarm record");
            }
        }
        if let Some(thread) = thread {
            if wait_hook {
                hook_ok = Some(thread.join().unwrap_or(false));
            } else {
                #[cfg(test)]
                if let Ok(mut inner) = self.inner.lock() {
                    inner.hook_threads.push(thread);
                }
            }
        }
        (true, hook_ok, hook_handled)
    }

    /// As `record`, and also runs the hook EVERY time, with no rate limit of
    /// its own. For an event whose hook only spools a notification: the
    /// consumer does the limiting and batching, so nothing waits in memory for
    /// a later event and a restart loses nothing.
    pub fn raise_each(&self, kind: AlarmKind, detail: &str) {
        self.emit_with(kind, detail, true, true, false);
    }

    /// A standing condition that has just appeared: written, and the hook run
    /// and WAITED for (up to `HOOK_TIMEOUT`). Returns whether the operator was
    /// reached: the hook succeeded, or there is no hook and the record is all
    /// there is. A caller that alarms a condition only once must retry it while
    /// this is false, or a hook failure loses the notice for good.
    pub fn notify_condition(&self, kind: AlarmKind, detail: &str) -> bool {
        match self.emit_with(kind, detail, true, true, true) {
            (_, Some(ok)) => ok,
            (written, None) => written,
        }
    }

    /// As `record`, and runs the hook every time and WAITS for it (up to
    /// `HOOK_TIMEOUT`): for an alarm the process exits right after, which
    /// would otherwise end the hook's thread before it ran.
    pub fn record_fatal(&self, kind: AlarmKind, detail: &str) {
        self.emit_with(kind, detail, true, true, true);
    }

    /// Wait for every hook thread started so far (tests only).
    #[cfg(test)]
    pub(crate) fn join_hooks(&self) {
        let threads = self
            .inner
            .lock()
            .map(|mut inner| std::mem::take(&mut inner.hook_threads))
            .unwrap_or_default();
        for thread in threads {
            let _ = thread.join();
        }
    }

    pub fn count(&self, kind: AlarmKind) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.counts.get(&kind).copied())
            .unwrap_or(0)
    }

    /// Every counter, for the periodic status line.
    pub fn snapshot(&self) -> BTreeMap<AlarmKind, u64> {
        self.inner
            .lock()
            .map(|inner| inner.counts.clone())
            .unwrap_or_default()
    }
}

impl Default for Alarms {
    fn default() -> Self {
        Self::new()
    }
}

/// Run the alarm hook off-thread, fire and forget. It must never block or fail
/// the moderator: this is a notification path, and an alarm that could stall
/// message handling would add a way to attack the thing it reports on. The
/// hook gets its input as arguments and environment only (nothing on stdin),
/// and is killed after `HOOK_TIMEOUT`.
fn run_hook(
    hook: PathBuf,
    kind: AlarmKind,
    detail: &str,
    timeout: Duration,
) -> Option<std::thread::JoinHandle<bool>> {
    let kind_name = serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{kind:?}"));
    let detail = detail.to_owned();
    let spawned = std::thread::Builder::new()
        .name("alarm-hook".into())
        .spawn(move || {
            let mut command = std::process::Command::new(&hook);
            // Its own process group, so a timeout can take the whole tree down
            // (a shell hook's `curl` would otherwise outlive the kill).
            #[cfg(unix)]
            std::os::unix::process::CommandExt::process_group(&mut command, 0);
            command
                .arg(&kind_name)
                .arg(&detail)
                .env("ALARM_KIND", &kind_name)
                .env("ALARM_DETAIL", &detail)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            // ETXTBSY: another thread's fork can briefly hold the hook script's
            // write descriptor open, and exec of a file open for writing fails
            // with it. A lost alarm is worse than a short wait, so retry.
            let mut attempts = 0;
            let child = loop {
                match command.spawn() {
                    Err(error) if error.raw_os_error() == Some(26) && attempts < 20 => {
                        attempts += 1;
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    other => break other,
                }
            };
            let mut child = match child {
                Ok(child) => child,
                Err(error) => {
                    tracing::error!(error = %error, hook = %hook.display(), "could not start the alarm hook");
                    return false;
                }
            };
            let started = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            tracing::error!(%status, hook = %hook.display(), "the alarm hook failed");
                        }
                        return status.success();
                    }
                    Ok(None) if started.elapsed() >= timeout => {
                        // The group id is the child's pid.
                        let _ = std::process::Command::new("kill")
                            .args(["-KILL", "--", &format!("-{}", child.id())])
                            .status();
                        let _ = child.kill();
                        let _ = child.wait();
                        tracing::error!(hook = %hook.display(), "the alarm hook timed out and was killed");
                        return false;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                    Err(error) => {
                        tracing::error!(error = %error, "could not wait for the alarm hook");
                        return false;
                    }
                }
            }
        });
    match spawned {
        Ok(thread) => Some(thread),
        Err(error) => {
            tracing::error!(error = %error, "could not spawn the alarm hook thread");
            None
        }
    }
}

static GLOBAL: LazyLock<Alarms> = LazyLock::new(Alarms::new);

#[cfg(test)]
thread_local! {
    static SCOPED: std::cell::RefCell<Option<std::sync::Arc<Alarms>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` on the alarms this thread should use: the process-wide set, or in a
/// test the set installed by [`scoped`], so that concurrent tests never read
/// each other's counters.
fn with_alarms<R>(f: impl FnOnce(&Alarms) -> R) -> R {
    #[cfg(test)]
    {
        if let Some(local) = SCOPED.with(|cell| cell.borrow().clone()) {
            return f(&local);
        }
    }
    f(&GLOBAL)
}

/// Test only: install a fresh alarm set for this thread (the tokio test
/// runtime is single threaded) and return it.
#[cfg(test)]
pub fn scoped() -> std::sync::Arc<Alarms> {
    let fresh = std::sync::Arc::new(Alarms::new());
    SCOPED.with(|cell| *cell.borrow_mut() = Some(fresh.clone()));
    fresh
}

pub fn configure(interval: Duration, sink: Option<PathBuf>) {
    with_alarms(|alarms| alarms.configure(interval, sink));
}

pub fn set_hook(hook: Option<PathBuf>) {
    with_alarms(|alarms| alarms.set_hook(hook));
}

pub fn model_call_succeeded() {
    with_alarms(|alarms| alarms.model_call_succeeded());
}

pub fn raise(kind: AlarmKind, detail: &str) -> bool {
    with_alarms(|alarms| alarms.raise(kind, detail))
}

/// See [`Alarms::raise_keyed`].
pub fn raise_keyed(kind: AlarmKind, key: &str, window: Duration, each_hooked: bool, detail: &str) {
    with_alarms(|alarms| alarms.raise_keyed(kind, key, window, each_hooked, detail));
}

/// See [`Alarms::model_call_failed`].
pub fn model_call_failed(detail: &str) {
    with_alarms(|alarms| alarms.model_call_failed(detail));
}

/// An event that must be in the audit record every time (never rate limited).
pub fn record(kind: AlarmKind, detail: &str) {
    with_alarms(|alarms| alarms.record(kind, detail));
}

/// See [`Alarms::raise_each`].
pub fn raise_each(kind: AlarmKind, detail: &str) {
    with_alarms(|alarms| alarms.raise_each(kind, detail));
}

/// See [`Alarms::notify_condition`].
pub fn notify_condition(kind: AlarmKind, detail: &str) -> bool {
    with_alarms(|alarms| alarms.notify_condition(kind, detail))
}

/// An alarm the process exits right after: recorded, and the hook run to
/// completion (bounded by its timeout) before this returns.
pub fn record_fatal(kind: AlarmKind, detail: &str) {
    with_alarms(|alarms| alarms.record_fatal(kind, detail));
}

/// The notice that an unconfirmed ban of a full member was reduced to a warning.
/// The hook runs once per event; it only spools the notification.
pub fn full_member_ban_reduced(decision_id: &str) {
    with_alarms(|alarms| {
        alarms.raise_each(
            AlarmKind::FullMemberBanReduced,
            &format!(
                "{}: a severe decision on a full member could not be confirmed and was reduced to a warning: {decision_id}",
                crate::room_policy::bot_name()
            ),
        )
    })
}

/// The notice that a newcomer's ban has no second opinion behind it.
pub fn unconfirmed_ban(member_id: &str, decision_id: &str) {
    with_alarms(|alarms| {
        alarms.record(
            AlarmKind::UnconfirmedBan,
            &format!(
                "{}: a ban of newcomer {member_id} was decided by one model, because the second opinion failed (the ban itself may still have been refused). Please check decision {decision_id}. The alarm record lists any others.",
                crate::room_policy::bot_name()
            ),
        )
    })
}

pub fn count(kind: AlarmKind) -> u64 {
    with_alarms(|alarms| alarms.count(kind))
}

pub fn snapshot() -> BTreeMap<AlarmKind, u64> {
    with_alarms(|alarms| alarms.snapshot())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alarm_is_counted_logged_recorded_and_rate_limited_per_kind() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("alarms.jsonl");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(3600), Some(sink.clone()));

        assert!(alarms.raise(AlarmKind::DroppedEvent, "queue full"));
        // Same kind inside the window: counted, not written.
        assert!(!alarms.raise(AlarmKind::DroppedEvent, "queue full again"));
        assert_eq!(alarms.count(AlarmKind::DroppedEvent), 2);
        // A different kind has its own window.
        assert!(alarms.raise(AlarmKind::BanBudgetExhausted, "budget"));

        let record = std::fs::read_to_string(&sink).unwrap();
        assert_eq!(record.lines().count(), 2, "{record}");
        assert!(record.contains("dropped_event"));
        assert!(record.contains("ban_budget_exhausted"));
        let counters = std::fs::read_to_string(sink.with_extension("counters.json")).unwrap();
        assert!(
            counters.contains("\"dropped_event\":2") || counters.contains("\"dropped_event\":1")
        );
    }

    /// Every event runs the hook (it only spools), however close together, and
    /// nothing is held in memory for a later event.
    #[cfg(unix)]
    #[test]
    fn every_full_member_event_runs_the_hook() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(300), None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1|$2\" >> {}", out.display()),
        )));
        for id in ["d1", "d2", "d3"] {
            alarms.raise_each(AlarmKind::FullMemberBanReduced, &format!("event {id}"));
        }
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("full_member_ban_reduced|event d1"));
        assert!(text.contains("full_member_ban_reduced|event d3"));
        assert_eq!(alarms.count(AlarmKind::FullMemberBanReduced), 3);
    }

    #[cfg(unix)]
    #[test]
    fn an_unconfirmed_decision_alarm_never_runs_the_hook_itself() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(300), None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo ran >> {}", out.display()),
        )));
        assert!(alarms.raise(AlarmKind::SecondOpinionUnconfirmed, "x"));
        assert!(alarms.raise(AlarmKind::DroppedEvent, "y"));
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        assert_eq!(
            text.lines().count(),
            1,
            "only the other alarm ran the hook: {text}"
        );
    }

    #[test]
    fn the_window_reopens_after_the_interval() {
        let alarms = Alarms::new();
        alarms.configure(Duration::from_millis(20), None);
        assert!(alarms.raise(AlarmKind::RiverctlBanFailure, "a"));
        assert!(!alarms.raise(AlarmKind::RiverctlBanFailure, "b"));
        std::thread::sleep(Duration::from_millis(40));
        assert!(alarms.raise(AlarmKind::RiverctlBanFailure, "c"));
        assert_eq!(alarms.count(AlarmKind::RiverctlBanFailure), 3);
    }

    fn wait_for(path: &std::path::Path) -> String {
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(path) {
                if !text.is_empty() {
                    return text;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the hook never wrote {}", path.display());
    }

    #[cfg(unix)]
    fn script(dir: &std::path::Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("hook.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Every unconfirmed ban is in the record, as the notice promises, while
    /// the hook runs once per interval.
    #[cfg(unix)]
    #[test]
    fn every_unconfirmed_ban_is_written_and_the_hook_is_rate_limited() {
        let dir = tempfile::tempdir().unwrap();
        let (out, sink) = (dir.path().join("out.txt"), dir.path().join("alarms.jsonl"));
        let alarms = scoped();
        alarms.configure(Duration::from_secs(3600), Some(sink.clone()));
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$2\" >> {}", out.display()),
        )));
        unconfirmed_ban("MEMBER01", "d1");
        unconfirmed_ban("MEMBER02", "d2");
        alarms.join_hooks();
        let record = std::fs::read_to_string(&sink).unwrap();
        assert_eq!(record.lines().count(), 2, "{record}");
        assert!(record.contains("MEMBER02") && record.contains("d2"));
        let hooked = std::fs::read_to_string(&out).unwrap();
        assert_eq!(hooked.lines().count(), 1, "{hooked}");
    }

    /// A condition every message repeats (a spent budget, one member's wrong
    /// clock) reaches the hook once per key per window, however often it is
    /// raised and however short the per-kind interval; another key is its own
    /// notice; every repeat is counted.
    #[cfg(unix)]
    #[test]
    fn a_keyed_alarm_is_hooked_once_per_key_not_per_repeat() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::ZERO, None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1|$2\" >> {}", out.display()),
        )));
        let day = Duration::from_secs(86_400);
        for _ in 0..5 {
            alarms.raise_keyed(
                AlarmKind::ModelBudgetExhausted,
                "DailySpend",
                day,
                true,
                "spent",
            );
        }
        alarms.raise_keyed(
            AlarmKind::ModelBudgetExhausted,
            "MonthlySpend",
            day,
            true,
            "month",
        );
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("model_budget_exhausted|spent"));
        assert!(text.contains("model_budget_exhausted|month"));
        assert_eq!(alarms.count(AlarmKind::ModelBudgetExhausted), 6);
        // A zero window means every raise is due.
        alarms.raise_keyed(
            AlarmKind::FutureDatedNewcomer,
            "M",
            Duration::ZERO,
            true,
            "a",
        );
        alarms.raise_keyed(
            AlarmKind::FutureDatedNewcomer,
            "M",
            Duration::ZERO,
            true,
            "b",
        );
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
    }

    /// A second outage that starts while the per-kind hook interval is still
    /// running from the first is not lost: a later failure of it reaches the
    /// hook once the interval has passed.
    #[cfg(unix)]
    #[test]
    fn a_second_outage_inside_the_hook_interval_still_reaches_the_hook() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(2), None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1|$2\" >> {}", out.display()),
        )));
        alarms.model_call_failed("blip");
        alarms.model_call_succeeded();
        alarms.model_call_failed("real outage");
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(!text.contains("real outage"), "inside the interval: {text}");
        std::thread::sleep(Duration::from_millis(2_100));
        alarms.model_call_failed("real outage");
        alarms.model_call_failed("real outage");
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(
            text.matches("model_call_failing|real outage").count(),
            1,
            "{text}"
        );
        // Once told, the rest of the outage is only counted.
        std::thread::sleep(Duration::from_millis(2_100));
        alarms.model_call_failed("real outage");
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text.matches("model_call_failing").count(), 2, "{text}");
    }

    /// Move the limiter's clock forward by making every recorded time older.
    fn advance(alarms: &Alarms, by: Duration) {
        let mut inner = alarms.inner.lock().unwrap();
        let Inner {
            last_written,
            last_hooked,
            ..
        } = &mut *inner;
        for last in last_written.values_mut().chain(last_hooked.values_mut()) {
            *last = last.checked_sub(by).unwrap();
        }
    }

    /// Failures that keep coming during the second outage must not use up the
    /// hook's turn while the record is still rate limited, or the operator is
    /// never told.
    #[cfg(unix)]
    #[test]
    fn steady_failures_in_a_second_outage_reach_the_hook_once() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(300), None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1|$2\" >> {}", out.display()),
        )));
        alarms.model_call_failed("first outage");
        alarms.model_call_succeeded();
        advance(&alarms, Duration::from_secs(100));
        alarms.model_call_failed("second outage");
        // A failure a minute for twice the interval.
        for _ in 0..10 {
            advance(&alarms, Duration::from_secs(60));
            alarms.model_call_failed("second outage");
        }
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(
            text.matches("model_call_failing|second outage").count(),
            1,
            "{text}"
        );
    }

    /// The same for a kind that is both recorded and raised.
    #[cfg(unix)]
    #[test]
    fn a_record_between_raises_does_not_silence_the_hook() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(300), None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1|$2\" >> {}", out.display()),
        )));
        alarms.raise(AlarmKind::DroppedEvent, "first");
        advance(&alarms, Duration::from_secs(100));
        alarms.record(AlarmKind::DroppedEvent, "recorded");
        for _ in 0..5 {
            advance(&alarms, Duration::from_secs(60));
            alarms.raise(AlarmKind::DroppedEvent, "later");
        }
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text.matches("dropped_event|later").count(), 1, "{text}");
    }

    /// An outage of model calls is told once, not once per failed call; the
    /// next outage after a working call is told again.
    #[cfg(unix)]
    #[test]
    fn a_model_outage_is_told_once_per_outage() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let alarms = Alarms::new();
        alarms.configure(Duration::ZERO, None);
        alarms.set_hook(Some(script(
            dir.path(),
            &format!("echo \"$1\" >> {}", out.display()),
        )));
        for _ in 0..4 {
            alarms.model_call_failed("down");
        }
        alarms.model_call_succeeded();
        alarms.model_call_failed("down again");
        alarms.model_call_failed("down again");
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap();
        // Hooks run on their own threads, so compare without order.
        let mut lines: Vec<_> = text.lines().collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            vec![
                "model_call_failing",
                "model_call_failing",
                "model_call_recovered"
            ],
            "{text}"
        );
        assert_eq!(alarms.count(AlarmKind::ModelCallFailing), 6);
    }

    /// The hook receives the kind and detail as arguments and environment, and
    /// is run for the alarm that is WRITTEN, not for the ones the rate limiter
    /// swallowed (an attacker must not be able to turn the alarm path into a
    /// way to ring a phone a thousand times).
    #[cfg(unix)]
    #[test]
    fn the_hook_runs_once_per_written_alarm_with_kind_and_detail() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let hook = script(
            dir.path(),
            &format!(
                "echo \"$1|$2|$ALARM_KIND|$ALARM_DETAIL\" >> {}",
                out.display()
            ),
        );
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(3600), None);
        alarms.set_hook(Some(hook));

        assert!(alarms.raise(AlarmKind::NewcomerBudgetExhausted, "spent"));
        assert!(!alarms.raise(AlarmKind::NewcomerBudgetExhausted, "spent again"));
        alarms.join_hooks();
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        assert_eq!(
            text.trim(),
            "newcomer_budget_exhausted|spent|newcomer_budget_exhausted|spent",
            "exactly one call, for the written alarm"
        );
    }

    /// A fatal alarm runs the hook every time and has waited for it by the
    /// time it returns, since the process exits next.
    #[test]
    fn a_fatal_alarm_waits_for_its_hook() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let hook = script(
            dir.path(),
            &format!("sleep 0.3; echo \"$1\" >> {}", out.display()),
        );
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(3600), None);
        alarms.set_hook(Some(hook));
        alarms.record_fatal(AlarmKind::RosterTaskStopped, "stopped");
        alarms.record_fatal(AlarmKind::RosterTaskStopped, "stopped again");
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        assert_eq!(text.lines().count(), 2, "{text:?}");
    }

    /// A hook that cannot start, or exits non-zero, changes nothing for the
    /// caller: the alarm is still counted and written.
    #[test]
    fn a_broken_hook_never_affects_the_alarm() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("alarms.jsonl");
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(1), Some(sink.clone()));
        alarms.set_hook(Some(dir.path().join("does-not-exist")));
        assert!(alarms.raise(AlarmKind::DroppedEvent, "x"));
        assert_eq!(alarms.count(AlarmKind::DroppedEvent), 1);
        assert!(std::fs::read_to_string(&sink)
            .unwrap()
            .contains("dropped_event"));
    }

    /// `record` always writes, so the hook has its own limit: an event an
    /// attacker can cause at will must not start a process each time.
    #[cfg(unix)]
    #[test]
    fn the_hook_is_rate_limited_even_for_alarms_that_always_write() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let hook = script(dir.path(), &format!("echo x >> {}", out.display()));
        let alarms = Alarms::new();
        alarms.configure(Duration::from_secs(3600), None);
        alarms.set_hook(Some(hook));
        for _ in 0..20 {
            alarms.record(AlarmKind::FutureDatedNewcomer, "a provisional member");
        }
        alarms.join_hooks();
        assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 1);
        // Another kind has its own allowance.
        alarms.record(AlarmKind::NewcomerFallbackBan, "banned");
        alarms.join_hooks();
        assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 2);
    }

    /// Exec of a file that is open for writing fails with ETXTBSY. Another
    /// thread's fork can hold the hook script's write descriptor for a moment,
    /// so the hook is retried instead of the alarm being lost.
    #[cfg(unix)]
    #[test]
    fn a_hook_that_is_briefly_busy_still_runs() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let hook = script(dir.path(), &format!("echo ran >> {}", out.display()));
        let writer = std::fs::OpenOptions::new()
            .append(true)
            .open(&hook)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(writer);
        });
        let thread = run_hook(hook, AlarmKind::DroppedEvent, "x", HOOK_TIMEOUT).unwrap();
        thread.join().unwrap();
        release.join().unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "ran");
    }

    /// A hook that hangs is killed with everything it started.
    #[cfg(unix)]
    #[test]
    fn a_timed_out_hook_takes_its_children_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let hook = script(
            dir.path(),
            &format!("sleep 60 &\necho $! > {}\nwait", pidfile.display()),
        );
        let _thread = run_hook(
            hook,
            AlarmKind::DroppedEvent,
            "x",
            Duration::from_millis(500),
        );
        let pid = wait_for(&pidfile).trim().to_owned();
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        for _ in 0..60 {
            let gone = std::fs::read_to_string(proc.join("stat"))
                .map(|stat| stat.contains(") Z"))
                .unwrap_or(true);
            if gone {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the hook's child {pid} survived the timeout");
    }

    /// An outage that was announced is announced over, once, and a success
    /// with no outage says nothing.
    #[test]
    fn a_recovered_model_is_announced_once() {
        let alarms = Alarms::new();
        alarms.model_call_succeeded();
        assert_eq!(alarms.count(AlarmKind::ModelCallRecovered), 0);
        alarms.raise(AlarmKind::ModelCallFailing, "500");
        alarms.raise(AlarmKind::ModelCallFailing, "500 again");
        alarms.model_call_succeeded();
        alarms.model_call_succeeded();
        assert_eq!(alarms.count(AlarmKind::ModelCallRecovered), 1);
    }
}
