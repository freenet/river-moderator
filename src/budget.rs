use std::{path::Path, sync::Arc};

use chrono::{DateTime, Datelike, Timelike, Utc};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::LimitConfig;

const COUNTERS: TableDefinition<&str, u64> = TableDefinition::new("budget_counters_v1");
const RESERVATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("budget_reservations_v1");

#[derive(Debug)]
pub struct BudgetLedger {
    database: Arc<Database>,
}

/// Which pool of model budget a call is charged to. The lanes have separate
/// counters AND separate caps, so a flood in one cannot starve the other:
/// reports and high-signal routing live in `General`, and the classification
/// of newcomers' ordinary messages lives in `Newcomer`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetLane {
    #[default]
    General,
    Newcomer,
}

impl BudgetLane {
    fn key_prefix(self) -> &'static str {
        match self {
            BudgetLane::General => "",
            BudgetLane::Newcomer => "nc:",
        }
    }
}

/// The caps one lane is held to.
struct LaneCaps {
    daily_budget_microusd: u64,
    monthly_budget_microusd: u64,
    requests_per_minute: u64,
    requests_per_hour: u64,
    requests_per_day: u64,
    requests_per_author_hour: u64,
}

impl LaneCaps {
    fn of(lane: BudgetLane, limits: &LimitConfig) -> Self {
        match lane {
            BudgetLane::General => Self {
                daily_budget_microusd: limits.daily_budget_microusd,
                monthly_budget_microusd: limits.monthly_budget_microusd,
                requests_per_minute: limits.requests_per_minute,
                requests_per_hour: limits.requests_per_hour,
                requests_per_day: limits.requests_per_day,
                requests_per_author_hour: limits.requests_per_author_hour,
            },
            BudgetLane::Newcomer => Self {
                daily_budget_microusd: limits.newcomer.daily_budget_microusd,
                monthly_budget_microusd: limits.newcomer.monthly_budget_microusd,
                requests_per_minute: limits.newcomer.requests_per_minute,
                requests_per_hour: limits.newcomer.requests_per_hour,
                requests_per_day: limits.newcomer.requests_per_day,
                requests_per_author_hour: limits.newcomer.requests_per_author_hour,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Reservation {
    pub request_id: String,
    /// Absent in records written before lanes existed, which were all General.
    #[serde(default)]
    pub lane: BudgetLane,
    pub author_id: String,
    pub reserved_microusd: u64,
    pub created_at: DateTime<Utc>,
    pub reconciled_microusd: Option<u64>,
}

/// Both lanes, and what they add up to. The operator's one budget view.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct BudgetReport {
    pub general: BudgetStatus,
    pub newcomer: BudgetStatus,
}

impl BudgetReport {
    pub fn total_day_microusd(&self) -> u64 {
        self.general
            .day_reserved_microusd
            .saturating_add(self.newcomer.day_reserved_microusd)
    }

    pub fn total_month_microusd(&self) -> u64 {
        self.general
            .month_reserved_microusd
            .saturating_add(self.newcomer.month_reserved_microusd)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct BudgetStatus {
    pub day_reserved_microusd: u64,
    pub month_reserved_microusd: u64,
    pub requests_this_minute: u64,
    pub requests_this_hour: u64,
    pub requests_today: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BudgetDenied {
    #[error("request id was already reserved")]
    DuplicateRequest,
    #[error("daily spending cap reached")]
    DailySpend,
    #[error("monthly spending cap reached")]
    MonthlySpend,
    #[error("per-minute request cap reached")]
    RequestsMinute,
    #[error("hourly request cap reached")]
    RequestsHour,
    #[error("daily request cap reached")]
    RequestsDay,
    #[error("per-author hourly request cap reached")]
    RequestsAuthorHour,
    #[error("budget ledger failure: {0}")]
    Ledger(String),
}

impl BudgetDenied {
    /// A spent cap, as opposed to a duplicate request id or a ledger fault.
    /// This is the condition a caller must fail closed on.
    pub fn is_cap(&self) -> bool {
        !matches!(self, Self::DuplicateRequest | Self::Ledger(_))
    }
}

impl BudgetDenied {
    /// The lane as a whole is spent (money, or the per-minute/hour/day
    /// request caps). One author passing their own hourly limit is a cap, and
    /// fails closed for that author, but is not the lane running out.
    pub fn is_lane_exhaustion(&self) -> bool {
        self.is_cap() && !matches!(self, Self::RequestsAuthorHour)
    }
}

impl BudgetLedger {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Self::from_database(Arc::new(Database::create(path)?))
    }

    pub fn from_database(database: Arc<Database>) -> anyhow::Result<Self> {
        let write = database.begin_write()?;
        write.open_table(COUNTERS)?;
        write.open_table(RESERVATIONS)?;
        write.commit()?;
        Ok(Self { database })
    }

    /// Whether a call was ever reserved under this id, whatever came of it.
    pub fn has_request(&self, request_id: &str) -> anyhow::Result<bool> {
        let read = self.database.begin_read()?;
        Ok(read.open_table(RESERVATIONS)?.get(request_id)?.is_some())
    }

    pub fn reserve(
        &self,
        request_id: &str,
        author_id: &str,
        amount_microusd: u64,
        now: DateTime<Utc>,
        limits: &LimitConfig,
    ) -> Result<Reservation, BudgetDenied> {
        self.reserve_in(
            BudgetLane::General,
            request_id,
            author_id,
            amount_microusd,
            now,
            limits,
        )
    }

    pub fn reserve_in(
        &self,
        lane: BudgetLane,
        request_id: &str,
        author_id: &str,
        amount_microusd: u64,
        now: DateTime<Utc>,
        limits: &LimitConfig,
    ) -> Result<Reservation, BudgetDenied> {
        let caps = LaneCaps::of(lane, limits);
        let write = self.database.begin_write().map_err(ledger)?;
        {
            let reservations = write.open_table(RESERVATIONS).map_err(ledger)?;
            if reservations.get(request_id).map_err(ledger)?.is_some() {
                return Err(BudgetDenied::DuplicateRequest);
            }
        }

        let keys = BucketKeys::new(now, author_id, lane);
        let mut counters = write.open_table(COUNTERS).map_err(ledger)?;
        let day_spend = counter(&counters, &keys.spend_day)?;
        let month_spend = counter(&counters, &keys.spend_month)?;
        let minute_count = counter(&counters, &keys.requests_minute)?;
        let hour_count = counter(&counters, &keys.requests_hour)?;
        let day_count = counter(&counters, &keys.requests_day)?;
        let author_count = counter(&counters, &keys.requests_author_hour)?;

        checked_cap(
            day_spend,
            amount_microusd,
            caps.daily_budget_microusd,
            BudgetDenied::DailySpend,
        )?;
        checked_cap(
            month_spend,
            amount_microusd,
            caps.monthly_budget_microusd,
            BudgetDenied::MonthlySpend,
        )?;
        checked_cap(
            minute_count,
            1,
            caps.requests_per_minute,
            BudgetDenied::RequestsMinute,
        )?;
        checked_cap(
            hour_count,
            1,
            caps.requests_per_hour,
            BudgetDenied::RequestsHour,
        )?;
        checked_cap(
            day_count,
            1,
            caps.requests_per_day,
            BudgetDenied::RequestsDay,
        )?;
        checked_cap(
            author_count,
            1,
            caps.requests_per_author_hour,
            BudgetDenied::RequestsAuthorHour,
        )?;

        increment(&mut counters, &keys.spend_day, amount_microusd)?;
        increment(&mut counters, &keys.spend_month, amount_microusd)?;
        increment(&mut counters, &keys.requests_minute, 1)?;
        increment(&mut counters, &keys.requests_hour, 1)?;
        increment(&mut counters, &keys.requests_day, 1)?;
        increment(&mut counters, &keys.requests_author_hour, 1)?;
        drop(counters);

        let reservation = Reservation {
            request_id: request_id.to_owned(),
            lane,
            author_id: author_id.to_owned(),
            reserved_microusd: amount_microusd,
            created_at: now,
            reconciled_microusd: None,
        };
        let encoded = serde_json::to_vec(&reservation).map_err(ledger)?;
        write
            .open_table(RESERVATIONS)
            .map_err(ledger)?
            .insert(request_id, encoded.as_slice())
            .map_err(ledger)?;
        write.commit().map_err(ledger)?;
        Ok(reservation)
    }

    /// Reconcile downward only. The original full reservation remains when usage
    /// is missing and an impossible above-reservation report is rejected.
    pub fn reconcile(&self, request_id: &str, actual_microusd: u64) -> anyhow::Result<()> {
        let write = self.database.begin_write()?;
        let mut reservations = write.open_table(RESERVATIONS)?;
        let existing = reservations
            .get(request_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown reservation"))?;
        let mut reservation: Reservation = serde_json::from_slice(existing.value())?;
        drop(existing);
        anyhow::ensure!(
            reservation.reconciled_microusd.is_none(),
            "reservation already reconciled"
        );
        anyhow::ensure!(
            actual_microusd <= reservation.reserved_microusd,
            "actual cost exceeds worst-case reservation"
        );

        let refund = reservation.reserved_microusd - actual_microusd;
        if refund > 0 {
            let keys = BucketKeys::new(
                reservation.created_at,
                &reservation.author_id,
                reservation.lane,
            );
            let mut counters = write.open_table(COUNTERS)?;
            decrement(&mut counters, &keys.spend_day, refund)?;
            decrement(&mut counters, &keys.spend_month, refund)?;
        }
        reservation.reconciled_microusd = Some(actual_microusd);
        let encoded = serde_json::to_vec(&reservation)?;
        reservations.insert(request_id, encoded.as_slice())?;
        drop(reservations);
        write.commit()?;
        Ok(())
    }

    pub fn status(&self, now: DateTime<Utc>) -> anyhow::Result<BudgetStatus> {
        self.status_in(BudgetLane::General, now)
    }

    /// Both lanes and the total.
    pub fn status_all(&self, now: DateTime<Utc>) -> anyhow::Result<BudgetReport> {
        Ok(BudgetReport {
            general: self.status_in(BudgetLane::General, now)?,
            newcomer: self.status_in(BudgetLane::Newcomer, now)?,
        })
    }

    pub fn status_in(&self, lane: BudgetLane, now: DateTime<Utc>) -> anyhow::Result<BudgetStatus> {
        let keys = BucketKeys::new(now, "", lane);
        let read = self.database.begin_read()?;
        let counters = read.open_table(COUNTERS)?;
        Ok(BudgetStatus {
            day_reserved_microusd: counter_anyhow(&counters, &keys.spend_day)?,
            month_reserved_microusd: counter_anyhow(&counters, &keys.spend_month)?,
            requests_this_minute: counter_anyhow(&counters, &keys.requests_minute)?,
            requests_this_hour: counter_anyhow(&counters, &keys.requests_hour)?,
            requests_today: counter_anyhow(&counters, &keys.requests_day)?,
        })
    }
}

struct BucketKeys {
    spend_day: String,
    spend_month: String,
    requests_minute: String,
    requests_hour: String,
    requests_day: String,
    requests_author_hour: String,
}

impl BucketKeys {
    fn new(now: DateTime<Utc>, author: &str, lane: BudgetLane) -> Self {
        let p = lane.key_prefix();
        let day = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());
        let hour = format!("{day}T{:02}", now.hour());
        let minute = format!("{hour}:{:02}", now.minute());
        Self {
            spend_day: format!("{p}spend:day:{day}"),
            spend_month: format!("{p}spend:month:{:04}-{:02}", now.year(), now.month()),
            requests_minute: format!("{p}requests:minute:{minute}"),
            requests_hour: format!("{p}requests:hour:{hour}"),
            requests_day: format!("{p}requests:day:{day}"),
            requests_author_hour: format!("{p}requests:author-hour:{author}:{hour}"),
        }
    }
}

fn ledger(error: impl std::fmt::Display) -> BudgetDenied {
    BudgetDenied::Ledger(error.to_string())
}

fn checked_cap(current: u64, add: u64, cap: u64, denied: BudgetDenied) -> Result<(), BudgetDenied> {
    match current.checked_add(add) {
        Some(value) if value <= cap => Ok(()),
        _ => Err(denied),
    }
}

fn counter(table: &impl ReadableTable<&'static str, u64>, key: &str) -> Result<u64, BudgetDenied> {
    Ok(table
        .get(key)
        .map_err(ledger)?
        .map(|v| v.value())
        .unwrap_or(0))
}

fn counter_anyhow(table: &impl ReadableTable<&'static str, u64>, key: &str) -> anyhow::Result<u64> {
    Ok(table.get(key)?.map(|v| v.value()).unwrap_or(0))
}

fn increment(
    table: &mut redb::Table<&str, u64>,
    key: &str,
    amount: u64,
) -> Result<(), BudgetDenied> {
    let value = counter(table, key)?
        .checked_add(amount)
        .ok_or_else(|| ledger("counter overflow"))?;
    table.insert(key, value).map_err(ledger)?;
    Ok(())
}

fn decrement(table: &mut redb::Table<&str, u64>, key: &str, amount: u64) -> anyhow::Result<()> {
    let value = counter_anyhow(table, key)?;
    table.insert(
        key,
        value
            .checked_sub(amount)
            .ok_or_else(|| anyhow::anyhow!("counter underflow"))?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NewcomerLimits;
    use chrono::TimeZone;
    use tempfile::tempdir;

    fn limits() -> LimitConfig {
        LimitConfig {
            daily_budget_microusd: 1_000,
            monthly_budget_microusd: 2_000,
            requests_per_minute: 2,
            requests_per_hour: 3,
            requests_per_day: 4,
            requests_per_author_hour: 2,
            queue_depth: 10,
            concurrency: 2,
            newcomer: NewcomerLimits {
                daily_budget_microusd: 300,
                monthly_budget_microusd: 600,
                requests_per_minute: 2,
                requests_per_hour: 3,
                requests_per_day: 4,
                requests_per_author_hour: 2,
                ..NewcomerLimits::default()
            },
        }
    }

    fn at(day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, day, hour, minute, 0).unwrap()
    }

    /// Releasing a failed call's reservation refunds the SPEND but must not
    /// refund the ATTEMPT.
    ///
    /// This is the shape the meter depends on: a call that produced no usage
    /// figures should stop occupying the spending cap, because leaks are largest
    /// exactly when the provider is already failing and holding them trips the
    /// cap during the conditions that most need capacity. The rate-limit buckets
    /// are a different question and must keep counting: the attempt happened, and
    /// refunding it would let a failing loop retry without limit.
    #[test]
    fn releasing_a_failed_call_refunds_spend_but_still_counts_the_attempt() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        let when = at(25, 1, 0);

        ledger.reserve("r1", "a", 400, when, &limits()).unwrap();
        let reserved = ledger.status(when).unwrap();
        assert_eq!(reserved.day_reserved_microusd, 400);
        assert_eq!(reserved.requests_today, 1);

        ledger.reconcile("r1", 0).unwrap();

        let after = ledger.status(when).unwrap();
        assert_eq!(
            after.day_reserved_microusd, 0,
            "a call that produced nothing must not keep occupying the spending cap"
        );
        assert_eq!(
            after.month_reserved_microusd, 0,
            "the monthly cap must be refunded too, or the leak just moves"
        );
        assert_eq!(
            after.requests_today, 1,
            "the attempt still happened and must still count against rate limits"
        );
    }

    #[test]
    fn reservation_survives_restart_and_blocks_duplicate() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        {
            let ledger = BudgetLedger::open(&path).unwrap();
            ledger
                .reserve("r1", "a", 400, at(25, 1, 0), &limits())
                .unwrap();
        }
        let ledger = BudgetLedger::open(&path).unwrap();
        assert_eq!(
            ledger.status(at(25, 1, 0)).unwrap().day_reserved_microusd,
            400
        );
        assert_eq!(
            ledger.reserve("r1", "a", 1, at(25, 1, 0), &limits()),
            Err(BudgetDenied::DuplicateRequest)
        );
    }

    #[test]
    fn spend_is_reserved_before_call_and_reconciled_downward() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        ledger
            .reserve("r1", "a", 600, at(25, 1, 0), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve("r2", "b", 500, at(25, 1, 0), &limits()),
            Err(BudgetDenied::DailySpend)
        );
        ledger.reconcile("r1", 100).unwrap();
        ledger
            .reserve("r2", "b", 500, at(25, 1, 0), &limits())
            .unwrap();
        assert_eq!(
            ledger.status(at(25, 1, 0)).unwrap().day_reserved_microusd,
            600
        );
    }

    #[test]
    fn missing_usage_retains_full_reservation() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        ledger
            .reserve("timed-out", "a", 1_000, at(25, 1, 0), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve("later", "b", 1, at(25, 1, 0), &limits()),
            Err(BudgetDenied::DailySpend)
        );
    }

    #[test]
    fn independent_request_and_author_caps_apply() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        ledger
            .reserve("1", "a", 1, at(25, 1, 0), &limits())
            .unwrap();
        ledger
            .reserve("2", "a", 1, at(25, 1, 0), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve("3", "a", 1, at(25, 1, 1), &limits()),
            Err(BudgetDenied::RequestsAuthorHour)
        );
        assert_eq!(
            ledger.reserve("4", "b", 1, at(25, 1, 0), &limits()),
            Err(BudgetDenied::RequestsMinute)
        );
    }

    #[test]
    fn day_and_month_buckets_roll_independently() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        ledger
            .reserve("1", "a", 900, at(25, 1, 0), &limits())
            .unwrap();
        ledger
            .reserve("2", "a", 900, at(26, 1, 0), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve("3", "b", 201, at(27, 1, 0), &limits()),
            Err(BudgetDenied::MonthlySpend)
        );
    }

    /// The newcomer lane has its own counters and its own caps: general traffic
    /// (reports) at its limit must not stop newcomer classification, and a
    /// newcomer flood at ITS limit must not stop reports.
    #[test]
    fn the_newcomer_lane_is_independent_of_the_general_lane() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        let when = at(25, 1, 0);
        // Fill the general lane's hourly cap (3) across minutes.
        ledger
            .reserve("g1", "a", 1, at(25, 1, 0), &limits())
            .unwrap();
        ledger
            .reserve("g2", "b", 1, at(25, 1, 1), &limits())
            .unwrap();
        ledger
            .reserve("g3", "c", 1, at(25, 1, 2), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve("g4", "d", 1, at(25, 1, 3), &limits()),
            Err(BudgetDenied::RequestsHour)
        );
        // The newcomer lane is untouched.
        ledger
            .reserve_in(BudgetLane::Newcomer, "n1", "x", 1, when, &limits())
            .unwrap();

        // Fill the newcomer lane's hourly cap (3) and see it refuse...
        ledger
            .reserve_in(BudgetLane::Newcomer, "n2", "y", 1, at(25, 2, 0), &limits())
            .unwrap();
        ledger
            .reserve_in(BudgetLane::Newcomer, "n3", "z", 1, at(25, 2, 1), &limits())
            .unwrap();
        ledger
            .reserve_in(BudgetLane::Newcomer, "n4", "w", 1, at(25, 2, 2), &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve_in(BudgetLane::Newcomer, "n5", "v", 1, at(25, 2, 3), &limits()),
            Err(BudgetDenied::RequestsHour)
        );
        // ...while the general lane still has its own hour 2 headroom.
        ledger
            .reserve("g5", "a", 1, at(25, 2, 3), &limits())
            .unwrap();
    }

    /// Spend is per lane too: a newcomer lane out of money does not take the
    /// general daily cap with it, and the other way round.
    #[test]
    fn newcomer_spend_is_capped_separately_from_general_spend() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        let when = at(25, 1, 0);
        ledger
            .reserve_in(BudgetLane::Newcomer, "n1", "a", 300, when, &limits())
            .unwrap();
        assert_eq!(
            ledger.reserve_in(BudgetLane::Newcomer, "n2", "b", 1, at(25, 1, 1), &limits()),
            Err(BudgetDenied::DailySpend)
        );
        // The general lane's 1000 daily cap is untouched by the 300 above.
        ledger
            .reserve("g1", "c", 900, at(25, 1, 2), &limits())
            .unwrap();
        let general = ledger.status(when).unwrap();
        assert_eq!(general.day_reserved_microusd, 900);
        let lane = ledger.status_in(BudgetLane::Newcomer, when).unwrap();
        assert_eq!(lane.day_reserved_microusd, 300);
    }

    /// A failed newcomer call is released like a general one, in ITS lane.
    #[test]
    fn releasing_a_newcomer_reservation_refunds_that_lane_only() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        let when = at(25, 1, 0);
        ledger
            .reserve_in(BudgetLane::Newcomer, "n1", "a", 200, when, &limits())
            .unwrap();
        ledger.reserve("g1", "a", 100, when, &limits()).unwrap();
        ledger.reconcile("n1", 0).unwrap();
        assert_eq!(
            ledger
                .status_in(BudgetLane::Newcomer, when)
                .unwrap()
                .day_reserved_microusd,
            0
        );
        assert_eq!(ledger.status(when).unwrap().day_reserved_microusd, 100);
    }

    /// `is_cap` tells a spent budget (a fail-closed condition) from a duplicate
    /// request id or a ledger fault (not exhaustion).
    #[test]
    fn only_cap_denials_count_as_exhaustion() {
        for cap in [
            BudgetDenied::DailySpend,
            BudgetDenied::MonthlySpend,
            BudgetDenied::RequestsMinute,
            BudgetDenied::RequestsHour,
            BudgetDenied::RequestsDay,
            BudgetDenied::RequestsAuthorHour,
        ] {
            assert!(cap.is_cap(), "{cap}");
        }
        assert!(!BudgetDenied::RequestsAuthorHour.is_lane_exhaustion());
        assert!(BudgetDenied::RequestsHour.is_lane_exhaustion());
        assert!(!BudgetDenied::DuplicateRequest.is_cap());
        assert!(!BudgetDenied::Ledger("x".into()).is_cap());
    }

    /// The operator's budget view shows both lanes and the total, so spend in
    /// one lane is never hidden by reading the other.
    #[test]
    fn the_report_shows_both_lanes_and_their_total() {
        let dir = tempdir().unwrap();
        let ledger = BudgetLedger::open(&dir.path().join("state.redb")).unwrap();
        let when = at(25, 1, 0);
        ledger.reserve("g", "a", 100, when, &limits()).unwrap();
        ledger
            .reserve_in(BudgetLane::Newcomer, "n", "b", 40, when, &limits())
            .unwrap();
        let report = ledger.status_all(when).unwrap();
        assert_eq!(report.general.day_reserved_microusd, 100);
        assert_eq!(report.newcomer.day_reserved_microusd, 40);
        assert_eq!(report.total_day_microusd(), 140);
        assert_eq!(report.total_month_microusd(), 140);
    }
}
