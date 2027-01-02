use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use chrono::{DateTime, Datelike, Duration, Utc};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::config::PolicyConfig;

const MEMBERS: TableDefinition<&str, &[u8]> = TableDefinition::new("member_tenure_v1");
const ACTIVE_DAYS: TableDefinition<&str, u8> = TableDefinition::new("member_active_days_v1");
/// The `(label, key)` pairs the room listed, unambiguously, at the first full
/// roster read after keys began to be tracked: `{room}:{label}` -> key. Only a
/// pair in it may adopt a label record.
const SNAPSHOT: TableDefinition<&str, &str> = TableDefinition::new("member_adoption_snapshot_v1");
const META: TableDefinition<&str, u8> = TableDefinition::new("member_registry_meta_v1");
/// Label-keyed records already adopted by a full key: `{room}:{label}` -> key.
/// A label record is adopted by at most one key, ever.
const ADOPTED: TableDefinition<&str, &str> = TableDefinition::new("member_tenure_adopted_v1");

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Probationary,
    Regular,
    Established,
    Deputy,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemberTenure {
    pub room_owner: String,
    pub member_id: String,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    pub observation_count: u64,
    pub active_days: u32,
    pub bootstrapped_as_existing: bool,
}

impl MemberTenure {
    pub fn trust_tier(
        &self,
        now: DateTime<Utc>,
        is_current_deputy: bool,
        policy: &PolicyConfig,
    ) -> TrustTier {
        if is_current_deputy {
            return TrustTier::Deputy;
        }
        if self.bootstrapped_as_existing {
            return TrustTier::Established;
        }
        let age = now
            .signed_duration_since(self.first_observed_at)
            .max(Duration::zero());
        if age.num_days() >= i64::from(policy.established_after_days)
            && self.active_days >= policy.established_after_active_days
            && self.observation_count >= policy.established_after_messages
        {
            TrustTier::Established
        } else if age.num_days() >= i64::from(policy.regular_after_days)
            && self.observation_count >= policy.regular_after_messages
        {
            TrustTier::Regular
        } else {
            TrustTier::Probationary
        }
    }
}

pub struct MemberRegistry {
    database: Arc<Database>,
}

impl MemberRegistry {
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_database(Arc::new(Database::create(path)?))
    }

    pub fn from_database(database: Arc<Database>) -> Result<Self> {
        let write = database.begin_write()?;
        write.open_table(MEMBERS)?;
        write.open_table(ACTIVE_DAYS)?;
        write.open_table(META)?;
        write.open_table(ADOPTED)?;
        write.open_table(SNAPSHOT)?;
        write.commit()?;
        Ok(Self { database })
    }

    /// Explicit one-time bootstrap. The daemon must never call this implicitly.
    pub fn bootstrap_room(
        &self,
        room_owner: &str,
        member_ids: impl IntoIterator<Item = String>,
        now: DateTime<Utc>,
    ) -> Result<usize> {
        let write = self.database.begin_write()?;
        {
            let meta = write.open_table(META)?;
            anyhow::ensure!(
                meta.get(bootstrap_key(room_owner).as_str())?.is_none(),
                "room registry is already bootstrapped"
            );
        }

        let mut count = 0usize;
        let mut members = write.open_table(MEMBERS)?;
        let mut days = write.open_table(ACTIVE_DAYS)?;
        for member_id in member_ids {
            let key = member_key(room_owner, &member_id);
            if members.get(key.as_str())?.is_some() {
                continue;
            }
            let record = MemberTenure {
                room_owner: room_owner.to_owned(),
                member_id: member_id.clone(),
                first_observed_at: now,
                last_observed_at: now,
                observation_count: 0,
                active_days: 0,
                bootstrapped_as_existing: true,
            };
            let encoded = serde_json::to_vec(&record)?;
            members.insert(key.as_str(), encoded.as_slice())?;
            days.insert(active_day_key(room_owner, &member_id, now).as_str(), 1)?;
            count += 1;
        }
        drop(days);
        drop(members);
        write
            .open_table(META)?
            .insert(bootstrap_key(room_owner).as_str(), 1)?;
        write.commit()?;
        Ok(count)
    }

    pub fn is_bootstrapped(&self, room_owner: &str) -> Result<bool> {
        let read = self.database.begin_read()?;
        Ok(read
            .open_table(META)?
            .get(bootstrap_key(room_owner).as_str())?
            .is_some())
    }

    /// Record one observation of a member and return their tenure.
    ///
    /// Tenure is kept per full verifying key. A record written before keys
    /// were tracked (keyed by the label alone) is adopted by a key only if
    /// `(label, key)` is in the snapshot of the room's roster (see
    /// `snapshot_roster`), and by one key only. Any other key, including one
    /// sharing the label, starts as a newcomer with nothing inherited.
    ///
    /// A message without a key, or any message before the snapshot exists,
    /// gets a transient lowest-tier record that is not stored.
    pub fn observe(
        &self,
        room_owner: &str,
        label: &str,
        key: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<MemberTenure> {
        anyhow::ensure!(
            self.is_bootstrapped(room_owner)?,
            "room registry is not bootstrapped"
        );
        let key = key
            .filter(|k| !k.is_empty())
            .filter(|_| self.is_snapshotted(room_owner).unwrap_or(false));
        let Some(key) = key else {
            return Ok(MemberTenure {
                room_owner: room_owner.to_owned(),
                member_id: label.to_owned(),
                // Just before `now`, so a keyless message is never "the first
                // message observed" and never ages into a higher tier.
                first_observed_at: now - Duration::seconds(1),
                last_observed_at: now,
                observation_count: 0,
                active_days: 0,
                bootstrapped_as_existing: false,
            });
        };
        let write = self.database.begin_write()?;
        let store_key = key_record(room_owner, key);
        let mut members = write.open_table(MEMBERS)?;
        let existing = members
            .get(store_key.as_str())?
            .map(|value| serde_json::from_slice::<MemberTenure>(value.value()))
            .transpose()?;
        let mut record = match existing {
            Some(record) => record,
            None => {
                let legacy_key = member_key(room_owner, label);
                let mut adopted = write.open_table(ADOPTED)?;
                let allowed = write
                    .open_table(SNAPSHOT)?
                    .get(legacy_key.as_str())?
                    .is_some_and(|pair| pair.value() == key);
                let legacy = if allowed && adopted.get(legacy_key.as_str())?.is_none() {
                    members
                        .get(legacy_key.as_str())?
                        .map(|value| serde_json::from_slice::<MemberTenure>(value.value()))
                        .transpose()?
                } else {
                    None
                };
                match legacy {
                    Some(mut legacy) => {
                        adopted.insert(legacy_key.as_str(), key)?;
                        legacy.member_id = label.to_owned();
                        legacy
                    }
                    None => MemberTenure {
                        room_owner: room_owner.to_owned(),
                        member_id: label.to_owned(),
                        first_observed_at: now,
                        last_observed_at: now,
                        observation_count: 0,
                        active_days: 0,
                        bootstrapped_as_existing: false,
                    },
                }
            }
        };

        record.last_observed_at = record.last_observed_at.max(now);
        // The earliest observation, not the first to be PROCESSED: messages are
        // handled concurrently, so a member's later post can be observed before
        // their join notice. `runtime::is_first_message` relies on this.
        record.first_observed_at = record.first_observed_at.min(now);
        record.observation_count = record
            .observation_count
            .checked_add(1)
            .context("observation counter overflow")?;

        let day_key = active_day_key(room_owner, &format!("key:{key}"), now);
        let mut days = write.open_table(ACTIVE_DAYS)?;
        if days.get(day_key.as_str())?.is_none() {
            days.insert(day_key.as_str(), 1)?;
            record.active_days = record
                .active_days
                .checked_add(1)
                .context("active-day counter overflow")?;
        }
        drop(days);

        let encoded = serde_json::to_vec(&record)?;
        members.insert(store_key.as_str(), encoded.as_slice())?;
        drop(members);
        write.commit()?;
        Ok(record)
    }

    /// The stored tenure for `key`, or, when `(label, key)` may adopt the
    /// label's old record and it has not been adopted yet, that record (read
    /// only).
    pub fn get(
        &self,
        room_owner: &str,
        label: &str,
        key: Option<&str>,
    ) -> Result<Option<MemberTenure>> {
        let legacy_label_ok =
            key.is_some_and(|k| self.adoption_allowed(room_owner, label, k).unwrap_or(false));
        let Some(key) = key.filter(|k| !k.is_empty()) else {
            return Ok(None);
        };
        let read = self.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let decode = |entry: redb::AccessGuard<'_, &[u8]>| {
            serde_json::from_slice(entry.value()).context("invalid member tenure record")
        };
        if let Some(entry) = members.get(key_record(room_owner, key).as_str())? {
            return decode(entry).map(Some);
        }
        let legacy_key = member_key(room_owner, label);
        if !legacy_label_ok
            || read
                .open_table(ADOPTED)?
                .get(legacy_key.as_str())?
                .is_some()
        {
            return Ok(None);
        }
        members.get(legacy_key.as_str())?.map(decode).transpose()
    }
}

impl MemberRegistry {
    /// Store the `(label, key)` pairs from a full roster read, once: later
    /// calls change nothing. Pass only labels the room lists under exactly one
    /// key. Nothing is stored, and no marker is written, before the room is
    /// bootstrapped or when `pairs` is empty (a roster that lists no keys must
    /// not fix an empty snapshot for good). Returns whether this call stored
    /// the snapshot.
    pub fn snapshot_roster(
        &self,
        room_owner: &str,
        pairs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<bool> {
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        if pairs.is_empty() || !self.is_bootstrapped(room_owner)? {
            return Ok(false);
        }
        let write = self.database.begin_write()?;
        let taken = {
            let mut meta = write.open_table(META)?;
            if meta.get(snapshot_meta_key(room_owner).as_str())?.is_some() {
                false
            } else {
                meta.insert(snapshot_meta_key(room_owner).as_str(), 1)?;
                true
            }
        };
        if taken {
            let mut table = write.open_table(SNAPSHOT)?;
            for (label, key) in pairs {
                table.insert(member_key(room_owner, &label).as_str(), key.as_str())?;
            }
        }
        write.commit()?;
        Ok(taken)
    }

    /// The pairs `extend_snapshot` would add: those whose label the snapshot
    /// does not have.
    pub fn snapshot_missing(
        &self,
        room_owner: &str,
        pairs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Vec<(String, String)>> {
        let read = self.database.begin_read()?;
        let table = read.open_table(SNAPSHOT)?;
        let mut missing = Vec::new();
        for (label, key) in pairs {
            if table
                .get(member_key(room_owner, &label).as_str())?
                .is_none()
            {
                missing.push((label, key));
            }
        }
        Ok(missing)
    }

    /// Bootstrapped labels with no snapshot pair: their records cannot be
    /// adopted by any key until `extend_snapshot` adds one.
    pub fn bootstrapped_labels_without_pair(&self, room_owner: &str) -> Result<Vec<String>> {
        let read = self.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let snapshot = read.open_table(SNAPSHOT)?;
        let prefix = format!("{room_owner}:");
        let mut labels = Vec::new();
        for entry in members.iter()? {
            let (key, value) = entry?;
            let key = key.value();
            let Some(label) = key.strip_prefix(&prefix) else {
                continue;
            };
            if label.contains(':') || label.starts_with("key:") {
                continue;
            }
            let record: MemberTenure = serde_json::from_slice(value.value())?;
            if record.bootstrapped_as_existing && snapshot.get(key)?.is_none() {
                labels.push(label.to_owned());
            }
        }
        Ok(labels)
    }

    /// Add pairs for labels the snapshot does not have yet (operator command).
    /// A label already in the snapshot keeps its pair. Writes the marker if
    /// the snapshot did not exist. Returns the number of pairs added.
    pub fn extend_snapshot(
        &self,
        room_owner: &str,
        pairs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<usize> {
        anyhow::ensure!(
            self.is_bootstrapped(room_owner)?,
            "room registry is not bootstrapped"
        );
        let write = self.database.begin_write()?;
        let mut added = 0;
        {
            let mut table = write.open_table(SNAPSHOT)?;
            for (label, key) in pairs {
                let slot = member_key(room_owner, &label);
                if table.get(slot.as_str())?.is_none() {
                    table.insert(slot.as_str(), key.as_str())?;
                    added += 1;
                }
            }
        }
        if added > 0 {
            write
                .open_table(META)?
                .insert(snapshot_meta_key(room_owner).as_str(), 1)?;
        }
        write.commit()?;
        Ok(added)
    }

    pub fn is_snapshotted(&self, room_owner: &str) -> Result<bool> {
        let read = self.database.begin_read()?;
        Ok(read
            .open_table(META)?
            .get(snapshot_meta_key(room_owner).as_str())?
            .is_some())
    }

    /// Whether `(label, key)` is in the snapshot and the label's record has
    /// not been adopted by another key.
    pub fn adoption_allowed(&self, room_owner: &str, label: &str, key: &str) -> Result<bool> {
        let read = self.database.begin_read()?;
        let legacy_key = member_key(room_owner, label);
        let listed = read
            .open_table(SNAPSHOT)?
            .get(legacy_key.as_str())?
            .is_some_and(|pair| pair.value() == key);
        Ok(listed
            && read
                .open_table(ADOPTED)?
                .get(legacy_key.as_str())?
                .is_none())
    }

    /// The record kept under the label alone (the bootstrap and earlier
    /// versions write these). For protections against the bot only: a message
    /// with no key is protected by what its label earned.
    pub fn label_record(&self, room_owner: &str, label: &str) -> Result<Option<MemberTenure>> {
        let read = self.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let value = members.get(member_key(room_owner, label).as_str())?;
        value
            .map(|entry| {
                serde_json::from_slice(entry.value()).context("invalid member tenure record")
            })
            .transpose()
    }
}

fn snapshot_meta_key(room: &str) -> String {
    format!("adoption_snapshot:{room}")
}

fn key_record(room: &str, key: &str) -> String {
    format!("{room}:key:{key}")
}
fn member_key(room: &str, member: &str) -> String {
    format!("{room}:{member}")
}
fn bootstrap_key(room: &str) -> String {
    format!("bootstrapped:{room}")
}
fn active_day_key(room: &str, member: &str, now: DateTime<Utc>) -> String {
    format!(
        "{room}:{member}:{:04}-{:02}-{:02}",
        now.year(),
        now.month(),
        now.day()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tempfile::tempdir;

    fn policy() -> PolicyConfig {
        PolicyConfig {
            future_timestamp_seconds: 60,
            future_timestamp_grace_seconds: 120,
            future_timestamp_ban_grace_seconds: 240,
            embedded_image_grace_seconds: 60,
            bad_reaction_grace_seconds: 120,
            leaked_invitation_grace_seconds: 300,
            flagged_sites: Vec::new(),
            off_topic_room: None,
            flagged_site_grace_seconds: 600,
            flagged_site_ban_grace_seconds: 1200,
            impersonation_grace_seconds: 600,
            warning_window_hours: 24,
            low_severity_grace_seconds: 60,
            global_action_interval_seconds: 300,
            member_action_cooldown_hours: 24,
            max_pending_action_age_seconds: 300,
            max_ban_descendants: 0,
            ban_global_interval_seconds: 60,
            bans_per_hour: 5,
            bans_per_day: 20,
            provisional_bans_per_hour: 30,
            provisional_bans_per_day: 240,
            provisional_future_skew_seconds: 300,
            provisional_future_ban_seconds: 86400,
            banned_key_overrides: Vec::new(),
            warned_key_expiry_days: 30,
            alarm_interval_seconds: 300,
            alarm_hook: None,
            ban_confidence_millionths: 980_000,
            concurring_ban_confidence_millionths: Some(950_000),
            deputy_ban_confidence_millionths: 995_000,
            borderline_severe_classifier_confidence_millionths: None,
            borderline_severe_verifier_confidence_millionths: None,
            nudge_confidence_millionths: 850_000,
            warning_confidence_millionths: 900_000,
            regular_after_days: 7,
            regular_after_messages: 2,
            established_after_days: 30,
            established_after_active_days: 2,
            established_after_messages: 3,
        }
    }

    fn at(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, day, 12, 0, 0).unwrap()
    }

    /// The shipped thresholds: regular from a day, established from a week.
    /// Established needs the active days and messages too, and a week must be
    /// long enough to collect them.
    #[test]
    fn the_example_config_reaches_regular_in_a_day_and_established_in_a_week() {
        let config: crate::config::Config =
            toml::from_str(include_str!("../config.example.toml")).unwrap();
        let tier = |days: i64, active_days: u32, observation_count: u64| {
            MemberTenure {
                room_owner: "room".into(),
                member_id: "member".into(),
                first_observed_at: at(1),
                last_observed_at: at(1),
                observation_count,
                active_days,
                bootstrapped_as_existing: false,
            }
            .trust_tier(at(1) + Duration::days(days), false, &config.policy)
        };
        assert_eq!(tier(0, 1, 500), TrustTier::Probationary);
        assert_eq!(tier(1, 1, 9), TrustTier::Probationary);
        assert_eq!(tier(1, 1, 10), TrustTier::Regular);
        assert_eq!(tier(6, 6, 500), TrustTier::Regular);
        assert_eq!(tier(7, 2, 500), TrustTier::Regular);
        assert_eq!(tier(7, 3, 49), TrustTier::Regular);
        assert_eq!(tier(7, 3, 50), TrustTier::Established);
    }

    #[test]
    fn bootstrap_is_explicit_one_time_and_marks_old_timers_established() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        assert!(!registry.is_bootstrapped("room").unwrap());
        assert!(registry
            .observe("room", "new", Some("K-new"), at(1))
            .is_err());
        assert_eq!(
            registry
                .bootstrap_room("room", vec!["old".into()], at(1))
                .unwrap(),
            1
        );
        assert!(registry
            .bootstrap_room("room", Vec::<String>::new(), at(2))
            .is_err());
        registry
            .snapshot_roster("room", vec![("old".to_owned(), "K-old".to_owned())])
            .unwrap();
        let old = registry.get("room", "old", Some("K-old")).unwrap().unwrap();
        assert_eq!(
            old.trust_tier(at(1), false, &policy()),
            TrustTier::Established
        );
    }

    #[test]
    fn new_member_ages_using_local_observations_and_active_days() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("members.redb");
        {
            let registry = MemberRegistry::open(&path).unwrap();
            registry
                .bootstrap_room("room", Vec::<String>::new(), at(1))
                .unwrap();
            registry
                .snapshot_roster(
                    "room",
                    vec![("unrelated".to_owned(), "K-unrelated".to_owned())],
                )
                .unwrap();
            let first = registry
                .observe("room", "new", Some("K-new"), at(1))
                .unwrap();
            assert_eq!(
                first.trust_tier(at(1), false, &policy()),
                TrustTier::Probationary
            );
            registry
                .observe("room", "new", Some("K-new"), at(8))
                .unwrap();
        }
        let registry = MemberRegistry::open(&path).unwrap();
        let regular = registry
            .observe("room", "new", Some("K-new"), at(8))
            .unwrap();
        assert_eq!(
            regular.trust_tier(at(8), false, &policy()),
            TrustTier::Regular
        );
        let established = registry
            .observe("room", "new", Some("K-new"), at(31))
            .unwrap();
        assert_eq!(
            established.trust_tier(at(31), false, &policy()),
            TrustTier::Established
        );
    }

    #[test]
    fn current_deputy_tier_overrides_tenure() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        registry
            .bootstrap_room("room", Vec::<String>::new(), at(1))
            .unwrap();
        registry
            .snapshot_roster(
                "room",
                vec![("unrelated".to_owned(), "K-unrelated".to_owned())],
            )
            .unwrap();
        let member = registry
            .observe("room", "new", Some("K-new"), at(1))
            .unwrap();
        assert_eq!(member.trust_tier(at(1), true, &policy()), TrustTier::Deputy);
    }

    /// `first_observed_at` is the EARLIEST observation even when a later one is
    /// processed first, and every observation is counted.
    #[test]
    fn first_observed_at_is_the_earliest_observation() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        let t0 = Utc::now();
        registry
            .bootstrap_room("room", Vec::<String>::new(), t0 - Duration::days(1))
            .unwrap();
        registry
            .snapshot_roster(
                "room",
                vec![("unrelated".to_owned(), "K-unrelated".to_owned())],
            )
            .unwrap();
        let later = registry
            .observe("room", "M", Some("K-M"), t0 + Duration::seconds(5))
            .unwrap();
        assert_eq!(later.first_observed_at, t0 + Duration::seconds(5));
        let earlier = registry.observe("room", "M", Some("K-M"), t0).unwrap();
        assert_eq!(earlier.first_observed_at, t0);
        assert_eq!(earlier.observation_count, 2);
        let again = registry
            .observe("room", "M", Some("K-M"), t0 + Duration::seconds(9))
            .unwrap();
        assert_eq!(again.first_observed_at, t0);
        assert_eq!(again.observation_count, 3);
    }

    fn registry_with_old(pairs: &[(&str, &str)]) -> (tempfile::TempDir, MemberRegistry) {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("members.redb")).unwrap();
        registry
            .bootstrap_room("room", vec!["OLD".into()], at(1))
            .unwrap();
        registry
            .snapshot_roster(
                "room",
                pairs.iter().map(|(l, k)| (l.to_string(), k.to_string())),
            )
            .unwrap();
        (dir, registry)
    }

    #[test]
    fn a_label_record_is_adopted_by_the_snapshot_key_and_never_by_a_second() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        // A look-alike seen first adopts nothing and does not use the label up.
        let lookalike = registry
            .observe("room", "OLD", Some("FAKE"), at(19))
            .unwrap();
        assert!(!lookalike.bootstrapped_as_existing);
        assert_eq!(lookalike.observation_count, 1);
        assert_eq!(
            registry
                .get("room", "OLD", Some("FAKE"))
                .unwrap()
                .unwrap()
                .observation_count,
            1
        );
        let real = registry
            .observe("room", "OLD", Some("REAL"), at(20))
            .unwrap();
        assert!(real.bootstrapped_as_existing);
        // Once adopted, nobody else may, even if a snapshot pair existed.
        assert!(!registry.adoption_allowed("room", "OLD", "REAL").unwrap());
        let again = registry
            .observe("room", "OLD", Some("FAKE"), at(21))
            .unwrap();
        assert!(!again.bootstrapped_as_existing);
    }

    #[test]
    fn a_look_alike_reads_no_tenure_before_or_after_the_real_key_adopts() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        assert!(registry.get("room", "OLD", Some("FAKE")).unwrap().is_none());
        registry
            .observe("room", "OLD", Some("REAL"), at(20))
            .unwrap();
        assert!(registry.get("room", "OLD", Some("FAKE")).unwrap().is_none());
        assert!(registry.get("room", "OLD", Some("REAL")).unwrap().is_some());
    }

    #[test]
    fn an_ambiguous_or_later_listed_label_is_not_in_the_snapshot() {
        // OLD was ambiguous (or absent) at the snapshot, so it is not in it.
        let (_dir, registry) = registry_with_old(&[]);
        let one = registry.observe("room", "OLD", Some("A"), at(20)).unwrap();
        assert!(!one.bootstrapped_as_existing);
        let later = registry.observe("room", "OLD", Some("B"), at(21)).unwrap();
        assert!(!later.bootstrapped_as_existing);
    }

    #[test]
    fn the_snapshot_is_taken_once() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        assert!(!registry
            .snapshot_roster("room", vec![("OLD".to_owned(), "FAKE".to_owned())])
            .unwrap());
        assert!(registry.adoption_allowed("room", "OLD", "REAL").unwrap());
        assert!(!registry.adoption_allowed("room", "OLD", "FAKE").unwrap());
    }

    #[test]
    fn before_the_snapshot_nothing_is_stored_and_the_tier_is_lowest() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("m.redb")).unwrap();
        registry
            .bootstrap_room("room", vec!["OLD".into()], at(1))
            .unwrap();
        let seen = registry
            .observe("room", "OLD", Some("REAL"), at(20))
            .unwrap();
        assert_eq!(seen.observation_count, 0);
        assert!(registry.get("room", "OLD", Some("REAL")).unwrap().is_none());
    }

    #[test]
    fn a_keyless_observation_never_ages_up_and_stores_nothing() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        for day in 1..=28 {
            let keyless = registry.observe("room", "OLD", None, at(day)).unwrap();
            assert_eq!(
                keyless.trust_tier(at(day), false, &policy()),
                TrustTier::Probationary
            );
        }
        // The label record is untouched and still readable for protections.
        let label = registry.label_record("room", "OLD").unwrap().unwrap();
        assert_eq!(label.observation_count, 0);
        assert!(
            registry
                .get("room", "OLD", Some("REAL"))
                .unwrap()
                .unwrap()
                .bootstrapped_as_existing
        );
    }

    #[test]
    fn a_record_in_the_label_keyed_format_still_loads() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("members.redb");
        {
            let db = Database::create(&path).unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut members = write.open_table(MEMBERS).unwrap();
                let record = br#"{"room_owner":"room","member_id":"OLD","first_observed_at":"2026-01-01T00:00:00Z","last_observed_at":"2026-01-01T00:00:00Z","observation_count":9,"active_days":9,"bootstrapped_as_existing":false}"#;
                members.insert("room:OLD", record.as_slice()).unwrap();
                let mut meta = write.open_table(META).unwrap();
                meta.insert("bootstrapped:room", 1).unwrap();
            }
            write.commit().unwrap();
        }
        let registry = MemberRegistry::open(&path).unwrap();
        registry
            .snapshot_roster("room", vec![("OLD".to_owned(), "REAL".to_owned())])
            .unwrap();
        let seen = registry
            .observe("room", "OLD", Some("REAL"), at(20))
            .unwrap();
        assert_eq!(seen.observation_count, 10);
        assert_eq!(seen.active_days, 10);
    }

    #[test]
    fn an_adoption_already_made_blocks_any_later_pair() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        registry
            .observe("room", "OLD", Some("REAL"), at(20))
            .unwrap();
        // Simulate a retaken snapshot that now names a different key.
        {
            let write = registry.database.begin_write().unwrap();
            write
                .open_table(SNAPSHOT)
                .unwrap()
                .insert("room:OLD", "FAKE")
                .unwrap();
            write.commit().unwrap();
        }
        assert!(registry
            .adoption_allowed("room", "OLD", "FAKE")
            .is_ok_and(|ok| !ok));
        let fake = registry
            .observe("room", "OLD", Some("FAKE"), at(21))
            .unwrap();
        assert!(!fake.bootstrapped_as_existing);
        assert!(registry.get("room", "OLD", Some("FAKE")).unwrap().is_some());
    }

    #[test]
    fn an_empty_snapshot_or_one_before_bootstrap_writes_no_marker() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("m.redb")).unwrap();
        let pair = || vec![("OLD".to_owned(), "REAL".to_owned())];
        assert!(
            !registry.snapshot_roster("room", pair()).unwrap(),
            "not bootstrapped"
        );
        assert!(!registry.is_snapshotted("room").unwrap());
        registry
            .bootstrap_room("room", vec!["OLD".into()], at(1))
            .unwrap();
        assert!(!registry
            .snapshot_roster("room", Vec::<(String, String)>::new())
            .unwrap());
        assert!(
            !registry.is_snapshotted("room").unwrap(),
            "empty: no marker"
        );
        assert!(registry.snapshot_roster("room", pair()).unwrap());
    }

    #[test]
    fn extending_the_snapshot_adds_missing_labels_and_keeps_existing_pairs() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        let added = registry
            .extend_snapshot(
                "room",
                vec![
                    ("OLD".to_owned(), "FAKE".to_owned()),
                    ("NEW".to_owned(), "K-NEW".to_owned()),
                ],
            )
            .unwrap();
        assert_eq!(added, 1);
        assert!(registry.adoption_allowed("room", "OLD", "REAL").unwrap());
        assert!(!registry.adoption_allowed("room", "OLD", "FAKE").unwrap());
        assert!(registry.adoption_allowed("room", "NEW", "K-NEW").unwrap());
    }

    #[test]
    fn extending_writes_the_marker_when_the_first_snapshot_was_empty() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("m.redb")).unwrap();
        registry
            .bootstrap_room("room", vec!["OLD".into()], at(1))
            .unwrap();
        registry
            .extend_snapshot("room", vec![("OLD".to_owned(), "REAL".to_owned())])
            .unwrap();
        assert!(registry.is_snapshotted("room").unwrap());
        assert!(
            registry
                .observe("room", "OLD", Some("REAL"), at(20))
                .unwrap()
                .bootstrapped_as_existing
        );
    }

    /// A message with no key is never "the first message observed".
    #[test]
    fn a_keyless_record_is_dated_before_its_observation() {
        let (_dir, registry) = registry_with_old(&[("OLD", "REAL")]);
        let keyless = registry.observe("room", "OLD", None, at(20)).unwrap();
        assert!(keyless.first_observed_at < at(20));
    }

    #[test]
    fn labels_without_a_pair_are_listed_and_missing_pairs_are_previewed() {
        let dir = tempdir().unwrap();
        let registry = MemberRegistry::open(&dir.path().join("m.redb")).unwrap();
        registry
            .bootstrap_room("room", vec!["PAIRED".into(), "BARE".into()], at(1))
            .unwrap();
        registry
            .observe("room", "NEWER", Some("K-N"), at(2))
            .unwrap();
        registry
            .snapshot_roster("room", vec![("PAIRED".to_owned(), "K-P".to_owned())])
            .unwrap();
        registry
            .observe("room", "NEWER", Some("K-N"), at(3))
            .unwrap();
        assert_eq!(
            registry.bootstrapped_labels_without_pair("room").unwrap(),
            vec!["BARE".to_owned()]
        );
        let missing = registry
            .snapshot_missing(
                "room",
                vec![
                    ("PAIRED".to_owned(), "K-P".to_owned()),
                    ("BARE".to_owned(), "K-B".to_owned()),
                ],
            )
            .unwrap();
        assert_eq!(missing, vec![("BARE".to_owned(), "K-B".to_owned())]);
        // Previewing writes nothing.
        assert_eq!(
            registry
                .bootstrapped_labels_without_pair("room")
                .unwrap()
                .len(),
            1
        );
    }
}
