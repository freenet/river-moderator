use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
    sync::Mutex,
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    config::Mode,
    event::{TemporalSignals, VerifiedMessage},
    membership::MemberTenure,
    verdict::{Category, Decision},
};

pub const AUDIT_SCHEMA_VERSION: u32 = 2;
pub const DECISION_AUDIT_SCHEMA_VERSION: u32 = 2;

/// Above this size a record loses its oldest context messages.
const MAX_RECORD_BYTES: usize = 256 * 1024;

/// Encode a record, dropping its oldest context until it fits
/// [`MAX_RECORD_BYTES`]. Never an error for size: nothing is enforced without
/// its record, so refusing one would let the offence go. The trigger is always
/// kept whole; its content is bounded by `audit.max_message_bytes`.
fn encode_bounded<R: Clone + Serialize>(
    record: &R,
    context: fn(&mut R) -> &mut Vec<VerifiedMessage>,
) -> Result<Vec<u8>> {
    let mut encoded = serde_json::to_vec(record)?;
    if encoded.len() <= MAX_RECORD_BYTES {
        return Ok(encoded);
    }
    let mut record = record.clone();
    let mut dropped = 0usize;
    while encoded.len() > MAX_RECORD_BYTES && !context(&mut record).is_empty() {
        context(&mut record).remove(0);
        dropped += 1;
        encoded = serde_json::to_vec(&record)?;
    }
    tracing::warn!(
        dropped,
        "audit record was too large; its oldest context messages were left out"
    );
    Ok(encoded)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionAuditRecord {
    pub schema_version: u32,
    pub decision_id: String,
    pub recorded_at: DateTime<Utc>,
    pub mode: Mode,
    pub room_owner: String,
    pub trigger: VerifiedMessage,
    pub context: Vec<VerifiedMessage>,
    pub temporal_signals: TemporalSignals,
    pub tenure: MemberTenure,
    pub classifier_model: String,
    pub verifier_model: Option<String>,
    pub classifier: Decision,
    pub verifier: Option<Decision>,
    pub classifier_prompt_tokens: u64,
    pub classifier_completion_tokens: u64,
    #[serde(default)]
    pub classifier_cost_microusd: u64,
    pub verifier_prompt_tokens: Option<u64>,
    pub verifier_completion_tokens: Option<u64>,
    #[serde(default)]
    pub verifier_cost_microusd: Option<u64>,
    pub classifier_latency_ms: u64,
    pub verifier_latency_ms: Option<u64>,
    #[serde(default)]
    pub day_cost_microusd: u64,
    #[serde(default)]
    pub month_cost_microusd: u64,
    /// The newcomer lane's spend, and both lanes together. `day_cost` and
    /// `month_cost` above are the GENERAL lane's, as they always were.
    #[serde(default)]
    pub newcomer_day_cost_microusd: u64,
    #[serde(default)]
    pub newcomer_month_cost_microusd: u64,
    #[serde(default)]
    pub total_day_cost_microusd: u64,
    #[serde(default)]
    pub total_month_cost_microusd: u64,
    pub decided_action: crate::verdict::Action,
    pub classified_content_hash: String,
    /// Why the decision is not simply what the passes said: a second opinion
    /// that could not be obtained, retried, or overridden by the fixed
    /// escalation. Absent when nothing of the kind happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_opinion_note: Option<String>,
    /// Set when the model had been asked about `trigger` before and was asked
    /// again because this member reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_look_for: Option<String>,
}

impl DecisionAuditRecord {
    pub fn validate(&self, max_context_messages: usize, max_message_bytes: usize) -> Result<()> {
        anyhow::ensure!(
            self.schema_version == DECISION_AUDIT_SCHEMA_VERSION,
            "unsupported decision audit schema"
        );
        anyhow::ensure!(!self.decision_id.is_empty(), "decision ID is empty");
        anyhow::ensure!(
            self.trigger.author_id == self.tenure.member_id,
            "trigger author and tenure member differ"
        );
        anyhow::ensure!(
            self.trigger.content_hash() == self.classified_content_hash,
            "classified content hash does not match trigger"
        );
        anyhow::ensure!(
            self.context.len() <= max_context_messages,
            "decision audit context has too many messages"
        );
        anyhow::ensure!(
            self.trigger.content.len() <= max_message_bytes
                && self
                    .context
                    .iter()
                    .all(|message| message.content.len() <= max_message_bytes),
            "decision audit message exceeds size limit"
        );
        self.classifier.validate().map_err(anyhow::Error::msg)?;
        if let Some(verifier) = &self.verifier {
            verifier.validate().map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Pending,
    ShadowOnly,
    Executed,
    RefusedProtectedIdentity,
    RefusedDescendantCollateral,
    RefusedChangedOrDeletedMessage,
    RefusedStaleAuthorization,
    RateLimited,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WarningEvidence {
    pub category: Category,
    pub warned_at: DateTime<Utc>,
    pub triggering_message_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelEvidence {
    pub model: String,
    pub prompt_version: String,
    pub classifier_request_id: String,
    pub classifier: Decision,
    pub verifier_request_id: Option<String>,
    pub verifier: Option<Decision>,
    pub reserved_microusd: u64,
    pub actual_microusd: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MembershipEvidence {
    pub target_member_id: String,
    /// Base58 Ed25519 verifying key from fresh River membership state.
    pub target_verifying_key: Option<String>,
    pub target_nickname: String,
    pub first_observed_at: DateTime<Utc>,
    pub observation_count: u64,
    pub active_days: u32,
    pub bootstrapped_as_existing: bool,
    pub invited_by_member_id: Option<String>,
    pub ancestor_member_ids: Vec<String>,
    pub descendant_member_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BanAuditRecord {
    pub schema_version: u32,
    pub decision_id: String,
    pub recorded_at: DateTime<Utc>,
    pub room_owner: String,
    pub outcome: AuditOutcome,
    pub normalized_reason: String,
    pub trigger: VerifiedMessage,
    pub context: Vec<VerifiedMessage>,
    pub temporal_signals: TemporalSignals,
    pub warning_history: Vec<WarningEvidence>,
    pub model: ModelEvidence,
    pub membership: MembershipEvidence,
    pub classified_content_hash: String,
    pub river_result: Option<String>,
}

impl BanAuditRecord {
    pub fn validate(&self, max_context_messages: usize, max_message_bytes: usize) -> Result<()> {
        anyhow::ensure!(
            self.schema_version == AUDIT_SCHEMA_VERSION,
            "unsupported audit schema"
        );
        anyhow::ensure!(!self.decision_id.is_empty(), "decision ID is empty");
        anyhow::ensure!(
            !self.membership.target_member_id.is_empty(),
            "target member ID is empty"
        );
        anyhow::ensure!(
            self.normalized_reason.len() <= 240,
            "normalized reason is too long"
        );
        anyhow::ensure!(
            self.context.len() <= max_context_messages,
            "audit context has too many messages"
        );
        anyhow::ensure!(
            self.trigger.content.len() <= max_message_bytes,
            "trigger exceeds audit message size"
        );
        anyhow::ensure!(
            self.context
                .iter()
                .all(|message| message.content.len() <= max_message_bytes),
            "context message exceeds audit message size"
        );
        anyhow::ensure!(
            self.trigger.author_id == self.membership.target_member_id,
            "trigger author and ban target differ"
        );
        anyhow::ensure!(
            self.trigger.content_hash() == self.classified_content_hash,
            "classified content hash does not match trigger"
        );
        self.model
            .classifier
            .validate()
            .map_err(anyhow::Error::msg)?;
        if let Some(verifier) = &self.model.verifier {
            verifier.validate().map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
}

/// Append-only audit log. A pending record is synced before an enforcer request;
/// its outcome is a separate record with the same decision ID.
pub struct AuditLog {
    file: Mutex<File>,
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(path)
            .with_context(|| format!("cannot open audit log {}", path.display()))?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn append_ban(
        &self,
        record: &BanAuditRecord,
        max_context_messages: usize,
        max_message_bytes: usize,
    ) -> Result<()> {
        record.validate(max_context_messages, max_message_bytes)?;
        let mut encoded = encode_bounded(record, |record| &mut record.context)?;
        encoded.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        file.write_all(&encoded)?;
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }

    pub fn read_all(path: &Path) -> Result<Vec<BanAuditRecord>> {
        let file = File::open(path)?;
        BufReader::new(file)
            .lines()
            .map(|line| Ok(serde_json::from_str(&line?)?))
            .collect()
    }
}

pub struct DecisionAuditLog {
    file: Mutex<File>,
}

impl DecisionAuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(path)
            .with_context(|| format!("cannot open decision audit log {}", path.display()))?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn append(
        &self,
        record: &DecisionAuditRecord,
        max_context_messages: usize,
        max_message_bytes: usize,
    ) -> Result<()> {
        record.validate(max_context_messages, max_message_bytes)?;
        let mut encoded = encode_bounded(record, |record| &mut record.context)?;
        encoded.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("decision audit lock poisoned"))?;
        file.write_all(&encoded)?;
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::{Action, Category};
    use tempfile::tempdir;

    fn message() -> VerifiedMessage {
        let now = Utc::now();
        VerifiedMessage {
            message_id: "message-1".into(),
            room_owner: "owner".into(),
            author_id: "full-member-id".into(),
            nickname: "nick".into(),
            content: "trigger text".into(),
            author_claimed_at: now,
            first_observed_at: now,
            edited: false,
            reply_to_message_id: None,
            reply_to_author_id: None,
            mentions: None,
            author_verifying_key: None,
        }
    }

    fn record() -> BanAuditRecord {
        let trigger = message();
        BanAuditRecord {
            schema_version: AUDIT_SCHEMA_VERSION,
            decision_id: "decision-1".into(),
            recorded_at: Utc::now(),
            room_owner: "owner".into(),
            outcome: AuditOutcome::Pending,
            normalized_reason: "severe spam".into(),
            context: vec![trigger.clone()],
            temporal_signals: TemporalSignals {
                author_messages_10_seconds: 3,
                author_messages_1_minute: 3,
                author_messages_5_minutes: 3,
                milliseconds_since_author_previous: Some(500),
                exact_duplicate_count_5_minutes: 2,
                claimed_clock_skew_seconds: 0,
                counts_may_be_inflated: false,
            },
            warning_history: vec![],
            model: ModelEvidence {
                model: "test-model".into(),
                prompt_version: "v1".into(),
                classifier_request_id: "request-1".into(),
                classifier: Decision {
                    action: Action::Ban,
                    category: Category::Abuse,
                    reason: "repeated unsolicited promotion".into(),
                    about_nickname: false,
                },
                verifier_request_id: Some("request-2".into()),
                verifier: Some(Decision {
                    action: Action::Ban,
                    category: Category::Abuse,
                    reason: "evidence supports spam classification".into(),
                    about_nickname: false,
                }),
                reserved_microusd: 400,
                actual_microusd: Some(80),
            },
            membership: MembershipEvidence {
                target_member_id: trigger.author_id.clone(),
                target_verifying_key: Some("full-base58-verifying-key".into()),
                target_nickname: trigger.nickname.clone(),
                first_observed_at: trigger.first_observed_at,
                observation_count: 3,
                active_days: 1,
                bootstrapped_as_existing: false,
                invited_by_member_id: Some("invite-bot-full-id".into()),
                ancestor_member_ids: vec!["invite-bot-full-id".into()],
                descendant_member_ids: vec![],
            },
            classified_content_hash: trigger.content_hash(),
            trigger,
            river_result: None,
        }
    }

    #[test]
    fn durable_audit_round_trip_contains_full_member_and_context() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.append_ban(&record(), 20, 4096).unwrap();
        let records = AuditLog::read_all(&path).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].membership.target_member_id, "full-member-id");
        assert_eq!(records[0].context[0].content, "trigger text");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// A record too large to write whole loses its oldest context, and only
    /// that; a trigger that is too large by itself is still written.
    #[test]
    fn an_oversized_record_keeps_its_trigger_and_newest_context() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        let mut large = record();
        large.context = (0..20)
            .map(|n| VerifiedMessage {
                message_id: format!("context-{n}"),
                content: "\u{1}".repeat(4096),
                ..message()
            })
            .collect();
        log.append_ban(&large, 20, 4096).unwrap();
        let mut huge = large.clone();
        huge.trigger.content = "\u{1}".repeat(MAX_RECORD_BYTES);
        huge.context.clear();
        assert!(encode_bounded(&huge, |r| &mut r.context).unwrap().len() > MAX_RECORD_BYTES);

        assert!(std::fs::metadata(&path).unwrap().len() <= MAX_RECORD_BYTES as u64 + 1);
        let written = AuditLog::read_all(&path).unwrap().remove(0);
        assert_eq!(written.trigger, large.trigger);
        let kept = written.context.len();
        assert!((1..20).contains(&kept), "{kept}");
        assert_eq!(written.context, large.context[20 - kept..]);
    }

    #[test]
    fn refuses_target_not_matching_authenticated_author() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        let mut bad = record();
        bad.membership.target_member_id = "victim-selected-by-prompt".into();
        assert!(log.append_ban(&bad, 20, 4096).is_err());
    }
}
