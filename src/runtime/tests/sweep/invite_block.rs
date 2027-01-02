//! The sweep for members invited from addresses blocked since, against the fake
//! riverctl. What the files mean is tested in `crate::invite_block`.

use super::*;
use crate::runtime::invite_sweep::InviteSweeper;

struct Room {
    rig: Rig,
    members: MemberRegistry,
    sweeper: InviteSweeper,
    audit: AuditLog,
}

impl Room {
    /// A room whose listed members were there before the first sweep.
    async fn with(present: &[&str]) -> Self {
        let mut rig = rig(Vec::new());
        rig.config.gkapi = Some(crate::config::GkapiConfig {
            invite_blocklist_path: rig.control.join("blocklist"),
            invite_members_path: rig.control.join("invites"),
            vpn_ranges_path: None,
            max_bans_per_hour: 10,
        });
        std::fs::write(rig.control.join("blocklist"), "").unwrap();
        std::fs::write(rig.control.join("invites"), "").unwrap();
        let members = rig.state.members().unwrap();
        members
            .bootstrap_room(OWNER, ["OLDTIMER".to_owned()], Utc::now())
            .unwrap();
        members
            .snapshot_roster(OWNER, [("OTHER".to_owned(), "KEYOTHER".to_owned())])
            .unwrap();
        let mut room = Self {
            sweeper: InviteSweeper::new(rig.config.gkapi.as_ref().unwrap()),
            audit: audit_log(&rig),
            members,
            rig,
        };
        room.list(present).await;
        room.sweep().await;
        assert!(room.banned().is_empty());
        room
    }

    async fn list(&self, ids: &[&str]) {
        let rows: Vec<_> = ids.iter().map(|id| (*id, false)).collect();
        set_members(&self.rig, &rows);
        let listed = fetch_roster(&self.rig.config.river, OWNER).await.unwrap();
        *self.rig.roster.write().await = listed;
    }

    fn invite(&self, id: &str, address: &str, age: Duration) {
        let path = self.rig.control.join("invites");
        let mut text = std::fs::read_to_string(&path).unwrap();
        text += &format!("{id} {address} {}\n", (Utc::now() - age).timestamp());
        std::fs::write(path, text).unwrap();
    }

    fn block(&self, entries: &str) {
        std::fs::write(self.rig.control.join("blocklist"), entries).unwrap();
    }

    fn post(&self, id: &str, content: &str, age: Duration) {
        let at = Utc::now() - age;
        let key = format!("KEY{id}");
        let message = VerifiedMessage {
            message_id: format!("{id}-{}", at.timestamp_micros()),
            room_owner: OWNER.into(),
            author_id: id.into(),
            first_observed_at: at,
            author_verifying_key: Some(key.clone()),
            ..message(content)
        };
        self.rig.state.record_message(message, 200, 4096).unwrap();
        self.members.observe(OWNER, id, Some(&key), at).unwrap();
    }

    async fn try_sweep(&mut self) -> Result<()> {
        // Times are kept in milliseconds, and ties count as unknown order.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let rig = &self.rig;
        self.sweeper
            .sweep(
                &rig.config,
                &rig.state,
                &self.members,
                &rig.roster,
                &self.audit,
            )
            .await
    }

    async fn sweep(&mut self) {
        self.try_sweep().await.unwrap();
    }

    /// The keys riverctl was told to ban, sorted.
    fn banned(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .rig
            .calls_matching("member ban")
            .iter()
            .map(|call| {
                call.split_whitespace()
                    .find_map(|word| word.strip_prefix("KEY"))
                    .expect("bans are made by full key")
                    .to_owned()
            })
            .collect();
        keys.sort();
        keys
    }

    fn audited(&self) -> Vec<BanAuditRecord> {
        AuditLog::read_all(&self.rig._dir.path().join("ban-audit.jsonl")).unwrap()
    }
}

const MINUTE: Duration = Duration::minutes(1);

#[tokio::test]
async fn a_blocked_address_removes_whoever_it_invited_lately() {
    let mut room = Room::with(&["NEAR", "FAR", "ELSEWHERE", "UNKNOWN"]).await;
    room.invite("NEAR", "203.0.113.7", Duration::hours(47));
    room.invite("FAR", "203.0.113.7", Duration::hours(49));
    room.invite("ELSEWHERE", "203.0.113.8", MINUTE);
    room.post("NEAR", "hello all", MINUTE);
    room.sweep().await;
    assert!(room.banned().is_empty(), "nothing is blocked yet");

    room.block("203.0.113.7 # banned accounts: A B\n");
    room.sweep().await;
    assert_eq!(room.banned(), ["NEAR"]);
    // The ordinary guards against taking others along stay on.
    let call = &room.rig.calls_matching("member ban")[0];
    for guard in ["--require-no-descendants", "--require-not-deputy"] {
        assert!(call.contains(guard), "{call}");
    }

    let audited = room.audited();
    let outcomes: Vec<_> = audited.iter().map(|record| &record.outcome).collect();
    assert_eq!(outcomes, [&AuditOutcome::Pending, &AuditOutcome::Executed]);
    let last = audited.last().unwrap();
    assert_eq!(last.membership.target_member_id, "NEAR");
    assert_eq!(
        last.membership.target_verifying_key.as_deref(),
        Some("KEYNEAR")
    );
    assert!(last.normalized_reason.contains("203.0.113.7/32"));
    assert_eq!(last.model.model, "invite-blocklist + missing-verifier");

    // The roster may still list them for a moment.
    room.sweep().await;
    assert_eq!(room.banned(), ["NEAR"]);
}

#[tokio::test]
async fn a_blocked_range_removes_only_fresh_members_who_said_nothing() {
    let ids = ["SILENT", "NOTICE", "SPOKE", "FORGOTTEN", "OLDER"];
    let mut room = Room::with(&ids).await;
    for id in ["SILENT", "NOTICE", "SPOKE", "FORGOTTEN"] {
        room.invite(id, "203.0.113.7", Duration::minutes(110));
    }
    room.invite("OLDER", "203.0.113.7", Duration::minutes(130));
    room.post("NOTICE", "joined the room", Duration::minutes(100));
    room.post("SPOKE", "joined the room", Duration::minutes(100));
    room.post("SPOKE", "hello all", MINUTE);
    // Was heard from, but the message has left the short room history.
    room.members
        .observe(OWNER, "FORGOTTEN", Some("KEYFORGOTTEN"), Utc::now())
        .unwrap();
    room.block("203.0.113.0/24\n");
    room.sweep().await;
    assert_eq!(room.banned(), ["NOTICE", "SILENT"]);
}

#[tokio::test]
async fn an_invite_kept_from_before_the_block_is_removed_on_joining() {
    let mut room = Room::with(&["PRESENT"]).await;
    for id in ["PRESENT", "HOARDER", "TALKER", "RETURNING"] {
        room.invite(id, "203.0.113.7", Duration::days(20));
    }
    // Dropped from the member list for being quiet, and listed again on posting.
    room.post("RETURNING", "hello all", Duration::days(3));
    room.block("203.0.113.0/24\n");
    room.sweep().await;
    assert!(room.banned().is_empty());

    room.post("TALKER", "first!", Duration::zero());
    room.list(&["PRESENT", "HOARDER", "TALKER", "RETURNING"])
        .await;
    room.sweep().await;
    assert_eq!(room.banned(), ["HOARDER", "TALKER"]);
}

/// The times are kept, so a restart neither forgets who joined after a block nor
/// takes the members it finds for new ones.
#[tokio::test]
async fn a_restart_does_not_change_who_joined_when() {
    let mut room = Room::with(&["PRESENT"]).await;
    room.invite("PRESENT", "203.0.113.7", Duration::days(20));
    room.invite("HOARDER", "203.0.113.7", Duration::days(20));
    room.block("203.0.113.0/24\n");
    room.sweep().await;
    room.sweeper = InviteSweeper::new(room.rig.config.gkapi.as_ref().unwrap());
    room.list(&["PRESENT", "HOARDER"]).await;
    room.sweep().await;
    assert_eq!(room.banned(), ["HOARDER"]);
}

/// A block and an arrival while the service was down came in an unknown order.
#[tokio::test]
async fn joining_during_an_outage_is_not_joining_after_the_block() {
    let mut room = Room::with(&["OTHER"]).await;
    room.invite("MEANWHILE", "203.0.113.7", Duration::days(20));
    room.block("203.0.113.0/24\n");
    room.list(&["OTHER", "MEANWHILE"]).await;
    room.sweeper = InviteSweeper::new(room.rig.config.gkapi.as_ref().unwrap());
    // The shared roster fills up only after the first sweep.
    let full = std::mem::take(&mut *room.rig.roster.write().await);
    room.sweep().await;
    *room.rig.roster.write().await = full;
    room.sweep().await;
    assert!(room.banned().is_empty());
}

#[tokio::test]
async fn someone_who_joined_before_the_block_did_not_hoard() {
    let mut room = Room::with(&["OTHER"]).await;
    room.invite("EARLY", "203.0.113.7", Duration::days(20));
    room.list(&["OTHER", "EARLY"]).await;
    room.sweep().await;
    room.block("203.0.113.0/24\n");
    room.sweep().await;
    // An entry that ends and comes back counts from its return.
    room.block("");
    room.sweep().await;
    room.block("203.0.113.0/24\n");
    room.sweep().await;
    assert!(room.banned().is_empty());
}

#[tokio::test]
async fn an_expired_entry_removes_nobody() {
    let mut room = Room::with(&["NEAR"]).await;
    room.invite("NEAR", "203.0.113.7", MINUTE);
    room.invite("LATER", "203.0.113.7", MINUTE);
    let past = (Utc::now() - MINUTE).to_rfc3339();
    room.block(&format!(
        "203.0.113.7 until={past}\n203.0.113.0/24 until={past}\n"
    ));
    room.sweep().await;
    room.list(&["NEAR", "LATER"]).await;
    room.sweep().await;
    assert!(room.banned().is_empty());
}

#[tokio::test]
async fn members_with_standing_are_spared() {
    let exempt = [
        "REGULAR", "OLDTIMER", "GUARDED", "SERVICE", "DEPUTY", "OVERRIDE",
    ];
    let mut room = Room::with(&["OTHER"]).await;
    room.rig.config.room.protected_member_ids = vec!["GUARDED".into()];
    room.rig.config.room.service_member_ids = vec!["SERVICE".into()];
    room.rig.config.policy.banned_key_overrides = vec!["KEYOVERRIDE".into()];
    for minute in 0..10 {
        let age = Duration::days(2) - Duration::minutes(minute);
        room.post("REGULAR", &format!("message {minute}"), age);
    }
    for id in exempt.iter().chain(&["NEWCOMER"]) {
        room.invite(id, "203.0.113.7", MINUTE);
    }
    room.block("203.0.113.7\n");
    room.sweep().await;
    let mut everyone = exempt.to_vec();
    everyone.push("NEWCOMER");
    room.list(&everyone).await;
    {
        let mut roster = room.rig.roster.write().await;
        roster.deputies.insert("DEPUTY".into());
        roster.deputy_keys.insert("KEYDEPUTY".into());
    }
    room.sweep().await;
    assert_eq!(room.banned(), ["NEWCOMER"]);
}

#[tokio::test]
async fn a_label_shared_by_two_keys_is_left_alone() {
    let mut room = Room::with(&["NEAR"]).await;
    room.invite("NEAR", "203.0.113.7", MINUTE);
    room.rig
        .roster
        .write()
        .await
        .ambiguous_labels
        .insert("NEAR".into());
    room.block("203.0.113.7\n");
    room.sweep().await;
    assert!(room.banned().is_empty());
}

/// A wrong list cannot empty the room: the limit holds across sweeps and restarts,
/// and the operator is told.
#[tokio::test]
async fn no_more_than_the_hourly_limit_are_removed() {
    let ids: Vec<String> = (0..8).map(|n| format!("MEMBER{n}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let mut room = Room::with(&["OTHER"]).await;
    room.rig.config.gkapi.as_mut().unwrap().max_bans_per_hour = 3;
    for id in &ids {
        room.invite(id, "203.0.113.7", MINUTE);
    }
    room.block("203.0.0.0/16\n");
    room.list(&ids).await;
    for _ in 0..3 {
        room.sweeper = InviteSweeper::new(room.rig.config.gkapi.as_ref().unwrap());
        room.sweep().await;
        assert_eq!(room.banned().len(), 3);
    }
    assert!(alarm_count(crate::alarm::AlarmKind::InviteBanCapReached) > 0);
    // Correcting the list ends it.
    room.block("");
    room.rig.config.gkapi.as_mut().unwrap().max_bans_per_hour = 10;
    room.sweeper = InviteSweeper::new(room.rig.config.gkapi.as_ref().unwrap());
    room.sweep().await;
    assert_eq!(room.banned().len(), 3);
}

/// New arrivals use the newcomer limits even if they never posted, so that they
/// neither wait for nor use up the few bans kept for established members.
#[tokio::test]
async fn silent_arrivals_use_the_newcomer_ban_limits() {
    let mut room = Room::with(&["OTHER"]).await;
    room.rig.config.policy.bans_per_hour = 1;
    for id in ["ONE", "TWO", "THREE"] {
        room.invite(id, "203.0.113.7", MINUTE);
    }
    room.list(&["ONE", "TWO", "THREE"]).await;
    room.block("203.0.113.7\n");
    room.sweep().await;
    assert_eq!(room.banned().len(), 3);
}

#[tokio::test]
async fn nobody_is_removed_while_a_file_cannot_be_read() {
    let mut room = Room::with(&["NEAR"]).await;
    room.invite("NEAR", "203.0.113.7", MINUTE);
    room.block("203.0.113.7\n");
    let (invites, aside) = (
        room.rig.control.join("invites"),
        room.rig.control.join("aside"),
    );
    std::fs::rename(&invites, &aside).unwrap();
    room.sweep().await;
    assert!(room.banned().is_empty());
    std::fs::rename(&aside, &invites).unwrap();
    room.sweep().await;
    assert_eq!(room.banned(), ["NEAR"]);
}

#[tokio::test]
async fn a_failed_ban_is_recorded_and_not_repeated_at_once() {
    let mut room = Room::with(&["NEAR"]).await;
    room.invite("NEAR", "203.0.113.7", MINUTE);
    room.block("203.0.113.7\n");
    std::fs::write(room.rig.control.join("ban_has_descendants"), "").unwrap();
    room.sweep().await;
    room.sweep().await;
    assert_eq!(room.banned(), ["NEAR"], "one attempt");
    assert_eq!(room.audited().last().unwrap().outcome, AuditOutcome::Failed);
}

#[tokio::test]
async fn outside_enforce_mode_it_only_says_what_it_would_do() {
    let mut room = Room::with(&["NEAR"]).await;
    room.rig.config.service.mode = Mode::Shadow;
    room.invite("NEAR", "203.0.113.7", MINUTE);
    room.block("203.0.113.7\n");
    room.sweep().await;
    room.sweep().await;
    assert!(room.banned().is_empty());
    let outcomes: Vec<_> = room.audited().into_iter().map(|r| r.outcome).collect();
    assert_eq!(outcomes, [AuditOutcome::ShadowOnly]);
}

/// Without the members' first listing nobody can be told from a new arrival.
#[tokio::test]
async fn it_waits_for_a_first_full_reading_of_the_room() {
    let mut room = Room::with(&[]).await;
    room.sweeper = InviteSweeper::new(room.rig.config.gkapi.as_ref().unwrap());
    room.invite("PRESENT", "203.0.113.7", Duration::days(20));
    room.block("203.0.113.0/24\n");
    std::fs::remove_file(room.rig.control.join("members.json")).unwrap();
    assert!(room.try_sweep().await.is_err());
    // The events so far named one member; the room has two.
    room.list(&["OTHER", "PRESENT"]).await;
    let full = std::mem::take(&mut *room.rig.roster.write().await);
    room.sweep().await;
    *room.rig.roster.write().await = full;
    room.sweep().await;
    assert!(room.banned().is_empty());
}
