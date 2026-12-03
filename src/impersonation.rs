//! Same-name impersonation: a member whose nickname matches another current
//! member's.
//!
//! River does not make nicknames unique, and a message is shown under its
//! author's nickname, so a second "Ravon" cannot be told apart from the first
//! by anyone reading the room. A member can join under the nickname of a
//! deputy and post an ordinary greeting. Both model passes can see what it is ("nickname appears to impersonate an existing
//! moderator"), but they filed it under `abuse`, whose fixed reply is "That
//! doesn't belong in this room". That reply does not say what the problem is,
//! and nothing escalated to a ban.
//!
//! The check reads the room's live member list, not a configured list of
//! names, so every current member's nickname is covered. Which of two members
//! is the impersonator is decided by who held the NAME first, as recorded by
//! `ModerationState::observe_nicknames`. Who joined the room first is the wrong
//! question: an older member who renames to a newer member's name would
//! otherwise get the newer member banned.

use std::{collections::HashSet, sync::OnceLock};

use chrono::{DateTime, Duration, Utc};

use crate::{
    name_guard::normalize,
    state::{ImpersonationWarning, NicknameHolding},
};

/// The form two nicknames are compared in.
///
/// `name_guard::normalize` folds case, zero-width characters and the common
/// Cyrillic look-alikes, and collapses whitespace. Spaces are then removed so
/// that "Ivan Foster" and "IvanFoster" compare equal, which is how the
/// protected-name tier in `name_guard` already compares them. A suffix is NOT
/// folded away: "Ravon2" is a different name from "Ravon", which is exactly
/// what a member with several devices is asked to use.
pub fn comparable(nickname: &str) -> String {
    normalize(nickname).replace(' ', "")
}

/// First words of River's default handles, from `river/ui/src/nickname.rs`
/// (`FIRST_NAMES`, river commit b1bc4373).
const DEFAULT_FIRST_WORDS: [&str; 100] = [
    "Acid", "Zero", "Crash", "Cyber", "Ghost", "Neon", "Razor", "Static", "Phantom", "Chrome",
    "Glitch", "Cipher", "Daemon", "Null", "Hex", "Rogue", "Vapor", "Plasma", "Volt", "Frost",
    "Quantum", "Binary", "Proxy", "Logic", "Echo", "Pixel", "Neural", "Photon", "Onyx", "Cobalt",
    "Nitro", "Turbo", "Solar", "Lunar", "Cosmic", "Astro", "Argon", "Xenon", "Neutron", "Proton",
    "Flux", "Prism", "Laser", "Lumen", "Nova", "Pulsar", "Quasar", "Comet", "Meteor", "Orbit",
    "Zenith", "Nebula", "Aurora", "Halcyon", "Obsidian", "Titanium", "Iridium", "Mercury",
    "Silicon", "Carbon", "Crystal", "Granite", "Velvet", "Indigo", "Violet", "Crimson", "Scarlet",
    "Azure", "Magenta", "Amber", "Copper", "Silver", "Ember", "Cinder", "Blaze", "Tempest",
    "Thunder", "Monsoon", "Zephyr", "Glacier", "Tundra", "Midnight", "Twilight", "Umbra",
    "Eclipse", "Stellar", "Astral", "Lucid", "Silent", "Hollow", "Feral", "Wired", "Analog",
    "Digital", "Modular", "Fractal", "Syntax", "Bitwise", "Cache", "Packet",
];

/// Second words of River's default handles (`LAST_NAMES`, same source).
const DEFAULT_LAST_WORDS: [&str; 100] = [
    "Override",
    "Phreak",
    "Wraith",
    "Surge",
    "Spike",
    "Pulse",
    "Breaker",
    "Worm",
    "Drift",
    "Storm",
    "Specter",
    "Cascade",
    "Cortex",
    "Reaper",
    "Circuit",
    "Modem",
    "Kernel",
    "Daylight",
    "Vector",
    "Falcon",
    "Raven",
    "Socket",
    "Glider",
    "Nomad",
    "Sentinel",
    "Havoc",
    "Relay",
    "Vertex",
    "Payload",
    "Mainframe",
    "Runner",
    "Prowler",
    "Seeker",
    "Voyager",
    "Corsair",
    "Ronin",
    "Vagabond",
    "Wanderer",
    "Pilgrim",
    "Courier",
    "Beacon",
    "Lantern",
    "Compass",
    "Anchor",
    "Harbor",
    "Keystone",
    "Bastion",
    "Citadel",
    "Rampart",
    "Bulwark",
    "Talon",
    "Osprey",
    "Kestrel",
    "Condor",
    "Harrier",
    "Albatross",
    "Skylark",
    "Nightjar",
    "Peregrine",
    "Corvid",
    "Lynx",
    "Jackal",
    "Viper",
    "Cobra",
    "Mantis",
    "Panther",
    "Jaguar",
    "Ocelot",
    "Wolfhound",
    "Serpent",
    "Foundry",
    "Forge",
    "Anvil",
    "Crucible",
    "Furnace",
    "Bellows",
    "Piston",
    "Turbine",
    "Dynamo",
    "Flywheel",
    "Lattice",
    "Matrix",
    "Nexus",
    "Conduit",
    "Junction",
    "Gateway",
    "Bridge",
    "Tunnel",
    "Terminal",
    "Console",
    "Sigil",
    "Rune",
    "Glyph",
    "Token",
    "Ledger",
    "Archive",
    "Codex",
    "Almanac",
    "Manifest",
    "Protocol",
];

/// Names River clients give a member who does not choose one, other than the
/// handles above. `riverctl room join` defaults to "Anonymous".
const PLACEHOLDER_NAMES: &[&str] = &["Anonymous"];

/// Whether `nickname` is a name River may have ASSIGNED rather than one the
/// member chose.
///
/// Two members wearing the same assigned name is a collision River created,
/// not an imitation either of them performed; River's own UI refuses to badge
/// it for that reason (`river/ui/src/nickname.rs`, `is_generated_handle`). The
/// room can hold such a pair (two members given the same handle). The UI assigns one
/// of 10,000 handles derived from the member's key, so in a room of a hundred
/// such members a shared handle is likely, not exotic.
///
/// Covered, in `comparable` form: the current two-word handles, the older
/// `User-<6 characters>` scheme, and `PLACEHOLDER_NAMES`.
pub fn is_assigned_name(nickname: &str) -> bool {
    let name = comparable(nickname);
    if name.is_empty() {
        return false;
    }
    if PLACEHOLDER_NAMES
        .iter()
        .any(|placeholder| comparable(placeholder) == name)
    {
        return true;
    }
    if let Some(rest) = name.strip_prefix("user") {
        if rest.chars().count() == 6 && rest.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    let (first_words, last_words) = default_word_sets();
    name.char_indices().skip(1).any(|(split, _)| {
        first_words.contains(&name[..split]) && last_words.contains(&name[split..])
    })
}

fn default_word_sets() -> &'static (HashSet<String>, HashSet<String>) {
    static SETS: OnceLock<(HashSet<String>, HashSet<String>)> = OnceLock::new();
    SETS.get_or_init(|| {
        (
            DEFAULT_FIRST_WORDS
                .iter()
                .map(|word| comparable(word))
                .collect(),
            DEFAULT_LAST_WORDS
                .iter()
                .map(|word| comparable(word))
                .collect(),
        )
    })
}

/// How long before the moderator first observes a member they may already have
/// been in the room. It covers the reader's batching (messages arrive in
/// quarter-hour batches) and the ten-minute roster refresh, so a newcomer's
/// first sighting is never taken for their arrival. Two members who take the
/// same name within this window are left alone.
pub const JOIN_MARGIN_SECONDS: i64 = 1800;

/// The earliest a member can have taken any name, from the moderator's first
/// observation of them. Unknown is `MIN_UTC`, so an old member the moderator
/// has never observed is never treated as a newcomer.
pub fn joined_after(first_observed: Option<DateTime<Utc>>) -> DateTime<Utc> {
    first_observed.map_or(DateTime::<Utc>::MIN_UTC, |seen| {
        seen - Duration::seconds(JOIN_MARGIN_SECONDS)
    })
}

/// How soon a collision after an impersonation warning counts as a repeat (see
/// `is_repeat`): same name, same earlier holder, after renaming away. A repeat
/// still gets a posted warning, with the shorter `REPEAT_GRACE_SECONDS`.
/// Without it, renaming away and back holds a name indefinitely.
pub fn repeat_window() -> Duration {
    Duration::days(7)
}

/// Whether the observations PROVE that `other` held the author's current name
/// before the author took it.
///
/// Each holding is an interval `(not_before, since]` in which that member took
/// the name. The order is proven only when the other member's CURRENT spell
/// was seen before the author is known to have been without the name:
/// `other.since + slack < author.not_before`. Only the current spell counts,
/// for a deputy too. An earlier spell records when it began, not how long it
/// was then abandoned for, and counting it let a months-old claim get the
/// member who took the name in between banned. The cost is that someone who
/// takes a deputy's name while the deputy has renamed away is not caught: a
/// missed warning, never a ban.
///
/// A member who held this name before (`earlier_names`) is taking it back, and
/// is only the later holder if the other member's current spell provably began
/// before the author's earlier spell could have (its lower bound). That
/// exception only ever protects.
///
/// Anything not proven is `false`, because the cost of a wrong answer is a ban
/// on a real person.
pub fn holds_name_before(
    other: Option<&NicknameHolding>,
    author: Option<&NicknameHolding>,
) -> bool {
    let (Some(other), Some(author)) = (other, author) else {
        return false;
    };
    if other.comparable != author.comparable {
        return false;
    }
    let slack = Duration::seconds(ORDER_SLACK_SECONDS);
    if other.since + slack >= author.not_before {
        return false;
    }
    match earlier_spell(author) {
        Some(earlier_lower) => other.since + slack < earlier_lower,
        None => true,
    }
}

/// The lower bound of an EARLIER spell under the member's current name: the
/// earliest the member can have taken it then.
fn earlier_spell(holding: &NicknameHolding) -> Option<DateTime<Utc>> {
    holding
        .earlier_names
        .iter()
        .find(|(name, _, _)| *name == holding.comparable)
        .map(|(_, lower, _)| *lower)
}

/// Grace for a repeat (`is_repeat`). They still get a posted warning, with a
/// shorter grace, so a rename cycle buys minutes rather than another full grace
/// period. Ten minutes rather than the five `Config::validate` allows, so an
/// honest rename has time to reach the moderator's node.
pub const REPEAT_GRACE_SECONDS: u64 = 600;

/// Whether a collision now repeats the member's last impersonation warning
/// (`last`): the same name, the same earlier holder, within `repeat_window()`,
/// and the earlier deadline closed because the member renamed away. A
/// different name or holder, or a deadline that closed because the earlier
/// holder left, is not a repeat and gets the full grace.
pub fn is_repeat(
    last: Option<&ImpersonationWarning>,
    name: &str,
    impersonated_member_id: &str,
    now: DateTime<Utc>,
) -> bool {
    last.is_some_and(|warning| {
        warning.renamed_away
            && warning.name == name
            && warning.impersonated_member_id == impersonated_member_id
            && now - warning.warned_at < repeat_window()
    })
}

/// The oldest a message's stored receive time may be for the message to count
/// as a nickname sighting. Kept below `ORDER_SLACK_SECONDS`, so a restored
/// time that slips through cannot prove a false order.
pub const SIGHTING_MAX_AGE_SECONDS: i64 = 60;

/// Whether a message counts as a nickname sighting.
///
/// It must carry a nickname (riverctl sends none when the author's
/// member_info has not reached the node yet), must not be an edit, and its
/// stored receive time must be recent enough to belong to this delivery: an
/// edit or a backfilled message can carry a restored original time next to the
/// author's CURRENT name, which would backdate that name. A nickname that
/// folds to nothing ("🙂") is still a nickname, and counts.
pub fn is_sighting(
    nickname: &str,
    edited: bool,
    first_observed_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    !nickname.is_empty()
        && !edited
        && now - first_observed_at <= Duration::seconds(SIGHTING_MAX_AGE_SECONDS)
}

/// How far apart two observations must be before their order counts.
///
/// Every observation is the moderator node's view of the room, and that view
/// lags: a rename reaches the node seconds, sometimes minutes, after it is
/// made, and one member's update can arrive well after another's. A roster
/// read or message taken inside that lag still shows the member under their
/// old name, which makes the old name look held later than it was. The slack
/// has to cover the WORST lag, not the typical one: an update dropped on the
/// way arrives only through anti-entropy, measured at 40-75 minutes in the
/// field. Two hours covers that. It costs nothing for the case this exists
/// for, a name someone has used for days; two members who take the same name
/// within two hours of each other are simply left alone. A lag longer than
/// this could still prove a false order.
pub const ORDER_SLACK_SECONDS: i64 = 7200;

/// The member ID of a current member that `author_id` is impersonating, if any.
///
/// `members` is the room's current member list as `(member_id, nickname)`
/// pairs; the author's own entry is ignored. `held_name_first(other)` answers
/// `holds_name_before` for that member. `privileged(other)` says whether
/// `other` is a deputy or protected member.
///
/// An assigned name (`is_assigned_name`) is only a collision when the other
/// holder is privileged: a newcomer who happens to be given the same handle as
/// a moderator still has to change it, because readers cannot tell the two
/// apart, but two ordinary members sharing an assigned handle did nothing.
/// A name in `generic` (`[room] generic_nicknames`, "Anon" and the like) is
/// treated the same way.
pub fn impersonated<'a>(
    author_id: &str,
    author_nickname: &str,
    members: impl IntoIterator<Item = (&'a str, &'a str)>,
    mut held_name_first: impl FnMut(&str) -> bool,
    mut privileged: impl FnMut(&str) -> bool,
    generic: &[String],
) -> Option<&'a str> {
    let wanted = comparable(author_nickname);
    if wanted.is_empty() {
        return None;
    }
    let assigned =
        is_assigned_name(author_nickname) || generic.iter().any(|name| comparable(name) == wanted);
    members
        .into_iter()
        .filter(|(member_id, _)| *member_id != author_id)
        .filter(|(_, nickname)| comparable(nickname) == wanted)
        .map(|(member_id, _)| member_id)
        .find(|member_id| held_name_first(member_id) && (!assigned || privileged(member_id)))
}

/// What to do when an impersonation deadline arrives, given a FRESH read of
/// the room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeadlineOutcome {
    /// Now a deputy or protected member: never removed by this path.
    Immune,
    /// No longer in the room.
    Left,
    /// Now using a different name from the one they were warned about.
    Renamed,
    /// Still using the warned name, but no earlier holder of it is left.
    Resolved,
    /// Still using the warned name, which `impersonated` held first.
    Ban { impersonated: String },
}

/// Decide the deadline. Immunity is checked FIRST, so a member deputized
/// inside the window is never removed, whatever their name.
///
/// Only the name the member was warned about (`warned_name`, in `comparable`
/// form) can be acted on. The warning suggests adding a number, and a member
/// who picks one that happens to be taken too must get a warning about that
/// name, not a ban.
pub fn deadline_outcome(
    immune: bool,
    current_nickname: Option<&str>,
    warned_name: &str,
    still_impersonating: impl FnOnce(&str) -> Option<String>,
) -> DeadlineOutcome {
    if immune {
        return DeadlineOutcome::Immune;
    }
    let Some(nickname) = current_nickname else {
        return DeadlineOutcome::Left;
    };
    if comparable(nickname) != warned_name {
        return DeadlineOutcome::Renamed;
    }
    match still_impersonating(nickname) {
        Some(impersonated) => DeadlineOutcome::Ban { impersonated },
        None => DeadlineOutcome::Resolved,
    }
}

/// When a deadline step fails (room unreadable, ban rate-limited), when to try
/// again, or whether to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    At(DateTime<Utc>),
    GiveUp,
}

/// Retries are spaced `spacing` apart and stop `give_up_after` past the
/// ORIGINAL deadline. The original deadline has to be the anchor: measuring
/// from the re-armed one moves the cutoff forward on every retry, so it would
/// never arrive.
pub fn retry_after_failure(
    now: DateTime<Utc>,
    first_deadline: DateTime<Utc>,
    give_up_after: Duration,
    spacing: Duration,
) -> Retry {
    if now >= first_deadline + give_up_after {
        Retry::GiveUp
    } else {
        Retry::At(now + spacing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const ROOM: &[(&str, &str)] = &[
        ("HOLDER22", "Ravon"),
        ("THIEF222", "Ravon"),
        ("HOLDER33", "Ravon2"),
        ("USERAA22", "RavonPi3B"),
        ("MODERA22", "Ivan Foster"),
        ("USERAJ22", "Carbon Specter"),
        ("USERAG22", "Carbon Specter"),
    ];

    fn room() -> impl Iterator<Item = (&'static str, &'static str)> {
        ROOM.iter().copied()
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 10, 12, 0, 0).unwrap() + Duration::seconds(seconds)
    }

    fn holding(name: &str, not_before: i64, since: i64) -> NicknameHolding {
        NicknameHolding {
            comparable: comparable(name),
            not_before: at(not_before),
            since: at(since),
            last_seen: at(since),
            earlier_names: Vec::new(),
            missing_since: None,
            missed_reads: 0,
        }
    }

    #[test]
    fn the_later_holder_of_a_name_is_the_impersonator() {
        assert_eq!(
            impersonated(
                "THIEF222",
                "Ravon",
                room(),
                |id| id == "HOLDER22",
                |_| false,
                &[]
            ),
            Some("HOLDER22")
        );
    }

    #[test]
    fn the_original_holder_is_not_flagged() {
        assert_eq!(
            impersonated(
                "HOLDER22",
                "Ravon",
                room(),
                |id| id == "HOLDER22",
                |_| false,
                &[]
            ),
            None
        );
    }

    #[test]
    fn unknown_order_takes_no_action() {
        assert_eq!(
            impersonated("THIEF222", "Ravon", room(), |_| false, |_| true, &[]),
            None
        );
    }

    #[test]
    fn trivial_variants_of_the_same_name_still_collide() {
        // The last one spells "Ravon" with a Cyrillic "о".
        for nickname in ["ravon", "RAVON", "Ra\u{200B}von", " Ravon ", "Rav\u{043E}n"] {
            assert_eq!(
                impersonated("NEWCOMER", nickname, room(), |_| true, |_| false, &[]),
                Some("HOLDER22"),
                "{nickname:?} should collide with Ravon"
            );
        }
        assert_eq!(
            impersonated("NEWCOMER", "IvanFoster", room(), |_| true, |_| false, &[]),
            Some("MODERA22")
        );
    }

    /// A distinct name is what a member with several devices is told to use,
    /// so it must not collide with the original.
    #[test]
    fn a_distinct_name_does_not_collide() {
        for nickname in ["Ravon3", "Ravon2x", "Rav", "Ivan Fost", "RavonPi"] {
            assert_eq!(
                impersonated("NEWCOMER", nickname, room(), |_| true, |_| true, &[]),
                None,
                "{nickname:?} must not collide"
            );
        }
    }

    #[test]
    fn an_empty_or_symbol_only_name_is_never_a_collision() {
        let room = [("A", ""), ("B", "!!!")];
        assert_eq!(impersonated("C", "", room, |_| true, |_| true, &[]), None);
        assert_eq!(
            impersonated("C", "???", room, |_| true, |_| true, &[]),
            None
        );
    }

    /// A room can hold two unrelated members with the same default handle. River assigned
    /// both; neither chose it.
    #[test]
    fn two_ordinary_members_sharing_an_assigned_name_did_nothing() {
        assert_eq!(
            impersonated(
                "USERAG22",
                "Carbon Specter",
                room(),
                |_| true,
                |_| false,
                &[]
            ),
            None
        );
        for nickname in [
            "Anonymous",
            "anonymous",
            "User-a3F9bX",
            "Packet Kestrel",
            "PacketKestrel",
        ] {
            assert!(is_assigned_name(nickname), "{nickname:?} is River-assigned");
        }
    }

    /// Readers still cannot tell an assigned-name newcomer from a moderator who
    /// kept that name, so the collision stands when the earlier holder is one.
    #[test]
    fn an_assigned_name_still_collides_with_a_privileged_holder() {
        assert_eq!(
            impersonated(
                "USERAG22",
                "Carbon Specter",
                room(),
                |_| true,
                |id| id == "USERAJ22",
                &[]
            ),
            Some("USERAJ22")
        );
    }

    #[test]
    fn chosen_names_are_not_mistaken_for_assigned_ones() {
        for nickname in [
            "Ravon",
            "Ivan Foster",
            "HostAlt",
            "Carbon",
            "Specter",
            "Carbon Spectre",
            "Username",
            "User-a3F9b",
            "User-a3F9bXY",
        ] {
            assert!(!is_assigned_name(nickname), "{nickname:?} was chosen");
        }
    }

    /// The copy of River's word pools must stay a copy: 100 distinct words
    /// each, even after folding, and no word in both. Content drift from River
    /// still needs a manual diff against `river/ui/src/nickname.rs` when River
    /// changes its pools.
    #[test]
    fn default_word_pools_are_distinct_and_disjoint() {
        let (first, last) = default_word_sets();
        assert_eq!(first.len(), 100);
        assert_eq!(last.len(), 100);
        assert!(first.is_disjoint(last));
    }

    /// The incident: the deputy had been posting as "Ravon" since at least the
    /// day before; the newcomer's first sighting was today.
    #[test]
    fn the_incident_is_decided_against_the_newcomer() {
        let deputy = holding("Ravon", -200_000, -86_400);
        let newcomer_seen_at = at(0);
        let newcomer = NicknameHolding {
            not_before: joined_after(Some(newcomer_seen_at)),
            ..holding("Ravon", 0, 0)
        };
        assert!(holds_name_before(Some(&deputy), Some(&newcomer)));
        assert!(!holds_name_before(Some(&newcomer), Some(&deputy)));
    }

    /// Seniority is by NAME, so renaming to an existing member's name makes
    /// the renamer the later holder however long they have been in the room.
    #[test]
    fn a_proven_order_decides() {
        let carol = holding("Carol", -100, 0);
        // Seen under an old name at 8000, then as "Carol" at 8100.
        let renamed_old_member = holding("Carol", 8000, 8100);
        assert!(holds_name_before(Some(&carol), Some(&renamed_old_member)));
        assert!(!holds_name_before(Some(&renamed_old_member), Some(&carol)));
    }

    /// Both took "Carol" between the same two roster reads, and the squatter
    /// happened to post first. Neither order is proven, so nobody is acted on.
    #[test]
    fn overlapping_intervals_are_unknown() {
        let renamed_quietly = holding("Carol", 0, 600);
        let posted_first = holding("Carol", 0, 300);
        assert!(!holds_name_before(
            Some(&posted_first),
            Some(&renamed_quietly)
        ));
        assert!(!holds_name_before(
            Some(&renamed_quietly),
            Some(&posted_first)
        ));
    }

    /// A member of unknown age (pruned, then back) is never the later holder,
    /// and cannot be used to flag anyone who took the name while they were
    /// gone either.
    #[test]
    fn a_member_of_unknown_age_is_never_ordered() {
        let returning = NicknameHolding {
            not_before: DateTime::<Utc>::MIN_UTC,
            ..holding("Ravon", 0, 1000)
        };
        let squatter = holding("Ravon", 0, 500);
        assert!(!holds_name_before(Some(&squatter), Some(&returning)));
        assert!(!holds_name_before(Some(&returning), Some(&squatter)));
    }

    /// A member who briefly renamed and takes their own name back is not the
    /// impersonator of someone who took it meanwhile.
    #[test]
    fn taking_back_your_own_name_is_not_impersonation() {
        let taker = holding("Alice", 1000, 2000);
        let returning = NicknameHolding {
            earlier_names: vec![(comparable("Alice"), at(-86_400), at(-86_400))],
            ..holding("Alice", 10_000, 10_600)
        };
        assert!(!holds_name_before(Some(&taker), Some(&returning)));
        // Without the earlier holding the order would be proven.
        assert!(holds_name_before(
            Some(&taker),
            Some(&holding("Alice", 10_000, 10_600))
        ));
    }

    /// An earlier holding that began AFTER the other member's current spell
    /// earns nothing, so being warned, renaming away and renaming back does
    /// not buy immunity.
    #[test]
    fn an_earlier_holding_that_came_second_does_not_protect() {
        let deputy = holding("Ravon", -200_000, -86_400);
        let cycler = NicknameHolding {
            earlier_names: vec![(comparable("Ravon"), at(0), at(0))],
            ..holding("Ravon", 600, 700)
        };
        assert!(holds_name_before(Some(&deputy), Some(&cycler)));
    }

    /// Two members whose claims to "Alex" are both from the bootstrap, so
    /// neither order is proven. One renames away briefly and comes back: that
    /// must not make them the later holder.
    #[test]
    fn a_brief_rename_by_an_ambiguous_co_holder_does_not_flag_them() {
        let other = holding("Alex", -1800, 0);
        let returning = NicknameHolding {
            earlier_names: vec![(comparable("Alex"), at(0), at(0))],
            ..holding("Alex", 20_000, 20_600)
        };
        assert!(!holds_name_before(Some(&other), Some(&returning)));
    }

    /// An earlier spell that began AFTER the other member's current one began
    /// earns nothing.
    #[test]
    fn a_spell_that_came_second_is_no_reclaim() {
        let holder = holding("Ravon", -1000, 0);
        let retaker = NicknameHolding {
            earlier_names: vec![(comparable("Ravon"), at(10_000), at(10_000))],
            ..holding("Ravon", 299_900, 300_000)
        };
        assert!(holds_name_before(Some(&holder), Some(&retaker)));
    }

    /// Only the CURRENT spell proves an order, for a deputy too: an earlier
    /// spell records when it began, not how long it was abandoned for.
    #[test]
    fn an_earlier_spell_never_proves_an_order() {
        let deputy_back = NicknameHolding {
            earlier_names: vec![(comparable("Ravon"), at(-86_400), at(-86_400))],
            ..holding("Ravon", 1100, 1400)
        };
        let taker = holding("Ravon", 900, 1000);
        assert!(!holds_name_before(Some(&deputy_back), Some(&taker)));
    }

    /// The round-5 regression. Alice held "Alex" long ago; Bob held it from day
    /// 10, renamed away briefly on day 100, Alice took it meanwhile, and Bob
    /// came back. Bob's earlier spell began before Alice's CURRENT one, so Bob
    /// is taking back his own name; Alice's ancient claim must not make him
    /// the impersonator.
    #[test]
    fn an_old_claim_never_flags_the_member_taking_their_name_back() {
        let day = 86_400;
        let alice = NicknameHolding {
            earlier_names: vec![(comparable("Alex"), at(0), at(0))],
            ..holding("Alex", 100 * day + 3000, 100 * day + 3600)
        };
        let bob = NicknameHolding {
            earlier_names: vec![(comparable("Alex"), at(10 * day), at(10 * day))],
            ..holding("Alex", 100 * day + 12_000, 100 * day + 13_000)
        };
        assert!(!holds_name_before(Some(&alice), Some(&bob)));
        assert!(!holds_name_before(Some(&bob), Some(&alice)));
    }

    /// A repeat still gets a posted warning, stating its short grace.
    #[test]
    fn the_repeat_grace_is_a_valid_warning() {
        const _: () = assert!(
            REPEAT_GRACE_SECONDS >= crate::config::MIN_IMPERSONATION_GRACE_SECONDS
                && REPEAT_GRACE_SECONDS.is_multiple_of(60)
        );
        assert!(crate::warnings::impersonation_warning(REPEAT_GRACE_SECONDS).contains("10 minutes"));
    }

    /// The round-7 regression: a lurker whose earlier spell had no known
    /// start (a founding member) was left unordered at the bootstrap, pruned,
    /// and on return found the other holder's early evidence now "proved" an
    /// order against them. An earlier spell of unknown start always protects.
    #[test]
    fn an_earlier_spell_of_unknown_start_always_protects() {
        let other = holding("Alex", -200_000, -100_000);
        let lurker = NicknameHolding {
            earlier_names: vec![(comparable("Alex"), DateTime::<Utc>::MIN_UTC, at(0))],
            ..holding("Alex", 1000, 2000)
        };
        assert!(!holds_name_before(Some(&other), Some(&lurker)));
    }

    /// An order closer than the slack is not proven.
    #[test]
    fn an_order_inside_the_slack_is_unknown() {
        let other = holding("Ravon", -100, 0);
        let just_inside = holding("Ravon", ORDER_SLACK_SECONDS, 500);
        let just_outside = holding("Ravon", ORDER_SLACK_SECONDS + 1, 500);
        assert!(!holds_name_before(Some(&other), Some(&just_inside)));
        assert!(holds_name_before(Some(&other), Some(&just_outside)));
    }

    /// The sighting age cap must stay under the slack, or a restored receive
    /// time could prove a false order.
    #[test]
    fn sightings_are_fresh_unedited_and_named() {
        const _: () = assert!(SIGHTING_MAX_AGE_SECONDS < ORDER_SLACK_SECONDS);
        let now = at(1000);
        assert!(is_sighting("Ravon", false, at(940), now));
        assert!(
            !is_sighting("Ravon", false, at(939), now),
            "too old to be this delivery"
        );
        assert!(
            !is_sighting("Ravon", true, at(1000), now),
            "an edit is never a sighting"
        );
        assert!(
            !is_sighting("", false, at(1000), now),
            "no nickname was delivered"
        );
        assert!(
            is_sighting("\u{1F642}", false, at(1000), now),
            "a symbol-only name is still a name"
        );
    }

    #[test]
    fn a_repeat_is_the_same_name_and_holder_after_a_rename_away() {
        let warned = |renamed_away| ImpersonationWarning {
            warned_at: at(0),
            name: "ravon".into(),
            impersonated_member_id: "HOLDER22".into(),
            renamed_away,
        };
        let complied = warned(true);
        assert!(is_repeat(Some(&complied), "ravon", "HOLDER22", at(3600)));
        assert!(
            !is_repeat(Some(&complied), "ravon2", "HOLDER22", at(3600)),
            "a different name"
        );
        assert!(
            !is_repeat(Some(&complied), "ravon", "OTHER", at(3600)),
            "a different earlier holder"
        );
        assert!(
            !is_repeat(Some(&warned(false)), "ravon", "HOLDER22", at(3600)),
            "the deadline closed because the earlier holder left, not a rename"
        );
        assert!(
            !is_repeat(
                Some(&complied),
                "ravon",
                "HOLDER22",
                at(0) + repeat_window()
            ),
            "outside the window"
        );
        assert!(!is_repeat(None, "ravon", "HOLDER22", at(3600)));
    }

    #[test]
    fn joined_after_is_a_margin_before_first_sighting_or_unknown() {
        assert_eq!(joined_after(Some(at(3600))), at(1800));
        assert_eq!(joined_after(None), DateTime::<Utc>::MIN_UTC);
    }

    #[test]
    fn an_order_needs_both_holdings_and_the_same_name() {
        let early = holding("Ravon", -100, 0);
        assert!(!holds_name_before(None, Some(&early)));
        assert!(!holds_name_before(Some(&early), None));
        assert!(!holds_name_before(
            Some(&early),
            Some(&holding("Ravon", 0, 10))
        ));
        assert!(!holds_name_before(
            Some(&holding("Other", -100, 0)),
            Some(&holding("Ravon", 60_000, 60_100))
        ));
    }

    #[test]
    fn immunity_is_decided_before_anything_else() {
        let mut consulted = false;
        let outcome = deadline_outcome(true, Some("Ravon"), "ravon", |_| {
            consulted = true;
            Some("HOLDER22".into())
        });
        assert_eq!(outcome, DeadlineOutcome::Immune);
        assert!(
            !consulted,
            "an immune member's name must not even be checked"
        );
    }

    #[test]
    fn deadline_outcomes() {
        assert_eq!(
            deadline_outcome(false, None, "ravon", |_| Some("X".into())),
            DeadlineOutcome::Left
        );
        assert_eq!(
            deadline_outcome(false, Some("RAVON"), "ravon", |_| None),
            DeadlineOutcome::Resolved
        );
        assert_eq!(
            deadline_outcome(false, Some("RAVON"), "ravon", |_| Some("HOLDER22".into())),
            DeadlineOutcome::Ban {
                impersonated: "HOLDER22".into()
            }
        );
    }

    /// Following the warning's advice to add a number must not end in a ban,
    /// even if the new name is also taken ("Ravon2" is taken in this room).
    #[test]
    fn a_new_name_is_never_banned_on_the_old_warning() {
        let mut consulted = false;
        let outcome = deadline_outcome(false, Some("Ravon2"), "ravon", |_| {
            consulted = true;
            Some("HOLDER33".into())
        });
        assert_eq!(outcome, DeadlineOutcome::Renamed);
        assert!(!consulted);
    }

    #[test]
    fn retries_stop_relative_to_the_original_deadline() {
        let first = at(0);
        let give_up = Duration::minutes(30);
        let spacing = Duration::seconds(60);
        assert_eq!(
            retry_after_failure(at(10), first, give_up, spacing),
            Retry::At(at(70))
        );
        // Re-arming repeatedly does not move the cutoff.
        assert_eq!(
            retry_after_failure(at(1799), first, give_up, spacing),
            Retry::At(at(1859))
        );
        assert_eq!(
            retry_after_failure(at(1800), first, give_up, spacing),
            Retry::GiveUp
        );
    }
}
