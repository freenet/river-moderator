//! Which members were invited from an address that may no longer request invites.
//!
//! gkapi, the service that hands out invites, refuses NEW invites to the addresses
//! on its blocklist. Someone who collected invites before the block still holds
//! them. This module reads gkapi's files and says which members to remove for
//! that; `runtime::invite_sweep` checks who is exempt and makes the bans. gkapi
//! itself can only invite, and nothing here writes to its files.
//!
//! The files, as gkapi writes them (`rust/api/src/invite_blocklist.rs` in
//! freenet/web):
//!
//! - `invite_blocklist.txt`: an address, a CIDR range or `vpn:<name>` per line,
//!   then optionally `until=<RFC 3339 time>`. `#` starts a comment.
//! - `invite_members.txt`: `<member id> <address> <Unix seconds>` per invite. Older
//!   lines have no time.
//! - `vpn_ranges.txt`: `<name> <address or range>` per line.

use std::{
    collections::HashMap,
    fmt,
    io::Read,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::config::GkapiConfig;

/// A member invited from a blocked single address this recently is removed.
const ADDRESS_WINDOW: Duration = Duration::hours(48);
/// The same for a blocked range or VPN, and only if the member has said nothing:
/// a range has many other users.
const RANGE_WINDOW: Duration = Duration::hours(2);

/// Ranges wider than these are ignored, so that a mistyped prefix length does not
/// make a large part of the internet grounds for a ban.
const WIDEST_V4: u8 = 16;
const WIDEST_V6: u8 = 32;

/// The files are small (about 25 bytes per invite). Past this something is wrong.
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Lines of one file that are complained about one by one.
const MAX_LINE_WARNINGS: usize = 10;
/// Names end up in the ban audit, whose reasons have a maximum length.
const MAX_VPN_NAME: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Net(IpNet),
    Vpn(String),
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net(net) => write!(f, "{net}"),
            Self::Vpn(name) => write!(f, "vpn:{name}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    target: Target,
    /// `None` blocks for good.
    until: Option<DateTime<Utc>>,
}

impl Entry {
    /// Parse a line, without its comment.
    fn parse(line: &str) -> Result<Self, &'static str> {
        const FORMAT: &str = "is not `<address, range or vpn:name> [until=<time>]`";
        let mut fields = line.split_whitespace();
        let target = fields.next().ok_or(FORMAT)?;
        let target = match target.strip_prefix("vpn:") {
            Some(name) if name.is_empty() || name.len() > MAX_VPN_NAME => return Err(FORMAT),
            Some(name) => Target::Vpn(name.to_ascii_lowercase()),
            None => Target::Net(parse_net(target).ok_or(FORMAT)?),
        };
        let until = match fields.next() {
            None => None,
            Some(field) => {
                let time = field.strip_prefix("until=").ok_or(FORMAT)?;
                let time = DateTime::parse_from_rfc3339(time).map_err(|_| FORMAT)?;
                Some(time.with_timezone(&Utc))
            }
        };
        if fields.next().is_some() {
            return Err(FORMAT);
        }
        if matches!(&target, Target::Net(net) if too_wide(net)) {
            return Err("is a range too wide to ban members for");
        }
        if matches!(&target, Target::Net(IpNet::V6(net)) if net.prefix_len() > 64) {
            return Err("is less than the /64 that invites are recorded by");
        }
        Ok(Self { target, until })
    }

    fn in_force(&self, now: DateTime<Utc>) -> bool {
        self.until.is_none_or(|until| until > now)
    }

    /// Whether this names one address, as opposed to a range with other users.
    fn is_one_address(&self) -> bool {
        match &self.target {
            Target::Net(IpNet::V4(net)) => net.prefix_len() == 32,
            Target::Net(IpNet::V6(net)) => net.prefix_len() == 64,
            Target::Vpn(_) => false,
        }
    }
}

fn too_wide(net: &IpNet) -> bool {
    match net {
        IpNet::V4(net) => net.prefix_len() < WIDEST_V4,
        IpNet::V6(net) => net.prefix_len() < WIDEST_V6,
    }
}

/// The network gkapi counts as one address: an IPv4 address or an IPv6 /64, which
/// is what one customer gets. It records an IPv6 invite by its /64 only.
fn address_net(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
        IpAddr::V4(ip) => Ipv4Net::from(ip).into(),
        IpAddr::V6(ip) => Ipv6Net::new(ip, 64)
            .expect("64 is a valid prefix length")
            .trunc()
            .into(),
    }
}

/// Parse an address or a CIDR range as gkapi does. Host bits are dropped.
fn parse_net(text: &str) -> Option<IpNet> {
    if let Ok(ip) = text.parse() {
        return Some(address_net(ip));
    }
    let net: IpNet = text.parse().ok()?;
    if let (IpAddr::V4(v4), IpNet::V6(_), 96..) = (net.addr().to_canonical(), net, net.prefix_len())
    {
        return Some(Ipv4Net::new(v4, net.prefix_len() - 96).ok()?.trunc().into());
    }
    Some(net.trunc())
}

/// The part of a line before its comment.
fn without_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or_default().trim()
}

#[derive(Clone, Copy, Debug)]
struct Invite {
    address: IpNet,
    at: Option<DateTime<Utc>>,
}

/// Later lines win, as in gkapi. A line that cannot be read is skipped: the last
/// one may be half written.
fn parse_invites(text: &str) -> HashMap<String, Invite> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (id, ip) = (fields.next()?, fields.next()?);
            let at = fields
                .next()
                .and_then(|secs| secs.parse().ok())
                .and_then(|secs| DateTime::from_timestamp(secs, 0));
            let address = address_net(ip.parse().ok()?);
            Some((id.to_owned(), Invite { address, at }))
        })
        .collect()
}

fn parse_vpn_ranges(text: &str) -> HashMap<String, Vec<IpNet>> {
    let mut ranges: HashMap<String, Vec<IpNet>> = HashMap::new();
    for line in text.lines() {
        let mut fields = without_comment(line).split_whitespace();
        let (Some(name), Some(net)) = (fields.next(), fields.next().and_then(parse_net)) else {
            continue;
        };
        if !too_wide(&net) {
            ranges
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(net);
        }
    }
    ranges
}

/// A file that is read again only when it has changed.
struct Watched {
    path: PathBuf,
    /// Modification time, size and inode when last read.
    read: Option<(SystemTime, u64, u64)>,
}

impl Watched {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            read: None,
        }
    }

    /// The contents, if they are not the ones returned last.
    fn changed(&mut self) -> Result<Option<String>> {
        let read = || -> Result<_> {
            // Another service owns the file. Opening a pipe would hang here.
            anyhow::ensure!(std::fs::metadata(&self.path)?.is_file(), "not a file");
            let file = std::fs::File::open(&self.path)?;
            let meta = file.metadata()?;
            let stamp = (meta.modified()?, meta.len(), meta.ino());
            if self.read == Some(stamp) {
                return Ok(None);
            }
            let mut bytes = Vec::new();
            file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
            anyhow::ensure!(bytes.len() as u64 <= MAX_FILE_BYTES, "too large");
            Ok(Some((stamp, String::from_utf8_lossy(&bytes).into_owned())))
        };
        let result = read().with_context(|| format!("cannot read {}", self.path.display()))?;
        Ok(result.map(|(stamp, text)| {
            self.read = Some(stamp);
            text
        }))
    }
}

/// Why a member is to be removed, most certain first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ground {
    /// They joined on an invite from a place that was blocked already.
    JoinedAfterBlock,
    /// They were invited from a blocked address shortly before.
    InvitedFromAddress,
    /// They were invited from a blocked range just before and have said nothing.
    SilentFromRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub ground: Ground,
    /// The blocklist entry, as gkapi logs it.
    pub entry: String,
}

impl Finding {
    pub fn reason(&self) -> String {
        let why = match self.ground {
            Ground::JoinedAfterBlock => "joined after it was blocked, on an invite from before",
            Ground::InvitedFromAddress => "invited in the last 48 hours",
            Ground::SilentFromRange => "invited in the last 2 hours and has posted nothing",
        };
        format!("Invited from blocked {}: {why}.", self.entry)
    }
}

/// gkapi's files as last read.
pub struct InviteLists {
    blocklist: Watched,
    members: Watched,
    vpn_ranges: Option<Watched>,
    entries: Vec<Entry>,
    invites: HashMap<String, Invite>,
    vpns: HashMap<String, Vec<IpNet>>,
}

impl InviteLists {
    pub fn new(config: &GkapiConfig) -> Self {
        Self {
            blocklist: Watched::new(&config.invite_blocklist_path),
            members: Watched::new(&config.invite_members_path),
            vpn_ranges: config.vpn_ranges_path.as_deref().map(Watched::new),
            entries: Vec::new(),
            invites: HashMap::new(),
            vpns: HashMap::new(),
        }
    }

    /// Read what has changed. After an error nobody may be judged by these lists:
    /// an entry may have been taken off the one that cannot be read.
    pub fn refresh(&mut self) -> Result<()> {
        if let Some(file) = &mut self.vpn_ranges {
            if let Some(text) = file.changed()? {
                self.vpns = parse_vpn_ranges(&text);
            }
        }
        if let Some(text) = self.members.changed()? {
            self.invites = parse_invites(&text);
        }
        if let Some(text) = self.blocklist.changed()? {
            self.read_entries(&text);
        }
        Ok(())
    }

    fn read_entries(&mut self, text: &str) {
        self.entries.clear();
        let mut ignored = 0;
        for (index, line) in text.lines().enumerate() {
            let line = without_comment(line);
            if line.is_empty() {
                continue;
            }
            let problem = match Entry::parse(line) {
                Ok(entry) => {
                    let unknown =
                        matches!(&entry.target, Target::Vpn(name) if !self.vpns.contains_key(name));
                    self.entries.push(entry);
                    if !unknown {
                        continue;
                    }
                    "names a VPN without known ranges"
                }
                Err(problem) => problem,
            };
            ignored += 1;
            if ignored <= MAX_LINE_WARNINGS {
                tracing::warn!(
                    line = index + 1,
                    "an invite blocklist line {problem}; no member is banned for it"
                );
            }
        }
        tracing::info!(
            entries = self.entries.len(),
            ignored,
            "invite blocklist read"
        );
    }

    /// The entries in force, by the names `judge` looks up. A VPN without known
    /// ranges is left out: it starts to count when its ranges are known.
    pub fn in_force(&self, now: DateTime<Utc>) -> Vec<String> {
        self.entries
            .iter()
            .filter(|entry| entry.in_force(now))
            .filter(|entry| match &entry.target {
                Target::Net(_) => true,
                Target::Vpn(name) => self.vpns.contains_key(name),
            })
            .map(|entry| entry.target.to_string())
            .collect()
    }

    /// Whether to remove the member, going by their invite alone.
    ///
    /// `joined_at` is `None` when it is only known that they were here before the
    /// bot kept track. `blocked_at` says when each entry in force was first seen.
    pub fn judge(
        &self,
        member_id: &str,
        joined_at: Option<DateTime<Utc>>,
        blocked_at: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
        has_been_silent: impl FnOnce() -> bool,
    ) -> Option<Finding> {
        let invite = self.invites.get(member_id)?;
        let invited_within = |window| invite.at.is_some_and(|at| now - at <= window);
        let best = self
            .entries
            .iter()
            .filter(|entry| entry.in_force(now))
            .filter_map(|entry| {
                let name = entry.target.to_string();
                // gkapi gives no invites to a blocked address. A later invite shows
                // that this one was not blocked then: the ranges of a VPN change,
                // and a block can end and come back while nobody looks.
                let after_block =
                    joined_at
                        .zip(blocked_at.get(&name))
                        .is_some_and(|(joined, blocked)| {
                            joined > *blocked && invite.at.is_none_or(|at| at <= *blocked)
                        });
                let ground = if after_block {
                    Ground::JoinedAfterBlock
                } else if entry.is_one_address() && invited_within(ADDRESS_WINDOW) {
                    Ground::InvitedFromAddress
                } else if !entry.is_one_address() && invited_within(RANGE_WINDOW) {
                    Ground::SilentFromRange
                } else {
                    return None;
                };
                self.covers(entry, &invite.address).then_some(Finding {
                    ground,
                    entry: name,
                })
            })
            .min_by_key(|finding| finding.ground)?;
        (best.ground != Ground::SilentFromRange || has_been_silent()).then_some(best)
    }

    fn covers(&self, entry: &Entry, address: &IpNet) -> bool {
        match &entry.target {
            Target::Net(net) => net.contains(address),
            Target::Vpn(name) => self
                .vpns
                .get(name)
                .is_some_and(|nets| nets.iter().any(|net| net.contains(address))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2027-01-02T00:00:00Z".parse().unwrap()
    }

    /// Lists holding one invite, of `M`, `age` before `now`.
    fn lists(blocklist: &str, address: &str, age: Duration) -> InviteLists {
        let mut lists = InviteLists::new(&GkapiConfig {
            invite_blocklist_path: "/unused".into(),
            invite_members_path: "/unused".into(),
            vpn_ranges_path: None,
            max_bans_per_hour: 10,
        });
        lists.vpns =
            parse_vpn_ranges("examplevpn 192.0.2.0/25 # one\nexamplevpn 2001:db8:5::/48\n");
        lists.invites = parse_invites(&format!("M {address} {}\n", (now() - age).timestamp()));
        lists.read_entries(blocklist);
        lists
    }

    /// What is found about a silent member who was here before the block.
    fn present(blocklist: &str, address: &str, age: Duration) -> Option<Ground> {
        let blocked = HashMap::new();
        lists(blocklist, address, age)
            .judge("M", None, &blocked, now(), || true)
            .map(|finding| finding.ground)
    }

    #[test]
    fn one_blocked_address_reaches_back_48_hours() {
        let list = "203.0.113.7 # banned accounts: A B\n";
        let (near, far) = (Duration::hours(47), Duration::hours(49));
        assert_eq!(
            present(list, "203.0.113.7", near),
            Some(Ground::InvitedFromAddress)
        );
        assert_eq!(present(list, "203.0.113.7", far), None);
        assert_eq!(present(list, "203.0.113.8", near), None);
        assert_eq!(
            present("203.0.113.7/32", "203.0.113.7", near),
            Some(Ground::InvitedFromAddress)
        );
        // gkapi records an IPv6 invite by its /64, however the entry is written.
        for list in ["2001:db8:1:2::9", "2001:db8:1:2::/64"] {
            assert_eq!(
                present(list, "2001:db8:1:2::", near),
                Some(Ground::InvitedFromAddress),
                "{list}"
            );
            assert_eq!(present(list, "2001:db8:1:3::", near), None, "{list}");
        }
        // Who came from a part of the /64 was not recorded.
        let part = lists("2001:db8:1:2::9/128", "2001:db8:1:2::", near);
        assert!(part.in_force(now()).is_empty());
    }

    #[test]
    fn a_blocked_range_or_vpn_reaches_back_2_hours_and_spares_who_spoke() {
        for (list, address) in [
            ("203.0.113.0/24", "203.0.113.7"),
            ("::ffff:203.0.113.0/120", "203.0.113.7"),
            ("2001:db8::/48", "2001:db8:0:9::"),
            ("vpn:examplevpn", "192.0.2.7"),
            ("vpn:ExampleVPN", "2001:db8:5:1::"),
        ] {
            let near = Duration::minutes(119);
            assert_eq!(
                present(list, address, near),
                Some(Ground::SilentFromRange),
                "{list}"
            );
            assert_eq!(present(list, address, Duration::minutes(121)), None);
            let spoke =
                lists(list, address, near).judge("M", None, &HashMap::new(), now(), || false);
            assert_eq!(spoke, None, "{list}");
        }
        let near = Duration::minutes(1);
        assert_eq!(present("vpn:examplevpn", "192.0.2.200", near), None);
        assert_eq!(present("vpn:othervpn", "192.0.2.7", near), None);
        assert!(lists("vpn:othervpn", "192.0.2.7", near)
            .in_force(now())
            .is_empty());
    }

    #[test]
    fn whoever_joins_after_the_block_is_found_however_old_the_invite() {
        let old = Duration::days(30);
        let blocked = now() - Duration::hours(1);
        for (list, name, address) in [
            ("203.0.113.7", "203.0.113.7/32", "203.0.113.7"),
            ("203.0.113.9/24", "203.0.113.0/24", "203.0.113.7"),
            ("vpn:examplevpn", "vpn:examplevpn", "192.0.2.7"),
        ] {
            let lists = lists(list, address, old);
            assert_eq!(lists.in_force(now()), [name]);
            let blocked_at = HashMap::from([(name.to_owned(), blocked)]);
            let judge = |joined| lists.judge("M", joined, &blocked_at, now(), || false);
            let found = judge(Some(blocked + Duration::seconds(1))).unwrap();
            assert_eq!(found.ground, Ground::JoinedAfterBlock);
            assert_eq!(found.entry, name);
            // Seen in the same pass as the block: who came first is not known.
            assert_eq!(judge(Some(blocked)), None);
            assert_eq!(judge(None), None);
        }
        // Invited after the block was first seen: the address was not blocked then.
        for (list, name, address) in [
            ("203.0.113.0/24", "203.0.113.0/24", "203.0.113.7"),
            ("vpn:examplevpn", "vpn:examplevpn", "192.0.2.7"),
        ] {
            let lists = lists(list, address, Duration::minutes(59));
            let blocked_at = HashMap::from([(name.to_owned(), blocked)]);
            let joined = Some(now() - Duration::minutes(58));
            let found = lists.judge("M", joined, &blocked_at, now(), || false);
            assert_eq!(found, None, "{list}");
            let later = now() + Duration::minutes(62);
            let found = lists.judge("M", joined, &blocked_at, later, || true);
            assert_eq!(found, None, "{list}: past the 2 hours, if silent");
        }
        // An old line without a time still says where the invite went.
        let mut lists = lists("203.0.113.7", "203.0.113.7", old);
        lists.invites = parse_invites("M 203.0.113.7\n");
        let blocked_at = HashMap::from([("203.0.113.7/32".to_owned(), blocked)]);
        assert!(lists
            .judge("M", Some(now()), &blocked_at, now(), || false)
            .is_some());
        assert!(lists
            .judge("M", None, &blocked_at, now(), || true)
            .is_none());
    }

    #[test]
    fn expired_malformed_and_very_wide_entries_find_nobody() {
        let near = Duration::minutes(1);
        for list in [
            "203.0.113.7 until=2027-01-02T00:00:00Z",
            "203.0.113.7 until=2027-01-01T17:59:00-06:00",
            "203.0.113.7 until=tomorrow",
            "203.0.113.7 2030-01-01T00:00:00Z",
            "203.0.113.7 until=2030-01-01T00:00:00Z extra",
            "# 203.0.113.7",
            "203.0.113",
            "0.0.0.0/0",
            "203.0.0.0/8",
            "vpn:",
            "",
        ] {
            assert_eq!(present(list, "203.0.113.7", near), None, "{list}");
            assert!(lists(list, "203.0.113.7", near).in_force(now()).is_empty());
        }
        assert_eq!(present("::/0", "2001:db8::", near), None);
        // The widest that count, in the blocklist and among the ranges of a VPN.
        for (net, address, counts) in [
            ("203.0.0.0/16", "203.0.113.7", true),
            ("203.0.0.0/15", "203.0.113.7", false),
            ("2001:db8::/32", "2001:db8::", true),
            ("2001:db8::/31", "2001:db8::", false),
        ] {
            assert_eq!(present(net, address, near).is_some(), counts, "{net}");
            let mut lists = lists("vpn:wide", address, near);
            lists.vpns = parse_vpn_ranges(&format!("wide {net}\n"));
            let found = lists.judge("M", None, &HashMap::new(), now(), || true);
            assert_eq!(found.is_some(), counts, "vpn {net}");
        }
        // A bad line does not take the others with it.
        let list = "nonsense\n203.0.113.7 until=2027-01-01T18:00:01-06:00\n";
        assert!(present(list, "203.0.113.7", near).is_some());
    }

    #[test]
    fn the_surest_ground_is_reported() {
        let list = "203.0.113.0/24\n203.0.113.7\n";
        assert_eq!(
            present(list, "203.0.113.7", Duration::minutes(1)),
            Some(Ground::InvitedFromAddress)
        );
    }

    #[test]
    fn reasons_fit_the_audit() {
        let finding = Finding {
            ground: Ground::JoinedAfterBlock,
            entry: format!("vpn:{}", "x".repeat(MAX_VPN_NAME)),
        };
        assert!(finding.reason().len() < 200);
    }

    #[test]
    fn files_are_read_when_they_change_and_an_unreadable_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let mut lists = InviteLists::new(&GkapiConfig {
            invite_blocklist_path: path("blocklist"),
            invite_members_path: path("members"),
            vpn_ranges_path: Some(path("vpns")),
            max_bans_per_hour: 10,
        });
        std::fs::write(path("vpns"), "examplevpn 192.0.2.0/24\n").unwrap();
        std::fs::write(path("members"), "M 192.0.2.7 1\n").unwrap();
        assert!(lists.refresh().is_err(), "no blocklist");
        std::fs::write(path("blocklist"), "192.0.2.7\n").unwrap();
        lists.refresh().unwrap();
        assert_eq!(lists.in_force(now()), ["192.0.2.7/32"]);
        std::fs::write(path("blocklist"), "").unwrap();
        lists.refresh().unwrap();
        assert!(lists.in_force(now()).is_empty());
        std::fs::remove_file(path("members")).unwrap();
        std::fs::create_dir(path("members")).unwrap();
        assert!(lists.refresh().is_err(), "not a file");
    }
}
