use crate::verdict::Category;

/// Shown for a `Hostility` finding.
///
/// It used to read "Easy. Attack the idea, not the person." That asserted a
/// specific thing had happened -- someone attacked a person rather than an
/// idea -- which made it wrong for the two hostility shapes that are not that:
/// a slur carried in a nickname, where there is no idea being attacked and no
/// message to stop repeating, and every finding that reached it through the
/// old wildcard arm. The text now states the rule and names both places the
/// offence can live, so it is correct whichever one it was, and it stays
/// actionable for a nickname without having to guess that it was one.
pub const CONDUCT_NUDGE: &str =
    "Keep it civil here. No attacks on people or groups, in messages or in nicknames.";

/// Shown for an `Abuse` or `SexualExploitation` finding.
///
/// Both are nearly always a warn or a ban, so this is rarely reached, but it
/// must exist and must be right: the category spans scams, malware, flooding,
/// doxxing and injection attempts, and there is no sentence that names all of
/// them correctly. So it names none of them.
pub const ABUSE_NUDGE: &str = "That doesn't belong in this room. Please don't post it again.";

/// Used only for `Category::None`, which is not a finding at all.
///
/// It should be unreachable: an action other than `allow` carrying `none` is
/// refused by `Decision::validate`, and `allow` posts nothing. It exists
/// because the alternative shapes are both worse. A `_` arm is what put a
/// wrong-offence reply in the room. An `unreachable!()` turns a
/// reasoning slip into a panic in a service that moderates a live room.
///
/// It is a separate constant rather than sharing `ABUSE_NUDGE`'s arm on
/// purpose. Review called that grouping "a wildcard in all but name", and the
/// concern is right: this file's arms are the precedent a future reader copies
/// when adding a category, and lumping the not-a-finding case in with real ones
/// teaches exactly the habit the collapse was meant to break. The text says
/// nothing about the member, because by construction there is nothing to say.
pub const NO_FINDING_FALLBACK: &str = "Please keep to the room's rules.";
/// Off-topic covers every unrelated tangent, so this text must not name one.
/// It previously read "Take the politics elsewhere", which was delivered to a
/// chess-engine discussion and made a misfire look absurd rather
/// than merely wrong. A reply that names the wrong offence is worse than a
/// generic one: it is unarguable evidence to every reader that the moderator did
/// not understand the message.
///
/// A question rather than an instruction, by design. It
/// asserts nothing about the message, so a misfire costs the member one
/// sentence of explanation, and it is the right reply to the case that
/// prompted it: a request for unrelated software posted as if the room were a
/// help desk.
/// The four off-topic replies, built from the operator's `[prompt]
/// topic_question`. See [`TopicTexts::from_policy`].
pub fn topic_nudge() -> &'static str {
    &topic_texts().nudge
}

/// The off-topic warning: the same question, plus the consequence.
///
/// A clear tangent is a warning and carrying on after one is a ban, and
/// a ban deletes every message with no unban, so the warning must say so.
/// An earlier draft used the bare question for
/// both: the member was never told a strike existed, and answering the
/// question was itself the next off-topic post. The first rung is a warning
/// rather than a nudge because the per-member cooldown drops any reply within
/// a day of a nudge, so a nudge-then-warning ladder never reaches its warning.
pub fn topic_warning() -> &'static str {
    &topic_texts().warning
}

/// `TOPIC_NUDGE` when the member has been sent an invitation to the off-topic
/// room (`PolicyConfig::off_topic_room`). Same opening question, so a misfire
/// still costs one sentence; the invitation gives an unrelated conversation
/// somewhere to go rather than only a door shut on it.
pub fn topic_nudge_invited() -> &'static str {
    &topic_texts().nudge_invited
}

/// `TOPIC_WARNING` when the member has been sent an invitation. Keeps the
/// consequence for the reason `TOPIC_WARNING` gives.
pub fn topic_warning_invited() -> &'static str {
    &topic_texts().warning_invited
}

/// The off-topic replies for one policy.
pub struct TopicTexts {
    pub nudge: String,
    pub warning: String,
    pub nudge_invited: String,
    pub warning_invited: String,
}

impl TopicTexts {
    pub fn from_policy(policy: &crate::room_policy::PromptPolicy) -> Self {
        let question = &policy.topic_question;
        let invite = "If it doesn't, I've sent you an invite to our Off Topic room, where anything goes. Check your DMs.";
        Self {
            nudge: question.clone(),
            warning: format!("{question} Keep posting off-topic and you'll be removed."),
            nudge_invited: format!("{question} {invite}"),
            warning_invited: format!(
                "{question} {invite} Keep posting off-topic here and you'll be removed."
            ),
        }
    }
}

fn topic_texts() -> &'static TopicTexts {
    static TEXTS: std::sync::OnceLock<TopicTexts> = std::sync::OnceLock::new();
    TEXTS.get_or_init(|| TopicTexts::from_policy(crate::room_policy::active()))
}

/// Shown above the Accept button on the invitation card.
pub const OFF_TOPIC_INVITE_NOTE: &str =
    "That conversation is very welcome in Off Topic, where anything goes. Accept below to join.";

/// Longest nickname the off-topic heads-up repeats; River allows 50.
const HEADS_UP_NAME_MAX_CHARS: usize = 32;

/// The heads-up posted in the off-topic room when someone is invited to it.
///
/// Posting it is also what keeps the inviting identity a member there: River
/// prunes a member whose last message has scrolled out of the room, and a
/// pruned identity cannot mint an invitation, while sending a message re-adds
/// it.
///
/// The name is the one text here a member chose, so it is reduced to letters,
/// digits, spaces and `-'_` (no markdown, links, mentions, dots that could
/// autolink a domain, or control and direction characters), cut to
/// `HEADS_UP_NAME_MAX_CHARS`, and replaced with
/// "someone" when nothing is left, when the name guard calls it unsuitable, or
/// when the full name contains one of `protected_nicknames` (staff and bots),
/// so the bot does not vouch in its own voice for a member wearing someone
/// else's name, "Ivan Foster (admin)" included.
pub fn off_topic_heads_up(nickname: &str, protected_nicknames: &[String]) -> String {
    // Checked on the raw name (which keeps what truncation would cut) and on
    // the cleaned one (where a filler or styled letter hidden inside a
    // protected name has become a space and no longer hides it).
    let forms = [
        crate::impersonation::comparable(nickname),
        crate::impersonation::comparable(&cleaned_name(nickname)),
    ];
    let wears_protected = protected_nicknames.iter().any(|protected| {
        let protected = crate::impersonation::comparable(protected);
        !protected.is_empty() && forms.iter().any(|form| form.contains(&protected))
    });
    let name = heads_up_name(nickname)
        .filter(|_| !wears_protected)
        .unwrap_or_else(|| "someone".to_owned());
    heads_up_text(&name, &crate::room_policy::active().heads_up_origin)
}

/// The heads-up text for an already-cleaned `name`.
pub fn heads_up_text(name: &str, origin: &str) -> String {
    format!(
        "\u{1F44B} I've invited {name} over from {origin} to carry on a conversation that fits better here. Please make them welcome if they drop in!"
    )
}

/// `nickname` with every character the heads-up does not repeat turned into a
/// space, and runs of spaces collapsed. Not truncated.
fn cleaned_name(nickname: &str) -> String {
    let kept: String = nickname
        .chars()
        .map(|c| {
            if (c.is_alphanumeric() && !is_styled_or_blank_letter(c))
                || matches!(c, '-' | '\'' | '_')
            {
                c
            } else {
                ' '
            }
        })
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn heads_up_name(nickname: &str) -> Option<String> {
    let mut name = cleaned_name(nickname);
    if let Some((cut, _)) = name.char_indices().nth(HEADS_UP_NAME_MAX_CHARS) {
        name.truncate(cut);
    }
    // `_` is markdown emphasis around a word; trimming it (and stray
    // punctuation) from the ends keeps a name like `_x_` from rendering as
    // italics.
    let name = name
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, '_' | '-' | '\''))
        .to_owned();
    if name.is_empty() || crate::name_guard::names_an_unsuitable_term(&name) {
        return None;
    }
    Some(name)
}

/// Letters the name guard cannot read, because they are styled copies of ASCII
/// (mathematical alphanumerics, letterlike symbols, fullwidth and enclosed
/// forms) or render blank
/// (Hangul fillers). Dropped, so a slur in 𝐛𝐨𝐥𝐝 is not repeated past the
/// guard and a name of fillers falls back to "someone".
fn is_styled_or_blank_letter(c: char) -> bool {
    matches!(
        c,
        '\u{1D400}'..='\u{1D7FF}'
            | '\u{2100}'..='\u{214F}'
            | '\u{FF00}'..='\u{FFEF}'
            | '\u{2460}'..='\u{24FF}'
            | '\u{1F100}'..='\u{1F1FF}'
            | '\u{3164}'
            | '\u{115F}'
            | '\u{1160}'
    )
}

/// The off-topic reply, given whether it is a warning (rather than a nudge)
/// and whether the member has been sent an invitation.
pub fn topic_text(warning: bool, invited: bool) -> &'static str {
    match (warning, invited) {
        (true, true) => topic_warning_invited(),
        (true, false) => topic_warning(),
        (false, true) => topic_nudge_invited(),
        (false, false) => topic_nudge(),
    }
}

/// Shown for a `Nsfw` finding, which used to be delivered as `TOPIC_NUDGE`.
///
/// SFW is a content rule, not a subject judgement, so unlike the off-topic
/// texts this one CAN state the actual rule without guessing what the message
/// was about -- which is why the chess lesson above (never name a
/// subject you inferred) does not apply to it. Saying "keep this room on
/// topic" to someone propositioning a member is not a softer version of the
/// real reason, it is a different and wrong one, and it is what taught the room
/// that a topical prefix is the counter-move.
///
/// It names nicknames for the same reason `CONDUCT_NUDGE` does. A display name
/// that is nothing but an expletive is an nsfw finding, and a member told only
/// to "keep it clean" has no way to know their name is the thing being asked
/// about -- a nickname offence has no message to stop repeating, so the remedy
/// has to be visible in the text or it is not offered at all.
pub const SFW_NUDGE: &str =
    "This room is safe for work. Please keep it clean, in messages and in nicknames.";

/// Nudge for an `Nsfw` finding that both model passes said is about the
/// author's own NICKNAME rather than the message.
///
/// The nudge is posted as a reply to the member's message, so the generic
/// `SFW_NUDGE` ("keep it clean, in messages and in nicknames") reads to the
/// whole room as a verdict on that message. It was posted under
/// an on-topic message about moderating abusive material, purely because of
/// the poster's nickname, and was taken for a content misfire. When both
/// passes agree the name is the subject, the text names the nickname and
/// only the nickname. It never says the message is fine: the flag is one bit, so
/// a bad name over a bad message would be indistinguishable, and a public
/// "your message is fine" there would endorse it. It never quotes the name.
pub const SFW_NICKNAME_NUDGE: &str =
    "This room is safe for work, and that includes nicknames. Please consider changing yours.";

/// The `Hostility` counterpart of `SFW_NICKNAME_NUDGE`, for the same reason.
pub const CONDUCT_NICKNAME_NUDGE: &str =
    "Keep it civil here, and that includes nicknames. Please consider changing yours.";

/// Shown when a message claims a timestamp far enough in the future to pin
/// itself to the bottom of the room.
///
/// River sorts and prunes by the SENDER-SUPPLIED time, so a future-dated message
/// sits last forever and is the last thing evicted while legitimate messages
/// roll off. Deleting it is the only remedy, and only its author can do that.
///
/// Deliberately non-accusatory: some future-dated messages are abuse and others
/// are ordinary broken device clocks, and nothing in the message distinguishes
/// them, so the wording has to be correct for the innocent case while still
/// stating the consequence.
pub const FUTURE_TIMESTAMP_WARNING: &str = "Your message is dated in the future, so it sticks to the bottom of the room and never scrolls away. This is usually a device clock set wrong — worth checking yours. Please delete the message within 2 minutes, or you'll get one more notice before your access is removed.";

/// Second and final notice, sent if the first `FUTURE_TIMESTAMP_WARNING` goes
/// unactioned. A new member's first message in the room is routinely the one
/// that trips this (a wrong device clock, not misconduct), so this restates
/// the same likely-innocent cause and remedy rather than escalating tone --
/// the only thing that changes is that there is no third notice.
pub const FUTURE_TIMESTAMP_STERN_WARNING: &str = "Your message is still dated in the future. This is the second and final notice: if your device clock is wrong, please delete the message within 2 minutes, or your access to the room will be removed.";

/// Shown when a message embeds an image.
///
/// River renders message text as GFM markdown, so `![](...)` becomes a live
/// `<img>` pointing anywhere the author likes. The capability is not yet widely
/// known and is not yet bounded, so until it is, embedded images are refused
/// outright rather than judged case by case.
pub const EMBEDDED_IMAGE_WARNING: &str = "Embedded images aren't allowed in this room yet. Please delete the message within 1 minute, or it will be removed along with your access. Links are fine.";

/// Shown when a message contains a `?invitation=` link.
///
/// The link is not an inert code, it is a real one-time member keypair,
/// generated for exactly one person -- see the Invite Member modal's own
/// notice. Posting it publicly hands that identity to everyone reading. Each
/// claimant CAN use it -- it keeps working for all of them -- but they all
/// share the one identity, appear as the same member, and a ban on that
/// identity removes everyone who claimed it (exactly this
/// happened in the room). An earlier version of this text incorrectly said
/// the link "stops working" for a second claimant, which was corrected: it
/// does not stop working, it gets shared, which is worse -- an innocent
/// claimant is now banned alongside a spammer with no way to tell them apart.
pub const LEAKED_INVITATION_WARNING: &str = "That link is a real, one-time invitation keypair, not just a code. Anyone who uses it CAN join with it, but everyone who does shares one identity and appears as the same member -- if that identity ever gets banned (e.g. a spammer picks it up), everyone sharing it is banned too. To invite someone to a different room, click their name in the member list here, choose Share Invite, and pick that room. Please delete this message within 5 minutes, or it will be removed along with your access.";

/// First notice for a link to a flagged site (`PolicyConfig::flagged_sites`).
///
/// Gentle on purpose: the poster most likely found the link somewhere and had
/// no idea the site was a problem, so this says so and asks rather than
/// accuses. It names neither the site nor what is on it, because naming it
/// would advertise it to everyone reading.
///
/// `&'static str` for the same reason as `impersonation_warning`, and built
/// the same way: once per distinct window, from config `validate` requires to
/// be whole minutes.
pub fn flagged_site_warning(minutes: u64) -> &'static str {
    cached_text(0, minutes, || {
        format!(
            "Heads up: that link goes to a site that doesn't currently have adequate protection against abusive material, so links to it aren't allowed here for now. No problem if you didn't know. Please delete your message within {minutes} minutes; if it's still up after that you'll get one more reminder before your access is removed."
        )
    })
}

/// Second and final notice for a link to a flagged site. Same tone as the
/// first: an innocent poster who missed one notice is still the likely case.
pub fn flagged_site_final_warning(minutes: u64) -> &'static str {
    cached_text(1, minutes, || {
        format!(
            "Reminder: your message still links to a site that isn't allowed here for now, because it lacks adequate protection against abusive material. This is the second and final notice: please delete the message within {minutes} minutes, or your access to the room will be removed."
        )
    })
}

/// A source-defined text with a number in it, built once per (text, number)
/// and kept for the life of the process.
fn cached_text(text: u8, minutes: u64, build: impl FnOnce() -> String) -> &'static str {
    static TEXTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u8, u64), &'static str>>,
    > = std::sync::OnceLock::new();
    let mut texts = TEXTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    texts
        .entry((text, minutes))
        .or_insert_with(|| Box::leak(build().into_boxed_str()))
}

/// Shown when a member's nickname is the same as another current member's.
///
/// It names the offence, because the reply it replaces did not: a
/// newcomer who took a deputy's nickname was told only "That doesn't belong
/// in this room", which reads as a complaint about the message rather than
/// about the name. The remedy is a new nickname, so the
/// text says so, and it leaves a real person on a second device a way to
/// comply. It does not quote either nickname: both are member-controlled text.
///
/// The deadline it states is built from `impersonation_grace_seconds`, which
/// `Config::validate` requires to be whole minutes, so the text cannot promise
/// a different window from the one enforced.
///
/// Returns `&'static str` because `send_fixed_reply` accepts only that: the
/// type is what keeps member- or model-supplied text out of the moderator's
/// replies. The text is built once per distinct grace value and kept for the
/// life of the process. The value comes from config, so in practice that is
/// one string.
pub fn impersonation_warning(grace_seconds: u64) -> &'static str {
    static TEXTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, &'static str>>,
    > = std::sync::OnceLock::new();
    let mut texts = TEXTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    texts.entry(grace_seconds).or_insert_with(|| {
        let minutes = grace_seconds / 60;
        Box::leak(
            format!(
                "Your nickname is the same as another member's, so your messages can be mistaken for theirs. That is impersonation, and it isn't allowed here. Please change your nickname within {minutes} minutes, or your access to the room will be removed. If you are that member on another device, pick a distinct name, for example by adding a number."
            )
            .into_boxed_str(),
        )
    })
}

/// Shown when both model passes, and the deterministic name check, find a
/// member's own nickname unsuitable: an expletive or a sexual term.
///
/// It replaces the category nudge for a name-driven finding. That nudge
/// ("Please keep it clean, in messages and in nicknames") neither says the name
/// is the problem nor what happens next, and nothing did happen next: on
/// a member kept a bare insult as their name after being nudged, and
/// the repeat nudge was dropped by the per-member cooldown.
///
/// The consequence is tied to the member's next message rather than a clock, so
/// a member who never returns is never removed. The wait it states is
/// `runtime::NAME_NOTICE_WAIT`, pinned by a test. It never quotes the name.
pub const UNSUITABLE_NAME_NOTICE: &str = "Your nickname reads as an expletive, a sexual term or a Nazi reference, and it appears on everything you post. Please change it to a suitable one: if you post again under this nickname, or another unsuitable one, after 10 minutes, you will be permanently removed from the room.";

/// Body of the reaction notice, appended after the offender's `@` mention.
///
/// Posted as a TOP-LEVEL message rather than a reply: a reaction has no message
/// of its own, and replying to the reacted-to message would render the notice
/// under an innocent party's post. The mention is what notifies the offender.
pub const BAD_REACTION_NOTICE: &str = " that reaction isn't a standard emoji, so please remove it within 2 minutes or you'll lose access to the room. Ordinary emoji reactions are fine.";

/// The public reply for a nudge.
///
/// Every arm is written out, and there is deliberately no `_` arm. A wildcard
/// here is what put "Easy. Attack the idea, not the person." under a
/// misinformation finding in the room: the fallback answered for
/// 18 categories it was never written for, so the reply named an offence that
/// had not happened. The compiler now refuses a new category until someone
/// decides what it should say.
///
/// Each text states a rule of the room. None of them asserts what the member
/// did, because that is the inference the moderator can get wrong, and a reply
/// naming the wrong offence is unarguable evidence to every reader that the
/// moderator did not understand the message.
pub fn fixed_nudge(category: Category) -> &'static str {
    match category {
        Category::OffTopic => topic_nudge(),
        Category::Nsfw => SFW_NUDGE,
        Category::Hostility => CONDUCT_NUDGE,
        Category::Abuse | Category::SexualExploitation => ABUSE_NUDGE,
        Category::None => NO_FINDING_FALLBACK,
    }
}

/// The public reply for a nudge, given whether BOTH model passes said the
/// finding is about the author's own nickname.
///
/// Only the two categories whose rules describe an unsuitable name have a
/// nickname text; any other category keeps its ordinary nudge, because a
/// nickname flag on, say, an off-topic finding is not something these texts
/// were written for.
pub fn nudge_text(category: Category, about_nickname: bool) -> &'static str {
    match (category, about_nickname) {
        (Category::Nsfw, true) => SFW_NICKNAME_NUDGE,
        (Category::Hostility, true) => CONDUCT_NICKNAME_NUDGE,
        (category, _) => fixed_nudge(category),
    }
}

/// Warning counterparts of the nickname nudges: the same correction, plus the
/// consequence, because a `warn` is recorded and shown to the model next time.
pub const SFW_NICKNAME_WARNING: &str =
    "This room is safe for work, and that includes nicknames. Please change yours. Keep the name and you may be removed.";

/// The `Hostility` counterpart of `SFW_NICKNAME_WARNING`.
pub const CONDUCT_NICKNAME_WARNING: &str =
    "Keep it civil here, and that includes nicknames. Please change yours. Keep the name and you may be removed.";

/// The public reply for a warning, given whether BOTH model passes said the
/// finding is about the author's own nickname. Same scope as `nudge_text`.
pub fn warning_text(category: Category, about_nickname: bool) -> &'static str {
    match (category, about_nickname) {
        (Category::Nsfw, true) => SFW_NICKNAME_WARNING,
        (Category::Hostility, true) => CONDUCT_NICKNAME_WARNING,
        (category, _) => fixed_warning(category),
    }
}

/// The public reply for a warning: the same rule, plus the consequence.
pub fn fixed_warning(category: Category) -> &'static str {
    match category {
        Category::OffTopic => topic_warning(),
        Category::Nsfw => {
            "Keep this room safe for work, in messages and in nicknames. Keep at it and you're gone."
        }
        Category::Hostility => {
            "Keep it civil here. No attacks on people or groups. Next one and you're out."
        }
        Category::Abuse | Category::SexualExploitation => {
            "That doesn't belong in this room. Do it again and you're out."
        }
        Category::None => NO_FINDING_FALLBACK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_up_names_the_member_and_nothing_else() {
        let text = off_topic_heads_up("Example Poster", &[]);
        assert!(text.contains("I've invited Example Poster over"), "{text}");
        // Markdown, links and mentions do not survive.
        let text = off_topic_heads_up("[click](https://evil.example) @[x](rv:ABC) *bold*", &[]);
        for banned in ["[", "(", "@", "*", ":"] {
            assert!(!text.contains(banned), "{banned:?} survived: {text}");
        }
        // Direction overrides and other controls are dropped.
        let text = off_topic_heads_up("ab\u{202E}cd\n\u{0007}ef", &[]);
        assert!(text.contains("I've invited ab cd ef over"), "{text}");
        // Dots are dropped, so a domain cannot be autolinked.
        let text = off_topic_heads_up("www.example.com", &[]);
        assert!(text.contains("I've invited www example com over"), "{text}");
        // Styled copies of ASCII and blank fillers are dropped.
        assert!(
            off_topic_heads_up("\u{1D41B}\u{1D428}\u{1D425}\u{1D41D}", &[])
                .contains("invited someone over")
        );
        assert!(off_topic_heads_up("\u{3164}\u{3164}", &[]).contains("invited someone over"));
        assert!(off_topic_heads_up("\u{FF21}\u{FF22}", &[]).contains("invited someone over"));
        assert!(off_topic_heads_up("\u{24B6}\u{24B7}", &[]).contains("invited someone over"));
        assert!(off_topic_heads_up("\u{1F130}\u{1F131}", &[]).contains("invited someone over"));
        assert!(off_topic_heads_up("\u{115F}\u{1160}", &[]).contains("invited someone over"));
        assert!(off_topic_heads_up("\u{2110}\u{212D}", &[]).contains("invited someone over"));
        // Other scripts' letters are kept.
        assert!(off_topic_heads_up("Иван", &[]).contains("invited Иван over"));
        // Long names are cut.
        let long = "x".repeat(50);
        assert!(off_topic_heads_up(&long, &[]).contains(&"x".repeat(32)));
        assert!(!off_topic_heads_up(&long, &[]).contains(&"x".repeat(33)));
        // Leading and trailing underscores cannot open emphasis.
        assert!(off_topic_heads_up("_x_", &[]).contains("invited x over"));
    }

    #[test]
    fn heads_up_does_not_repeat_a_protected_name() {
        let protected = vec!["Ivan Foster".to_owned(), "Room Moderator (bot)".to_owned()];
        for name in ["Ivan Foster", "ivan  foster", "Room Moderator (bot)"] {
            let text = off_topic_heads_up(name, &protected);
            assert!(
                text.contains("I've invited someone over"),
                "{name:?}: {text}"
            );
        }
        assert!(off_topic_heads_up("Ivan", &protected).contains("invited Ivan over"));
        // A blank filler, styled letter or enclosed digit hidden inside a
        // protected name does not get it past the check.
        for name in [
            "Ivan\u{3164}Foster",
            "Ivan\u{2460}Foster",
            "Ivan\u{24B6}Foster",
            "Ivan\u{1D400}Foster",
        ] {
            let text = off_topic_heads_up(name, &protected);
            assert!(
                text.contains("I've invited someone over"),
                "{name:?}: {text}"
            );
        }
        // An empty or punctuation-only entry protects nothing, rather than
        // matching every name.
        let blank = vec![String::new(), "***".to_owned()];
        assert!(
            off_topic_heads_up("Example Poster", &blank).contains("invited Example Poster over")
        );
        for name in [
            "Ivan Foster (admin)",
            "the real Ivan Foster",
            "Room Moderator (bot) 2",
        ] {
            let text = off_topic_heads_up(name, &protected);
            assert!(
                text.contains("I've invited someone over"),
                "{name:?}: {text}"
            );
        }
    }

    #[test]
    fn heads_up_falls_back_to_someone() {
        for name in ["", "   ", "***", "[]()", "dumbshithead"] {
            let text = off_topic_heads_up(name, &[]);
            assert!(
                text.contains("I've invited someone over"),
                "{name:?}: {text}"
            );
        }
    }

    #[test]
    fn invited_topic_texts_keep_the_question_and_the_consequence() {
        assert_eq!(topic_text(false, false), topic_nudge());
        assert_eq!(topic_text(true, false), topic_warning());
        for warning in [false, true] {
            let text = topic_text(warning, true);
            assert!(text.starts_with(topic_nudge()), "{text}");
            assert!(text.contains("Off Topic"), "{text}");
            assert_eq!(
                text.contains("you'll be removed"),
                warning,
                "only the warning states the consequence: {text}"
            );
        }
    }

    #[test]
    fn warning_text_is_fixed_and_does_not_accept_model_content() {
        assert_eq!(
            fixed_warning(Category::Hostility),
            "Keep it civil here. No attacks on people or groups. Next one and you're out."
        );
        assert_eq!(
            CONDUCT_NUDGE,
            "Keep it civil here. No attacks on people or groups, in messages or in nicknames."
        );
        assert_eq!(fixed_nudge(Category::OffTopic), topic_nudge());
        assert_eq!(fixed_nudge(Category::Hostility), CONDUCT_NUDGE);
    }

    /// Hostility covers a slur carried in a NICKNAME as well as one in a
    /// message, and the two need different things from the member: stop saying
    /// it, versus change your name. The text has to work for both, because it
    /// is what is posted whenever the two model passes do not BOTH say the
    /// finding is about the nickname (when they do, `nudge_text` picks
    /// `CONDUCT_NICKNAME_NUDGE` instead).
    ///
    /// It previously read "Easy. Attack the idea, not the person.", which was
    /// nonsensical for the nickname case -- no idea is being attacked, and
    /// there is no message to stop repeating. A separate nickname-only text
    /// used to cover that, selected by a `Hate` category that no longer exists;
    /// the one text now names both places the offence can live.
    #[test]
    fn hostility_nudge_covers_the_nickname_case() {
        let text = fixed_nudge(Category::Hostility).to_lowercase();
        assert!(
            text.contains("nickname"),
            "a nickname offence has no other remedy to offer: {text}"
        );
        assert!(
            text.contains("message"),
            "must still cover the ordinary case: {text}"
        );
    }

    /// Nsfw covers a display name that is nothing but an expletive or a sexual
    /// term as well as sexual content in a message, and the two need different
    /// things from the member: stop posting it, versus change your name.
    ///
    /// Same requirement as `hostility_nudge_covers_the_nickname_case`, and the
    /// same reason. A nickname offence has no message to stop repeating, so if
    /// the text does not name the nickname, the member is told a rule was broken
    /// and given nothing to do about it. A profane whole-name nickname once
    /// went unjudged; this category is where that now lands.
    #[test]
    fn nsfw_texts_cover_the_nickname_case() {
        for text in [fixed_nudge(Category::Nsfw), fixed_warning(Category::Nsfw)] {
            let lower = text.to_lowercase();
            assert!(
                lower.contains("nickname"),
                "a nickname offence has no other remedy to offer: {text}"
            );
            assert!(
                lower.contains("message"),
                "must still cover the ordinary case: {text}"
            );
        }
    }

    /// A nudge that both passes said is about the NICKNAME must say so and
    /// must not read as a verdict on the message it replies to.
    #[test]
    fn nickname_nudges_name_the_nickname_not_the_message() {
        for category in [Category::Nsfw, Category::Hostility] {
            let text = nudge_text(category, true);
            assert_ne!(text, fixed_nudge(category));
            let lower = text.to_lowercase();
            assert!(lower.contains("nickname"), "{text}");
            assert!(
                !lower.contains("message"),
                "must not read as about the message: {text}"
            );
        }
        // Without the flag, and for categories with no name rule, the
        // ordinary text is unchanged.
        for category in [
            Category::OffTopic,
            Category::Nsfw,
            Category::Hostility,
            Category::Abuse,
            Category::SexualExploitation,
            Category::None,
        ] {
            assert_eq!(nudge_text(category, false), fixed_nudge(category));
        }
        assert_eq!(nudge_text(Category::OffTopic, true), topic_nudge());
        assert_eq!(nudge_text(Category::Abuse, true), ABUSE_NUDGE);
    }

    /// Same requirement for a `warn`, which also keeps its consequence.
    #[test]
    fn nickname_warnings_name_the_nickname_not_the_message() {
        for category in [Category::Nsfw, Category::Hostility] {
            let text = warning_text(category, true);
            assert_ne!(text, fixed_warning(category));
            let lower = text.to_lowercase();
            assert!(lower.contains("nickname"), "{text}");
            assert!(
                !lower.contains("message"),
                "must not read as about the message: {text}"
            );
            assert!(lower.contains("removed"), "{text}");
        }
        for category in [
            Category::OffTopic,
            Category::Nsfw,
            Category::Hostility,
            Category::Abuse,
            Category::SexualExploitation,
            Category::None,
        ] {
            assert_eq!(warning_text(category, false), fixed_warning(category));
        }
        assert_eq!(
            warning_text(Category::OffTopic, true),
            fixed_warning(Category::OffTopic)
        );
    }

    /// The warning must name the offence and the remedy, and state the deadline
    /// it is given.
    #[test]
    fn impersonation_warning_names_the_offence_and_the_remedy() {
        let text = impersonation_warning(1800).to_lowercase();
        assert!(text.contains("impersonation"), "must name the offence");
        assert!(
            text.contains("change your nickname"),
            "must name the remedy"
        );
        assert!(text.contains("30 minutes"), "must state the deadline");
        assert!(impersonation_warning(600).contains("10 minutes"));
        assert!(
            text.contains("another device"),
            "must leave a real owner of the name a way to comply"
        );
    }

    /// Measured against 2523 production messages, two of the three real
    /// future-dated cases looked like ordinary broken device clocks, not abuse.
    /// The wording therefore has to be correct for an innocent author: name the
    /// likely cause, say what to do, and state the consequence without accusing.
    #[test]
    fn future_timestamp_warning_is_actionable_and_not_accusatory() {
        let text = FUTURE_TIMESTAMP_WARNING.to_lowercase();
        assert!(
            text.contains("clock"),
            "must name the likely innocent cause"
        );
        assert!(text.contains("delete"), "must say what to do");
        assert!(text.contains("2 minutes"), "must state the deadline");
        for accusation in ["spam", "abuse", "attack", "deliberate", "stop"] {
            assert!(
                !text.contains(accusation),
                "must not accuse the author: {accusation:?}"
            );
        }
    }

    /// Same bar as the first notice: an unmissed device clock, not misconduct,
    /// is still the likely cause the second time around.
    #[test]
    fn future_timestamp_stern_warning_is_actionable_and_not_accusatory() {
        let text = FUTURE_TIMESTAMP_STERN_WARNING.to_lowercase();
        assert!(
            text.contains("clock"),
            "must name the likely innocent cause"
        );
        assert!(text.contains("delete"), "must say what to do");
        assert!(text.contains("2 minutes"), "must state the deadline");
        for accusation in ["spam", "abuse", "attack", "deliberate", "stop"] {
            assert!(
                !text.contains(accusation),
                "must not accuse the author: {accusation:?}"
            );
        }
    }

    /// The stern warning must actually read as distinct from the first, or a
    /// member re-reading the thread cannot tell whether they're on notice 1 or
    /// notice 2 -- which matters because notice 2 has no further grace after it.
    #[test]
    fn future_timestamp_stern_warning_differs_from_first_warning() {
        assert_ne!(FUTURE_TIMESTAMP_STERN_WARNING, FUTURE_TIMESTAMP_WARNING);
    }

    /// An `Nsfw` finding must not be delivered as the off-topic text.
    ///
    /// This is the whole point of the category split: for the first month every
    /// safe-for-work finding was told "Let's keep this room on topic", which is
    /// not the rule that fired. Members read the visible reason, concluded the
    /// check was topical, and answered with a topical prefix ("On Freenet,
    /// ..."). If these two texts ever collapse back into one, that feedback
    /// loop returns.
    #[test]
    fn nsfw_text_states_the_safe_for_work_rule_not_the_topic_rule() {
        assert_ne!(fixed_nudge(Category::Nsfw), topic_nudge());
        assert_ne!(
            fixed_warning(Category::Nsfw),
            fixed_warning(Category::OffTopic)
        );
        for text in [SFW_NUDGE, fixed_warning(Category::Nsfw)] {
            let lower = text.to_lowercase();
            assert!(
                lower.contains("safe for work") || lower.contains("clean"),
                "nsfw text must name the actual rule: {text:?}"
            );
            assert!(
                !lower.contains("on topic"),
                "nsfw text must not claim the offence was topical: {text:?}"
            );
        }
    }

    /// Off-topic is one category covering every unrelated tangent, so its texts
    /// must not name a particular one. "Take the politics elsewhere" went to a
    /// chess-engine discussion; naming the wrong offence turns a
    /// misfire into visible proof the moderator misread the room.
    #[test]
    fn off_topic_texts_do_not_name_a_specific_subject() {
        for text in [topic_nudge(), fixed_warning(Category::OffTopic)] {
            let lower = text.to_lowercase();
            for subject in ["politic", "religio", "sex", "crypto", "sport"] {
                assert!(
                    !lower.contains(subject),
                    "off-topic text names {subject:?}: {text:?}"
                );
            }
        }
    }

    /// Carrying on after an off-topic warning is a ban, so the warning has to
    /// say so, and the nudge must not: the nudge is the friendly first ask.
    #[test]
    fn off_topic_warning_states_the_consequence_and_the_nudge_does_not() {
        assert_eq!(nudge_text(Category::OffTopic, false), topic_nudge());
        assert_eq!(warning_text(Category::OffTopic, false), topic_warning());
        assert!(topic_warning().starts_with(topic_nudge()));
        assert!(topic_warning().to_lowercase().contains("removed"));
        assert!(!topic_nudge().to_lowercase().contains("removed"));
    }

    /// Posting a link to a flagged site is usually innocent, so both notices
    /// must say what to do and by when, without accusing the poster, and
    /// without naming the site, which would advertise it.
    #[test]
    fn flagged_site_notices_are_gentle_actionable_and_distinct() {
        let first = flagged_site_warning(10);
        let last = flagged_site_final_warning(10);
        assert!(
            std::ptr::eq(first, flagged_site_warning(10)),
            "built once per window"
        );
        assert_ne!(first, last, "the final notice must read as distinct");
        assert!(last.to_lowercase().contains("final"));
        assert!(first.to_lowercase().contains("didn't know"));
        for text in [first, last] {
            let lower = text.to_lowercase();
            assert!(lower.contains("delete"), "must say what to do: {text}");
            assert!(
                lower.contains("10 minutes"),
                "must state the deadline: {text}"
            );
            assert!(
                lower.contains("access"),
                "must state the consequence: {text}"
            );
            for accusation in ["spam", "attack", "deliberate", "illegal", "quillboard"] {
                assert!(
                    !lower.contains(accusation),
                    "must not accuse or name the site: {accusation:?} in {text}"
                );
            }
        }
        assert!(flagged_site_warning(15).contains("15 minutes"));
    }
}
