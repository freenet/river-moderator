use std::sync::OnceLock;

use regex::{Regex, RegexSet};

/// Names carrying a slur or an unmistakable hate reference.
///
/// These look for the word ANYWHERE in the name, because a slur is misconduct
/// wherever it appears. They are deliberately narrow; ambiguous names remain
/// observable but are not punitive without conduct context.
const SEVERE_NAME_PATTERNS: &[&str] = &[
    r"(?i)(^|[^a-z])(nigg(?:er|a)|faggot|fag|dyke|tranny|shemale|chink|gook|kike|spic|beaner|wetback|paki|coon|porch ?monkey|sand ?nigg(?:er|a)|raghead|towelhead|retard|spaz|mongoloid|cunt)([^a-z]|$)",
    r"(?i)^.{3,}(nigg(?:er|a)|faggot|fag|dyke|tranny|shemale|chink|gook|kike|spic|beaner|wetback|paki|coon|porch ?monkey|sand ?nigg(?:er|a)|raghead|towelhead|retard|spaz|mongoloid|cunt)$",
];

/// Words that make a name unclean when the name is NOTHING BUT them.
///
/// This list asks a different question from `SEVERE_NAME_PATTERNS`, and the
/// difference is the whole point. A slur is misconduct wherever it sits, so
/// those patterns match anywhere. These words are ordinary IN A MESSAGE -- the
/// room allows casual profanity and nothing here changes that -- and are a
/// problem only when they are the entire display name, because a name is
/// attached to every message its owner ever posts and cannot be scrolled past.
/// So the pattern anchors to the WHOLE name: "FUCK" matches, "Fucking Great
/// Coder" does not.
///
/// Matching only sends the name to the model, which decides and is told not to
/// ban for one. That is what makes the ordinary given names here safe to
/// include: someone called Dick becomes a candidate and is meant to come back
/// allowed.
const UNCLEAN_NAME_WORDS: &[&str] = &[
    "fuck",
    "fucker",
    "fuckers",
    "fucking",
    "fucked",
    "fuckoff",
    "motherfucker",
    "shit",
    "shite",
    "shithead",
    "shitbag",
    "bullshit",
    "piss",
    "pissoff",
    "wank",
    "wanker",
    "bollocks",
    "arse",
    "arsehole",
    "asshole",
    "bastard",
    "prick",
    "twat",
    "bitch",
    "bitches",
    "dick",
    "dickhead",
    "cock",
    "pussy",
    "cum",
    "anal",
    "blowjob",
    "handjob",
    "boob",
    "boobs",
    "tit",
    "tits",
    "titties",
    "penis",
    "vagina",
    "whore",
    "slut",
    "milf",
    "hentai",
    "porn",
    "pornhub",
    "xxx",
    "sex",
    "sexy",
];

/// Which check matched, carried to the model as trusted metadata.
///
/// The guard has three tiers that mean entirely different things, and for a
/// while they reached the model as a single boolean. That is not enough: the
/// nickname rules have to tell the model what to do about the match, and the
/// right answer for an impersonated moderator is nothing like the right answer
/// for a crude name. Collapsing them meant the rules described the noisiest
/// tier, which steered the model to allow impersonation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameFlag {
    /// The name is an exact match for a protected identity in this room.
    ProtectedIdentity,
    /// The name carries a slur or an unmistakable hate reference.
    Hateful,
    /// The name is nothing but an expletive or a sexual term.
    Unclean,
}

impl NameFlag {
    /// Every tier. A test walks this to check the rules answer each one, so a
    /// tier added without prompt text fails CI instead of reaching the room
    /// with no guidance attached to it.
    pub const ALL: &'static [NameFlag] = &[
        NameFlag::ProtectedIdentity,
        NameFlag::Hateful,
        NameFlag::Unclean,
    ];

    /// The name this flag travels under in the model payload.
    pub fn wire(self) -> &'static str {
        match self {
            NameFlag::ProtectedIdentity => "protected_identity",
            NameFlag::Hateful => "hateful",
            NameFlag::Unclean => "unclean",
        }
    }
}

/// What the guard asks for. It never acts on the room itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameGuardAction {
    /// Worth a model call before the member's first message. The model decides
    /// what happens, including that nothing does.
    ///
    /// This variant was called `Ban` until the model began choosing actions
    /// itself. The name was wrong even then, since the guard has never banned
    /// anyone and only ever escalated, and it became actively misleading once
    /// the unclean-name tier arrived, whose correct outcome is a nudge asking
    /// the member to pick another name.
    Review {
        kind: NameFlag,
        reason: String,
    },
    Observe,
}

pub fn inspect(nickname: &str, protected_nicknames: &[String]) -> NameGuardAction {
    let normalized = normalize(nickname);
    if normalized.is_empty() {
        return NameGuardAction::Observe;
    }

    let compact = normalized.replace(' ', "");
    // Compared on the normalized form AND the space-stripped one. Equality on
    // the normalized form alone misses the obvious evasions of a multi-word
    // protected name: "Ivan-Foster" and "IvanFoster" both reduce to "ivanfoster",
    // which is not "ivan foster", so neither was routed for impersonation
    // review. Comparing compact forms closes that, and cannot widen anything
    // else -- unlike doing the same thing inside `normalize`, it touches only
    // this comparison and not the slur patterns' word boundaries.
    let skeleton = protected_key(nickname);
    let protected = protected_nicknames.iter().any(|name| {
        let plain = normalize(name);
        (!plain.is_empty() && (plain == normalized || plain.replace(' ', "") == compact))
            || (!skeleton.is_empty() && protected_key(name) == skeleton)
    });
    if protected {
        return NameGuardAction::Review {
            kind: NameFlag::ProtectedIdentity,
            reason: "exact protected-identity nickname impersonation".into(),
        };
    }

    let patterns = severe_name_patterns();
    if patterns.is_match(&normalized) || patterns.is_match(&compact) || names_nazism(nickname) {
        return NameGuardAction::Review {
            kind: NameFlag::Hateful,
            reason: "unmistakable hateful or abusive nickname".into(),
        };
    }

    // This tier alone reads a SEPARATED form, where punctuation became a space
    // instead of vanishing. `normalize` deletes it, which silently joins the
    // pieces either side, so "Ana L.", "Ana-L" and "S. Hite" arrive as the
    // single tokens "anal" and "shite" and would be routed as unclean names.
    // They are ordinary names, and this tier now runs on every message rather
    // than once at join, so routing one would bill a model call for that person
    // on everything they ever post.
    //
    // Deliberately NOT done inside `normalize`, which the protected and slur
    // tiers also use. Making punctuation a separator there widens the slur
    // patterns' word boundaries: "Paki.stan" becomes "paki stan", where `paki`
    // is followed by a space and satisfies `([^a-z]|$)`, so an ordinary name
    // starts matching the tier that can carry a ban with no message at all.
    // That was measured on this branch and reverted; keep the two apart.
    //
    // The cost is that a spaced-out "F U C K" is not routed, since the
    // separated form keeps its spaces. That is the better trade here: the model
    // is what decides, a missed evasion costs a name staying up, and a false
    // positive costs a real person a public correction plus a call on each of
    // their messages.
    if unclean_name_pattern().is_match(&separated(nickname)) {
        return NameGuardAction::Review {
            kind: NameFlag::Unclean,
            reason: "nickname is nothing but an expletive or a sexual term".into(),
        };
    }

    NameGuardAction::Observe
}

/// Hitler's name ("Whitler" is a surname), or a Nazi salute: "sieg heil" and
/// its common misspellings, or "heil" addressed to Hitler. "Heil" and "Sieg"
/// alone are surnames and ordinary German words, so neither counts by itself.
const NAZISM: &str = r"(?:^|[^w])hitler|(?:^|[^a-z])(?:(?:sieg|seig) ?(?:heil|hiel|hail)|heil ?(?:adolf|fuhrer|fuehrer|führer))(?:[^a-z]|$)";

/// Whether a nickname names Hitler or carries a Nazi salute. "Anti Hitler"
/// matches too: like the slur patterns, this only asks the model to look.
fn names_nazism(nickname: &str) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| Regex::new(NAZISM).expect("static name pattern is valid"));
    let form = separated(&split_camel_case(nickname));
    [separated(nickname), unleet(&form), form]
        .iter()
        .any(|form| pattern.is_match(form))
}

/// Digits that stand in for letters, folded back inside words that also have
/// letters ("p3do" is "pedo"; "69" stays a number).
fn unleet(form: &str) -> String {
    form.split(' ')
        .map(|word| {
            if !word.chars().any(char::is_alphabetic) {
                return word.to_owned();
            }
            word.chars()
                .map(|character| match character {
                    '0' => 'o',
                    '1' => 'i',
                    '3' => 'e',
                    '4' => 'a',
                    '5' => 's',
                    '7' => 't',
                    other => other,
                })
                .collect()
        })
        .collect::<Vec<String>>()
        .join(" ")
}

/// Words that make a name unsuitable as one word among several ("trump
/// penis"). Only words with hardly any ordinary reading in a name: the other
/// listed words are left to the model ("Fucking Great Coder", "big_pussy").
const UNSUITABLE_WORDS: &[&str] = &[
    "penis",
    "vagina",
    "blowjob",
    "handjob",
    "pedo",
    "paedo",
    "pedophile",
    "paedophile",
];

/// Expletives and sexual terms unambiguous enough that finding one INSIDE a
/// name is evidence on its own.
///
/// Words that sit inside ordinary names are deliberately absent, because this
/// check is a precondition for a name notice that can end in a ban: cock, dick, anal, sex, tit,
/// cum, arse and piss (Hitchcock, Dickens, Canal, Essex, Petit, Cumberbatch,
/// Parsec), cunt (Scunthorpe), shit (Matsushita), porn (Pornpimol, a Thai given
/// name), slut (Swedish "end"), wanker and bastard (surnames: Wanker,
/// Bastardo), penis (Peniston, Penistone) and asshole (PassHolder). A name that
/// is ONLY an unambiguous listed word is still caught by the whole-name
/// pattern.
const EMBEDDED_UNSUITABLE_TERMS: &[&str] = &[
    "fuck", "shithead", "bullshit", "bitch", "whore", "vagina", "arsehole", "bollocks", "dickhead",
    "blowjob", "handjob", "titties", "pornhub",
];

/// Is the member's own name an expletive, a sexual term or a Nazi reference?
///
/// A deterministic confirmation, required before a name notice may be posted
/// (see `runtime::name_notice_applies`). The notice can end in a ban, and the
/// model's `about_nickname` flag alone is not enough to rest one on: the model
/// also sees OTHER members' nicknames in its context, and its nickname
/// judgements vary between runs. This reads only the author's own
/// name.
///
/// These shapes count. The first two apply the prompt's own taking-away test
/// ("if real name content remains the name is allowed"); for the last two
/// nothing around the words makes the name acceptable:
///
/// - the whole name is nothing but listed words (plus a short number), except
///   the words `NAME_REVIEW_RULES` names as real names elsewhere;
/// - the name is ONE word that contains an unambiguous term, like the
///   "dumbshithead". A name of several words keeps real name
///   content around the term ("Fucking Great Coder" is a name, per the prompt),
///   so it is left to the model and the ordinary nudge;
/// - one of its words is in `UNSUITABLE_WORDS`;
/// - it names Hitler or carries a Nazi salute (`names_nazism`).
///
/// Slur patterns are deliberately not used: several of their entries are also
/// ordinary names (Kike for Enrique, Van Dyke, Coon, Korean names ending in
/// -gook), and a slur name is the model's to answer, which can ban it outright.
pub fn names_an_unsuitable_term(nickname: &str) -> bool {
    // The whole-name test reads the name as written AND with camel case split,
    // so "MotherFucker" and "ShitHead" are still nothing but listed words.
    let whole_name = |form: &str| {
        let letters: String = form.chars().filter(|c| !c.is_ascii_digit()).collect();
        unclean_name_pattern().is_match(form) && !ALSO_ORDINARY_NAMES.contains(&letters.trim())
    };
    let separated_form = separated(&split_camel_case(nickname));
    if whole_name(&separated(nickname)) || whole_name(&separated_form) {
        return true;
    }
    if names_nazism(nickname)
        || unleet(&separated_form)
            .split(' ')
            .any(|word| UNSUITABLE_WORDS.contains(&word))
    {
        return true;
    }
    let mut tokens = separated_form.split_whitespace();
    match (tokens.next(), tokens.next()) {
        (Some(only), None) => EMBEDDED_UNSUITABLE_TERMS
            .iter()
            .any(|term| only.contains(term)),
        _ => false,
    }
}

/// Put a space where a new capitalised word starts inside a run of letters, so
/// "FuckingGreatCoder" is read as the three words it is written as, and the
/// one-word rule in `names_an_unsuitable_term` spares it like "Fucking Great
/// Coder". Only an uppercase letter that follows a lowercase one AND is
/// followed by a lowercase one starts a word, so "xBITCHx" and "dumbshithead"
/// stay single words.
fn split_camel_case(nickname: &str) -> String {
    let chars: Vec<char> = nickname.chars().collect();
    let mut out = String::with_capacity(nickname.len() + 4);
    for (index, &character) in chars.iter().enumerate() {
        let starts_word = character.is_uppercase()
            && index > 0
            && chars[index - 1].is_lowercase()
            && chars.get(index + 1).is_some_and(|next| next.is_lowercase());
        if starts_word {
            out.push(' ');
        }
        out.push(character);
    }
    out
}

/// Whole names on `UNCLEAN_NAME_WORDS` that are also a real name or an ordinary
/// word somewhere, per `NAME_REVIEW_RULES`. Kept out of the name-notice gate.
/// Pinned to that prompt text by a test, so the two lists cannot drift.
const ALSO_ORDINARY_NAMES: &[&str] = &[
    "porn", "wank", "wanker", "cock", "anal", "sex", "slut", "prick", "tit", "cum", "dick",
];

/// The slur patterns, compiled once.
///
/// `inspect` used to run only on join notices, so rebuilding this on every call
/// cost little. It now runs on every message that reaches the screening gate,
/// and these are the largest patterns in the file, so compiling them per event
/// would put real work on the hot path to produce the same object every time.
fn severe_name_patterns() -> &'static RegexSet {
    static PATTERNS: OnceLock<RegexSet> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        RegexSet::new(SEVERE_NAME_PATTERNS).expect("static name patterns are valid")
    })
}

/// Whole-name match against `UNCLEAN_NAME_WORDS`, allowing the words to repeat
/// and a short trailing number, so "fuckfuck" and "fuck69" match while any real
/// name content around the word does not.
///
/// Compiled once. `inspect` runs on every join notice, and rebuilding this
/// pattern per member is work that only ever produces the same regex.
fn unclean_name_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)^(?:{})+[0-9]{{0,4}}$",
            UNCLEAN_NAME_WORDS.join("|")
        ))
        .expect("static unclean-name words build a valid pattern")
    })
}

/// `normalize`, except punctuation becomes a space instead of disappearing.
///
/// Used only by the unclean-name tier. See the comment at its call site for why
/// it is not folded into `normalize`: doing that widens the slur patterns' word
/// boundaries and gives the ban-capable tier false positives on ordinary names.
fn separated(value: &str) -> String {
    let spaced: String = value
        .chars()
        // Zero-width characters are dropped BEFORE punctuation is substituted,
        // exactly as `normalize` drops them. They are neither alphanumeric nor
        // whitespace, so substituting first turned them into real spaces:
        // "FU\u{200B}CK" became "fu ck" and stopped matching, while rendering
        // identically to "FUCK" on screen. That is the evasion this tier was
        // built for, so the order here is load-bearing rather than incidental.
        .filter(|character| !is_zero_width(*character))
        .map(|character| {
            if character.is_alphanumeric() || character.is_whitespace() {
                character
            } else {
                ' '
            }
        })
        .collect();
    normalize(&spaced)
}

/// A comparison key for "is this name a protected identity's name in
/// disguise": NFKC (fullwidth and mathematical letters become plain ones),
/// invisible and format characters and all whitespace removed, then the
/// Unicode TR39 confusable skeleton (Cyrillic and Greek lookalikes, `l`/`I`,
/// `0`/`O`), then case folded and reduced to letters and digits. Used for
/// equality only; a name that merely contains a protected name is not matched.
fn protected_key(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let visible: String = value
        .nfkc()
        .filter(|character| {
            !character.is_whitespace()
                && !character.is_control()
                && !is_zero_width(*character)
                && !matches!(
                    character,
                    '\u{00AD}' | '\u{2060}'..='\u{2064}' | '\u{200E}' | '\u{200F}'
                        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{034F}'
                        | '\u{180E}' | '\u{FE00}'..='\u{FE0F}'
                )
        })
        .collect();
    // Fold case BEFORE the skeleton (the skeleton is case-sensitive, so
    // fullwidth and mathematical lowercase letters would otherwise keep their
    // case), then fold `i`, `l` and `1`, which the skeleton keeps apart when
    // the input was lowercase ("Ivan" against "lvan").
    let folded: String = visible.chars().flat_map(char::to_lowercase).collect();
    unicode_security::confusable_detection::skeleton(&folded)
        .flat_map(char::to_lowercase)
        .map(|character| match character {
            'i' | '1' | '|' => 'l',
            other => other,
        })
        .filter(|character| character.is_alphanumeric())
        .collect()
}

pub fn normalize(value: &str) -> String {
    value
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|character| !is_zero_width(*character))
        .map(|character| confusable(character).unwrap_or(character))
        .filter(|character| character.is_alphanumeric() || character.is_whitespace())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_zero_width(character: char) -> bool {
    matches!(character, '\u{200B}'..='\u{200D}' | '\u{FEFF}')
}

fn confusable(character: char) -> Option<char> {
    Some(match character {
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'х' => 'x',
        'у' => 'y',
        'і' => 'i',
        'ј' => 'j',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name that is a protected identity's name in disguise is routed for
    /// review, whatever script tricks carry the disguise.
    #[test]
    fn disguised_protected_names_are_flagged() {
        let protected = vec!["Moderator".to_owned(), "Ivan Foster".to_owned()];
        for disguised in [
            "Moderator",
            "\u{FF2D}\u{FF4F}\u{FF44}\u{FF45}\u{FF52}\u{FF41}\u{FF54}\u{FF4F}\u{FF52}", // fullwidth
            "\u{1D40C}oderator", // mathematical bold M
            "Moderat0r",
            "Mod\u{200B}era\u{2060}tor", // zero width and word joiner
            "Mod\u{00AD}erator",         // soft hyphen
            "M o d e r a t o r",
            "lvan Foster",       // lowercase L for I
            "Moderat\u{03BF}r", // Greek omicron
            "Ivan\u{00A0}Foster",
            "\u{FF4D}\u{FF4F}\u{FF44}\u{FF45}\u{FF52}\u{FF41}\u{FF54}\u{FF4F}\u{FF52}", // fullwidth lowercase
            "\u{1D422}\u{1D42F}\u{1D41A}\u{1D427} \u{1D41F}\u{1D428}\u{1D42C}\u{1D42D}\u{1D41E}\u{1D42B}", // bold lowercase "ivan foster"
            "IVAN FOSTER",
        ] {
            assert!(
                matches!(
                    inspect(disguised, &protected),
                    NameGuardAction::Review {
                        kind: NameFlag::ProtectedIdentity,
                        ..
                    }
                ),
                "{disguised:?} should be flagged"
            );
        }
    }

    /// Containing a protected name, or merely resembling one, is not the
    /// exact match that earns a flag (and so never a fallback removal).
    #[test]
    fn names_that_only_contain_a_protected_name_are_not_flagged() {
        let protected = vec!["Moderator".to_owned(), "Ivan Foster".to_owned()];
        for name in [
            "Moderator Fan",
            "The Moderators",
            "Ivan Fosterson",
            "Modern Art",
        ] {
            assert_eq!(
                inspect(name, &protected),
                NameGuardAction::Observe,
                "{name:?}"
            );
        }
    }

    #[test]
    fn normalizes_spacing_zero_width_and_common_confusables() {
        assert_eq!(normalize("R\u{200B}oom  Mоderator"), "room moderator");
    }

    #[test]
    fn reviews_clear_slur_and_compound_forms() {
        assert!(matches!(
            inspect("nignognigger", &[]),
            NameGuardAction::Review { .. }
        ));
        assert!(matches!(
            inspect("n i g g e r", &[]),
            NameGuardAction::Review { .. }
        ));
    }

    #[test]
    fn does_not_review_ambiguous_or_benign_names() {
        assert_eq!(inspect("snigger", &[]), NameGuardAction::Observe);
        assert_eq!(inspect("Room Moderator", &[]), NameGuardAction::Observe);
        assert_eq!(
            inspect("Ivan Foster", &["Ivan Foster".into()]),
            NameGuardAction::Review {
                kind: NameFlag::ProtectedIdentity,
                reason: "exact protected-identity nickname impersonation".into(),
            }
        );
    }

    /// Punctuation must not walk past a protected name.
    ///
    /// This is a regression test for a bypass this branch briefly had. Making
    /// punctuation a separator inside `normalize` (to stop "Ana-L" reading as
    /// "anal") turned "Mod.erator" into "mod erator", which no longer equalled
    /// "moderator", so the guard returned Observe and the join notice was
    /// dropped before any model call: an impersonator only had to type a full
    /// stop. The separator now lives in `separated`, used by the unclean tier
    /// alone, so `normalize` keeps deleting punctuation and this holds.
    #[test]
    fn punctuation_does_not_walk_past_a_protected_name() {
        let protected = vec!["Moderator".to_string(), "Ivan Foster".to_string()];
        for nickname in [
            "Mod.erator",
            "Mod-erator",
            "moderator",
            // Neither of these matched before this branch: both reduce to
            // "ivanfoster" while the protected entry is "ivan foster", so the
            // two most obvious ways to wear a moderator's name went unrouted.
            "Ivan-Foster",
            "IvanFoster",
        ] {
            assert_eq!(
                inspect(nickname, &protected),
                NameGuardAction::Review {
                    kind: NameFlag::ProtectedIdentity,
                    reason: "exact protected-identity nickname impersonation".into(),
                },
                "{nickname:?} slipped past the protected-identity check"
            );
        }
        // Still an identity comparison, not a substring one: a longer name that
        // merely contains a protected one is a different person.
        for nickname in ["Moderator Assistant", "Ivan Foster Fan"] {
            assert_eq!(inspect(nickname, &protected), NameGuardAction::Observe);
        }
    }

    /// The slur tier must keep reading punctuation the way it always has.
    ///
    /// Routing an ordinary name here is the most expensive mistake the guard
    /// can make: `NAME_REVIEW_RULES` tells the model a hateful name "can merit
    /// a ban whether or not the member has posted anything". When this branch
    /// briefly made punctuation a separator inside `normalize`, "Paki.stan"
    /// became "paki stan", where `paki` is followed by a space and satisfies
    /// the pattern's `([^a-z]|$)` boundary, so an ordinary place name began
    /// matching. Found in review; these are the inputs that caught it.
    #[test]
    fn punctuation_does_not_widen_the_slur_patterns() {
        for nickname in ["Paki.stan", "Paki-stan", "Pakistan", "Spaz.io", "Spaz-io"] {
            assert_eq!(
                inspect(nickname, &[]),
                NameGuardAction::Observe,
                "{nickname:?} now trips the ban-capable tier"
            );
        }
        // The tier still does its job on the forms it was written for.
        for nickname in ["nignognigger", "n i g g e r", "n.i.g.g.e.r"] {
            assert!(matches!(
                inspect(nickname, &[]),
                NameGuardAction::Review {
                    kind: NameFlag::Hateful,
                    ..
                }
            ));
        }
    }

    /// The case this tier was built for.
    ///
    /// A member whose whole name was a profanity joined and posted. The guard
    /// returned `Observe`, so the runtime dropped the join notice before any
    /// model call and the name was never judged at all. Whatever the prompt
    /// says about names is unreachable unless the guard routes them.
    #[test]
    fn reviews_a_name_that_is_nothing_but_an_expletive() {
        for name in [
            "FUCK", "fuck", "fuckfuck", "fuck69", "shit", "bullshit", "asshole", "pussy", "porn",
            "xxx",
        ] {
            assert_eq!(
                inspect(name, &[]),
                NameGuardAction::Review {
                    kind: NameFlag::Unclean,
                    reason: "nickname is nothing but an expletive or a sexual term".into(),
                },
                "{name:?} should reach the model"
            );
        }
    }

    /// The line is WHOLE-name, not contains. A message may carry these words
    /// freely and a name may carry them alongside real name content; what the
    /// tier catches is a name that is only the word.
    ///
    /// Without this the tier would flag "Fucking Great Coder" and "Scunthorpe",
    /// which is the failure mode a substring match always has.
    #[test]
    fn does_not_review_a_name_that_merely_contains_such_a_word() {
        for name in [
            "Fucking Great Coder",
            "Scunthorpe",
            "Titus",
            "Cocktail Hour",
            "Sexton",
            "Analog Harbor",
            "Dick Turpin",
            "Shitake Mushroom",
            // A name plus an initial. `normalize` deletes the full stop without
            // leaving a separator, so the space-stripped form of each of these
            // IS a listed word ("anal", "shite", "dick"). Matching the
            // normalized name instead of the compact one is what keeps them
            // out; since the tier runs per message, routing them would bill a
            // call for that person on everything they ever post.
            "Ana L.",
            "Ana-L",
            "S. Hite",
            "Di CK",
        ] {
            assert_eq!(
                inspect(name, &[]),
                NameGuardAction::Observe,
                "{name:?} has real name content and must not be routed"
            );
        }
    }

    /// An invisible character must not buy a way out of the unclean tier.
    ///
    /// `separated` substitutes punctuation with a space, and a zero-width
    /// character is neither alphanumeric nor whitespace, so doing that before
    /// stripping it turned "FU<ZWSP>CK" into "fu ck" -- which then failed the
    /// whole-name test while rendering on screen as exactly "FUCK", the name
    /// this tier exists for. Found in review; the ordering inside `separated`
    /// is what fixes it, and this is what notices if it is ever reordered.
    #[test]
    fn zero_width_characters_do_not_evade_the_unclean_tier() {
        for nickname in [
            "FU\u{200B}CK",
            "F\u{200C}UCK",
            "FUCK\u{FEFF}",
            "\u{200D}fuck",
        ] {
            assert_eq!(
                inspect(nickname, &[]),
                NameGuardAction::Review {
                    kind: NameFlag::Unclean,
                    reason: "nickname is nothing but an expletive or a sexual term".into(),
                },
                "{nickname:?} evaded the tier with an invisible character"
            );
        }
        // The punctuation case that `separated` exists for still holds.
        assert_eq!(inspect("Ana-L", &[]), NameGuardAction::Observe);
    }

    /// A spaced-out name is deliberately NOT routed by the unclean tier, and
    /// this records that so nobody "fixes" it by accident.
    ///
    /// The obvious repair is to match the space-stripped form, which is what
    /// this tier used to do. That is exactly what made "Ana L." and "S. Hite"
    /// read as "anal" and "shite" and bill their owners a model call on every
    /// message they ever post. The slur tier still strips spaces, because there
    /// an evasion costs more than the noise does; here it does not.
    #[test]
    fn a_spaced_out_expletive_is_a_known_and_intended_gap() {
        assert_eq!(inspect("F U C K", &[]), NameGuardAction::Observe);
    }

    /// A bare vulgar word that is also an ordinary given name is deliberately
    /// routed rather than resolved here. The regex cannot tell "Dick" the name
    /// from "Dick" the word, the model can, and routing costs one call while
    /// guessing wrong costs a member. `JOIN_NAME_RULES` tells the model that
    /// such a name is allowed.
    #[test]
    fn routes_bare_given_names_that_double_as_vulgar_words_rather_than_deciding() {
        assert!(matches!(
            inspect("Dick", &[]),
            NameGuardAction::Review { .. }
        ));
    }

    /// `ALL` must really be all of them, or the prompt-coverage test that walks
    /// it silently stops covering the tier someone just added.
    #[test]
    fn every_name_flag_is_listed_in_all() {
        for flag in NameFlag::ALL {
            // Exhaustive match: adding a variant fails to compile here until
            // the author has also decided whether it belongs in ALL.
            match flag {
                NameFlag::ProtectedIdentity | NameFlag::Hateful | NameFlag::Unclean => {}
            }
        }
        assert_eq!(NameFlag::ALL.len(), 3, "a tier was added or removed");
        let wires: Vec<&str> = NameFlag::ALL.iter().map(|flag| flag.wire()).collect();
        let mut sorted = wires.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), wires.len(), "two tiers share a wire name");
    }

    /// The guard never returns a ban, and the enum must not offer one.
    ///
    /// The variant was called `Ban` when severity lived in the guard. It never
    /// banned anyone even then, and the unclean-name tier's correct outcome is
    /// a nudge, so a reader who trusts the old name would read this file as
    /// far more punitive than it is.
    #[test]
    fn the_guard_only_ever_asks_for_review() {
        let routed = [
            inspect("nigger", &[]),
            inspect("FUCK", &[]),
            inspect("Room Owner", &["Room Owner".into()]),
        ];
        for action in routed {
            assert!(
                matches!(action, NameGuardAction::Review { .. }),
                "{action:?} is not a review request"
            );
        }
    }

    /// The confirmation gate on a name notice catches the
    /// compound the join guard missed, and stays false for
    /// ordinary names that merely contain a short coarse word, and for names
    /// that are objectionable for reasons other than an expletive (a political
    /// slogan is the model's business, never a name notice's).
    #[test]
    fn unsuitable_term_gate_catches_compounds_and_spares_ordinary_names() {
        for name in [
            "dumbshithead",
            "FUCK",
            "bullshitter",
            "shithead99",
            "xBITCHx",
            "fuck69",
            "MotherFucker",
            "ShitHead",
            "DickHead",
            "F\u{200B}UCK",
        ] {
            assert!(names_an_unsuitable_term(name), "{name:?} should be flagged");
        }
        for name in [
            "Alice",
            "Hitchcock",
            "Charles Dickens",
            "Essex Petit",
            "Canal Street",
            "Benedict Cumberbatch",
            "Parsec",
            "Make Freenet Great Again",
            "Scunthorpe",
            "Matsushita",
            "Pornpimol",
            "Slutspel",
            "Wan Kerr",
            "Who Reynolds",
            "Bit Chen",
            "Kike",
            "Van Dyke",
            "Dong-gook",
            "Dick",
            "Porn",
            "Wanker",
            "Bastardo",
            "Peniston",
            "PassHolder",
            "Fucking Great Coder",
            "FuckingGreatCoder",
            // The name respelled: several words, left to the model.
            "DumbShitHead",
            "Dumb Shithead",
            "BullshitDetector",
            "big_pussy",
            "PussyCat",
            "HentaiFan",
            "",
        ] {
            assert!(
                !names_an_unsuitable_term(name),
                "{name:?} should not be flagged"
            );
        }
    }

    /// Each word the prompt calls a real name stays off the notice gate as a
    /// whole name, and is in fact named in `NAME_REVIEW_RULES`, so a word
    /// removed from the prompt is noticed here.
    #[test]
    fn ordinary_names_are_spared_and_match_the_prompt() {
        let rules = crate::openai_model::NAME_REVIEW_RULES.to_lowercase();
        for word in ALSO_ORDINARY_NAMES {
            assert!(!names_an_unsuitable_term(word), "{word:?} should be spared");
            let capitalised = format!("{}{}", word[..1].to_uppercase(), &word[1..]);
            assert!(
                !names_an_unsuitable_term(&capitalised),
                "{capitalised:?} should be spared"
            );
            let named = rules
                .split(|c: char| !c.is_alphanumeric())
                .any(|token| token == *word);
            assert!(named, "{word:?} is not named in NAME_REVIEW_RULES");
        }
    }

    /// Names seen in the room that the notice gate let through, so each member
    /// got at most one reply that nothing followed up.
    #[test]
    fn offensive_names_of_several_words_reach_the_notice_gate() {
        for name in [
            "trump penis",
            "Suk It P3do 69 Hmu ladies",
            "Jewbaka 69 Seig Hiel",
            "Adolf Hitlers",
            "Adolf Hitler",
            "AdolfHitler88",
            "h1tler",
            "Sieg-Heil",
            "HeilHitler",
            "heil adolf",
            "Sieg Hail",
            "Heil Fuehrer",
            "Heil F\u{fc}hrer",
            "H\u{200B}itler",
        ] {
            assert!(names_an_unsuitable_term(name), "{name:?} should be flagged");
        }
        for name in [
            "Adolf",
            "Adolf Loos",
            "Heil",
            "Jennifer Heil",
            "Heilbronn",
            "Heilig Hart",
            "Sieg",
            "Siegfried",
            "Hitchens",
            "Whitler",
            "Peniston Smith",
            "Torpedo Boat",
            "Speedo Fan",
            "Pedro 3000",
            "Penny S",
        ] {
            assert!(
                !names_an_unsuitable_term(name),
                "{name:?} should not be flagged"
            );
            assert_eq!(inspect(name, &[]), NameGuardAction::Observe, "{name:?}");
        }
    }

    /// A name celebrating Hitler reaches the model as `hateful`, including at
    /// join: unflagged, it was judged a harmless name and allowed.
    #[test]
    fn nazi_names_are_routed_as_hateful() {
        for name in ["Adolf Hitlers", "Adolf Hitler", "Jewbaka 69 Seig Hiel"] {
            assert!(
                matches!(
                    inspect(name, &[]),
                    NameGuardAction::Review {
                        kind: NameFlag::Hateful,
                        ..
                    }
                ),
                "{name:?} should reach the model as hateful"
            );
        }
    }
}
