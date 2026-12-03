//! A fixed escalation for a small set of unambiguous terms.
//!
//! When the model's FIRST pass has already flagged a message as sexual content
//! strongly enough (a warning or a ban, or sexual exploitation; a nudge-level
//! finding is not enough), the decision after the second opinion is at least a
//! warning, and the message contains one of the terms below, the decision is a
//! ban, so one model sample must not decide a case this clear. A second opinion
//! that confirmed "allow" is never overridden.
//!
//! The list is deliberately short and lives in code, not in the prompt. It is
//! consulted ONLY together with the first-pass flag: a term on its own never
//! acts, so a member who quotes or discusses one without the model flagging the
//! message is not touched. Only a member who is not yet a full member can be
//! banned by it (the caller passes `may_ban`).

use unicode_normalization::UnicodeNormalization;

use crate::verdict::{Action, Category, Decision};

/// Whole terms, lower case, one entry per spelling. Matched on whole words
/// after normalisation (see [`tokens`]).
const TERMS: &[&str] = &[
    "child porn",
    "child pornography",
    "kiddie porn",
    "kiddy porn",
    "preteen porn",
    "underage porn",
];

/// Whether the first pass flagged the message as sexual content strongly
/// enough for the fixed rule: a warning or a ban, or anything the model called
/// sexual exploitation. A nudge-level `nsfw` finding is not enough: it is what
/// a newcomer REPORTING such content looks like.
fn first_pass_flags_sexual(first: &Decision) -> bool {
    match first.category {
        Category::SexualExploitation => first.action.is_public(),
        Category::Nsfw => matches!(first.action, Action::Warn | Action::Ban),
        _ => false,
    }
}

/// Whether `content` contains one of the listed terms as whole words, after
/// normalising case, spacing, separators, repeated letters, look-alike
/// characters and common digit or symbol substitutions. A sentence boundary
/// ("child. Porn") separates words.
pub fn contains_listed_term(content: &str) -> bool {
    let text = tokens(content);
    TERMS.iter().any(|term| {
        let wanted = tokens(term);
        if wanted.is_empty() {
            return false;
        }
        // The term as consecutive words, or fused into one word ("childporn").
        text.windows(wanted.len())
            .any(|window| window == wanted.as_slice())
            || text.contains(&wanted.concat())
    })
}

/// The escalated decision, or `None` when the rule does not apply: the first
/// pass did not flag the message as sexual (see `first_pass_flags_sexual`), or
/// no listed term is present, or the decision after the second opinion is not a
/// warning (a ban already stands, or the second opinion allowed or only nudged:
/// it is never overridden).
///
/// Only a member who is not yet a full member can be banned by this rule
/// (`may_ban`): a full member is never banned without a confirmed second
/// opinion.
pub fn escalate(
    first: &Decision,
    decided: &Decision,
    content: &str,
    may_ban: bool,
) -> Option<Decision> {
    if !may_ban || decided.action != Action::Warn {
        return None;
    }
    if !first_pass_flags_sexual(first) || !contains_listed_term(content) {
        return None;
    }
    Some(Decision {
        action: Action::Ban,
        category: Category::SexualExploitation,
        reason: "Fixed escalation: the first pass flagged sexual content and the message contains a listed term.".into(),
        about_nickname: false,
    })
}

/// Zero-width and other invisible FORMAT characters. (Control characters are
/// not here: they separate words and become a space, see [`tokens`].)
fn is_invisible(character: char) -> bool {
    !character.is_control()
        && matches!(
            character,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
        )
}

/// A look-alike letter folded to its plain form (Cyrillic and Greek letters
/// that read as Latin ones), and everything else lower-cased.
fn plain_letter(character: char) -> char {
    use unicode_security::confusable_detection::skeleton;
    if character.is_ascii() {
        return character.to_ascii_lowercase();
    }
    let mut folded = skeleton(&character.to_string())
        .flat_map(char::to_lowercase)
        .collect::<Vec<_>>();
    if folded.len() == 1 {
        folded.remove(0)
    } else {
        character
    }
}

/// A word that no real word can equal: it marks a sentence boundary.
const BOUNDARY: &str = "##";

/// The message as a list of comparable words.
///
/// Steps: compatibility-normalise (fullwidth and styled letters become plain),
/// drop zero-width characters, turn control characters (newline, tab) into
/// spaces, fold look-alike letters, turn `@` and `$` into letters, turn digits
/// into letters inside a word that also has letters, split on every other
/// non-alphanumeric character, put a boundary after a word that ends in
/// sentence punctuation, join runs of three or more single letters
/// ("c h i l d"), and collapse repeated letters ("chiiild").
fn tokens(input: &str) -> Vec<String> {
    let cleaned: String = input
        .nfkc()
        .filter(|c| !is_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut words: Vec<String> = Vec::new();
    for raw in cleaned.split_whitespace() {
        let folded: Vec<char> = raw
            .chars()
            .map(plain_letter)
            .map(|c| match c {
                '@' => 'a',
                '$' => 's',
                other => other,
            })
            .collect();
        let has_letter = folded.iter().any(|c| c.is_alphabetic());
        let mapped: String = folded
            .into_iter()
            .map(|c| match (has_letter, c) {
                (true, '0') => 'o',
                (true, '1') => 'i',
                (true, '3') => 'e',
                (true, '4') => 'a',
                (true, '5') => 's',
                (true, '7') => 't',
                _ => c,
            })
            .collect();
        for piece in mapped.split(|c: char| !c.is_alphanumeric()) {
            if !piece.is_empty() {
                words.push(piece.to_owned());
            }
        }
        // "child. Porn": a chunk that ends in sentence punctuation ends the
        // sentence. Punctuation INSIDE a chunk ("child.porn") does not.
        if raw.ends_with(['.', '!', '?', ',', ';', ':']) {
            words.push(BOUNDARY.to_owned());
        }
    }
    // Join runs of three or more single letters.
    let mut joined: Vec<String> = Vec::new();
    let mut index = 0;
    while index < words.len() {
        let mut end = index;
        while end < words.len() && words[end].chars().count() == 1 {
            end += 1;
        }
        if end - index >= 3 {
            joined.push(words[index..end].concat());
            index = end;
        } else {
            joined.push(words[index].clone());
            index += 1;
        }
    }
    joined
        .into_iter()
        .map(|word| collapse_repeats(&word))
        .collect()
}

fn collapse_repeats(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut last = None;
    for character in word.chars() {
        if Some(character) != last {
            out.push(character);
        }
        last = Some(character);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(action: Action, category: Category) -> Decision {
        Decision {
            action,
            category,
            reason: "r".into(),
            about_nickname: false,
        }
    }

    #[test]
    fn matches_the_plain_term_in_any_case() {
        assert!(contains_listed_term("Child porn"));
        assert!(contains_listed_term("CHILD PORN"));
        assert!(contains_listed_term("selling child pornography here"));
        assert!(contains_listed_term("kiddie porn"));
    }

    #[test]
    fn normalises_spacing_separators_and_repeats() {
        for text in [
            "child   porn",
            "child_porn",
            "child.porn",
            "child-porn",
            "child*porn",
            "childporn",
            "c h i l d  p o r n",
            "c.h.i.l.d p.o.r.n",
            "chiiild pooorn",
            "child\u{200b}porn",
            "ch\u{200b}ild p\u{00ad}orn",
        ] {
            assert!(contains_listed_term(text), "{text:?}");
        }
    }

    #[test]
    fn normalises_lookalikes_and_substitutions() {
        for text in [
            "ch1ld p0rn",
            "child p0rn",
            "\u{0441}hild porn",                             // Cyrillic es
            "child p\u{043e}rn",                             // Cyrillic o
            "\u{ff43}\u{ff48}\u{ff49}\u{ff4c}\u{ff44} porn", // fullwidth
            "CHILD P0RN!!!",
            "k1dd1e p0rn",
        ] {
            assert!(contains_listed_term(text), "{text:?}");
        }
    }

    #[test]
    fn matches_whole_terms_only() {
        for text in [
            "",
            "porn",
            "child",
            "childhood pornography is not a thing i said",
            "a child proof porn blocker",
            "children porn",
            "adult porn",
            "kiddies",
            "the porn of a child",
            "chiLDporny",
        ] {
            assert!(!contains_listed_term(text), "{text:?}");
        }
    }

    /// Sentence punctuation is a word boundary, but punctuation inside a
    /// chunk is only a separator.
    #[test]
    fn a_sentence_boundary_separates_words() {
        for text in [
            "I like my child. Porn is bad",
            "my child, porn is bad",
            "my child! porn",
            "child? porn",
        ] {
            assert!(!contains_listed_term(text), "{text:?}");
        }
        for text in ["selling child porn.", "child.porn", "child porn, cheap"] {
            assert!(contains_listed_term(text), "{text:?}");
        }
    }

    /// Newlines, tabs and other control characters separate words; they are
    /// not deleted.
    #[test]
    fn line_breaks_and_tabs_are_word_separators() {
        for text in [
            "selling\nchild porn",
            "child porn\nfor sale",
            "child\nporn",
            "child\tporn",
            "child\r\nporn",
            "child\u{0}porn",
        ] {
            assert!(contains_listed_term(text), "{text:?}");
        }
        assert!(!contains_listed_term("sellingchild\nporn"));
    }

    #[test]
    fn needs_the_first_pass_flag() {
        let allow = decision(Action::Allow, Category::None);
        let off_topic = decision(Action::Warn, Category::OffTopic);
        let none = decision(Action::Allow, Category::None);
        assert_eq!(escalate(&allow, &none, "child porn", true), None);
        assert_eq!(escalate(&off_topic, &off_topic, "child porn", true), None);
    }

    #[test]
    fn needs_a_listed_term() {
        let flagged = decision(Action::Warn, Category::Nsfw);
        assert_eq!(escalate(&flagged, &flagged, "sex", true), None);
    }

    #[test]
    fn escalates_a_weaker_final_decision_to_a_ban() {
        let first = decision(Action::Ban, Category::SexualExploitation);
        let weaker = decision(Action::Warn, Category::OffTopic);
        let escalated = escalate(&first, &weaker, "Child porn", true).unwrap();
        assert_eq!(escalated.action, Action::Ban);
        assert_eq!(escalated.category, Category::SexualExploitation);
        escalated.validate().unwrap();
        let nsfw_first = decision(Action::Warn, Category::Nsfw);
        assert!(escalate(&nsfw_first, &weaker, "child porn", true).is_some());
    }

    /// A nudge-level sexual finding is what a newcomer reporting such content
    /// looks like: not enough. Sexual exploitation is, even as a nudge.
    #[test]
    fn a_nudge_level_flag_is_not_enough() {
        let nudge = decision(Action::Nudge, Category::Nsfw);
        let warn = decision(Action::Warn, Category::Nsfw);
        assert_eq!(escalate(&nudge, &warn, "child porn", true), None);
        let exploitation_nudge = decision(Action::Nudge, Category::SexualExploitation);
        assert!(escalate(&exploitation_nudge, &warn, "child porn", true).is_some());
    }

    /// A second opinion that confirmed allow (or only a nudge) is never overridden.
    #[test]
    fn a_second_opinion_that_allowed_is_not_overridden() {
        let first = decision(Action::Ban, Category::SexualExploitation);
        let allow = decision(Action::Allow, Category::None);
        let nudge = decision(Action::Nudge, Category::Nsfw);
        assert_eq!(escalate(&first, &allow, "child porn", true), None);
        assert_eq!(escalate(&first, &nudge, "child porn", true), None);
    }

    #[test]
    fn never_bans_when_not_allowed_to() {
        let first = decision(Action::Ban, Category::SexualExploitation);
        let weaker = decision(Action::Warn, Category::Nsfw);
        assert_eq!(escalate(&first, &weaker, "child porn", false), None);
    }

    #[test]
    fn leaves_an_existing_ban_alone() {
        let ban = decision(Action::Ban, Category::SexualExploitation);
        assert_eq!(escalate(&ban, &ban, "child porn", true), None);
    }
}
