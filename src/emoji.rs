//! Deterministic validation of reaction payloads.
//!
//! River stores a reaction as `ReactionPayload { emoji: String }` with no
//! validation anywhere on the apply path, and no cap on reaction count or size.
//! The UI's picker was the only thing making arbitrary payloads "impossible",
//! and `riverctl message react` accepts any string, so a reaction is in practice
//! an unbounded free-text field that replicates to every peer.
//!
//! This module answers one question: does a reaction payload look like a single
//! emoji? It is pure string inspection with no model call.

use unicode_segmentation::UnicodeSegmentation;

/// Generous upper bound on a legitimate emoji cluster.
///
/// The longest emoji in common use is a four-person family with skin tones,
/// around 35 bytes. 64 leaves room without allowing an unbounded ZWJ chain,
/// which would otherwise be a single grapheme cluster of arbitrary length and
/// so would slip past the cluster check.
const MAX_REACTION_BYTES: usize = 64;

/// Codepoints that may appear in an emoji cluster but are not emoji by
/// themselves: zero-width joiner, variation selectors, and skin-tone modifiers.
/// Keycap and tag characters are not here: they are legitimate only in the exact
/// sequences `is_keycap` and `is_subdivision_flag` check.
fn is_emoji_component(c: char) -> bool {
    matches!(
        c,
        '\u{200D}'                      // ZWJ
        | '\u{FE0F}' | '\u{FE0E}'       // variation selectors
        | '\u{1F3FB}'..='\u{1F3FF}' // skin tone modifiers
    )
}

/// Codepoints that are emoji in their own right.
///
/// Deliberately range-based rather than a full Unicode property table: the goal
/// is to admit the standard emoji set and reject text, not to adjudicate every
/// edge of the emoji spec. Letters, CJK, and general punctuation fall outside
/// every range here, which is what actually matters.
fn is_emoji_base(c: char) -> bool {
    matches!(c,
        '\u{1F300}'..='\u{1FAFF}'       // pictographs, supplemental, extended-A
        // Covers mahjong/domino/cards, enclosed alphanumerics, AND the
        // regional indicators U+1F1E6-1F1FF that make up flags.
        | '\u{1F000}'..='\u{1F2FF}'
        | '\u{2600}'..='\u{27BF}'       // misc symbols + dingbats
        | '\u{2B00}'..='\u{2BFF}'       // misc symbols and arrows
        | '\u{2190}'..='\u{21FF}'       // arrows
        | '\u{2300}'..='\u{23FF}'       // technical (watch, hourglass, ...)
        | '\u{25A0}'..='\u{25FF}'       // geometric shapes
        | '\u{2900}'..='\u{297F}'       // supplemental arrows
        | '\u{00A9}' | '\u{00AE}'       // (c) (r)
        | '\u{2122}' | '\u{2139}'       // TM, information
        | '\u{24C2}'                    // circled M
        | '\u{203C}' | '\u{2049}'       // !! !?
        | '\u{3030}' | '\u{303D}'
        | '\u{3297}' | '\u{3299}'
    )
}

/// Whether `payload` is exactly a keycap: a base (`0-9`, `#`, `*`), an optional
/// variation selector 16, and the combining enclosing keycap.
fn is_keycap(payload: &str) -> bool {
    let Some(rest) = payload.strip_suffix('\u{20E3}') else {
        return false;
    };
    let base = rest.strip_suffix('\u{FE0F}').unwrap_or(rest);
    matches!(base.as_bytes(), [b'0'..=b'9' | b'#' | b'*'])
}

/// Regions whose flags are spelled in tag characters: England, Scotland and Wales,
/// the only ones Unicode recommends, and Texas, which some clients also offer.
const SUBDIVISION_FLAGS: [&str; 4] = ["gbeng", "gbsct", "gbwls", "ustx"];

/// Whether `payload` is exactly one of `SUBDIVISION_FLAGS`: a black flag, the
/// region in tag characters, and the cancel tag.
///
/// Tag characters are invisible, and an unknown region shows as a plain black
/// flag, so accepting them anywhere else, or any region of the right shape, would
/// let a reaction carry hidden text.
fn is_subdivision_flag(payload: &str) -> bool {
    let Some(tags) = payload
        .strip_prefix('\u{1F3F4}')
        .and_then(|rest| rest.strip_suffix('\u{E007F}'))
    else {
        return false;
    };
    // A tag character is its ASCII counterpart plus 0xE0000.
    SUBDIVISION_FLAGS.iter().any(|region| {
        tags.chars()
            .map(u32::from)
            .eq(region.bytes().map(|b| 0xE0000 + u32::from(b)))
    })
}

/// Why a reaction payload was refused. `None` means it is acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReactionProblem {
    Empty,
    TooLarge,
    NotSingleCluster,
    NotEmoji,
}

/// Judge a reaction payload.
///
/// The rule is one extended GRAPHEME CLUSTER that is built entirely from emoji
/// codepoints, plus a byte cap.
///
/// Grapheme clusters rather than `char`s because most emoji are multi-codepoint
/// and a `chars().count() == 1` rule would reject things people use constantly:
/// `❤️` is a heart plus a variation selector, `👍🏽` is a base plus a skin tone,
/// `🇬🇧` is two regional indicators, `👨‍👩‍👧` is a ZWJ sequence. It would also
/// wrongly ACCEPT `A`, `7`, and `漢`, which is why emoji-ness is checked too.
pub fn reaction_problem(payload: &str) -> Option<ReactionProblem> {
    if payload.is_empty() {
        return Some(ReactionProblem::Empty);
    }
    if payload.len() > MAX_REACTION_BYTES {
        return Some(ReactionProblem::TooLarge);
    }
    if payload.graphemes(true).count() != 1 {
        return Some(ReactionProblem::NotSingleCluster);
    }
    // These two contain characters that are refused anywhere else, so each is
    // matched as a whole.
    if is_keycap(payload) || is_subdivision_flag(payload) {
        return None;
    }
    // At least one real emoji, and nothing that is neither emoji nor a
    // legitimate component of one.
    if !payload.chars().any(is_emoji_base)
        || !payload
            .chars()
            .all(|c| is_emoji_base(c) || is_emoji_component(c))
    {
        return Some(ReactionProblem::NotEmoji);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything here is in routine use. A `chars().count() == 1` rule would
    /// reject all but the simplest of them, including a plain red heart.
    #[test]
    fn ordinary_emoji_are_accepted() {
        for ok in [
            "👍", // single codepoint
            "❤️", // + variation selector
            "👍🏽", // + skin tone
            "🇬🇧", // two regional indicators
            "👨‍👩‍👧", // ZWJ sequence
            "🎉",
            "😂",
            "🔥",
            "✅",
            "⭐",
            "🤖",
            "🙈",
        ] {
            assert_eq!(reaction_problem(ok), None, "rejected valid emoji {ok:?}");
        }
    }

    /// The abuse this exists to stop: text, walls, and markup in a field the UI
    /// presents as a single glyph.
    #[test]
    fn text_and_walls_are_refused() {
        assert_eq!(reaction_problem("A"), Some(ReactionProblem::NotEmoji));
        assert_eq!(reaction_problem("漢"), Some(ReactionProblem::NotEmoji));
        assert_eq!(reaction_problem(""), Some(ReactionProblem::Empty));
        assert_eq!(
            reaction_problem("lgtm"),
            Some(ReactionProblem::NotSingleCluster)
        );
        assert_eq!(
            reaction_problem("👍👍"),
            Some(ReactionProblem::NotSingleCluster)
        );
        assert_eq!(
            reaction_problem(&"x".repeat(500)),
            Some(ReactionProblem::TooLarge)
        );
        // A single cluster can still be unbounded via ZWJ chaining, which is
        // exactly why the byte cap exists and is checked first.
        let zwj_chain = "👨".to_string() + &"\u{200D}👨".repeat(40);
        assert_eq!(
            reaction_problem(&zwj_chain),
            Some(ReactionProblem::TooLarge)
        );
    }

    /// Digits are keycap BASES, so they must not sneak through on their own.
    #[test]
    fn keycap_bases_alone_are_not_emoji() {
        assert_eq!(reaction_problem("7"), Some(ReactionProblem::NotEmoji));
        assert_eq!(reaction_problem("#"), Some(ReactionProblem::NotEmoji));
        assert_eq!(reaction_problem("1️⃣"), None, "a real keycap is fine");
    }

    /// Every non-ASCII emoji below U+10000 in Unicode's emoji-data.txt (15.1).
    /// These are scattered among ordinary symbols, so a range can miss one; the
    /// rest sit in the contiguous pictograph blocks. Each must pass with and
    /// without variation selector 16, since clients send both.
    #[test]
    fn every_scattered_standard_emoji_is_accepted() {
        let codepoints = "\
            00A9 00AE 203C 2049 2122 2139 2194 2195 2196 2197 2198 2199 \
            21A9 21AA 231A 231B 2328 23CF 23E9 23EA 23EB 23EC 23ED 23EE \
            23EF 23F0 23F1 23F2 23F3 23F8 23F9 23FA 24C2 25AA 25AB 25B6 \
            25C0 25FB 25FC 25FD 25FE 2600 2601 2602 2603 2604 260E 2611 \
            2614 2615 2618 261D 2620 2622 2623 2626 262A 262E 262F 2638 \
            2639 263A 2640 2642 2648 2649 264A 264B 264C 264D 264E 264F \
            2650 2651 2652 2653 265F 2660 2663 2665 2666 2668 267B 267E \
            267F 2692 2693 2694 2695 2696 2697 2699 269B 269C 26A0 26A1 \
            26A7 26AA 26AB 26B0 26B1 26BD 26BE 26C4 26C5 26C8 26CE 26CF \
            26D1 26D3 26D4 26E9 26EA 26F0 26F1 26F2 26F3 26F4 26F5 26F7 \
            26F8 26F9 26FA 26FD 2702 2705 2708 2709 270A 270B 270C 270D \
            270F 2712 2714 2716 271D 2721 2728 2733 2734 2744 2747 274C \
            274E 2753 2754 2755 2757 2763 2764 2795 2796 2797 27A1 27B0 \
            27BF 2934 2935 2B05 2B06 2B07 2B1B 2B1C 2B50 2B55 3030 303D \
            3297 3299";
        for hex in codepoints.split_whitespace() {
            let c = char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap();
            for payload in [c.to_string(), format!("{c}\u{FE0F}")] {
                assert_eq!(reaction_problem(&payload), None, "rejected U+{hex}");
            }
        }
    }

    /// A black flag followed by `tags` spelled in invisible tag characters.
    fn tagged(base: &str, tags: &str) -> String {
        let tags = tags
            .chars()
            .map(|c| char::from_u32(0xE0000 + c as u32).unwrap());
        base.chars().chain(tags).collect()
    }

    const CANCEL_TAG: &str = "\u{E007F}";

    #[test]
    fn subdivision_flags_are_accepted() {
        // England, Scotland, Wales, Texas.
        for region in ["gbeng", "gbsct", "gbwls", "ustx"] {
            let flag = tagged("\u{1F3F4}", region) + CANCEL_TAG;
            assert_eq!(reaction_problem(&flag), None, "rejected flag {region}");
        }
    }

    /// Tag characters are invisible, so anywhere but in a well-formed flag they
    /// would be a hidden text channel behind an innocent-looking emoji.
    #[test]
    fn hidden_tag_text_is_refused() {
        for (why, payload) in [
            (
                "tags on a smiley",
                tagged("\u{1F600}", "gbeng") + CANCEL_TAG,
            ),
            ("no terminator", tagged("\u{1F3F4}", "gbeng")),
            ("no region", "\u{1F3F4}".to_string() + CANCEL_TAG),
            ("cut-off region", tagged("\u{1F3F4}", "gben") + CANCEL_TAG),
            (
                "text after a region",
                tagged("\u{1F3F4}", "gbengxx") + CANCEL_TAG,
            ),
            ("made-up region", tagged("\u{1F3F4}", "secret") + CANCEL_TAG),
            (
                "region in capitals",
                tagged("\u{1F3F4}", "GBENG") + CANCEL_TAG,
            ),
            (
                "text after the terminator",
                tagged("\u{1F3F4}", "gbeng\u{7F}gbeng") + CANCEL_TAG,
            ),
            ("tags alone", tagged("", "gbeng") + CANCEL_TAG),
        ] {
            assert_eq!(
                reaction_problem(&payload),
                Some(ReactionProblem::NotEmoji),
                "accepted {why}"
            );
        }
    }

    /// The keycap mark counts only on top of a keycap base.
    #[test]
    fn keycaps_need_a_base() {
        for base in "0123456789#*".chars() {
            for payload in [format!("{base}\u{FE0F}\u{20E3}"), format!("{base}\u{20E3}")] {
                assert_eq!(reaction_problem(&payload), None, "rejected keycap {base}");
            }
        }
        for payload in [
            "\u{20E3}",
            "\u{FE0F}\u{20E3}",
            "1\u{20E3}\u{20E3}",
            "A\u{20E3}",
        ] {
            assert_eq!(
                reaction_problem(payload),
                Some(ReactionProblem::NotEmoji),
                "accepted {payload:?}"
            );
        }
    }
}
