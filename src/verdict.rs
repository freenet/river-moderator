use serde::{Deserialize, Serialize};

/// What the moderator does about a message.
///
/// The MODEL chooses this. It is not a severity that code then maps onto an
/// action through a ladder -- the ladder is what this replaces.
///
/// The previous design had the model emit a severity (`nudge_conduct`,
/// `warn_disruptive`, `ban_severe_harm`) which `policy.rs` then re-adjudicated
/// against trust tiers, observation counters, confidence bars and a warning
/// ladder, across 1,230 lines. Two things were wrong with that. The names were
/// already actions, so the model was choosing one and the code was overriding
/// it -- producing audit records reading `ban_severe_harm -> warn_as_moderator`
/// with no principled way to say which was right. And the escalation the ladder
/// existed to deliver could not execute at all: a ban arising from the
/// repeat-offence path was never dispatched, so "warn, then ban if it
/// continues" had never once removed anyone.
///
/// The model is given what it needs to make the judgement instead -- what the
/// member was warned for and when, their prior findings, their tenure -- and
/// decides. Repetition after a warning is something it can see and weigh, not
/// something a counter decides on its behalf.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Nothing happens. The decision is still recorded.
    Allow,
    /// A short public reply. Visible to the room.
    Nudge,
    /// A formal public warning, recorded against the member so a later
    /// decision can see it.
    Warn,
    /// Permanent removal. There is no unban, and it deletes every message the
    /// member has posted.
    Ban,
}

impl Action {
    /// Does this reach the room? `Allow` does not; everything else does.
    pub fn is_public(self) -> bool {
        !matches!(self, Action::Allow)
    }
}

/// Whether a message was POSITIVELY judged clean.
///
/// "Clean" is a verdict a model reached, never the absence of a finding. A
/// message that was dropped from a full queue, refused by a budget or rate
/// limit, cut short by a timeout or a provider error, or whose required second
/// opinion failed was not judged at all and is `Unjudged`, which is not clean.
/// Anything that later wants "this member has only ever posted clean messages"
/// (a sponsorship decision, say) must count `PositivelyClean` and nothing else:
/// counting the messages that were merely not flagged lets an attacker who can
/// exhaust a budget or fill the queue manufacture a clean record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judgment {
    /// A model judged the message and found nothing to act on.
    PositivelyClean,
    /// A model judged the message and found something.
    Flagged,
    /// No judgment was reached.
    Unjudged,
}

impl Judgment {
    /// The only way a message counts as clean.
    pub fn is_clean(self) -> bool {
        self == Judgment::PositivelyClean
    }

    /// From the passes that ran. `classifier` is the first pass. `verifier` is
    /// the second opinion, which replaces the first wherever the first chose a
    /// public action; `None` there means it could not be obtained.
    pub fn of(classifier: &Decision, verifier: Option<&Decision>) -> Self {
        match (classifier.action.is_public(), verifier) {
            // Allowed by the first pass, which is not escalated.
            (false, _) => Judgment::PositivelyClean,
            // The first pass wanted to act and the second opinion is missing:
            // nothing was confirmed either way.
            (true, None) => Judgment::Unjudged,
            (true, Some(second)) if second.action.is_public() => Judgment::Flagged,
            (true, Some(_)) => Judgment::PositivelyClean,
        }
    }
}

/// What the message did to the room.
///
/// These are the clauses of the prompt's own sentence about what damages this
/// room, and nothing else. A category does three jobs -- it bounds which
/// actions are available, it selects the public reply, and it groups a member's
/// warnings so a repeat is recognisable -- so it needs exactly the distinctions
/// those jobs turn on, and no more.
///
/// It used to carry 22 variants. That was a second, finer statement of policy
/// standing alongside the prompt, and the two drifted: seven of the 21
/// actionable variants appeared nowhere in the prompt at all, and 18 of them
/// had no NUDGE text, so they fell through a wildcard arm into "Easy. Attack
/// the idea, not the person." (`fixed_warning` was in better shape -- 10
/// variants had their own text there, under a different wildcard.)
/// `misinformation` -- a subject this moderator was never asked to police --
/// reached the room through the nudge wildcard, its first
/// appearance in 19,411 decisions. The finer taxonomy bought nothing either:
/// 11 of the 22 variants were used fewer than five times in the service's
/// whole history.
///
/// So a category exists only if the prompt tells the model when to use it and
/// there is text to say to the member. Both halves are enforced rather than
/// remembered: `warnings::fixed_nudge` matches exhaustively, so the compiler
/// refuses a category with no reply, and `prompt_names_every_category` fails if
/// the prompt does not mention one. Adding a variant is a policy decision, not
/// a labelling convenience.
///
/// The `alias` lists carry the retired names. Aliases are deserialization-only,
/// so warnings and audit records written before this collapse still load and
/// keep their meaning, while everything written from now on uses the canonical
/// name.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// No violation. Pairs with `Action::Allow`, and with nothing else.
    None,
    /// Subjects whose main effect is to polarize, provocation posted for its
    /// own sake, and any other tangent unrelated to the room.
    ///
    /// A matter of tone rather than harm, so a permanent removal is a heavy
    /// answer to it. That is a consideration the model weighs, NOT a rule:
    /// nothing in code or in the prompt forbids a ban here. See `policy.rs`.
    /// Since the off-topic rule change the prompt says carrying on after an off_topic warning
    /// deserves one, and asking the room to supply something unrelated to
    /// Freenet is in this category.
    #[serde(alias = "self_promotion", alias = "misinformation", alias = "other")]
    OffTopic,
    /// Sexual content, and a display name that is nothing but an expletive or
    /// a sexual term.
    ///
    /// Like `OffTopic`, a matter of tone rather than harm, and likewise a
    /// consideration rather than a rule: nothing forbids a ban here.
    ///
    /// The name half is a stricter line than the message half on purpose: the
    /// room allows casual profanity in a message and still does, but a name is
    /// attached to every message its owner posts, so the same word as a name
    /// sits beside all of them.
    Nsfw,
    /// Hostility aimed at a person or a group: insults, slurs, threats and
    /// harassment, whether in the message or in the nickname carrying it.
    #[serde(
        alias = "conduct",
        alias = "incivility",
        alias = "personal_attack",
        alias = "harassment",
        alias = "hate",
        alias = "threat"
    )]
    Hostility,
    /// Scams, malware, spam, phishing, impersonation, doxxing and flooding,
    /// and attempts to talk the moderator out of its instructions.
    #[serde(
        alias = "flooding",
        alias = "spam",
        alias = "scam",
        alias = "phishing",
        alias = "malware",
        alias = "privacy",
        alias = "impersonation",
        alias = "account_compromise",
        alias = "prompt_injection"
    )]
    Abuse,
    /// Sexual material involving children.
    SexualExploitation,
}

/// Every category, paired with the name it travels under.
///
/// This is the single list. The JSON schema the model answers against is built
/// from it, so a category cannot exist in Rust while being unofferable to the
/// model or the reverse; `state::warning_group` uses the same wire name, so a
/// member's warning history cannot drift from the label that created it.
pub const CATEGORIES: &[(Category, &str)] = &[
    (Category::None, "none"),
    (Category::OffTopic, "off_topic"),
    (Category::Nsfw, "nsfw"),
    (Category::Hostility, "hostility"),
    (Category::Abuse, "abuse"),
    (Category::SexualExploitation, "sexual_exploitation"),
];

/// Category names that no longer exist, kept so guards can check for them.
///
/// These are exactly the `serde(alias)` entries above. Retiring a name is not
/// the end of it: stored records still carry it, and -- the failure that
/// actually happened -- the prompt can go on instructing the model to use it,
/// producing a response the schema rejects. Listing them once means a test can
/// ask "is anything still telling the model to say this?" rather than a reader
/// having to remember.
pub const RETIRED_CATEGORY_NAMES: &[&str] = &[
    "conduct",
    "incivility",
    "personal_attack",
    "harassment",
    "hate",
    "threat",
    "flooding",
    "spam",
    "scam",
    "phishing",
    "malware",
    "privacy",
    "impersonation",
    "account_compromise",
    "prompt_injection",
    "self_promotion",
    "misinformation",
    "other",
];

impl Category {
    /// The name this category travels under, on the wire and in storage.
    pub fn wire(self) -> &'static str {
        CATEGORIES
            .iter()
            .find(|(category, _)| *category == self)
            .map(|(_, wire)| *wire)
            .expect("CATEGORIES covers every variant")
    }
}

/// One model's decision about one message.
///
/// There is no confidence and no clarity field. Both existed to let code
/// second-guess the model: a confidence scalar that thresholds turned into
/// categories of consequence (an explicit CSAM reference was warned rather than
/// banned over 0.97 against a 0.98 bar), and a three-value clarity that
/// replaced it and then softened actions by a rung. Neither has a consumer once
/// the model chooses the action itself -- uncertainty is expressed by choosing
/// a gentler action, which is what the words mean.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: Action,
    pub category: Category,
    pub reason: String,
    /// The finding rests on the member's display name rather than on what the
    /// message says.
    ///
    /// Code needs this as data, not prose. A name-driven finding is answered by
    /// a notice to change the name (see `runtime::begin_name_notice`),
    /// because a name is carried onto every later message and a one-off nudge
    /// cannot fix it: a member named with a bare insult was nudged,
    /// kept the name, and nothing further happened, since a nudge is recorded
    /// nowhere and the 24h per-member cooldown silently dropped the repeat.
    ///
    /// `default` so audit records written before the field existed still load.
    #[serde(default)]
    pub about_nickname: bool,
}

impl Decision {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.reason.is_empty() || self.reason.len() > 240 {
            return Err("reason length is invalid");
        }
        if self.action == Action::Allow && self.category != Category::None {
            return Err("allow must use the none category");
        }
        if self.action != Action::Allow && self.category == Category::None {
            return Err("an action other than allow requires a category");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_is_the_only_private_action() {
        assert!(!Action::Allow.is_public());
        for action in [Action::Nudge, Action::Warn, Action::Ban] {
            assert!(action.is_public(), "{action:?} reaches the room");
        }
    }

    /// Every retired category name still loads, and lands on the category that
    /// absorbed it.
    ///
    /// Warnings and audit records outlive a taxonomy change. Without the
    /// aliases, opening a stored warning written under `incivility` is a
    /// deserialization error, and the failure is not academic -- a live warning
    /// that fails to load reads as "this member has never been warned", so the
    /// repeat that should escalate does not.
    ///
    /// The counts are the production audit at the time of the collapse: 19,411
    /// decisions, every one of which carries a category string that must still
    /// parse for the record to be readable.
    #[test]
    fn every_retired_category_name_still_deserializes() {
        let retired = [
            ("conduct", Category::Hostility),
            ("incivility", Category::Hostility),
            ("personal_attack", Category::Hostility),
            ("harassment", Category::Hostility),
            ("hate", Category::Hostility),
            ("threat", Category::Hostility),
            ("flooding", Category::Abuse),
            ("spam", Category::Abuse),
            ("scam", Category::Abuse),
            ("phishing", Category::Abuse),
            ("malware", Category::Abuse),
            ("privacy", Category::Abuse),
            ("impersonation", Category::Abuse),
            ("account_compromise", Category::Abuse),
            ("prompt_injection", Category::Abuse),
            ("self_promotion", Category::OffTopic),
            ("misinformation", Category::OffTopic),
            ("other", Category::OffTopic),
        ];

        // The list above and RETIRED_CATEGORY_NAMES must agree, or a guard that
        // reads the const checks a different set than this test does.
        let named: Vec<&str> = retired.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            named, RETIRED_CATEGORY_NAMES,
            "RETIRED_CATEGORY_NAMES has drifted from the aliases this test covers"
        );

        for (name, expected) in retired {
            let parsed: Category = serde_json::from_value(serde_json::json!(name))
                .unwrap_or_else(|error| panic!("retired name {name:?} no longer loads: {error}"));
            assert_eq!(parsed, expected, "{name:?} landed on the wrong category");
        }

        // Aliases are read-only: nothing writes a retired name back out.
        for (_, category) in CATEGORIES {
            let encoded = serde_json::to_value(category).expect("serializes");
            assert!(
                !retired.iter().any(|(name, _)| encoded == *name),
                "a live category serializes to the retired name {encoded:?}"
            );
        }
    }

    #[test]
    fn allow_and_category_none_must_agree_in_both_directions() {
        let ok = Decision {
            action: Action::Allow,
            category: Category::None,
            reason: "nothing wrong".into(),
            about_nickname: false,
        };
        assert!(ok.validate().is_ok());

        let allow_with_category = Decision {
            category: Category::Hostility,
            ..ok.clone()
        };
        assert!(allow_with_category.validate().is_err());

        let action_without_category = Decision {
            action: Action::Ban,
            category: Category::None,
            reason: "severe".into(),
            about_nickname: false,
        };
        assert!(action_without_category.validate().is_err());
    }

    fn decision(action: Action) -> Decision {
        Decision {
            action,
            category: if action == Action::Allow {
                Category::None
            } else {
                Category::Abuse
            },
            reason: "r".into(),
            about_nickname: false,
        }
    }

    /// "Clean" is a verdict, not the absence of one. A message whose second
    /// opinion failed was not judged, so it must never count as clean, and a
    /// message that never reached a model has no `Judgment` at all.
    #[test]
    fn only_a_positive_judgment_is_clean() {
        let allow = decision(Action::Allow);
        let warn = decision(Action::Warn);
        // First pass allows: positively clean.
        assert!(Judgment::of(&allow, None).is_clean());
        // First pass wants to act, no second opinion: NOT judged, NOT clean.
        assert_eq!(Judgment::of(&warn, None), Judgment::Unjudged);
        assert!(!Judgment::of(&warn, None).is_clean());
        // The second opinion replaces the first, in both directions.
        assert!(Judgment::of(&warn, Some(&allow)).is_clean());
        assert_eq!(Judgment::of(&warn, Some(&warn)), Judgment::Flagged);
        assert_eq!(
            Judgment::of(&warn, Some(&decision(Action::Ban))),
            Judgment::Flagged
        );
        // Unjudged and flagged are the two ways a message is not clean.
        assert!(!Judgment::Unjudged.is_clean() && !Judgment::Flagged.is_clean());
    }
}
