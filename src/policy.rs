//! Bounds on what the moderator may do. NOT judgement.
//!
//! The model decides the action (see [`crate::verdict::Action`]). This module
//! only refuses: it answers "may we carry out what was decided?", never "what
//! should we do?".
//!
//! It replaces 1,230 lines that did the opposite. The old `decide` took a
//! severity from the model and re-derived an action from trust tiers,
//! observation counters, a warning ladder, a category allow-list, confidence
//! bars and a clarity softener. That machinery was not merely redundant, it was
//! measurably wrong:
//!
//! * the ladder's top rung could not execute. A ban arising from the
//!   repeat-offence path was never dispatched, so "warn, then ban if it
//!   continues" had not removed anyone in 19,411 decisions.
//! * `TrustTier::Established`, which gated every grace period, was never once
//!   earned by a member.
//! * observations were keyed by the prompt version, so every reword silently
//!   reset every member's history -- 1 of 186 stored rows was readable.
//! * seven of its config thresholds had been retired and were read by nothing.
//! * `HumanReview`, produced from nine sites, was consumed nowhere.
//!
//! None of it was ever asked for. What remains are constraints that hold
//! whatever the model concluded, because they are facts rather than opinions.

use crate::verdict::Action;

/// Why an action the model chose was not carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The target is one of this service's own identities. A moderator that
    /// acts on itself ends up citing its own reply as evidence -- which this
    /// one did, escalating against a member over a message about C#.
    TargetIsService,
    /// The target is on the room's immunity list: never warned, never banned,
    /// whatever the model decides.
    TargetIsImmune,
}

/// May the decided action be carried out against this member?
///
/// These are bounds on WHO can be acted on, and nothing else. Both are facts
/// the model has no business overriding: one identity is this service's own,
/// and one list is the room's. Neither is a re-judgement of the model's call.
///
/// There used to be a third refusal here, `BanOnTopicCategory`, which threw out
/// any ban carrying `off_topic` or `nsfw`. It was removed: it was
/// code re-deciding a question the model had already answered, which is the
/// pattern this whole redesign exists to delete. Its own comment made the case
/// against itself -- "a prompt is not an enforcement boundary, so it is
/// enforced here."
///
/// Be precise about what replaced it, because earlier versions of this comment
/// overstated it twice. It does NOT say "Never a ban" under both categories:
/// that flat prohibition was itself deleted, and
/// `each_category_gives_the_model_what_it_needs_to_weigh_severity` now fails if
/// it returns in any capitalisation. What the prompt gives the model is the
/// consideration -- that these are matters of tone rather than harm, so a
/// permanent removal is a heavy answer -- and the judgement is the model's.
///
/// So nothing forbids a ban on a tone category, here or in the prompt. Every
/// public action is re-decided by a second, stronger model, and that is NOT a
/// second independent check. The verifier is sent
/// `SECOND_OPINION_PREAMBLE + classifier_instructions()` and told to apply
/// exactly those standards, so both models read the same sentence: a second
/// opinion catches one model having a bad moment, and cannot catch an error in
/// the shared policy text. Against a prompt-level failure there is one check,
/// not two.
///
/// What is genuinely independent is
/// `classifier::tests::each_category_gives_the_model_what_it_needs_to_weigh_severity`,
/// which fails if a category stops carrying the consideration it is judged on,
/// and fails again if one reacquires a flat verdict. It exists because losing
/// that text left the whole suite green, on the one action that has no unban.
/// (This paragraph named a test that has not existed, and
/// described it as pinning the opposite of what it now asserts.)
///
/// If a ban on a tone category does reach the room, that is a prompt failure to
/// fix in the prompt, and it is visible in the audit rather than silently
/// swallowed here -- the old refusal rewrote the decision to `Allow`, so a ban
/// both models agreed on disappeared behind a log line.
///
/// `Allow` is always permitted, because it does nothing, and its audit record
/// is the only trace that an immune member's messages were looked at.
///
/// Immunity is absolute rather than "act one rung softer". A softer action
/// against an immune member is still an action against them -- and a warning
/// in particular is not soft, because it is recorded and a later decision can
/// see it.
pub fn permitted(
    action: Action,
    target_is_service: bool,
    target_is_immune: bool,
) -> Result<(), Refusal> {
    if !action.is_public() {
        return Ok(());
    }
    if target_is_service {
        return Err(Refusal::TargetIsService);
    }
    if target_is_immune {
        return Err(Refusal::TargetIsImmune);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_is_permitted_against_anyone() {
        // Refusing it would suppress the audit record, which for an immune
        // member is the only record that they were looked at.
        assert!(permitted(Action::Allow, true, true).is_ok());
    }

    #[test]
    fn an_immune_member_is_never_actioned_at_any_severity() {
        for action in [Action::Nudge, Action::Warn, Action::Ban] {
            assert_eq!(
                permitted(action, false, true),
                Err(Refusal::TargetIsImmune),
                "{action:?} must be refused against an immune member"
            );
        }
    }

    #[test]
    fn the_service_is_never_actioned_against_itself() {
        for action in [Action::Nudge, Action::Warn, Action::Ban] {
            assert_eq!(
                permitted(action, true, false),
                Err(Refusal::TargetIsService)
            );
        }
    }

    #[test]
    fn an_ordinary_member_may_receive_any_action() {
        for action in [Action::Allow, Action::Nudge, Action::Warn, Action::Ban] {
            assert!(permitted(action, false, false).is_ok());
        }
    }

    /// Service identity is checked first, so the audit names the real reason
    /// when a member is both.
    #[test]
    fn service_takes_precedence_over_immunity_in_the_reason() {
        assert_eq!(
            permitted(Action::Ban, true, true),
            Err(Refusal::TargetIsService)
        );
    }
}
