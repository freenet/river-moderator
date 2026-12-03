use crate::verdict::Decision;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelPass {
    /// The first pass: reads the message and decides what to do about it.
    Classifier,
    /// The second opinion, from a different and stronger model, on anything
    /// the first pass decided to act on.
    ///
    /// Was `SevereHarmVerifier`, and ran only for severe bans. It now covers
    /// every public action, because a nudge cannot be unsent either -- and its
    /// answer REPLACES the first rather than vetoing it, so a second opinion
    /// can correct a finding in both directions instead of only suppressing.
    SecondOpinion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

#[derive(Clone, Debug)]
pub struct ModelResult {
    pub decision: Decision,
    pub usage: ModelUsage,
}
