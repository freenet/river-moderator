//! Operator-editable parts of the classifier prompt, and the bot's display name.
//!
//! `classifier::CLASSIFIER_TEMPLATE` is the generic policy. It carries
//! `{placeholder}` fields for everything that depends on the room: what it is
//! about, what counts as on-topic, the self-promotion rule, how a question
//! about hosting prohibited material is treated, and what members call the bot.
//! The operator fills them in the `[prompt]` table of the configuration; every
//! field has a general-purpose default, so a config without the table works.
//!
//! The assembled prompt is process-global, installed once at startup by
//! `main`, so the many call sites that need the prompt do not each have to be
//! handed the configuration.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// The bot's default display name (also the default protected nickname).
pub const DEFAULT_BOT_NAME: &str = "Room Moderator (bot)";

/// Marker for log lines and audit records: a short hash of the assembled prompt.
pub fn prompt_hash() -> String {
    blake3::hash(classifier_prompt().as_bytes()).to_hex()[..12].to_string()
}

const DEFAULT_TOPIC_POLICY: &str = r#"The room is for developers, users and curious newcomers talking about the project and what surrounds it, and it should stay somewhere they want to keep talking. Read on-topic broadly: software, hardware, networking, security, privacy, cryptography, AI, distributed systems, science and engineering are all in bounds, as is ordinary banter about hobbies, games and daily life. So is something a member has built or published on the project's platform, such as a site, an app or a contract: announcing it and asking how to get it seen is the platform in use rather than promotion, however proudly it is announced. The same goes for a venture that runs on the platform or sells over it, such as a shop, a service or a business, and for a member saying they want to sell over it: promoting it here is on-topic, offers included. A venture that sells somewhere else and only names the project, such as an outside store linked with a project-themed discount code, is promoted like any other. Running on the platform settles only whether it is on-topic, so what is on offer is judged as it would be anywhere else: sexual material is still nsfw, a scam or a pump-and-dump is still abuse, and a token sale or a market in drugs, weapons or stolen data is still off_topic. A law governing encryption, surveillance or censorship is this room's own subject, so describing one, opposing it, or asking people to act against it is allowed; advocacy for a party, a candidate or an election outcome is not. Those bounds describe conversation among the people here, not a help desk: asking the room to supply or find something that has nothing to do with the project, such as software, a service, goods, or help with some other product, is off_topic. A question asked in passing, as part of conversation, is not, and neither is anything about using, running or building on the platform."#;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PromptPolicy {
    /// The bot's display name in this room. Used in alarm text and as a default
    /// protected nickname. It does not rename the River identity itself.
    pub bot_name: String,
    /// What members call the bot, as a phrase for the prompt
    /// (`members call you <bot_names>`).
    pub bot_names: String,
    /// The name of the project or community the room belongs to.
    pub project_name: String,
    /// Opening description of the room: "You judge conduct in <room_intro>."
    pub room_intro: String,
    /// The paragraph saying who the room is for and what counts as on-topic.
    pub topic_policy: String,
    /// The off_topic clause naming self-promotion and requests unrelated to the
    /// project. It must agree with `topic_policy` about what is allowed.
    pub off_topic_rule: String,
    /// How a question about whether the project hosts prohibited material is
    /// treated under `sexual_exploitation`.
    pub hosting_note: String,
    /// The question the fixed off-topic notices open with. Markdown is allowed.
    pub topic_question: String,
    /// Where an off-topic poster is invited over from, in the heads-up posted in
    /// the off-topic room ("I've invited <name> over from <heads_up_origin>").
    pub heads_up_origin: String,
}

impl Default for PromptPolicy {
    fn default() -> Self {
        Self {
            bot_name: DEFAULT_BOT_NAME.into(),
            bot_names: "Room Moderator, the moderator, the bot, the automod or the mod".into(),
            project_name: "the project".into(),
            room_intro: "the public chat room of a software project (the room topic is given in room_topic)".into(),
            topic_policy: DEFAULT_TOPIC_POLICY.into(),
            off_topic_rule: "promoting your own venture unless it runs on the platform or sells over it; asking the room to supply or find something unrelated to the project;".into(),
            topic_question: "How does this relate to the project?".into(),
            heads_up_origin: "the main room".into(),
            hosting_note: "Asking whether this project hosts such material is a question about the project rather than a request for anything: privacy-focused projects have a public reputation on the subject and newcomers ask about it.".into(),
        }
    }
}

/// Fills the template's placeholders. Values are substituted verbatim and a
/// substituted value is never itself scanned for placeholders.
pub fn assemble(template: &str, policy: &PromptPolicy) -> String {
    let fields: [(&str, &str); 6] = [
        ("{room_intro}", &policy.room_intro),
        ("{topic_policy}", &policy.topic_policy),
        ("{off_topic_rule}", &policy.off_topic_rule),
        ("{hosting_note}", &policy.hosting_note),
        ("{project_name}", &policy.project_name),
        ("{bot_names}", &policy.bot_names),
    ];
    let mut out = String::with_capacity(template.len() + 2048);
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        match fields.iter().find(|(key, _)| tail.starts_with(key)) {
            Some((key, value)) => {
                out.push_str(value);
                rest = &tail[key.len()..];
            }
            None => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

static ACTIVE: OnceLock<PromptPolicy> = OnceLock::new();
static PROMPT: OnceLock<String> = OnceLock::new();

/// Installs the operator's policy for the life of the process. Call once, before
/// the first prompt is built; a later call is ignored and logged.
pub fn install(policy: PromptPolicy) {
    if ACTIVE.set(policy).is_err() {
        tracing::warn!("the prompt policy was already installed; ignoring a second install");
    }
}

/// The values of every `[prompt]` field must be non-empty.
pub fn validate(policy: &PromptPolicy) -> anyhow::Result<()> {
    for (name, value) in [
        ("bot_name", &policy.bot_name),
        ("bot_names", &policy.bot_names),
        ("project_name", &policy.project_name),
        ("room_intro", &policy.room_intro),
        ("topic_policy", &policy.topic_policy),
        ("off_topic_rule", &policy.off_topic_rule),
        ("hosting_note", &policy.hosting_note),
        ("topic_question", &policy.topic_question),
        ("heads_up_origin", &policy.heads_up_origin),
    ] {
        anyhow::ensure!(!value.trim().is_empty(), "prompt.{name} is empty");
    }
    Ok(())
}

pub fn active() -> &'static PromptPolicy {
    ACTIVE.get_or_init(PromptPolicy::default)
}

/// The bot's display name.
pub fn bot_name() -> &'static str {
    &active().bot_name
}

/// The assembled classifier prompt for the installed (or default) policy.
pub fn classifier_prompt() -> &'static str {
    PROMPT.get_or_init(|| assemble(crate::classifier::CLASSIFIER_TEMPLATE, active()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_prompt_has_no_unfilled_placeholder() {
        let prompt = assemble(
            crate::classifier::CLASSIFIER_TEMPLATE,
            &PromptPolicy::default(),
        );
        for key in [
            "{room_intro}",
            "{topic_policy}",
            "{off_topic_rule}",
            "{hosting_note}",
            "{project_name}",
            "{bot_names}",
        ] {
            assert!(!prompt.contains(key), "{key} was not filled");
        }
    }

    #[test]
    fn the_default_prompt_names_no_particular_project_or_bot() {
        let prompt = assemble(
            crate::classifier::CLASSIFIER_TEMPLATE,
            &PromptPolicy::default(),
        );
        for word in ["Freenet", "Marshal"] {
            assert!(!prompt.contains(word), "default prompt mentions {word:?}");
        }
    }

    #[test]
    fn operator_values_are_substituted_verbatim_and_not_rescanned() {
        let policy = PromptPolicy {
            project_name: "{bot_names}".into(),
            bot_names: "Zed".into(),
            ..PromptPolicy::default()
        };
        let prompt = assemble(crate::classifier::CLASSIFIER_TEMPLATE, &policy);
        assert!(prompt.contains("how the post relates to {bot_names} is an answer"));
        assert!(
            prompt.contains("members call you Zed,") || prompt.contains("members call you Zed")
        );
    }

    fn production_policy(path: &str) -> PromptPolicy {
        crate::config::Config::load(std::path::Path::new(&format!(
            "{}/{path}",
            env!("CARGO_MANIFEST_DIR")
        )))
        .expect("config loads")
        .prompt
    }

    /// The public notices for the production configuration are the text
    /// production sent before they came from configuration, byte for byte.
    #[test]
    fn production_config_assembles_the_golden_notices() {
        if !crate::test_support::present("tests/golden/production_notices.txt") {
            return;
        }
        let golden = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/production_notices.txt"
        ))
        .unwrap();
        let policy = production_policy("packaging/systemd/config.production.toml");
        let texts = crate::warnings::TopicTexts::from_policy(&policy);
        let built = [
            texts.nudge,
            texts.warning,
            texts.nudge_invited,
            texts.warning_invited,
            crate::warnings::heads_up_text("NAME", &policy.heads_up_origin),
        ]
        .join("\n")
            + "\n";
        assert_eq!(built, golden);
    }

    /// The evaluation config runs the production prompt, not the default.
    #[test]
    fn the_eval_config_assembles_the_golden_prompt() {
        if !crate::test_support::present("tests/golden/production_prompt.txt")
            || !crate::test_support::present("tests/config.hosted-eval.toml")
        {
            return;
        }
        let golden = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/production_prompt.txt"
        ))
        .unwrap();
        let policy = production_policy("tests/config.hosted-eval.toml");
        assert_eq!(
            assemble(crate::classifier::CLASSIFIER_TEMPLATE, &policy),
            golden
        );
    }

    #[test]
    fn the_bot_name_is_a_protected_nickname_by_default() {
        let config = crate::config::Config::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.toml"
        )))
        .unwrap();
        assert!(config
            .room
            .protected_nicknames
            .iter()
            .any(|name| name == &config.prompt.bot_name));
        assert!(!config.prompt_present, "the example has no active [prompt]");
    }

    #[test]
    fn empty_prompt_values_are_refused() {
        let policy = PromptPolicy {
            room_intro: "  ".into(),
            ..PromptPolicy::default()
        };
        assert!(validate(&policy).is_err());
        assert!(validate(&PromptPolicy::default()).is_ok());
    }

    #[test]
    fn an_empty_prompt_table_means_the_defaults() {
        let parsed: PromptPolicy = toml::from_str("").unwrap();
        assert_eq!(parsed, PromptPolicy::default());
        assert!(toml::from_str::<PromptPolicy>("nonsense = 1").is_err());
    }
}
