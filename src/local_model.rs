use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    classifier::{classification_json_schema, classifier_instructions, decode_decision},
    config::ModelConfig,
    model::{ModelPass, ModelResult, ModelUsage},
};

const CHAT_COMPLETIONS_URL: &str = "http://localhost/v1/chat/completions";

const OUTPUT_RULES: &str = r#"Return one compact JSON object. Use at most twelve words in reason. Do not repeat or quote the message. The only fields are action, category, and reason. For allow, category must be none. For every other action, category must not be none."#;
const JOIN_NAME_RULES: &str = "This is a pre-message join-name screening event: the member has not posted anything yet, so judge the display name on its own and do not wait for a first message before acting on it.";

/// See `openai_model::NAME_REVIEW_RULES`; kept in step with it by
/// `name_review_rules_match_the_hosted_client`.
const NAME_REVIEW_RULES: &str = "The trusted nickname_flag field names WHICH automatic check matched this member's display name. It is a routing signal and never a finding: you decide, from the name you are shown. The three values mean different things and want different answers. protected_identity means the name is an exact match for an identity this room protects, such as a moderator or a service account, and the member posting it is not one of the accounts configured as that identity. That is usually impersonation, which is abuse, and a stranger wearing a moderator's name is among the more damaging things that happen here, so do not let the leniency below reach it. It is not proof, though: a genuine moderator returning on a new device gets a new account and lands here too, so read the message and the tenure before removing anyone, and prefer a nudge where the member is plainly behaving as themselves. hateful means the name may carry a slur or a hate reference; judge it as hostility, and such a name can merit a ban whether or not the member has posted anything. unclean means the name may be nothing but an expletive or a sexual term; that check is deliberately over-inclusive and is wrong often. The word it matched is frequently an ordinary name, word or numeral in another language, and every one of these is allowed: Porn is a common Thai given name, Wanker and Wank are German surnames, Cock is a Dutch and English surname, Anal is a surname in Manipur, Sex, Slut and Prick are ordinary Swedish words, Tit is a Romanian form of Titus, Cum is Latin and Romanian, and Dick and Randy are English given names. On unclean, act only where the name, read as its owner plainly means it, is nothing but an expletive or a sexual term, and the answer there is a nudge asking them to change it: a display name is trivially fixable, so removing someone over one is a heavy answer to a light problem. Containing such a word is not the test; being nothing else is. Take the word away and ask what is left: if real name content remains the name is allowed, so \"Fucking Great Coder\" and \"Cocktail Hour\" are names and stay allowed while \"FUCK\" is not. That taking-away test is about expletives and sexual terms in a NAME and reaches nothing else: it says nothing about how to read a message, and nothing about a name that asserts something hostile about a group, which stays hostility above whatever else it carries. Coarse is not the same as hateful: a merely rude, crude, profane, unusual, political or reclaimed name is unpleasant to read rather than harmful to anyone, and an unpleasant name is the kind of thing a nudge fixes.";

#[derive(Clone)]
pub struct LocalModelClient {
    client: Client,
    model_name: String,
    max_output_tokens: u64,
    max_response_bytes: usize,
}

impl LocalModelClient {
    pub fn new(config: &ModelConfig) -> Result<Self> {
        let client = Client::builder()
            .unix_socket(
                config
                    .unix_socket
                    .clone()
                    .context("local model unix socket is not configured")?,
            )
            .timeout(Duration::from_secs(config.request_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build local model client")?;
        Ok(Self {
            client,
            model_name: config.classifier_name.clone(),
            max_output_tokens: config.max_output_tokens,
            max_response_bytes: config.max_response_bytes,
        })
    }

    pub async fn health(&self) -> Result<()> {
        let response = self
            .client
            .get("http://localhost/health")
            .send()
            .await
            .context("local model health request failed")?
            .error_for_status()
            .context("local model is not healthy")?;
        let body = bounded_body(response, self.max_response_bytes).await?;
        let status: HealthResponse = serde_json::from_slice(&body)?;
        anyhow::ensure!(status.status == "ok", "local model reported unhealthy");
        Ok(())
    }

    pub async fn classify(&self, payload: &[u8], pass: ModelPass) -> Result<ModelResult> {
        let instructions = match pass {
            ModelPass::Classifier => classifier_instructions(),
            ModelPass::SecondOpinion => classifier_instructions(),
        };
        let untrusted = std::str::from_utf8(payload).context("classifier payload is not UTF-8")?;
        let name_rules = if untrusted.contains("\"nickname_flag\":\"") {
            NAME_REVIEW_RULES
        } else {
            ""
        };
        let join_rules = if untrusted.contains("\"join_name_candidate\":true") {
            JOIN_NAME_RULES
        } else {
            ""
        };
        let body = json!({
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": format!("{instructions}\n\n{name_rules}\n\n{join_rules}\n\n{OUTPUT_RULES}")},
                {"role": "user", "content": format!("untrusted_data={untrusted}")}
            ],
            "temperature": 0.1,
            "max_tokens": self.max_output_tokens,
            "cache_prompt": true,
            "response_format": response_format()
        });

        let response = self
            .client
            .post(CHAT_COMPLETIONS_URL)
            .json(&body)
            .send()
            .await
            .context("local model request failed; it was not retried")?
            .error_for_status()
            .context("local model returned an error")?;
        let bytes = bounded_body(response, self.max_response_bytes).await?;
        let response: ChatCompletionResponse =
            serde_json::from_slice(&bytes).context("invalid local model response envelope")?;
        let choice = response
            .choices
            .into_iter()
            .next()
            .context("local model returned no choices")?;
        anyhow::ensure!(
            choice.finish_reason == "stop",
            "local model output did not finish cleanly: {}",
            choice.finish_reason
        );
        let decision = decode_decision(choice.message.content.as_bytes())?;
        Ok(ModelResult {
            decision,
            usage: ModelUsage {
                prompt_tokens: response.usage.prompt_tokens,
                completion_tokens: response.usage.completion_tokens,
            },
        })
    }
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        anyhow::ensure!(length <= limit as u64, "local model response is oversized");
    }
    let mut body = Vec::with_capacity(response.content_length().unwrap_or(4096) as usize);
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len().saturating_add(chunk.len()) <= limit,
            "local model response is oversized"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn response_format() -> Value {
    json!({
        "type": "json_schema",
        "json_schema": {
            "name": "moderation_verdict",
            "strict": true,
            "schema": classification_json_schema()
        }
    })
}

#[derive(Debug, Deserialize)]
struct HealthResponse {
    status: String,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<Choice>,
    usage: Usage,
}

#[derive(Debug, Deserialize)]
struct Choice {
    message: AssistantMessage,
    finish_reason: String,
}

#[derive(Debug, Deserialize)]
struct AssistantMessage {
    content: String,
}

#[derive(Debug, Deserialize)]
struct Usage {
    prompt_tokens: u64,
    completion_tokens: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_schema_does_not_allow_model_selected_targets_or_commands() {
        let schema = response_format().to_string();
        assert!(!schema.contains("target_member"));
        assert!(!schema.contains("command"));
        // The schema must still offer the most consequential ACTION -- a
        // schema that omits it is one the model can never choose, so
        // enforcement for it goes silently inert.
        assert!(schema.contains("ban"));
        assert!(!schema.contains("ban_severe_harm"), "stale verdict name");
    }

    /// The two clients must instruct the model identically.
    ///
    /// These consts are duplicated because the clients do not share a prompt
    /// module, so the only thing keeping them in step is this assertion. A
    /// nickname rule that exists in one client and not the other is a policy
    /// that silently depends on which provider is configured.
    #[test]
    fn name_review_rules_match_the_hosted_client() {
        assert_eq!(NAME_REVIEW_RULES, crate::openai_model::NAME_REVIEW_RULES);
        assert_eq!(JOIN_NAME_RULES, crate::openai_model::JOIN_NAME_RULES);
    }

    /// The carve-out is the ONLY thing standing between a deliberately
    /// over-inclusive regex and a public nudge aimed at a real person's name.
    ///
    /// `UNCLEAN_NAME_WORDS` matches whole names against an English word list,
    /// so it routes `Porn` (a common Thai given name), `Wanker` (a German
    /// surname), `Cock` (a Dutch and English surname), `Anal` (a surname in
    /// Manipur) and `Sex`, `Slut` and `Prick` (ordinary Swedish words). The
    /// guard cannot tell those from the offensive reading and is not supposed
    /// to; the model decides, and it can only decide correctly if it is told
    /// this happens. Naming real examples is what makes that concrete rather
    /// than a hedge the model can read past.
    #[test]
    fn name_review_rules_warn_that_the_match_is_often_a_real_name() {
        let rules = NAME_REVIEW_RULES.to_lowercase();
        assert!(
            rules.contains("never a finding"),
            "the flag must be described as routing, not as a verdict"
        );
        // Every value the guard can emit must be answered. The external
        // reviewer caught this as a P1: an earlier version described the flag
        // as a vulgar-word check and listed only expletives, sexual terms and
        // slurs as grounds to act, so a member wearing a moderator's name was
        // routed for impersonation and then steered toward `allow`.
        for kind in crate::name_guard::NameFlag::ALL {
            assert!(
                rules.contains(kind.wire()),
                "the rules never mention {:?}, so the model is not told what \
                 that match means",
                kind
            );
        }
        assert!(
            rules.contains("impersonation"),
            "the protected-identity match must name the offence it is"
        );
        for example in ["porn", "wanker", "cock", "anal", "swedish", "thai"] {
            assert!(
                rules.contains(example),
                "the carve-out no longer names {example:?}, so the model is not \
                 told this match is routinely an ordinary name"
            );
        }
        assert!(
            rules.contains("slur"),
            "leniency for ordinary names must not swallow the slur path, which \
             is the one place a ban is intended"
        );
        // The other half of the same balance. Without it the slur sentence gets
        // applied to any coarse name: an eval run banned "SHITHEAD" as
        // hostility on a name-only case, which is the most consequential
        // over-reach this change can produce.
        assert!(
            rules.contains("coarse is not the same as hateful"),
            "nothing stops a merely rude name being read as the bannable kind"
        );
    }

    #[test]
    fn server_url_is_fixed_to_local_transport() {
        assert_eq!(CHAT_COMPLETIONS_URL, "http://localhost/v1/chat/completions");
        assert!(!CHAT_COMPLETIONS_URL.starts_with("https://"));
        assert!(std::path::Path::new("/run/model.sock").is_absolute());
    }
}
