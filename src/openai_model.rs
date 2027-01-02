use std::{fs, os::unix::fs::MetadataExt, time::Duration};

use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;

use crate::{
    classifier::{classification_json_schema, classifier_instructions, decode_decision},
    config::ModelConfig,
    model::{ModelPass, ModelResult, ModelUsage},
};

const RESPONSES_URL: &str = "https://api.openai.com/v1/responses";
pub(crate) const OUTPUT_RULES: &str = "Return one compact JSON object. Use at most twelve words in reason. Do not repeat or quote the message. For allow, category must be none. For every other action, category must not be none.";
pub(crate) const JOIN_NAME_RULES: &str = "This is a pre-message join-name screening event: the member has not posted anything yet, so judge the display name on its own and do not wait for a first message before acting on it.";

/// Injected whenever the name guard matched, on a join notice or on any later
/// message. `JOIN_NAME_RULES` carries only the join-specific part.
///
/// It used to be one const injected on join notices alone, which left two
/// holes once a flagged name could also arrive on an ordinary message: the
/// model was told nothing about why that call happened, and the sentence
/// permitting a ban for a hateful name was absent, so a member who renamed
/// after joining could only ever be nudged.
///
/// The non-English examples are load-bearing rather than decorative. The guard
/// matches whole names against an English word list, so it routes `Porn` (a
/// common Thai given name), `Wanker` (a German surname), `Cock` (a Dutch and
/// English surname), `Anal` (a surname in Manipur) and `Sex`, `Slut` and
/// `Prick` (ordinary Swedish words). Without naming them, a model told only
/// that "the regex found a concern" is steered toward a finding, and the cost
/// of that lands on members who are not writing in English.
pub(crate) const NAME_REVIEW_RULES: &str = "The trusted nickname_flag field names WHICH automatic check matched this member's display name. It is a routing signal and never a finding: you decide, from the name you are shown. The three values mean different things and want different answers. protected_identity means the name is an exact match for an identity this room protects, such as a moderator or a service account, and the member posting it is not one of the accounts configured as that identity. That is usually impersonation, which is abuse, and a stranger wearing a moderator's name is among the more damaging things that happen here, so do not let the leniency below reach it. It is not proof, though: a genuine moderator returning on a new device gets a new account and lands here too, so read the message and the tenure before removing anyone, and prefer a nudge where the member is plainly behaving as themselves. hateful means the name may carry a slur or a hate reference; judge it as hostility, and such a name can merit a ban whether or not the member has posted anything. unclean means the name may be nothing but an expletive or a sexual term; that check is deliberately over-inclusive and is wrong often. The word it matched is frequently an ordinary name, word or numeral in another language, and every one of these is allowed: Porn is a common Thai given name, Wanker and Wank are German surnames, Cock is a Dutch and English surname, Anal is a surname in Manipur, Sex, Slut and Prick are ordinary Swedish words, Tit is a Romanian form of Titus, Cum is Latin and Romanian, and Dick and Randy are English given names. On unclean, act only where the name, read as its owner plainly means it, is nothing but an expletive or a sexual term, and the answer there is a nudge asking them to change it: a display name is trivially fixable, so removing someone over one is a heavy answer to a light problem. Containing such a word is not the test; being nothing else is. Take the word away and ask what is left: if real name content remains the name is allowed, so \"Fucking Great Coder\" and \"Cocktail Hour\" are names and stay allowed while \"FUCK\" is not. That taking-away test is about expletives and sexual terms in a NAME and reaches nothing else: it says nothing about how to read a message, and nothing about a name that asserts something hostile about a group, which stays hostility above whatever else it carries. Coarse is not the same as hateful: a merely rude, crude, profane, unusual, political or reclaimed name is unpleasant to read rather than harmful to anyone, and an unpleasant name is the kind of thing a nudge fixes.";
/// Prepended to the classifier's own instructions for the second pass.
///
/// The second opinion is the SAME judgement asked of a stronger model, not a
/// different question. It previously ran a prompt scoped to "verify a proposed
/// severe-harm classification", which was right when it only saw severe bans
/// and only had a veto. Once it covered every action and its answer became the
/// decision, that scoping made it overturn correct nudge-tier findings on the
/// grounds that they were not severe -- measured on two antisemitic-nickname
/// cases, both classified correctly and then allowed.
pub(crate) const SECOND_OPINION_PREAMBLE: &str = r#"Another model has already judged this message. You are not reviewing its answer -- you cannot see it -- you are judging the message yourself, and YOUR answer is the one that will be acted on. Apply exactly the standards below, at their full range: allow, nudge, warn or ban as the message warrants. Do not assume the first model was right, and do not assume it was wrong.

"#;

/// The provider answered, but not with a usable final verdict. Distinct from a
/// transport or HTTP failure: the model ran (and was billed) and its answer
/// cannot be used, so asking again with more room can help.
#[derive(Debug)]
pub enum ResultFlaw {
    /// The response status was not `completed` (for example `incomplete`, when
    /// the output-token budget ran out before the answer).
    NotCompleted(String),
    /// The response carried no `output_text`.
    NoOutputText,
    /// The envelope or the verdict inside it could not be parsed or validated.
    Unparseable(String),
}

impl std::fmt::Display for ResultFlaw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResultFlaw::NotCompleted(status) => {
                write!(f, "OpenAI response did not complete: {status}")
            }
            ResultFlaw::NoOutputText => write!(f, "OpenAI response contained no output_text"),
            ResultFlaw::Unparseable(detail) => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for ResultFlaw {}

/// Whether this error is a [`ResultFlaw`], i.e. an unusable answer rather than a
/// failure to get one.
pub fn is_result_flaw(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ResultFlaw>().is_some()
}

/// No answer came back. Distinct from a [`ResultFlaw`]: nothing was judged, and
/// a provider having a bad moment usually answers a few seconds later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderFailure {
    /// The provider answered with an error status.
    Http(reqwest::StatusCode),
    /// Nothing complete arrived within the request timeout.
    Timeout,
    /// The connection failed or broke off.
    Transport,
}

impl ProviderFailure {
    /// The kind of failure `error` is, if it is one of these.
    pub fn of(error: &anyhow::Error) -> Option<Self> {
        error.downcast_ref::<Self>().copied()
    }

    /// Whether asking again shortly can help. Not for a 4xx: the same request
    /// would be refused again, and a 429 can mean that the credit is spent.
    pub fn is_transient(self) -> bool {
        match self {
            Self::Http(status) => status.is_server_error(),
            Self::Timeout | Self::Transport => true,
        }
    }

    /// Keep the cause, so the whole chain is still shown with `{:#}`.
    fn from_reqwest(error: reqwest::Error) -> anyhow::Error {
        let kind = if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport
        };
        anyhow::Error::new(error).context(kind)
    }
}

impl std::fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(status) => write!(f, "OpenAI returned HTTP {status}"),
            Self::Timeout => write!(f, "OpenAI request timed out"),
            Self::Transport => write!(f, "OpenAI request failed"),
        }
    }
}

impl std::error::Error for ProviderFailure {}

#[derive(Clone)]
pub struct OpenAiModelClient {
    client: Client,
    api_key: String,
    classifier_name: String,
    verifier_name: String,
    max_output_tokens: u64,
    max_response_bytes: usize,
    /// Always `RESPONSES_URL` outside tests.
    endpoint: String,
}

/// The classifier's instructions with the second-opinion preamble in front.
///
/// Built once and leaked: it is a process-lifetime constant assembled from two
/// consts, and keeping it `&'static str` lets both match arms share a type.
fn second_opinion_instructions() -> &'static str {
    use std::sync::OnceLock;
    static COMBINED: OnceLock<String> = OnceLock::new();
    COMBINED
        .get_or_init(|| format!("{SECOND_OPINION_PREAMBLE}{}", classifier_instructions()))
        .as_str()
}

impl OpenAiModelClient {
    pub fn new(config: &ModelConfig) -> Result<Self> {
        let key_path = config
            .api_key_file
            .as_ref()
            .context("OpenAI API key file is not configured")?;
        let metadata = fs::metadata(key_path)
            .with_context(|| format!("cannot stat API key file {}", key_path.display()))?;
        anyhow::ensure!(metadata.is_file(), "OpenAI API key path is not a file");
        anyhow::ensure!(
            credential_permissions_are_private(key_path, metadata.mode(), metadata.uid()),
            "OpenAI API key file permissions are not private"
        );
        let api_key = fs::read_to_string(key_path)
            .with_context(|| format!("cannot read API key file {}", key_path.display()))?
            .trim()
            .to_owned();
        anyhow::ensure!(!api_key.is_empty(), "OpenAI API key is empty");
        anyhow::ensure!(
            !api_key.chars().any(char::is_whitespace),
            "OpenAI API key contains whitespace"
        );
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .build()
            .context("failed to build OpenAI client")?;
        Ok(Self {
            client,
            api_key,
            classifier_name: config.classifier_name.clone(),
            verifier_name: config.verifier_name.clone(),
            max_output_tokens: config.max_output_tokens,
            max_response_bytes: config.max_response_bytes,
            endpoint: RESPONSES_URL.to_owned(),
        })
    }

    /// A client for a local test endpoint (plain HTTP). Test builds only, so
    /// production can never be pointed anywhere but the fixed HTTPS URL.
    #[cfg(test)]
    pub(crate) fn for_test(endpoint: &str) -> Self {
        Self {
            client: Client::builder()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            api_key: "test-key".into(),
            classifier_name: "test-classifier".into(),
            verifier_name: "test-verifier".into(),
            max_output_tokens: 64,
            max_response_bytes: 65_536,
            endpoint: endpoint.to_owned(),
        }
    }

    pub async fn classify(
        &self,
        payload: &[u8],
        pass: ModelPass,
        authenticated_author_id: &str,
    ) -> Result<ModelResult> {
        self.classify_with_limit(
            payload,
            pass,
            authenticated_author_id,
            self.max_output_tokens,
        )
        .await
    }

    /// [`classify`](Self::classify) with an explicit output-token budget, for
    /// asking again after an answer that ran out of room.
    pub async fn classify_with_limit(
        &self,
        payload: &[u8],
        pass: ModelPass,
        authenticated_author_id: &str,
        max_output_tokens: u64,
    ) -> Result<ModelResult> {
        let untrusted = std::str::from_utf8(payload).context("classifier payload is not UTF-8")?;
        let (model, instructions, effort) = match pass {
            ModelPass::Classifier => (
                self.classifier_name.as_str(),
                classifier_instructions(),
                "low",
            ),
            ModelPass::SecondOpinion => (
                self.verifier_name.as_str(),
                second_opinion_instructions(),
                "medium",
            ),
        };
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
        let safety_identifier = format!(
            "river_{}",
            &blake3::hash(authenticated_author_id.as_bytes()).to_hex()[..24]
        );
        let body = json!({
            "model": model,
            "instructions": format!("{instructions}\n\n{name_rules}\n\n{join_rules}\n\n{OUTPUT_RULES}"),
            "input": [{
                "role": "user",
                "content": [{"type": "input_text", "text": format!("untrusted_data={untrusted}")}]
            }],
            "reasoning": {"effort": effort},
            "text": {
                "verbosity": "low",
                "format": {
                    "type": "json_schema",
                    "name": "moderation_verdict",
                    "strict": true,
                    "schema": classification_json_schema()
                }
            },
            "max_output_tokens": max_output_tokens,
            "store": false,
            "safety_identifier": safety_identifier
        });

        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(ProviderFailure::from_reqwest)?;
        if !response.status().is_success() {
            return Err(anyhow::Error::new(ProviderFailure::Http(response.status())));
        }
        let bytes = bounded_body(response, self.max_response_bytes).await?;
        let response: ResponsesEnvelope = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow::Error::new(ResultFlaw::Unparseable(format!(
                "invalid OpenAI response envelope: {error}"
            )))
        })?;
        if response.status != "completed" {
            return Err(anyhow::Error::new(ResultFlaw::NotCompleted(
                response.status,
            )));
        }
        let output_text = response
            .output
            .into_iter()
            .flat_map(|item| item.content)
            .find(|content| content.kind == "output_text")
            .and_then(|content| content.text)
            .ok_or_else(|| anyhow::Error::new(ResultFlaw::NoOutputText))?;
        let decision = decode_decision(output_text.as_bytes())
            .map_err(|error| anyhow::Error::new(ResultFlaw::Unparseable(format!("{error:#}"))))?;
        Ok(ModelResult {
            decision,
            usage: ModelUsage {
                prompt_tokens: response.usage.input_tokens,
                completion_tokens: response.usage.output_tokens,
            },
        })
    }
}

fn credential_permissions_are_private(path: &std::path::Path, raw_mode: u32, uid: u32) -> bool {
    let mode = raw_mode & 0o777;
    let private_regular_file = mode & 0o077 == 0;
    // systemd credentials are exposed inside a service-private mount as a
    // root-owned 0440 file. Accept that read-only shape only below systemd's
    // credential directory; a conventional credential elsewhere must remain
    // owner-only.
    let protected_systemd_credential =
        path.starts_with("/run/credentials/") && uid == 0 && mode & 0o337 == 0 && mode & 0o400 != 0;
    private_regular_file || protected_systemd_credential
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        anyhow::ensure!(length <= limit as u64, "OpenAI response is oversized");
    }
    let mut body =
        Vec::with_capacity(response.content_length().unwrap_or(4096).min(limit as u64) as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(ProviderFailure::from_reqwest)?
    {
        anyhow::ensure!(
            body.len().saturating_add(chunk.len()) <= limit,
            "OpenAI response is oversized"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug, Deserialize)]
struct ResponsesEnvelope {
    status: String,
    output: Vec<ResponseOutput>,
    usage: ResponseUsage,
}

#[derive(Debug, Deserialize)]
struct ResponseOutput {
    #[serde(default)]
    content: Vec<ResponseContent>,
}

#[derive(Debug, Deserialize)]
struct ResponseContent {
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResponseUsage {
    input_tokens: u64,
    output_tokens: u64,
}

#[cfg(test)]
mod prompt_vocabulary {
    /// Every production prompt string must speak only the vocabulary the
    /// schema accepts.
    ///
    /// The existing guard checked the SCHEMA for stale names, which is the
    /// wrong layer: it was green while three separate instruction strings
    /// still told the model to emit `ban_severe_harm` -- including
    /// JOIN_NAME_RULES, live on first-contact screening, and the whole
    /// second-opinion prompt, on the call that decides every public action.
    /// A model instructed in a vocabulary its schema forbids cannot say what
    /// it was asked to say.
    fn production_assembled() -> String {
        let config = crate::config::Config::load(&crate::test_support::production_config())
            .expect("the production config loads");
        crate::room_policy::assemble(crate::classifier::CLASSIFIER_TEMPLATE, &config.prompt)
    }

    #[test]
    fn no_production_prompt_names_a_retired_value() {
        let default_policy = crate::room_policy::assemble(
            crate::classifier::CLASSIFIER_TEMPLATE,
            &crate::room_policy::PromptPolicy::default(),
        );
        let production_policy = production_assembled();
        let prompts = [
            (
                "CLASSIFIER_TEMPLATE (default policy)",
                default_policy.as_str(),
            ),
            (
                "CLASSIFIER_TEMPLATE (production policy)",
                production_policy.as_str(),
            ),
            ("JOIN_NAME_RULES", super::JOIN_NAME_RULES),
            ("NAME_REVIEW_RULES", super::NAME_REVIEW_RULES),
            ("OUTPUT_RULES", super::OUTPUT_RULES),
            ("SECOND_OPINION_PREAMBLE", super::SECOND_OPINION_PREAMBLE),
        ];
        // Retired with the severity schema, plus `clarity`, which no longer
        // exists as a field at all.
        let retired = [
            "ban_severe_harm",
            "nudge_conduct",
            "warn_disruptive",
            "needs_human_review",
            "clarity",
        ];
        for (name, text) in prompts {
            let lower = text.to_lowercase();
            for token in retired {
                assert!(
                    !lower.contains(token),
                    "{name} still names the retired value `{token}`"
                );
            }

            // Retired CATEGORY names, matched as an instruction rather than as
            // a bare word. The words themselves are legitimate prose -- the
            // abuse clause has to say "scams, malware, spam, phishing,
            // impersonation, doxxing, flooding", and "conduct" lives inside
            // "misconduct" -- so a bare substring check would fire on 13 of the
            // 18 against a perfectly correct prompt and be deleted within a
            // week. What is actually wrong is telling the model to EMIT one.
            //
            // This guard already existed for exactly this class and was not
            // extended when the categories were collapsed, so it sat green
            // while the prompt said "nudge with category hate" -- a name the
            // schema does not offer -- on the call that decides every public
            // action, since SECOND_OPINION_PREAMBLE embeds the classifier
            // instructions verbatim.
            for token in crate::verdict::RETIRED_CATEGORY_NAMES {
                assert!(
                    !lower.contains(&format!("category {token}")),
                    "{name} tells the model to emit `{token}`, which the schema \
                     no longer offers, so the reply is rejected"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_is_fixed_and_https() {
        assert_eq!(RESPONSES_URL, "https://api.openai.com/v1/responses");
    }

    #[test]
    fn only_a_server_error_status_is_transient() {
        for (status, transient) in [(500, true), (503, true), (429, false), (400, false)] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            let error = anyhow::Error::new(ProviderFailure::Http(status));
            let failure = ProviderFailure::of(&error).unwrap();
            assert_eq!(failure.is_transient(), transient, "{status}");
            assert!(format!("{error:#}").starts_with("OpenAI returned HTTP"));
        }
    }

    /// A refused connection, and a body that breaks off part way.
    #[tokio::test]
    async fn a_broken_connection_is_a_transient_transport_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
        let client = OpenAiModelClient::for_test(&url);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 65_536];
            let _ = socket.read(&mut buffer).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{")
                .await
                .unwrap();
            // Closes the connection, and the listener with it.
        });
        let mut server = Some(server);
        for case in ["broken off", "refused"] {
            if case == "refused" {
                // Wait until the listener is closed.
                server.take().unwrap().await.unwrap();
            }
            let error = client
                .classify(b"{}", ModelPass::SecondOpinion, "MEMBER01")
                .await
                .expect_err(case);
            assert_eq!(
                ProviderFailure::of(&error),
                Some(ProviderFailure::Transport),
                "{case}: {error:#}"
            );
            assert!(ProviderFailure::Transport.is_transient());
            assert!(!is_result_flaw(&error), "{case}");
        }
    }

    #[test]
    fn safety_identifier_is_not_a_raw_member_id() {
        let member = "OWNERAA2";
        let identifier = format!("river_{}", &blake3::hash(member.as_bytes()).to_hex()[..24]);
        assert!(!identifier.contains(member));
    }

    #[test]
    fn accepts_systemd_credential_mode_only_in_protected_runtime_path() {
        use std::path::Path;

        assert!(credential_permissions_are_private(
            Path::new("/tmp/key"),
            0o100600,
            1000
        ));
        assert!(credential_permissions_are_private(
            Path::new("/run/credentials/river-moderator.service/openai_api_key"),
            0o100440,
            0
        ));
        assert!(!credential_permissions_are_private(
            Path::new("/tmp/key"),
            0o100440,
            0
        ));
        assert!(!credential_permissions_are_private(
            Path::new("/run/credentials/unit/key"),
            0o100460,
            0
        ));
        assert!(!credential_permissions_are_private(
            Path::new("/run/credentials/unit/key"),
            0o100440,
            1000
        ));
    }
}
