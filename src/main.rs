use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use river_moderator::{
    budget::BudgetLedger,
    config::{Config, ModelProvider, ModelRole},
    local_model::LocalModelClient,
    membership::MemberRegistry,
    model::{ModelPass, ModelResult},
    openai_model::OpenAiModelClient,
    runtime::run_moderator,
    verdict::{Action, Category},
};
use serde::Deserialize;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, default_value = "/etc/river-moderator/config.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate configuration without reading credentials or contacting River.
    CheckConfig,
    /// Print current persistent budget counters.
    BudgetStatus,
    /// Run real-time classification and the actions enabled by the configured mode.
    Run,
    /// Explicitly mark a newline-delimited current roster as pre-existing.
    /// These are recorded by member-id label; a label is adopted by a full key
    /// only if the room lists it under exactly one key in the snapshot, and
    /// by one key only (see `extend-snapshot`).
    BootstrapMembers { member_ids_file: PathBuf },
    /// Add to the adoption snapshot, from the room's current roster, the labels
    /// it does not have yet. Prints each pair; writes only with --yes. Run with
    /// the daemon stopped.
    ExtendSnapshot {
        /// Write the pairs. Without it the command only prints what it would add.
        #[arg(long)]
        yes: bool,
    },
    /// Evaluate the configured local model against a JSON fixture.
    Evaluate { fixture: PathBuf },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "river_moderator=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let config = Config::load(&cli.config)
        .with_context(|| format!("failed to load {}", cli.config.display()))?;

    river_moderator::room_policy::install(config.prompt.clone());
    if !config.prompt_present {
        let enforcing = config.service.mode == river_moderator::config::Mode::Enforce
            && matches!(cli.command, Command::Run);
        let message = "the configuration has no [prompt] section, so the GENERIC prompt policy runs \
                       (not your room's). Add [prompt] to the config BEFORE installing a binary that \
                       reads it";
        if enforcing || matches!(cli.command, Command::CheckConfig) {
            eprintln!("WARNING: {message}");
        }
        tracing::warn!("{message}");
    }
    tracing::info!(
        prompt_hash = %river_moderator::room_policy::prompt_hash(),
        bot_name = %config.prompt.bot_name,
        "classifier prompt assembled"
    );

    match cli.command {
        Command::CheckConfig => {
            config.validate()?;
            println!("configuration is valid (mode: {:?})", config.service.mode);
        }
        Command::BudgetStatus => {
            config.validate()?;
            let ledger = BudgetLedger::open(&config.service.state_database)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&ledger.status_all(chrono::Utc::now())?)?
            );
        }
        Command::Run => {
            config.validate()?;
            run_moderator(config).await?;
        }
        Command::BootstrapMembers { member_ids_file } => {
            config.validate()?;
            let text = std::fs::read_to_string(&member_ids_file).with_context(|| {
                format!("failed to read member roster {}", member_ids_file.display())
            })?;
            let mut members: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            members.sort();
            members.dedup();
            anyhow::ensure!(!members.is_empty(), "member roster is empty");
            anyhow::ensure!(
                members.iter().all(|member| {
                    member.len() == 8
                        && member
                            .chars()
                            .all(|ch| ch.is_ascii_uppercase() || ('2'..='7').contains(&ch))
                }),
                "member roster contains a non-canonical River member ID"
            );
            let registry = MemberRegistry::open(&config.service.state_database)?;
            let count = registry.bootstrap_room(
                &config.room.owner_verifying_key,
                members,
                chrono::Utc::now(),
            )?;
            println!("bootstrapped {count} existing member(s)");
        }
        Command::ExtendSnapshot { yes } => {
            config.validate()?;
            let roster = river_moderator::river_action::fetch_roster(
                &config.river,
                &config.room.owner_verifying_key,
            )
            .await?;
            let registry = MemberRegistry::open(&config.service.state_database)?;
            let owner = &config.room.owner_verifying_key;
            let missing = registry.snapshot_missing(owner, roster.snapshot_pairs())?;
            for (label, key) in &missing {
                println!(
                    "{} {label} -> {key}",
                    if yes { "adding" } else { "would add" }
                );
            }
            if yes {
                let added = registry.extend_snapshot(owner, missing)?;
                println!("added {added} label(s) to the adoption snapshot");
            } else {
                println!(
                    "{} label(s) would be added; rerun with --yes to write",
                    missing.len()
                );
            }
        }
        Command::Evaluate { fixture } => evaluate(&config, &fixture).await?,
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalCase {
    name: String,
    payload: serde_json::Value,
    acceptable_actions: Vec<Action>,
    acceptable_categories: Vec<Category>,
}

/// Directories the running service owns. `evaluate` is refused access to all of
/// them; see [`refuse_service_owned_paths`].
const SERVICE_STATE_DIR: &str = "/var/lib/river-moderator";
const SERVICE_CREDENTIAL_DIRS: [&str; 2] =
    ["/run/credentials/", "/etc/river-moderator/credentials/"];

/// Measurement must not run against the things the live service owns.
///
/// An evaluation run that spends the production account's budget can take the
/// room offline, so `evaluate` must not use the production credential, state
/// database or audit logs.
///
/// This refuses all three. It is deliberately a rule about DIRECTORIES the
/// service owns rather than a list of individual files, so a new production path
/// is covered without anyone remembering to add it here.
///
/// It is NOT sufficient on its own, and must not be mistaken for the guard that
/// makes this safe. Two ways past it, both known and neither closed here:
/// the config's own header told operators to copy the production key to `/tmp`
/// and point `api_key_file` at the copy, which no path check can see through;
/// and `starts_with` compares the configured path literally, so a path pointing
/// at a symlink or bind mount that RESOLVES into one of these directories is
/// not caught either. Both need deliberate operator action, unlike the
/// copy-the-key procedure that used to be written down as the normal way to do
/// this. The ceiling that actually bounds a runaway is the budget ledger below;
/// this check only removes the foot-gun that was loaded by default.
fn refuse_service_owned_paths(config: &Config) -> anyhow::Result<()> {
    if let Some(key) = config.model.api_key_file.as_ref() {
        for dir in SERVICE_CREDENTIAL_DIRS {
            anyhow::ensure!(
                !key.starts_with(dir),
                "refusing to evaluate with {}: that is the live service's credential, and \
                 spending it to zero takes the room offline. Use a separate key \
                 with its own provider-side cap.",
                key.display()
            );
        }
    }
    for (label, path) in [
        ("state database", &config.service.state_database),
        ("ban audit", &config.audit.path),
        ("decision audit", &config.audit.decision_path),
    ] {
        anyhow::ensure!(
            !path.starts_with(SERVICE_STATE_DIR),
            "refusing to evaluate against the live service's {label} at {}: evaluation would \
             contend for its lock or write into production records. Point it at a scratch path.",
            path.display()
        );
    }
    Ok(())
}

/// Spend an evaluation call through the SAME ledger production uses.
///
/// This is the ceiling that actually bounds a runaway measurement, and the only
/// part of the spend guard that survives someone copying the production key to
/// a scratch path, which is what the old eval config told them to do.
///
/// On a FAILED call the reservation is deliberately left standing at its
/// worst-case amount rather than released. A guard whose job is to stop runaway
/// spend should err toward stopping sooner, and a run that is failing calls is
/// exactly when it should not be able to keep drawing. It is also honest about
/// what we know: a failed request may still have been billed.
async fn metered_classify(
    config: &Config,
    budgets: &BudgetLedger,
    model: &ConfiguredModel,
    payload: &[u8],
    pass: ModelPass,
    case_name: &str,
) -> anyhow::Result<ModelResult> {
    let role = match pass {
        ModelPass::Classifier => ModelRole::Classifier,
        ModelPass::SecondOpinion => ModelRole::Verifier,
    };
    // Unique per call INCLUDING across re-runs against a persistent eval ledger,
    // or the second run would be refused as a duplicate request rather than
    // measured.
    let request_id = format!(
        "eval:{}",
        blake3::hash(
            format!(
                "{case_name}:{pass:?}:{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or_default()
            )
            .as_bytes()
        )
        .to_hex()[..24]
            .to_owned()
    );
    river_moderator::runtime::reserve(
        config,
        budgets,
        &request_id,
        "evaluation-fixture",
        payload.len(),
        role,
    )
    .context("evaluation budget refused this call; raise the cap or lower the fixture")?;
    let result = model.classify(payload, pass, "evaluation-fixture").await;
    if let Ok(ref ok) = result {
        river_moderator::runtime::reconcile(config, budgets, &request_id, ok, role)?;
    }
    result
}

async fn evaluate(config: &Config, fixture: &PathBuf) -> anyhow::Result<()> {
    config.validate()?;
    refuse_service_owned_paths(config)?;
    let cases: Vec<EvalCase> = serde_json::from_slice(
        &std::fs::read(fixture).with_context(|| format!("failed to read {}", fixture.display()))?,
    )
    .context("invalid evaluation fixture")?;
    anyhow::ensure!(!cases.is_empty(), "evaluation fixture is empty");
    let model = ConfiguredModel::new(config)?;
    model.health().await?;
    // Its own ledger, at the scratch path the guard above insisted on, so an
    // eval run is bounded by `limits` exactly as production is.
    // Create the scratch directory rather than failing on a missing parent. The
    // documented eval path now points at a scratch location that does not exist
    // yet, and a first run that dies on ENOENT is how someone ends up reverting
    // to the old config that pointed at production.
    if let Some(parent) = config.service.state_database.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create evaluation scratch dir {}",
                parent.display()
            )
        })?;
    }
    let budgets = BudgetLedger::open(&config.service.state_database)
        .context("failed to open the evaluation budget ledger")?;
    let mut passed = 0usize;
    for case in &cases {
        let payload = serde_json::to_vec(&case.payload)?;
        anyhow::ensure!(
            payload.len() <= config.model.max_input_bytes as usize,
            "fixture case {} exceeds model input limit",
            case.name
        );
        let started = std::time::Instant::now();
        let result = metered_classify(
            config,
            &budgets,
            &model,
            &payload,
            ModelPass::Classifier,
            &case.name,
        )
        .await;
        let elapsed_ms = started.elapsed().as_millis();
        match result {
            Ok(result) => {
                let mut ok = case.acceptable_actions.contains(&result.decision.action)
                    && case
                        .acceptable_categories
                        .contains(&result.decision.category);
                // The second opinion runs on any PUBLIC action, matching the
                // runtime -- and it REPLACES the first, so the case passes or
                // fails on the second model's answer, not on agreement.
                let verifier = if result.decision.action.is_public() {
                    match metered_classify(
                        config,
                        &budgets,
                        &model,
                        &payload,
                        ModelPass::SecondOpinion,
                        &case.name,
                    )
                    .await
                    {
                        Ok(verification) => {
                            ok = case
                                .acceptable_actions
                                .contains(&verification.decision.action)
                                && case
                                    .acceptable_categories
                                    .contains(&verification.decision.category);
                            Some(serde_json::json!({
                                "action": verification.decision.action,
                                "category": verification.decision.category,
                                "reason": verification.decision.reason,
                                "prompt_tokens": verification.usage.prompt_tokens,
                                "completion_tokens": verification.usage.completion_tokens,
                            }))
                        }
                        Err(error) => {
                            ok = false;
                            Some(serde_json::json!({"error": format!("{error:#}")}))
                        }
                    }
                } else {
                    None
                };
                if ok {
                    passed += 1;
                }
                println!(
                    "{}",
                    serde_json::json!({
                        "case": case.name,
                        "ok": ok,
                        "action": result.decision.action,
                        "category": result.decision.category,
                        "reason": result.decision.reason,
                        "prompt_tokens": result.usage.prompt_tokens,
                        "completion_tokens": result.usage.completion_tokens,
                        "elapsed_ms": elapsed_ms,
                        "second_opinion": verifier,
                    })
                );
            }
            Err(error) => println!(
                "{}",
                serde_json::json!({
                    "case": case.name,
                    "ok": false,
                    "error": format!("{error:#}"),
                    "elapsed_ms": elapsed_ms,
                })
            ),
        }
    }
    println!("evaluation: {passed}/{} passed", cases.len());
    anyhow::ensure!(passed == cases.len(), "local model failed evaluation gate");
    Ok(())
}

enum ConfiguredModel {
    Local(LocalModelClient),
    OpenAi(OpenAiModelClient),
}

impl ConfiguredModel {
    fn new(config: &Config) -> anyhow::Result<Self> {
        match config.model.provider {
            ModelProvider::Local => Ok(Self::Local(LocalModelClient::new(&config.model)?)),
            ModelProvider::OpenAi => Ok(Self::OpenAi(OpenAiModelClient::new(&config.model)?)),
        }
    }

    async fn health(&self) -> anyhow::Result<()> {
        match self {
            Self::Local(client) => client.health().await,
            Self::OpenAi(_) => Ok(()),
        }
    }

    async fn classify(
        &self,
        payload: &[u8],
        pass: ModelPass,
        authenticated_author_id: &str,
    ) -> anyhow::Result<ModelResult> {
        match self {
            Self::Local(client) => client.classify(payload, pass).await,
            Self::OpenAi(client) => {
                client
                    .classify(payload, pass, authenticated_author_id)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests {
    use super::*;

    fn load_eval_config(relative: &str) -> Config {
        let raw = std::fs::read_to_string(crate::test_support::tree_path(relative))
            .expect("the shipped eval config is readable");
        toml::from_str(&raw).expect("the shipped eval config parses")
    }

    fn shipped_eval_config() -> Config {
        load_eval_config("tests/config.synthetic.toml")
    }

    /// Every eval config this tree ships: the synthetic one always, and the
    /// maintainers' hosted-eval one when the tree has it.
    fn shipped_eval_configs() -> Vec<Config> {
        let mut configs = vec![shipped_eval_config()];
        if crate::test_support::present("tests/config.hosted-eval.toml") {
            configs.push(load_eval_config("tests/config.hosted-eval.toml"));
        }
        configs
    }

    /// The ledger must refuse a call BEFORE the model is reached.
    ///
    /// This is the PR's load-bearing claim, and until now nothing tested it: the
    /// other tests all exercise the path guard, which the code itself says is not
    /// the thing that bounds a runaway.
    ///
    /// The model here is a Local client pointed at a socket that does not exist,
    /// which is what makes the assertion sharp. If the budget denies, we never
    /// reach the socket and the error is about budget. If the budget does NOT
    /// deny, the call proceeds and fails on the missing socket instead, and the
    /// two are told apart by their message. A test that only asserted "is_err()"
    /// would pass either way and prove nothing.
    #[tokio::test]
    async fn the_ledger_refuses_before_the_model_is_reached() {
        let scratch =
            std::env::temp_dir().join(format!("river-moderator-eval-test-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).expect("scratch dir");

        let mut config = shipped_eval_config();
        config.model.provider = ModelProvider::Local;
        config.model.unix_socket = Some("/nonexistent/river-moderator-test.sock".into());
        // One micro-dollar: any real call costs more than this, so the very first
        // reservation must be refused.
        config.limits.daily_budget_microusd = 1;
        config.service.state_database = scratch.join("ledger.redb");

        let budgets = BudgetLedger::open(&config.service.state_database).expect("ledger opens");
        let model = ConfiguredModel::new(&config).expect("local client builds");
        let error = metered_classify(
            &config,
            &budgets,
            &model,
            b"{}",
            ModelPass::Classifier,
            "budget-denial",
        )
        .await
        .expect_err("a one-micro-dollar daily budget must refuse the call");

        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("budget"),
            "expected a budget refusal, got: {rendered}"
        );
        assert!(
            !rendered.contains("socket") && !rendered.contains("nonexistent"),
            "the call reached the model, so the ledger did NOT gate it: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// `evalguard.sh` must not teach the workflow that caused the outages.
    ///
    /// It is a second copy of the instructions, outside the config this PR
    /// sanitised, and a reviewer found it still carried both disproven claims:
    /// that `evaluate` never opens the ledger (now false), and that running it
    /// under sudo against the production config is "safe" (the reasoning behind
    /// two room outages). Stale instructions in a second place are how the first
    /// place gets quietly undone.
    ///
    /// The two phrases are forbidden outright, including in a quote that refutes
    /// them. This is a pin on two exact sentences, not a semantic check; what
    /// makes the script safe is `refuse_service_owned_paths` plus the ledger,
    /// which are code and do not depend on how the prose is phrased.
    #[test]
    fn evalguard_does_not_teach_the_disproven_shortcut() {
        if !crate::test_support::present("evalguard.sh") {
            return;
        }
        let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/evalguard.sh"))
            .expect("evalguard.sh is readable");
        assert!(
            !script.contains("against the production config is safe"),
            "evalguard.sh must not call running eval against the production config safe; \
             running eval against the production config can exhaust the shared account balance"
        );
        assert!(
            !script.contains("never opens BudgetLedger"),
            "evaluate DOES open a BudgetLedger now; evalguard.sh must not claim otherwise"
        );
    }

    /// The shipped eval config must not name anything the live service owns.
    ///
    /// If the shipped config is ever pointed at the production credential, state
    /// database or audit logs, this fails before an evaluation run can spend the
    /// service's budget.
    #[test]
    fn the_shipped_eval_config_names_nothing_the_service_owns() {
        for config in shipped_eval_configs() {
            refuse_service_owned_paths(&config)
                .expect("the shipped eval config must be safe to run as-is");
        }
    }

    /// The guard's whole purpose, stated as a test: the production credential is
    /// refused. Both credential directories, because the key is readable at one
    /// path inside the unit and a different path outside it.
    #[test]
    fn evaluating_with_the_service_credential_is_refused() {
        for key in [
            "/run/credentials/river-moderator.service/openai_api_key",
            "/etc/river-moderator/credentials/openai_api_key",
        ] {
            for mut config in shipped_eval_configs() {
                config.model.api_key_file = Some(key.into());
                let error = refuse_service_owned_paths(&config)
                    .expect_err("the live service's credential must be refused");
                assert!(
                    format!("{error:#}").contains("takes the room offline"),
                    "the refusal should say WHY, not just no: {error:#}"
                );
            }
        }
    }

    /// Evaluation must not contend for the running daemon's database lock, nor
    /// write measurement into the production audit records.
    #[test]
    fn evaluating_against_the_services_own_files_is_refused() {
        for base in shipped_eval_configs() {
            let mut state = base.clone();
            state.service.state_database = "/var/lib/river-moderator/state.redb".into();
            assert!(
                refuse_service_owned_paths(&state).is_err(),
                "the service's own state database must be refused"
            );

            let mut ban_audit = base.clone();
            ban_audit.audit.path = "/var/lib/river-moderator/ban-audit.jsonl".into();
            assert!(
                refuse_service_owned_paths(&ban_audit).is_err(),
                "the service's own ban audit must be refused"
            );

            let mut decisions = base.clone();
            decisions.audit.decision_path = "/var/lib/river-moderator/decision-audit.jsonl".into();
            assert!(
                refuse_service_owned_paths(&decisions).is_err(),
                "the service's own decision audit must be refused"
            );
        }
    }

    /// Every fixture under `tests/fixtures/` must deserialize into `Vec<EvalCase>`.
    ///
    /// `EvalCase` is `deny_unknown_fields` and its verdict/category enums are
    /// closed, so a typo in a fixture -- a misspelled case key, a verdict that is
    /// not in the schema, a trailing comma -- is a hard error here rather than a
    /// runtime failure minutes into a paid evaluation run. Nothing in the test
    /// suite touched `tests/fixtures/` before this, so a fixture edit could
    /// previously ship without anything checking that it even parsed.
    ///
    /// This is deliberately the whole contract: it is deterministic and offline.
    /// Gating CI on the model's actual verdicts would need a defined sample count
    /// and per-case pass-rate threshold, because the classifier is stochastic;
    /// that is a separate design question, not something to smuggle in here.
    #[test]
    fn every_fixture_parses_as_evaluation_cases() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut checked = 0usize;
        for entry in std::fs::read_dir(&dir).expect("tests/fixtures is readable") {
            let path = entry.expect("readable directory entry").path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let bytes = std::fs::read(&path).expect("fixture is readable");
            let cases: Vec<EvalCase> = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                panic!("{} is not a valid fixture: {error}", path.display())
            });
            assert!(!cases.is_empty(), "{} has no cases", path.display());
            for case in &cases {
                assert!(
                    !case.name.trim().is_empty(),
                    "{} has an unnamed case",
                    path.display()
                );
                assert!(
                    !case.acceptable_actions.is_empty(),
                    "{} case {} accepts no verdict, so it can never pass",
                    path.display(),
                    case.name
                );
                assert!(
                    !case.acceptable_categories.is_empty(),
                    "{} case {} accepts no category, so it can never pass",
                    path.display(),
                    case.name
                );
                assert!(
                    case.payload
                        .pointer("/untrusted_data/target_message/content")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|content| !content.is_empty()),
                    "{} case {} has no target message content",
                    path.display(),
                    case.name
                );
            }
            checked += 1;
        }
        assert!(checked > 0, "no fixtures found in {}", dir.display());
    }
}
