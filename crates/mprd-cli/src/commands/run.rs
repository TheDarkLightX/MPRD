//! `mprd run` command implementation

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::load_config;
use mprd_core::hash::{hash_candidate, hash_state};
use mprd_core::{
    CandidateAction, DefaultSelector, Hash32, RuleVerdict, Score, Selector, StateRef,
    StateSnapshot, Value,
};

fn json_number_to_value(n: &serde_json::Number) -> Option<Value> {
    let Some(i) = n.as_i64() else {
        return n.as_u64().map(Value::UInt);
    };

    if i < 0 {
        return Some(Value::Int(i));
    }

    n.as_u64().map(Value::UInt)
}

fn json_to_value(v: serde_json::Value) -> Option<Value> {
    match v {
        serde_json::Value::Bool(b) => Some(Value::Bool(b)),
        serde_json::Value::Number(n) => json_number_to_value(&n),
        serde_json::Value::String(s) => Some(Value::String(s)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    policy_hex: String,
    state_path: PathBuf,
    candidates_path: PathBuf,
    execute: bool,
    format: String,
    decision_out: Option<PathBuf>,
    outbox: Option<PathBuf>,
    materialize: Option<PathBuf>,
    insecure_demo: bool,
    config_path: Option<PathBuf>,
) -> Result<()> {
    if !matches!(format.as_str(), "json" | "human") {
        anyhow::bail!("expected --format json or human");
    }
    if !insecure_demo {
        use mprd_adapters::dispatch::{dispatch, Delivery, Proposal, Workflow};
        use mprd_core::tau::{dispatch_policy_hash, TauPolicyEngine};
        if decision_out.is_some() {
            anyhow::bail!(
                "--decision-out is for the legacy demo. Use --format json for local dispatch"
            );
        }
        if policy_hex != "dispatch-v1" && policy_hex != hex::encode(dispatch_policy_hash().0) {
            anyhow::bail!(
                "Unknown local policy. Use dispatch-v1 or pin {}",
                hex::encode(dispatch_policy_hash().0)
            );
        }
        let delivery = if execute {
            let outbox = outbox
                .as_deref()
                .context("--execute requires --outbox DIR")?;
            match materialize.as_deref() {
                Some(directory) => Delivery::Materialize { outbox, directory },
                None => Delivery::Publish(outbox),
            }
        } else {
            Delivery::Preview(outbox.as_deref())
        };
        let configured = if let Some(path) = config_path {
            if !path.is_file() {
                anyhow::bail!("config file not found");
            }
            let config = load_config(Some(path))?;
            if config.mode != "local" {
                anyhow::bail!(
                    "run supports local dispatch only. Use serve for registry-bound execution"
                );
            }
            config.tau_binary
        } else {
            None
        };
        let binary = std::env::var("TAU_BIN")
            .ok()
            .or(configured)
            .unwrap_or_else(|| "tau".to_owned());
        let state: Workflow = read_json(&state_path)?;
        let proposals: Vec<Proposal> = read_json(&candidates_path)?;
        let result = dispatch(&state, &proposals, &TauPolicyEngine::new(binary), delivery)?;
        if format == "json" {
            println!("{}", serde_json::to_string(&result)?);
        } else {
            println!(
                "{} step {} — {} [{}] {} (score {})",
                result.item.workflow,
                result.item.step,
                result.status,
                result.item.chosen_index,
                result.item.label,
                result.item.score
            );
            println!("Item hash  {}", result.item_hash);
            if execute {
                let (root, ext) = if let Some(dir) = materialize {
                    (dir, "txt")
                } else {
                    (outbox.context("missing outbox")?, "json")
                };
                println!(
                    "Path  {}",
                    root.join(result.item.workflow)
                        .join(format!("{}.{}", result.item.step, ext))
                        .display()
                );
            }
        }
        return Ok(());
    }
    if execute || outbox.is_some() {
        anyhow::bail!("--insecure-demo cannot execute or write an outbox");
    }

    // Parse policy hash
    let hash_bytes = hex::decode(&policy_hex).context("Invalid policy hash hex")?;
    if hash_bytes.len() != 32 {
        anyhow::bail!("Policy hash must be 32 bytes (64 hex characters)");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash_bytes);
    let policy_hash = Hash32(arr);

    // Load state
    let state_json = fs::read_to_string(&state_path)
        .with_context(|| format!("Failed to read state file: {}", state_path.display()))?;
    let state_fields: HashMap<String, serde_json::Value> =
        serde_json::from_str(&state_json).context("Failed to parse state JSON")?;

    let fields: HashMap<String, Value> = state_fields
        .into_iter()
        .filter_map(|(key, value)| json_to_value(value).map(|v| (key, v)))
        .collect();

    let state = StateSnapshot {
        fields,
        policy_inputs: HashMap::new(),
        state_hash: Hash32([0u8; 32]),
        state_ref: StateRef::unknown(),
    };

    let mut state = state;
    state.state_hash = hash_state(&state);

    // Load candidates
    let candidates_json = fs::read_to_string(&candidates_path).with_context(|| {
        format!(
            "Failed to read candidates file: {}",
            candidates_path.display()
        )
    })?;

    #[derive(serde::Deserialize)]
    struct CandidateInput {
        action_type: String,
        params: HashMap<String, serde_json::Value>,
        score: i64,
    }

    let candidate_inputs: Vec<CandidateInput> =
        serde_json::from_str(&candidates_json).context("Failed to parse candidates JSON")?;

    let candidates: Vec<CandidateAction> = candidate_inputs
        .into_iter()
        .map(|c| {
            let params: HashMap<String, Value> = c
                .params
                .into_iter()
                .filter_map(|(key, value)| json_to_value(value).map(|v| (key, v)))
                .collect();

            let mut candidate = CandidateAction {
                action_type: c.action_type,
                params,
                score: Score(c.score),
                candidate_hash: Hash32([0u8; 32]),
            };
            candidate.candidate_hash = hash_candidate(&candidate);
            candidate
        })
        .collect();

    if format == "human" {
        println!("🚀 MPRD Pipeline");
        println!();
        println!("   Policy: {}", policy_hex);
        println!("   State fields: {}", state.fields.len());
        println!("   Candidates: {}", candidates.len());
        println!();
    }

    // Legacy export for demonstration only. This path cannot reach an executor.
    let verdicts: Vec<RuleVerdict> = candidates
        .iter()
        .map(|_| RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        })
        .collect();

    // Run selector
    let selector = DefaultSelector;
    let decision = selector
        .select(&policy_hash, &state, &candidates, &verdicts)
        .context("Selector failed")?;

    if format == "json" {
        println!(
            "{}",
            serde_json::json!({
                "chosen_index": decision.chosen_index,
                "chosen_action_type": decision.chosen_action.action_type,
                "chosen_action_score": decision.chosen_action.score.0,
                "policy_hash": policy_hex,
                "execute": execute,
            })
        );
    } else {
        println!("📊 Decision");
        println!();
        println!(
            "   Chosen: [{}] {} (score: {})",
            decision.chosen_index,
            decision.chosen_action.action_type,
            decision.chosen_action.score.0
        );
        println!();

        println!("Insecure demo. No action was executed.");
    }

    // Write decision to file if --decision-out is provided
    if let Some(ref out_path) = decision_out {
        let decision_json = serde_json::json!({
            "chosen_index": decision.chosen_index,
            "action_type": decision.chosen_action.action_type,
            "params": decision.chosen_action.params,
            "score": decision.chosen_action.score.0,
            "candidate_hash": hex::encode(decision.chosen_action.candidate_hash.0),
            "policy_hash": policy_hex,
            "state_hash": hex::encode(state.state_hash.0),
        });
        std::fs::write(out_path, serde_json::to_string_pretty(&decision_json)?)
            .with_context(|| format!("Failed to write decision to {}", out_path.display()))?;
        if format == "human" {
            println!("📄 Decision written to: {}", out_path.display());
        }
    }

    Ok(())
}

// Bounded before parsing. The canonical state and action limits are checked
// separately by the pipeline after JSON string unescaping.
fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    const LIMIT: u64 = 1024 * 1024;
    let mut data = Vec::new();
    fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT {
        anyhow::bail!("input exceeds 1 MiB");
    }
    serde_json::from_slice(&data).with_context(|| format!("invalid JSON in {}", path.display()))
}
