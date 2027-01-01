//! Local dispatch policy. Tau sees only operator facts, never proposal text.
//! The fixed contract has no temporal operators across frames. Equal input rows
//! can share one evaluation, but their action identities and scores stay separate.

use crate::{
    registry::TauSpec, CandidateAction, MprdError, PolicyEngine, PolicyHash, Result, RuleVerdict,
    StateSnapshot, Value, MAX_CANDIDATES,
};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

pub const DISPATCH_SPEC: &str = include_str!("../../../policies/execution/mprd_dispatch.tau");

pub fn dispatch_policy_hash() -> PolicyHash {
    TauSpec::new(DISPATCH_SPEC).policy_hash
}

#[derive(Clone)]
pub struct TauConfig {
    pub tau_binary: String,
    pub tau_timeout_ms: u64,
}

pub struct TauPolicyEngine {
    pub config: TauConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Row {
    risk: u64,
    cost: u64,
    approved: bool,
}

fn uint(state: &StateSnapshot, key: &str) -> Result<u64> {
    match state.fields.get(key) {
        Some(Value::UInt(v)) => Ok(*v),
        _ => Err(MprdError::InvalidInput(format!(
            "missing or invalid operator fact {key}"
        ))),
    }
}

pub const ENQUEUE: &str = "enqueue_v1";

/// Only this contract admits a local queue item. No path or executable is in the action.
pub fn queue_item(params: &HashMap<String, Value>) -> Result<(&str, &str)> {
    match (params.get("label"), params.get("payload")) {
        (Some(Value::String(label)), Some(Value::String(payload)))
            if params.len() == 2
                && !payload.is_empty()
                && !label.is_empty()
                && label.len() + "approved_".len() <= crate::validation::MAX_KEY_BYTES_V1
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && payload.len() <= crate::validation::MAX_STRING_BYTES_V1 =>
        {
            Ok((label, payload))
        }
        _ => Err(MprdError::InvalidInput("invalid queue item".into())),
    }
}

fn row(state: &StateSnapshot, candidate: &CandidateAction) -> Result<Row> {
    crate::validation::validate_candidate_action_v1(candidate)?;
    let (label, payload) = queue_item(&candidate.params)?;
    if candidate.action_type != ENQUEUE
        || state
            .policy_inputs
            .get(&format!("payload_{label}"))
            .map(Vec::as_slice)
            != Some(payload.as_bytes())
    {
        return Err(MprdError::InvalidInput(
            "action differs from operator catalog".into(),
        ));
    }
    let Some(Value::Bool(approved)) = state.fields.get(&format!("approved_{label}")) else {
        return Err(MprdError::InvalidInput(format!(
            "no operator approval record for {label}"
        )));
    };
    Ok(Row {
        risk: uint(state, &format!("risk_{label}"))?,
        cost: uint(state, &format!("cost_{label}"))?,
        approved: *approved,
    })
}

fn failed(e: impl std::fmt::Display) -> MprdError {
    MprdError::PolicyEvaluationFailed(format!("Tau dispatch: {e}"))
}

// Reject truncated, extra, malformed, reordered or semantically wrong verdicts.
// The independent integer calculation can veto Tau, never authorize on its own.
fn check_output(rows: &[Row], risk: u64, cost: u64, bytes: &[u8]) -> Result<Vec<bool>> {
    if bytes.len() != 2 * rows.len() {
        return Err(failed("unexpected output size"));
    }
    rows.iter()
        .zip(bytes.as_chunks::<2>().0)
        .enumerate()
        .map(|(index, (r, line))| {
            let allowed = match line {
                b"1\n" => true,
                b"0\n" => false,
                _ => return Err(failed("expected one Boolean per line")),
            };
            if allowed != (r.approved && r.risk <= risk && r.cost <= cost) {
                return Err(failed(format!("integer cross-check failed at row {index}")));
            }
            Ok(allowed)
        })
        .collect()
}

impl TauPolicyEngine {
    pub fn new(tau_binary: impl Into<String>) -> Self {
        Self {
            config: TauConfig {
                tau_binary: tau_binary.into(),
                tau_timeout_ms: 5000,
            },
        }
    }

    fn run(&self, rows: &[Row], risk: u64, cost: u64) -> Result<Vec<bool>> {
        let dir = tempfile::tempdir().map_err(failed)?;
        let root = dir.path();
        fs::create_dir(root.join("inputs")).map_err(failed)?;
        fs::create_dir(root.join("outputs")).map_err(failed)?;
        fs::write(root.join("dispatch.tau"), DISPATCH_SPEC).map_err(failed)?;
        let mut columns: [String; 5] = Default::default();
        for r in rows {
            for (col, v) in
                columns
                    .iter_mut()
                    .zip([r.risk, risk, r.cost, cost, u64::from(r.approved)])
            {
                col.push_str(&v.to_string());
                col.push('\n');
            }
        }
        for (key, col) in ["risk", "max_risk", "cost", "max_cost", "approved"]
            .into_iter()
            .zip(columns)
        {
            fs::write(root.join(format!("inputs/{key}.in")), col).map_err(failed)?;
        }
        let mut binary = std::path::PathBuf::from(&self.config.tau_binary);
        if binary.components().count() > 1 {
            binary = binary
                .canonicalize()
                .map_err(|e| failed(format!("could not start Tau 0.8.6: {e}")))?;
        }
        let mut child = Command::new(binary)
            .current_dir(root)
            .args(["-q", "-b", "false", "-S", "error", "dispatch.tau"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.join("diagnostics")).map_err(failed)?)
            .spawn()
            .map_err(|e| failed(format!("could not start Tau 0.8.6: {e}")))?;
        let timeout = Duration::from_millis(self.config.tau_timeout_ms);
        let status = match child.wait_timeout(timeout) {
            Ok(Some(status)) => status,
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(other
                    .err()
                    .map(failed)
                    .unwrap_or_else(|| failed(format!("timeout after {timeout:?}"))));
            }
        };
        let mut error = Vec::new();
        fs::File::open(root.join("diagnostics"))
            .map_err(failed)?
            .take(4096)
            .read_to_end(&mut error)
            .map_err(failed)?;
        if !status.success() || !error.is_empty() {
            return Err(failed(format!(
                "{status}: {}",
                String::from_utf8_lossy(&error)
            )));
        }
        let mut output = Vec::new();
        fs::File::open(root.join("outputs/allow.out"))
            .map_err(failed)?
            .take((2 * rows.len() + 1) as u64)
            .read_to_end(&mut output)
            .map_err(failed)?;
        check_output(rows, risk, cost, &output)
    }
}

impl PolicyEngine for TauPolicyEngine {
    fn evaluate(
        &self,
        policy: &PolicyHash,
        state: &StateSnapshot,
        candidates: &[CandidateAction],
    ) -> Result<Vec<RuleVerdict>> {
        if policy != &dispatch_policy_hash() {
            return Err(MprdError::InvalidInput(
                "Tau dispatch policy hash mismatch".into(),
            ));
        }
        if candidates.len() > MAX_CANDIDATES {
            return Err(MprdError::BoundedValueExceeded(
                "too many candidates for Tau".into(),
            ));
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let risk = uint(state, "max_risk")?;
        let cost = uint(state, "max_cost")?;
        let mut rows = Vec::new();
        let mut slots = HashMap::new();
        let mut indices = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let r = row(state, candidate)?;
            // All unapproved rows have the same answer under every pair of caps.
            // For an approved row both coordinates can be distinguished by a future cap.
            let key = r.approved.then_some((r.risk, r.cost));
            let index = *slots.entry(key).or_insert_with(|| {
                rows.push(r);
                rows.len() - 1
            });
            indices.push(index);
        }
        let bits = self.run(&rows, risk, cost)?;
        Ok(indices
            .into_iter()
            .map(|i| RuleVerdict {
                allowed: bits[i],
                reasons: if bits[i] {
                    vec![]
                } else {
                    vec!["dispatch_denied".into()]
                },
                limits: HashMap::new(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{components::SimpleStateProvider, Hash32, Score, StateProvider};

    #[test]
    fn exact_output_or_refusal() {
        let yes = Row {
            risk: u64::MAX,
            cost: 0,
            approved: true,
        };
        let rows = [
            yes,
            Row {
                approved: false,
                ..yes
            },
        ];
        assert_eq!(
            check_output(&rows, u64::MAX, 0, b"1\n0\n").unwrap(),
            [true, false]
        );
        for bad in [
            "",
            "1\n",
            "1\n0\n1\n",
            "0\n1\n",
            "1\n1\n",
            "T\n0\n",
            "1\n0?",
        ] {
            assert!(check_output(&rows, u64::MAX, 0, bad.as_bytes()).is_err());
        }
        assert!(check_output(&rows, u64::MAX - 1, 0, b"1\n0\n").is_err());
    }

    #[test]
    fn model_cannot_supply_limits_or_approval() {
        let state = SimpleStateProvider::new(HashMap::new()).snapshot().unwrap();
        let mut c = CandidateAction {
            action_type: "task".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([0; 32]),
        };
        assert!(row(&state, &c).is_err());
        c.params.insert("approved".into(), Value::Bool(true));
        assert!(row(&state, &c).is_err());
        assert!(TauPolicyEngine::new("unreachable")
            .evaluate(&Hash32([0; 32]), &state, &[])
            .is_err());
    }
}
