use crate::operator::api as op_api;
use crate::operator::store as op_store;
use std::collections::HashMap;
use std::time::{Duration, Instant};

type Observed = (op_api::ProofStatus, op_api::ExecutionStatus);
type History = HashMap<String, Observed>;

// Bound the cache to the actual store contents. Age and count limits do not
// describe that set when unresolved handoffs are protected from pruning.
fn changed(history: &mut History, id: String, status: Observed) -> bool {
    if history.get(&id) == Some(&status) {
        return false;
    }
    history.insert(id, status);
    true
}

pub(super) async fn poll_store_events(
    store: op_store::OperatorStore,
    tx: tokio::sync::broadcast::Sender<String>,
) {
    let mut known_decisions = History::new();
    let mut last_prune = Instant::now() - Duration::from_secs(60);

    loop {
        if last_prune.elapsed() >= Duration::from_secs(60) {
            let _ = store.prune_decisions();
            last_prune = Instant::now();
        }

        let summaries = store.list_summaries(Duration::from_millis(0));
        if let Ok(items) = summaries {
            let present: std::collections::HashSet<_> =
                items.iter().map(|d| d.id.as_str()).collect();
            known_decisions.retain(|id, _| present.contains(id.as_str()));
            // The store lists the newest decision first. Leave it visible on initial replay.
            for d in items.into_iter().rev() {
                let snapshot = (d.proof_status, d.execution_status);
                if known_decisions.get(&d.id) == Some(&snapshot) {
                    continue;
                }
                if let Ok(record) = store.read_record(&d.id) {
                    let observed = (
                        record.summary.proof_status.clone(),
                        record.summary.execution_status.clone(),
                    );
                    // Use the freshly read status if the decision advanced during the poll.
                    if !changed(&mut known_decisions, d.id.clone(), observed) {
                        continue;
                    }
                    let event_type = match record.summary.execution_status {
                        op_api::ExecutionStatus::Unresolved => "execution_unresolved",
                        op_api::ExecutionStatus::Skipped
                            if matches!(
                                record.summary.proof_status,
                                op_api::ProofStatus::Verified
                            ) =>
                        {
                            "decision_verified"
                        }
                        op_api::ExecutionStatus::Skipped => "decision_recorded",
                        _ => "decision_completed",
                    };
                    let event = serde_json::json!({
                            "type": event_type,
                            "decisionId": d.id,
                            "policyHash": record.token.policy_hash,
                            "stateHash": record.token.state_hash,
                            "candidateCount": record.candidates.len(),
                            "verdict": format!("{:?}", record.summary.verdict).to_lowercase(),
                            "proofStatus": format!("{:?}", record.summary.proof_status).to_lowercase(),
                            "executionStatus": format!("{:?}", record.summary.execution_status).to_lowercase(),
                        })
                        .to_string();
                    let _ = tx.send(event);

                    // Emit alert events for high-signal failures (unacknowledged only).
                    if matches!(record.summary.proof_status, op_api::ProofStatus::Failed) {
                        let alert_id = format!("verification_failure:{}", record.decision_id_hex);
                        if !store.is_alert_acknowledged(&alert_id) {
                            let _ = tx.send(
                                    serde_json::json!({
                                        "type": "alert_raised",
                                        "alert": {
                                            "id": alert_id,
                                            "timestamp": record.token.timestamp_ms,
                                            "severity": "critical",
                                            "type": "verification_failure",
                                            "message": format!("Proof verification failed for decision {}", record.decision_id_hex),
                                            "decisionId": record.decision_id_hex,
                                            "acknowledged": false,
                                        }
                                    })
                                    .to_string(),
                                );
                        }
                    }

                    if let Some(message) = record
                        .summary
                        .execution_status
                        .alert(&record.decision_id_hex)
                    {
                        let alert_id = format!("execution_error:{}", record.decision_id_hex);
                        if !store.is_alert_acknowledged(&alert_id) {
                            let _ = tx.send(
                                serde_json::json!({
                                    "type": "alert_raised",
                                    "alert": {
                                        "id": alert_id,
                                        "timestamp": record.token.timestamp_ms,
                                        "severity": "warning",
                                        "type": "execution_error",
                                        "message": message,
                                        "decisionId": record.decision_id_hex,
                                        "acknowledged": false,
                                    }
                                })
                                .to_string(),
                            );
                        }
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(750)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_api::{ExecutionStatus as E, ProofStatus as P};

    #[test]
    fn unresolved_emits_once_until_outcome_changes() {
        let mut history = History::new();
        for poll in 0..100 {
            assert_eq!(
                changed(&mut history, "old".into(), (P::Verified, E::Unresolved)),
                poll == 0
            );
        }
        assert!(changed(
            &mut history,
            "old".into(),
            (P::Verified, E::Success)
        ));
        assert!(!changed(
            &mut history,
            "old".into(),
            (P::Verified, E::Success)
        ));
        assert_eq!(history.len(), 1);
    }
}
