//! Operator-trusted local workflow. Publish a queue item or deliver exact text.
//! A process-local signature guards the handoff. It is not durable proof of origin.
use crate::publication;
use mprd_core::dispatch_kernel::{winner, Offer};
use mprd_core::execution_laws::{follows, may_publish, Admission};
use mprd_core::{
    components::{
        CryptoDecisionTokenFactory, SignatureVerifyingExecutor, SimpleProposer, SimpleStateProvider,
    },
    hash::{candidate_hash_preimage, hash_candidate, hash_candidate_set, sha256_domain},
    limits::limits_hash_v1,
    orchestrator::{run_once, RunOnceInputs},
    tau::{dispatch_policy_hash, queue_item, TauPolicyEngine, ENQUEUE},
    validation::{
        decode_candidate_preimage_v1, MAX_ACTION_TYPE_BYTES_V1, MAX_CANDIDATE_PREIMAGE_BYTES_V1,
    },
    AttestationReadyBundle, CandidateAction, DecisionToken, DefaultSelector, ExecutionReadyBundle,
    ExecutionResult, ExecutorAdapter, Hash32, MprdError, PolicyRef, ProofBundle, Result, Score,
    StateProvider, StateSnapshot, Value, VerificationStatus, VerifiedBundle, ZkAttestor,
    ZkLocalVerifier, MAX_CANDIDATES,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub label: String,
    pub score: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub label: String,
    pub payload: String,
    pub cost: u64,
    pub risk: u64,
    pub approved: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub workflow: String,
    pub step: u64,
    pub previous: Option<String>,
    pub epoch: u64,
    pub max_risk: u64,
    pub max_cost: u64,
    pub actions: Vec<Operation>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub workflow: String,
    pub step: u64,
    pub previous: Option<String>,
    pub epoch: u64,
    pub rules_hash: String,
    pub policy_hash: String,
    pub state_hash: String,
    pub candidate_set_hash: String,
    pub chosen_index: usize,
    pub action_hash: String,
    pub label: String,
    pub score: i64,
    pub payload: String,
}

#[derive(Serialize)]
pub struct Outcome {
    pub status: &'static str,
    pub item_hash: String,
    pub item: Item,
}

pub enum Delivery<'a> {
    Preview(Option<&'a Path>),
    Publish(&'a Path),
    /// A separate operator request to deliver an already committed item.
    Materialize {
        outbox: &'a Path,
        directory: &'a Path,
    },
}

fn invalid(s: &str) -> MprdError {
    MprdError::InvalidInput(s.into())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| invalid(&e.to_string()))
}

fn item_hash(bytes: &[u8]) -> String {
    hex::encode(sha256_domain(b"MPRD_LOCAL_ITEM_V1", bytes).0)
}

struct Prepared {
    provider: SimpleStateProvider,
    candidates: Vec<CandidateAction>,
    offers: Vec<Offer>,
    rules: Hash32,
}

impl Workflow {
    fn prepare(&self, proposals: &[Proposal]) -> Result<Prepared> {
        if self.workflow.is_empty()
            || self.workflow.len() > MAX_ACTION_TYPE_BYTES_V1
            || !self
                .workflow
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(invalid("expected a short ASCII workflow identifier"));
        }
        if self.epoch == 0 || (self.step == 0) != self.previous.is_none() {
            return Err(invalid(
                "positive epoch required and only step zero has no predecessor",
            ));
        }
        if self.actions.is_empty()
            || self.actions.len() > MAX_CANDIDATES
            || proposals.is_empty()
            || proposals.len() > MAX_CANDIDATES
        {
            return Err(invalid("expected 1 to 64 operations and proposals"));
        }
        let mut catalog = std::collections::BTreeMap::new();
        for op in &self.actions {
            if catalog.insert(&op.label, op).is_some() {
                return Err(invalid("duplicate operator label"));
            }
        }
        let rules = sha256_domain(
            b"MPRD_LOCAL_RULES_V1",
            &encode(&(self.max_risk, self.max_cost, &catalog))?,
        );
        let mut fields = HashMap::from([
            ("workflow".into(), Value::String(self.workflow.clone())),
            ("step".into(), Value::UInt(self.step)),
            (
                "previous".into(),
                Value::String(self.previous.clone().unwrap_or_default()),
            ),
            ("epoch".into(), Value::UInt(self.epoch)),
            ("max_risk".into(), Value::UInt(self.max_risk)),
            ("max_cost".into(), Value::UInt(self.max_cost)),
            ("rules_hash".into(), Value::Bytes(rules.0.to_vec())),
        ]);
        let mut payloads = HashMap::new();

        for op in &self.actions {
            let key = &op.label;
            let item = HashMap::from([
                ("label".into(), Value::String(key.clone())),
                ("payload".into(), Value::String(op.payload.clone())),
            ]);
            queue_item(&item)?;

            fields.insert(format!("risk_{key}"), Value::UInt(op.risk));
            fields.insert(format!("cost_{key}"), Value::UInt(op.cost));
            fields.insert(format!("approved_{key}"), Value::Bool(op.approved));
            payloads.insert(format!("payload_{key}"), op.payload.as_bytes().to_vec());
        }
        let mut offers = Vec::with_capacity(proposals.len());
        let candidates = proposals
            .iter()
            .map(|p| {
                let op = catalog
                    .get(&p.label)
                    .ok_or_else(|| invalid("proposal absent from operator catalog"))?;
                offers.push(Offer {
                    approved: op.approved,
                    risk: op.risk,
                    cost: op.cost,
                    score: p.score,
                });
                let mut action = CandidateAction {
                    action_type: ENQUEUE.into(),
                    params: HashMap::from([
                        ("label".into(), Value::String(p.label.clone())),
                        ("payload".into(), Value::String(op.payload.clone())),
                    ]),
                    score: Score(p.score),
                    candidate_hash: Hash32([0; 32]),
                };
                action.candidate_hash = hash_candidate(&action);
                Ok(action)
            })
            .collect::<Result<_>>()?;
        Ok(Prepared {
            provider: SimpleStateProvider::with_policy_inputs(fields, payloads),
            candidates,
            offers,
            rules,
        })
    }

    fn check_history(&self, root: Option<&Path>, rules: Hash32) -> Result<()> {
        let Some(prev) = &self.previous else {
            return Ok(());
        };
        let path = root
            .ok_or_else(|| invalid("provide --outbox to check workflow history"))?
            .join(&self.workflow)
            .join(format!("{}.json", self.step - 1));
        let bytes = publication::read(&path, MAX_CANDIDATE_PREIMAGE_BYTES_V1 as u64)?;
        if item_hash(&bytes) != *prev {
            return Err(invalid("predecessor hash mismatch"));
        }
        let prior: Item =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid predecessor"))?;
        if !follows(
            prior.workflow == self.workflow,
            prior.step,
            self.step,
            prior.epoch,
            self.epoch,
            prior.rules_hash == hex::encode(rules.0),
            prior.policy_hash == hex::encode(dispatch_policy_hash().0),
        ) {
            return Err(invalid("workflow, step or rule epoch mismatch"));
        }
        Ok(())
    }
}

// No placeholder zkVM receipt. Recompute the winning index using a separate
// verified integer scan over the original operator catalog and proposal order.
struct Replay<'a> {
    state: &'a StateSnapshot,
    candidates: &'a [CandidateAction],
    winner: Option<usize>,
    policy_ref: PolicyRef,
}

impl ZkAttestor for Replay<'_> {
    fn attest_ready(
        &self,
        ready: &AttestationReadyBundle<'_>,
        candidates: &[CandidateAction],
    ) -> Result<ProofBundle> {
        let choice = ready.decision();
        if self.winner != Some(choice.chosen_index)
            || candidates != self.candidates
            || self.candidates.get(choice.chosen_index) != Some(&choice.chosen_action)
        {
            return Err(invalid("catalog replay disagrees with selection"));
        }
        let mut proof = ProofBundle {
            policy_hash: choice.policy_hash,
            state_hash: ready.state().state_hash,
            chosen_action_hash: choice.chosen_action.candidate_hash,
            chosen_action_preimage: candidate_hash_preimage(&choice.chosen_action),
            candidate_set_hash: hash_candidate_set(candidates),
            limits_bytes: vec![],
            limits_hash: limits_hash_v1(&[]),
            risc0_receipt: vec![],
            attestation_metadata: HashMap::from([("mode".into(), "local_catalog_v1".into())]),
        };
        mprd_core::attach_governance_attestation_to_proof_v1(&mut proof, ready);
        Ok(proof)
    }
}

impl ZkLocalVerifier for Replay<'_> {
    fn verify(&self, token: &DecisionToken, proof: &ProofBundle) -> VerificationStatus {
        let Some(chosen) = self.winner.and_then(|i| self.candidates.get(i)) else {
            return VerificationStatus::Failure("no eligible proposal".into());
        };
        let Ok(auth) =
            mprd_core::policy_authority_witness_v1(&dispatch_policy_hash(), &self.policy_ref)
        else {
            return VerificationStatus::Failure("invalid local policy".into());
        };
        let binding = mprd_core::state_provenance::state_binding_witness_v1(self.state);
        if token.policy_hash != dispatch_policy_hash()
            || token.policy_ref != self.policy_ref
            || token.state_hash != self.state.state_hash
            || token.state_ref != self.state.state_ref
            || token.chosen_action_hash != hash_candidate(chosen)
            || proof.policy_hash != token.policy_hash
            || proof.state_hash != token.state_hash
            || proof.chosen_action_hash != token.chosen_action_hash
            || proof.chosen_action_preimage != candidate_hash_preimage(chosen)
            || proof.candidate_set_hash != hash_candidate_set(self.candidates)
            || !proof.limits_bytes.is_empty()
            || !proof.risc0_receipt.is_empty()
            || mprd_core::verify_execution_authorization_attestation_metadata_v1(
                proof, &auth, &binding, None,
            )
            .is_err()
        {
            return VerificationStatus::Failure("local replay mismatch".into());
        }
        VerificationStatus::Success
    }
}

struct Outbox<'a> {
    delivery: Delivery<'a>,
    item: &'a Item,
}

impl ExecutorAdapter for Outbox<'_> {
    fn execute(&self, _: &VerifiedBundle<'_>) -> Result<ExecutionResult> {
        Err(invalid("dispatch requires signed execution readiness"))
    }

    fn execute_ready(&self, ready: &ExecutionReadyBundle<'_>) -> Result<ExecutionResult> {
        let (kind, params, score) =
            decode_candidate_preimage_v1(ready.boundary().chosen_action_preimage())?;
        let (label, payload) = queue_item(&params)?;
        let item = self.item;
        let token = ready.token();
        if !may_publish(&Admission {
            authorized: ready.authorization().is_some(),
            signed: ready
                .executor_admission()
                .and_then(|a| a.signature())
                .is_some(),
            enqueue: kind == ENQUEUE,
            same_score: score == item.score,
            same_label: label == item.label,
            same_payload: payload == item.payload,
            same_state: hex::encode(token.state_hash.0) == item.state_hash,
            same_policy: hex::encode(token.policy_hash.0) == item.policy_hash,
            same_action: hex::encode(token.chosen_action_hash.0) == item.action_hash,
            same_set: hex::encode(ready.proof().candidate_set_hash.0) == item.candidate_set_hash,
        }) {
            return Err(invalid("outbox item differs from admitted action"));
        }
        let status = match self.delivery {
            Delivery::Preview(_) => "preview",
            Delivery::Materialize { outbox, directory } => {
                // Re-derive the exact item from trusted inputs. A file supplied
                // by a queue reader can never choose a filename or command.
                let receipt = outbox
                    .join(&item.workflow)
                    .join(format!("{}.json", item.step));
                if publication::read(&receipt, MAX_CANDIDATE_PREIMAGE_BYTES_V1 as u64)?
                    != encode(item)?
                {
                    return Err(invalid("queued item differs from replay"));
                }
                let path = directory
                    .join(&item.workflow)
                    .join(format!("{}.txt", item.step));
                if publication::publish(&path, payload.as_bytes())? {
                    "materialized"
                } else if publication::read(
                    &path,
                    mprd_core::validation::MAX_STRING_BYTES_V1 as u64,
                )? == payload.as_bytes()
                {
                    "already_materialized"
                } else {
                    return Err(invalid("destination already contains different text"));
                }
            }
            Delivery::Publish(root) => {
                let path = root
                    .join(&item.workflow)
                    .join(format!("{}.json", item.step));
                let bytes = encode(item)?;
                if publication::publish(&path, &bytes)? {
                    "published"
                } else if publication::read(&path, MAX_CANDIDATE_PREIMAGE_BYTES_V1 as u64)? == bytes
                {
                    "replayed"
                } else {
                    return Err(MprdError::ExecutionError(
                        "workflow step already occupied".into(),
                    ));
                }
            }
        };
        Ok(ExecutionResult {
            success: true,
            message: Some(status.into()),
        })
    }
}

/// Run one Mode A step. The owner supplies the workflow, binary and destination.
pub fn dispatch(
    flow: &Workflow,
    proposals: &[Proposal],
    engine: &TauPolicyEngine,
    delivery: Delivery<'_>,
) -> Result<Outcome> {
    let Prepared {
        provider,
        candidates,
        offers,
        rules,
    } = flow.prepare(proposals)?;
    let root = match delivery {
        Delivery::Preview(dir) => dir,
        Delivery::Publish(dir) => Some(dir),
        Delivery::Materialize { outbox, .. } => Some(outbox),
    };
    flow.check_history(root, rules)?;
    let state = provider.snapshot()?;
    let policy_hash = dispatch_policy_hash();
    let policy_ref = PolicyRef {
        policy_epoch: flow.epoch,
        registry_root: rules,
    };
    let winner = winner(&offers, flow.max_risk, flow.max_cost);
    let replay = Replay {
        state: &state,
        candidates: &candidates,
        winner,
        policy_ref: policy_ref.clone(),
    };
    // No verdict can commit without the pipeline's separate Tau decision.
    let index = winner.ok_or_else(|| MprdError::SelectionFailed("no allowed candidates".into()))?;
    let chosen = &candidates[index];
    let (label, payload) = queue_item(&chosen.params)?;
    let item = Item {
        workflow: flow.workflow.clone(),
        step: flow.step,
        previous: flow.previous.clone(),
        epoch: flow.epoch,
        rules_hash: hex::encode(rules.0),
        policy_hash: hex::encode(policy_hash.0),
        state_hash: hex::encode(state.state_hash.0),
        candidate_set_hash: hex::encode(hash_candidate_set(&candidates).0),
        chosen_index: index,
        action_hash: hex::encode(chosen.candidate_hash.0),
        label: label.into(),
        score: chosen.score.0,
        payload: payload.into(),
    };
    let nonce = sha256_domain(
        b"MPRD_LOCAL_STEP_V1",
        &encode(&(&flow.workflow, flow.step))?,
    );
    let factory = CryptoDecisionTokenFactory::generate();
    let executor = SignatureVerifyingExecutor::new(
        Outbox {
            delivery,
            item: &item,
        },
        factory.verifying_key(),
    );
    let result = run_once(RunOnceInputs {
        state_provider: &provider,
        proposer: &SimpleProposer::new(candidates.clone()),
        policy_engine: engine,
        selector: &DefaultSelector,
        token_factory: &factory,
        attestor: &replay,
        verifier: &replay,
        executor: &executor,
        policy_hash: &policy_hash,
        policy_ref,
        nonce_or_tx_hash: Some(nonce),
        metrics: None,
        audit_recorder: None,
    })?;
    let status = match (result.success, result.message.as_deref()) {
        (true, Some("preview")) => "preview",
        (true, Some("materialized")) => "materialized",
        (true, Some("already_materialized")) => "already_materialized",
        (true, Some("published")) => "published",
        (true, Some("replayed")) => "replayed",
        _ => {
            return Err(MprdError::ExecutionError(
                "no confirmed delivery status".into(),
            ))
        }
    };
    Ok(Outcome {
        status,
        item_hash: item_hash(&encode(&item)?),
        item,
    })
}
