//! Detached, role-separated approvals for one signed MPB offer.
//! Only the local operator config supplies trust anchors. No request fields
//! convey authority. The signed snapshot and deployment must agree on scope.
use crate::commands::MprdConfigFile;
use mprd_core::{
    crypto::TokenVerifyingKey, hash::sha256_domain, DecisionToken, GovernanceAdmissionWitnessV1,
    GovernanceUpdateKindV1, Hash32, MprdError, PolicyRef, Result, StateProvider, StateRef,
    StateSnapshot, Value,
};
use mprd_zk::{
    decentralization::{governance_admission_witness_from_gate_input_v1, GovernanceGateInput},
    registry_state::{signed_registry_checkpoint_attestation_hash_v1, SignedRegistryStateV1},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MARKER: &str = "mprd_governance_v1";

fn invalid(reason: &str) -> MprdError {
    MprdError::InvalidInput(format!("signed governance: {reason}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signatures {
    app_signature_hex: Option<String>,
    safety_signature_hex: Option<String>,
}

// Field order is part of the v1 wire format. Never serialize a hash map here.
#[derive(Serialize)]
pub(super) struct Subject {
    owner: String,
    node: String,
    update_kind: String,
    app_key: String,
    safety_key: String,
    policy_hash: String,
    policy_epoch: u64,
    registry_checkpoint: String,
    guest_image: String,
    state_hash: String,
    state_epoch: u64,
    state_source: String,
    state_attestation: String,
    replay_slot: String,
    offer_label: String,
    action_hash: String,
    executor: String,
    destination_hash: String,
}

impl Subject {
    pub(super) fn message(&self, role: &str) -> Result<Vec<u8>> {
        serde_json::to_vec(&("MPRD_SIGNED_OFFER_APPROVAL_V1", role, self))
            .map_err(|_| invalid("cannot encode approval request"))
    }

    fn verified_gate(&self, raw: &[u8]) -> Result<GovernanceGateInput> {
        let signatures: Signatures =
            serde_json::from_slice(raw).map_err(|_| invalid("expected a strict approvals file"))?;
        let verify = |role, key: &str, signature: Option<String>| -> Result<bool> {
            let Some(sig) = signature else {
                return Ok(false);
            };
            let bytes = hex::decode(sig).map_err(|_| invalid("malformed signature"))?;
            TokenVerifyingKey::from_hex(key)?
                .verify_bytes(&self.message(role)?, &bytes)
                .map_err(|_| invalid("signature does not match the role and offer"))?;
            Ok(true)
        };
        let gate = GovernanceGateInput {
            update_kind: match GovernanceUpdateKindV1::from_str_v1(&self.update_kind)? {
                GovernanceUpdateKindV1::PolicyTweak => 1,
                GovernanceUpdateKindV1::SafetyRuleChange => 2,
                GovernanceUpdateKindV1::AgentCapabilityExpand => 3,
            },
            profile_app_ok: verify("app", &self.app_key, signatures.app_signature_hex)?,
            profile_safety_ok: verify("safety", &self.safety_key, signatures.safety_signature_hex)?,
            // The subject constructor checked both signed inputs against the pinned epochs.
            link_ok: true,
        };
        let _ = governance_admission_witness_from_gate_input_v1(&gate)?;
        Ok(gate)
    }
}

fn scope_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

pub(super) fn subject(
    config: &MprdConfigFile,
    registry: &SignedRegistryStateV1,
    state: &StateSnapshot,
) -> Result<Subject> {
    let p = config
        .signed_governance
        .as_ref()
        .ok_or_else(|| invalid("missing operator profile"))?;
    if !scope_name(&p.owner) || !scope_name(&p.node) {
        return Err(invalid("invalid owner or node name"));
    }
    GovernanceUpdateKindV1::from_str_v1(&p.update_kind)?;
    if !matches!(state.fields.get(MARKER), Some(Value::String(k)) if k == &p.update_kind) {
        return Err(invalid("signed update kind differs from operator profile"));
    }
    let app = TokenVerifyingKey::from_hex(&p.app_key_hex)?.to_bytes();
    let safety = TokenVerifyingKey::from_hex(&p.safety_key_hex)?.to_bytes();
    if safety == app {
        return Err(invalid("roles must have distinct keys"));
    }
    let key = TokenVerifyingKey::from_hex(
        config
            .registry_verifying_key_hex
            .as_deref()
            .ok_or_else(|| invalid("missing registry key"))?,
    )?;
    registry.verify_with_key(&key)?;
    registry.state.verify_manifest(&key)?;
    let policy = super::production::policy_pin(state)?;
    if p.policy_hash_hex != hex::encode(policy.0)
        || p.policy_epoch == 0
        || p.policy_epoch != registry.state.policy_epoch
        || p.state_epoch == 0
        || p.state_epoch != state.state_ref.state_epoch
    {
        return Err(invalid("policy or activation epoch mismatch"));
    }
    let image = super::production::registered_image(config, &registry.state, &policy)?;
    let offer = super::production::signed_offer(state, &p.offer_label)?;
    let exec = &config.execution;
    let destination = match exec.executor_type.as_str() {
        "idempotent_http" => exec.http_url.as_deref(),
        "idempotent_file" => exec
            .audit_file
            .as_deref()
            .filter(|p| p.is_absolute())
            .and_then(Path::to_str),
        _ => None,
    }
    .filter(|s| !s.is_empty())
    .ok_or_else(|| invalid("expected an HTTP receiver or absolute audit directory"))?;
    Ok(Subject {
        owner: p.owner.clone(),
        node: p.node.clone(),
        update_kind: p.update_kind.clone(),
        app_key: hex::encode(app),
        safety_key: hex::encode(safety),
        policy_hash: hex::encode(policy.0),
        policy_epoch: p.policy_epoch,
        guest_image: hex::encode(image),
        registry_checkpoint: hex::encode(
            signed_registry_checkpoint_attestation_hash_v1(registry).0,
        ),
        state_hash: hex::encode(state.state_hash.0),
        state_epoch: p.state_epoch,
        state_source: hex::encode(state.state_ref.state_source_id.0),
        state_attestation: hex::encode(state.state_ref.state_attestation_hash.0),
        replay_slot: hex::encode(super::production::replay_slot(state).0),
        offer_label: p.offer_label.clone(),
        action_hash: hex::encode(offer.candidate_hash.0),
        executor: exec.executor_type.clone(),
        destination_hash: hex::encode(
            sha256_domain(b"MPRD_EXECUTOR_DESTINATION_V1", destination.as_bytes()).0,
        ),
    })
}

pub fn approval_request(config: &MprdConfigFile) -> anyhow::Result<()> {
    let path = config
        .registry_state_path
        .as_ref()
        .ok_or_else(|| invalid("missing registry path"))?;
    let raw = super::read_regular_file_bounded(path, super::MAX_SERVE_JSON_FILE_BYTES)?;
    let registry = serde_json::from_slice(&raw)?;
    let state = super::load_signed_state_provider_from_config(config)?.snapshot()?;
    let subject = subject(config, &registry, &state)?;
    let action = super::production::signed_offer(&state, &subject.offer_label)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "subject": subject,
            "action": {"type": action.action_type, "params": action.params, "score": action.score.0},
            "action_preimage_hex": hex::encode(mprd_core::hash::candidate_hash_preimage(&action)),
            "app_message_hex": hex::encode(subject.message("app")?),
            "safety_message_hex": hex::encode(subject.message("safety")?),
        }))?
    );
    Ok(())
}

#[derive(Clone)]
pub(super) struct Admission {
    nonce: Hash32,
    policy: Hash32,
    policy_ref: PolicyRef,
    state_hash: Hash32,
    state_ref: StateRef,
    action_hash: Hash32,
    path: PathBuf,
    approvals: Vec<u8>,
    evidence: Vec<u8>,
    gate: GovernanceGateInput,
}

fn approvals(path: &Path) -> Result<Vec<u8>> {
    super::read_regular_file_bounded(path, 4096).map_err(|_| invalid("cannot read approvals file"))
}

pub(super) fn authorize(
    config: &MprdConfigFile,
    registry: &SignedRegistryStateV1,
    state: &StateSnapshot,
) -> Result<Option<Admission>> {
    if config.signed_governance.is_none() && !state.fields.contains_key(MARKER) {
        return Ok(None);
    }
    let request = subject(config, registry, state)?;
    let path = config
        .signed_governance
        .as_ref()
        .ok_or_else(|| invalid("missing profile"))?
        .approvals_path
        .clone();
    let approvals = approvals(&path)?;
    let gate = request.verified_gate(&approvals)?;
    let evidence = serde_json::to_vec(&serde_json::json!({
        "app_message_hex": hex::encode(request.message("app")?),
        "safety_message_hex": hex::encode(request.message("safety")?),
        "signatures": serde_json::from_slice::<serde_json::Value>(&approvals)
            .map_err(|_| invalid("cannot read signatures"))?,
    }))
    .map_err(|_| invalid("cannot encode approval evidence"))?;
    Ok(Some(Admission {
        nonce: super::production::replay_slot(state),
        evidence,
        policy: super::parse_hash32(&request.policy_hash).map_err(|_| invalid("invalid policy"))?,
        policy_ref: PolicyRef {
            policy_epoch: request.policy_epoch,
            registry_root: registry.state.registry_root,
        },
        state_hash: state.state_hash,
        state_ref: state.state_ref.clone(),
        action_hash: super::parse_hash32(&request.action_hash)
            .map_err(|_| invalid("invalid action"))?,
        path,
        approvals,
        gate,
    }))
}

impl Admission {
    pub(super) fn gate(&self) -> &GovernanceGateInput {
        &self.gate
    }

    pub(super) fn evidence(&self) -> &[u8] {
        &self.evidence
    }

    fn matches_token(&self, token: &DecisionToken) -> bool {
        self.policy == token.policy_hash
            && self.policy_ref == token.policy_ref
            && self.state_hash == token.state_hash
            && self.state_ref == token.state_ref
            && self.action_hash == token.chosen_action_hash
            && self.nonce == token.nonce_or_tx_hash
    }

    pub(super) fn witness(&self, token: &DecisionToken) -> Result<GovernanceAdmissionWitnessV1> {
        if !self.matches_token(token) {
            return Err(invalid("selected token differs from approved offer"));
        }
        governance_admission_witness_from_gate_input_v1(&self.gate)
    }

    pub(super) fn recheck(&self, token: &DecisionToken) -> Result<()> {
        let _ = self.witness(token)?;
        if approvals(&self.path)? != self.approvals {
            return Err(invalid("approvals changed before handoff"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mprd_core::crypto::TokenSigningKey;
    use serde_json::json;

    #[test]
    fn signed_role_matrix_and_subject_binding() {
        let app = TokenSigningKey::generate();
        let safety = TokenSigningKey::generate();
        let mut subject = Subject {
            owner: "release".into(),
            node: "one".into(),
            update_kind: String::new(),
            app_key: hex::encode(app.verifying_key().to_bytes()),
            safety_key: hex::encode(safety.verifying_key().to_bytes()),
            policy_hash: "11".repeat(32),
            policy_epoch: 2,
            registry_checkpoint: "22".repeat(32),
            guest_image: "99".repeat(32),
            state_hash: "33".repeat(32),
            state_epoch: 3,
            state_source: "44".repeat(32),
            state_attestation: "55".repeat(32),
            replay_slot: "66".repeat(32),
            offer_label: "publish".into(),
            action_hash: "77".repeat(32),
            executor: "idempotent_http".into(),
            destination_hash: "88".repeat(32),
        };
        for (kind, required) in [
            ("policy_tweak", 1),
            ("safety_rule_change", 2),
            ("agent_capability_expand", 3),
        ] {
            subject.update_kind = kind.into();
            let sig_a = hex::encode(app.sign_bytes(&subject.message("app").unwrap()));
            let sig_s = hex::encode(safety.sign_bytes(&subject.message("safety").unwrap()));
            for mask in 0..4 {
                let raw = json!({
                    "app_signature_hex": (mask & 1 != 0).then_some(&sig_a),
                    "safety_signature_hex": (mask & 2 != 0).then_some(&sig_s),
                });
                assert_eq!(
                    subject.verified_gate(raw.to_string().as_bytes()).is_ok(),
                    mask & required == required,
                    "{kind} {mask}"
                );
            }
            // A valid signature by the correct key for the wrong role must fail
            // even when the other role alone would suffice.
            let crossed = json!({
                "app_signature_hex": hex::encode(app.sign_bytes(&subject.message("safety").unwrap())),
                "safety_signature_hex": sig_s
            });
            assert!(subject
                .verified_gate(crossed.to_string().as_bytes())
                .is_err());
            let mut signed = json!({"app_signature_hex": sig_a, "safety_signature_hex": sig_s});
            subject.node.push('x');
            assert!(subject
                .verified_gate(signed.to_string().as_bytes())
                .is_err());
            subject.node.pop();
            signed["link_ok"] = json!(true);
            assert!(subject
                .verified_gate(signed.to_string().as_bytes())
                .is_err());
        }
    }
}
