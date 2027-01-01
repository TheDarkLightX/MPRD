//! Production requests can name offers in the signed snapshot. Only the
//! snapshot signer supplies the action bytes, score and policy identity.
use mprd_core::{
    components::SimpleProposer,
    hash::{candidate_hash_preimage, hash_candidate, sha256_domain},
    mpb::{MpbPolicy, MpbPolicyEngine, MpbVm},
    state_provenance::SignedSnapshotStateProvider,
    validation::{
        decode_candidate_preimage_v1, validate_action_schema_v1, validate_candidate_action_v1,
        MAX_KEY_BYTES_V1,
    },
    CandidateAction, Hash32, MprdError, Result, Score, StateProvider, Value, MAX_CANDIDATES,
};
use mprd_zk::risc0_host::MpbPolicyProvider;
use std::collections::HashSet;

const OFFER: &str = "mprd_offer_v1_";
const POLICY: &str = "mprd_policy_v1";

pub(super) fn embedded_image() -> Result<[u8; 32]> {
    let mut id = [0u8; 32];
    for (bytes, word) in id
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(mprd_risc0_methods::MPRD_MPB_GUEST_ID)
    {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    if id == [0; 32] || mprd_risc0_methods::MPRD_MPB_GUEST_ELF.is_empty() {
        return Err(MprdError::ConfigError(
            "production serve requires an embedded MPB guest".into(),
        ));
    }
    if mprd_risc0_methods::MPRD_MPB_GUEST_ID
        != mprd_risc0_methods::expected_image_ids::EXPECTED_MPRD_MPB_GUEST_ID
    {
        return Err(MprdError::ConfigError(
            "MPB guest differs from the qualified release".into(),
        ));
    }
    Ok(id)
}

pub(super) struct Plan {
    pub proposer: SimpleProposer,
    pub engine: MpbPolicyEngine,
    pub policy: Hash32,
    pub nonce: Hash32,
}

fn invalid(reason: &str) -> MprdError {
    MprdError::InvalidInput(reason.into())
}

/// A positive lookup can reject work early. An absent file never authorizes
/// an effect. The guarded executor still performs the atomic claim.
pub(super) fn reject_used_slot(config: &mprd_core::MprdConfig, plan: &Plan) -> Result<()> {
    use mprd_core::anti_replay::{FileNonceStore, PersistentNonceStore};
    let dir = config.anti_replay.nonce_store_dir.as_ref().ok_or_else(|| {
        MprdError::ConfigError("signed offers require a persistent nonce store".into())
    })?;
    if FileNonceStore::new(dir)?.exists(&plan.policy, &plan.nonce)? {
        return Err(MprdError::NonceReplay { nonce: plan.nonce });
    }
    Ok(())
}

/// The proof may take several seconds. Re-read the checkpoint and authenticate
/// the current snapshot before handing the verified packet to the guarded sink.
pub(super) fn recheck_inputs(
    config: &super::super::MprdConfigFile,
    expected: &mprd_zk::registry_state::SignedRegistryStateV1,
    state_hash: &Hash32,
    state_ref: &mprd_core::StateRef,
) -> Result<()> {
    let path = config
        .registry_state_path
        .as_ref()
        .ok_or_else(|| MprdError::ConfigError("missing registry path".into()))?;
    let bytes = super::read_regular_file_bounded(path, super::MAX_SERVE_JSON_FILE_BYTES)
        .map_err(|e| MprdError::ExecutionError(format!("cannot reload registry: {e}")))?;
    let signed: mprd_zk::registry_state::SignedRegistryStateV1 =
        serde_json::from_slice(&bytes).map_err(|_| invalid("cannot decode current registry"))?;
    if &signed != expected {
        return Err(invalid("registry changed during proof generation"));
    }
    let fresh = super::load_signed_state_provider_from_config(config)?.snapshot()?;
    if &fresh.state_hash != state_hash || &fresh.state_ref != state_ref {
        return Err(invalid("signed state changed during proof generation"));
    }
    Ok(())
}

pub(super) fn signed_offer(
    state: &mprd_core::StateSnapshot,
    label: &str,
) -> Result<CandidateAction> {
    if label.is_empty()
        || label.len() > MAX_KEY_BYTES_V1 - OFFER.len()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid("expected unique ASCII offer labels"));
    }
    let Some(Value::Bytes(bytes)) = state.fields.get(&format!("{OFFER}{label}")) else {
        return Err(invalid("unknown signed offer"));
    };
    let (action_type, params, score) = decode_candidate_preimage_v1(bytes)?;
    let mut c = CandidateAction {
        action_type,
        params,
        score: Score(score),
        candidate_hash: Hash32([0; 32]),
    };
    validate_candidate_action_v1(&c)?;
    validate_action_schema_v1(&c.action_type, &c.params)?;
    if candidate_hash_preimage(&c) != *bytes {
        return Err(invalid("noncanonical signed offer"));
    }
    c.candidate_hash = hash_candidate(&c);
    Ok(c)
}

pub(super) fn replay_slot(state: &mprd_core::StateSnapshot) -> Hash32 {
    // Keep retries and reorderings in a single replay slot for this signed state.
    let mut slot = state.state_hash.0.to_vec();
    slot.extend_from_slice(&state.state_ref.state_epoch.to_le_bytes());
    sha256_domain(b"MPRD_SIGNED_OFFERS_V1", &slot)
}

pub(super) fn policy_pin(state: &mprd_core::StateSnapshot) -> Result<Hash32> {
    let Some(Value::Bytes(pin)) = state.fields.get(POLICY) else {
        return Err(invalid("signed snapshot lacks mprd_policy_v1"));
    };
    Ok(Hash32(
        pin.as_slice()
            .try_into()
            .map_err(|_| invalid("expected a 32-byte policy pin"))?,
    ))
}

pub(super) fn registered_image(
    config: &super::super::MprdConfigFile,
    registry: &mprd_zk::registry_state::RegistryStateV1,
    policy: &Hash32,
) -> Result<[u8; 32]> {
    let entry = registry
        .authorized_policy(policy)
        .ok_or_else(|| invalid("signed policy is unregistered"))?;
    if entry.policy_exec_kind_id != mprd_risc0_shared::policy_exec_kind_mpb_id_v1()
        || entry.policy_exec_version_id != mprd_risc0_shared::policy_exec_version_id_v1()
        || entry.policy_source_kind_id.is_none()
        || entry.policy_source_hash.is_none()
    {
        return Err(invalid(
            "expected a registered MPB policy with source mapping",
        ));
    }
    let image = registry
        .image_id_for_policy(policy)
        .ok_or_else(|| invalid("registered MPB policy has no image"))?;
    if let Some(pin) = config
        .risc0_image_id
        .as_deref()
        .filter(|s| !super::is_placeholder_hex64(s))
    {
        if super::parse_hash32(pin)
            .map_err(|_| invalid("invalid configured guest pin"))?
            .0
            != image
        {
            return Err(invalid(
                "configured guest pin differs from signed MPB image",
            ));
        }
    }
    Ok(image)
}

pub(super) fn checked_image(
    config: &super::super::MprdConfigFile,
    registry: &mprd_zk::registry_state::RegistryStateV1,
    policy: &Hash32,
) -> Result<[u8; 32]> {
    let authorized = registered_image(config, registry, policy)?;
    if authorized != embedded_image()? {
        return Err(invalid(
            "signed manifest differs from the embedded MPB guest",
        ));
    }
    Ok(authorized)
}

pub(super) fn prepare(
    state_provider: &SignedSnapshotStateProvider,
    labels: &[String],
    policies: &impl MpbPolicyProvider,
) -> Result<Plan> {
    if labels.is_empty() || labels.len() > MAX_CANDIDATES {
        return Err(invalid(
            "production requires 1 to 64 signed offer labels in proposals",
        ));
    }
    let state = state_provider.snapshot()?;
    let policy = policy_pin(&state)?;
    let artifact = policies
        .get(&policy)
        .ok_or(MprdError::PolicyNotFound { hash: policy })?;
    let mut registers = HashSet::new();
    for (name, reg) in &artifact.variables {
        if name.is_empty() || usize::from(*reg) >= MpbVm::MAX_REGISTERS || !registers.insert(reg) {
            return Err(invalid("invalid or aliased MPB register binding"));
        }
    }
    let compiled = MpbPolicy::new(artifact.bytecode, artifact.variables.into_iter().collect());
    if compiled.policy_hash != policy {
        return Err(invalid("MPB bytes differ from signed pin"));
    }
    let mut seen = HashSet::new();
    let mut candidates = Vec::with_capacity(labels.len());
    for label in labels {
        if !seen.insert(label) {
            return Err(invalid("expected unique ASCII offer labels"));
        }
        let c = signed_offer(&state, label)?;
        // The guest's v1 register mapping can default missing fields to zero.
        // Refuse incomplete host inputs before any token is minted.
        for (name, _) in &compiled.variables {
            if name == "score" {
                continue;
            }
            match state.fields.get(name).or_else(|| c.params.get(name)) {
                Some(Value::Bool(_) | Value::Int(_)) => {}
                Some(Value::UInt(x)) if *x <= i64::MAX as u64 => {}
                _ => return Err(invalid("missing or nonnumeric MPB register input")),
            }
        }
        candidates.push(c);
    }
    let mut engine = MpbPolicyEngine::new().with_fuel_limit(mprd_risc0_shared::MPB_FUEL_LIMIT_V1);
    engine.register(compiled);
    let nonce = replay_slot(&state);
    Ok(Plan {
        proposer: SimpleProposer::new(candidates),
        engine,
        policy,
        nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mprd_core::{
        crypto::TokenSigningKey, mpb::BytecodeBuilder, state_provenance::SignedStateSnapshotV1,
        DefaultSelector, PolicyEngine, Proposer, Selector,
    };
    use mprd_zk::risc0_host::MpbPolicyArtifactV1;
    use std::collections::HashMap;

    fn fixture() -> (
        TokenSigningKey,
        SignedStateSnapshotV1,
        HashMap<Hash32, MpbPolicyArtifactV1>,
    ) {
        let key = TokenSigningKey::generate();
        let rule = MpbPolicy::new(
            BytecodeBuilder::new()
                .load_reg(0)
                .load_reg(1)
                .le()
                .halt()
                .build(),
            HashMap::from([("score".into(), 0), ("cap".into(), 1)]),
        );
        let mut fields = HashMap::from([
            (POLICY.into(), Value::Bytes(rule.policy_hash.0.to_vec())),
            ("cap".into(), Value::Int(8)),
            ("score".into(), Value::Int(0)),
        ]);
        for (label, score) in [("denied", 9), ("first", 8), ("second", 8), ("lower", 7)] {
            let action = CandidateAction {
                action_type: "http_call".into(),
                params: HashMap::from([
                    ("http_method".into(), Value::String("POST".into())),
                    (
                        "http_url".into(),
                        Value::String(format!("https://example.org/{label}")),
                    ),
                ]),
                score: Score(score),
                candidate_hash: Hash32([0; 32]),
            };
            fields.insert(
                format!("{OFFER}{label}"),
                Value::Bytes(candidate_hash_preimage(&action)),
            );
        }
        let state = SignedStateSnapshotV1::sign(&key, 41, fields, HashMap::new()).unwrap();
        (
            key,
            state,
            HashMap::from([(
                rule.policy_hash,
                MpbPolicyArtifactV1 {
                    bytecode: rule.bytecode,
                    variables: rule.variables,
                },
            )]),
        )
    }

    #[test]
    fn signed_choices_match_guest_registers_and_selection() {
        let (key, signed, policies) = fixture();
        let provider = SignedSnapshotStateProvider::new(signed, key.verifying_key());
        let labels = ["denied", "first", "lower", "second"].map(String::from);
        let plan = prepare(&provider, &labels, &policies).unwrap();
        let state = provider.snapshot().unwrap();
        let actions = plan.proposer.propose(&state).unwrap();
        let verdicts = plan
            .engine
            .evaluate(&plan.policy, &state, &actions)
            .unwrap();
        assert_eq!(
            verdicts.iter().map(|v| v.allowed).collect::<Vec<_>>(),
            [false, true, true, true]
        );
        for (a, v) in actions.iter().zip(&verdicts) {
            let registers = mprd_mpb::registers_from_preimages_v1(
                &mprd_core::hash::state_hash_preimage(&state),
                &candidate_hash_preimage(a),
                &[(b"cap", 1), (b"score", 0)],
            )
            .unwrap();
            assert_eq!(registers[0], a.score.0);
            assert_eq!(v.allowed, registers[0] <= registers[1]);
        }
        let decision = DefaultSelector
            .select(&plan.policy, &state, &actions, &verdicts)
            .unwrap();
        assert_eq!(decision.chosen_index, 1);
        let retry = prepare(&provider, &["second".into(), "first".into()], &policies).unwrap();
        assert_eq!(plan.nonce, retry.nonce);
    }

    #[test]
    fn production_refuses_unbound_requests_and_bad_artifacts() {
        let (key, mut signed, mut policies) = fixture();
        let provider = SignedSnapshotStateProvider::new(signed.clone(), key.verifying_key());
        for labels in [
            vec![],
            vec!["unknown".into()],
            vec!["first".into(), "first".into()],
            vec!["lower".into(); 65],
        ] {
            assert!(prepare(&provider, &labels, &policies).is_err());
        }
        let labels = ["first".into()];
        signed.fields.remove("cap");
        let tampered = SignedSnapshotStateProvider::new(signed.clone(), key.verifying_key());
        assert!(prepare(&tampered, &labels, &policies).is_err());
        let incomplete =
            SignedStateSnapshotV1::sign(&key, 42, signed.fields, HashMap::new()).unwrap();
        assert!(prepare(
            &SignedSnapshotStateProvider::new(incomplete, key.verifying_key()),
            &labels,
            &policies
        )
        .is_err());
        policies.values_mut().next().unwrap().bytecode.push(0);
        assert!(prepare(&provider, &labels, &policies).is_err());
        policies.clear();
        assert!(prepare(&provider, &labels, &policies).is_err());
    }

    #[test]
    fn request_cannot_supply_action_bytes_or_scores() {
        assert!(
            serde_json::from_str::<super::super::RunRequest>(r#"{"proposals":["review"]}"#).is_ok()
        );
        for raw in [
            r#"{"proposals":[{"label":"review","score":1}]}"#,
            r#"{"proposals":["ok"],"params":{}}"#,
        ] {
            assert!(serde_json::from_str::<super::super::RunRequest>(raw).is_err());
        }
    }

    /// Full handler and signed temporary fixture. No network sink or deployed credentials.
    #[tokio::test]
    #[ignore = "requires real embedded MPB guest and local r0vm"]
    async fn live_signed_mpb_receipt_to_file() {
        exercise_signed_sink(Sink::File).await;
    }

    #[tokio::test]
    #[ignore = "requires real embedded MPB guest and local r0vm"]
    async fn live_signed_mpb_receipt_to_loopback() {
        exercise_signed_sink(Sink::Loopback).await;
    }

    #[tokio::test]
    #[ignore = "requires real embedded MPB guest and local r0vm"]
    async fn live_signed_mpb_uncertain_acknowledgement() {
        exercise_signed_sink(Sink::Uncertain).await;
    }

    #[tokio::test]
    #[ignore = "requires real embedded MPB guest and local r0vm"]
    async fn live_signed_mpb_governed_delivery() {
        exercise_signed_sink(Sink::Governed).await;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sink {
        Governed,
        File,
        Loopback,
        Uncertain,
    }

    async fn exercise_signed_sink(sink: Sink) {
        use super::super::{
            router_tests::test_state,
            run_handler,
            status_tests::{encode_mpb_artifact, valid_trustless_serve_config},
            RunRequest,
        };
        use axum::{extract::State, Json};
        use mprd_risc0_shared::{policy_exec_kind_mpb_id_v1, policy_exec_version_id_v1};
        use mprd_zk::{
            manifest::{GuestImageEntryV1, GuestImageManifestV1},
            registry_state::{AuthorizedPolicyV1, RegistryStateV1, SignedRegistryStateV1},
        };
        use std::fs;
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .try_init();
        assert!(std::env::var_os("RISC0_DEV_MODE").is_none());
        assert_eq!(std::env::var("RISC0_PROVER").as_deref(), Ok("ipc"));
        let image_id = super::embedded_image().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut app = test_state(&tmp);
        let mut config = valid_trustless_serve_config(&tmp);
        let (signer, mut signed, policies) = fixture();
        let kind_name = "agent_capability_expand";
        if sink == Sink::Governed {
            signed
                .fields
                .insert("mprd_governance_v1".into(), Value::String(kind_name.into()));
            signed =
                SignedStateSnapshotV1::sign(&signer, 41, signed.fields, HashMap::new()).unwrap();
        }
        let (&policy_hash, mpb) = policies.iter().next().unwrap();
        let bindings: Vec<_> = mpb
            .variables
            .iter()
            .map(|(s, r)| (s.as_str(), *r))
            .collect();
        let artifact = encode_mpb_artifact(&mpb.bytecode, &bindings);
        fs::write(
            config
                .policy_artifacts_dir
                .as_ref()
                .unwrap()
                .join(hex::encode(policy_hash.0)),
            artifact,
        )
        .unwrap();
        let key = TokenSigningKey::generate();
        let kind = policy_exec_kind_mpb_id_v1();
        let ver = policy_exec_version_id_v1();
        let manifest = GuestImageManifestV1::sign(
            &key,
            1,
            vec![GuestImageEntryV1 {
                policy_exec_kind_id: kind,
                policy_exec_version_id: ver,
                image_id,
            }],
        )
        .unwrap();
        let registry = SignedRegistryStateV1::sign(
            &key,
            2,
            RegistryStateV1 {
                policy_epoch: 1,
                registry_root: Hash32([9; 32]),
                authorized_policies: vec![AuthorizedPolicyV1 {
                    policy_hash,
                    policy_exec_kind_id: kind,
                    policy_exec_version_id: ver,
                    policy_source_kind_id: Some([0x31; 32]),
                    policy_source_hash: Some(Hash32([0x41; 32])),
                }],
                guest_image_manifest: manifest,
            },
        )
        .unwrap();
        fs::write(
            config.registry_state_path.as_ref().unwrap(),
            serde_json::to_vec(&registry).unwrap(),
        )
        .unwrap();
        fs::write(
            config.state_snapshot_path.as_ref().unwrap(),
            serde_json::to_vec(&signed).unwrap(),
        )
        .unwrap();
        config.registry_verifying_key_hex = Some(hex::encode(key.verifying_key().to_bytes()));
        config.state_verifying_key_hex = Some(hex::encode(signer.verifying_key().to_bytes()));
        config.anti_replay = Some(crate::commands::AntiReplayConfig {
            nonce_store_dir: Some(tmp.path().join("nonce")),
        });
        let root = tmp.path().join("effects");
        let (tx, mut received) = tokio::sync::mpsc::unbounded_channel();
        let server = if sink != Sink::File {
            assert!(std::env::var_os("MPRD_EXECUTOR_API_KEY").is_none());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            config.execution.executor_type = "idempotent_http".into();
            config.execution.http_url = Some(format!("http://{}", listener.local_addr().unwrap()));
            config.execution.effect_journal_dir = Some(root.clone());
            let route = axum::routing::post(
                move |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    let key = headers["idempotency-key"].to_str().unwrap().to_owned();
                    tx.send((key, body)).unwrap();
                    if sink == Sink::Uncertain {
                        // The receiver got the request but did not acknowledge it.
                        Json(serde_json::json!({}))
                    } else {
                        Json(serde_json::json!({"success":true}))
                    }
                },
            );
            let router = axum::Router::new().route("/execute", route);
            Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            }))
        } else {
            config.execution.executor_type = "idempotent_file".into();
            config.execution.audit_file = Some(root.clone());
            None
        };
        if sink == Sink::Governed {
            use super::super::governance;
            let app_key = TokenSigningKey::generate();
            let safety_key = TokenSigningKey::generate();
            let approvals_path = tmp.path().join("approvals.json");
            let state = signed.to_state_snapshot(&signer.verifying_key()).unwrap();
            assert!(governance::authorize(&config, &registry, &state).is_err());
            config.signed_governance = Some(crate::commands::SignedGovernance {
                owner: "editorial".into(),
                node: "review".into(),
                policy_hash_hex: hex::encode(policy_hash.0),
                policy_epoch: 1,
                state_epoch: 41,
                update_kind: kind_name.into(),
                offer_label: "first".into(),
                app_key_hex: hex::encode(app_key.verifying_key().to_bytes()),
                safety_key_hex: hex::encode(safety_key.verifying_key().to_bytes()),
                approvals_path: approvals_path.clone(),
            });
            let subject = governance::subject(&config, &registry, &state).unwrap();
            let mut approvals = serde_json::json!({
                "app_signature_hex": hex::encode(app_key.sign_bytes(&subject.message("app").unwrap()))
            });
            fs::write(&approvals_path, approvals.to_string()).unwrap();
            assert!(governance::authorize(&config, &registry, &state).is_err());
            approvals["safety_signature_hex"] =
                hex::encode(safety_key.sign_bytes(&subject.message("safety").unwrap())).into();
            fs::write(&approvals_path, approvals.to_string()).unwrap();
            let admitted = governance::authorize(&config, &registry, &state)
                .unwrap()
                .unwrap();
            let mut changed = config.clone();
            changed.execution.http_url = Some("https://example.org".into());
            assert!(governance::authorize(&changed, &registry, &state).is_err());
            let mut changed = config.clone();
            changed.signed_governance.as_mut().unwrap().safety_key_hex =
                hex::encode(app_key.verifying_key().to_bytes());
            assert!(governance::subject(&changed, &registry, &state).is_err());
            let new_registry =
                SignedRegistryStateV1::sign(&key, 3, registry.state.clone()).unwrap();
            assert!(governance::authorize(&config, &new_registry, &state).is_err());
            let token = mprd_core::DecisionToken {
                policy_hash,
                policy_ref: mprd_core::PolicyRef {
                    policy_epoch: 1,
                    registry_root: registry.state.registry_root,
                },
                state_hash: state.state_hash,
                state_ref: state.state_ref.clone(),
                chosen_action_hash: super::signed_offer(&state, "first").unwrap().candidate_hash,
                nonce_or_tx_hash: super::replay_slot(&state),
                timestamp_ms: 0,
                signature: vec![],
            };
            admitted.recheck(&token).unwrap();
            fs::write(&approvals_path, "{}").unwrap();
            assert!(admitted.recheck(&token).is_err());
            fs::write(&approvals_path, approvals.to_string()).unwrap();
        }
        // The real CLI runs startup validation before starting its runtime.
        // A blocking HTTP client must be constructed outside async contexts.
        app.config = tokio::task::spawn_blocking(move || {
            super::super::validate_serve_startup_config(&config, false).unwrap();
            config
        })
        .await
        .unwrap();
        assert_eq!(super::super::signed_image(&app.config).unwrap(), image_id);
        let mut pinned = app.config.clone();
        pinned.risc0_image_id = Some(hex::encode(image_id));
        assert_eq!(super::super::signed_image(&pinned).unwrap(), image_id);
        pinned.risc0_image_id = Some("11".repeat(32));
        assert!(super::super::signed_image(&pinned).is_err());
        let request = |names: &[&str]| {
            Json(RunRequest {
                proposals: Some(names.iter().map(|x| x.to_string()).collect()),
                state: None,
            })
        };
        let busy = app.proof_slots.clone().try_acquire_owned().unwrap();
        let refused = run_handler(State(app.clone()), request(&["first"])).await.0;
        assert!(!refused.success && refused.message.unwrap().contains("busy"));
        drop(busy);
        let denied = run_handler(State(app.clone()), request(&["denied"]))
            .await
            .0;
        assert!(!denied.success);
        let dir = root.join(hex::encode(policy_hash.0));
        assert!(!dir.exists());
        let store = app.store.clone();
        if sink == Sink::Governed {
            let alternate = run_handler(State(app.clone()), request(&["second", "first"]))
                .await
                .0;
            assert!(!alternate.success && alternate.message.unwrap().contains("approved offer"));
            assert!(store
                .list_summaries(std::time::Duration::ZERO)
                .unwrap()
                .is_empty());
            assert!(!dir.exists() && received.try_recv().is_err());
        }
        let got = run_handler(
            State(app.clone()),
            request(&["denied", "first", "lower", "second"]),
        )
        .await
        .0;
        assert_eq!(got.success, sink != Sink::Uncertain, "{:?}", got.message);
        let records = store.list_summaries(std::time::Duration::ZERO).unwrap();
        assert_eq!(records.len(), 1);
        let record = store.read_record(&records[0].id).unwrap();
        use crate::operator::api::ExecutionStatus;
        if sink == Sink::Uncertain {
            assert!(got.message.unwrap().contains("uncertain remote outcome"));
            assert!(matches!(
                record.summary.execution_status,
                ExecutionStatus::Unresolved
            ));
            assert!(record.execution.is_none());
            let config = app.config.clone();
            let err = tokio::task::spawn_blocking(move || {
                super::super::validate_serve_startup_config(&config, false)
            })
            .await
            .unwrap()
            .unwrap_err();
            assert!(err.to_string().contains("pending barrier"), "{err}");
        } else {
            assert!(matches!(
                record.summary.execution_status,
                ExecutionStatus::Success
            ));
            let execution = record.execution.as_ref().unwrap();
            assert!(execution.success && execution.message.is_none());
            assert_eq!(execution.executor, app.config.execution.executor_type);
        }
        let archived = store
            .decision_dir(&records[0].id)
            .join("signed_governance_v1.json");
        if sink == Sink::Governed {
            let file = fs::read(&archived).unwrap();
            let evidence: serde_json::Value = serde_json::from_slice(&file).unwrap();
            let state = signed.to_state_snapshot(&signer.verifying_key()).unwrap();
            let subject =
                super::super::governance::subject(&app.config, &registry, &state).unwrap();
            for role in ["app", "safety"] {
                assert_eq!(
                    evidence[format!("{role}_message_hex")],
                    hex::encode(subject.message(role).unwrap())
                );
                assert_eq!(
                    evidence["signatures"][format!("{role}_signature_hex")]
                        .as_str()
                        .unwrap()
                        .len(),
                    128
                );
            }
            assert!(!String::from_utf8(file).unwrap().contains("http://"));
        } else {
            assert!(!archived.exists());
        }
        let proof = &record.proof;
        assert!(proof.execution_binding_vector_hash.is_some());
        assert!(proof.execution_ready_packet_hash.is_some());
        assert!(proof.execution_boundary_refinement_hash.is_some());
        let duplicate = run_handler(State(app.clone()), request(&["second", "first"]))
            .await
            .0;
        assert!(!duplicate.success, "second effect accepted for same state");
        assert!(
            duplicate
                .message
                .as_deref()
                .unwrap_or_default()
                .to_lowercase()
                .contains("replay"),
            "{:?}",
            duplicate.message
        );
        let snapshot = super::super::load_signed_state_provider_from_config(&app.config)
            .unwrap()
            .snapshot()
            .unwrap();
        let check = || {
            super::recheck_inputs(
                &app.config,
                &registry,
                &snapshot.state_hash,
                &snapshot.state_ref,
            )
        };
        check().unwrap();
        let registry_path = app.config.registry_state_path.as_ref().unwrap();
        let mut other = registry.clone();
        other.state.policy_epoch += 1;
        fs::write(registry_path, serde_json::to_vec(&other).unwrap()).unwrap();
        assert!(check().is_err());
        fs::write(registry_path, serde_json::to_vec(&registry).unwrap()).unwrap();
        fs::write(app.config.state_snapshot_path.as_ref().unwrap(), b"{}").unwrap();
        assert!(check().is_err());
        let paths: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|p| p.unwrap().path())
            .collect();
        assert_eq!(paths.len(), 1);
        let entry: serde_json::Value =
            serde_json::from_slice(&fs::read(&paths[0]).unwrap()).unwrap();
        let Value::Bytes(first) = &signed.fields["mprd_offer_v1_first"] else {
            panic!()
        };
        if let Some(server) = server {
            let (key, body) = received.try_recv().unwrap();
            assert!(received.try_recv().is_err(), "duplicate HTTP delivery");
            assert_eq!(
                paths[0].file_name().unwrap().to_str().unwrap(),
                if sink == Sink::Uncertain {
                    format!("{key}.pending.json")
                } else {
                    format!("{key}.committed.json")
                }
            );
            if sink == Sink::Governed {
                assert_eq!(body["governance_update_kind"], kind_name);
                for name in [
                    "governance_profile_app_ok",
                    "governance_profile_safety_ok",
                    "governance_link_ok",
                ] {
                    assert_eq!(body[name], true, "{name}");
                }
            }
            assert_eq!(body["idempotency_key_v1"], key);
            assert_eq!(body["action_preimage_hex"], hex::encode(first));
            assert_eq!(body["action_hash"], entry["action_hash"]);
            assert_eq!(body["policy_hash"], hex::encode(policy_hash.0));
            let receipt = hex::decode(body["proof_receipt_hex"].as_str().unwrap()).unwrap();
            assert!(!receipt.is_empty());
            // Compare the receipt without requiring sensitive preimage retention.
            let saved =
                fs::read(store.decision_dir(&records[0].id).join(&proof.receipt_path)).unwrap();
            let packed =
                mprd_core::wire::wrap_v1(mprd_core::wire::WireKind::ZkReceiptBincode, 0, &receipt);
            assert!(
                packed == saved,
                "HTTP receipt differs from the verified audit record"
            );
            assert_eq!(entry["idempotency_key_v1"], key);
            assert!(entry.get("action_preimage_hex").is_none());
            assert!(entry.get("proof_receipt_hex").is_none());
            server.abort();
        } else {
            assert_eq!(entry["action_preimage_hex"], hex::encode(first));
        }
        eprintln!(
            "verified MPB image {} and checked the exact selected action",
            hex::encode(image_id)
        );
    }
}
