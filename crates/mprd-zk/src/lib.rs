//! MPRD ZK and Deployment Mode Library
//!
//! This crate provides zero-knowledge proof infrastructure and deployment modes
//! for the MPRD (Model Proposes, Rules Decide) system.
//!
//! # Recommended Production Configuration
//!
//! **Risc0 is the recommended default** for production deployments requiring
//! trustless verification. MPB (Mode B-Lite) is experimental and should only
//! be used for internal high-frequency checks where full ZK is not required.
//!
//! ```rust,ignore
//! use mprd_zk::{ProductionConfig, create_production_attestor};
//!
//! // Production: Use Risc0 (Mode B-Full)
//! let config = ProductionConfig::risc0_default(image_id);
//! let attestor = create_production_attestor(&config)?;
//!
//! // Development/Testing: Use MPB (experimental)
//! let config = ProductionConfig::experimental_mpb();

#![cfg_attr(test, allow(deprecated))]
//! let attestor = create_production_attestor(&config)?;
//! ```
//!
//! # Deployment Modes
//!
//! | Mode | Trust | Default | Use Case |
//! |------|-------|---------|----------|
//! | A (Local) | Operator | ❌ | Internal testing only |
//! | B-Full (Risc0) | Trustless | ✅ | **Production default** |
//! | B-Lite (MPB) | Computational | ❌ | Experimental, internal |
//! | C (Private) | Trustless + Private | ❌ | Privacy-required scenarios |
//!
//! # Decentralization Features
//!
//! - **Multi-Attestor**: K-of-N quorum for attestation
//! - **Threshold Verification**: Multiple verifiers must agree
//! - **Distributed Policy Storage**: IPFS/Arweave interfaces
//!
//! # Privacy Features
//!
//! - **Commitment Schemes**: Hide values while proving properties
//! - **Encrypted State**: AES-256-GCM encryption
//! - **Selective Disclosure**: Reveal only necessary fields

pub mod abi;
pub mod artifact_repo_integration;
pub mod bounded_deser;
pub mod decentralization;
pub mod error;
pub mod external_verifier;
pub mod manifest;
pub mod manifest_verifier;
#[deprecated(note = "Legacy deployment modes; use mprd_zk::modes_v2 or top-level v2 exports.")]
pub mod modes;
pub mod modes_v2;
pub mod mpb_lite;
pub mod policy_artifacts;
pub mod policy_fetch;
pub mod privacy;
pub mod registry_bound_attestor;
pub mod registry_state;
pub mod risc0_host;
pub mod security;
pub mod verification;

use std::sync::Arc;

// Re-export robust implementations (v2)
pub use modes_v2::{
    compute_candidate_set_hash, create_robust_attestor, create_robust_private_attestor,
    create_robust_verifier, DeploymentMode, ModeConfig, RobustMpbAttestor, RobustMpbVerifier,
    RobustPrivateAttestor, RobustPrivateVerifier, RobustRisc0Attestor, RobustRisc0Verifier,
};

// Re-export error types
pub use error::{ModeError, ModeResult};

// Re-export security utilities
pub use security::{validate_decision_allowed, validate_timestamp, Invariant, SecurityChecker};

// Re-export external verifier
pub use external_verifier::{ExternalVerifier, VerificationRequest, VerificationResponse};

// Re-export verification step type
pub use verification::VerificationStep;

// Re-export MPB B-Lite proof artifact
pub use mpb_lite::{
    MpbLiteArtifactV1, MPB_LITE_ARTIFACT_VERSION_V1, MPB_LITE_ARTIFACT_VERSION_V2,
    MPB_LITE_ARTIFACT_VERSION_V3, MPB_LITE_CURRENT_ARTIFACT_VERSION,
};

// Re-export decentralization primitives
pub use decentralization::{
    governance_admission_witness_from_gate_input_v1,
    AggregatedAttestation,
    AnchorType,
    CommitmentAnchor,
    DistributedPolicyStore,
    GovernanceGateInput,
    GovernanceMode,
    GovernanceProfile,
    IpfsPolicyStore,
    MultiAttestor,
    ProfileConfig,
    TauGovernanceRunner,
    ThresholdConfig,
    ThresholdVerificationResult,
    ThresholdVerifier,
    // Governance profile types
    UpdateKind,
};

// Re-export policy fetching primitives (production wiring)
pub use policy_fetch::{DirPolicyArtifactStore, InMemoryPolicyArtifactStore, PolicyArtifactStore};
pub use registry_bound_attestor::{
    RegistryBoundRisc0MpbAttestor, RegistryBoundRisc0TauCompiledAttestor,
};

// Re-export privacy primitives
pub use privacy::{
    mode_c_disclosure_binding_hash_v1, Commitment, CommitmentGenerator, CommitmentOpening,
    CommitmentScheme, EncryptedState, EncryptionConfig, EncryptionWitness,
    PrivateAttestationConfig, PrivateAttestationResult, Property, PropertyProof,
    SelectiveDisclosure, SelectiveDisclosureBuilder, StateEncryptor,
};

// Re-export Risc0 host integration (real proofs only)
pub use risc0_host::{
    create_risc0_attestor, create_risc0_verifier, MpbPolicyArtifactV1, MpbPolicyProvider,
    Risc0Attestor, Risc0HostConfig, Risc0MpbAttestor, Risc0Verifier,
};

// Re-export the decision-level Risc0 ABI
pub use mprd_risc0_shared::{
    GuestInputV1, GuestInputV2, GuestInputV3, GuestJournalV1, GuestJournalV2, GuestJournalV3,
    MpbGuestInputV1, MpbGuestInputV2, MpbGuestInputV3, MpbVarBindingV1, JOURNAL_VERSION,
    JOURNAL_VERSION_V1, JOURNAL_VERSION_V2, JOURNAL_VERSION_V3,
};

pub type RegistryBoundAttestorAndVerifier = (
    mprd_core::PolicyRef,
    Box<dyn mprd_core::ZkAttestor>,
    Box<dyn mprd_core::ZkLocalVerifier>,
);

#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRegistryExecutionMetadataPacketV1 {
    execution_authorization: mprd_core::ExecutionAuthorizationMetadataPacketV1,
    signed_registry_bridge: crate::registry_state::SignedRegistryBridgeMetadataPacketV1,
}

impl SignedRegistryExecutionMetadataPacketV1 {
    pub fn execution_authorization(&self) -> &mprd_core::ExecutionAuthorizationMetadataPacketV1 {
        &self.execution_authorization
    }

    pub fn signed_registry_bridge(
        &self,
    ) -> &crate::registry_state::SignedRegistryBridgeMetadataPacketV1 {
        &self.signed_registry_bridge
    }
}

#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryGovernanceExecutionAuthorizationPacketV1 {
    execution_authorization: mprd_core::ExecutionAuthorizationWitnessV1,
    signed_registry_execution_metadata: SignedRegistryExecutionMetadataPacketV1,
}

impl RegistryGovernanceExecutionAuthorizationPacketV1 {
    pub fn execution_authorization(&self) -> &mprd_core::ExecutionAuthorizationWitnessV1 {
        &self.execution_authorization
    }

    pub fn signed_registry_execution_metadata(&self) -> &SignedRegistryExecutionMetadataPacketV1 {
        &self.signed_registry_execution_metadata
    }
}

#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRegistryExecutionRefinementPacketV1 {
    execution_ready: mprd_core::ExecutionReadyPacketV1,
    execution_binding_vector: mprd_core::ExecutionBindingVectorPacketV1,
    execution_boundary_refinement: mprd_core::ExecutionBoundaryRefinementPacketV1,
    signed_registry_execution_metadata: SignedRegistryExecutionMetadataPacketV1,
}

impl SignedRegistryExecutionRefinementPacketV1 {
    pub fn execution_ready(&self) -> &mprd_core::ExecutionReadyPacketV1 {
        &self.execution_ready
    }

    pub fn execution_binding_vector(&self) -> &mprd_core::ExecutionBindingVectorPacketV1 {
        &self.execution_binding_vector
    }

    pub fn execution_boundary_refinement(&self) -> &mprd_core::ExecutionBoundaryRefinementPacketV1 {
        &self.execution_boundary_refinement
    }

    pub fn signed_registry_execution_metadata(&self) -> &SignedRegistryExecutionMetadataPacketV1 {
        &self.signed_registry_execution_metadata
    }
}

/// Create a registry-bound Risc0 MPB attestor that fetches policy artifacts by `policy_hash`.
///
/// This is the production-grade proving path for mpb-v1:
/// - policy authorization is checked against verifier-trusted registry state (epoch/root pinned),
/// - guest image routing uses the signed guest-image manifest,
/// - policy bytes are fetched by content ID and fail-closed validated.
pub fn create_registry_bound_mpb_v1_attestor_from_signed_registry_state<
    S: PolicyArtifactStore + 'static,
>(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
    mpb_fuel_limit: u32,
) -> mprd_core::Result<(mprd_core::PolicyRef, Box<dyn mprd_core::ZkAttestor>)> {
    use crate::registry_state::{
        signed_registry_checkpoint_attestation_hash_v1, RegistryStatePolicyAuthorizationProvider,
        RegistryStateProvider, SignedStaticRegistryStateProvider,
    };
    use mprd_risc0_methods::MPRD_MPB_GUEST_ELF;

    let registry_checkpoint_attestation_hash =
        signed_registry_checkpoint_attestation_hash_v1(&signed_registry_state);
    let provider = Arc::new(SignedStaticRegistryStateProvider::new(
        signed_registry_state,
        registry_state_verifying_key,
    ));
    let state = RegistryStateProvider::get(provider.as_ref())?;
    state.verify_manifest(&manifest_verifying_key)?;

    let policy_ref = mprd_core::PolicyRef {
        policy_epoch: state.policy_epoch,
        registry_root: state.registry_root,
    };

    let authorization: Arc<dyn crate::registry_state::PolicyAuthorizationProvider> = Arc::new(
        RegistryStatePolicyAuthorizationProvider::new(provider, manifest_verifying_key)
            .with_required_policy_source_mapping(true),
    );

    let attestor = crate::registry_bound_attestor::RegistryBoundRisc0MpbAttestor::new(
        MPRD_MPB_GUEST_ELF,
        policy_ref.clone(),
        mpb_fuel_limit,
        registry_checkpoint_attestation_hash,
        authorization,
        Arc::new(store),
    );
    Ok((policy_ref, Box::new(attestor)))
}

/// Create a registry-bound Risc0 Tau-compiled (TCV) attestor that fetches policy artifacts by `policy_hash`.
///
/// This is the production-grade proving path for tau_compiled_v1:
/// - policy authorization is checked against verifier-trusted registry state (epoch/root pinned),
/// - guest image routing uses the signed guest-image manifest,
/// - policy bytes are fetched by content ID and fail-closed validated.
pub fn create_registry_bound_tau_compiled_v1_attestor_from_signed_registry_state<
    S: PolicyArtifactStore + 'static,
>(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
) -> mprd_core::Result<(mprd_core::PolicyRef, Box<dyn mprd_core::ZkAttestor>)> {
    use crate::policy_fetch::RegistryBoundTauCompiledPolicyProviderAdapter;
    use crate::registry_state::{
        signed_registry_checkpoint_attestation_hash_v1, RegistryStatePolicyAuthorizationProvider,
        RegistryStateProvider, SignedStaticRegistryStateProvider,
    };
    use mprd_risc0_methods::MPRD_TAU_COMPILED_GUEST_ELF;

    let registry_checkpoint_attestation_hash =
        signed_registry_checkpoint_attestation_hash_v1(&signed_registry_state);
    let provider = Arc::new(SignedStaticRegistryStateProvider::new(
        signed_registry_state,
        registry_state_verifying_key,
    ));
    let state = RegistryStateProvider::get(provider.as_ref())?;
    state.verify_manifest(&manifest_verifying_key)?;

    let policy_ref = mprd_core::PolicyRef {
        policy_epoch: state.policy_epoch,
        registry_root: state.registry_root,
    };

    let authorization: Arc<dyn crate::registry_state::PolicyAuthorizationProvider> = Arc::new(
        RegistryStatePolicyAuthorizationProvider::new(provider, manifest_verifying_key)
            .with_required_policy_source_mapping(true),
    );

    let policy_provider = Arc::new(RegistryBoundTauCompiledPolicyProviderAdapter::new(
        policy_ref.clone(),
        Arc::clone(&authorization),
        Arc::new(store),
    ));

    let attestor = crate::registry_bound_attestor::RegistryBoundRisc0TauCompiledAttestor::new(
        MPRD_TAU_COMPILED_GUEST_ELF,
        policy_ref.clone(),
        registry_checkpoint_attestation_hash,
        authorization,
        policy_provider,
    );
    Ok((policy_ref, Box::new(attestor)))
}

/// Create a registry-bound Risc0 MPB attestor from a verified artifact-repo commit.
///
/// This is a constructor-gated bridge from the concrete artifact-repo production profile into the
/// existing registry-bound production proving path.
pub fn create_registry_bound_mpb_v1_attestor_from_verified_repo_commit<
    S: PolicyArtifactStore + 'static,
>(
    verified_commit: &crate::artifact_repo_integration::VerifiedRepoCommitV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
    mpb_fuel_limit: u32,
) -> mprd_core::Result<(mprd_core::PolicyRef, Box<dyn mprd_core::ZkAttestor>)> {
    let policy_ref =
        crate::artifact_repo_integration::policy_ref_from_verified_repo_commit(verified_commit)?;
    let signed_registry_state =
        crate::artifact_repo_integration::signed_registry_state_from_verified_repo_commit(
            verified_commit,
        )?;
    let (derived_ref, attestor) = create_registry_bound_mpb_v1_attestor_from_signed_registry_state(
        signed_registry_state,
        registry_state_verifying_key,
        manifest_verifying_key,
        store,
        mpb_fuel_limit,
    )?;
    if derived_ref != policy_ref {
        return Err(mprd_core::MprdError::ZkError(
            "verified repo commit policy_ref drifted inside registry-bound attestor factory".into(),
        ));
    }
    Ok((policy_ref, attestor))
}

/// Create a registry-bound Risc0 tau_compiled attestor from a verified artifact-repo commit.
///
/// This is a constructor-gated bridge from the concrete artifact-repo production profile into the
/// existing registry-bound production proving path.
pub fn create_registry_bound_tau_compiled_v1_attestor_from_verified_repo_commit<
    S: PolicyArtifactStore + 'static,
>(
    verified_commit: &crate::artifact_repo_integration::VerifiedRepoCommitV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
) -> mprd_core::Result<(mprd_core::PolicyRef, Box<dyn mprd_core::ZkAttestor>)> {
    let policy_ref =
        crate::artifact_repo_integration::policy_ref_from_verified_repo_commit(verified_commit)?;
    let signed_registry_state =
        crate::artifact_repo_integration::signed_registry_state_from_verified_repo_commit(
            verified_commit,
        )?;
    let (derived_ref, attestor) =
        create_registry_bound_tau_compiled_v1_attestor_from_signed_registry_state(
            signed_registry_state,
            registry_state_verifying_key,
            manifest_verifying_key,
            store,
        )?;
    if derived_ref != policy_ref {
        return Err(mprd_core::MprdError::ZkError(
            "verified repo commit policy_ref drifted inside registry-bound attestor factory".into(),
        ));
    }
    Ok((policy_ref, attestor))
}

/// Create a production verifier from a verified artifact-repo commit.
///
/// This is a constructor-gated bridge from the concrete artifact-repo production profile into the
/// shipped registry-bound production verifier.
pub fn create_production_verifier_from_verified_repo_commit(
    verified_commit: &crate::artifact_repo_integration::VerifiedRepoCommitV1,
    registry_state_verifying_key: &mprd_core::TokenVerifyingKey,
    manifest_verifying_key: &mprd_core::TokenVerifyingKey,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    let signed_registry_state =
        crate::artifact_repo_integration::signed_registry_state_from_verified_repo_commit(
            verified_commit,
        )?;
    create_production_verifier_from_signed_registry_state_with_manifest_key(
        signed_registry_state,
        registry_state_verifying_key,
        manifest_verifying_key,
    )
}

/// Bridge a locally verified bundle into the shared RC1 execute-ready packet using concrete
/// verifier-trusted registry authorization and an optional concrete governance gate input.
///
/// This narrows the remaining runtime refinement gap by re-deriving execution authorization from:
/// - a concrete registry authorization provider,
/// - the observed state snapshot, and
/// - an optional `GovernanceGateInput`.
///
/// If both the state-prepared governance rails and `governance_input` are present, they must
/// admit the exact same core governance witness or execution fails closed.
pub fn prepare_execution_ready_from_registry_and_governance_v1<'a>(
    verified: mprd_core::VerifiedBundle<'a>,
    state: &'a mprd_core::StateSnapshot,
    authorization_provider: &dyn crate::registry_state::PolicyAuthorizationProvider,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
) -> mprd_core::Result<mprd_core::ExecutionReadyBundle<'a>> {
    prepare_execution_ready_from_registry_and_governance_inner_v1(
        verified,
        state,
        authorization_provider,
        governance_input,
        None,
    )
}

pub fn signed_registry_bridge_metadata_packet_from_witness_v1(
    bridge: &mprd_core::ExecutionRegistryBridgeWitnessV1,
) -> crate::registry_state::SignedRegistryBridgeMetadataPacketV1 {
    let registry_authorization = bridge.registry_authorization();
    crate::registry_state::SignedRegistryBridgeMetadataPacketV1 {
        registry_authorization: crate::registry_state::RegistryAuthorizationAttestationMetadataV1 {
            resolution_hash: *registry_authorization.resolution_hash(),
            exec_kind_id: registry_authorization.exec_kind_id().0,
            exec_version_id: registry_authorization.exec_version_id().0,
            image_id: registry_authorization.image_id().0,
            policy_source_kind_id: registry_authorization
                .policy_source_kind_id()
                .map(|id| id.0),
            policy_source_hash: registry_authorization.policy_source_hash().copied(),
        },
        registry_checkpoint_attestation_hash: bridge
            .registry_checkpoint_attestation_hash()
            .copied(),
    }
}

pub fn signed_registry_execution_metadata_packet_from_ready_v1(
    ready: &mprd_core::ExecutionReadyBundle<'_>,
) -> mprd_core::Result<SignedRegistryExecutionMetadataPacketV1> {
    let authorization = ready.authorization().ok_or_else(|| {
        mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet requires execution authorization witness"
                .into(),
        )
    })?;
    let bridge = ready.bridge().ok_or_else(|| {
        mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet requires signed registry bridge witness"
                .into(),
        )
    })?;
    Ok(SignedRegistryExecutionMetadataPacketV1 {
        execution_authorization: mprd_core::execution_authorization_metadata_packet_from_witness_v1(
            authorization,
        ),
        signed_registry_bridge: signed_registry_bridge_metadata_packet_from_witness_v1(bridge),
    })
}

fn reconcile_registry_governance_sources_v1(
    state: &mprd_core::StateSnapshot,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
) -> mprd_core::Result<Option<mprd_core::GovernanceAdmissionWitnessV1>> {
    let state_governance = mprd_core::governance_admission_witness_v1(state)?;
    let input_governance = governance_input
        .map(crate::decentralization::governance_admission_witness_from_gate_input_v1)
        .transpose()?;

    match (state_governance, input_governance) {
        (Some(from_state), Some(from_input)) => {
            if from_state != from_input {
                return Err(mprd_core::MprdError::InvalidInput(
                    "concrete governance gate input drifted from state-prepared governance rails"
                        .into(),
                ));
            }
            Ok(Some(from_state))
        }
        (Some(from_state), None) => Ok(Some(from_state)),
        (None, Some(from_input)) => Ok(Some(from_input)),
        (None, None) => Ok(None),
    }
}

/// Compile the exact execution-authorization metadata packet from concrete registry/governance
/// sources instead of reconstructing it only from the rebuilt ready bundle.
pub fn execution_authorization_metadata_packet_from_registry_and_governance_v1(
    token: &mprd_core::DecisionToken,
    state: &mprd_core::StateSnapshot,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
) -> mprd_core::Result<mprd_core::ExecutionAuthorizationMetadataPacketV1> {
    let governance = reconcile_registry_governance_sources_v1(state, governance_input)?;
    Ok(
        mprd_core::execution_authorization_metadata_packet_from_attestation_v1(
            &mprd_core::execution_authorization_attestation_from_fields_v1(
                &token.policy_hash,
                &token.policy_ref,
                &token.state_hash,
                &token.state_ref,
                governance,
            ),
        ),
    )
}

/// Compile the exact signed-registry execution metadata packet directly from concrete registry
/// resolution plus optional governance gate input.
pub fn signed_registry_execution_metadata_packet_from_registry_and_governance_v1(
    token: &mprd_core::DecisionToken,
    state: &mprd_core::StateSnapshot,
    resolution: &crate::registry_state::AuthorizedPolicyResolutionV1,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
    registry_checkpoint_attestation_hash: Option<mprd_core::Hash32>,
) -> mprd_core::Result<SignedRegistryExecutionMetadataPacketV1> {
    if resolution.authorized_policy.policy_hash != token.policy_hash {
        return Err(mprd_core::MprdError::InvalidInput(
            "resolved registry authorization drifted from verified policy_hash".into(),
        ));
    }

    Ok(SignedRegistryExecutionMetadataPacketV1 {
        execution_authorization:
            execution_authorization_metadata_packet_from_registry_and_governance_v1(
                token,
                state,
                governance_input,
            )?,
        signed_registry_bridge: crate::registry_state::SignedRegistryBridgeMetadataPacketV1 {
            registry_authorization:
                crate::registry_state::registry_authorization_attestation_metadata_from_resolution_v1(
                    resolution,
                ),
            registry_checkpoint_attestation_hash,
        },
    })
}

/// Compile the concrete ready-bridge authorization packet from verifier-trusted registry
/// resolution, observed state, and optional concrete governance gate input.
///
/// This is the smallest grouped runtime object on the current ready-bridge seam that carries:
/// - the live `ExecutionAuthorizationWitnessV1` used to rebuild `ExecutionReadyBundle`, and
/// - the exact grouped `SignedRegistryExecutionMetadataPacketV1` expected from proof metadata.
pub fn registry_governance_execution_authorization_packet_v1(
    verified: &mprd_core::VerifiedBundle<'_>,
    state: &mprd_core::StateSnapshot,
    resolution: &crate::registry_state::AuthorizedPolicyResolutionV1,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
    registry_checkpoint_attestation_hash: Option<mprd_core::Hash32>,
) -> mprd_core::Result<RegistryGovernanceExecutionAuthorizationPacketV1> {
    let authority = mprd_core::policy_authority_witness_v1(
        &verified.token().policy_hash,
        &verified.token().policy_ref,
    )?;
    let state_binding = mprd_core::state_provenance::state_binding_witness_v1(state);
    let governance = reconcile_registry_governance_sources_v1(state, governance_input)?;
    let execution_authorization = mprd_core::execution_authorization_witness_v1(
        verified,
        &authority,
        &state_binding,
        governance,
    )?;
    let signed_registry_execution_metadata =
        signed_registry_execution_metadata_packet_from_registry_and_governance_v1(
            verified.token(),
            state,
            resolution,
            governance_input,
            registry_checkpoint_attestation_hash,
        )?;
    if mprd_core::execution_authorization_metadata_packet_from_witness_v1(&execution_authorization)
        != *signed_registry_execution_metadata.execution_authorization()
    {
        return Err(mprd_core::MprdError::InvalidInput(
            "concrete registry/governance execution authorization packet drifted from grouped execution metadata".into(),
        ));
    }
    Ok(RegistryGovernanceExecutionAuthorizationPacketV1 {
        execution_authorization,
        signed_registry_execution_metadata,
    })
}

pub fn signed_registry_execution_metadata_packet_from_metadata_v1(
    metadata: &std::collections::HashMap<String, String>,
    policy_hash: &mprd_core::PolicyHash,
    policy_ref: &mprd_core::PolicyRef,
    state_hash: &mprd_core::StateHash,
    state_ref: &mprd_core::StateRef,
) -> mprd_core::Result<Option<SignedRegistryExecutionMetadataPacketV1>> {
    let execution_authorization =
        mprd_core::execution_authorization_metadata_packet_from_attestation_metadata_v1(
            metadata,
            policy_hash,
            policy_ref,
            state_hash,
            state_ref,
        )?;
    let signed_registry_bridge =
        crate::registry_state::signed_registry_bridge_metadata_packet_from_metadata_v1(metadata)?;

    match (execution_authorization, signed_registry_bridge) {
        (None, None) => Ok(None),
        (Some(execution_authorization), Some(signed_registry_bridge)) => {
            Ok(Some(SignedRegistryExecutionMetadataPacketV1 {
                execution_authorization,
                signed_registry_bridge,
            }))
        }
        (None, Some(_)) => Err(mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet requires execution authorization metadata"
                .into(),
        )),
        (Some(_), None) => Err(mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet requires signed registry bridge metadata"
                .into(),
        )),
    }
}

pub fn signed_registry_execution_refinement_packet_from_ready_v1(
    ready: &mprd_core::ExecutionReadyBundle<'_>,
    state: &mprd_core::StateSnapshot,
    candidates: &[mprd_core::CandidateAction],
    verdicts: &[mprd_core::RuleVerdict],
    decision: &mprd_core::Decision,
) -> mprd_core::Result<SignedRegistryExecutionRefinementPacketV1> {
    Ok(SignedRegistryExecutionRefinementPacketV1 {
        execution_ready: ready.packet().clone(),
        execution_binding_vector:
            mprd_core::execution_binding_vector_packet_from_verified_decision_v1(
                ready.token(),
                ready.proof(),
                state,
                candidates,
                verdicts,
                decision,
            )?,
        execution_boundary_refinement:
            mprd_core::execution_boundary_refinement_packet_from_ready_v1(ready),
        signed_registry_execution_metadata:
            signed_registry_execution_metadata_packet_from_ready_v1(ready)?,
    })
}

fn prepare_execution_ready_from_registry_and_governance_inner_v1<'a>(
    verified: mprd_core::VerifiedBundle<'a>,
    state: &'a mprd_core::StateSnapshot,
    authorization_provider: &dyn crate::registry_state::PolicyAuthorizationProvider,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
    registry_checkpoint_attestation_hash: Option<mprd_core::Hash32>,
) -> mprd_core::Result<mprd_core::ExecutionReadyBundle<'a>> {
    let resolution = authorization_provider
        .resolve(&verified.token().policy_hash, &verified.token().policy_ref)?;
    crate::registry_state::verify_registry_authorization_attestation_metadata_v1(
        verified.proof(),
        &resolution,
    )?;
    let concrete_authorization_packet = registry_governance_execution_authorization_packet_v1(
        &verified,
        state,
        &resolution,
        governance_input,
        registry_checkpoint_attestation_hash,
    )?;

    let authority = concrete_authorization_packet
        .execution_authorization()
        .policy_authority()
        .clone();
    let state_binding = concrete_authorization_packet
        .execution_authorization()
        .state_binding()
        .clone();
    let governance = concrete_authorization_packet
        .execution_authorization()
        .governance()
        .cloned();
    mprd_core::verify_execution_authorization_attestation_metadata_v1(
        verified.proof(),
        &authority,
        &state_binding,
        governance.as_ref(),
    )?;

    let ready = mprd_core::prepare_execution_ready_with_authorization(
        verified,
        &authority,
        &state_binding,
        governance,
    )?;
    let registry_authorization = mprd_core::registry_authorization_witness_v1(
        crate::registry_state::registry_authorization_attestation_hash_v1(&resolution),
        mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_kind_id),
        mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_version_id),
        mprd_core::artifact_repo::Id32(resolution.image_id),
        resolution
            .authorized_policy
            .policy_source_kind_id
            .map(mprd_core::artifact_repo::Id32),
        resolution.authorized_policy.policy_source_hash,
    )?;
    let bridge = mprd_core::execution_registry_bridge_witness_v1(
        &verified.token().policy_hash,
        registry_authorization,
        registry_checkpoint_attestation_hash,
    )?;
    let ready = mprd_core::prepare_execution_ready_with_registry_bridge(&ready, bridge)?;
    let actual_metadata_packet = signed_registry_execution_metadata_packet_from_metadata_v1(
        &verified.proof().attestation_metadata,
        &verified.token().policy_hash,
        &verified.token().policy_ref,
        &verified.token().state_hash,
        &verified.token().state_ref,
    )?
    .ok_or_else(|| {
        mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet missing from attestation metadata".into(),
        )
    })?;
    if actual_metadata_packet != *concrete_authorization_packet.signed_registry_execution_metadata()
    {
        return Err(mprd_core::MprdError::InvalidInput(
            "signed registry execution metadata packet drifted from ready bridge context".into(),
        ));
    }
    let ready_metadata_packet = signed_registry_execution_metadata_packet_from_ready_v1(&ready)?;
    if ready.authorization() != Some(concrete_authorization_packet.execution_authorization()) {
        return Err(mprd_core::MprdError::InvalidInput(
            "ready authorization witness drifted from concrete registry/governance authorization packet"
                .into(),
        ));
    }
    if ready_metadata_packet != *concrete_authorization_packet.signed_registry_execution_metadata()
    {
        return Err(mprd_core::MprdError::InvalidInput(
            "ready bridge reconstruction drifted from concrete registry/governance metadata packet"
                .into(),
        ));
    }
    Ok(ready)
}

/// Convenience wrapper for the common production case where the registry authority surface is a
/// signed checkpoint plus manifest verifying key.
pub fn prepare_execution_ready_from_signed_registry_and_governance_v1<'a>(
    verified: mprd_core::VerifiedBundle<'a>,
    state: &'a mprd_core::StateSnapshot,
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
) -> mprd_core::Result<mprd_core::ExecutionReadyBundle<'a>> {
    let expected_checkpoint_hash =
        crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(
            &signed_registry_state,
        );
    crate::registry_state::verify_signed_registry_checkpoint_attestation_metadata_v1(
        verified.proof(),
        &signed_registry_state,
    )?;
    let provider = Arc::new(
        crate::registry_state::SignedStaticRegistryStateProvider::new(
            signed_registry_state,
            registry_state_verifying_key,
        ),
    );
    let authorization = crate::registry_state::RegistryStatePolicyAuthorizationProvider::new(
        provider,
        manifest_verifying_key,
    )
    .with_required_policy_source_mapping(true);
    prepare_execution_ready_from_registry_and_governance_inner_v1(
        verified,
        state,
        &authorization,
        governance_input,
        Some(expected_checkpoint_hash),
    )
}

/// Execute a locally verified bundle only after rebuilding the live ready packet from concrete
/// registry authorization and optional concrete governance input.
pub fn execute_verified_with_registry_and_governance_v1<E: mprd_core::ExecutorAdapter>(
    verified: mprd_core::VerifiedBundle<'_>,
    state: &mprd_core::StateSnapshot,
    authorization_provider: &dyn crate::registry_state::PolicyAuthorizationProvider,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
    executor: &E,
) -> mprd_core::Result<mprd_core::ExecutionResult> {
    let ready = prepare_execution_ready_from_registry_and_governance_v1(
        verified,
        state,
        authorization_provider,
        governance_input,
    )?;
    executor.execute_ready(&ready)
}

/// Convenience wrapper for the common production case where the registry authority surface is a
/// signed checkpoint plus manifest verifying key and execution should happen immediately.
pub fn execute_verified_from_signed_registry_and_governance_v1<E: mprd_core::ExecutorAdapter>(
    verified: mprd_core::VerifiedBundle<'_>,
    state: &mprd_core::StateSnapshot,
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    governance_input: Option<&crate::decentralization::GovernanceGateInput>,
    executor: &E,
) -> mprd_core::Result<mprd_core::ExecutionResult> {
    let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
        verified,
        state,
        signed_registry_state,
        registry_state_verifying_key,
        manifest_verifying_key,
        governance_input,
    )?;
    executor.execute_ready(&ready)
}

/// Create registry-bound mpb-v1 attestor + verifier from a signed registry checkpoint.
///
/// This is the safest wiring for production deployments:
/// - uses the verifier-trusted registry snapshot for both proving and verifying,
/// - routes guest image IDs via the signed manifest,
/// - and fetches policy artifacts by `policy_hash` from the provided store.
pub fn create_registry_bound_mpb_v1_attestor_and_verifier_from_signed_registry_state<
    S: PolicyArtifactStore + 'static,
>(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
    mpb_fuel_limit: u32,
) -> mprd_core::Result<RegistryBoundAttestorAndVerifier> {
    // Clone the signed checkpoint so both sides verify the exact same bytes.
    let signed_for_attestor = signed_registry_state.clone();
    let signed_for_verifier = signed_registry_state;

    let (policy_ref, attestor) = create_registry_bound_mpb_v1_attestor_from_signed_registry_state(
        signed_for_attestor,
        registry_state_verifying_key.clone(),
        manifest_verifying_key.clone(),
        store,
        mpb_fuel_limit,
    )?;

    let verifier = create_production_verifier_from_signed_registry_state_with_manifest_key(
        signed_for_verifier,
        &registry_state_verifying_key,
        &manifest_verifying_key,
    )?;

    Ok((policy_ref, attestor, verifier))
}

/// Create registry-bound tau_compiled_v1 attestor + verifier from a signed registry checkpoint.
pub fn create_registry_bound_tau_compiled_v1_attestor_and_verifier_from_signed_registry_state<
    S: PolicyArtifactStore + 'static,
>(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
) -> mprd_core::Result<RegistryBoundAttestorAndVerifier> {
    let signed_for_attestor = signed_registry_state.clone();
    let signed_for_verifier = signed_registry_state;

    let (policy_ref, attestor) =
        create_registry_bound_tau_compiled_v1_attestor_from_signed_registry_state(
            signed_for_attestor,
            registry_state_verifying_key.clone(),
            manifest_verifying_key.clone(),
            store,
        )?;

    let verifier = create_production_verifier_from_signed_registry_state_with_manifest_key(
        signed_for_verifier,
        &registry_state_verifying_key,
        &manifest_verifying_key,
    )?;

    Ok((policy_ref, attestor, verifier))
}

/// Create registry-bound mpb-v1 attestor + verifier from a verified artifact-repo commit.
pub fn create_registry_bound_mpb_v1_attestor_and_verifier_from_verified_repo_commit<
    S: PolicyArtifactStore + 'static,
>(
    verified_commit: &crate::artifact_repo_integration::VerifiedRepoCommitV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
    mpb_fuel_limit: u32,
) -> mprd_core::Result<RegistryBoundAttestorAndVerifier> {
    let policy_ref =
        crate::artifact_repo_integration::policy_ref_from_verified_repo_commit(verified_commit)?;
    let (derived_ref, attestor) = create_registry_bound_mpb_v1_attestor_from_verified_repo_commit(
        verified_commit,
        registry_state_verifying_key.clone(),
        manifest_verifying_key.clone(),
        store,
        mpb_fuel_limit,
    )?;
    if derived_ref != policy_ref {
        return Err(mprd_core::MprdError::ZkError(
            "verified repo commit policy_ref drifted inside registry-bound mpb pair factory".into(),
        ));
    }
    let verifier = create_production_verifier_from_verified_repo_commit(
        verified_commit,
        &registry_state_verifying_key,
        &manifest_verifying_key,
    )?;
    Ok((policy_ref, attestor, verifier))
}

/// Create registry-bound tau_compiled_v1 attestor + verifier from a verified artifact-repo commit.
pub fn create_registry_bound_tau_compiled_v1_attestor_and_verifier_from_verified_repo_commit<
    S: PolicyArtifactStore + 'static,
>(
    verified_commit: &crate::artifact_repo_integration::VerifiedRepoCommitV1,
    registry_state_verifying_key: mprd_core::TokenVerifyingKey,
    manifest_verifying_key: mprd_core::TokenVerifyingKey,
    store: S,
) -> mprd_core::Result<RegistryBoundAttestorAndVerifier> {
    let policy_ref =
        crate::artifact_repo_integration::policy_ref_from_verified_repo_commit(verified_commit)?;
    let (derived_ref, attestor) =
        create_registry_bound_tau_compiled_v1_attestor_from_verified_repo_commit(
            verified_commit,
            registry_state_verifying_key.clone(),
            manifest_verifying_key.clone(),
            store,
        )?;
    if derived_ref != policy_ref {
        return Err(mprd_core::MprdError::ZkError(
            "verified repo commit policy_ref drifted inside registry-bound tau_compiled pair factory"
                .into(),
        ));
    }
    let verifier = create_production_verifier_from_verified_repo_commit(
        verified_commit,
        &registry_state_verifying_key,
        &manifest_verifying_key,
    )?;
    Ok((policy_ref, attestor, verifier))
}

// =============================================================================
// Production Configuration (Risc0 Default)
// =============================================================================

use serde::{Deserialize, Serialize};

/// Production configuration with Risc0 as default.
///
/// **Risc0 is the recommended production backend.**
/// MPB is experimental and should only be used for development/testing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProductionConfig {
    /// The backend to use.
    pub backend: ProductionBackend,

    /// Risc0 image ID for the mpb-v1 guest (required for Risc0 backend).
    pub risc0_image_id_mpb: Option<[u8; 32]>,

    /// Risc0 image ID for the host-trusted guest (required for Mode C).
    pub risc0_image_id_host_trusted: Option<[u8; 32]>,

    /// MPB policy bytecode (required for mpb-v1 guest attestation).
    pub mpb_policy_bytecode: Option<Vec<u8>>,

    /// MPB policy variable bindings `(name, reg)` (required for mpb-v1 guest attestation).
    pub mpb_policy_variables: Option<Vec<(String, u8)>>,

    /// Number of spot checks (MPB only).
    pub mpb_spot_checks: usize,

    /// Decentralization config (optional).
    pub decentralization: Option<ThresholdConfig>,

    /// Privacy config (optional).
    pub privacy: Option<PrivateAttestationConfig>,
}

/// Production backend selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProductionBackend {
    /// Risc0 ZK (recommended for production).
    Risc0,

    /// MPB computational proofs (experimental, internal only).
    #[deprecated(note = "MPB is experimental. Use Risc0 for production.")]
    MpbExperimental,

    /// Local mode (no proofs, testing only).
    #[deprecated(note = "Local mode provides no trustless guarantees.")]
    LocalTesting,
}

impl ProductionConfig {
    /// Create a Risc0 production config using the mpb-v1 guest.
    pub fn risc0_mpb_v1(
        image_id: [u8; 32],
        policy_bytecode: Vec<u8>,
        policy_variables: Vec<(String, u8)>,
    ) -> Self {
        Self {
            backend: ProductionBackend::Risc0,
            risc0_image_id_mpb: Some(image_id),
            risc0_image_id_host_trusted: None,
            mpb_policy_bytecode: Some(policy_bytecode),
            mpb_policy_variables: Some(policy_variables),
            mpb_spot_checks: 0,
            decentralization: None,
            privacy: None,
        }
    }

    /// Create a Risc0 production config (deprecated; use `risc0_mpb_v1`).
    #[deprecated(note = "Use risc0_mpb_v1(image_id, policy_bytecode, policy_variables)")]
    pub fn risc0_default(image_id: [u8; 32]) -> Self {
        Self {
            backend: ProductionBackend::Risc0,
            risc0_image_id_mpb: Some(image_id),
            risc0_image_id_host_trusted: None,
            mpb_policy_bytecode: None,
            mpb_policy_variables: None,
            mpb_spot_checks: 0,
            decentralization: None,
            privacy: None,
        }
    }

    /// Create an experimental MPB config (NOT for production).
    #[deprecated(note = "MPB is experimental. Use risc0_default() for production.")]
    #[allow(deprecated)]
    pub fn experimental_mpb() -> Self {
        Self {
            backend: ProductionBackend::MpbExperimental,
            risc0_image_id_mpb: None,
            risc0_image_id_host_trusted: None,
            mpb_policy_bytecode: None,
            mpb_policy_variables: None,
            mpb_spot_checks: 64,
            decentralization: None,
            privacy: None,
        }
    }

    /// Create a local testing config (NO trustless guarantees).
    #[deprecated(note = "Local mode provides no trustless guarantees.")]
    #[allow(deprecated)]
    pub fn local_testing() -> Self {
        Self {
            backend: ProductionBackend::LocalTesting,
            risc0_image_id_mpb: None,
            risc0_image_id_host_trusted: None,
            mpb_policy_bytecode: None,
            mpb_policy_variables: None,
            mpb_spot_checks: 0,
            decentralization: None,
            privacy: None,
        }
    }

    /// Add decentralization (multi-attestor).
    pub fn with_decentralization(mut self, config: ThresholdConfig) -> Self {
        self.decentralization = Some(config);
        self
    }

    /// Add privacy features.
    pub fn with_privacy(mut self, config: PrivateAttestationConfig) -> Self {
        self.privacy = Some(config);
        self
    }

    /// Check if this is a production-ready config.
    pub fn is_production_ready(&self) -> bool {
        if let Some(privacy) = &self.privacy {
            return matches!(self.backend, ProductionBackend::Risc0)
                && self
                    .risc0_image_id_host_trusted
                    .is_some_and(|id| id != [0u8; 32])
                && privacy.encryption.master_key.is_some()
                && !privacy.encryption.key_id.is_empty();
        }

        matches!(self.backend, ProductionBackend::Risc0)
            && self.risc0_image_id_mpb.is_some()
            && self
                .mpb_policy_bytecode
                .as_ref()
                .is_some_and(|b| !b.is_empty())
            && self.mpb_policy_variables.is_some()
    }

    /// Get warnings for non-production configs.
    pub fn get_warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();

        if let Some(privacy) = &self.privacy {
            if !matches!(self.backend, ProductionBackend::Risc0) {
                warnings.push("Mode C requires Risc0 backend");
            }
            if self.risc0_image_id_host_trusted.is_none() {
                warnings.push("Mode C host-trusted image_id not set - attestation will fail");
            }
            if self
                .risc0_image_id_host_trusted
                .is_some_and(|id| id == [0u8; 32])
            {
                warnings.push("Mode C host-trusted image_id is all-zero - attestation will fail");
            }
            if privacy.encryption.master_key.is_none() {
                warnings.push("Mode C master_key not set - attestation will fail");
            }
            if privacy.encryption.key_id.is_empty() {
                warnings.push("Mode C key_id not set - attestation will fail");
            }
            return warnings;
        }

        #[allow(deprecated)]
        match self.backend {
            ProductionBackend::Risc0 => {
                if self.risc0_image_id_mpb.is_none() {
                    warnings.push("Risc0 mpb guest image_id not set - attestation will fail");
                }
                if self
                    .mpb_policy_bytecode
                    .as_ref()
                    .map(|b| b.is_empty())
                    .unwrap_or(true)
                {
                    warnings.push("MPB policy bytecode not set - attestation will fail");
                }
                if self.mpb_policy_variables.is_none() {
                    warnings.push("MPB policy variables not set - attestation will fail");
                }
            }
            ProductionBackend::MpbExperimental => {
                warnings.push("⚠️ MPB is EXPERIMENTAL - not suitable for production");
                warnings.push("⚠️ MPB provides computational security only, not cryptographic ZK");
            }
            ProductionBackend::LocalTesting => {
                warnings.push("⚠️ Local mode provides NO trustless guarantees");
                warnings.push("⚠️ This mode is for testing ONLY");
            }
        }

        warnings
    }
}

/// Create a production attestor.
///
/// **Risc0 is required for production.** This function will emit warnings
/// for non-production configurations.
pub fn create_production_attestor(
    config: &ProductionConfig,
) -> mprd_core::Result<Box<dyn mprd_core::ZkAttestor>> {
    // Emit warnings
    for warning in config.get_warnings() {
        tracing::warn!("{}", warning);
    }

    if let Some(privacy) = &config.privacy {
        if !matches!(config.backend, ProductionBackend::Risc0) {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires the Risc0 backend".into(),
            ));
        }

        let Some(image_id) = config.risc0_image_id_host_trusted else {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires risc0_image_id_host_trusted; refusing to default to an unspecified guest".into(),
            ));
        };

        if image_id == [0u8; 32] {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C configured with all-zero risc0_image_id_host_trusted; refusing to run with an unspecified guest".into(),
            ));
        }

        if privacy.encryption.key_id.is_empty() {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires a non-empty encryption key_id".into(),
            ));
        }

        let master_key = privacy.encryption.master_key.ok_or_else(|| {
            mprd_core::MprdError::ZkError(
                "Mode C requires encryption master_key; refusing to run without key material"
                    .into(),
            )
        })?;

        let revealed_fields = if !privacy.encryption.revealed_fields.is_empty() {
            privacy.encryption.revealed_fields.clone()
        } else {
            privacy.disclosed_fields.clone()
        };

        let mode_config = modes_v2::ModeConfig::mode_c(image_id, privacy.encryption.key_id.clone());
        let encryption_config = modes_v2::EncryptionConfig {
            key_id: privacy.encryption.key_id.clone(),
            algorithm: "AES-256-GCM".into(),
            master_key: Some(master_key),
            commitment_scheme: privacy.commitment_scheme,
            committed_fields: privacy.encryption.committed_fields.clone(),
            encrypted_fields: privacy.encryption.encrypted_fields.clone(),
            revealed_fields,
        };

        return modes_v2::create_robust_private_attestor(&mode_config, encryption_config);
    }

    #[allow(deprecated)]
    match config.backend {
        ProductionBackend::Risc0 => {
            let Some(image_id) = config.risc0_image_id_mpb else {
                return Err(mprd_core::MprdError::ZkError(
                    "Risc0 backend requires risc0_image_id; refusing to default to an unspecified guest".into(),
                ));
            };

            if image_id == [0u8; 32] {
                return Err(mprd_core::MprdError::ZkError(
                    "Risc0 backend configured with all-zero risc0_image_id; refusing to run with an unspecified guest".into(),
                ));
            }

            let mut mode_config = modes_v2::ModeConfig::mode_b_full(image_id);
            mode_config.mpb_policy_bytecode = config.mpb_policy_bytecode.clone();
            mode_config.mpb_policy_variables = config.mpb_policy_variables.clone();
            create_robust_attestor(&mode_config)
        }
        ProductionBackend::MpbExperimental => {
            tracing::warn!("Using EXPERIMENTAL MPB backend - not for production!");
            let mut mode_config = modes_v2::ModeConfig::mode_b_lite();
            mode_config.mpb_spot_checks = config.mpb_spot_checks;
            mode_config.mpb_policy_bytecode = config.mpb_policy_bytecode.clone();
            mode_config.mpb_policy_variables = config.mpb_policy_variables.clone();
            create_robust_attestor(&mode_config)
        }
        ProductionBackend::LocalTesting => {
            tracing::warn!("Using LOCAL testing mode - NO trustless guarantees!");
            let mut mode_config = modes_v2::ModeConfig::mode_a();
            mode_config.strict_security = false;
            create_robust_attestor(&mode_config)
        }
    }
}

/// Create a production verifier.
pub fn create_production_verifier(
    config: &ProductionConfig,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    for warning in config.get_warnings() {
        tracing::warn!("{}", warning);
    }

    if let Some(privacy) = &config.privacy {
        if !matches!(config.backend, ProductionBackend::Risc0) {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires the Risc0 backend".into(),
            ));
        }

        let Some(image_id) = config.risc0_image_id_host_trusted else {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires risc0_image_id_host_trusted; refusing to default to an unspecified guest".into(),
            ));
        };

        if image_id == [0u8; 32] {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C configured with all-zero risc0_image_id_host_trusted; refusing to run with an unspecified guest".into(),
            ));
        }

        if privacy.encryption.key_id.is_empty() {
            return Err(mprd_core::MprdError::ZkError(
                "Mode C requires a non-empty encryption key_id".into(),
            ));
        }

        let mode_config = modes_v2::ModeConfig::mode_c(image_id, privacy.encryption.key_id.clone());
        return modes_v2::create_robust_verifier(&mode_config);
    }

    #[allow(deprecated)]
    match config.backend {
        ProductionBackend::Risc0 => {
            let Some(image_id) = config.risc0_image_id_mpb else {
                return Err(mprd_core::MprdError::ZkError(
                    "Risc0 backend requires risc0_image_id; refusing to default to an unspecified guest".into(),
                ));
            };

            if image_id == [0u8; 32] {
                return Err(mprd_core::MprdError::ZkError(
                    "Risc0 backend configured with all-zero risc0_image_id; refusing to run with an unspecified guest".into(),
                ));
            }

            let mode_config = modes_v2::ModeConfig::mode_b_full(image_id);
            create_robust_verifier(&mode_config)
        }
        ProductionBackend::MpbExperimental => {
            let mut mode_config = modes_v2::ModeConfig::mode_b_lite();
            mode_config.mpb_spot_checks = config.mpb_spot_checks;
            mode_config.mpb_policy_bytecode = config.mpb_policy_bytecode.clone();
            mode_config.mpb_policy_variables = config.mpb_policy_variables.clone();
            create_robust_verifier(&mode_config)
        }
        ProductionBackend::LocalTesting => {
            let mut mode_config = modes_v2::ModeConfig::mode_a();
            mode_config.strict_security = false;
            create_robust_verifier(&mode_config)
        }
    }
}

/// Create a production verifier using a signed guest image manifest.
///
/// This is the recommended production pattern: verifiers route receipts to an allowlisted image ID
/// derived from a pinned manifest, rather than relying on any untrusted hint.
pub fn create_production_verifier_from_manifest(
    manifest: crate::manifest::GuestImageManifestV1,
    verifying_key: &mprd_core::TokenVerifyingKey,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    let verifier =
        crate::manifest_verifier::ManifestBoundRisc0Verifier::new_verified(manifest, verifying_key)
            .map_err(|e| {
                mprd_core::MprdError::ZkError(format!("Invalid guest image manifest: {e}"))
            })?;
    Ok(Box::new(verifier))
}

/// Create a production verifier using a signed registry checkpoint.
///
/// This enables verifiers to:
/// - fail-closed validate a verifier-trusted registry snapshot (trust anchor),
/// - authorize `policy_hash` at a specific `(policy_epoch, registry_root)`,
/// - route receipts to an allowlisted image ID before verification.
pub fn create_production_verifier_from_signed_registry_state(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    verifying_key: &mprd_core::TokenVerifyingKey,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    create_production_verifier_from_signed_registry_state_with_manifest_key(
        signed_registry_state,
        verifying_key,
        verifying_key,
    )
}

/// Create a production verifier using a signed registry checkpoint, with a separate manifest
/// verifying key.
///
/// Use this when registry checkpoints and guest-image manifests are signed by different keys.
pub fn create_production_verifier_from_signed_registry_state_with_manifest_key(
    signed_registry_state: crate::registry_state::SignedRegistryStateV1,
    registry_state_verifying_key: &mprd_core::TokenVerifyingKey,
    manifest_verifying_key: &mprd_core::TokenVerifyingKey,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    use crate::registry_state::{
        signed_registry_checkpoint_attestation_hash_v1, RegistryBoundRisc0Verifier,
        SignedStaticRegistryStateProvider,
    };
    use std::sync::Arc;

    signed_registry_state
        .verify_with_key(registry_state_verifying_key)
        .map_err(|e| {
            mprd_core::MprdError::ZkError(format!("Invalid registry_state checkpoint: {e}"))
        })?;
    let expected_registry_checkpoint_attestation_hash =
        signed_registry_checkpoint_attestation_hash_v1(&signed_registry_state);

    let provider = Arc::new(SignedStaticRegistryStateProvider::new(
        signed_registry_state,
        registry_state_verifying_key.clone(),
    ));

    let verifier = RegistryBoundRisc0Verifier::new(provider, manifest_verifying_key.clone())
        .with_required_policy_source_mapping(true)
        .with_expected_registry_checkpoint_attestation_hash(
            expected_registry_checkpoint_attestation_hash,
        );
    Ok(Box::new(verifier))
}

/// Create a production verifier using a weighted-quorum signed registry checkpoint.
///
/// This enables "weighted voting" committees to authorize registry snapshots:
/// a checkpoint is accepted if the sum of weights of distinct trusted signers who signed it meets
/// or exceeds `required_weight`.
///
/// Verifiers still evaluate `ValidDecision(bundle, registry_state)` fail-closed:
/// - registry checkpoint signatures are validated against `trusted_signer_weights`
/// - the embedded guest image manifest is validated against `manifest_verifying_key`
/// - policy authorization is enforced at `(policy_epoch, registry_root)`
/// - receipt verification is routed to an allowlisted image ID chosen from the registry state
pub fn create_production_verifier_from_weighted_quorum_registry_state(
    signed_registry_state: crate::registry_state::WeightedQuorumSignedRegistryStateV1,
    trusted_signer_weights: std::collections::HashMap<[u8; 32], u32>,
    manifest_verifying_key: &mprd_core::TokenVerifyingKey,
) -> mprd_core::Result<Box<dyn mprd_core::ZkLocalVerifier>> {
    use crate::registry_state::{
        RegistryBoundRisc0Verifier, WeightedQuorumSignedRegistryStateProvider,
    };
    use std::sync::Arc;

    signed_registry_state
        .verify_with_trusted_signer_weights(&trusted_signer_weights)
        .map_err(|e| {
            mprd_core::MprdError::ZkError(format!(
                "Invalid weighted-quorum registry_state checkpoint: {e}"
            ))
        })?;

    let provider = Arc::new(WeightedQuorumSignedRegistryStateProvider::new(
        signed_registry_state,
        trusted_signer_weights,
        manifest_verifying_key.clone(),
    ));

    let verifier = RegistryBoundRisc0Verifier::new(provider, manifest_verifying_key.clone())
        .with_required_policy_source_mapping(true);
    Ok(Box::new(verifier))
}

use mprd_core::{
    CandidateAction, Decision, DecisionToken, MprdError, ProofBundle, Result, StateSnapshot,
    VerificationStatus, ZkAttestor, ZkLocalVerifier,
};

/// Configuration for the Risc0-based ZK pipeline.
///
/// This is a placeholder; additional fields (e.g. image ID, method ID) will be
/// added when Risc0 is fully wired in.
#[derive(Clone)]
pub struct Risc0Config {
    pub method_elf: &'static [u8],
}

pub struct Risc0ZkAttestor {
    #[allow(dead_code)]
    config: Risc0Config,
}

impl Risc0ZkAttestor {
    pub fn new(config: Risc0Config) -> Self {
        Self { config }
    }
}

impl ZkAttestor for Risc0ZkAttestor {
    /// Current behavior:
    /// - Always returns `MprdError::ZkError("ZK attestation not implemented")`.
    ///
    /// This is deliberate to avoid silent insecure operation before the
    /// Risc0 pipeline is fully implemented.
    fn attest_ready(
        &self,
        ready: &mprd_core::AttestationReadyBundle<'_>,
        candidates: &[CandidateAction],
    ) -> Result<ProofBundle> {
        self.attest(ready.token(), ready.decision(), ready.state(), candidates)
    }

    fn attest(
        &self,
        _token: &DecisionToken,
        _decision: &Decision,
        _state: &StateSnapshot,
        _candidates: &[CandidateAction],
    ) -> Result<ProofBundle> {
        Err(MprdError::ZkError(
            "ZK attestation not implemented; wire Risc0 before use".into(),
        ))
    }
}

/// Local verifier backed by Risc0 receipts.
pub struct Risc0ZkLocalVerifier {
    #[allow(dead_code)]
    config: Risc0Config,
}

impl Risc0ZkLocalVerifier {
    pub fn new(config: Risc0Config) -> Self {
        Self { config }
    }
}

impl ZkLocalVerifier for Risc0ZkLocalVerifier {
    /// Current behavior:
    /// - Always returns `VerificationStatus::Failure` with a descriptive
    ///   message.
    ///
    /// This prevents accidental acceptance of unverified actions while the
    /// ZK pipeline is still under construction.
    fn verify(&self, _token: &DecisionToken, _proof: &ProofBundle) -> VerificationStatus {
        VerificationStatus::Failure(
            "ZK local verification not implemented; wire Risc0 before use".into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact_repo_integration::verify_repo_commit_production_profile;
    use crate::manifest::{GuestImageEntryV1, GuestImageManifestV1};
    use crate::policy_fetch::InMemoryPolicyArtifactStore;
    use crate::registry_state::{
        insert_registry_authorization_attestation_metadata_v1, AuthorizedPolicyV1,
        PolicyAuthorizationProvider, RegistryStatePolicyAuthorizationProvider, RegistryStateV1,
        SignedRegistryStateV1, SignedStaticRegistryStateProvider,
    };
    use mprd_core::artifact_repo::commit::CommitFields;
    use mprd_core::artifact_repo::{
        create_signed_commit_with_token_key, encode_blob, mst_insert, BlockStore, Key,
        MemoryBlockStore, TrustAnchors, KEY_MANIFEST_GUEST_IMAGE_MANIFEST_V1,
        KEY_REGISTRY_POLICY_EPOCH, KEY_REGISTRY_REGISTRY_ROOT,
        KEY_REGISTRY_SIGNED_REGISTRY_STATE_V2,
    };
    use mprd_core::Hash32;
    use mprd_core::PolicyRef;
    use mprd_core::{CandidateAction, Score, TokenSigningKey, Value};
    use mprd_risc0_shared::{
        policy_exec_kind_mpb_id_v1, policy_exec_kind_tau_compiled_id_v1, policy_exec_version_id_v1,
    };
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn dummy_hash(byte: u8) -> Hash32 {
        Hash32([byte; 32])
    }

    fn dummy_policy_ref() -> PolicyRef {
        PolicyRef {
            policy_epoch: 1,
            registry_root: dummy_hash(99),
        }
    }

    fn dummy_config() -> Risc0Config {
        Risc0Config { method_elf: &[] }
    }

    fn signed_registry_state_without_source_mapping(
        exec_kind_id: [u8; 32],
        policy_hash: Hash32,
    ) -> SignedRegistryStateV1 {
        let signer = mprd_core::TokenSigningKey::from_seed(&[0x42; 32]);
        let manifest = GuestImageManifestV1::sign(
            &signer,
            1,
            vec![GuestImageEntryV1 {
                policy_exec_kind_id: exec_kind_id,
                policy_exec_version_id: policy_exec_version_id_v1(),
                image_id: [0x77; 32],
            }],
        )
        .expect("manifest");
        let state = RegistryStateV1 {
            policy_epoch: 1,
            registry_root: dummy_hash(0x33),
            authorized_policies: vec![AuthorizedPolicyV1 {
                policy_hash,
                policy_exec_kind_id: exec_kind_id,
                policy_exec_version_id: policy_exec_version_id_v1(),
                policy_source_kind_id: None,
                policy_source_hash: None,
            }],
            guest_image_manifest: manifest,
        };
        SignedRegistryStateV1::sign(&signer, 123, state).expect("signed registry_state")
    }

    fn signed_registry_state_with_source_mapping(
        exec_kind_id: [u8; 32],
        policy_hash: Hash32,
    ) -> SignedRegistryStateV1 {
        let signer = mprd_core::TokenSigningKey::from_seed(&[0x52; 32]);
        let manifest = GuestImageManifestV1::sign(
            &signer,
            1,
            vec![GuestImageEntryV1 {
                policy_exec_kind_id: exec_kind_id,
                policy_exec_version_id: policy_exec_version_id_v1(),
                image_id: [0x88; 32],
            }],
        )
        .expect("manifest");
        let state = RegistryStateV1 {
            policy_epoch: 1,
            registry_root: dummy_hash(0x44),
            authorized_policies: vec![AuthorizedPolicyV1 {
                policy_hash,
                policy_exec_kind_id: exec_kind_id,
                policy_exec_version_id: policy_exec_version_id_v1(),
                policy_source_kind_id: Some([0x90; 32]),
                policy_source_hash: Some(dummy_hash(0x91)),
            }],
            guest_image_manifest: manifest,
        };
        SignedRegistryStateV1::sign(&signer, 124, state).expect("signed registry_state")
    }

    fn valid_http_call_candidate() -> CandidateAction {
        CandidateAction {
            action_type: "http_call".into(),
            params: HashMap::from([
                ("http_method".into(), Value::String("GET".into())),
                (
                    "http_url".into(),
                    Value::String("https://example.com/health".into()),
                ),
            ]),
            score: Score(1),
            candidate_hash: dummy_hash(0x55),
        }
    }

    fn build_verified_repo_commit_for_exec_kind(
        exec_kind_id: [u8; 32],
        policy_hash: Hash32,
    ) -> (
        crate::artifact_repo_integration::VerifiedRepoCommitV1,
        mprd_core::TokenVerifyingKey,
        mprd_core::TokenVerifyingKey,
        PolicyRef,
    ) {
        let store = MemoryBlockStore::new();

        let commit_signer = TokenSigningKey::from_seed(&[0x61; 32]);
        let manifest_signer = TokenSigningKey::from_seed(&[0x62; 32]);
        let registry_signer = TokenSigningKey::from_seed(&[0x63; 32]);

        let commit_pub = commit_signer.verifying_key().to_bytes();
        let manifest_pub = manifest_signer.verifying_key().to_bytes();
        let registry_pub = registry_signer.verifying_key().to_bytes();

        let trust_anchors = TrustAnchors::new()
            .with_commit_signer(commit_pub)
            .with_manifest_signer(manifest_pub)
            .with_registry_checkpoint_signer(registry_pub);

        let policy_epoch = 7u64;
        let registry_root = Hash32([0x39; 32]);

        let entries = vec![GuestImageEntryV1 {
            policy_exec_kind_id: exec_kind_id,
            policy_exec_version_id: policy_exec_version_id_v1(),
            image_id: [0x71; 32],
        }];
        let manifest =
            GuestImageManifestV1::sign(&manifest_signer, 123, entries).expect("manifest sign");
        let manifest_json = serde_json::to_vec(&manifest).expect("manifest json");
        let manifest_signing = manifest.signing_bytes_v1().expect("manifest signing bytes");
        let manifest_digest =
            mprd_core::artifact_repo::Id32(Sha256::digest(&manifest_signing).into());

        let state = RegistryStateV1 {
            policy_epoch,
            registry_root,
            authorized_policies: vec![AuthorizedPolicyV1 {
                policy_hash,
                policy_exec_kind_id: exec_kind_id,
                policy_exec_version_id: policy_exec_version_id_v1(),
                policy_source_kind_id: None,
                policy_source_hash: None,
            }],
            guest_image_manifest: manifest.clone(),
        };
        let signed_registry =
            SignedRegistryStateV1::sign(&registry_signer, 456, state).expect("registry sign");
        let signed_registry_json = serde_json::to_vec(&signed_registry).expect("registry json");

        let epoch_blob = encode_blob(&policy_epoch.to_le_bytes()).unwrap();
        let epoch_id = mprd_core::artifact_repo::compute_block_id(&epoch_blob);
        store.put(epoch_id, epoch_blob).unwrap();

        let rr_blob = encode_blob(&registry_root.0).unwrap();
        let rr_id = mprd_core::artifact_repo::compute_block_id(&rr_blob);
        store.put(rr_id, rr_blob).unwrap();

        let manifest_blob = encode_blob(&manifest_json).unwrap();
        let manifest_id = mprd_core::artifact_repo::compute_block_id(&manifest_blob);
        store.put(manifest_id, manifest_blob).unwrap();

        let reg_blob = encode_blob(&signed_registry_json).unwrap();
        let reg_id = mprd_core::artifact_repo::compute_block_id(&reg_blob);
        store.put(reg_id, reg_blob).unwrap();

        let mut root = mst_insert(&store, None, &Key::new(KEY_REGISTRY_POLICY_EPOCH), epoch_id)
            .expect("insert epoch");
        root = mst_insert(
            &store,
            Some(root),
            &Key::new(KEY_REGISTRY_REGISTRY_ROOT),
            rr_id,
        )
        .expect("insert registry root");
        root = mst_insert(
            &store,
            Some(root),
            &Key::new(KEY_MANIFEST_GUEST_IMAGE_MANIFEST_V1),
            manifest_id,
        )
        .expect("insert manifest");
        root = mst_insert(
            &store,
            Some(root),
            &Key::new(KEY_REGISTRY_SIGNED_REGISTRY_STATE_V2),
            reg_id,
        )
        .expect("insert signed registry");

        let (commit_id, commit_bytes) = create_signed_commit_with_token_key(
            CommitFields {
                repo_version: 1,
                prev_commit: mprd_core::artifact_repo::Id32::ZERO,
                commit_height: 1,
                repo_root: root,
                policy_epoch,
                registry_root: mprd_core::artifact_repo::Id32(registry_root.0),
                manifest_digest,
                signed_at_ms: 999,
            },
            &commit_signer,
        );
        store.put(commit_id, commit_bytes.clone()).unwrap();

        let verified = verify_repo_commit_production_profile(
            &store,
            commit_id,
            &commit_bytes,
            trust_anchors,
            10_000,
        )
        .expect("verify");

        (
            verified,
            registry_signer.verifying_key(),
            manifest_signer.verifying_key(),
            PolicyRef {
                policy_epoch,
                registry_root,
            },
        )
    }

    struct AcceptAllVerifier;

    impl mprd_core::ZkLocalVerifier for AcceptAllVerifier {
        fn verify(
            &self,
            _token: &mprd_core::DecisionToken,
            _proof: &mprd_core::ProofBundle,
        ) -> mprd_core::VerificationStatus {
            mprd_core::VerificationStatus::Success
        }
    }

    fn verify_bundle<'a>(
        token: &'a mprd_core::DecisionToken,
        proof: &'a mprd_core::ProofBundle,
    ) -> mprd_core::VerifiedBundle<'a> {
        mprd_core::verify_for_execution(&AcceptAllVerifier, token, proof)
            .expect("verify_for_execution")
    }

    fn ready_bridge_fixture() -> (
        mprd_core::DecisionToken,
        mprd_core::ProofBundle,
        mprd_core::StateSnapshot,
        GovernanceGateInput,
        SignedRegistryStateV1,
        mprd_core::TokenVerifyingKey,
        mprd_core::TokenVerifyingKey,
    ) {
        let policy_hash = dummy_hash(0x21);
        let signed =
            signed_registry_state_with_source_mapping(policy_exec_kind_mpb_id_v1(), policy_hash);
        let registry_vk =
            mprd_core::TokenVerifyingKey::from_bytes(&signed.signer_pubkey).expect("registry vk");
        let manifest_vk = registry_vk.clone();
        let policy_ref = mprd_core::PolicyRef {
            policy_epoch: signed.state.policy_epoch,
            registry_root: signed.state.registry_root,
        };
        let action = valid_http_call_candidate();
        let chosen_action_hash = mprd_core::hash::hash_candidate(&action);
        let state_ref = mprd_core::StateRef {
            state_source_id: dummy_hash(0x61),
            state_epoch: 9,
            state_attestation_hash: dummy_hash(0x62),
        };
        let state = mprd_core::StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::from([
                (
                    mprd_core::GOVERNANCE_INPUT_IS_POLICY_TWEAK_V1.into(),
                    vec![1u8],
                ),
                (
                    mprd_core::GOVERNANCE_INPUT_IS_SAFETY_CHANGE_V1.into(),
                    vec![0u8],
                ),
                (
                    mprd_core::GOVERNANCE_INPUT_IS_CAP_EXPAND_V1.into(),
                    vec![0u8],
                ),
                (
                    mprd_core::GOVERNANCE_INPUT_PROFILE_APP_OK_V1.into(),
                    vec![1u8],
                ),
                (
                    mprd_core::GOVERNANCE_INPUT_PROFILE_SAFETY_OK_V1.into(),
                    vec![0u8],
                ),
                (mprd_core::GOVERNANCE_INPUT_LINK_OK_V1.into(), vec![1u8]),
            ]),
            state_hash: dummy_hash(0x63),
            state_ref: state_ref.clone(),
        };
        let token = mprd_core::DecisionToken {
            policy_hash,
            policy_ref,
            state_hash: state.state_hash,
            state_ref,
            chosen_action_hash,
            nonce_or_tx_hash: dummy_hash(0x64),
            timestamp_ms: 123,
            signature: vec![],
        };
        let governance_input = GovernanceGateInput {
            update_kind: UpdateKind::PolicyTweak.to_bv8(),
            profile_app_ok: true,
            profile_safety_ok: false,
            link_ok: true,
        };
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk.clone(),
        );
        let resolution = provider
            .resolve(&token.policy_hash, &token.policy_ref)
            .expect("resolve");
        let governance =
            governance_admission_witness_from_gate_input_v1(&governance_input).expect("governance");
        let mut proof = mprd_core::ProofBundle {
            policy_hash: token.policy_hash,
            state_hash: token.state_hash,
            candidate_set_hash: dummy_hash(0x65),
            chosen_action_hash,
            limits_hash: mprd_core::limits::limits_hash_v1(&[]),
            limits_bytes: vec![],
            chosen_action_preimage: mprd_core::hash::candidate_hash_preimage(&action),
            risc0_receipt: vec![1, 2, 3],
            attestation_metadata: HashMap::new(),
        };
        insert_registry_authorization_attestation_metadata_v1(
            &mut proof.attestation_metadata,
            &resolution,
        );
        crate::registry_state::insert_registry_checkpoint_attestation_metadata_v1(
            &mut proof.attestation_metadata,
            &crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed),
        );
        mprd_core::insert_governance_attestation_metadata_v1(
            &mut proof.attestation_metadata,
            &governance,
        );
        mprd_core::insert_execution_authorization_attestation_metadata_v1(
            &mut proof.attestation_metadata,
            &token,
            &state,
            Some(&governance),
        );

        (
            token,
            proof,
            state,
            governance_input,
            signed,
            registry_vk,
            manifest_vk,
        )
    }

    type AlignedReadyBridgeExecutionFixture = (
        mprd_core::DecisionToken,
        mprd_core::ProofBundle,
        mprd_core::StateSnapshot,
        GovernanceGateInput,
        SignedRegistryStateV1,
        mprd_core::TokenVerifyingKey,
        mprd_core::TokenVerifyingKey,
        Vec<mprd_core::CandidateAction>,
        Vec<mprd_core::RuleVerdict>,
        mprd_core::Decision,
    );

    fn aligned_ready_bridge_execution_fixture() -> AlignedReadyBridgeExecutionFixture {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let candidates = vec![valid_http_call_candidate()];
        let verdicts = vec![mprd_core::RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let mut decision = mprd_core::Decision {
            chosen_index: 0,
            chosen_action: candidates[0].clone(),
            policy_hash: token.policy_hash,
            decision_commitment: mprd_core::Hash32([0u8; 32]),
        };
        decision.decision_commitment = mprd_core::hash::hash_decision(&decision);
        proof.candidate_set_hash = mprd_core::hash::hash_candidate_set(&candidates);
        (
            token,
            proof,
            state,
            governance_input,
            signed,
            registry_vk,
            manifest_vk,
            candidates,
            verdicts,
            decision,
        )
    }

    struct CaptureReadyExecutor {
        saw_ready: Arc<std::sync::atomic::AtomicBool>,
        saw_authorization: Arc<std::sync::atomic::AtomicBool>,
        saw_governance: Arc<std::sync::atomic::AtomicBool>,
        saw_bridge: Arc<std::sync::atomic::AtomicBool>,
        expected_registry_authorization: Option<mprd_core::RegistryAuthorizationWitnessV1>,
        expected_registry_authorization_hash: Option<mprd_core::Hash32>,
        expected_registry_checkpoint_attestation_hash: Option<mprd_core::Hash32>,
    }

    impl mprd_core::ExecutorAdapter for CaptureReadyExecutor {
        fn execute(
            &self,
            _verified: &mprd_core::VerifiedBundle<'_>,
        ) -> mprd_core::Result<mprd_core::ExecutionResult> {
            Err(mprd_core::MprdError::ExecutionError(
                "raw execute path should not be used".into(),
            ))
        }

        fn execute_ready(
            &self,
            ready: &mprd_core::ExecutionReadyBundle<'_>,
        ) -> mprd_core::Result<mprd_core::ExecutionResult> {
            self.saw_ready
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.saw_authorization.store(
                ready.authorization().is_some(),
                std::sync::atomic::Ordering::SeqCst,
            );
            self.saw_governance.store(
                ready.authorization().and_then(|a| a.governance()).is_some(),
                std::sync::atomic::Ordering::SeqCst,
            );
            let bridge = ready.bridge();
            self.saw_bridge
                .store(bridge.is_some(), std::sync::atomic::Ordering::SeqCst);
            if let Some(expected) = self.expected_registry_authorization.as_ref() {
                assert_eq!(bridge.expect("bridge").registry_authorization(), expected);
            }
            if let Some(expected) = self.expected_registry_authorization_hash {
                assert_eq!(
                    bridge.expect("bridge").registry_authorization_hash(),
                    &expected
                );
            }
            if let Some(expected) = self.expected_registry_checkpoint_attestation_hash {
                assert_eq!(
                    bridge
                        .expect("bridge")
                        .registry_checkpoint_attestation_hash(),
                    Some(&expected)
                );
            }
            Ok(mprd_core::ExecutionResult {
                success: true,
                message: Some("ready".into()),
            })
        }
    }

    #[test]
    fn attestor_returns_explicit_error() {
        let attestor = Risc0ZkAttestor::new(dummy_config());

        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash: dummy_hash(1),
            state_ref: mprd_core::StateRef::unknown(),
        };

        let decision = Decision {
            chosen_index: 0,
            chosen_action: CandidateAction {
                action_type: "A".into(),
                params: HashMap::new(),
                score: mprd_core::Score(0),
                candidate_hash: dummy_hash(2),
            },
            policy_hash: dummy_hash(3),
            decision_commitment: dummy_hash(4),
        };

        let token = DecisionToken {
            policy_hash: dummy_hash(5),
            policy_ref: dummy_policy_ref(),
            state_hash: dummy_hash(6),
            state_ref: mprd_core::StateRef::unknown(),
            chosen_action_hash: dummy_hash(7),
            nonce_or_tx_hash: dummy_hash(8),
            timestamp_ms: 0,
            signature: vec![],
        };

        let result = attestor.attest(&token, &decision, &state, &[]);
        assert!(matches!(result, Err(MprdError::ZkError(_))));
    }

    #[test]
    fn verifier_always_fails_in_stub_mode() {
        let verifier = Risc0ZkLocalVerifier::new(dummy_config());

        let token = DecisionToken {
            policy_hash: dummy_hash(5),
            policy_ref: dummy_policy_ref(),
            state_hash: dummy_hash(6),
            state_ref: mprd_core::StateRef::unknown(),
            chosen_action_hash: dummy_hash(7),
            nonce_or_tx_hash: dummy_hash(8),
            timestamp_ms: 0,
            signature: vec![],
        };

        let proof = ProofBundle {
            policy_hash: dummy_hash(9),
            state_hash: dummy_hash(10),
            candidate_set_hash: dummy_hash(11),
            chosen_action_hash: dummy_hash(12),
            limits_hash: dummy_hash(13),
            limits_bytes: vec![],
            chosen_action_preimage: vec![],
            risc0_receipt: vec![],
            attestation_metadata: HashMap::new(),
        };

        let status = verifier.verify(&token, &proof);
        assert!(matches!(status, VerificationStatus::Failure(_)));
    }

    #[test]
    fn prepare_execution_ready_from_signed_registry_and_governance_accepts_aligned_inputs() {
        let (token, proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let resolution = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk.clone(),
        )
        .resolve(&token.policy_hash, &token.policy_ref)
        .expect("resolve");
        let verified = verify_bundle(&token, &proof);
        let expected_checkpoint_hash =
            crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed);

        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("prepare_execution_ready_from_signed_registry_and_governance_v1");

        let authorization = ready.authorization().expect("authorization");
        assert_eq!(
            authorization.policy_authority().policy_hash(),
            &token.policy_hash
        );
        assert_eq!(
            authorization
                .governance()
                .expect("governance")
                .update_kind(),
            mprd_core::GovernanceUpdateKindV1::PolicyTweak
        );
        let bridge = ready.bridge().expect("bridge");
        assert_eq!(
            bridge.registry_authorization_hash(),
            &crate::registry_state::registry_authorization_attestation_hash_v1(&resolution)
        );
        assert_eq!(
            bridge.registry_authorization().exec_kind_id(),
            &mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_kind_id)
        );
        assert_eq!(
            bridge.registry_authorization().exec_version_id(),
            &mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_version_id)
        );
        assert_eq!(
            bridge.registry_authorization().image_id(),
            &mprd_core::artifact_repo::Id32(resolution.image_id)
        );
        assert_eq!(
            bridge
                .registry_authorization()
                .policy_source_kind_id()
                .copied(),
            resolution
                .authorized_policy
                .policy_source_kind_id
                .map(mprd_core::artifact_repo::Id32)
        );
        assert_eq!(
            bridge.registry_authorization().policy_source_hash(),
            resolution.authorized_policy.policy_source_hash.as_ref()
        );
        assert_eq!(
            bridge.registry_checkpoint_attestation_hash(),
            Some(&expected_checkpoint_hash)
        );
    }

    #[test]
    fn signed_registry_execution_metadata_packet_from_ready_matches_metadata_packet() {
        let (token, proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let verified = verify_bundle(&token, &proof);
        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("prepare_execution_ready_from_signed_registry_and_governance_v1");

        let from_ready =
            signed_registry_execution_metadata_packet_from_ready_v1(&ready).expect("from ready");
        let from_metadata = signed_registry_execution_metadata_packet_from_metadata_v1(
            &proof.attestation_metadata,
            &token.policy_hash,
            &token.policy_ref,
            &token.state_hash,
            &token.state_ref,
        )
        .expect("from metadata")
        .expect("signed registry execution metadata packet");

        assert_eq!(from_metadata, from_ready);
    }

    #[test]
    fn signed_registry_execution_refinement_packet_from_ready_matches_component_packets() {
        let (
            token,
            proof,
            state,
            governance_input,
            signed,
            registry_vk,
            manifest_vk,
            candidates,
            verdicts,
            decision,
        ) = aligned_ready_bridge_execution_fixture();
        let verified = verify_bundle(&token, &proof);
        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("prepare_execution_ready_from_signed_registry_and_governance_v1");

        let packet = signed_registry_execution_refinement_packet_from_ready_v1(
            &ready,
            &state,
            &candidates,
            &verdicts,
            &decision,
        )
        .expect("signed_registry_execution_refinement_packet_from_ready_v1");

        assert_eq!(packet.execution_ready(), ready.packet());
        assert_eq!(
            packet.execution_binding_vector(),
            &mprd_core::execution_binding_vector_packet_from_verified_decision_v1(
                &token,
                &proof,
                &state,
                &candidates,
                &verdicts,
                &decision,
            )
            .expect("binding packet")
        );
        assert_eq!(
            packet.execution_boundary_refinement(),
            &mprd_core::execution_boundary_refinement_packet_from_ready_v1(&ready)
        );
        assert_eq!(
            packet.signed_registry_execution_metadata(),
            &signed_registry_execution_metadata_packet_from_ready_v1(&ready)
                .expect("signed registry execution metadata packet")
        );
    }

    #[test]
    fn signed_registry_execution_refinement_packet_from_ready_rejects_binding_drift() {
        let (
            token,
            proof,
            state,
            governance_input,
            signed,
            registry_vk,
            manifest_vk,
            candidates,
            verdicts,
            mut decision,
        ) = aligned_ready_bridge_execution_fixture();
        let verified = verify_bundle(&token, &proof);
        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("prepare_execution_ready_from_signed_registry_and_governance_v1");

        decision.chosen_action = mprd_core::CandidateAction {
            action_type: "http_call".into(),
            params: HashMap::from([
                (
                    "url".into(),
                    mprd_core::Value::String("https://drift.example".into()),
                ),
                ("method".into(), mprd_core::Value::String("POST".into())),
            ]),
            score: mprd_core::Score(0),
            candidate_hash: mprd_core::Hash32([0xabu8; 32]),
        };

        let err = signed_registry_execution_refinement_packet_from_ready_v1(
            &ready,
            &state,
            &candidates,
            &verdicts,
            &decision,
        )
        .unwrap_err();

        assert!(err
            .to_string()
            .contains("selected candidate drifted before execution binding hash"));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_gate_input_drift() {
        let (token, proof, state, mut governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let verified = verify_bundle(&token, &proof);
        governance_input.update_kind = UpdateKind::SafetyRuleChange.to_bv8();
        governance_input.profile_app_ok = false;
        governance_input.profile_safety_ok = true;

        let err = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "concrete governance gate input drifted from state-prepared governance rails"
        ));
    }

    #[test]
    fn signed_registry_execution_metadata_packet_from_registry_and_governance_matches_ready_bridge()
    {
        let (token, proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk.clone(),
        );
        let resolution = provider
            .resolve(&token.policy_hash, &token.policy_ref)
            .expect("resolve");
        let expected_packet =
            signed_registry_execution_metadata_packet_from_registry_and_governance_v1(
                &token,
                &state,
                &resolution,
                Some(&governance_input),
                Some(
                    crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed),
                ),
            )
            .expect("expected packet");
        let verified = verify_bundle(&token, &proof);
        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("ready");

        assert_eq!(
            expected_packet,
            signed_registry_execution_metadata_packet_from_ready_v1(&ready)
                .expect("ready metadata packet")
        );
    }

    #[test]
    fn registry_governance_execution_authorization_packet_matches_ready_bridge() {
        let (token, proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk.clone(),
        );
        let resolution = provider
            .resolve(&token.policy_hash, &token.policy_ref)
            .expect("resolve");
        let verified = verify_bundle(&token, &proof);
        let packet = registry_governance_execution_authorization_packet_v1(
            &verified,
            &state,
            &resolution,
            Some(&governance_input),
            Some(crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed)),
        )
        .expect("packet");
        let ready = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .expect("ready");

        assert_eq!(
            Some(packet.execution_authorization()),
            ready.authorization()
        );
        assert_eq!(
            packet.signed_registry_execution_metadata(),
            &signed_registry_execution_metadata_packet_from_ready_v1(&ready)
                .expect("ready metadata packet")
        );
    }

    #[test]
    fn signed_registry_execution_metadata_packet_from_registry_and_governance_rejects_gate_input_drift(
    ) {
        let (token, _proof, state, mut governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        governance_input.update_kind = UpdateKind::SafetyRuleChange.to_bv8();
        governance_input.profile_app_ok = false;
        governance_input.profile_safety_ok = true;
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(signed, registry_vk)),
            manifest_vk,
        );
        let resolution = provider
            .resolve(&token.policy_hash, &token.policy_ref)
            .expect("resolve");

        let err = signed_registry_execution_metadata_packet_from_registry_and_governance_v1(
            &token,
            &state,
            &resolution,
            Some(&governance_input),
            None,
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "concrete governance gate input drifted from state-prepared governance rails"
        ));
    }

    #[test]
    fn registry_governance_execution_authorization_packet_rejects_gate_input_drift() {
        let (token, proof, state, mut governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        governance_input.update_kind = UpdateKind::SafetyRuleChange.to_bv8();
        governance_input.profile_app_ok = false;
        governance_input.profile_safety_ok = true;
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(signed, registry_vk)),
            manifest_vk,
        );
        let resolution = provider
            .resolve(&token.policy_hash, &token.policy_ref)
            .expect("resolve");
        let verified = verify_bundle(&token, &proof);

        let err = registry_governance_execution_authorization_packet_v1(
            &verified,
            &state,
            &resolution,
            Some(&governance_input),
            None,
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "concrete governance gate input drifted from state-prepared governance rails"
        ));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_registry_metadata_drift() {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        proof.attestation_metadata.insert(
            crate::registry_state::REGISTRY_AUTH_METADATA_IMAGE_ID_V1.into(),
            hex::encode([0xAA; 32]),
        );
        let verified = verify_bundle(&token, &proof);

        let err = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "registry_auth_image_id attestation metadata drifted from registry authorization"
        ));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_resolution_hash_drift() {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        proof.attestation_metadata.insert(
            crate::registry_state::REGISTRY_AUTH_METADATA_RESOLUTION_HASH_V1.into(),
            hex::encode([0xAB; 32]),
        );
        let verified = verify_bundle(&token, &proof);

        let err = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "registry_auth_resolution_hash_v1 attestation metadata drifted from registry authorization"
        ));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_execution_auth_hash_drift() {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        proof.attestation_metadata.insert(
            mprd_core::EXECUTION_AUTH_ATTESTATION_METADATA_HASH_V1.into(),
            hex::encode([0xCC; 32]),
        );
        let verified = verify_bundle(&token, &proof);

        let err = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "execution_authorization_hash_v1 attestation metadata drifted from admitted execution authorization"
        ));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_registry_checkpoint_drift() {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        proof.attestation_metadata.insert(
            crate::registry_state::REGISTRY_AUTH_METADATA_CHECKPOINT_ATTESTATION_HASH_V1.into(),
            hex::encode([0xDD; 32]),
        );
        let verified = verify_bundle(&token, &proof);

        let err = prepare_execution_ready_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "registry_auth_checkpoint_attestation_hash_v1 attestation metadata drifted from signed registry checkpoint"
        ));
    }

    #[test]
    fn prepare_execution_ready_from_registry_and_governance_rejects_unexpected_checkpoint_metadata_on_generic_path(
    ) {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let provider = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk,
        );
        proof.attestation_metadata.insert(
            crate::registry_state::REGISTRY_AUTH_METADATA_CHECKPOINT_ATTESTATION_HASH_V1.into(),
            hex::encode(
                crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed).0,
            ),
        );
        let verified = verify_bundle(&token, &proof);

        let err = prepare_execution_ready_from_registry_and_governance_v1(
            verified,
            &state,
            &provider,
            Some(&governance_input),
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "signed registry execution metadata packet drifted from ready bridge context"
        ));
    }

    #[test]
    fn execute_verified_from_signed_registry_and_governance_threads_ready_authorization() {
        let (token, proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        let resolution = RegistryStatePolicyAuthorizationProvider::new(
            Arc::new(SignedStaticRegistryStateProvider::new(
                signed.clone(),
                registry_vk.clone(),
            )),
            manifest_vk.clone(),
        )
        .resolve(&token.policy_hash, &token.policy_ref)
        .expect("resolve");
        let expected_checkpoint_hash =
            crate::registry_state::signed_registry_checkpoint_attestation_hash_v1(&signed);
        let expected_registry_authorization = mprd_core::registry_authorization_witness_v1(
            crate::registry_state::registry_authorization_attestation_hash_v1(&resolution),
            mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_kind_id),
            mprd_core::artifact_repo::Id32(resolution.authorized_policy.policy_exec_version_id),
            mprd_core::artifact_repo::Id32(resolution.image_id),
            resolution
                .authorized_policy
                .policy_source_kind_id
                .map(mprd_core::artifact_repo::Id32),
            resolution.authorized_policy.policy_source_hash,
        )
        .expect("expected registry authorization");
        let verified = verify_bundle(&token, &proof);
        let saw_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_authorization = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_governance = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_bridge = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let executor = CaptureReadyExecutor {
            saw_ready: Arc::clone(&saw_ready),
            saw_authorization: Arc::clone(&saw_authorization),
            saw_governance: Arc::clone(&saw_governance),
            saw_bridge: Arc::clone(&saw_bridge),
            expected_registry_authorization: Some(expected_registry_authorization),
            expected_registry_authorization_hash: Some(
                crate::registry_state::registry_authorization_attestation_hash_v1(&resolution),
            ),
            expected_registry_checkpoint_attestation_hash: Some(expected_checkpoint_hash),
        };

        let result = execute_verified_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
            &executor,
        )
        .expect("execute_verified_from_signed_registry_and_governance_v1");

        assert!(result.success);
        assert!(saw_ready.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_authorization.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_governance.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_bridge.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn execute_verified_from_signed_registry_and_governance_fails_closed_before_executor_on_execution_auth_hash_drift(
    ) {
        let (token, mut proof, state, governance_input, signed, registry_vk, manifest_vk) =
            ready_bridge_fixture();
        proof.attestation_metadata.insert(
            mprd_core::EXECUTION_AUTH_ATTESTATION_METADATA_HASH_V1.into(),
            hex::encode([0xCE; 32]),
        );
        let verified = verify_bundle(&token, &proof);
        let saw_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_authorization = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_governance = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_bridge = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let executor = CaptureReadyExecutor {
            saw_ready: Arc::clone(&saw_ready),
            saw_authorization: Arc::clone(&saw_authorization),
            saw_governance: Arc::clone(&saw_governance),
            saw_bridge: Arc::clone(&saw_bridge),
            expected_registry_authorization: None,
            expected_registry_authorization_hash: None,
            expected_registry_checkpoint_attestation_hash: None,
        };

        let err = execute_verified_from_signed_registry_and_governance_v1(
            verified,
            &state,
            signed,
            registry_vk,
            manifest_vk,
            Some(&governance_input),
            &executor,
        )
        .unwrap_err();

        assert!(err.to_string().contains(
            "execution_authorization_hash_v1 attestation metadata drifted from admitted execution authorization"
        ));
        assert!(!saw_ready.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!saw_authorization.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!saw_governance.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!saw_bridge.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn registry_bound_mpb_attestor_factory_requires_policy_source_mapping_by_default() {
        let policy_hash = dummy_hash(0x21);
        let signed =
            signed_registry_state_without_source_mapping(policy_exec_kind_mpb_id_v1(), policy_hash);
        let signer = mprd_core::TokenSigningKey::from_seed(&[0x42; 32]);
        let policy_ref = PolicyRef {
            policy_epoch: 1,
            registry_root: dummy_hash(0x33),
        };
        let (_resolved_ref, attestor) =
            create_registry_bound_mpb_v1_attestor_from_signed_registry_state(
                signed,
                signer.verifying_key(),
                signer.verifying_key(),
                InMemoryPolicyArtifactStore::default(),
                100,
            )
            .expect("attestor");
        let decision = Decision {
            chosen_index: 0,
            chosen_action: valid_http_call_candidate(),
            policy_hash,
            decision_commitment: dummy_hash(0x22),
        };
        let token = DecisionToken {
            policy_hash,
            policy_ref,
            state_hash: dummy_hash(0x23),
            state_ref: mprd_core::StateRef::unknown(),
            chosen_action_hash: dummy_hash(0x24),
            nonce_or_tx_hash: dummy_hash(0x25),
            timestamp_ms: 0,
            signature: vec![],
        };
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash: token.state_hash,
            state_ref: token.state_ref.clone(),
        };

        let err = attestor
            .attest(
                &token,
                &decision,
                &state,
                std::slice::from_ref(&decision.chosen_action),
            )
            .unwrap_err();
        assert!(
            matches!(err, MprdError::InvalidInput(message) if message == "authorized policy missing required policy_source mapping")
        );
    }

    #[test]
    fn registry_bound_tau_compiled_attestor_factory_requires_policy_source_mapping_by_default() {
        let policy_hash = dummy_hash(0x31);
        let signed = signed_registry_state_without_source_mapping(
            policy_exec_kind_tau_compiled_id_v1(),
            policy_hash,
        );
        let signer = mprd_core::TokenSigningKey::from_seed(&[0x42; 32]);
        let policy_ref = PolicyRef {
            policy_epoch: 1,
            registry_root: dummy_hash(0x33),
        };
        let (_resolved_ref, attestor) =
            create_registry_bound_tau_compiled_v1_attestor_from_signed_registry_state(
                signed,
                signer.verifying_key(),
                signer.verifying_key(),
                InMemoryPolicyArtifactStore::default(),
            )
            .expect("attestor");
        let decision = Decision {
            chosen_index: 0,
            chosen_action: valid_http_call_candidate(),
            policy_hash,
            decision_commitment: dummy_hash(0x32),
        };
        let token = DecisionToken {
            policy_hash,
            policy_ref,
            state_hash: dummy_hash(0x33),
            state_ref: mprd_core::StateRef::unknown(),
            chosen_action_hash: dummy_hash(0x34),
            nonce_or_tx_hash: dummy_hash(0x35),
            timestamp_ms: 0,
            signature: vec![],
        };
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash: token.state_hash,
            state_ref: token.state_ref.clone(),
        };

        let err = attestor
            .attest(
                &token,
                &decision,
                &state,
                std::slice::from_ref(&decision.chosen_action),
            )
            .unwrap_err();
        assert!(
            matches!(err, MprdError::InvalidInput(message) if message == "authorized policy missing required policy_source mapping")
        );
    }

    #[test]
    fn verified_repo_commit_mpb_pair_factory_preserves_policy_ref() {
        let policy_hash = dummy_hash(0x41);
        let (verified, registry_vk, manifest_vk, expected_ref) =
            build_verified_repo_commit_for_exec_kind(policy_exec_kind_mpb_id_v1(), policy_hash);

        let (policy_ref, _attestor, _verifier) =
            create_registry_bound_mpb_v1_attestor_and_verifier_from_verified_repo_commit(
                &verified,
                registry_vk,
                manifest_vk,
                InMemoryPolicyArtifactStore::default(),
                100,
            )
            .expect("pair");

        assert_eq!(policy_ref, expected_ref);
    }

    #[test]
    fn verified_repo_commit_tau_pair_factory_preserves_policy_ref() {
        let policy_hash = dummy_hash(0x51);
        let (verified, registry_vk, manifest_vk, expected_ref) =
            build_verified_repo_commit_for_exec_kind(
                policy_exec_kind_tau_compiled_id_v1(),
                policy_hash,
            );

        let (policy_ref, _attestor, _verifier) =
            create_registry_bound_tau_compiled_v1_attestor_and_verifier_from_verified_repo_commit(
                &verified,
                registry_vk,
                manifest_vk,
                InMemoryPolicyArtifactStore::default(),
            )
            .expect("pair");

        assert_eq!(policy_ref, expected_ref);
    }
}
