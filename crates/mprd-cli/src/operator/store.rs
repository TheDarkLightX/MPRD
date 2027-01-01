use crate::operator::api;
use anyhow::Context;
use mprd_core::crypto::sha256;
use mprd_core::wire::{self, WireKind};
use mprd_core::{
    CandidateAction, Decision, DecisionToken, Hash32, ProofBundle, RuleVerdict, StateSnapshot,
};
use mprd_zk::bounded_deser::MAX_RECEIPT_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const OPERATOR_DECISION_ID_DOMAIN_V1: &[u8] = b"MPRD_OPERATOR_DECISION_ID_V1";
const DEFAULT_DECISION_RETENTION_DAYS: u64 = 30;
const DEFAULT_MAX_DECISIONS: u64 = 10_000;
const SETTINGS_VERSION_V1: u32 = 1;
const AUTOPILOT_STATE_VERSION_V1: u32 = 1;
const DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1: &str = "@derived_from_receipt:chosen_action_preimage";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AutopilotStateFileV1 {
    pub version: u32,
    pub mode: api::AutopilotMode,
    pub last_human_ack: i64,
    pub pending_review_count: u32,
    pub auto_handled_24h: u32,
}

impl AutopilotStateFileV1 {
    fn default_now(now_ms: i64) -> Self {
        Self {
            version: AUTOPILOT_STATE_VERSION_V1,
            mode: api::AutopilotMode::Manual,
            last_human_ack: now_ms,
            pending_review_count: 0,
            auto_handled_24h: 0,
        }
    }
}

fn atomic_write(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let parent = path.parent().context("missing audit parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn now_ms() -> i64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_millis(0))
        .as_millis();
    i64::try_from(ms).unwrap_or(0)
}

fn hash_hex(h: &Hash32) -> String {
    hex::encode(h.0)
}

fn bytes_hex(b: &[u8]) -> String {
    hex::encode(b)
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
}

fn days_to_ms(days: u64) -> Option<i64> {
    let ms = (days as u128).checked_mul(24 * 60 * 60 * 1000)?;
    i64::try_from(ms).ok()
}

fn normalize_retention_days(days: u64) -> anyhow::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    days_to_ms(days).ok_or_else(|| anyhow::anyhow!("decision_retention_days overflow"))?;
    Ok(days)
}

fn normalize_max_decisions(max: u64) -> anyhow::Result<u64> {
    if max == 0 {
        return Ok(0);
    }
    if max > (usize::MAX as u64) {
        return Err(anyhow::anyhow!("decision_max exceeds platform limit"));
    }
    Ok(max)
}

pub fn decision_id_v1(token: &DecisionToken) -> Hash32 {
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(OPERATOR_DECISION_ID_DOMAIN_V1);
    bytes.extend_from_slice(&token.policy_hash.0);
    bytes.extend_from_slice(&token.state_hash.0);
    bytes.extend_from_slice(&token.chosen_action_hash.0);
    bytes.extend_from_slice(&token.nonce_or_tx_hash.0);
    bytes.extend_from_slice(&token.timestamp_ms.to_le_bytes());
    bytes.extend_from_slice(&token.signature);
    sha256(&bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorDecisionRecordV1 {
    pub record_version: u32,
    pub recorded_at_ms: i64,
    pub decision_id_hex: String,

    pub token: OperatorTokenV1,
    pub proof: OperatorProofV1,
    pub state: OperatorStateV1,
    pub candidates: Vec<OperatorCandidateV1>,

    pub summary: OperatorSummaryV1,
    pub execution: Option<OperatorExecutionV1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorSummaryV1 {
    pub verdict: api::Verdict,
    pub proof_status: api::ProofStatus,
    pub execution_status: api::ExecutionStatus,
    pub latency_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorTokenV1 {
    pub policy_hash: String,
    pub policy_epoch: u64,
    pub registry_root: String,
    pub state_hash: String,
    pub state_source_id: String,
    pub state_epoch: u64,
    pub state_attestation_hash: String,
    pub chosen_action_hash: String,
    pub nonce_or_tx_hash: String,
    pub timestamp_ms: i64,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorProofV1 {
    pub policy_hash: String,
    pub state_hash: String,
    pub candidate_set_hash: String,
    pub chosen_action_hash: String,
    pub limits_hash: String,
    pub verified_at_ms: i64,
    pub receipt_size: u64,

    pub receipt_path: String,
    pub limits_bytes_path: String,
    pub chosen_action_preimage_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_action_preimage_storage_mode: Option<OperatorChosenActionPreimageStorageModeV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ready_packet_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_binding_vector_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_boundary_refinement_hash: Option<String>,

    pub attestation_metadata: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperatorChosenActionPreimageStorageModeV1 {
    NotStored,
    InlineBlob,
    DerivedFromReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorStateV1 {
    pub state_hash: String,
    pub fields_json: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorCandidateV1 {
    pub index: u32,
    pub action_type: String,
    pub params_json: serde_json::Value,
    pub score: i64,
    pub candidate_hash: String,
    pub verdict: api::Verdict,
    pub selected: bool,
    pub reasons: Vec<String>,
    pub limits_json: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorExecutionV1 {
    pub success: bool,
    pub message: Option<String>,
    pub executor: String,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorProofStatusUpdateV1 {
    pub proof_status: api::ProofStatus,
    pub verified_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorExecutionUpdateV1 {
    pub success: bool,
    pub message: Option<String>,
    pub executor: String,
    pub duration_ms: u64,
}

fn validate_proof_status_transition(
    current: &api::ProofStatus,
    next: &api::ProofStatus,
) -> anyhow::Result<()> {
    use api::ProofStatus::*;
    match (current, next) {
        (&Pending, &Pending) | (&Pending, &Verified) | (&Pending, &Failed) => Ok(()),
        (&Verified, &Verified) | (&Failed, &Failed) => Ok(()),
        (&Verified, _) | (&Failed, _) => Err(anyhow::anyhow!(
            "invalid proof status transition: {current:?} -> {next:?}"
        )),
    }
}

fn validate_execution_status_transition(
    verdict: &api::Verdict,
    proof_status: &api::ProofStatus,
    current: &api::ExecutionStatus,
    next: &api::ExecutionStatus,
) -> anyhow::Result<()> {
    use api::ExecutionStatus::*;
    if matches!(verdict, api::Verdict::Denied) {
        return Err(anyhow::anyhow!(
            "execution not permitted for denied decisions"
        ));
    }
    if !matches!(proof_status, api::ProofStatus::Verified) {
        return Err(anyhow::anyhow!(
            "execution requires verified proof (status={proof_status:?})"
        ));
    }
    match (current, next) {
        (&Skipped, &Unresolved) | (&Skipped | &Unresolved, &Success | &Failed) => Ok(()),
        (&Success, &Success) | (&Failed, &Failed) => Ok(()),
        _ => Err(anyhow::anyhow!(
            "invalid execution status transition: {current:?} -> {next:?}"
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OperatorRetentionSettingsV1 {
    pub version: u32,
    pub decision_retention_days: u64,
    pub decision_max: u64,
}

#[derive(Clone)]
pub struct OperatorStore {
    root: PathBuf,
    cache: std::sync::Arc<RwLock<Cache>>,
    store_sensitive: bool,
    retention: std::sync::Arc<RwLock<OperatorRetentionSettingsV1>>,
    autopilot: std::sync::Arc<RwLock<AutopilotStateFileV1>>,
}

#[derive(Default)]
struct Cache {
    last_scan_ms: i64,
    summaries: Vec<api::DecisionSummary>,
}

impl OperatorStore {
    const MAX_LIMITS_BYTES: u64 = 4 * 1024;
    const MAX_CHOSEN_ACTION_PREIMAGE_BYTES: u64 =
        mprd_core::validation::MAX_CANDIDATE_PREIMAGE_BYTES_V1 as u64;
    const MAX_OPERATOR_RECORD_BYTES: u64 = 1024 * 1024;
    const MAX_OPERATOR_STATUS_BYTES: u64 = 16 * 1024;
    const MAX_OPERATOR_SETTINGS_BYTES: u64 = 16 * 1024;
    const MAX_OPERATOR_AUTOPILOT_STATE_BYTES: u64 = 16 * 1024;
    const MAX_OPERATOR_AUTOPILOT_ACTIONS_BYTES: u64 = 256 * 1024;
    const MAX_OPERATOR_ALERT_STATE_BYTES: u64 = 128 * 1024;

    fn read_regular_file_bounded(path: &Path, max_total_bytes: u64) -> anyhow::Result<Vec<u8>> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if !meta.file_type().is_file() {
            anyhow::bail!("refusing to read non-regular file {}", path.display());
        }
        let len = meta.len();
        if len > max_total_bytes {
            anyhow::bail!(
                "refusing to read {} ({} bytes exceeds max {} bytes)",
                path.display(),
                len,
                max_total_bytes
            );
        }

        let file =
            fs::File::open(path).with_context(|| format!("failed to read {}", path.display()))?;
        let mut limited = file.take(max_total_bytes.saturating_add(1));
        let mut bytes = Vec::with_capacity(len as usize);
        limited
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if (bytes.len() as u64) > max_total_bytes {
            anyhow::bail!(
                "refusing to read {} ({} bytes exceeds max {} bytes)",
                path.display(),
                bytes.len(),
                max_total_bytes
            );
        }
        Ok(bytes)
    }

    fn read_optional_regular_file_bounded(
        path: &Path,
        max_total_bytes: u64,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        match fs::symlink_metadata(path) {
            Ok(_) => Self::read_regular_file_bounded(path, max_total_bytes).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => {
                Err(anyhow::Error::new(e).context(format!("failed to stat {}", path.display())))
            }
        }
    }

    fn read_optional_json_file<T: serde::de::DeserializeOwned>(
        path: &Path,
        max_total_bytes: u64,
        label: &str,
    ) -> anyhow::Result<Option<T>> {
        let Some(bytes) = Self::read_optional_regular_file_bounded(path, max_total_bytes)? else {
            return Ok(None);
        };
        let decoded = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse {label} JSON at {}", path.display()))?;
        Ok(Some(decoded))
    }

    fn read_bounded_file(path: &Path, max_payload_bytes: u64) -> anyhow::Result<Vec<u8>> {
        let max_total_bytes = max_payload_bytes.saturating_add(wire::MAX_HEADER_BYTES as u64);
        Self::read_regular_file_bounded(path, max_total_bytes)
    }

    fn derive_chosen_action_preimage_from_receipt_bytes(
        receipt_bytes: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let artifact_bytes = if receipt_bytes.starts_with(&wire::MAGIC) {
            match wire::parse_or_legacy_bounded(
                receipt_bytes,
                Some(WireKind::ZkReceiptBincode),
                MAX_RECEIPT_BYTES,
            ) {
                Ok(wire::ParsedPayload::Enveloped(env)) => env.payload.to_vec(),
                Ok(wire::ParsedPayload::Legacy(payload)) => payload.to_vec(),
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "failed to unwrap stored receipt envelope: {e}"
                    ))
                }
            }
        } else {
            receipt_bytes.to_vec()
        };

        let artifact = mprd_zk::mpb_lite::deserialize_artifact(&artifact_bytes)
            .map_err(|e| anyhow::anyhow!("failed to decode MPB-lite artifact from receipt: {e}"))?;
        mprd_zk::mpb_lite::verify_artifact_header(&artifact)
            .map_err(|e| anyhow::anyhow!("invalid MPB-lite artifact in receipt: {e}"))?;
        Ok(artifact.chosen_action_preimage)
    }

    fn can_deduplicate_chosen_action_preimage(proof: &ProofBundle) -> bool {
        let backend = proof
            .attestation_metadata
            .get("proof_backend")
            .map(|s| s.as_str());
        if backend
            .and_then(mprd_zk::mpb_lite::artifact_version_from_backend_name)
            .is_none()
        {
            return false;
        }
        match Self::derive_chosen_action_preimage_from_receipt_bytes(&proof.risc0_receipt) {
            Ok(derived) => derived == proof.chosen_action_preimage,
            Err(_) => false,
        }
    }

    fn chosen_action_preimage_from_record_bytes(
        dir: &Path,
        record: &OperatorDecisionRecordV1,
        receipt_bytes: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        if record.proof.chosen_action_preimage_path.trim().is_empty() {
            anyhow::bail!(
                "chosen_action_preimage is not stored (set MPRD_OPERATOR_STORE_SENSITIVE=1 to enable)"
            );
        }

        if record.proof.chosen_action_preimage_path == DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1 {
            return Self::derive_chosen_action_preimage_from_receipt_bytes(receipt_bytes);
        }

        Self::read_bounded_file(
            &dir.join(&record.proof.chosen_action_preimage_path),
            Self::MAX_CHOSEN_ACTION_PREIMAGE_BYTES,
        )
    }

    fn infer_chosen_action_preimage_storage_mode(
        chosen_action_preimage_path: &str,
    ) -> OperatorChosenActionPreimageStorageModeV1 {
        if chosen_action_preimage_path.trim().is_empty() {
            OperatorChosenActionPreimageStorageModeV1::NotStored
        } else if chosen_action_preimage_path == DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1 {
            OperatorChosenActionPreimageStorageModeV1::DerivedFromReceipt
        } else {
            OperatorChosenActionPreimageStorageModeV1::InlineBlob
        }
    }

    fn api_chosen_action_preimage_storage(
        mode: OperatorChosenActionPreimageStorageModeV1,
    ) -> api::ChosenActionPreimageStorage {
        match mode {
            OperatorChosenActionPreimageStorageModeV1::NotStored => {
                api::ChosenActionPreimageStorage::NotStored
            }
            OperatorChosenActionPreimageStorageModeV1::InlineBlob => {
                api::ChosenActionPreimageStorage::InlineBlob
            }
            OperatorChosenActionPreimageStorageModeV1::DerivedFromReceipt => {
                api::ChosenActionPreimageStorage::DerivedFromReceipt
            }
        }
    }

    fn retention_settings_path(root: &std::path::Path) -> PathBuf {
        root.join("settings.json")
    }

    fn load_retention_settings(
        root: &std::path::Path,
    ) -> anyhow::Result<Option<OperatorRetentionSettingsV1>> {
        let path = Self::retention_settings_path(root);
        let Some(settings) = Self::read_optional_json_file::<OperatorRetentionSettingsV1>(
            &path,
            Self::MAX_OPERATOR_SETTINGS_BYTES,
            "operator retention settings",
        )?
        else {
            return Ok(None);
        };
        if settings.version != SETTINGS_VERSION_V1 {
            anyhow::bail!(
                "unsupported operator retention settings version {} at {}",
                settings.version,
                path.display()
            );
        }
        if normalize_retention_days(settings.decision_retention_days).is_err()
            || normalize_max_decisions(settings.decision_max).is_err()
        {
            anyhow::bail!("invalid operator retention settings at {}", path.display());
        }
        Ok(Some(settings))
    }

    fn save_retention_settings(
        root: &std::path::Path,
        settings: &OperatorRetentionSettingsV1,
    ) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(settings)?;
        atomic_write(&Self::retention_settings_path(root), &bytes)?;
        Ok(())
    }

    pub fn new(root: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("decisions"))?;
        fs::create_dir_all(root.join("alerts"))?;
        fs::create_dir_all(root.join("incidents"))?;
        fs::create_dir_all(root.join("autopilot"))?;
        let store_sensitive = std::env::var("MPRD_OPERATOR_STORE_SENSITIVE")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|s| s == "1" || s == "true" || s == "yes");
        let retention_days = env_u64("MPRD_OPERATOR_DECISION_RETENTION_DAYS")
            .unwrap_or(DEFAULT_DECISION_RETENTION_DAYS);
        let max_decisions = env_u64("MPRD_OPERATOR_DECISION_MAX").unwrap_or(DEFAULT_MAX_DECISIONS);

        let retention =
            Self::load_retention_settings(&root)?.unwrap_or(OperatorRetentionSettingsV1 {
                version: SETTINGS_VERSION_V1,
                decision_retention_days: retention_days,
                decision_max: max_decisions,
            });
        let autopilot = Self::load_autopilot_state(&root)?
            .unwrap_or_else(|| AutopilotStateFileV1::default_now(now_ms()));
        Ok(Self {
            root,
            cache: std::sync::Arc::new(RwLock::new(Cache::default())),
            store_sensitive,
            retention: std::sync::Arc::new(RwLock::new(retention)),
            autopilot: std::sync::Arc::new(RwLock::new(autopilot)),
        })
    }

    fn autopilot_state_path(root: &std::path::Path) -> PathBuf {
        root.join("autopilot").join("state.json")
    }

    fn autopilot_actions_path(root: &std::path::Path) -> PathBuf {
        root.join("autopilot").join("actions.json")
    }

    fn load_autopilot_state(
        root: &std::path::Path,
    ) -> anyhow::Result<Option<AutopilotStateFileV1>> {
        let path = Self::autopilot_state_path(root);
        let Some(state) = Self::read_optional_json_file::<AutopilotStateFileV1>(
            &path,
            Self::MAX_OPERATOR_AUTOPILOT_STATE_BYTES,
            "operator autopilot state",
        )?
        else {
            return Ok(None);
        };
        if state.version != AUTOPILOT_STATE_VERSION_V1 {
            anyhow::bail!(
                "unsupported operator autopilot state version {} at {}",
                state.version,
                path.display()
            );
        }
        Ok(Some(state))
    }

    fn save_autopilot_state(
        root: &std::path::Path,
        state: &AutopilotStateFileV1,
    ) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(state)?;
        atomic_write(&Self::autopilot_state_path(root), &bytes)?;
        Ok(())
    }

    pub(crate) fn read_autopilot_state(&self) -> AutopilotStateFileV1 {
        self.autopilot
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| AutopilotStateFileV1::default_now(now_ms()))
    }

    pub(crate) fn set_autopilot_mode(
        &self,
        mode: api::AutopilotMode,
    ) -> anyhow::Result<AutopilotStateFileV1> {
        let mut state = self
            .autopilot
            .write()
            .map_err(|_| anyhow::anyhow!("autopilot state lock poisoned"))?;
        state.mode = mode;
        Self::save_autopilot_state(&self.root, &state)?;
        Ok(state.clone())
    }

    pub(crate) fn autopilot_ack(&self) -> anyhow::Result<AutopilotStateFileV1> {
        let mut state = self
            .autopilot
            .write()
            .map_err(|_| anyhow::anyhow!("autopilot state lock poisoned"))?;
        state.last_human_ack = now_ms();
        Self::save_autopilot_state(&self.root, &state)?;
        Ok(state.clone())
    }

    pub(crate) fn list_autopilot_actions(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<api::AutoAction>> {
        let limit = limit.clamp(1, 200);
        let path = Self::autopilot_actions_path(&self.root);
        let mut items: Vec<api::AutoAction> = Self::read_optional_json_file(
            &path,
            Self::MAX_OPERATOR_AUTOPILOT_ACTIONS_BYTES,
            "operator autopilot actions",
        )?
        .unwrap_or_default();
        if items.len() > limit {
            items.truncate(limit);
        }
        Ok(items)
    }

    pub(crate) fn append_autopilot_action(&self, action: api::AutoAction) -> anyhow::Result<()> {
        let path = Self::autopilot_actions_path(&self.root);
        let mut items: Vec<api::AutoAction> = Self::read_optional_json_file(
            &path,
            Self::MAX_OPERATOR_AUTOPILOT_ACTIONS_BYTES,
            "operator autopilot actions",
        )?
        .unwrap_or_default();
        items.insert(0, action);
        if items.len() > 200 {
            items.truncate(200);
        }
        let bytes = serde_json::to_vec_pretty(&items)?;
        atomic_write(&path, &bytes)?;
        Ok(())
    }

    pub fn decision_dir(&self, decision_id_hex: &str) -> PathBuf {
        self.root.join("decisions").join(decision_id_hex)
    }

    pub fn store_sensitive_enabled(&self) -> bool {
        self.store_sensitive
    }

    pub fn decision_retention_days(&self) -> u64 {
        self.retention
            .read()
            .map(|r| r.decision_retention_days)
            .unwrap_or(0)
    }

    pub fn decision_max(&self) -> u64 {
        self.retention.read().map(|r| r.decision_max).unwrap_or(0)
    }

    pub fn decision_retention_ms(&self) -> Option<i64> {
        let days = self.decision_retention_days();
        if days == 0 {
            None
        } else {
            days_to_ms(days)
        }
    }

    pub fn max_decisions(&self) -> Option<usize> {
        let max = self.decision_max();
        if max == 0 {
            None
        } else {
            Some(max as usize)
        }
    }

    pub fn update_retention_settings(
        &self,
        decision_retention_days: Option<u64>,
        decision_max: Option<u64>,
    ) -> anyhow::Result<()> {
        let mut settings = self
            .retention
            .write()
            .map_err(|_| anyhow::anyhow!("retention settings lock poisoned"))?;

        if let Some(days) = decision_retention_days {
            settings.decision_retention_days = normalize_retention_days(days)?;
        }
        if let Some(max) = decision_max {
            settings.decision_max = normalize_max_decisions(max)?;
        }

        Self::save_retention_settings(&self.root, &settings)?;
        Ok(())
    }

    pub fn write_verified_decision(
        &self,
        token: &DecisionToken,
        proof: &ProofBundle,
        state: &StateSnapshot,
        candidates: &[CandidateAction],
        verdicts: &[RuleVerdict],
        decision: &Decision,
    ) -> anyhow::Result<String> {
        let decision_id = decision_id_v1(token);
        let decision_id_hex = hash_hex(&decision_id);
        let dir = self.decision_dir(&decision_id_hex);
        fs::create_dir_all(&dir)?;

        let receipt_path = dir.join("receipt.bin");
        let limits_bytes_path = dir.join("limits.bin");
        let action_preimage_path = dir.join("chosen_action_preimage.bin");
        let deduplicate_chosen_action_preimage =
            self.store_sensitive && Self::can_deduplicate_chosen_action_preimage(proof);

        // Store receipts as MPRDPACK v1 (kind-tagged + integrity). Readers accept legacy bytes too.
        let receipt_bytes = wire::wrap_v1(WireKind::ZkReceiptBincode, 0, &proof.risc0_receipt);
        atomic_write(&receipt_path, &receipt_bytes)?;
        atomic_write(&limits_bytes_path, &proof.limits_bytes)?;
        if self.store_sensitive && !deduplicate_chosen_action_preimage {
            atomic_write(&action_preimage_path, &proof.chosen_action_preimage)?;
        }

        let chosen_verdict = verdicts
            .get(decision.chosen_index)
            .map(|v| v.allowed)
            .unwrap_or(false);

        let summary = OperatorSummaryV1 {
            verdict: if chosen_verdict {
                api::Verdict::Allowed
            } else {
                api::Verdict::Denied
            },
            proof_status: api::ProofStatus::Verified,
            execution_status: api::ExecutionStatus::Skipped,
            latency_ms: 0,
        };

        let record = OperatorDecisionRecordV1 {
            record_version: 1,
            recorded_at_ms: now_ms(),
            decision_id_hex: decision_id_hex.clone(),
            summary,
            token: OperatorTokenV1 {
                policy_hash: hash_hex(&token.policy_hash),
                policy_epoch: token.policy_ref.policy_epoch,
                registry_root: hash_hex(&token.policy_ref.registry_root),
                state_hash: hash_hex(&token.state_hash),
                state_source_id: hash_hex(&token.state_ref.state_source_id),
                state_epoch: token.state_ref.state_epoch,
                state_attestation_hash: hash_hex(&token.state_ref.state_attestation_hash),
                chosen_action_hash: hash_hex(&token.chosen_action_hash),
                nonce_or_tx_hash: hash_hex(&token.nonce_or_tx_hash),
                timestamp_ms: token.timestamp_ms,
                signature_hex: bytes_hex(&token.signature),
            },
            proof: OperatorProofV1 {
                policy_hash: hash_hex(&proof.policy_hash),
                state_hash: hash_hex(&proof.state_hash),
                candidate_set_hash: hash_hex(&proof.candidate_set_hash),
                chosen_action_hash: hash_hex(&proof.chosen_action_hash),
                limits_hash: hash_hex(&proof.limits_hash),
                verified_at_ms: now_ms(),
                receipt_size: proof.risc0_receipt.len() as u64,
                receipt_path: receipt_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("receipt.bin")
                    .to_string(),
                limits_bytes_path: limits_bytes_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("limits.bin")
                    .to_string(),
                chosen_action_preimage_path: if self.store_sensitive {
                    if deduplicate_chosen_action_preimage {
                        DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1.to_string()
                    } else {
                        action_preimage_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("chosen_action_preimage.bin")
                            .to_string()
                    }
                } else {
                    String::new()
                },
                chosen_action_preimage_storage_mode: Some(
                    if self.store_sensitive && deduplicate_chosen_action_preimage {
                        OperatorChosenActionPreimageStorageModeV1::DerivedFromReceipt
                    } else if self.store_sensitive {
                        OperatorChosenActionPreimageStorageModeV1::InlineBlob
                    } else {
                        OperatorChosenActionPreimageStorageModeV1::NotStored
                    },
                ),
                execution_ready_packet_hash: None,
                execution_binding_vector_hash: None,
                execution_boundary_refinement_hash: None,
                attestation_metadata: proof.attestation_metadata.clone(),
            },
            state: OperatorStateV1 {
                state_hash: hash_hex(&state.state_hash),
                fields_json: if self.store_sensitive {
                    serde_json::to_value(&state.fields)?
                } else {
                    serde_json::json!({ "_redacted": true })
                },
            },
            candidates: candidates
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let v = verdicts.get(i).cloned().unwrap_or_else(|| RuleVerdict {
                        allowed: false,
                        reasons: vec!["missing verdict".into()],
                        limits: HashMap::new(),
                    });
                    OperatorCandidateV1 {
                        index: i as u32,
                        action_type: c.action_type.clone(),
                        params_json: if self.store_sensitive {
                            serde_json::to_value(&c.params).unwrap_or(serde_json::Value::Null)
                        } else {
                            serde_json::json!({ "_redacted": true })
                        },
                        score: c.score.0,
                        candidate_hash: hash_hex(&c.candidate_hash),
                        verdict: if v.allowed {
                            api::Verdict::Allowed
                        } else {
                            api::Verdict::Denied
                        },
                        selected: decision.chosen_index == i,
                        reasons: v.reasons,
                        limits_json: if self.store_sensitive {
                            serde_json::to_value(&v.limits).unwrap_or(serde_json::Value::Null)
                        } else {
                            serde_json::json!({ "_redacted": true })
                        },
                    }
                })
                .collect(),
            execution: None,
        };

        let record_json = serde_json::to_vec_pretty(&record)?;
        atomic_write(&dir.join("record.json"), &record_json)?;

        self.invalidate_cache();
        Ok(decision_id_hex)
    }

    pub fn write_execution_ready_packet_hash(
        &self,
        decision_id_hex: &str,
        execution_ready_packet_hash: &Hash32,
    ) -> anyhow::Result<()> {
        let mut record = self.read_record(decision_id_hex)?;
        record.proof.execution_ready_packet_hash = Some(hash_hex(execution_ready_packet_hash));
        let record_json = serde_json::to_vec_pretty(&record)?;
        atomic_write(
            &self.decision_dir(decision_id_hex).join("record.json"),
            &record_json,
        )?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn write_execution_binding_vector_hash(
        &self,
        decision_id_hex: &str,
        execution_binding_vector_hash: &Hash32,
    ) -> anyhow::Result<()> {
        let mut record = self.read_record(decision_id_hex)?;
        record.proof.execution_binding_vector_hash = Some(hash_hex(execution_binding_vector_hash));
        let record_json = serde_json::to_vec_pretty(&record)?;
        atomic_write(
            &self.decision_dir(decision_id_hex).join("record.json"),
            &record_json,
        )?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn write_execution_boundary_refinement_hash(
        &self,
        decision_id_hex: &str,
        execution_boundary_refinement_hash: &Hash32,
    ) -> anyhow::Result<()> {
        let mut record = self.read_record(decision_id_hex)?;
        record.proof.execution_boundary_refinement_hash =
            Some(hash_hex(execution_boundary_refinement_hash));
        let record_json = serde_json::to_vec_pretty(&record)?;
        atomic_write(
            &self.decision_dir(decision_id_hex).join("record.json"),
            &record_json,
        )?;
        self.invalidate_cache();
        Ok(())
    }

    fn proof_status_path(&self, decision_id_hex: &str) -> PathBuf {
        self.decision_dir(decision_id_hex).join("proof_status.json")
    }

    fn execution_path(&self, decision_id_hex: &str) -> PathBuf {
        self.decision_dir(decision_id_hex).join("execution.json")
    }

    pub fn write_proof_status(
        &self,
        decision_id_hex: &str,
        proof_status: api::ProofStatus,
        verified_at_ms: i64,
    ) -> anyhow::Result<()> {
        let record = self.read_record(decision_id_hex)?;
        validate_proof_status_transition(&record.summary.proof_status, &proof_status)?;
        let update = OperatorProofStatusUpdateV1 {
            proof_status,
            verified_at_ms,
        };
        let bytes = serde_json::to_vec_pretty(&update)?;
        atomic_write(&self.proof_status_path(decision_id_hex), &bytes)?;
        self.invalidate_cache();
        Ok(())
    }

    // A pruning pass must not race the transition to an unresolved delivery.
    // The lock is released before any call to the executor.
    fn lock_decisions(&self) -> anyhow::Result<fs::File> {
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join(".decisions.lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    pub fn begin_signed_delivery(&self, id: &str, approvals: Option<&[u8]>) -> anyhow::Result<()> {
        let _lock = self.lock_decisions()?;
        let record = self.read_record(id)?;
        anyhow::ensure!(record.decision_id_hex == id, "decision identity mismatch");
        let proof = &record.proof;
        anyhow::ensure!(
            proof.execution_binding_vector_hash.is_some()
                && proof.execution_ready_packet_hash.is_some()
                && proof.execution_boundary_refinement_hash.is_some(),
            "incomplete signed execution checkpoint"
        );
        validate_execution_status_transition(
            &record.summary.verdict,
            &record.summary.proof_status,
            &record.summary.execution_status,
            &api::ExecutionStatus::Unresolved,
        )?;
        let dir = self.decision_dir(id);
        if let Some(evidence) = approvals {
            atomic_write(&dir.join("signed_governance_v1.json"), evidence)?;
        }
        atomic_write(&dir.join("delivery_intent.json"), &serde_json::to_vec(id)?)?;
        #[cfg(unix)]
        fs::File::open(self.root.join("decisions"))?.sync_all()?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn write_execution_result(
        &self,
        decision_id_hex: &str,
        success: bool,
        message: Option<String>,
        executor: String,
        duration_ms: u64,
    ) -> anyhow::Result<()> {
        let _lock = self.lock_decisions()?;
        let record = self.read_record(decision_id_hex)?;
        let next_status = if success {
            api::ExecutionStatus::Success
        } else {
            api::ExecutionStatus::Failed
        };
        validate_execution_status_transition(
            &record.summary.verdict,
            &record.summary.proof_status,
            &record.summary.execution_status,
            &next_status,
        )?;
        let update = OperatorExecutionUpdateV1 {
            success,
            message,
            executor,
            duration_ms,
        };
        let bytes = serde_json::to_vec_pretty(&update)?;
        atomic_write(&self.execution_path(decision_id_hex), &bytes)?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn read_record(&self, decision_id_hex: &str) -> anyhow::Result<OperatorDecisionRecordV1> {
        let bytes = Self::read_regular_file_bounded(
            &self.decision_dir(decision_id_hex).join("record.json"),
            Self::MAX_OPERATOR_RECORD_BYTES,
        )?;
        let mut record: OperatorDecisionRecordV1 = serde_json::from_slice(&bytes)?;
        if record.proof.chosen_action_preimage_storage_mode.is_none() {
            record.proof.chosen_action_preimage_storage_mode =
                Some(Self::infer_chosen_action_preimage_storage_mode(
                    &record.proof.chosen_action_preimage_path,
                ));
        }
        self.apply_status_updates(decision_id_hex, &mut record)?;
        Ok(record)
    }

    fn apply_status_updates(
        &self,
        decision_id_hex: &str,
        record: &mut OperatorDecisionRecordV1,
    ) -> anyhow::Result<()> {
        if let Some(update) = Self::read_optional_json_file::<OperatorProofStatusUpdateV1>(
            &self.proof_status_path(decision_id_hex),
            Self::MAX_OPERATOR_STATUS_BYTES,
            "operator proof status update",
        )? {
            record.summary.proof_status = update.proof_status;
            record.proof.verified_at_ms = update.verified_at_ms;
        }

        if let Some(intent) = Self::read_optional_json_file::<String>(
            &self
                .decision_dir(decision_id_hex)
                .join("delivery_intent.json"),
            Self::MAX_OPERATOR_STATUS_BYTES,
            "signed delivery intent",
        )? {
            anyhow::ensure!(
                intent == decision_id_hex && intent == record.decision_id_hex,
                "signed delivery intent identity mismatch"
            );
            record.summary.execution_status = api::ExecutionStatus::Unresolved;
        }

        if let Some(update) = Self::read_optional_json_file::<OperatorExecutionUpdateV1>(
            &self.execution_path(decision_id_hex),
            Self::MAX_OPERATOR_STATUS_BYTES,
            "operator execution status update",
        )? {
            record.execution = Some(OperatorExecutionV1 {
                success: update.success,
                message: update.message,
                executor: update.executor,
                duration_ms: update.duration_ms,
            });
            record.summary.execution_status =
                if record.execution.as_ref().is_some_and(|e| e.success) {
                    api::ExecutionStatus::Success
                } else {
                    api::ExecutionStatus::Failed
                };
        }
        Ok(())
    }

    pub fn list_summaries(
        &self,
        refresh_if_older_than: Duration,
    ) -> anyhow::Result<Vec<api::DecisionSummary>> {
        self.refresh_cache(refresh_if_older_than)?;
        Ok(self.cache.read().expect("lock poisoned").summaries.clone())
    }

    fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.write() {
            guard.last_scan_ms = 0;
        }
    }

    fn refresh_cache(&self, refresh_if_older_than: Duration) -> anyhow::Result<()> {
        let now = now_ms();
        {
            let guard = self.cache.read().expect("lock poisoned");
            if guard.last_scan_ms != 0
                && (now - guard.last_scan_ms) < refresh_if_older_than.as_millis() as i64
            {
                return Ok(());
            }
        }

        let decisions_dir = self.root.join("decisions");
        let mut summaries = Vec::new();
        for entry in fs::read_dir(&decisions_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            let record = match self.read_record(&id) {
                Ok(r) => r,
                Err(_) => continue,
            };
            summaries.push(api::DecisionSummary {
                id: id.clone(),
                timestamp: record.token.timestamp_ms,
                policy_hash: record.token.policy_hash.clone(),
                action_type: record
                    .candidates
                    .iter()
                    .find(|c| c.selected)
                    .map(|c| c.action_type.clone())
                    .unwrap_or_else(|| "UNKNOWN".into()),
                verdict: record.summary.verdict.clone(),
                proof_status: record.summary.proof_status.clone(),
                execution_status: record.summary.execution_status.clone(),
                latency_ms: record.summary.latency_ms,
                chosen_action_preimage_storage: record
                    .proof
                    .chosen_action_preimage_storage_mode
                    .map(Self::api_chosen_action_preimage_storage),
            });
        }
        summaries.sort_by_key(|s| std::cmp::Reverse(s.timestamp));

        let mut guard = self.cache.write().expect("lock poisoned");
        guard.last_scan_ms = now;
        guard.summaries = summaries;
        Ok(())
    }

    pub fn prune_decisions(&self) -> anyhow::Result<usize> {
        let retention_ms = self.decision_retention_ms();
        let max_decisions = self.max_decisions();
        if retention_ms.is_none() && max_decisions.is_none() {
            return Ok(0);
        }

        let _lock = self.lock_decisions()?;
        let decisions_dir = self.root.join("decisions");
        let mut entries: Vec<(String, i64)> = Vec::new();
        for entry in fs::read_dir(&decisions_dir)? {
            let entry = match entry {
                Ok(v) => v,
                Err(_) => continue,
            };
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            let record_path = entry.path().join("record.json");
            let ts = match Self::read_regular_file_bounded(
                &record_path,
                Self::MAX_OPERATOR_RECORD_BYTES,
            )
            .ok()
            .and_then(|bytes| serde_json::from_slice::<OperatorDecisionRecordV1>(&bytes).ok())
            {
                Some(record) => record.token.timestamp_ms,
                None => record_path
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .or_else(|| {
                        entry
                            .path()
                            .metadata()
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as i64)
                    })
                    .unwrap_or(0),
            };
            entries.push((id, ts));
        }

        if entries.is_empty() {
            return Ok(0);
        }

        entries.sort_by_key(|(_, ts)| std::cmp::Reverse(*ts));
        let now = now_ms();
        let cutoff = retention_ms.map(|ms| now - ms);

        let mut removed = 0usize;
        let mut keep: HashSet<String> = HashSet::new();
        let mut remove_ids: Vec<String> = Vec::new();
        for (idx, (id, ts)) in entries.iter().enumerate() {
            let too_old = cutoff.map(|c| *ts < c).unwrap_or(false);
            let over_max = max_decisions.map(|m| idx >= m).unwrap_or(false);
            if too_old || over_max {
                remove_ids.push(id.clone());
            } else {
                keep.insert(id.clone());
            }
        }

        for id in &remove_ids {
            let dir = self.decision_dir(id);
            // Never discard evidence for a delivery with an unknown outcome,
            // including a malformed or unreadable acknowledgement.
            if dir.join("delivery_intent.json").try_exists()?
                && !self.read_record(id).is_ok_and(|r| {
                    matches!(
                        r.summary.execution_status,
                        api::ExecutionStatus::Success | api::ExecutionStatus::Failed
                    )
                })
            {
                keep.insert(id.clone());
                continue;
            }
            if fs::remove_dir_all(&dir).is_ok() {
                removed += 1;
            }
        }

        if removed > 0 {
            self.invalidate_cache();
            let _ = self.prune_alert_acknowledgements(&keep);
        }
        let _ = self.prune_incident_snoozes();
        Ok(removed)
    }

    fn prune_alert_acknowledgements(&self, keep_decisions: &HashSet<String>) -> anyhow::Result<()> {
        let path = self.alert_ack_path();
        let Some(mut acks) = Self::read_optional_json_file::<HashMap<String, i64>>(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator alert acknowledgements",
        )?
        else {
            return Ok(());
        };
        let before = acks.len();
        acks.retain(|id, _| {
            let (prefix, decision_id) = match id.split_once(':') {
                Some(v) => v,
                None => return true,
            };
            match prefix {
                "verification_failure" | "execution_error" => keep_decisions.contains(decision_id),
                _ => true,
            }
        });
        if acks.len() != before {
            let bytes = serde_json::to_vec_pretty(&acks)?;
            atomic_write(&path, &bytes)?;
        }
        Ok(())
    }

    fn prune_incident_snoozes(&self) -> anyhow::Result<()> {
        let path = self.incident_snooze_path();
        let Some(mut snoozes) = Self::read_optional_json_file::<HashMap<String, i64>>(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator incident snoozes",
        )?
        else {
            return Ok(());
        };
        let before = snoozes.len();
        let now = now_ms();
        snoozes.retain(|_, until| *until > now);
        if snoozes.len() != before {
            let bytes = serde_json::to_vec_pretty(&snoozes)?;
            atomic_write(&path, &bytes)?;
        }
        Ok(())
    }

    pub fn blobs_for_proof(
        &self,
        decision_id_hex: &str,
        record: &OperatorDecisionRecordV1,
    ) -> anyhow::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let dir = self.decision_dir(decision_id_hex);
        let receipt =
            Self::read_bounded_file(&dir.join(&record.proof.receipt_path), MAX_RECEIPT_BYTES)?;
        let limits = Self::read_bounded_file(
            &dir.join(&record.proof.limits_bytes_path),
            Self::MAX_LIMITS_BYTES,
        )?;
        let preimage = Self::chosen_action_preimage_from_record_bytes(&dir, record, &receipt)?;
        Ok((receipt, limits, preimage))
    }

    pub fn chosen_action_preimage_for_record(
        &self,
        decision_id_hex: &str,
        record: &OperatorDecisionRecordV1,
    ) -> anyhow::Result<Vec<u8>> {
        let dir = self.decision_dir(decision_id_hex);
        let receipt =
            Self::read_bounded_file(&dir.join(&record.proof.receipt_path), MAX_RECEIPT_BYTES)?;
        Self::chosen_action_preimage_from_record_bytes(&dir, record, &receipt)
    }

    fn alert_ack_path(&self) -> PathBuf {
        self.root.join("alerts").join("ack.json")
    }

    fn incident_snooze_path(&self) -> PathBuf {
        self.root.join("incidents").join("snooze.json")
    }

    pub fn snooze_incident(&self, incident_id: &str, snoozed_until_ms: i64) -> anyhow::Result<()> {
        let path = self.incident_snooze_path();
        let mut snoozes: HashMap<String, i64> = Self::read_optional_json_file(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator incident snoozes",
        )?
        .unwrap_or_default();
        snoozes.insert(incident_id.to_string(), snoozed_until_ms);
        let bytes = serde_json::to_vec_pretty(&snoozes)?;
        atomic_write(&path, &bytes)?;
        Ok(())
    }

    pub fn clear_incident_snooze(&self, incident_id: &str) -> anyhow::Result<()> {
        let path = self.incident_snooze_path();
        let mut snoozes: HashMap<String, i64> = Self::read_optional_json_file(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator incident snoozes",
        )?
        .unwrap_or_default();
        if snoozes.remove(incident_id).is_some() {
            let bytes = serde_json::to_vec_pretty(&snoozes)?;
            atomic_write(&path, &bytes)?;
        }
        Ok(())
    }

    pub fn incident_snoozed_until(&self, incident_id: &str) -> Option<i64> {
        let path = self.incident_snooze_path();
        let snoozes = Self::read_optional_json_file::<HashMap<String, i64>>(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator incident snoozes",
        )
        .ok()
        .flatten()?;
        snoozes.get(incident_id).copied()
    }

    pub fn acknowledge_alert(&self, id: &str) -> anyhow::Result<()> {
        let path = self.alert_ack_path();
        let mut acks: HashMap<String, i64> = Self::read_optional_json_file(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator alert acknowledgements",
        )?
        .unwrap_or_default();
        acks.insert(id.to_string(), now_ms());
        let bytes = serde_json::to_vec_pretty(&acks)?;
        atomic_write(&path, &bytes)?;
        Ok(())
    }

    pub fn is_alert_acknowledged(&self, id: &str) -> bool {
        let path = self.alert_ack_path();
        let Some(acks) = Self::read_optional_json_file::<HashMap<String, i64>>(
            &path,
            Self::MAX_OPERATOR_ALERT_STATE_BYTES,
            "operator alert acknowledgements",
        )
        .ok()
        .flatten() else {
            return false;
        };
        acks.contains_key(id)
    }
}

#[cfg(test)]
mod tests {
    use super::OperatorStore;
    use crate::operator::api as op_api;
    use crate::test_support::EnvGuard;
    use mprd_core::{
        CandidateAction, Decision, DecisionToken, Hash32, PolicyRef, ProofBundle, RuleVerdict,
        Score, StateRef, StateSnapshot, ZkAttestor,
    };
    use mprd_zk::{ModeConfig, RobustMpbAttestor};
    use proptest::prelude::*;
    use serde::Serialize;
    use std::collections::HashMap;
    use tempfile::TempDir;

    #[derive(Debug, Serialize)]
    struct MpbLiteArtifactV2Compat {
        version: u32,
        mpb_register_mapping_id: mprd_risc0_shared::Id32,
        policy_variables: Vec<mprd_risc0_shared::MpbVarBindingV1>,
        state_preimage: Vec<u8>,
        candidate_preimages: Vec<Vec<u8>>,
        chosen_index: u32,
        mpb_proof_bundle: mprd_proof::MpbProofBundle,
        limits_bytes: Vec<u8>,
        chosen_action_preimage: Vec<u8>,
    }

    #[derive(Debug, Serialize)]
    struct MpbLiteArtifactV3Compat {
        version: u32,
        mpb_register_mapping_id: mprd_risc0_shared::Id32,
        policy_variables: Vec<mprd_risc0_shared::MpbVarBindingV1>,
        state_preimage: Vec<u8>,
        candidate_preimages: Vec<Vec<u8>>,
        chosen_index: u32,
        mpb_proof_bundle: mprd_proof::MpbProofBundle,
        limits_bytes: Vec<u8>,
    }

    fn sample_decision_inputs(
        allowed: bool,
    ) -> (
        DecisionToken,
        ProofBundle,
        StateSnapshot,
        Vec<CandidateAction>,
        Vec<RuleVerdict>,
        Decision,
    ) {
        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);
        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![],
            chosen_action_preimage: vec![],
            risc0_receipt: vec![],
            attestation_metadata: HashMap::new(),
        };
        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: 123,
            signature: vec![1, 2, 3],
        };
        (token, proof, state, vec![candidate], verdicts, decision)
    }

    fn sample_mpb_lite_decision_inputs() -> (
        DecisionToken,
        ProofBundle,
        StateSnapshot,
        Vec<CandidateAction>,
        Vec<RuleVerdict>,
        Decision,
    ) {
        let policy_bytecode = mprd_core::mpb::BytecodeBuilder::new()
            .push_i64(1)
            .halt()
            .build();
        let policy_hash = mprd_zk::mpb_lite::policy_hash_from_artifact_v1(&policy_bytecode, &[]);

        let mut cfg = ModeConfig::mode_b_lite();
        cfg.mpb_policy_bytecode = Some(policy_bytecode);
        cfg.mpb_policy_variables = Some(vec![]);
        let attestor = RobustMpbAttestor::new(cfg).expect("attestor");

        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash: mprd_core::hash::hash_state(&StateSnapshot {
                fields: HashMap::new(),
                policy_inputs: HashMap::new(),
                state_hash: Hash32([0u8; 32]),
                state_ref: StateRef::unknown(),
            }),
            state_ref: StateRef::unknown(),
        };

        let mut candidate = CandidateAction {
            action_type: "TEST".into(),
            params: HashMap::new(),
            score: Score(10),
            candidate_hash: Hash32([0u8; 32]),
        };
        candidate.candidate_hash = mprd_core::hash::hash_candidate(&candidate);
        let candidates = vec![candidate.clone()];

        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate,
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };

        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash: state.state_hash,
            state_ref: state.state_ref.clone(),
            chosen_action_hash: decision.chosen_action.candidate_hash,
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: super::now_ms(),
            signature: vec![],
        };

        let proof = attestor
            .attest(&token, &decision, &state, &candidates)
            .expect("mpb-lite proof");
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];

        (token, proof, state, candidates, verdicts, decision)
    }

    fn sample_auto_action() -> op_api::AutoAction {
        op_api::AutoAction {
            id: "auto-1".into(),
            action_type: op_api::AutoActionType::AutoDismiss,
            target: "incident-1".into(),
            timestamp: 1,
            explanation: op_api::Explanation {
                summary: "test".into(),
                evidence: "test".into(),
                confidence: 1.0,
                counterfactual: "none".into(),
                audit_id: "audit-1".into(),
                timestamp: 1,
                operator_can_override: true,
            },
            reversible: true,
        }
    }

    #[test]
    fn corrupt_operator_ack_state_is_not_silently_overwritten() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let path = tmp.path().join("alerts").join("ack.json");
        std::fs::write(&path, b"{not-json").expect("write corrupt ack state");

        let err = store
            .acknowledge_alert("verification_failure:abc")
            .expect_err("corrupt ack state must fail closed");

        assert!(
            err.to_string()
                .contains("failed to parse operator alert acknowledgements JSON"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&path).expect("read ack state"), b"{not-json");
    }

    #[test]
    fn corrupt_autopilot_actions_are_not_silently_reset() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let path = tmp.path().join("autopilot").join("actions.json");
        std::fs::write(&path, b"{not-json").expect("write corrupt actions");

        let err = store
            .append_autopilot_action(sample_auto_action())
            .expect_err("corrupt autopilot actions must fail closed");

        assert!(
            err.to_string()
                .contains("failed to parse operator autopilot actions JSON"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&path).expect("read actions"), b"{not-json");
    }

    #[cfg(unix)]
    #[test]
    fn proof_blob_reader_rejects_symlinked_receipt() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) = sample_decision_inputs(true);
        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");
        let receipt_path = store.decision_dir(&id).join("receipt.bin");
        std::fs::remove_file(&receipt_path).expect("remove receipt");
        std::os::unix::fs::symlink("/dev/null", &receipt_path).expect("symlink receipt");

        let err = store
            .blobs_for_proof(&id, &record)
            .expect_err("symlinked receipt must be rejected");

        assert!(
            err.to_string().contains("non-regular file"),
            "unexpected error: {err}"
        );
    }

    fn rewrite_receipt_as_mpb_lite_v2_compat(store: &OperatorStore, id: &str, proof: &ProofBundle) {
        let artifact =
            mprd_zk::mpb_lite::deserialize_artifact(&proof.risc0_receipt).expect("decode artifact");
        let compat = MpbLiteArtifactV2Compat {
            version: mprd_zk::mpb_lite::MPB_LITE_ARTIFACT_VERSION_V2,
            mpb_register_mapping_id: artifact.mpb_register_mapping_id,
            policy_variables: artifact.policy_variables,
            state_preimage: artifact.state_preimage,
            candidate_preimages: vec![proof.chosen_action_preimage.clone()],
            chosen_index: artifact.chosen_index,
            mpb_proof_bundle: artifact.mpb_proof_bundle,
            limits_bytes: artifact.limits_bytes,
            chosen_action_preimage: proof.chosen_action_preimage.clone(),
        };
        let artifact_bytes = bincode::serialize(&compat).expect("serialize v2 compat artifact");
        let receipt_path = store.decision_dir(id).join("receipt.bin");
        std::fs::write(&receipt_path, artifact_bytes).expect("rewrite receipt");
    }

    fn rewrite_receipt_as_mpb_lite_v3_compat(store: &OperatorStore, id: &str, proof: &ProofBundle) {
        let artifact =
            mprd_zk::mpb_lite::deserialize_artifact(&proof.risc0_receipt).expect("decode artifact");
        let compat = MpbLiteArtifactV3Compat {
            version: mprd_zk::mpb_lite::MPB_LITE_ARTIFACT_VERSION_V3,
            mpb_register_mapping_id: artifact.mpb_register_mapping_id,
            policy_variables: artifact.policy_variables,
            state_preimage: artifact.state_preimage,
            candidate_preimages: vec![proof.chosen_action_preimage.clone()],
            chosen_index: artifact.chosen_index,
            mpb_proof_bundle: artifact.mpb_proof_bundle,
            limits_bytes: artifact.limits_bytes,
        };
        let artifact_bytes = bincode::serialize(&compat).expect("serialize v3 compat artifact");
        let receipt_path = store.decision_dir(id).join("receipt.bin");
        std::fs::write(&receipt_path, artifact_bytes).expect("rewrite receipt");
    }

    #[test]
    fn incident_snooze_roundtrips_and_clears() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        store.snooze_incident("inc_1", 123).expect("snooze");
        assert_eq!(store.incident_snoozed_until("inc_1"), Some(123));

        store.clear_incident_snooze("inc_1").expect("clear");
        assert_eq!(store.incident_snoozed_until("inc_1"), None);
    }

    #[test]
    fn incident_snooze_fails_closed_on_corrupt_json() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let path = tmp.path().join("incidents").join("snooze.json");
        std::fs::write(&path, b"not-json").expect("write corrupt");

        let err = store
            .snooze_incident("inc_2", 999)
            .expect_err("corrupt snooze state must fail closed");
        assert!(
            err.to_string()
                .contains("failed to parse operator incident snoozes JSON"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&path).expect("read corrupt"), b"not-json");
    }

    #[test]
    fn clearing_snooze_is_idempotent_and_preserves_others() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        store.snooze_incident("inc_a", 1).expect("snooze");
        store.snooze_incident("inc_b", 2).expect("snooze");

        store.clear_incident_snooze("inc_a").expect("clear");
        store.clear_incident_snooze("inc_a").expect("clear again");

        assert_eq!(store.incident_snoozed_until("inc_a"), None);
        assert_eq!(store.incident_snoozed_until("inc_b"), Some(2));
    }

    #[test]
    fn retention_settings_persist_and_reload() {
        let _g = EnvGuard::set_many(&[
            ("MPRD_OPERATOR_DECISION_RETENTION_DAYS", "1"),
            ("MPRD_OPERATOR_DECISION_MAX", "10"),
        ]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        store
            .update_retention_settings(Some(7), Some(77))
            .expect("update");

        drop(store);
        std::env::set_var("MPRD_OPERATOR_DECISION_RETENTION_DAYS", "30");
        std::env::set_var("MPRD_OPERATOR_DECISION_MAX", "1000");

        let store2 = OperatorStore::new(tmp.path()).expect("store2");
        assert_eq!(store2.decision_retention_days(), 7);
        assert_eq!(store2.decision_max(), 77);
    }

    #[test]
    fn autopilot_state_persists_and_fails_closed_on_corrupt_json() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let s1 = store
            .set_autopilot_mode(op_api::AutopilotMode::Assisted)
            .expect("set mode");
        assert!(matches!(s1.mode, op_api::AutopilotMode::Assisted));

        drop(store);
        let store2 = OperatorStore::new(tmp.path()).expect("store2");
        let s2 = store2.read_autopilot_state();
        assert!(matches!(s2.mode, op_api::AutopilotMode::Assisted));

        let path = tmp.path().join("autopilot").join("state.json");
        std::fs::write(&path, b"not-json").expect("write corrupt");

        drop(store2);
        let err = match OperatorStore::new(tmp.path()) {
            Ok(_) => panic!("corrupt autopilot state must fail closed at startup"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("failed to parse operator autopilot state JSON"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&path).expect("read corrupt"), b"not-json");
    }

    #[test]
    fn autopilot_actions_append_and_list_is_bounded_and_ordered() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let mk_action = |id: &str, ts: i64| op_api::AutoAction {
            id: id.to_string(),
            action_type: op_api::AutoActionType::AutoDismiss,
            target: "x".into(),
            timestamp: ts,
            reversible: false,
            explanation: op_api::Explanation {
                summary: "s".into(),
                evidence: "e".into(),
                confidence: 1.0,
                counterfactual: "c".into(),
                audit_id: format!("audit_{id}"),
                timestamp: ts,
                operator_can_override: false,
            },
        };

        store
            .append_autopilot_action(mk_action("a1", 10))
            .expect("append 1");
        store
            .append_autopilot_action(mk_action("a2", 20))
            .expect("append 2");

        let items = store.list_autopilot_actions(10).expect("list");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "a2");
        assert_eq!(items[1].id, "a1");

        let items = store.list_autopilot_actions(1).expect("list 1");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "a2");
    }

    #[test]
    fn proof_status_transition_rejects_regression() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let (token, proof, state, candidates, verdicts, decision) = sample_decision_inputs(true);
        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");

        store
            .write_proof_status(&id, op_api::ProofStatus::Verified, 123)
            .expect("idempotent verified");
        assert!(store
            .write_proof_status(&id, op_api::ProofStatus::Failed, 124)
            .is_err());
    }

    #[test]
    fn execution_requires_allowed_and_verified() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let (token, proof, state, candidates, verdicts, decision) = sample_decision_inputs(false);
        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");

        assert!(store
            .write_execution_result(&id, true, None, "exec".into(), 5)
            .is_err());
    }

    #[test]
    fn execution_status_transition_is_idempotent() {
        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let (token, proof, state, candidates, verdicts, decision) = sample_decision_inputs(true);
        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");

        store
            .write_execution_result(&id, true, None, "exec".into(), 5)
            .expect("first success");
        store
            .write_execution_result(&id, true, None, "exec".into(), 5)
            .expect("idempotent success");
        assert!(store
            .write_execution_result(&id, false, None, "exec".into(), 5)
            .is_err());
    }

    #[test]
    fn prune_decisions_removes_old_and_cleans_metadata() {
        let _g = EnvGuard::set_many(&[
            ("MPRD_OPERATOR_DECISION_RETENTION_DAYS", "1"),
            ("MPRD_OPERATOR_DECISION_MAX", "100"),
        ]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        store
            .update_retention_settings(Some(1), Some(100))
            .expect("update retention");

        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);
        let now = super::now_ms();
        let old_ts = now - (2 * 24 * 60 * 60 * 1000);

        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(0),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![],
            chosen_action_preimage: vec![],
            risc0_receipt: vec![],
            attestation_metadata: HashMap::new(),
        };

        let old_token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: old_ts,
            signature: vec![1, 2, 3],
        };

        let new_token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([11u8; 32]),
            timestamp_ms: now,
            signature: vec![4, 5, 6],
        };

        let old_id = store
            .write_verified_decision(
                &old_token,
                &proof,
                &state,
                std::slice::from_ref(&candidate),
                &verdicts,
                &decision,
            )
            .expect("old decision");
        let new_id = store
            .write_verified_decision(
                &new_token,
                &proof,
                &state,
                &[candidate],
                &verdicts,
                &decision,
            )
            .expect("new decision");

        let old_alert = format!("verification_failure:{old_id}");
        let new_alert = format!("verification_failure:{new_id}");
        store.acknowledge_alert(&old_alert).expect("ack");
        store.acknowledge_alert(&new_alert).expect("ack");
        store.snooze_incident("inc_old", now - 1).expect("snooze");

        let removed = store.prune_decisions().expect("prune");
        assert!(removed >= 1);
        assert!(!store.decision_dir(&old_id).exists());
        assert!(store.decision_dir(&new_id).exists());
        assert!(!store.is_alert_acknowledged(&old_alert));
        assert!(store.is_alert_acknowledged(&new_alert));
        assert_eq!(store.incident_snoozed_until("inc_old"), None);
    }

    #[test]
    fn blobs_for_proof_are_bounded_and_receipt_is_enveloped() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);

        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![1, 2, 3],
            chosen_action_preimage: vec![9, 9, 9],
            risc0_receipt: vec![8, 8, 8],
            attestation_metadata: HashMap::new(),
        };

        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: super::now_ms(),
            signature: vec![1, 2, 3],
        };

        let id = store
            .write_verified_decision(&token, &proof, &state, &[candidate], &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");

        let (receipt, limits, preimage) = store.blobs_for_proof(&id, &record).expect("blobs");
        assert!(receipt.starts_with(&mprd_core::wire::MAGIC));
        assert_eq!(limits, proof.limits_bytes);
        assert_eq!(preimage, proof.chosen_action_preimage);
    }

    #[test]
    fn unresolved_delivery_survives_restart_and_retention() {
        let tmp = TempDir::new().unwrap();
        let store = OperatorStore::new(tmp.path()).unwrap();
        let (mut token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();
        token.timestamp_ms = 1;
        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .unwrap();
        assert!(store.begin_signed_delivery(&id, None).is_err());
        store
            .write_execution_binding_vector_hash(&id, &Hash32([1; 32]))
            .unwrap();
        store
            .write_execution_ready_packet_hash(&id, &Hash32([2; 32]))
            .unwrap();
        assert!(store.begin_signed_delivery(&id, None).is_err());
        store
            .write_execution_boundary_refinement_hash(&id, &Hash32([3; 32]))
            .unwrap();
        store.begin_signed_delivery(&id, None).unwrap();
        drop(store);
        let store = OperatorStore::new(tmp.path()).unwrap();
        assert!(store.begin_signed_delivery(&id, None).is_err());
        store.update_retention_settings(Some(1), None).unwrap();
        assert_eq!(store.prune_decisions().unwrap(), 0);
        let read = || store.read_record(&id).unwrap().summary.execution_status;
        assert!(matches!(read(), op_api::ExecutionStatus::Unresolved));
        store
            .write_execution_result(&id, true, None, "idempotent_http".into(), 4)
            .unwrap();
        assert!(matches!(read(), op_api::ExecutionStatus::Success));
        assert!(store.begin_signed_delivery(&id, None).is_err());
        assert!(store
            .write_execution_result(&id, false, None, "idempotent_http".into(), 5)
            .is_err());
        assert_eq!(store.prune_decisions().unwrap(), 1);
    }

    #[test]
    fn write_verified_decision_deduplicates_mpb_lite_preimage_storage_when_receipt_matches() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();

        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");

        assert_eq!(
            record.proof.chosen_action_preimage_path,
            super::DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1
        );
        assert_eq!(
            record.proof.chosen_action_preimage_storage_mode,
            Some(super::OperatorChosenActionPreimageStorageModeV1::DerivedFromReceipt)
        );
        assert!(!store
            .decision_dir(&id)
            .join("chosen_action_preimage.bin")
            .exists());

        let (receipt, limits, preimage) = store.blobs_for_proof(&id, &record).expect("blobs");
        assert!(receipt.starts_with(&mprd_core::wire::MAGIC));
        assert_eq!(limits, proof.limits_bytes);
        assert_eq!(preimage, proof.chosen_action_preimage);
    }

    #[test]
    fn blobs_for_proof_fail_closed_when_derived_mpb_lite_preimage_receipt_is_corrupted() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();

        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");
        assert_eq!(
            record.proof.chosen_action_preimage_path,
            super::DERIVED_CHOSEN_ACTION_PREIMAGE_PATH_V1
        );

        let receipt_path = store.decision_dir(&id).join(&record.proof.receipt_path);
        std::fs::write(&receipt_path, b"not-a-valid-receipt").expect("corrupt receipt");

        let err = store
            .blobs_for_proof(&id, &record)
            .expect_err("should reject corrupted derived receipt");
        assert!(err
            .to_string()
            .contains("failed to decode MPB-lite artifact from receipt"));
    }

    #[test]
    fn blobs_for_proof_derives_preimage_from_mpb_lite_v2_receipt_family() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();

        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");
        rewrite_receipt_as_mpb_lite_v2_compat(&store, &id, &proof);

        let (_receipt, _limits, preimage) = store.blobs_for_proof(&id, &record).expect("blobs");
        assert_eq!(preimage, proof.chosen_action_preimage);
    }

    #[test]
    fn chosen_action_preimage_for_record_derives_from_mpb_lite_v3_receipt_family() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();

        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");
        rewrite_receipt_as_mpb_lite_v3_compat(&store, &id, &proof);

        let preimage = store
            .chosen_action_preimage_for_record(&id, &record)
            .expect("preimage");
        assert_eq!(preimage, proof.chosen_action_preimage);
    }

    #[test]
    fn read_record_backfills_missing_chosen_preimage_storage_mode_from_legacy_path() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");
        let (token, proof, state, candidates, verdicts, decision) =
            sample_mpb_lite_decision_inputs();

        let id = store
            .write_verified_decision(&token, &proof, &state, &candidates, &verdicts, &decision)
            .expect("write decision");
        let record_path = store.decision_dir(&id).join("record.json");
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&record_path).expect("read record json"))
                .expect("parse record json");
        raw.get_mut("proof")
            .and_then(|proof| proof.as_object_mut())
            .expect("proof object")
            .remove("chosen_action_preimage_storage_mode");
        std::fs::write(
            &record_path,
            serde_json::to_vec_pretty(&raw).expect("serialize legacy record"),
        )
        .expect("rewrite record json");

        let record = store.read_record(&id).expect("read legacy record");
        assert_eq!(
            record.proof.chosen_action_preimage_storage_mode,
            Some(super::OperatorChosenActionPreimageStorageModeV1::DerivedFromReceipt)
        );
    }

    #[test]
    fn blobs_for_proof_rejects_oversized_limits_file() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);

        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![1, 2, 3],
            chosen_action_preimage: vec![9, 9, 9],
            risc0_receipt: vec![8, 8, 8],
            attestation_metadata: HashMap::new(),
        };

        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: super::now_ms(),
            signature: vec![1, 2, 3],
        };

        let id = store
            .write_verified_decision(&token, &proof, &state, &[candidate], &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");

        let limits_path = store
            .decision_dir(&id)
            .join(&record.proof.limits_bytes_path);
        let max_total = OperatorStore::MAX_LIMITS_BYTES + mprd_core::wire::MAX_HEADER_BYTES as u64;
        let f = std::fs::File::create(&limits_path).expect("create limits");
        f.set_len(max_total + 1).expect("set_len oversize");

        let err = store
            .blobs_for_proof(&id, &record)
            .expect_err("should reject oversized limits");
        assert!(err.to_string().contains("refusing to read"));
    }

    #[test]
    fn blobs_for_proof_rejects_oversized_preimage_file() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);

        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![1, 2, 3],
            chosen_action_preimage: vec![9, 9, 9],
            risc0_receipt: vec![8, 8, 8],
            attestation_metadata: HashMap::new(),
        };

        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: super::now_ms(),
            signature: vec![1, 2, 3],
        };

        let id = store
            .write_verified_decision(&token, &proof, &state, &[candidate], &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");

        let preimage_path = store
            .decision_dir(&id)
            .join(&record.proof.chosen_action_preimage_path);
        let max_total = OperatorStore::MAX_CHOSEN_ACTION_PREIMAGE_BYTES
            + mprd_core::wire::MAX_HEADER_BYTES as u64;
        let f = std::fs::File::create(&preimage_path).expect("create preimage");
        f.set_len(max_total + 1).expect("set_len oversize");

        let err = store
            .blobs_for_proof(&id, &record)
            .expect_err("should reject oversized preimage");
        assert!(err.to_string().contains("refusing to read"));
    }

    #[test]
    fn blobs_for_proof_rejects_oversized_receipt_file() {
        let _g = EnvGuard::set_many(&[("MPRD_OPERATOR_STORE_SENSITIVE", "1")]);

        let tmp = TempDir::new().expect("tempdir");
        let store = OperatorStore::new(tmp.path()).expect("store");

        let policy_hash = Hash32([1u8; 32]);
        let state_hash = Hash32([2u8; 32]);

        let candidate = CandidateAction {
            action_type: "X".into(),
            params: HashMap::new(),
            score: Score(1),
            candidate_hash: Hash32([3u8; 32]),
        };
        let decision = Decision {
            chosen_index: 0,
            chosen_action: candidate.clone(),
            policy_hash,
            decision_commitment: Hash32([4u8; 32]),
        };
        let verdicts = vec![RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::new(),
        }];
        let state = StateSnapshot {
            fields: HashMap::new(),
            policy_inputs: HashMap::new(),
            state_hash,
            state_ref: StateRef::unknown(),
        };
        let proof = ProofBundle {
            policy_hash,
            state_hash,
            candidate_set_hash: Hash32([5u8; 32]),
            chosen_action_hash: Hash32([6u8; 32]),
            limits_hash: Hash32([7u8; 32]),
            limits_bytes: vec![1, 2, 3],
            chosen_action_preimage: vec![9, 9, 9],
            risc0_receipt: vec![8, 8, 8],
            attestation_metadata: HashMap::new(),
        };

        let token = DecisionToken {
            policy_hash,
            policy_ref: PolicyRef {
                policy_epoch: 1,
                registry_root: Hash32([9u8; 32]),
            },
            state_hash,
            state_ref: StateRef::unknown(),
            chosen_action_hash: Hash32([6u8; 32]),
            nonce_or_tx_hash: Hash32([10u8; 32]),
            timestamp_ms: super::now_ms(),
            signature: vec![1, 2, 3],
        };

        let id = store
            .write_verified_decision(&token, &proof, &state, &[candidate], &verdicts, &decision)
            .expect("write decision");
        let record = store.read_record(&id).expect("read record");

        let receipt_path = store.decision_dir(&id).join(&record.proof.receipt_path);
        let max_total =
            mprd_zk::bounded_deser::MAX_RECEIPT_BYTES + mprd_core::wire::MAX_HEADER_BYTES as u64;
        let f = std::fs::File::create(&receipt_path).expect("create receipt");
        f.set_len(max_total + 1).expect("set_len oversize");

        let err = store
            .blobs_for_proof(&id, &record)
            .expect_err("should reject oversized receipt");
        assert!(err.to_string().contains("refusing to read"));
    }

    #[derive(Debug, Clone, Copy)]
    enum OpKind {
        Snooze,
        ClearSnooze,
        AckAlert,
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            max_shrink_iters: 10_000,
            .. ProptestConfig::default()
        })]

        /// Stateful/model-based test for OperatorStore incident snoozes + alert acknowledgements.
        ///
        /// Contract:
        /// - `snooze_incident(id, until)` sets `incident_snoozed_until(id) == Some(until)`.
        /// - `clear_incident_snooze(id)` makes `incident_snoozed_until(id) == None` and is idempotent.
        /// - `acknowledge_alert(id)` makes `is_alert_acknowledged(id) == true` and is idempotent.
        #[test]
        fn operator_store_stateful_snooze_and_ack_model_test(
            ops in proptest::collection::vec(
                (
                    prop_oneof![Just(OpKind::Snooze), Just(OpKind::ClearSnooze), Just(OpKind::AckAlert)],
                    0usize..8usize,
                    0i64..(14i64 * 24 * 60 * 60 * 1000),
                ),
                1..50
            )
        ) {
            let tmp = TempDir::new().expect("tempdir");
            let store = OperatorStore::new(tmp.path()).expect("store");

            let incident_ids: [&str; 8] = ["inc0","inc1","inc2","inc3","inc4","inc5","inc6","inc7"];
            let alert_ids: [&str; 8] = ["a0","a1","a2","a3","a4","a5","a6","a7"];

            // Reference model
            let mut model_snoozes: HashMap<String, i64> = HashMap::new();
            let mut model_acks: std::collections::HashSet<String> = std::collections::HashSet::new();

            for (op, idx, val) in ops {
                let incident_id = incident_ids[idx % incident_ids.len()];
                let alert_id = alert_ids[idx % alert_ids.len()];

                match op {
                    OpKind::Snooze => {
                        store.snooze_incident(incident_id, val).expect("snooze");
                        model_snoozes.insert(incident_id.to_string(), val);
                    }
                    OpKind::ClearSnooze => {
                        store.clear_incident_snooze(incident_id).expect("clear");
                        model_snoozes.remove(incident_id);
                    }
                    OpKind::AckAlert => {
                        store.acknowledge_alert(alert_id).expect("ack");
                        model_acks.insert(alert_id.to_string());
                    }
                }

                // After every step, verify SUT matches model for all tracked IDs.
                for id in incident_ids {
                    let got = store.incident_snoozed_until(id);
                    let want = model_snoozes.get(id).copied();
                    prop_assert_eq!(got, want, "incident snooze mismatch for {}", id);
                }

                for id in alert_ids {
                    let got = store.is_alert_acknowledged(id);
                    let want = model_acks.contains(id);
                    prop_assert_eq!(got, want, "alert ack mismatch for {}", id);
                }
            }
        }
    }
}
