//! Private MPB input transport. The public commitment is still GuestJournalV3.
//! No untrusted length is used for allocation before its bound is checked.
use super::*;
use core::str;

const ARTIFACT: usize = 8 * 1024 * 1024;
const TAG: &[u8; 4] = b"MPB3";
pub const MAX_FRAME: usize = 4
    + 4 * 32
    + 2 * 8
    + ARTIFACT
    + 4
    + MAX_STATE_PREIMAGE_BYTES_V1
    + 4
    + MAX_CANDIDATES_V1 * (4 + MAX_CANDIDATE_PREIMAGE_BYTES_V1);

pub struct Witness<'a> {
    pub nonce: Id32,
    pub registry: Id32,
    pub source: Id32,
    pub attestation: Id32,
    pub policy_epoch: u64,
    pub state_epoch: u64,
    pub artifact: &'a [u8],
    pub code: &'a [u8],
    pub bindings: Vec<(&'a [u8], u8)>,
    pub state: &'a [u8],
    pub candidates: Vec<&'a [u8]>,
}

fn blob(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Option<()> {
    if bytes.len() > limit {
        return None;
    }
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

pub fn encode(i: &MpbGuestInputV3) -> Option<Vec<u8>> {
    // These values are fixed by the program. They cannot be chosen by a prover.
    if i.policy_exec_kind_id != policy_exec_kind_mpb_id_v1()
        || i.policy_exec_version_id != policy_exec_version_id_v1()
        || i.mpb_register_mapping_id != mpb_register_mapping_id_v1()
        || i.state_encoding_id != state_encoding_id_v1()
        || i.action_encoding_id != action_encoding_id_v1()
        || i.mpb_fuel_limit != MPB_FUEL_LIMIT_V1
        || i.policy_variables.len() > MAX_POLICY_VARIABLES_V1
        || i.candidates_preimages.is_empty()
        || i.candidates_preimages.len() > MAX_CANDIDATES_V1
    {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(TAG);
    for id in [
        i.nonce_or_tx_hash,
        i.registry_root,
        i.state_source_id,
        i.state_attestation_hash,
    ] {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&i.policy_epoch.to_le_bytes());
    out.extend_from_slice(&i.state_epoch.to_le_bytes());
    let start = out.len();
    blob(&mut out, &i.policy_bytecode, MAX_POLICY_BYTECODE_BYTES_V1)?;
    out.extend_from_slice(&(i.policy_variables.len() as u32).to_le_bytes());
    for v in &i.policy_variables {
        let left = ARTIFACT.checked_sub(out.len() - start + 5)?;
        blob(&mut out, &v.name, left)?;
        out.push(v.reg);
    }
    blob(&mut out, &i.state_preimage, MAX_STATE_PREIMAGE_BYTES_V1)?;
    out.extend_from_slice(&(i.candidates_preimages.len() as u32).to_le_bytes());
    for bytes in &i.candidates_preimages {
        blob(&mut out, bytes, MAX_CANDIDATE_PREIMAGE_BYTES_V1)?;
    }
    // Check sorting, register bounds and names with the guest decoder.
    decode(&out)?;
    Some(out)
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (b, tail) = self.0.split_at_checked(N)?;
        self.0 = tail;
        b.try_into().ok()
    }
    fn count(&mut self, max: usize) -> Option<usize> {
        let n = u32::from_le_bytes(self.take()?) as usize;
        (n <= max).then_some(n)
    }
    fn blob(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.count(max)?;
        let (b, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(b)
    }
}

pub fn decode(bytes: &[u8]) -> Option<Witness<'_>> {
    let mut p = Cursor(bytes);
    if bytes.len() > MAX_FRAME || &p.take::<4>()? != TAG {
        return None;
    }
    let nonce = p.take()?;
    let registry = p.take()?;
    let source = p.take()?;
    let attestation = p.take()?;
    let policy_epoch = u64::from_le_bytes(p.take()?);
    let state_epoch = u64::from_le_bytes(p.take()?);
    let start = p.0;
    let code = p.blob(MAX_POLICY_BYTECODE_BYTES_V1)?;
    let n = p.count(MAX_POLICY_VARIABLES_V1)?;
    let mut bindings = Vec::with_capacity(n);
    let mut prev: &[u8] = &[];
    for _ in 0..n {
        let name = p.blob(ARTIFACT)?;
        let [reg] = p.take()?;
        if name <= prev || str::from_utf8(name).is_err() || reg as usize >= MAX_POLICY_VARIABLES_V1
        {
            return None;
        }
        prev = name;
        bindings.push((name, reg));
    }
    let artifact = &start[..start.len() - p.0.len()];
    if artifact.len() > ARTIFACT {
        return None;
    }
    let state = p.blob(MAX_STATE_PREIMAGE_BYTES_V1)?;
    let n = p.count(MAX_CANDIDATES_V1)?;
    if n == 0 {
        return None;
    }
    let mut candidates = Vec::with_capacity(n);
    for _ in 0..n {
        candidates.push(p.blob(MAX_CANDIDATE_PREIMAGE_BYTES_V1)?);
    }
    if !p.0.is_empty() {
        return None;
    }
    Some(Witness {
        nonce,
        registry,
        source,
        attestation,
        policy_epoch,
        state_epoch,
        artifact,
        code,
        bindings,
        state,
        candidates,
    })
}
