#![no_std]

extern crate alloc;
pub mod decision;
pub mod plan;

use alloc::vec::Vec;
// The MPB guest uses the VM's SHA-256 provider. The host independently
// computes every commitment with sha2 over the same canonical byte streams.
#[cfg(all(target_os = "zkvm", feature = "guest-sha"))]
use risc0_zkvm::sha::rust_crypto::{Digest, Sha256};
#[cfg(not(all(target_os = "zkvm", feature = "guest-sha")))]
use sha2::{Digest, Sha256};

/// Domain separator for MPB policy hashing (bytecode + variable bindings).
pub const MPB_POLICY_HASH_DOMAIN_V1: &[u8] = b"MPRD_POLICY_MPB_V1";

mod vm;
pub use vm::{MpbVm, OpCode, VmStatus};

/// Builder for MPB bytecode.
#[derive(Clone, Debug, Default)]
pub struct BytecodeBuilder {
    code: Vec<u8>,
}

impl BytecodeBuilder {
    pub fn new() -> Self {
        Self { code: Vec::new() }
    }

    pub fn op(&mut self, opcode: OpCode) -> &mut Self {
        self.code.push(opcode as u8);
        self
    }

    pub fn push_i64(&mut self, value: i64) -> &mut Self {
        self.code.push(OpCode::Push as u8);
        self.code.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn load_reg(&mut self, reg: u8) -> &mut Self {
        self.code.push(OpCode::LoadReg as u8);
        self.code.push(reg);
        self
    }

    pub fn add(&mut self) -> &mut Self {
        self.op(OpCode::Add)
    }
    pub fn sub(&mut self) -> &mut Self {
        self.op(OpCode::Sub)
    }
    pub fn mul(&mut self) -> &mut Self {
        self.op(OpCode::Mul)
    }
    pub fn div(&mut self) -> &mut Self {
        self.op(OpCode::Div)
    }
    pub fn modu(&mut self) -> &mut Self {
        self.op(OpCode::Mod)
    }
    pub fn le(&mut self) -> &mut Self {
        self.op(OpCode::Le)
    }
    pub fn lt(&mut self) -> &mut Self {
        self.op(OpCode::Lt)
    }
    pub fn ge(&mut self) -> &mut Self {
        self.op(OpCode::Ge)
    }
    pub fn gt(&mut self) -> &mut Self {
        self.op(OpCode::Gt)
    }
    pub fn eq(&mut self) -> &mut Self {
        self.op(OpCode::Eq)
    }
    pub fn and(&mut self) -> &mut Self {
        self.op(OpCode::And)
    }
    pub fn or(&mut self) -> &mut Self {
        self.op(OpCode::Or)
    }
    pub fn not(&mut self) -> &mut Self {
        self.op(OpCode::Not)
    }
    pub fn halt(&mut self) -> &mut Self {
        self.op(OpCode::Halt)
    }

    pub fn build(&self) -> Vec<u8> {
        let mut code = self.code.clone();
        if code.last() != Some(&(OpCode::Halt as u8)) {
            code.push(OpCode::Halt as u8);
        }
        code
    }
}

/// Compute SHA-256(domain || canonical_policy_bytes).
///
/// Canonical policy bytes:
/// - `u32` bytecode_len (LE)
/// - `bytecode`
/// - `u32` binding_count (LE)
/// - for each binding (in canonical order):
///   - `u32` name_len (LE)
///   - `name` bytes (UTF-8)
///   - `u8` reg_index
pub fn policy_hash_v1(bytecode: &[u8], bindings: &[(&[u8], u8)]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MPB_POLICY_HASH_DOMAIN_V1);
    hasher.update((bytecode.len() as u32).to_le_bytes());
    hasher.update(bytecode);
    hasher.update((bindings.len() as u32).to_le_bytes());
    for (name, reg) in bindings {
        hasher.update((name.len() as u32).to_le_bytes());
        hasher.update(*name);
        hasher.update([*reg]);
    }
    hasher.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterMappingError {
    MalformedState,
    MalformedCandidate,
    UnsupportedValueEncoding,
}

fn read_u32_le(bytes: &[u8], offset: &mut usize) -> Option<u32> {
    let b: [u8; 4] = bytes.get(*offset..*offset + 4)?.try_into().ok()?;
    *offset += 4;
    Some(u32::from_le_bytes(b))
}

fn read_i64_le(bytes: &[u8], offset: &mut usize) -> Option<i64> {
    let b: [u8; 8] = bytes.get(*offset..*offset + 8)?.try_into().ok()?;
    *offset += 8;
    Some(i64::from_le_bytes(b))
}

fn read_u64_le(bytes: &[u8], offset: &mut usize) -> Option<u64> {
    let b: [u8; 8] = bytes.get(*offset..*offset + 8)?.try_into().ok()?;
    *offset += 8;
    Some(u64::from_le_bytes(b))
}

fn read_len_prefixed_bytes<'a>(bytes: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let len = read_u32_le(bytes, offset)? as usize;
    let out = bytes.get(*offset..*offset + len)?;
    *offset += len;
    Some(out)
}

fn skip_len_prefixed_bytes(bytes: &[u8], offset: &mut usize) -> Option<()> {
    let _ = read_len_prefixed_bytes(bytes, offset)?;
    Some(())
}

fn read_value_i64(bytes: &[u8], offset: &mut usize) -> Result<i64, RegisterMappingError> {
    let tag = *bytes
        .get(*offset)
        .ok_or(RegisterMappingError::UnsupportedValueEncoding)?;
    *offset += 1;

    match tag {
        0x00 => {
            // Bool
            let b = *bytes
                .get(*offset)
                .ok_or(RegisterMappingError::UnsupportedValueEncoding)?;
            *offset += 1;
            Ok((b != 0) as i64)
        }
        0x01 => {
            // Int(i64)
            read_i64_le(bytes, offset).ok_or(RegisterMappingError::UnsupportedValueEncoding)
        }
        0x02 => {
            // UInt(u64) clamped to i64::MAX
            let v =
                read_u64_le(bytes, offset).ok_or(RegisterMappingError::UnsupportedValueEncoding)?;
            Ok(if v > i64::MAX as u64 {
                i64::MAX
            } else {
                v as i64
            })
        }
        0x03 | 0x04 => {
            // String / Bytes => 0, but still must be well-formed length-prefixed.
            skip_len_prefixed_bytes(bytes, offset)
                .ok_or(RegisterMappingError::UnsupportedValueEncoding)?;
            Ok(0)
        }
        _ => Err(RegisterMappingError::UnsupportedValueEncoding),
    }
}

/// Extract candidate score from a canonical candidate hash preimage.
pub fn candidate_score_from_preimage_v1(
    candidate_preimage: &[u8],
) -> Result<i64, RegisterMappingError> {
    let mut o = 0usize;
    // action_type (ignored)
    read_len_prefixed_bytes(candidate_preimage, &mut o)
        .ok_or(RegisterMappingError::MalformedCandidate)?;
    // score
    read_i64_le(candidate_preimage, &mut o).ok_or(RegisterMappingError::MalformedCandidate)
}

fn lookup_kv_value_i64_v1(
    preimage: &[u8],
    key_name: &[u8],
) -> Result<Option<i64>, RegisterMappingError> {
    let mut o = 0usize;
    while o < preimage.len() {
        let key = read_len_prefixed_bytes(preimage, &mut o)
            .ok_or(RegisterMappingError::MalformedState)?;
        // Try to parse as Value (state/candidate params encoding). If this fails, caller treats as malformed.
        let value = read_value_i64(preimage, &mut o)?;
        if key == key_name {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn lookup_candidate_param_i64_v1(
    candidate_preimage: &[u8],
    key_name: &[u8],
) -> Result<Option<i64>, RegisterMappingError> {
    let mut o = 0usize;
    // action_type (ignored)
    read_len_prefixed_bytes(candidate_preimage, &mut o)
        .ok_or(RegisterMappingError::MalformedCandidate)?;
    // score (ignored)
    read_i64_le(candidate_preimage, &mut o).ok_or(RegisterMappingError::MalformedCandidate)?;

    while o < candidate_preimage.len() {
        let key = read_len_prefixed_bytes(candidate_preimage, &mut o)
            .ok_or(RegisterMappingError::MalformedCandidate)?;
        let value = read_value_i64(candidate_preimage, &mut o)?;
        if key == key_name {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

/// Deterministically map canonical MPRD encodings to MPB registers (mpb register mapping v1).
///
/// - `state_preimage` must be the canonical bytes from `mprd-core::hash::state_hash_preimage`.
/// - `candidate_preimage` must be the canonical bytes from `mprd-core::hash::candidate_hash_preimage`.
/// - `bindings` must be canonical: unique and sorted by name.
pub fn registers_from_preimages_v1(
    state_preimage: &[u8],
    candidate_preimage: &[u8],
    bindings: &[(&[u8], u8)],
) -> Result<[i64; MpbVm::MAX_REGISTERS], RegisterMappingError> {
    let score = candidate_score_from_preimage_v1(candidate_preimage)?;
    let mut regs = [0i64; MpbVm::MAX_REGISTERS];

    for (name, reg) in bindings {
        let idx = *reg as usize;
        if idx >= MpbVm::MAX_REGISTERS {
            continue;
        }

        let v = if *name == b"score" {
            score
        } else if let Some(v) = lookup_kv_value_i64_v1(state_preimage, name)? {
            v
        } else {
            lookup_candidate_param_i64_v1(candidate_preimage, name)?.unwrap_or(0)
        };

        regs[idx] = v;
    }

    Ok(regs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_executes_simple_add() {
        let bytecode = BytecodeBuilder::new()
            .push_i64(10)
            .push_i64(32)
            .add()
            .halt()
            .build();
        let mut vm = MpbVm::new(&[]);
        assert_eq!(vm.execute(&bytecode), Ok(42));
    }

    #[test]
    fn policy_hash_changes_with_bindings() {
        let code = [0xFFu8];
        let a = policy_hash_v1(&code, &[(&b"x"[..], 0)]);
        let b = policy_hash_v1(&code, &[(&b"x"[..], 1)]);
        assert_ne!(a, b);
    }

    #[test]
    fn registers_mapping_prefers_state_over_candidate() {
        // state_preimage: key "x" => Int(7)
        let mut state = Vec::new();
        state.extend_from_slice(&(1u32).to_le_bytes());
        state.extend_from_slice(b"x");
        state.extend_from_slice(&[0x01]);
        state.extend_from_slice(&7i64.to_le_bytes());

        // candidate_preimage: action_type="A", score=0, param "x" => Int(9)
        let mut cand = Vec::new();
        cand.extend_from_slice(&(1u32).to_le_bytes());
        cand.extend_from_slice(b"A");
        cand.extend_from_slice(&0i64.to_le_bytes());
        cand.extend_from_slice(&(1u32).to_le_bytes());
        cand.extend_from_slice(b"x");
        cand.extend_from_slice(&[0x01]);
        cand.extend_from_slice(&9i64.to_le_bytes());

        let regs = registers_from_preimages_v1(&state, &cand, &[(&b"x"[..], 0)]).unwrap();
        assert_eq!(regs[0], 7);
    }

    #[test]
    fn out_of_fuel_is_fail_closed() {
        let bytecode = BytecodeBuilder::new()
            .push_i64(1)
            .push_i64(2)
            .add()
            .halt()
            .build();
        let mut vm = MpbVm::with_fuel(&[], 1);
        assert_eq!(vm.execute(&bytecode), Err(VmStatus::OutOfFuel));
    }
}
