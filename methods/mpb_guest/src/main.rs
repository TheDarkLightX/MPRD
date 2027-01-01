#![no_std]
#![no_main]

extern crate alloc;

use alloc::{vec, vec::Vec};
use mprd_mpb::{decision, plan::Evaluation, MPB_POLICY_HASH_DOMAIN_V1};
use mprd_risc0_shared::{domains, mpb_frame, GuestJournalV3, JOURNAL_VERSION, MPB_FUEL_LIMIT_V1};
use risc0_zkvm::sha::{Impl, Sha256};
use risc0_zkvm::guest::env;

include!(concat!(env!("OUT_DIR"), "/ids.rs"));
risc0_zkvm::guest::entry!(main);

fn hash(bytes: &[u8]) -> [u8;32] {
    Impl::hash_bytes(bytes).as_bytes().try_into().unwrap()
}

fn tagged(domain:&[u8], bytes:&[u8])->[u8;32] {
    let mut message=Vec::with_capacity(domain.len()+bytes.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(bytes);
    hash(&message)
}

fn commitment(j: &GuestJournalV3)->[u8;32] {
    let mut b=Vec::with_capacity(512);
    b.extend_from_slice(domains::DECISION_COMMITMENT_V3);
    b.extend_from_slice(&j.policy_epoch.to_le_bytes());
    b.extend_from_slice(&j.registry_root);
    b.extend_from_slice(&j.state_source_id);
    b.extend_from_slice(&j.state_epoch.to_le_bytes());
    b.extend_from_slice(&j.state_attestation_hash);
    b.extend_from_slice(&j.journal_version.to_le_bytes());
    for id in [&j.policy_hash,&j.policy_exec_kind_id,&j.policy_exec_version_id,&j.state_encoding_id,&j.action_encoding_id,&j.state_hash,&j.candidate_set_hash,&j.chosen_action_hash,&j.limits_hash,&j.nonce_or_tx_hash] {
        b.extend_from_slice(id);
    }
    b.extend_from_slice(&j.chosen_index.to_le_bytes());
    b.push(j.allowed as u8);
    hash(&b)
}

fn main() {
    let mut header = [0u32];
    env::read_slice(&mut header);
    let n = header[0] as usize;
    assert!(n <= mpb_frame::MAX_FRAME);
    let mut bytes = vec![0u8; n];
    env::read_slice(&mut bytes);
    let input = mpb_frame::decode(&bytes).expect("invalid MPB frame");
    let policy_hash = tagged(MPB_POLICY_HASH_DOMAIN_V1, input.artifact);
    let state_hash = tagged(domains::STATE_HASH_V1,input.state);
    let plan = Evaluation::prepare(input.code, input.state, &input.bindings, MPB_FUEL_LIMIT_V1)
        .expect("invalid bindings");
    let count = input.candidates.len();
    let mut set = Vec::with_capacity(4 + count * 32);
    set.extend_from_slice(&(count as u32).to_le_bytes());
    let mut chosen_index_u32 = 0;
    let mut chosen_action_hash = [0u8; 32];
    let mut best = 0i64;
    let mut allowed = false;
    for (i, c) in input.candidates.iter().enumerate() {
        let hash = tagged(domains::CANDIDATE_HASH_V1,c);
        set.extend_from_slice(&hash);
        if i == 0 {
            chosen_action_hash = hash;
        }
        let (score, regs) = plan.bind(c).expect("malformed candidate");
        // A tied or worse score can never displace an earlier winner. Parsing
        // and full ordered commitments still cover that candidate.
        if decision::improves(allowed, best, score) && plan.allows(&regs) {
            allowed = true;
            best = score;
            chosen_index_u32 = i as u32;
            chosen_action_hash = hash;
        }
    }
    let candidate_set_hash = tagged(domains::CANDIDATE_SET_HASH_V1,&set);
    let limits_hash = LIMITS;

    let mut journal = GuestJournalV3 {
        journal_version: JOURNAL_VERSION,
        policy_hash,
        policy_exec_kind_id: KIND,
        policy_exec_version_id: VERSION,
        state_encoding_id: STATE,
        action_encoding_id: ACTION,
        policy_epoch: input.policy_epoch,
        registry_root: input.registry,
        state_source_id: input.source,
        state_epoch: input.state_epoch,
        state_attestation_hash: input.attestation,
        state_hash,
        candidate_set_hash,
        chosen_action_hash,
        limits_hash,
        nonce_or_tx_hash: input.nonce,
        chosen_index: chosen_index_u32,
        allowed,
        decision_commitment: [0u8; 32],
    };

    journal.decision_commitment = commitment(&journal);
    // One write, byte-for-byte the same RISC Zero journal ABI.
    let words = mprd_risc0_shared::journal_words_v3(&journal);
    env::commit_slice(&words);
}
