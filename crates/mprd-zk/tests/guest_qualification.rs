//! Release-only checks. Run with the pinned local r0vm and embedded images.
//! The oracle builds the expected journal from host actions, not guest output.
use mprd_core::{hash, CandidateAction, Hash32, Score};
use mprd_risc0_methods::*;
use mprd_risc0_shared::*;
use risc0_zkvm::{compute_image_id, default_executor, default_prover, ExecutorEnv, Receipt};
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
enum Guest {
    Membership,
    Mpb,
    Tau,
}
const ALL: [Guest; 3] = [Guest::Membership, Guest::Mpb, Guest::Tau];

impl Guest {
    fn image(self) -> (&'static [u8], [u32; 8]) {
        match self {
            Self::Membership => (MPRD_GUEST_ELF, MPRD_GUEST_ID),
            Self::Mpb => (MPRD_MPB_GUEST_ELF, MPRD_MPB_GUEST_ID),
            Self::Tau => (MPRD_TAU_COMPILED_GUEST_ELF, MPRD_TAU_COMPILED_GUEST_ID),
        }
    }
}

// One equality on two u64 constants, wired straight through to the output.
fn compiled(allow: bool) -> Vec<u8> {
    let mut bytes = vec![];
    for n in [1u32, 1, 0] {
        bytes.extend(n.to_le_bytes());
    }
    bytes.push(4);
    for x in [1u64, u64::from(allow)] {
        bytes.push(2);
        bytes.extend([0; 33]);
        bytes.extend(x.to_le_bytes());
    }
    bytes.extend(1u32.to_le_bytes());
    bytes.push(3);
    bytes.extend([0; 20]);
    decode_compiled_tau_policy_v1(&bytes).unwrap();
    bytes
}

fn fixture(g: Guest, allow: bool, count: usize) -> (ExecutorEnv<'static>, GuestJournalV3) {
    let actions: Vec<_> = (0..count)
        .map(|i| CandidateAction {
            action_type: format!("offer-{i}"),
            params: Default::default(),
            score: Score(if i == 0 { 7 } else { 8 }),
            candidate_hash: Hash32([0; 32]),
        })
        .collect();
    let chosen = if allow && count > 1 { 1 } else { 0 };
    let candidates: Vec<_> = actions.iter().map(hash::candidate_hash_preimage).collect();
    let mut j = GuestJournalV3 {
        journal_version: JOURNAL_VERSION,
        policy_hash: [7; 32],
        policy_exec_kind_id: policy_exec_kind_host_trusted_id_v0(),
        policy_exec_version_id: policy_exec_version_id_v1(),
        state_encoding_id: state_encoding_id_v1(),
        action_encoding_id: action_encoding_id_v1(),
        policy_epoch: u64::MAX,
        registry_root: [3; 32],
        state_source_id: [5; 32],
        state_epoch: 1u64 << 40,
        state_attestation_hash: [6; 32],
        state_hash: hash::hash_state_preimage_v1(&[]).0,
        candidate_set_hash: hash::hash_candidate_set(&actions).0,
        chosen_action_hash: hash::hash_candidate(&actions[chosen]).0,
        limits_hash: limits_hash(&[]),
        nonce_or_tx_hash: [4; 32],
        chosen_index: chosen as u32,
        allowed: allow,
        decision_commitment: [0; 32],
    };
    let mut env = ExecutorEnv::builder();
    env.segment_limit_po2(18);
    match g {
        Guest::Membership => {
            let words = risc0_zkvm::serde::to_vec(&GuestInputV3 {
                policy_hash: j.policy_hash,
                policy_exec_kind_id: j.policy_exec_kind_id,
                policy_exec_version_id: j.policy_exec_version_id,
                state_encoding_id: j.state_encoding_id,
                action_encoding_id: j.action_encoding_id,
                nonce_or_tx_hash: j.nonce_or_tx_hash,
                policy_epoch: j.policy_epoch,
                registry_root: j.registry_root,
                state_source_id: j.state_source_id,
                state_epoch: j.state_epoch,
                state_attestation_hash: j.state_attestation_hash,
                chosen_index: j.chosen_index,
                chosen_verdict_allowed: allow,
                state_preimage: vec![],
                candidate_set_preimage: hash::candidate_set_hash_preimage(&actions),
                chosen_action_preimage: candidates[chosen].clone(),
                limits_bytes: vec![],
            })
            .unwrap();
            env.write_slice(&[words.len() as u32]).write_slice(&words);
        }
        Guest::Tau => {
            let bytes = compiled(allow);
            j.policy_exec_kind_id = policy_exec_kind_tau_compiled_id_v1();
            j.policy_hash = tau_compiled_policy_hash_v1(&bytes);
            let words = risc0_zkvm::serde::to_vec(&TauCompiledGuestInputV3 {
                policy_exec_kind_id: j.policy_exec_kind_id,
                policy_exec_version_id: j.policy_exec_version_id,
                state_encoding_id: j.state_encoding_id,
                action_encoding_id: j.action_encoding_id,
                nonce_or_tx_hash: j.nonce_or_tx_hash,
                policy_epoch: j.policy_epoch,
                registry_root: j.registry_root,
                state_source_id: j.state_source_id,
                state_epoch: j.state_epoch,
                state_attestation_hash: j.state_attestation_hash,
                compiled_policy_bytes: bytes,
                state_preimage: vec![],
                candidates_preimages: candidates,
                limits_bytes: vec![],
            })
            .unwrap();
            env.write_slice(&[words.len() as u32]).write_slice(&words);
        }
        Guest::Mpb => {
            j.policy_exec_kind_id = policy_exec_kind_mpb_id_v1();
            // score >= 0 for the positive fixture and score < 0 for the negative one.
            let code = vec![0x10, 0, 0x10, 1, if allow { 0x35 } else { 0x32 }, 0xff];
            j.policy_hash = mprd_mpb::policy_hash_v1(&code, &[(b"score", 0)]);
            j.limits_hash = limits_hash_mpb_v1();
            let input = MpbGuestInputV3 {
                policy_exec_kind_id: j.policy_exec_kind_id,
                policy_exec_version_id: j.policy_exec_version_id,
                state_encoding_id: j.state_encoding_id,
                action_encoding_id: j.action_encoding_id,
                nonce_or_tx_hash: j.nonce_or_tx_hash,
                policy_epoch: j.policy_epoch,
                registry_root: j.registry_root,
                state_source_id: j.state_source_id,
                state_epoch: j.state_epoch,
                state_attestation_hash: j.state_attestation_hash,
                policy_bytecode: code,
                mpb_register_mapping_id: mpb_register_mapping_id_v1(),
                mpb_fuel_limit: MPB_FUEL_LIMIT_V1,
                policy_variables: vec![MpbVarBindingV1 {
                    name: b"score".to_vec(),
                    reg: 0,
                }],
                state_preimage: vec![],
                candidates_preimages: candidates,
            };
            env.write_frame(&mpb_frame::encode(&input).unwrap());
        }
    }
    j.decision_commitment = compute_decision_commitment_v3(&j);
    (env.build().unwrap(), j)
}

#[test]
#[ignore = "requires embedded guests + r0vm"]
fn check_guest_execution() {
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../methods/qualified-images.json")).unwrap();
    let entries = manifest["images"].as_array().unwrap();
    assert_eq!(entries.len(), ALL.len());
    for g in ALL {
        let name = match g {
            Guest::Membership => "mprd-guest",
            Guest::Mpb => "mprd-mpb-guest",
            Guest::Tau => "mprd-tau-compiled-guest",
        };
        let entry = entries.iter().find(|v| v["guest"] == name).unwrap();
        let (elf, id) = g.image();
        assert_ne!(id, [0; 8]);
        assert_eq!(
            entry["image_id"],
            compute_image_id(elf).unwrap().to_string()
        );
        assert_eq!(entry["bytes"], elf.len());
        assert_eq!(entry["sha256"], hex::encode(hash::sha256(elf).0));
        assert_eq!(compute_image_id(elf).unwrap().as_words(), &id);
        for (allow, count) in [(false, 3), (true, 1), (true, 4), (true, 64)] {
            let (env, j) = fixture(g, allow, count);
            let info = default_executor().execute(env, elf).unwrap();
            assert_eq!(
                info.journal.decode::<GuestJournalV3>().unwrap(),
                j,
                "{g:?} {allow} {count}"
            );
            eprintln!(
                "executed {g:?} allow={allow} count={count} cycles={} segments={:?}",
                info.cycles(),
                info.segments
            );
        }
    }
}

fn check_receipt(g: Guest, r: &Receipt, j: &GuestJournalV3) {
    let id = g.image().1;
    let expected = match g {
        Guest::Membership => expected_image_ids::EXPECTED_MPRD_GUEST_ID,
        Guest::Mpb => expected_image_ids::EXPECTED_MPRD_MPB_GUEST_ID,
        Guest::Tau => expected_image_ids::EXPECTED_MPRD_TAU_COMPILED_GUEST_ID,
    };
    assert_eq!(id, expected);
    r.verify(id).unwrap();
    assert_eq!(r.journal.decode::<GuestJournalV3>().unwrap(), *j);
    for other in ALL {
        if other.image().1 != id {
            assert!(r.verify(other.image().1).is_err());
        }
    }
    let mut changed = r.clone();
    changed.journal.bytes[0] ^= 1;
    assert!(changed.verify(id).is_err());
}

#[test]
#[ignore = "generates three real RISC Zero receipts"]
fn qualify_guest_receipts() {
    for g in ALL {
        let (elf, id) = g.image();
        assert_eq!(compute_image_id(elf).unwrap().as_words(), &id);
        let (env, j) = fixture(g, true, 4);
        let start = Instant::now();
        let result = default_prover().prove(env, elf).unwrap();
        let elapsed = start.elapsed();
        check_receipt(g, &result.receipt, &j);
        let bytes = bincode::serialize(&result.receipt).unwrap();
        eprintln!(
            "verified {g:?} image={} proof_ms={} bytes={} cycles={} user={} paging={}",
            compute_image_id(elf).unwrap(),
            elapsed.as_millis(),
            bytes.len(),
            result.stats.total_cycles,
            result.stats.user_cycles,
            result.stats.paging_cycles
        );
        if let Some(path) = std::env::var_os("MPRD_QUALIFICATION_DIR") {
            let file = std::path::PathBuf::from(path).join(format!("{g:?}.receipt"));
            std::fs::write(file, bytes).unwrap();
        }
    }
}

#[test]
#[ignore = "replay MPRD_QUALIFICATION_DIR with independently rebuilt guests"]
fn replay_guest_receipts() {
    let path = std::path::PathBuf::from(std::env::var_os("MPRD_QUALIFICATION_DIR").unwrap());
    for g in ALL {
        let (elf, id) = g.image();
        assert_eq!(compute_image_id(elf).unwrap().as_words(), &id);
        if let Some(dir) = std::env::var_os("MPRD_REBUILT_IMAGES") {
            let name = match g {
                Guest::Membership => "mprd-guest.bin",
                Guest::Mpb => "mprd-mpb-guest.bin",
                Guest::Tau => "mprd-tau-compiled-guest.bin",
            };
            let second = std::fs::read(std::path::PathBuf::from(dir).join(name)).unwrap();
            assert!(second == elf, "independent build drift for {g:?}");
            assert_eq!(compute_image_id(&second).unwrap().as_words(), &id);
        }
        let (_, j) = fixture(g, true, 4);
        let bytes = std::fs::read(path.join(format!("{g:?}.receipt"))).unwrap();
        check_receipt(g, &bincode::deserialize(&bytes).unwrap(), &j);
        eprintln!("replayed {g:?} {}", compute_image_id(elf).unwrap());
    }
}

#[test]
fn journal_words_agree_with_sdk() {
    for g in ALL {
        for allow in [false, true] {
            let (_, mut j) = fixture(g, allow, 4);
            for n in 0..=255u8 {
                j.policy_epoch = u64::from_le_bytes([n; 8]);
                j.state_epoch = !j.policy_epoch;
                j.registry_root = std::array::from_fn(|k| n.wrapping_add(k as u8));
                j.chosen_index = u32::from(n);
                j.decision_commitment = compute_decision_commitment_v3(&j);
                assert_eq!(
                    journal_words_v3(&j).as_slice(),
                    risc0_zkvm::serde::to_vec(&j).unwrap()
                );
            }
        }
    }
}
