//! Cross-check transport, binding, specialization and the VM against the host.
use mprd_core::{hash, CandidateAction, Hash32, Score, Value};
use mprd_mpb::{decision, plan::Evaluation, registers_from_preimages_v1, MpbVm, VmStatus};
use mprd_risc0_shared::*;
use std::collections::HashMap;

fn candidate(x: i64) -> Vec<u8> {
    hash::candidate_hash_preimage(&CandidateAction {
        action_type: "sample".into(),
        score: Score(x),
        candidate_hash: Hash32([0; 32]),
        params: HashMap::from([
            ("arg".into(), Value::Int(x)),
            ("cap".into(), Value::Int(2)),
            ("score".into(), Value::Int(3)),
        ]),
    })
}
fn input() -> MpbGuestInputV3 {
    let mut state = vec![];
    state.extend(3u32.to_le_bytes());
    state.extend(b"cap");
    state.extend(hash::hash_value(&Value::UInt(7)));
    MpbGuestInputV3 {
        policy_exec_kind_id: policy_exec_kind_mpb_id_v1(),
        policy_exec_version_id: policy_exec_version_id_v1(),
        mpb_register_mapping_id: mpb_register_mapping_id_v1(),
        state_encoding_id: state_encoding_id_v1(),
        action_encoding_id: action_encoding_id_v1(),
        nonce_or_tx_hash: [2; 32],
        policy_epoch: u64::MAX,
        registry_root: [3; 32],
        state_source_id: [8; 32],
        state_epoch: 1 << 42,
        state_attestation_hash: [4; 32],
        mpb_fuel_limit: MPB_FUEL_LIMIT_V1,
        policy_bytecode: vec![16, 1, 16, 3, 51, 255],
        policy_variables: ["absent", "arg", "cap", "score"]
            .iter()
            .enumerate()
            .map(|(i, k)| MpbVarBindingV1 {
                name: k.as_bytes().to_vec(),
                reg: i as u8,
            })
            .collect(),
        state_preimage: state,
        candidates_preimages: vec![candidate(i64::MIN), candidate(7), candidate(i64::MAX)],
    }
}

#[test]
fn full_frame_and_registers() {
    let i = input();
    let buf = mpb_frame::encode(&i).unwrap();
    let w = mpb_frame::decode(&buf).unwrap();
    assert_eq!(w.state, i.state_preimage);
    assert_eq!(w.nonce, i.nonce_or_tx_hash);
    assert_eq!(w.source, i.state_source_id);
    assert_eq!(w.registry, i.registry_root);
    assert_eq!(w.attestation, i.state_attestation_hash);
    assert_eq!(
        (w.policy_epoch, w.state_epoch),
        (i.policy_epoch, i.state_epoch)
    );
    assert_eq!(w.code, i.policy_bytecode);
    assert_eq!(w.candidates, i.candidates_preimages);
    assert_eq!(
        sha256_domain(mprd_mpb::MPB_POLICY_HASH_DOMAIN_V1, w.artifact),
        mprd_mpb::policy_hash_v1(&i.policy_bytecode, &w.bindings)
    );
    let plan = Evaluation::prepare(w.code, w.state, &w.bindings, MPB_FUEL_LIMIT_V1).unwrap();
    for c in w.candidates {
        let (x, regs) = plan.bind(c).unwrap();
        assert_eq!(
            regs,
            registers_from_preimages_v1(w.state, c, &w.bindings).unwrap()
        );
        assert_eq!(&regs[..4], &[0, x, 7, x]);
    }
}

#[test]
fn exact_frame_and_limits() {
    let mut buf = mpb_frame::encode(&input()).unwrap();
    for len in 0..buf.len() {
        assert!(mpb_frame::decode(&buf[..len]).is_none());
    }
    buf.push(0);
    assert!(mpb_frame::decode(&buf).is_none());
    buf.pop();
    buf[0] ^= 1;
    assert!(mpb_frame::decode(&buf).is_none());
    let mut i = input();
    i.candidates_preimages = vec![candidate(1); MAX_CANDIDATES_V1];
    assert!(mpb_frame::encode(&i).is_some());
    i.candidates_preimages.push(vec![]);
    assert!(mpb_frame::encode(&i).is_none());
    i.candidates_preimages.clear();
    assert!(mpb_frame::encode(&i).is_none());
    let mut i = input();
    i.policy_variables.swap(0, 1);
    assert!(mpb_frame::encode(&i).is_none());
    for name in [vec![], vec![255], b"cap".to_vec()] {
        let mut i = input();
        i.policy_variables[1].name = name;
        assert!(mpb_frame::encode(&i).is_none());
    }
    let mut i = input();
    i.policy_variables[0].reg = 32;
    assert!(mpb_frame::encode(&i).is_none());
    let mut i = input();
    i.mpb_fuel_limit -= 1;
    assert!(mpb_frame::encode(&i).is_none());
    let mut i = input();
    i.policy_exec_version_id[2] ^= 1;
    assert!(mpb_frame::encode(&i).is_none());
}

#[test]
fn all_operations_and_fuel_boundaries() {
    for a in [i64::MIN, -1, 0, 1, i64::MAX] {
        for b in [i64::MIN, -1, 0, 1, i64::MAX] {
            let mut regs = [0; 32];
            regs[0] = a;
            regs[31] = b;
            for op in 0..=255 {
                for fuel in [0, 1, 2, 3, 4, 5, 10000] {
                    for (x, y) in [(0, 31), (32, 31), (0, 255)] {
                        let code = [16, x, 16, y, op, 255];
                        let plan = Evaluation::prepare(&code, &[], &[], fuel).unwrap();
                        let reference = MpbVm::with_fuel(&regs, fuel).execute(&code);
                        assert_eq!(plan.allows(&regs), reference.is_ok_and(|v| v != 0));
                        if [35, 36].contains(&op)
                            && a == i64::MIN
                            && b == -1
                            && x == 0
                            && y == 31
                            && fuel >= 3
                        {
                            assert_eq!(reference, Err(VmStatus::ArithmeticOverflow));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn stable_guard_matches_exhaustive() {
    let domain = [
        (false, i64::MIN),
        (true, i64::MIN),
        (false, 0),
        (true, 0),
        (false, i64::MAX),
        (true, i64::MAX),
    ];
    for len in 0..=5 {
        for mut code in 0..6usize.pow(len) {
            let mut winner = None;
            let mut rows = vec![];
            for i in 0..len {
                let (permit, score) = domain[code % 6];
                code /= 6;
                rows.push((i, permit, score));
                if decision::improves(winner.is_some(), winner.map_or(0, |(_, s)| s), score)
                    && permit
                {
                    winner = Some((i, score));
                }
            }
            let reference = rows
                .iter()
                .filter(|(_, p, _)| *p)
                .max_by_key(|(i, _, s)| (*s, std::cmp::Reverse(*i)))
                .map(|(i, _, s)| (*i, *s));
            assert_eq!(winner, reference);
        }
    }
}
