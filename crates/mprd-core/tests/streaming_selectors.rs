//! Test the opt-in implementation against the materializing definitions.
//! No generated hash is assumed to be collision-free.
use mprd_core::selectors::{
    EpsilonConstraintSelector, MinimaxRegretSelector, ParetoSelector, Streaming,
};
use mprd_core::{
    hash::hash_candidate, CandidateAction, Hash32, MprdError, RuleVerdict, Score, Selector,
    StateRef, StateSnapshot, Value, MAX_CANDIDATES,
};
use std::collections::HashMap;

fn state() -> StateSnapshot {
    StateSnapshot {
        fields: HashMap::new(),
        policy_inputs: HashMap::new(),
        state_hash: Hash32([2; 32]),
        state_ref: StateRef::unknown(),
    }
}

fn check<T: Selector>(selector: T, cs: &[CandidateAction], vs: &[RuleVerdict])
where
    Streaming<T>: Selector,
{
    let policy = Hash32([4; 32]);
    let snapshot = state();
    let expected = selector.select(&policy, &snapshot, cs, vs);
    let got = Streaming(selector).select(&policy, &snapshot, cs, vs);
    match (expected, got) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a, b, "decision, original position and commitment");
            assert!(vs[b.chosen_index].allowed);
            assert_eq!(b.decision_commitment, mprd_core::hash::hash_decision(&b));
            assert_eq!(
                b.chosen_action.candidate_hash,
                hash_candidate(&cs[b.chosen_index])
            );
        }
        (Err(MprdError::InvalidInput(a)), Err(MprdError::InvalidInput(b)))
        | (Err(MprdError::SelectionFailed(a)), Err(MprdError::SelectionFailed(b))) => {
            assert_eq!(a, b)
        }
        other => panic!("different classification {other:?}, verdicts {vs:?}"),
    }
}

fn all(cs: &[CandidateAction], vs: &[RuleVerdict]) {
    check(ParetoSelector::new("risk"), cs, vs);
    check(
        EpsilonConstraintSelector::new(HashMap::from([
            ("risk".to_owned(), 0),
            ("limit".to_owned(), 1),
        ])),
        cs,
        vs,
    );
    check(MinimaxRegretSelector::new("s."), cs, vs);
}

fn row(i: usize, score: i64, risk: i64) -> (CandidateAction, RuleVerdict) {
    (
        CandidateAction {
            action_type: format!("row{}", i % 3),
            params: HashMap::from([("id".into(), Value::UInt((i % 4) as u64))]),
            score: Score(score),
            candidate_hash: Hash32([255 - i as u8; 32]),
        },
        RuleVerdict {
            allowed: true,
            reasons: vec![],
            limits: HashMap::from([
                ("risk".into(), Value::Int(risk)),
                ("limit".into(), Value::Int(1)),
                ("s.a".into(), Value::Int(score)),
                ("s.b".into(), Value::Int(risk)),
            ]),
        },
    )
}

#[test]
fn lengths_and_shapes() {
    let (c, v) = row(0, 1, 1);
    all(&[], std::slice::from_ref(&v));
    all(std::slice::from_ref(&c), &[]);
    for n in [
        0,
        1,
        2,
        MAX_CANDIDATES - 1,
        MAX_CANDIDATES,
        MAX_CANDIDATES + 1,
        257,
    ] {
        let cs = vec![c.clone(); n];
        let mut vs = vec![v.clone(); n];
        all(&cs, &vs);
        for item in &mut vs {
            item.allowed = false;
            item.limits.clear();
        }
        all(&cs, &vs);
    }
}

#[test]
fn late_invalid_rows_and_exact_error_priority() {
    let (c, v) = row(0, 1, 0);
    let cs = vec![c; 3];
    for key in ["risk", "limit", "s.a", "s.b"] {
        for value in [
            None,
            Some(Value::UInt(u64::MAX)),
            Some(Value::UInt(i64::MAX as u64 + 1)),
            Some(Value::UInt(i64::MAX as u64)),
            Some(Value::Int(i64::MIN)),
            Some(Value::Bool(true)),
            Some(Value::Bytes(vec![1])),
            Some(Value::String("1".into())),
        ] {
            let mut changed = v.clone();
            if let Some(val) = value {
                changed.limits.insert(key.into(), val);
            } else {
                changed.limits.remove(key);
            }
            let mut vs = [v.clone(), v.clone(), changed];
            all(&cs, &vs);
            vs[2].allowed = false;
            all(&cs, &vs);
        }
    }
    let mut vs = vec![v; 3];
    vs[1].limits.remove("s.b");
    vs[2].limits.insert("s.c".into(), Value::Int(1));
    vs[2].limits.insert("s._".into(), Value::Int(1));
    all(&cs, &vs);
    vs[2].limits.insert("s.c".into(), Value::Bool(true));
    all(&cs, &vs);
}

#[test]
fn exhaustive_schema_triples() {
    let (c, _) = row(0, 1, 0);
    let cs = vec![c; 3];
    for bits in 0..512 {
        let mut vs = Vec::new();
        for i in 0..3 {
            let mut v = row(i, 1, 0).1;
            v.limits.clear();
            for j in 0..3 {
                if bits & (1 << (3 * i + j)) != 0 {
                    v.limits
                        .insert(format!("s.{j}"), Value::Int((3 * i + j) as i64));
                }
            }
            vs.push(v);
        }
        check(MinimaxRegretSelector::new("s."), &cs, &vs);
    }
}

#[test]
fn exact_regret_and_equal_partial_loss_can_still_win() {
    // Two rows tie at the maximum difference. The challenger has higher score.
    for (a, b) in [(i64::MIN, i64::MAX), (-1, 1), (0, 0)] {
        let (ca, mut va) = row(0, -1, 0);
        let (cb, mut vb) = row(1, 1, 0);
        for (v, x, y) in [(&mut va, b, a), (&mut vb, a, b)] {
            v.limits.insert("s.a".into(), Value::Int(x));
            v.limits.insert("s.b".into(), Value::Int(y));
        }
        check(MinimaxRegretSelector::new("s."), &[ca, cb], &[va, vb]);
    }
}

#[test]
fn seeded_mixed_rows_match_every_decision_field() {
    let mut seed: u64 = 17;
    let mut next = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed >> 32
    };
    let domain = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    for n in [1, 2, 3, 8, 32, 63, 64, 65] {
        for _ in 0..32 {
            let mut cs = Vec::new();
            let mut vs = Vec::new();
            for i in 0..n {
                let score = domain[next() as usize % domain.len()];
                let risk = domain[next() as usize % domain.len()];
                let (c, mut v) = row(i, score, risk);
                v.allowed = next() % 5 != 0;
                v.limits.insert(
                    "s.c".into(),
                    Value::Int(domain[next() as usize % domain.len()]),
                );
                v.limits.insert("limit".into(), Value::UInt(next() % 3));
                if !v.allowed {
                    v.limits.clear();
                }
                cs.push(c);
                vs.push(v);
            }
            all(&cs, &vs);
        }
    }
}
