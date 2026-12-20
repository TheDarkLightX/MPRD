//! Regression cases are placed at the decision boundary. Tests use the real
//! hash and commitment functions even when inputs contain deliberately stale hashes.
use mprd_core::{
    hash::hash_candidate,
    selectors::{EpsilonConstraintSelector, MinimaxRegretSelector, ParetoSelector},
    CandidateAction, Decision, Hash32, MprdError, RuleVerdict, Score, Selector, StateRef,
    StateSnapshot, Value, MAX_CANDIDATES,
};
use std::collections::HashMap;

fn state() -> StateSnapshot {
    StateSnapshot {
        fields: HashMap::new(),
        policy_inputs: HashMap::new(),
        state_hash: Hash32([0x08; 32]),
        state_ref: StateRef::unknown(),
    }
}

fn candidate(name: &str, score: i64) -> CandidateAction {
    CandidateAction {
        action_type: name.into(),
        params: HashMap::new(),
        score: Score(score),
        candidate_hash: Hash32([0x55; 32]),
    }
}

fn verdict(pairs: &[(&str, Value)]) -> RuleVerdict {
    RuleVerdict {
        allowed: true,
        reasons: Vec::new(),
        limits: pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    }
}

fn decision(candidates: &[CandidateAction], i: usize) -> Decision {
    let mut selected = candidates[i].clone();
    selected.candidate_hash = hash_candidate(&selected);
    {
        let mut expected = Decision {
            chosen_index: i,
            chosen_action: selected,
            policy_hash: Hash32([0x19; 32]),
            decision_commitment: Hash32([0; 32]),
        };
        expected.decision_commitment = mprd_core::hash::hash_decision(&expected);
        expected
    }
}

fn run(
    s: &dyn Selector,
    cs: &[CandidateAction],
    vs: &[RuleVerdict],
) -> mprd_core::Result<Decision> {
    s.select(&Hash32([0x19; 32]), &state(), cs, vs)
}

fn outcome(x: i64, y: i64) -> RuleVerdict {
    verdict(&[("s_x", Value::Int(x)), ("s_y", Value::Int(y))])
}

#[test]
fn regret_above_signed_max_stays_distinct() {
    let cs = [candidate("larger loss", 1), candidate("smaller loss", 0)];
    let vs = [outcome(i64::MIN, i64::MAX), outcome(i64::MAX, 0)];
    // The losses are u64::MAX and i64::MAX. The score must not decide this.
    let got = run(&MinimaxRegretSelector::new("s_"), &cs, &vs).unwrap();
    assert_eq!(got, decision(&cs, 1));
}

#[test]
fn signed_extrema_match_an_independent_wide_oracle() {
    let selector = MinimaxRegretSelector::new("s_");
    let range = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    let cs = [candidate("first", i64::MAX), candidate("second", i64::MIN)];
    for a in range {
        for b in range {
            for c in range {
                for d in range {
                    let first = (i128::from(c) - i128::from(a))
                        .max(i128::from(d) - i128::from(b))
                        .max(0);
                    let second = (i128::from(a) - i128::from(c))
                        .max(i128::from(b) - i128::from(d))
                        .max(0);
                    let want = decision(&cs, usize::from(second < first));
                    let got = run(&selector, &cs, &[outcome(a, b), outcome(c, d)]).unwrap();
                    assert_eq!(got, want, "two by two payoffs {a},{b}/{c},{d}");
                }
            }
        }
    }
}

#[test]
fn an_exceeded_cap_cannot_hide_any_invalid_required_value() {
    let selector =
        EpsilonConstraintSelector::new(HashMap::from([("a".into(), 0), ("b".into(), 0)]));
    // Force the bad field second for every possible HashMap seed.
    let mut keys = selector.constraints.keys();
    let exceeded = keys.next().unwrap().as_str();
    let missing = keys.next().unwrap().as_str();
    let cs = [candidate("loser", -1), candidate("fallback", 1)];
    let fallback = verdict(&[("a", Value::Int(0)), ("b", Value::Int(-1))]);
    for invalid in [
        None,
        Some(Value::UInt(i64::MAX as u64 + 1)),
        Some(Value::UInt(u64::MAX)),
        Some(Value::Bool(true)),
        Some(Value::String("0".into())),
        Some(Value::Bytes(vec![])),
    ] {
        let mut bad = verdict(&[(exceeded, Value::Int(1))]);
        if let Some(v) = invalid.clone() {
            bad.limits.insert(missing.to_string(), v);
        }
        let mut vs = [bad, fallback.clone()];
        assert!(
            matches!(run(&selector, &cs, &vs), Err(MprdError::InvalidInput(_))),
            "bad required value {invalid:?}"
        );
        vs[0].allowed = false;
        assert_eq!(
            run(&selector, &cs, &vs).unwrap(),
            decision(&cs, 1),
            "denied row is ignored"
        );
    }
}

#[test]
fn epsilon_and_risk_are_validated_at_the_numeric_limits() {
    let cs = [candidate("preferred", 6), candidate("other", 0)];
    let selector = EpsilonConstraintSelector::new(HashMap::from([("x".into(), 0)]));
    for (value, want) in [(i64::MIN, 0), (-1, 0), (0, 0), (1, 1), (i64::MAX, 1)] {
        let vs = [
            verdict(&[("x", Value::Int(value))]),
            verdict(&[("x", Value::UInt(0))]),
        ];
        assert_eq!(
            run(&selector, &cs, &vs).unwrap(),
            decision(&cs, want),
            "cap 0 at {value}"
        );
    }
    let pareto = ParetoSelector::new("x");
    let mut vs = [
        verdict(&[("x", Value::UInt(i64::MAX as u64))]),
        verdict(&[]),
    ];
    assert!(
        matches!(run(&pareto, &cs, &vs), Err(MprdError::InvalidInput(_))),
        "late invalid loser"
    );
    vs[1].allowed = false;
    assert_eq!(run(&pareto, &cs, &vs).unwrap(), decision(&cs, 0));
    vs[0] = verdict(&[("x", Value::UInt(i64::MAX as u64 + 1))]);
    assert!(matches!(
        run(&pareto, &cs, &vs),
        Err(MprdError::InvalidInput(_))
    ));
    assert_eq!(
        run(&EpsilonConstraintSelector::new(HashMap::new()), &cs, &vs).unwrap(),
        decision(&cs, 0),
        "no constraints"
    );
}

#[test]
fn scenario_names_are_exact_among_allowed_rows_only() {
    let cs = [candidate("a", 0), candidate("b", 1)];
    let selector = MinimaxRegretSelector::new("π.");
    let base = verdict(&[("π.α", Value::Int(0)), ("π", Value::Bool(false))]);
    for row in [
        verdict(&[]),
        verdict(&[("π.β", Value::Int(0))]),
        verdict(&[("π.α", Value::UInt(0)), ("π.β", Value::UInt(1))]),
        verdict(&[("π.α", Value::UInt(u64::MAX))]),
        verdict(&[("π.α", Value::String("1".into()))]),
    ] {
        for mut vs in [[base.clone(), row.clone()], [row.clone(), base.clone()]] {
            assert!(
                matches!(run(&selector, &cs, &vs), Err(MprdError::InvalidInput(_))),
                "different schemas or nonnumeric"
            );
            let invalid = usize::from(vs[0] == base);
            vs[invalid].allowed = false;
            assert_eq!(
                run(&selector, &cs, &vs).unwrap(),
                decision(&cs, 1 - invalid)
            );
        }
    }
    for (prefix, key) in [("", ""), ("π.", "π."), (" ", "  ")] {
        let one = verdict(&[(key, Value::UInt(i64::MAX as u64))]);
        assert_eq!(
            run(
                &MinimaxRegretSelector::new(prefix),
                &cs,
                &[one.clone(), one]
            )
            .unwrap(),
            decision(&cs, 1),
            "exact or empty suffix"
        );
    }
}

#[test]
fn errors_have_stable_key_order() {
    let cs = [candidate("a", 0)];
    let vs = [verdict(&[
        ("z", Value::Bool(false)),
        ("a", Value::Bool(true)),
    ])];
    let epsilon = EpsilonConstraintSelector::new(HashMap::from([("z".into(), 0), ("a".into(), 0)]));
    for s in [&epsilon as &dyn Selector, &MinimaxRegretSelector::new("")] {
        let err = run(s, &cs, &vs).unwrap_err();
        assert!(
            matches!(err, MprdError::InvalidInput(message) if message.contains("'a'")),
            "smallest offending required key"
        );
    }
}

#[test]
fn stable_ties_ignore_untrusted_input_hashes() {
    let mut cs = [candidate("same", 5), candidate("same", 5)];
    cs[0].candidate_hash = Hash32([255; 32]);
    cs[1].candidate_hash = Hash32([0; 32]);
    let vs = [outcome(0, 0), outcome(0, 0)];
    let pareto = ParetoSelector::new("s_x");
    let epsilon = EpsilonConstraintSelector::new(HashMap::new());
    let minimax = MinimaxRegretSelector::new("s_");
    for s in [&pareto as &dyn Selector, &epsilon, &minimax] {
        let d = run(s, &cs, &vs).unwrap();
        assert_eq!(d, decision(&cs, 0));
        assert_eq!(d.decision_commitment, mprd_core::hash::hash_decision(&d));
    }
    cs[1].action_type = "different".into();
    if hash_candidate(&cs[0]).0 > hash_candidate(&cs[1]).0 {
        cs.swap(0, 1);
    }
    assert_eq!(
        run(&pareto, &cs, &[outcome(1, 0), outcome(0, 0)]).unwrap(),
        decision(&cs, 1),
        "score tie gives lower risk priority over canonical content"
    );
}

#[test]
fn shapes_and_existing_caller_boundaries() {
    let pareto = ParetoSelector::new("s_x");
    let epsilon = EpsilonConstraintSelector::new(HashMap::new());
    let minimax = MinimaxRegretSelector::new("s_");
    for s in [&pareto as &dyn Selector, &epsilon, &minimax] {
        assert!(
            matches!(run(s, &[], &[]), Err(MprdError::SelectionFailed(_))),
            "empty"
        );
        assert!(
            matches!(
                run(s, &[], &[outcome(0, 0)]),
                Err(MprdError::InvalidInput(_))
            ),
            "length mismatch takes priority"
        );
        for n in [1, 2, MAX_CANDIDATES - 1, MAX_CANDIDATES, MAX_CANDIDATES + 1] {
            let cs = vec![candidate("a", 0); n];
            let mut vs = vec![outcome(0, 0); n];
            // These direct advanced selector calls have no independent count cap.
            assert_eq!(
                run(s, &cs, &vs).unwrap(),
                decision(&cs, 0),
                "first occurrence for length {n}"
            );
            for v in &mut vs {
                v.allowed = false;
                v.limits.clear();
            }
            assert!(
                matches!(run(s, &cs, &vs), Err(MprdError::SelectionFailed(_))),
                "all denied"
            );
        }
    }
}
