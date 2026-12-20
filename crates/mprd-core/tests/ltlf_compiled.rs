//! Whole-trace checks against a literal semantic oracle and public progression.
use mprd_core::ltlf::{eval_trace, CompiledFormula, Formula, Valuation};
use mprd_core::orchestrator_ordering::pipeline_spec;

fn holds(f: &Formula, t: &[Valuation], i: usize) -> bool {
    use Formula::*;
    match f {
        Const(x) => *x,
        Lit { name, positive } => t[i].contains(name) == *positive,
        And(xs) => xs.iter().all(|x| holds(x, t, i)),
        Or(xs) => xs.iter().any(|x| holds(x, t, i)),
        Next(x) => i + 1 < t.len() && holds(x, t, i + 1),
        WeakNext(x) => i + 1 == t.len() || holds(x, t, i + 1),
        Until { left, right } => {
            (i..t.len()).any(|j| holds(right, t, j) && (i..j).all(|k| holds(left, t, k)))
        }
        Release { left, right } => {
            (i..t.len()).all(|j| holds(right, t, j) || (i..j).any(|k| holds(left, t, k)))
        }
    }
}

fn formulas() -> Vec<Formula> {
    use Formula as F;
    let a = F::atom("a");
    let b = F::atom("b");
    let u = F::until(a.clone(), b.clone());
    let r = F::release(a.clone(), b.clone());
    vec![
        F::t(),
        F::f(),
        a.clone(),
        F::not_atom("a"),
        F::atom(""),
        F::not_atom("π"),
        F::and(vec![]),
        F::or(vec![]),
        F::and(vec![a.clone(), F::not_atom("a")]),
        F::or(vec![b.clone(), F::not_atom("b")]),
        F::next(a.clone()),
        F::weak_next(b.clone()),
        F::next(F::weak_next(a.clone())),
        F::weak_next(F::next(a.clone())),
        u.clone(),
        r.clone(),
        F::eventually(a.clone()),
        F::always(b.clone()),
        F::until(F::next(b.clone()), F::weak_next(a.clone())),
        F::release(F::weak_next(a.clone()), F::next(b.clone())),
        F::next(u.clone()),
        F::weak_next(r.clone()),
        F::always(F::eventually(b.clone())),
        F::eventually(F::always(a.clone())),
        F::and(vec![F::or(vec![a.clone(), b.clone()]), u.clone(), u]),
        F::precedence("a", "b"),
        F::optional_precedence("a", "b"),
    ]
}

fn event(n: usize) -> Valuation {
    ["a", "b"]
        .iter()
        .enumerate()
        .filter(|(i, _)| n & (1 << i) != 0)
        .map(|(_, s)| s.to_string())
        .collect()
}

fn compare(plan: &mut CompiledFormula, f: &Formula, t: &[Valuation]) {
    let expected = !t.is_empty() && holds(f, t, 0);
    assert_eq!(plan.eval(t), expected, "compiled {f:?} length {}", t.len());
    assert_eq!(
        eval_trace(f.clone(), t),
        expected,
        "progression {f:?} length {}",
        t.len()
    );
}

#[test]
fn all_short_two_atom_traces_have_their_literal_meaning() {
    for f in formulas() {
        let mut plan = CompiledFormula::new(&f);
        for n in 0..=4 {
            for mask in 0..4_usize.pow(n) {
                let t: Vec<_> = (0..n).map(|i| event(mask >> (2 * i))).collect();
                compare(&mut plan, &f, &t);
            }
        }
    }
}

#[test]
fn carries_and_next_cross_the_word_in_both_directions() {
    for f in formulas() {
        let mut plan = CompiledFormula::new(&f);
        for n in [1, 2, 3, 7, 31, 63, 64, 65, 127, 128, 129, 0, 1] {
            let mut t = vec![event(1); n];
            if n > 0 {
                t[n - 1] = event(2);
            }
            compare(&mut plan, &f, &t);
            if n > 64 {
                t[n - 65] = event(0);
                compare(&mut plan, &f, &t);
            }
            let mut dense = vec![
                Valuation::from([
                    "a".into(),
                    "b".into(),
                    "".into(),
                    "π".into(),
                    "irrelevant".into()
                ]);
                n
            ];
            if n > 0 {
                dense[n - 1] = event(0);
            }
            compare(&mut plan, &f, &dense);
        }
    }
}

#[test]
fn nested_next_reaches_the_exact_event() {
    for depth in [1, 2, 63, 64, 65, 127, 128, 129, 256] {
        for weak in [false, true] {
            let f = (0..depth).fold(Formula::atom("a"), |inner, _| {
                if weak {
                    Formula::weak_next(inner)
                } else {
                    Formula::next(inner)
                }
            });
            let mut plan = CompiledFormula::new(&f);
            let mut t = vec![event(0); depth + 2];
            t[depth] = event(1);
            assert_eq!(plan.eval(&t[..depth]), weak, "finite end depth {depth}");
            assert!(plan.eval(&t[..=depth]));
            assert!(plan.eval(&t));
            t[depth] = event(0);
            assert!(!plan.eval(&t));
        }
    }
}

#[test]
fn reused_long_monitor_handles_both_polarities_and_partial_words() {
    let mut u = CompiledFormula::new(&Formula::until(Formula::atom("a"), Formula::atom("b")));
    let mut r = CompiledFormula::new(&Formula::release(
        Formula::not_atom("a"),
        Formula::not_atom("b"),
    ));
    for n in [1025, 64, 1, 256, 65, 127, 128, 129, 8193, 2] {
        let mut t = vec![event(1); n];
        assert!(!u.eval(&t) && r.eval(&t));
        t[n - 1] = event(2);
        assert!(u.eval(&t) && !r.eval(&t));
        if n > 1 {
            t[0] = event(0);
            assert!(!u.eval(&t) && r.eval(&t));
        }
    }
}

#[test]
fn duplicate_subformulas_share_storage() {
    let item = Formula::eventually(Formula::atom("a"));
    let f = Formula::and(vec![item; 64]);
    let mut plan = CompiledFormula::new(&f);
    assert_eq!(plan.node_count(), 4, "true, atom, until and conjunction");
    assert!(plan.eval(&[event(1)]));
    assert!(!plan.eval(&[event(0)]));
}

#[test]
fn pipeline_monitor_matches_both_recording_formats() {
    let f = pipeline_spec();
    let mut plan = CompiledFormula::new(&f);
    for n in [0, 1, 2, 7, 31, 64, 65, 127, 129, 256] {
        for end in [
            &["token", "attest", "verify", "verify_ok", "execute"][..],
            &["token", "attest", "verify_fail"][..],
            &["execute", "verify_ok"][..],
            &["token", "attest", "verify_fail", "record"][..],
        ] {
            let mut t = vec![Valuation::new(); n];
            t.extend(end.iter().map(|name| Valuation::from([name.to_string()])));
            compare(&mut plan, &f, &t);
        }
    }
}

#[test]
fn every_definite_prefix_answer_survives_all_short_suffixes() {
    let mut definite = [0; 2];
    let mut pending = 0;
    for f in formulas() {
        let mut plan = CompiledFormula::new(&f);
        for n in 0..=4 {
            for mask in 0..4_usize.pow(n) {
                let t: Vec<_> = (0..n).map(|i| event(mask >> (2 * i))).collect();
                let expected = !t.is_empty() && holds(&f, &t, 0);
                assert_eq!(plan.eval_prefix(&[]), None);
                for split in 1..=t.len() {
                    match plan.eval_prefix(&t[..split]) {
                        Some(answer) => {
                            definite[usize::from(answer)] += 1;
                            assert_eq!(answer, expected, "{f:?} split {split} of {n}");
                        }
                        None => pending += 1,
                    }
                    assert_eq!(plan.eval(&t), expected, "scratch after a partial answer");
                }
            }
        }
    }
    assert!(pending > 0 && definite.iter().all(|&n| n > 0));
}

#[test]
fn prefix_next_stays_open_at_an_unknown_boundary() {
    for n in [1, 2, 63, 64, 65, 127, 128, 129] {
        let mut t = vec![event(0); n];
        for weak in [false, true] {
            let f = (0..n).fold(Formula::atom("a"), |x, _| {
                if weak {
                    Formula::weak_next(x)
                } else {
                    Formula::next(x)
                }
            });
            let mut plan = CompiledFormula::new(&f);
            assert_eq!(plan.eval_prefix(&t), None);
            assert_eq!(plan.eval(&t), weak);
            for b in [0, 1] {
                t.push(event(b));
                assert_eq!(plan.eval_prefix(&t), Some(b == 1));
                t.pop();
            }
        }
        let mut until = CompiledFormula::new(&Formula::eventually(Formula::atom("b")));
        let mut release = CompiledFormula::new(&Formula::always(Formula::not_atom("b")));
        assert_eq!(until.eval_prefix(&t), None);
        assert_eq!(release.eval_prefix(&t), None);
        t[n - 1] = event(2);
        assert_eq!(until.eval_prefix(&t), Some(true));
        assert_eq!(release.eval_prefix(&t), Some(false));
    }
}
