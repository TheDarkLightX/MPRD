//! Regression checks for repeated evaluation with stateful signal callbacks.
use mprd_core::policy_algebra::{
    decode_policy_v1, policy_hash_v1, policy_menu_entries_v1, CanonicalPolicy, EvalContext,
    PolicyAtom, PolicyEvalResult, PolicyExpr as Expr, PolicyLimits, PolicyOutcomeKind,
    TraceReasonCode,
};
use mprd_core::policy_algebra::{evaluate, PreparedPolicy};
use std::cell::RefCell;

const LIMITS: PolicyLimits = PolicyLimits::DEFAULT;
const YES: Option<bool> = Some(true);
const NO: Option<bool> = Some(false);

struct Script<'a> {
    answers: &'a [Option<bool>],
    reads: RefCell<Vec<String>>,
}

impl EvalContext for Script<'_> {
    fn signal(&self, atom: &PolicyAtom) -> Option<bool> {
        let mut history = self.reads.borrow_mut();
        let response = self.answers[history.len() % self.answers.len()];
        history.push(atom.as_str().to_owned());
        response
    }
}

fn atom(name: &str) -> Expr {
    Expr::atom(name, LIMITS).unwrap()
}

fn veto(name: &str) -> Expr {
    Expr::deny_if(name, LIMITS).unwrap()
}

type Observation = (Result<PolicyEvalResult, String>, Vec<String>);

fn observe(
    answers: &[Option<bool>],
    run: impl FnOnce(&Script<'_>) -> mprd_core::Result<PolicyEvalResult>,
) -> Observation {
    let ctx = Script {
        answers,
        reads: RefCell::default(),
    };
    let result = run(&ctx).map_err(|e| format!("{e:?}"));
    (result, ctx.reads.into_inner())
}

fn compare(expr: &Expr, limits: PolicyLimits) {
    let plan = PreparedPolicy::new(expr, limits);
    for script in [
        &[YES][..],
        &[NO],
        &[None],
        &[YES, NO],
        &[NO, YES, None],
        &[NO, NO, YES, None, NO],
    ] {
        let expected = observe(script, |ctx| evaluate(expr, ctx, limits));
        let actual = match &plan {
            Ok(p) => observe(script, |ctx| p.evaluate(ctx)),
            Err(e) => (Err(format!("{e:?}")), Vec::new()),
        };
        assert_eq!(actual, expected, "limits={limits:?} script={script:?}");
    }
}

#[test]
fn signal_effects_and_post_short_circuit_labels_are_preserved() {
    let single = atom("a");
    let p = PreparedPolicy::new(&single, LIMITS).unwrap();
    let (out, reads) = observe(&[YES, None], |ctx| p.evaluate(ctx));
    assert_eq!(reads, ["a", "a"]);
    let out = out.unwrap();
    assert!(out.allowed());
    assert_eq!(
        out.trace.entries()[0].reason,
        TraceReasonCode::DenyMissingSignal
    );
    let sibling = atom("after");
    let expr = Expr::All(vec![
        Expr::Any(vec![Expr::True, atom("skipped")]),
        sibling.clone(),
    ]);
    let p = PreparedPolicy::new(&expr, LIMITS).unwrap();
    let (out, reads) = observe(&[YES], |ctx| p.evaluate(ctx));
    assert_eq!(reads, ["after", "after"]);
    assert_eq!(
        out.unwrap().trace.entries()[2].node_hash,
        policy_hash_v1(&sibling)
    );
    compare(&expr, LIMITS);
    // Negation checks for missing signals even in the skipped suffix.
    let neg = Expr::not(Expr::All(vec![Expr::False, atom("late")]));
    let p = PreparedPolicy::new(&neg, LIMITS).unwrap();
    let (out, reads) = observe(&[None], |ctx| p.evaluate(ctx));
    assert_eq!(reads, ["late"]);
    assert!(!out.unwrap().allowed());
    compare(&neg, LIMITS);
}

#[test]
fn unique_global_vetoes_are_checked_in_order_even_in_skipped_branches() {
    let expr = Expr::Any(vec![
        Expr::True,
        veto("z"),
        Expr::not(veto("a")),
        veto("z"),
        veto("a"),
    ]);
    let p = PreparedPolicy::new(&expr, LIMITS).unwrap();
    for (script, expected) in [
        (&[None][..], &["a"][..]),
        (&[YES], &["a"]),
        (&[NO, YES], &["a", "z"]),
        (&[NO, None], &["a", "z"]),
    ] {
        let (out, reads) = observe(script, |ctx| p.evaluate(ctx));
        assert_eq!(reads, expected);
        assert_eq!(out.unwrap().outcome, PolicyOutcomeKind::DenyVeto);
    }
    let (out, reads) = observe(&[NO], |ctx| p.evaluate(ctx));
    assert_eq!(reads, ["a", "z"]);
    assert!(out.unwrap().allowed());
    compare(&expr, LIMITS);
    compare(
        &Expr::All(vec![veto("z"), veto("a"), veto("a"), atom("a")]),
        LIMITS,
    );
}

#[test]
fn raw_and_validated_arity_and_threshold_limits() {
    for n in [0, 1, 2, 63, 64, 65] {
        let xs = vec![atom("same"); n];
        assert_eq!(Expr::any(xs.clone(), LIMITS).is_ok(), n <= 64, "any({n})");
        assert_eq!(Expr::all(xs.clone(), LIMITS).is_ok(), n <= 64, "all({n})");
        compare(&Expr::All(xs.clone()), LIMITS);
        compare(&Expr::Any(xs.clone()), LIMITS);
        for k in [0, 1, n as u16, n as u16 + 1, u16::MAX] {
            assert_eq!(
                Expr::threshold(k, xs.clone(), LIMITS).is_ok(),
                n <= 64 && k as usize <= n,
                "k={k} n={n}"
            );
            compare(
                &Expr::Threshold {
                    k,
                    children: xs.clone(),
                },
                LIMITS,
            );
        }
    }
}

#[test]
fn limits_are_checked_at_the_same_point_as_the_one_shot_call() {
    let expr = Expr::All(vec![Expr::True, veto("a")]); // 3 nodes and up to 4 trace entries.
    for max_nodes in [0, 1, 2, 3, 4] {
        compare(
            &expr,
            PolicyLimits {
                max_nodes,
                ..LIMITS
            },
        );
    }
    for max_trace_nodes in [0, 1, 2, 3, 4, 5] {
        compare(
            &expr,
            PolicyLimits {
                max_trace_nodes,
                ..LIMITS
            },
        );
    }
    compare(
        &expr,
        PolicyLimits {
            max_children: 0,
            ..LIMITS
        },
    );
    for max_atom_len in [0, 1, 254, 255, 256] {
        compare(
            &expr,
            PolicyLimits {
                max_atom_len,
                ..LIMITS
            },
        );
    }
    for n in [1023, 1024, 1025] {
        let wide = Expr::All(vec![Expr::True; n - 1]);
        assert_eq!(
            PreparedPolicy::new(&wide, LIMITS).is_ok(),
            n <= 1024,
            "nodes={n}"
        );
        compare(&wide, LIMITS);
    }
    let p = PreparedPolicy::new(
        &expr,
        PolicyLimits {
            max_trace_nodes: 3,
            ..LIMITS
        },
    )
    .unwrap();
    assert!(observe(&[NO], |ctx| p.evaluate(ctx))
        .0
        .unwrap_err()
        .contains("max_trace_nodes"));
    assert_eq!(
        observe(&[YES], |ctx| p.evaluate(ctx)).0.unwrap().outcome,
        PolicyOutcomeKind::DenyVeto
    );
}

#[test]
fn kernel_budget_charges_are_fresh_for_each_run() {
    for depth in [4, 5, 6] {
        let expr = (0..depth).fold(Expr::True, |e, _| Expr::not(e));
        assert_eq!(
            observe(&[YES], |ctx| evaluate(&expr, ctx, LIMITS))
                .0
                .is_ok(),
            depth <= 5,
            "depth={depth}"
        );
        compare(&expr, LIMITS);
    }
    for count in [99, 100, 101] {
        let limits = PolicyLimits {
            max_children: 100,
            ..LIMITS
        };
        let expr = Expr::All(vec![Expr::not(Expr::False); count - 1]);
        assert_eq!(
            observe(&[YES], |ctx| evaluate(&expr, ctx, limits))
                .0
                .is_ok(),
            count <= 100,
            "operators={count}"
        );
        compare(&expr, limits);
    }
    let deep = (0..5).fold(Expr::True, |e, _| Expr::not(e));
    let guarded = Expr::Any(vec![atom("short"), deep]);
    let p = PreparedPolicy::new(&guarded, LIMITS).unwrap();
    assert!(observe(&[NO], |ctx| p.evaluate(ctx)).0.is_err());
    assert!(observe(&[YES], |ctx| p.evaluate(ctx)).0.unwrap().allowed());
}

fn canonical_roundtrip(c: &CanonicalPolicy) {
    assert_eq!(
        decode_policy_v1(c.bytes_v1(), c.limits()).unwrap(),
        *c.expr()
    );
    assert_eq!(policy_hash_v1(c.expr()), c.hash_v1());
    let again = CanonicalPolicy::new(c.expr().clone(), c.limits()).unwrap();
    assert_eq!(c.bytes_v1(), again.bytes_v1());
    assert_eq!(c.hash_v1(), again.hash_v1());
    compare(c.expr(), c.limits());
}

#[test]
fn canonical_menu_labels_and_encoding_boundaries() {
    assert!(!policy_menu_entries_v1().is_empty());
    for item in policy_menu_entries_v1() {
        compare(&item.build(LIMITS).unwrap(), LIMITS);
        canonical_roundtrip(&item.canonical(LIMITS).unwrap());
    }
    for n in [0, 1, 2, 63, 64, 65] {
        let atoms = (0..n).map(|i| atom(&format!("p{i}"))).collect();
        let c = CanonicalPolicy::new(Expr::All(atoms), LIMITS);
        assert_eq!(c.is_ok(), n <= 64, "arity={n}");
        if let Ok(c) = c {
            canonical_roundtrip(&c);
        }
        let a = Expr::atom("a".repeat(n), LIMITS);
        assert_eq!(a.is_ok(), (1..=64).contains(&n), "length={n}");
        if let Ok(a) = a {
            canonical_roundtrip(&CanonicalPolicy::new(a, LIMITS).unwrap());
        }
    }
}

#[test]
fn independent_contexts_can_share_one_plan() {
    let expr = Expr::Any(vec![atom("p"), atom("q")]);
    let p = PreparedPolicy::new(&expr, LIMITS).unwrap();
    std::thread::scope(|scope| {
        let left = scope.spawn(|| observe(&[YES], |ctx| p.evaluate(ctx)));
        let right = scope.spawn(|| observe(&[None], |ctx| p.evaluate(ctx)));
        assert_eq!(
            left.join().unwrap(),
            observe(&[YES], |ctx| evaluate(&expr, ctx, LIMITS))
        );
        assert_eq!(
            right.join().unwrap(),
            observe(&[None], |ctx| evaluate(&expr, ctx, LIMITS))
        );
    });
}
