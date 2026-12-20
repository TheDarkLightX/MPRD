//! Product construction against the real residual formula and all observable
//! singleton labels. Additional tests cover associative composition and edits.
use mprd_core::{
    ltlf::{eval_last, progress, simplify, Formula, Valuation},
    orchestrator_ordering::{
        pipeline_spec, trace_respects_pipeline_spec, PipelineIndex, PipelineSummary,
    },
};
use std::collections::{BTreeSet, HashSet, VecDeque};

const EVENTS: [&str; 9] = [
    "token",
    "attest",
    "verify",
    "verify_ok",
    "verify_fail",
    "audit",
    "record",
    "execute",
    "unrelated",
];

fn vocabulary<'a>(f: &'a Formula, out: &mut BTreeSet<&'a str>) {
    use Formula::*;
    match f {
        Const(_) => {}
        Lit { name, .. } => {
            out.insert(name);
        }
        And(xs) | Or(xs) => {
            for x in xs {
                vocabulary(x, out);
            }
        }
        Next(x) | WeakNext(x) => vocabulary(x, out),
        Until { left, right } | Release { left, right } => {
            vocabulary(left, out);
            vocabulary(right, out);
        }
    }
}

#[test]
fn all_reachable_residuals_match_the_ordering_formula() {
    let spec = pipeline_spec();
    let mut labels = BTreeSet::new();
    vocabulary(&spec, &mut labels);
    assert_eq!(labels, EVENTS[..8].iter().copied().collect());
    let empty = PipelineSummary::default();
    assert_eq!(empty.accepts(), trace_respects_pipeline_spec(&[]));
    let mut visited = HashSet::new();
    let mut pending = VecDeque::from([(simplify(spec), empty)]);
    let mut edges = 0usize;
    while let Some((residual, summary)) = pending.pop_front() {
        if !visited.insert((residual.clone(), summary)) {
            continue;
        }
        assert!(
            visited.len() <= 100_000,
            "unexpected growth of the residual product"
        );
        for name in EVENTS {
            let val = Valuation::from([name.to_string()]);
            let mut next = summary;
            next.push(name);
            assert_eq!(
                next.accepts(),
                eval_last(&residual, &val),
                "{summary:?}, {name}, {residual:?}"
            );
            pending.push_back((progress(&residual, &val), next));
            edges += 1;
        }
    }
    eprintln!(
        "{} reachable formula-summary pairs and {edges} terminal edges",
        visited.len()
    );
}

#[test]
fn composition_commutes_with_every_one_event_extension() {
    // Induct on the length of the right operand. Every reachable left
    // summary, right summary and final singleton extension is tested.
    let empty = PipelineSummary::default();
    let one = EVENTS.map(|event| PipelineSummary::from_calls(&[event]));
    let mut items = vec![empty];
    let mut seen = HashSet::from([empty]);
    let mut i = 0;
    while i < items.len() {
        for event in one {
            let new = items[i].then(event);
            if seen.insert(new) {
                items.push(new);
            }
        }
        i += 1;
    }
    for &l in &items {
        assert_eq!(l.then(empty), l);
        assert_eq!(empty.then(l), l);
        for &r in &items {
            let both = l.then(r);
            assert!(seen.contains(&both));
            for e in one {
                assert_eq!(l.then(r.then(e)), both.then(e));
            }
        }
    }
    eprintln!(
        "{} reachable chunk summaries and {} append identities",
        items.len(),
        items.len() * items.len() * one.len()
    );
}

#[test]
fn segments_retain_needs_and_repeated_effects() {
    let start = PipelineSummary::from_calls(&["token", "attest", "verify_ok"]);
    assert!(start.accepts());
    for (suffix, want) in [
        (&["execute", "record"][..], false),
        (&["record", "execute", "record"], true),
        (&["execute", "verify_fail"], true),
        (&["execute", "verify_fail", "execute"], false),
        (&["record", "verify_fail", "record"], false),
        (&["verify_fail", "verify_ok", "record"], false),
        (&["audit", "record", "execute"], true),
        (&["record", "audit", "execute"], false),
        (&["execute", "audit"], false),
    ] {
        let joined = start.then(PipelineSummary::from_calls(suffix));
        assert_eq!(joined.accepts(), want, "earlier segment and {suffix:?}");
        for i in 0..=suffix.len() {
            let prefix = PipelineSummary::from_calls(&suffix[..i]);
            let tail = PipelineSummary::from_calls(&suffix[i..]);
            assert_eq!(joined, start.then(prefix).then(tail));
        }
    }
    let mut name = String::from("π");
    let mut item = PipelineSummary::from_calls(&[&name]);
    name.clear();
    item.push(&name);
    item.push(" verify_ok ");
    assert!(
        item.accepts(),
        "unknown, blank and whitespace names count as events"
    );
}

#[test]
fn edits_at_size_boundaries_preserve_order_and_reject_invalid_positions() {
    for n in [0_usize, 1, 2, 3, 7, 8, 9, 63, 64, 65, 1023, 1024, 1025] {
        let mut calls = vec!["neutral"; n];
        let mut index = PipelineIndex::new(&calls).unwrap();
        assert_eq!(index.summary(), PipelineSummary::from_calls(&calls));
        for i in [0, 1, n / 2, n.saturating_sub(1), n, n + 1, usize::MAX] {
            for name in EVENTS {
                let before = index.summary();
                let result = index.replace(i, name);
                if i < n {
                    calls[i] = name;
                    let expected = PipelineSummary::from_calls(&calls);
                    assert_eq!(result, Some(expected), "edit {i} in {n}");
                    assert_eq!(index.summary(), expected);
                } else {
                    assert_eq!(result, None, "outside length {n}");
                    assert_eq!(index.summary(), before);
                }
            }
        }
    }
}

#[test]
fn attest_must_precede_both_the_call_and_its_projected_result() {
    for event in ["verify", "verify_ok", "verify_fail"] {
        for (calls, expected) in [
            (&[event][..], false),
            (&["token", event], false),
            (&["token", event, "attest"], false),
            (&["attest", event], false),
            (&["token", "attest", event], true),
            (&["token", "attest", "verify", event], true),
        ] {
            assert_eq!(trace_respects_pipeline_spec(calls), expected, "{calls:?}");
            assert_eq!(
                PipelineSummary::from_calls(calls).accepts(),
                expected,
                "{calls:?}"
            );
        }
    }
}
