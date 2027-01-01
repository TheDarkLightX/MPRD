use mprd_core::dispatch_kernel::{winner, Offer};
use mprd_core::{
    CandidateAction, DefaultSelector, Hash32, RuleVerdict, Score, Selector, StateRef, StateSnapshot,
};
use std::collections::HashMap;

#[test]
fn verified_reference_matches_shipping_selector() {
    let state = StateSnapshot {
        fields: HashMap::new(),
        policy_inputs: HashMap::new(),
        state_hash: Hash32([0; 32]),
        state_ref: StateRef::unknown(),
    };
    for n in 0..=4 {
        for mut word in 0..6usize.pow(n) {
            let mut offers = Vec::new();
            let mut candidates = Vec::new();
            let mut verdicts = Vec::new();
            for _ in 0..n {
                let digit = word % 6;
                word /= 6;
                let approved = digit % 2 == 1;
                let score = [i64::MIN, 0, i64::MAX][digit / 2];
                offers.push(Offer {
                    approved,
                    score,
                    risk: u64::MAX,
                    cost: 0,
                });
                candidates.push(CandidateAction {
                    action_type: "noop".into(),
                    score: Score(score),
                    params: HashMap::new(),
                    candidate_hash: Hash32([0; 32]),
                });
                verdicts.push(RuleVerdict {
                    allowed: approved,
                    reasons: vec![],
                    limits: HashMap::new(),
                });
            }
            let got = DefaultSelector.select(&Hash32([0; 32]), &state, &candidates, &verdicts);
            assert_eq!(
                got.ok().map(|d| d.chosen_index),
                winner(&offers, u64::MAX, 0)
            );
            assert_eq!(winner(&offers, u64::MAX - 1, 0), None);
        }
    }
}
