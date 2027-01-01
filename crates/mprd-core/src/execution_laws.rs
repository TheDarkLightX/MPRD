//! Pure decisions shared by the runtime and the source verification harness.

#[derive(Debug, PartialEq, Eq)]
pub enum Freshness {
    Current,
    Expired,
    Future,
    Invalid,
}

/// Inclusive validity endpoints. The distance between any two i64 times
/// may be greater than i64::MAX, so widen both operands before subtraction.
pub fn freshness(now: i64, issued: i64, age: i64, skew: i64) -> Freshness {
    let delta = now as i128 - issued as i128;
    if age <= 0 || skew < 0 {
        Freshness::Invalid
    } else if delta > age as i128 {
        Freshness::Expired
    } else if delta < -(skew as i128) {
        Freshness::Future
    } else {
        Freshness::Current
    }
}

/// TTL expiration is exclusive. The last valid millisecond must be covered.
pub fn covers_window(age: i64, skew: i64, ttl: i64) -> bool {
    age > 0 && skew >= 0 && ttl as i128 > age as i128 + skew as i128
}

pub fn follows(
    same_flow: bool,
    prior: u64,
    step: u64,
    old_epoch: u64,
    epoch: u64,
    same_rules: bool,
    same_policy: bool,
) -> bool {
    same_flow
        && step > 0
        && prior == step - 1
        && old_epoch > 0
        && (old_epoch < epoch || (old_epoch == epoch && same_rules && same_policy))
}

pub struct Admission {
    pub authorized: bool,
    pub signed: bool,
    pub enqueue: bool,
    pub same_score: bool,
    pub same_label: bool,
    pub same_payload: bool,
    pub same_state: bool,
    pub same_policy: bool,
    pub same_action: bool,
    pub same_set: bool,
}

pub fn may_publish(a: &Admission) -> bool {
    a.authorized
        && a.signed
        && a.enqueue
        && a.same_score
        && a.same_label
        && a.same_payload
        && a.same_state
        && a.same_policy
        && a.same_action
        && a.same_set
}
