//! Summaries of single-name call logs for the ordering predicate.
//!
//! The formula returned by [`super::pipeline_spec`] is the reference. A
//! product-state test follows its residuals for every observable next event.

use std::collections::TryReserveError;

// Both masks use the same bit per prerequisite. Dependents can share a
// prerequisite because every rule for that name has the same optionality.
const TOKEN: u8 = 1;
const ATTEST: u8 = 1 << 1;
const OK: u8 = 1 << 2;
const AUDIT: u8 = 1 << 3;
const RECORD: u8 = 1 << 4;
const REQUIRED: u8 = TOKEN | ATTEST | OK;
const OPTIONAL: u8 = AUDIT | RECORD;

// The upper bits in seen track the two sides of the failure rule and
// distinguish the empty word from an event with an irrelevant name.
const FAILED: u8 = 1 << 5;
const EFFECT: u8 = 1 << 6;
const NONEMPTY: u8 = 1 << 7;
// A violation in the need mask cannot be discharged by any earlier call.
const VIOLATION: u8 = 1 << 7;

/// Constant-size summary of a consecutive piece of a pipeline call log.
///
/// Concatenate pieces in their original order. A piece need not satisfy the
/// predicate alone. Each position is exactly one call name, as in
/// [`super::trace_respects_pipeline_spec`]. Unknown names still count as events.
/// Use the general formula evaluator for simultaneous propositions.
///
/// ```
/// use mprd_core::orchestrator_ordering::PipelineSummary;
/// let start = PipelineSummary::from_calls(&["token", "attest"]);
/// let tail = PipelineSummary::from_calls(&["verify_ok", "execute"]);
/// assert!(!tail.accepts());
/// assert!(start.then(tail).accepts());
/// assert!(!tail.then(start).accepts());
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PipelineSummary {
    seen: u8,
    need: u8,
}

impl PipelineSummary {
    fn event(name: &str) -> Self {
        let (seen, need) = match name {
            "token" => (TOKEN, 0),
            "attest" => (ATTEST, TOKEN),
            "verify" => (0, ATTEST),
            "verify_ok" => (OK, ATTEST),
            "verify_fail" => (FAILED, ATTEST),
            "audit" => (AUDIT, OK),
            "record" => (RECORD | EFFECT, OK | AUDIT),
            "execute" => (EFFECT, OK | AUDIT | RECORD),
            _ => (0, 0),
        };
        Self {
            seen: seen | NONEMPTY,
            need,
        }
    }

    /// Summarize in one pass with no allocations. The empty piece is the
    /// identity for [`Self::then`].
    pub fn from_calls(calls: &[&str]) -> Self {
        let mut summary = Self::default();
        for &call in calls {
            summary.push(call);
        }
        summary
    }

    /// Append one call, including names borrowed from a temporary buffer.
    pub fn push(&mut self, name: &str) {
        *self = self.then(Self::event(name));
    }

    /// Summarize the concatenation of this piece and a later piece.
    /// Parenthesization is free. Changing the order may change the result.
    #[must_use]
    pub fn then(self, later: Self) -> Self {
        // A prerequisite seen here can satisfy a need in the later piece.
        // A later occurrence cannot repair an earlier unmet need.
        let supplied = self.seen & (REQUIRED | OPTIONAL);
        let mut need = self.need | (later.need & !supplied);
        if self.seen & FAILED != 0 && later.seen & EFFECT != 0 {
            need |= VIOLATION;
        }
        Self {
            seen: self.seen | later.seen,
            need,
        }
    }

    /// Whether the log meets the ordering predicate if it ends here.
    /// A prefix can pass and later fail. The empty log always fails.
    pub fn accepts(self) -> bool {
        let enforced = REQUIRED | VIOLATION | (self.seen & OPTIONAL);
        self.seen & NONEMPTY != 0 && self.need & enforced == 0
    }
}

/// An index for repeated corrections at fixed positions in a call log.
///
/// Construction takes linear time and storage. Replacing one call takes
/// logarithmic time. Reading the complete summary takes constant time.
/// No call names or payloads are retained. For append-only logs use
/// [`PipelineSummary`] directly.
pub struct PipelineIndex {
    len: usize,
    nodes: Vec<PipelineSummary>,
}

impl PipelineIndex {
    /// Pad a complete binary tree with empty summaries, preserving order.
    pub fn new(calls: &[&str]) -> Result<Self, TryReserveError> {
        // A valid slice of fat pointers fits in isize::MAX bytes, so even
        // four times its length fits in usize. Zero gets one empty leaf.
        let base = calls.len().next_power_of_two();
        let mut nodes = Vec::new();
        nodes.try_reserve_exact(2 * base)?;
        nodes.resize(2 * base, PipelineSummary::default());
        for (slot, name) in nodes[base..].iter_mut().zip(calls) {
            *slot = PipelineSummary::event(name);
        }
        for i in (1..base).rev() {
            nodes[i] = nodes[2 * i].then(nodes[2 * i + 1]);
        }
        Ok(Self {
            len: calls.len(),
            nodes,
        })
    }

    /// Summary of all current events in order.
    pub fn summary(&self) -> PipelineSummary {
        self.nodes[1]
    }

    /// Replace the name at a zero-based position and return the new summary.
    /// Out-of-range positions return `None` and leave the index unchanged.
    pub fn replace(&mut self, index: usize, name: &str) -> Option<PipelineSummary> {
        if index >= self.len {
            return None;
        }
        let mut slot = self.nodes.len() / 2 + index;
        self.nodes[slot] = PipelineSummary::event(name);
        while slot > 1 {
            slot /= 2;
            self.nodes[slot] = self.nodes[slot * 2].then(self.nodes[slot * 2 + 1]);
        }
        Some(self.summary())
    }
}
