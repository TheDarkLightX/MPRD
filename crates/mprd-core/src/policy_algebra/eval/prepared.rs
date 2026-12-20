//! Cache only immutable metadata. Every evaluation owns its budget, trace
//! and sequence of context reads, including repeated reads of the same atom.
use super::{
    evaluate_with, policy_hash_v1, validate_request, EvalContext, PolicyAtom, PolicyEvalResult,
    PolicyExpr, PolicyLimits,
};
use crate::{Hash32, MprdError, Result};
use std::{collections::BTreeMap, sync::OnceLock};

struct Slot<'a> {
    expr: &'a PolicyExpr,
    first_child: usize,
    label: OnceLock<Hash32>,
}

impl<'a> Slot<'a> {
    fn new(expr: &'a PolicyExpr) -> Self {
        Self {
            expr,
            first_child: 0,
            label: OnceLock::new(),
        }
    }

    fn label(&self) -> Hash32 {
        *self.label.get_or_init(|| policy_hash_v1(self.expr))
    }
}

/// Reuse a policy expression with different evaluation contexts.
///
/// The plan borrows its expression for its entire lifetime. It records one
/// slot per occurrence and a sorted index of the global vetoes. A slot gets
/// its canonical trace label on first use. No signal response, decision, or
/// budget is cached. Setup and storage are linear in the node count plus
/// ordered insertion of veto names. Use [`crate::policy_algebra::evaluate`] for a one-off call.
///
/// ```
/// use mprd_core::policy_algebra::{PolicyExpr, PolicyLimits, PreparedPolicy};
/// use std::collections::BTreeMap;
/// let limits = PolicyLimits::DEFAULT;
/// let policy = PolicyExpr::atom("ready", limits)?;
/// let prepared = PreparedPolicy::new(&policy, limits)?;
/// let mut signals = BTreeMap::new();
/// assert!(!prepared.evaluate(&signals)?.allowed());
/// signals.insert("ready".to_owned(), true);
/// assert!(prepared.evaluate(&signals)?.allowed());
/// # Ok::<(), mprd_core::MprdError>(())
/// ```
pub struct PreparedPolicy<'a> {
    limits: PolicyLimits,
    nodes: Vec<Slot<'a>>,
    vetoes: Vec<(PolicyAtom, usize)>,
}

impl<'a> PreparedPolicy<'a> {
    /// Apply the same expression and limit checks as the one-shot evaluator.
    /// Operator and trace limits are charged afresh at evaluation time.
    pub fn new(expr: &'a PolicyExpr, limits: PolicyLimits) -> Result<Self> {
        let count = validate_request(expr, limits)?;
        let mut nodes = Vec::with_capacity(count);
        let mut vetoes = BTreeMap::new();
        nodes.push(Slot::new(expr));
        // Reserve siblings together. The next child's slot depends on its
        // position in this parent, never on how far a prior sibling ran.
        let mut i = 0;
        while i < nodes.len() {
            nodes[i].first_child = nodes.len();
            match nodes[i].expr {
                PolicyExpr::Not(p) => nodes.push(Slot::new(p)),
                PolicyExpr::Any(xs)
                | PolicyExpr::All(xs)
                | PolicyExpr::Threshold { children: xs, .. } => {
                    nodes.extend(xs.iter().map(Slot::new));
                }
                PolicyExpr::DenyIf(a) => {
                    vetoes.entry(a.clone()).or_insert(i);
                }
                PolicyExpr::True | PolicyExpr::False | PolicyExpr::Atom(_) => {}
            }
            i += 1;
        }
        debug_assert_eq!(nodes.len(), count);
        Ok(Self {
            limits,
            nodes,
            vetoes: vetoes.into_iter().collect(),
        })
    }

    /// Return a complete result with the same ordered trace as a fresh call.
    pub fn evaluate(&self, ctx: &impl EvalContext) -> Result<PolicyEvalResult> {
        let vetoes = self
            .vetoes
            .iter()
            .map(|(atom, i)| (atom, self.nodes[*i].label()));
        evaluate_with(
            self.nodes[0].expr,
            ctx,
            self.limits,
            vetoes,
            Labels {
                nodes: &self.nodes,
                index: 0,
            },
        )
    }
}

/// A position in the immutable layout. Empty storage is the one-shot path.
#[derive(Clone, Copy, Default)]
pub(super) struct Labels<'a> {
    nodes: &'a [Slot<'a>],
    index: usize,
}

impl Labels<'_> {
    pub(super) fn open(self, expr: &PolicyExpr) -> Result<(Hash32, Self)> {
        if self.nodes.is_empty() {
            return Ok((policy_hash_v1(expr), self));
        }
        let slot = self
            .nodes
            .get(self.index)
            .filter(|slot| std::ptr::eq(slot.expr, expr))
            .ok_or_else(|| MprdError::InvalidInput("policy label position mismatch".into()))?;
        Ok((
            slot.label(),
            Self {
                index: slot.first_child,
                ..self
            },
        ))
    }

    pub(super) fn child(self, offset: usize) -> Self {
        Self {
            index: self.index + offset,
            ..self
        }
    }
}
