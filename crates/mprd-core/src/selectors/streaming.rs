//! State needed to emit one decision. Full frontiers are outside this API.

use super::{
    canonical_hash, check_shape, extract_numeric, CandidateAction, Decision,
    EpsilonConstraintSelector, Hash32, MinimaxRegretSelector, MprdError, ParetoSelector,
    PolicyHash, Result, RuleVerdict, Selector, StateSnapshot,
};
use crate::Score;
use std::cmp::{Ordering, Reverse};
use std::collections::HashMap;

/// Opt into selecting one action without materializing a frontier, a sorted
/// action list or a candidate-by-scenario matrix. The wrapped selector still
/// defines validation, eligibility and tie-breaking. The input slices remain
/// borrowed for the entire call. Regret needs a second pass over those slices.
///
/// ```
/// use mprd_core::{Selector, selectors::{ParetoSelector, Streaming}};
/// let selector: Box<dyn Selector> = Box::new(Streaming(ParetoSelector::new("risk")));
/// ```
pub struct Streaming<S>(pub S);

struct Winner<K> {
    key: K,
    index: usize,
    content: Option<Hash32>,
}

// Smaller keys win. Call rank for every allowed row, including eventual
// losers. Only an exact primary tie needs a content comparison. Equal content
// keeps the earlier position because iteration follows the original slice.
fn select_by_key<K: Ord>(
    policy: &PolicyHash,
    candidates: &[CandidateAction],
    verdicts: &[RuleVerdict],
    empty: &str,
    mut rank: impl FnMut(Score, &RuleVerdict, Option<&K>) -> Result<Option<K>>,
) -> Result<Decision> {
    let mut winner: Option<Winner<K>> = None;
    for (index, (c, v)) in candidates.iter().zip(verdicts).enumerate() {
        if !v.allowed {
            continue;
        }
        let Some(key) = rank(c.score, v, winner.as_ref().map(|w| &w.key))? else {
            continue;
        };
        let mut content = None;
        if let Some(old) = &mut winner {
            match key.cmp(&old.key) {
                Ordering::Greater => continue,
                Ordering::Equal => {
                    let h = canonical_hash(c);
                    let previous = old
                        .content
                        .get_or_insert_with(|| canonical_hash(&candidates[old.index]));
                    if h >= *previous {
                        continue;
                    }
                    content = Some(h);
                }
                Ordering::Less => {}
            }
        }
        winner = Some(Winner {
            key,
            index,
            content,
        });
    }
    let best = winner.ok_or_else(|| MprdError::SelectionFailed(empty.into()))?;
    let chosen = &candidates[best.index];
    let content = best.content.unwrap_or_else(|| canonical_hash(chosen));
    Ok(super::finish(best.index, chosen, content, *policy))
}

impl Selector for Streaming<ParetoSelector> {
    fn select(
        &self,
        policy: &PolicyHash,
        _state: &StateSnapshot,
        candidates: &[CandidateAction],
        verdicts: &[RuleVerdict],
    ) -> Result<Decision> {
        check_shape(candidates, verdicts)?;
        // At maximum score only the minimum risk survives dominance.
        select_by_key(
            policy,
            candidates,
            verdicts,
            "no allowed candidates",
            |score, v, _| {
                let risk = extract_numeric(&v.limits, &self.0.risk_key)?;
                Ok(Some((Reverse(score), risk)))
            },
        )
    }
}

impl Selector for Streaming<EpsilonConstraintSelector> {
    fn select(
        &self,
        policy: &PolicyHash,
        _state: &StateSnapshot,
        candidates: &[CandidateAction],
        verdicts: &[RuleVerdict],
    ) -> Result<Decision> {
        check_shape(candidates, verdicts)?;
        select_by_key(
            policy,
            candidates,
            verdicts,
            "no candidates satisfy constraints",
            |score, v, _| Ok(self.0.check_constraints(v)?.then_some(Reverse(score))),
        )
    }
}

impl Streaming<MinimaxRegretSelector> {
    fn column_maxima<'a>(
        &self,
        candidates: &[CandidateAction],
        verdicts: &'a [RuleVerdict],
    ) -> Result<Vec<(&'a str, i64)>> {
        let mut rows = candidates.iter().zip(verdicts).filter(|(_, v)| v.allowed);
        let (first, base) = rows
            .next()
            .ok_or_else(|| MprdError::SelectionFailed("no allowed candidates".into()))?;
        let mut maxima = HashMap::new();
        self.0.visit_scenarios(base, |key, value| {
            maxima.insert(key, value);
        })?;
        // No new columns after the first allowed row, even on invalid input.
        // Unique keys give equality from membership and equal cardinality.
        let mut extra: Option<&str> = None;
        let mut short = None;
        for (c, v) in rows {
            let count = self.0.visit_scenarios(v, |key, value| {
                if let Some(maximum) = maxima.get_mut(key) {
                    *maximum = (*maximum).max(value);
                } else if extra.is_none_or(|old| key < old) {
                    extra = Some(key);
                }
            })?;
            if count < maxima.len() && short.is_none() {
                short = Some((c, v));
            }
        }
        // Preserve the original error priority. Numeric errors come first.
        // Any extra column makes the first row the earliest incomplete row.
        if let Some(key) = extra {
            return Err(self.0.missing(first, key));
        }
        if maxima.is_empty() {
            return Err(self.0.no_scenarios());
        }
        let mut columns: Vec<_> = maxima.into_iter().collect();
        columns.sort_unstable_by_key(|&(key, _)| key);
        if let Some((c, v)) = short {
            let (key, _) = columns
                .iter()
                .find(|(k, _)| !v.limits.contains_key(*k))
                .ok_or_else(|| MprdError::InvalidInput("inconsistent scenario count".into()))?;
            return Err(self.0.missing(c, key));
        }
        Ok(columns)
    }
}

impl Selector for Streaming<MinimaxRegretSelector> {
    fn select(
        &self,
        policy: &PolicyHash,
        _state: &StateSnapshot,
        candidates: &[CandidateAction],
        verdicts: &[RuleVerdict],
    ) -> Result<Decision> {
        check_shape(candidates, verdicts)?;
        let columns = self.column_maxima(candidates, verdicts)?;
        select_by_key(
            policy,
            candidates,
            verdicts,
            "no allowed candidates",
            |score, v, best: Option<&(u64, Reverse<Score>)>| {
                let mut worst = 0;
                for &(key, maximum) in &columns {
                    let outcome = extract_numeric(&v.limits, key)?;
                    worst = worst.max(maximum.abs_diff(outcome));
                    // All outcomes already passed validation. A strict loss
                    // cannot recover, while equality can still win on ties.
                    if best.is_some_and(|&(loss, _)| worst > loss) {
                        return Ok(None);
                    }
                }
                Ok(Some((worst, Reverse(score))))
            },
        )
    }
}
