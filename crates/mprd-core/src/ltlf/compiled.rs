//! Offline evaluation, newest event in the low bit of each word.

use super::{Formula, Valuation};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Gate {
    Const(bool),
    Atom(usize, bool),
    And(Box<[usize]>),
    Or(Box<[usize]>),
    Next(usize, bool),
    Until(usize, usize),
    Release(usize, usize),
}

#[derive(Clone, Copy, Default)]
struct Register {
    bits: u64,
    // When computing a parent, the child already holds the new word.
    // Save the child's previous high bit for X and weak X.
    successor: u64,
}

/// A reusable finite-trace evaluator with scratch space independent of trace length.
///
/// Compile once and call [`Self::eval`] on complete traces. Evaluation walks
/// backwards, 64 positions at a time. It preserves the empty-trace convention
/// and both strong and weak end conditions of [`super::eval_trace`]. Online
/// monitors that need a residual formula should use [`super::progress`].
///
/// ```
/// use mprd_core::ltlf::{CompiledFormula, Formula, Valuation};
/// let mut monitor = CompiledFormula::new(&Formula::eventually(Formula::atom("done")));
/// assert!(!monitor.eval(&[]));
/// assert!(monitor.eval(&[Valuation::new(), Valuation::from(["done".into()])]));
/// assert!(!monitor.eval(&[Valuation::new()]));
/// ```
#[derive(Clone)]
pub struct CompiledFormula {
    atoms: BTreeMap<String, usize>,
    gates: Vec<Gate>,
    root: usize,
    masks: Vec<u64>,
    registers: Vec<Register>,
}

impl CompiledFormula {
    /// Intern identical ordered subformulas in postorder. Use an explicit
    /// stack so compiling a deeply nested input does not recurse.
    pub fn new(formula: &Formula) -> Self {
        use Formula::*;
        let mut pending = vec![(formula, false)];
        let mut atoms = BTreeMap::new();
        let mut intern = HashMap::new();
        let mut gates = Vec::new();
        let mut children = Vec::new();
        while let Some((node, visited)) = pending.pop() {
            if !visited {
                pending.push((node, true));
                match node {
                    Const(_) | Lit { .. } => {}
                    And(xs) | Or(xs) => pending.extend(xs.iter().rev().map(|x| (x, false))),
                    Next(x) | WeakNext(x) => pending.push((x, false)),
                    Until { left, right } | Release { left, right } => {
                        pending.push((right, false));
                        pending.push((left, false));
                    }
                }
                continue;
            }
            // Every child has exactly one completed reference on the stack,
            // even when it was already interned under another parent.
            let gate = match node {
                Const(bit) => Gate::Const(*bit),
                Lit { name, positive } => {
                    let slot = atoms.len();
                    Gate::Atom(*atoms.entry(name.clone()).or_insert(slot), *positive)
                }
                And(xs) | Or(xs) => {
                    let args = children
                        .split_off(children.len() - xs.len())
                        .into_boxed_slice();
                    if matches!(node, And(_)) {
                        Gate::And(args)
                    } else {
                        Gate::Or(args)
                    }
                }
                Next(_) | WeakNext(_) => Gate::Next(
                    children.pop().expect("completed child"),
                    matches!(node, WeakNext(_)),
                ),
                Until { .. } | Release { .. } => {
                    let right = children.pop().expect("completed right child");
                    let left = children.pop().expect("completed left child");
                    if matches!(node, Until { .. }) {
                        Gate::Until(left, right)
                    } else {
                        Gate::Release(left, right)
                    }
                }
            };
            let id = *intern.entry(gate.clone()).or_insert_with(|| {
                gates.push(gate);
                gates.len() - 1
            });
            children.push(id);
        }
        Self {
            masks: vec![0; atoms.len()],
            registers: vec![Register::default(); gates.len()],
            atoms,
            gates,
            root: children[0],
        }
    }

    /// Number of distinct structural subformulas stored in the plan.
    pub fn node_count(&self) -> usize {
        self.gates.len()
    }

    /// Evaluate a complete trace. Calls reuse scratch but never carry state
    /// from an earlier trace. No allocations are required during evaluation.
    pub fn eval(&mut self, trace: &[Valuation]) -> bool {
        self.evaluate(trace, None)
    }

    /// Decide a nonempty observed prefix only if the answer is fixed for
    /// every finite continuation, including stopping here. Returns `None`
    /// for an empty prefix or whenever the bounds do not decide. This is a
    /// sufficient test. It may return `None` on a logically settled formula.
    ///
    /// Pending values appear positively because negation is confined to
    /// literals. Replacing every pending value with true gives an upper bound.
    /// Replacing them with false gives a lower bound. Every actual successor,
    /// including each finite end condition, lies between these bounds.
    pub fn eval_prefix(&mut self, prefix: &[Valuation]) -> Option<bool> {
        if prefix.is_empty() {
            None
        } else if !self.evaluate(prefix, Some(true)) {
            Some(false)
        } else if self.evaluate(prefix, Some(false)) {
            Some(true)
        } else {
            None
        }
    }

    // None uses the ordinary finite end. Some(bit) replaces only the
    // successor just beyond the newest event, never an internal boundary.
    fn evaluate(&mut self, trace: &[Valuation], boundary: Option<bool>) -> bool {
        if trace.is_empty() {
            return false;
        }
        for (block, events) in trace.rchunks(64).enumerate() {
            self.masks.fill(0);
            for (offset, labels) in events.iter().rev().enumerate() {
                let bit = 1_u64 << offset;
                // Avoid scanning unrelated facts on dense valuations.
                if labels.len() <= self.atoms.len() {
                    for label in labels {
                        if let Some(&slot) = self.atoms.get(label) {
                            self.masks[slot] |= bit;
                        }
                    }
                } else {
                    for (name, &slot) in &self.atoms {
                        if labels.contains(name) {
                            self.masks[slot] |= bit;
                        }
                    }
                }
            }

            let active = u64::MAX >> (64 - events.len());
            let regs = &mut self.registers;
            for (i, gate) in self.gates.iter().enumerate() {
                // Only the oldest block can be short. Every predecessor of
                // this computation in scan order ended at bit 63.
                let successor = if block == 0 {
                    u64::from(boundary.unwrap_or(false))
                } else {
                    regs[i].bits >> 63
                };
                let bits = match *gate {
                    Gate::Const(value) => {
                        if value {
                            active
                        } else {
                            0
                        }
                    }
                    Gate::Atom(slot, true) => self.masks[slot],
                    Gate::Atom(slot, false) => active ^ self.masks[slot],
                    Gate::And(ref ids) => ids.iter().fold(active, |a, &j| a & regs[j].bits),
                    Gate::Or(ref ids) => ids.iter().fold(0, |a, &j| a | regs[j].bits),
                    Gate::Next(j, weak) => {
                        let tail = if block == 0 {
                            u64::from(boundary.unwrap_or(weak))
                        } else {
                            regs[j].successor
                        };
                        ((regs[j].bits << 1) | tail) & active
                    }
                    Gate::Until(l, r) => until_word(regs[l].bits, regs[r].bits, successor),
                    Gate::Release(l, r) => release_word(
                        regs[l].bits,
                        regs[r].bits,
                        if block == 0 {
                            u64::from(boundary.unwrap_or(true))
                        } else {
                            successor
                        },
                    ),
                };
                regs[i] = Register { bits, successor };
            }
        }
        let oldest = (trace.len() - 1) % 64;
        self.registers[self.root].bits & (1_u64 << oldest) != 0
    }
}

// The carry out of each bit of r + (l | r) + tail is r | (l & carry_in).
// Where r=0 and l=1, the sum bit is the complement of carry_in. The other
// positions are decided by r alone. Decoding avoids a wider word and recovers
// even bit 63 after the machine addition has discarded its final carry.
fn until_word(l: u64, r: u64, tail: u64) -> u64 {
    let sum = r.wrapping_add(l | r).wrapping_add(tail);
    r | (l & !sum)
}

// The dual full adder uses r & (l | carry_in). At a finite end tail=1.
fn release_word(l: u64, r: u64, tail: u64) -> u64 {
    let sum = r.wrapping_add(l & r).wrapping_add(tail);
    r & (l | !sum)
}
