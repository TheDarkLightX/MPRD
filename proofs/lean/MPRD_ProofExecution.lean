/- The guest may avoid policy work only when its result cannot affect the
   index. Every row is still parsed and committed in order. -/
import Std

namespace MPRD.ProofExecution

structure Row where
  score : Int
  permit : Bool
  deriving DecidableEq

abbrev Best := Option (Nat × Int)

def improves (b : Best) (s : Int) : Bool :=
  match b with
  | none => true
  | some (_, hi) => decide (hi < s)

def exhaustive (idx : Nat) (b : Best) (r : Row) : Best :=
  if r.permit then
    if improves b r.score then some (idx, r.score) else b
  else b

def guarded (idx : Nat) (b : Best) (r : Row) : Best :=
  if improves b r.score then
    if r.permit then some (idx, r.score) else b
  else b

theorem same_step (i : Nat) (b : Best) (r : Row) :
    guarded i b r = exhaustive i b r := by
  cases hp : r.permit <;> cases hg : improves b r.score <;>
    simp [guarded, exhaustive, hp, hg]

def scan (step : Nat → Best → Row → Best) (i : Nat) (b : Best) : List Row → Best
  | [] => b
  | r :: rs => scan step (i+1) (step i b r) rs

theorem same_history (xs : List Row) (i : Nat) (b : Best) :
    scan guarded i b xs = scan exhaustive i b xs := by
  induction xs generalizing i b with
  | nil => rfl
  | cons r rs ih => simp only [scan, same_step, ih]

theorem skip_iff (old i : Nat) (hi x : Int) (h : old < i) :
    (∀ p : Bool, exhaustive i (some (old, hi)) ⟨x, p⟩ = some (old, hi)) ↔ x ≤ hi := by
  constructor
  · intro ok
    have ht := ok true
    apply Classical.byContradiction
    intro hn
    have hx : hi < x := by omega
    simp [exhaustive, improves, hx, Nat.ne_of_gt h] at ht
  · intro hx p
    have hn : ¬hi < x := by omega
    simp [exhaustive, improves, hn]

theorem no_initial_skip (i : Nat) (x : Int) :
    exhaustive i none ⟨x, true⟩ ≠ none := by simp [exhaustive, improves]

-- The caller may observe the diagnostic index even when no action is
-- permitted. The empty winner remains None through every denied row.
theorem none_iff (xs : List Row) (i : Nat) (b : Best) :
    scan guarded i b xs = none ↔ b = none ∧ ∀ r ∈ xs, r.permit = false := by
  induction xs generalizing i b with
  | nil => simp [scan]
  | cons r rs ih =>
    simp only [scan, ih, List.forall_mem_cons]
    cases b with
    | none => cases h : r.permit <;> simp [guarded, improves, h]
    | some old =>
      cases h : r.permit <;> cases k : improves (some old) r.score <;> simp [guarded, h, k]

-- Exclusive storage deadlines must outlast inclusive clock validity.
theorem ttl_exact (age skew ttl : Int) (ha : 0 ≤ age) (hs : 0 ≤ skew) :
    (∀ issued first last : Int,
      issued - skew ≤ first → first ≤ last → last ≤ issued + age → last < first + ttl)
    ↔ age + skew < ttl := by
  constructor
  · intro h
    have t := h 0 (-skew) age (by omega) (by omega) (by omega)
    omega
  · intro h issued first last lo _ upper
    omega

-- Abstract only the signed checkpoint values. The two observations are at
-- intake and immediately before guarded delivery, with no atomicity claim
-- about an external authority changing after the second observation.
structure Gate where
  verified : Bool
  bindingWritten : Bool
  readyWritten : Bool
  current : Bool
  admitted : Bool

def deliver (g : Gate) : Bool :=
  g.verified && g.bindingWritten && g.readyWritten && g.current && g.admitted

theorem delivery_requires_both_audits (g : Gate) (h : deliver g = true) :
    g.verified = true ∧ g.current = true ∧ g.bindingWritten = true ∧
      g.readyWritten = true ∧ g.admitted = true := by
  simp [deliver] at h
  exact ⟨h.1.1.1.1, h.1.2, h.1.1.1.2, h.1.1.2, h.2⟩

end MPRD.ProofExecution

namespace MPRD.ProofExecution.Slots

/- Project an interleaving to one (policy, snapshot nonce), regardless of
   action, sink, process or token timestamp. Creation is exclusive and
   linearizable. A return from a successful sync persists across restart.
   The unique returned capability permits one sink invocation. Neither an
   uncertain reply nor a new token restores that capability. An unsynced
   creation is conservatively allowed to disappear and be retried. -/
inductive Phase where
  | free | held | spent
  deriving DecidableEq

inductive Event where
  | acquire (checks : Gate) (fileCreated synced : Bool)
  | invoke
  | restart
  | observe

def step : Phase → Event → Phase × Nat
  | .free, .acquire g created synced =>
      if deliver g && created then
        (if synced then .held else .free, 0)
      else (.free, 0)
  | .held, .invoke => (.spent, 1)
  | .held, .restart => (.spent, 0)
  | s, _ => (s, 0)

def budget : Phase → Nat
  | .free | .held => 1
  | .spent => 0

def run (s : Phase) : List Event → Phase × Nat
  | [] => (s, 0)
  | e :: es =>
      let t := step s e
      let u := run t.1 es
      (u.1, t.2 + u.2)

theorem step_bound (s : Phase) (e : Event) :
    (step s e).2 + budget (step s e).1 ≤ budget s := by
  cases s <;> cases e <;> simp [step, budget]
  split <;> simp
  split <;> simp

theorem run_bound (es : List Event) (s : Phase) :
    (run s es).2 + budget (run s es).1 ≤ budget s := by
  induction es generalizing s with
  | nil => simp [run]
  | cons e es ih =>
    have h := step_bound s e
    have t := ih (step s e).1
    simp only [run]
    omega

theorem at_most_one_invocation (es : List Event) : (run .free es).2 ≤ 1 := by
  have h := run_bound es .free
  simp only [budget] at h
  omega

theorem restart_while_held (es : List Event) :
    (run .held (.restart :: es)).2 = 0 := by
  have h := run_bound es .spent
  simp only [budget] at h
  simp only [run, step]
  omega

theorem acquire_iff (g : Gate) (created synced : Bool) :
    (step .free (.acquire g created synced)).1 = .held ↔
      g.verified = true ∧ g.bindingWritten = true ∧ g.readyWritten = true ∧
      g.current = true ∧ g.admitted = true ∧ created = true ∧ synced = true := by
  simp [step, deliver, Bool.and_eq_true, and_assoc]
  split <;> simp_all

-- The bound allows an actual successful dispatch. Loss of a worker between
-- the claim and the send is distinct from proof of eventual delivery.
theorem live_example :
    run .free [.acquire ⟨true, true, true, true, true⟩ true true, .invoke,
      .restart, .acquire ⟨true, true, true, true, true⟩ true true, .invoke] =
    (.spent, 1) := by rfl

end MPRD.ProofExecution.Slots
