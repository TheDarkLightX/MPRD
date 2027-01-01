/- The model covers selection inputs, the threshold batch and publication at
   one immutable path. The external interpreter, signature and filesystem
   must implement their own contracts. -/
import Std

namespace MPRD.LocalDispatch

structure Facts where
  risk : Nat
  cost : Nat
  approved : Bool
  deriving DecidableEq

def allow (risk cost : Nat) (r : Facts) : Bool :=
  r.approved && decide (r.risk ≤ risk) && decide (r.cost ≤ cost)

/-- Deduplication may omit labels and scores from Tau. Restore verdicts in
    the original order before applying any selector, including index ties. -/
theorem restore_batch {α β γ : Type} (key : α → Facts)
    (row : β → Facts) (slot : α → β) (rows : List α)
    (h : ∀ x ∈ rows, row (slot x) = key x) (risk cost : Nat)
    (select : List (α × Bool) → γ) :
    select (rows.zip (rows.map (fun x => allow risk cost (row (slot x))))) =
    select (rows.zip (rows.map (fun x => allow risk cost (key x)))) := by
  have eq : rows.map (fun x => allow risk cost (row (slot x))) =
      rows.map (fun x => allow risk cost (key x)) := by
    apply List.map_congr_left
    intro x hx
    rw [h x hx]
  rw [eq]

/-- Across every future pair of thresholds all unapproved rows collapse.
    Each approved pair is distinguishable by a threshold at its own coordinates. -/
theorem observational_eq (x y : Facts) :
    (∀ r c, allow r c x = allow r c y) ↔
    (x.approved = false ∧ y.approved = false) ∨ x = y := by
  rcases x with ⟨a,b,p⟩
  rcases y with ⟨d,e,q⟩
  cases p <;> cases q <;> simp [allow]
  · exact ⟨⟨d, Nat.le_refl _⟩, ⟨e, Nat.le_refl _⟩⟩
  · exact ⟨⟨a, Nat.le_refl _⟩, ⟨b, Nat.le_refl _⟩⟩
  · constructor
    · intro f
      have h₁ := f a b
      have h₂ := f d e
      simp at h₁ h₂
      omega
    · rintro ⟨rfl,rfl⟩
      simp

/-- A three-way majority needs only two pair tests plus a merge. -/
theorem quorum_xor (a b c : Bool) :
    ((a && b) || (a && c) || (b && c)) =
      ((a && b) ^^ ((a ^^ b) && c)) := by
  cases a <;> cases b <;> cases c <;> decide

/-- The joint circuit shares the first pair with both neighboring thresholds. -/
theorem quorum (a b c : Bool) :
    ((a && b) || (a && c) || (b && c)) =
      ((a && b) || ((a || b) && c)) := by
  cases a <;> cases b <;> cases c <;> decide

/-- Exactly one kind, correct approvals and a live link. -/
theorem governance (t s c a b l : Bool) :
    ((t && !s && !c && a && l) || (!t && s && !c && b && l) ||
      (!t && !s && c && a && b && l)) =
    (l && (t || s || c) && !(t && s) && !(c && (t || s)) &&
      (a || s) && (b || t)) := by
  cases t <;> cases s <;> cases c <;> cases a <;> cases b <;> cases l <;> decide

/-- Seventeen bits suffice even if both supplied maxima are 65535. -/
theorem split_cap (a b : Nat) (ha : a < 65536) (hb : b < 65536) :
    (a + b) % 131072 ≤ 10000 ↔ a + b ≤ 10000 := by
  rw [Nat.mod_eq_of_lt (by omega)]

theorem step_distance (a b k : Nat) :
    max a b - min a b ≤ k ↔ a ≤ b + k ∧ b ≤ a + k := by omega

inductive Status where
  | published | replayed | conflict
  deriving DecidableEq

variable {α : Type} [DecidableEq α]

/-- Model the no-replace commit point in a trusted, append-only directory. -/
def commit (prior : Option α) (value : α) : Option α × Status :=
  match prior with
  | none => (some value, .published)
  | some old => (some old, if old = value then .replayed else .conflict)

theorem confirmed_iff (prior : Option α) (value : α) :
    (commit prior value).2 ≠ .conflict ↔ (commit prior value).1 = some value := by
  cases prior <;> simp [commit]

theorem retry (value : α) :
    commit (commit none value).1 value = (some value, .replayed) := by
  simp [commit]

theorem stable (old : α) (requests : List α) :
    requests.foldl (fun slot v => (commit slot v).1) (some old) = some old := by
  induction requests with
  | nil => rfl
  | cons v vs ih => exact ih

/-- Count genuinely new publications across arbitrary reorderings and retries. -/
def publications (prior : Option α) : List α → Nat
  | [] => 0
  | x::xs =>
    (if (commit prior x).2 = .published then 1 else 0) +
      publications (commit prior x).1 xs

theorem at_most_one (prior : Option α) (xs : List α) :
    publications prior xs ≤ if prior.isSome then 0 else 1 := by
  induction xs generalizing prior with
  | nil => simp [publications]
  | cons x xs ih =>
    cases prior with
    | none =>
      have h := ih (some x)
      simp [publications,commit] at h ⊢
      omega
    | some y =>
      by_cases e : y = x <;> simpa [publications,commit,e] using ih (some y)

/-- One in-place update in the at-least-k decision diagram compiler. -/
theorem threshold_step (votes j : Nat) (yes : Bool) :
    j + 1 ≤ votes + yes.toNat ↔ j + 1 ≤ votes ∨ (yes = true ∧ j ≤ votes) := by
  cases yes <;> simp <;> omega

/-- A negated atom observes the presence bit even when its value is false. -/
theorem excluded_middle (present value : Bool) :
    ((present && value) || (present && !(present && value))) = present := by
  cases present <;> cases value <;> rfl

/-- Retain exactly the residual threshold, with two terminal states. -/
def need (k remaining votes : Nat) := min (remaining + 1) (k - votes)

theorem need_correct (k remaining votes suffix : Nat) (h : suffix ≤ remaining) :
    need k remaining votes ≤ suffix ↔ k ≤ votes + suffix := by
  unfold need
  omega

/-- Every suffix count is realizable for independent unit-weight signals. -/
theorem need_complete (k remaining x y : Nat) :
    need k remaining x = need k remaining y ↔
    ∀ z ≤ remaining, (k ≤ x + z ↔ k ≤ y + z) := by
  constructor
  · intro e z hz
    rw [← need_correct k remaining x z hz, ← need_correct k remaining y z hz, e]
  · intro h
    have hx := h (k - x)
    have hy := h (k - y)
    unfold need
    omega

/-- A repeated signal is one ordered pair of tests carrying its full weight. -/
theorem weighted_branch (j weight suffix : Nat) (present value : Bool) :
    j ≤ suffix + (if present && value then weight else 0) ↔
    (if present then (if value then j - weight ≤ suffix else j ≤ suffix)
     else j ≤ suffix) := by
  cases present <;> cases value <;> simp <;> omega

/-- Discarded states lie outside every reachable nonconstant threshold. -/
theorem live_window (k pre suffix j : Nat) :
    (∃ x ≤ pre, j = k - x ∧ 0 < j ∧ j ≤ suffix) ↔
    max 1 (k - pre) ≤ j ∧ j ≤ min k suffix := by
  constructor
  · rintro ⟨x, hx, he, hp, hs⟩
    omega
  · intro h
    exact ⟨k - j, by omega, by omega, by omega, by omega⟩

end MPRD.LocalDispatch
