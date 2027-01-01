import Mathlib.Data.Finset.Card
import MPRD_LocalDispatch

namespace MPRD.LocalDispatch

/-- Code for all future risk and cost thresholds under fixed approval. -/
def code (x : Facts) : Option (Nat × Nat) :=
  if x.approved then some (x.risk, x.cost) else none

def decode (r c : Nat) : Option (Nat × Nat) → Bool
  | none => false
  | some (a,b) => decide (a ≤ r) && decide (b ≤ c)

theorem sufficient (x : Facts) (r c : Nat) :
    decode r c (code x) = allow r c x := by
  rcases x with ⟨a,b,p⟩
  cases p <;> simp [code,decode,allow]

/-- No exact threshold-independent encoding uses fewer distinct codes on
    any finite catalog. The encoder cannot see future caps. -/
theorem minimum_codes {β : Type} [DecidableEq β] (catalog : Finset Facts)
    (enc : Facts → β) (read : Nat → Nat → β → Bool)
    (exactOn : ∀ x ∈ catalog, ∀ r c, read r c (enc x) = allow r c x) :
    (catalog.image code).card ≤ (catalog.image enc).card := by
  classical
  let unpack : β → Option (Nat × Nat) := fun k =>
    if h : ∃ x ∈ catalog, enc x = k then code h.choose else none
  suffices sub : catalog.image code ⊆ (catalog.image enc).image unpack from
    (Finset.card_le_card sub).trans Finset.card_image_le
  intro k hk
  obtain ⟨x, hx, rfl⟩ := Finset.mem_image.mp hk
  refine Finset.mem_image.mpr ⟨enc x, Finset.mem_image_of_mem _ hx, ?_⟩
  have h : ∃ y ∈ catalog, enc y = enc x := ⟨x, hx, rfl⟩
  simp only [unpack, dif_pos h]
  have eq : ∀ r c, allow r c h.choose = allow r c x := by
    intro r c
    rw [← exactOn _ h.choose_spec.1, h.choose_spec.2, exactOn _ hx]
  rcases (observational_eq h.choose x).mp eq with ⟨p,q⟩ | e
  · simp [code,p,q]
  · rw [e]

/-- Any exact summary of a vote prefix has at least this many codes.
    All suffix counts through remaining must be available. -/
theorem minimum_residuals {β : Type} [DecidableEq β] (k remaining : Nat)
    (pre : Finset Nat) (enc : Nat → β) (read : β → Nat → Prop)
    (correct : ∀ x ∈ pre, ∀ z ≤ remaining, (read (enc x) z ↔ k ≤ x + z)) :
    (pre.image (need k remaining)).card ≤ (pre.image enc).card := by
  classical
  let unpack : β → Nat := fun b =>
    if h : ∃ x ∈ pre, enc x = b then need k remaining h.choose else 0
  suffices sub : pre.image (need k remaining) ⊆ (pre.image enc).image unpack from
    (Finset.card_le_card sub).trans Finset.card_image_le
  intro v hv
  obtain ⟨x, hx, rfl⟩ := Finset.mem_image.mp hv
  refine Finset.mem_image.mpr ⟨enc x, Finset.mem_image_of_mem _ hx, ?_⟩
  have h : ∃ y ∈ pre, enc y = enc x := ⟨x, hx, rfl⟩
  simp only [unpack, dif_pos h]
  apply (need_complete _ _ _ _).mpr
  intro z hz
  rw [← correct _ h.choose_spec.1 z hz, h.choose_spec.2, correct _ hx z hz]

end MPRD.LocalDispatch
