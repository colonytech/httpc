import Lean

namespace Httpc

-- Packed Z/12 and the two residue rails have identical retained state.
theorem crt12 (x : Fin 12) :
    (4 * (x.val % 3) + 9 * (x.val % 4)) % 12 = x.val := by
  omega

def gate (c a b : Nat) (v : Fin 12) (s : Nat → Fin 12) : Nat → Fin 12 :=
  fun i => if s c = v then if i = a then s b else if i = b then s a else s i else s i

theorem gate_involutive (c a b : Nat) (v : Fin 12) (s : Nat → Fin 12)
    (hc : c ≠ a) (hd : c ≠ b) (hab : a ≠ b) :
    gate c a b v (gate c a b v s) = s := by
  have ctrl : gate c a b v s c = s c := by simp [gate, hc, hd]
  funext i
  by_cases h : s c = v
  · by_cases ha : i = a
    · subst i
      simp [gate, h, hc, hd, Ne.symm hab]
    · by_cases hb : i = b
      · subst i
        simp [gate, h, hc, hd, Ne.symm hab]
      · simp [gate, h, hc, hd, ha, hb]
  · simp [gate, h]

def project (s : Nat → Fin 12) : Nat → Nat × Nat :=
  fun i => ((s i).val % 3, (s i).val % 4)

def railGate (c a b : Nat) (v : Fin 12) (s : Nat → Nat × Nat) : Nat → Nat × Nat :=
  fun i => if s c = (v.val % 3, v.val % 4) then
    if i = a then s b else if i = b then s a else s i else s i

theorem project_gate (c a b : Nat) (v : Fin 12) (s : Nat → Fin 12) :
    project (gate c a b v s) = railGate c a b v (project s) := by
  have same : project s c = (v.val % 3, v.val % 4) ↔ s c = v := by
    constructor
    · intro h
      have h₃ := congrArg Prod.fst h
      have h₄ := congrArg Prod.snd h
      have h₃' : (s c).val % 3 = v.val % 3 := h₃
      have h₄' : (s c).val % 4 = v.val % 4 := h₄
      apply Fin.ext
      have hs := crt12 (s c)
      have hv := crt12 v
      rw [h₃', h₄', hv] at hs
      exact hs.symm
    · intro h
      simp [project, h]
  funext i
  by_cases h : s c = v
  · have hr : ((s c).val % 3, (s c).val % 4) = (v.val % 3, v.val % 4) := same.mpr h
    by_cases ha : i = a <;> by_cases hb : i = b <;> by_cases hba : b = a <;>
      simp [project, gate, railGate, h, ha, hb, hba] at *
  · have hr : ((s c).val % 3, (s c).val % 4) ≠ (v.val % 3, v.val % 4) := fun hh => h (same.mp hh)
    simp only [project, gate, railGate, h, hr, ite_false]

def run {S : Type} : List (S → S) → S → S
  | [], x => x
  | g :: gs, x => run gs (g x)

theorem run_append {S : Type} (xs ys : List (S → S)) (x : S) :
    run (xs ++ ys) x = run ys (run xs x) := by
  induction xs generalizing x with
  | nil => rfl
  | cons g gs ih => exact ih (g x)

theorem reverse_run {S : Type} (gs : List (S → S)) (x : S)
    (h : ∀ g ∈ gs, ∀ y, g (g y) = y) :
    run gs.reverse (run gs x) = x := by
  induction gs generalizing x with
  | nil => rfl
  | cons g gs ih =>
    have hg := h g (by simp) x
    have ht : ∀ f ∈ gs, ∀ y, f (f y) = y := by
      intro f hf y
      exact h f (by simp [hf]) y
    simp only [List.reverse_cons, run, run_append]
    rw [ih (g x) ht]
    exact hg

theorem output_unique {S : Type} (gs : List (S → S)) (x y : S)
    (h : ∀ g ∈ gs, ∀ z, g (g z) = z)
    (hy : run gs.reverse y = x) : y = run gs x := by
  have hr : ∀ g ∈ gs.reverse, ∀ z, g (g z) = z := by
    intro g hg z
    exact h g (by simpa using hg) z
  have hh := reverse_run gs.reverse y hr
  simpa [hy] using hh.symm

#print axioms project_gate
#print axioms output_unique
#print axioms crt12
#print axioms gate_involutive
#print axioms reverse_run
end Httpc
