import FissionFormal.Foundation.BitVector

/-!
# First structural rules of simplify_add, simplify_sub and simplify_xor

A DAG snapshot supplies stable IDs, sorts, purity and literal information.
For other nodes an environment supplies arbitrary values, shared by ID.
This models the initial local matches only. A miss lets later rules run.
-/

namespace Fission.Solver
open Foundation

structure Node where
  pureBV : Bool
  bvWidth : Option Nat  -- none for other sorts
  literal : Option (Nat × Raw)  -- size from DagOp::Const, independent of the sort

abbrev Dag := Nat → Node
abbrev Env := Nat → Raw

inductive Op where
  | add | sub | xor
  deriving DecidableEq, Repr

def Op.eval {w : Nat} (op : Op) (x y : BitVec w) : BitVec w :=
  match op with
  | .add => x + y
  | .sub => x - y
  | .xor => x ^^^ y

def value (d : Dag) (ρ : Env) (w i : Nat) : BitVec w :=
  match (d i).literal with
  | some (_, x) => x.setWidth w
  | none => (ρ i).setWidth w

def pureWidth (d : Dag) (i : Nat) : Option Nat :=
  match (d i).bvWidth with
  | some w => if (d i).pureBV && wordWidth w then some w else none
  | none => none

def constValue (d : Dag) (w i : Nat) : Option Raw :=
  match (d i).literal with
  | some (size, x) => if wordWidth size && size == w then some (masked size x) else none
  | none => none

inductive Recipe where
  | existing (id : Nat)
  | const (width : Nat) (payload : Raw)
  deriving DecidableEq, Repr

def Recipe.width (d : Dag) : Recipe → Option Nat
  | .existing i => pureWidth d i
  | .const w _ => some w

def Recipe.eval (d : Dag) (ρ : Env) (w : Nat) : Recipe → BitVec w
  | .existing i => value d ρ w i
  | .const _ x => x.setWidth w

inductive Rule where
  | addFold | addZeroLeft | addZeroRight
  | subFold | subZeroRight | subSelf
  | xorFold | xorZeroLeft | xorZeroRight | xorSelf
  deriving DecidableEq, Repr

abbrev Hit := Rule × Recipe

def foldRule : Op → Rule
  | .add => .addFold
  | .sub => .subFold
  | .xor => .xorFold

def identities (d : Dag) (op : Op) (w a b : Nat) : Option Hit :=
  match op with
  | .add =>
    if constValue d w a = some 0 then some (.addZeroLeft, .existing b)
    else if constValue d w b = some 0 then some (.addZeroRight, .existing a)
    else none
  | .sub =>
    if constValue d w b = some 0 then some (.subZeroRight, .existing a)
    else if a = b then some (.subSelf, .const w 0)
    else none
  | .xor =>
    if constValue d w a = some 0 then some (.xorZeroLeft, .existing b)
    else if constValue d w b = some 0 then some (.xorZeroRight, .existing a)
    else if a = b then some (.xorSelf, .const w 0)
    else none

def localRewrite (d : Dag) (op : Op) (a b : Nat) : Option Hit :=
  match pureWidth d a with
  | none => none
  | some w =>
    if pureWidth d b = some w then
      match constValue d w a, constValue d w b with
      | some x, some y => some (foldRule op, .const w (masked w (op.eval x y)))
      | _, _ => identities d op w a b
    else none

variable {d : Dag} {w a b i : Nat} {op : Op} {hit : Hit}

theorem pureWidth_iff : pureWidth d i = some w ↔
    (d i).bvWidth = some w ∧ (d i).pureBV = true ∧ 1 ≤ w ∧ w ≤ 64 := by
  unfold pureWidth
  split
  · split <;> simp_all [wordWidth] <;> grind
  · simp_all

theorem literal_value {x : Raw} (h : constValue d w i = some x) (ρ : Env) :
    value d ρ w i = x.setWidth w := by
  unfold constValue at h
  split at h
  next n raw hi =>
    split at h
    next hn =>
      simp [wordWidth] at hn
      obtain ⟨⟨_, hw⟩, rfl⟩ := hn
      cases h
      simp [value, hi, masked_low hw]
    · contradiction
  · contradiction

theorem literal_zero (h : constValue d w i = some 0) (ρ : Env) :
    value d ρ w i = 0 := by
  rw [literal_value h]
  simp

theorem fold_sound (op : Op) (hw : w ≤ 64) (x y : Raw) :
    (masked w (op.eval x y)).setWidth w = op.eval (x.setWidth w) (y.setWidth w) := by
  cases op with
  | add => exact (wrap_arithmetic hw x y).1
  | sub => exact (wrap_arithmetic hw x y).2.1
  | xor => exact (masked_low hw _).trans (low_bitwise x y).2.2

/-- The stored bits of a newly emitted constant are already canonical. -/
def Recipe.canonical : Recipe → Prop
  | .existing _ => True
  | .const w x => masked w x = x

def Preserves (d : Dag) (op : Op) (w a b : Nat) (r : Recipe) : Prop :=
  r.width d = some w ∧ r.canonical ∧
  ∀ ρ, r.eval d ρ w = op.eval (value d ρ w a) (value d ρ w b)

theorem identities_sound (ha : pureWidth d a = some w) (hb : pureWidth d b = some w)
    (h : identities d op w a b = some hit) : Preserves d op w a b hit.2 := by
  cases op <;> unfold identities at h <;> simp only at h <;>
    repeat' split at h
  all_goals cases h
  all_goals
    first
    | rename_i hz
      simp [Preserves, Recipe.width, Recipe.canonical, Recipe.eval, Op.eval, literal_zero hz, *]
    | subst b
      simp [Preserves, Recipe.width, Recipe.canonical, Recipe.eval, masked, Op.eval]

/-- Every successful match has two pure operands of the same valid width
and preserves both the result width and value under every environment. -/
theorem localRewrite_sound (h : localRewrite d op a b = some hit) :
    ∃ w, 1 ≤ w ∧ w ≤ 64 ∧ pureWidth d a = some w ∧ pureWidth d b = some w ∧
      Preserves d op w a b hit.2 := by
  unfold localRewrite at h
  split at h
  · contradiction
  next w ha =>
    split at h
    next hb =>
      obtain ⟨_, _, lo, hi⟩ := pureWidth_iff.mp ha
      refine ⟨w, lo, hi, ha, hb, ?_⟩
      split at h
      next x y hx hy =>
        cases h
        refine ⟨rfl, ?_, fun ρ => ?_⟩
        · simp [Recipe.canonical, masked, BitVec.and_assoc]
        rw [literal_value hx, literal_value hy]
        exact fold_sound op hi x y
      all_goals exact identities_sound ha hb h
    · contradiction

theorem reject_widths (bad : ∀ w, pureWidth d a = some w → pureWidth d b ≠ some w) :
    localRewrite d op a b = none := by
  cases h : localRewrite d op a b with
  | none => rfl
  | some hit =>
    obtain ⟨w, _, _, ha, hb, _⟩ := localRewrite_sound h
    exact (bad w ha hb).elim

end Fission.Solver
