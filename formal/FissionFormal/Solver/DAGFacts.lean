import FissionFormal.Solver.RangeAnalysis
import FissionFormal.Solver.Cache

/-! A canonical scalar node is keyed by its typed materialization. Parent
transfers read cached children, never a recursive analysis of their trees. -/
namespace Fission.Solver.Word.DAG
open Foundation
variable {w : Nat}

structure Mode where
  known : Bool
  ranges : Bool
  deriving DecidableEq

structure Cell (w : Nat) where
  id : Nat
  facts : Product w

structure Store where
  mode : Mode
  next : Nat
  lookup : ∀ {w}, Expr w → Option (Cell w)
  keyAt : Nat → Option Key

def empty (m : Mode) : Store := ⟨m, 0, fun _ => none, fun _ => none⟩

abbrev Root := Σ n, Expr n

def children : Expr w → List Root
  | .lit _ | .var _ => []
  | .bin _ a b | .mixed _ a b | .cmp _ a b | .concat a b => [⟨_,a⟩, ⟨_,b⟩]
  | .slice a _ _ => [⟨_,a⟩]
  | .mux c a b => [⟨_,c⟩, ⟨_,a⟩, ⟨_,b⟩]

def Live (s : Store) (e : Expr w) (a : Cell w) : Prop :=
    e.valid ∧ a.id < s.next ∧ s.keyAt a.id = some e.key ∧
    (∀ c ∈ children e, ∃ b, s.lookup c.2 = some b ∧ b.id < a.id) ∧
    ∀ ρ, a.facts.contains (e.eval ρ)

/-- The forward and reverse maps agree on the entire allocated prefix.
Every edge points strictly backwards, even for repeated or shared children. -/
structure Sound (s : Store) : Prop where
  bound : s.next ≤ 2^32 - 1
  live : ∀ {n} {e : Expr n} {a}, s.lookup e = some a →
    Live s e a
  dense : ∀ i, i < s.next → ∃ (r : Root) (a : Cell r.1), s.lookup r.2 = some a ∧ a.id = i

theorem empty_sound (m : Mode) : Sound (empty m) := by
  constructor <;> simp [empty]

variable {s : Store}

theorem unique {e : Expr w} {a : Cell w} {v : Nat} {f : Expr v} {b : Cell v} (hs : Sound s)
    (ha : s.lookup e = some a) (hb : s.lookup f = some b) (same : a.id = b.id) :
    w = v ∧ HEq e f := by
  have h := (hs.live ha).2.2.1
  rw [same, (hs.live hb).2.2.1] at h
  exact key_injective (Option.some.inj h.symm)

/-- Missing child data denotes top. Insertion separately requires every
operand to be present, so this default cannot create a dangling edge. -/
def read (s : Store) (e : Expr w) : Product w :=
  match s.lookup e with
  | some a => a.facts
  | none => ⟨Bits.top w, .full⟩

theorem read_sound (hs : Sound s) (e : Expr w) (ρ : Env) :
    (read s e).contains (e.eval ρ) := by
  unfold read
  split
  · exact (hs.live (by assumption)).2.2.2.2 ρ
  · exact ⟨Bits.top_sound _, trivial⟩

def transfer (s : Store) : Expr w → Product w
  | .lit k => ⟨Bits.exactBits k, Range.point k⟩
  | .var _ => ⟨Bits.top _, .full⟩
  | .bin op l r => Product.binary s.mode.known op (read s l) (read s r)
  | .mixed op l r => Product.mixed s.mode.known op (read s l) (read s r)
  | .cmp op l r => Product.compare op (read s l) (read s r)
  | .concat l r =>
    let a := read s l
    let b := read s r
    ⟨a.bits.append b.bits, a.range.concat b.range⟩
  | .slice p i n =>
    let a := read s p
    ⟨a.bits.slice i n, a.range.extract i n⟩
  | .mux (u := m) (v := n) c l r => Product.choose (read s c)
      (Product.extend (max m n) (read s l)) (Product.extend (max m n) (read s r))

theorem transfer_sound (hs : Sound s) (e : Expr w) (ρ : Env) :
    (transfer s e).contains (e.eval ρ) := by
  cases e <;> simp only [transfer, Expr.eval]
  case lit => exact ⟨Bits.exact_sound _, Range.point_sound _⟩
  case var => exact ⟨Bits.top_sound _, trivial⟩
  case bin => exact Product.binary_sound _ (read_sound hs _ ρ) (read_sound hs _ ρ) _
  case mixed => exact Product.mixed_sound _ (read_sound hs _ ρ) (read_sound hs _ ρ) _
  case cmp => exact Product.compare_sound (read_sound hs _ ρ) (read_sound hs _ ρ) _
  case concat => exact ⟨Bits.append_sound (read_sound hs _ ρ).1 (read_sound hs _ ρ).1,
    Range.concat_sound (read_sound hs _ ρ).2 (read_sound hs _ ρ).2⟩
  case slice => exact ⟨Bits.slice_sound (read_sound hs _ ρ).1 _ _,
    Range.extract_sound (read_sound hs _ ρ).2 _ _⟩
  case mux =>
    exact Product.choose_sound (read_sound hs _ ρ)
      (Product.extend_sound (read_sound hs _ ρ) (Nat.le_max_left _ _))
      (Product.extend_sound (read_sound hs _ ρ) (Nat.le_max_right _ _))

/-- Only the joint mode performs reduction. Disabled components are
represented internally by top and never published to a consumer. -/
def finish (m : Mode) (p : Product w) : Product w :=
  if m.ranges then p.finish m.known
  else ⟨if m.known then p.bits else Bits.top w, .full⟩

theorem finish_sound (m : Mode) {p : Product w} {x : BitVec w} (h : p.contains x) :
    (finish m p).contains x := by
  unfold finish
  split
  · exact Product.finish_sound _ h
  split
  · exact ⟨h.1, trivial⟩
  · exact ⟨Bits.top_sound _, trivial⟩

def analysis (s : Store) : Analysis :=
  ⟨fun e => if s.mode.known then (s.lookup e).map (fun a => a.facts.bits.bounds) else none,
   fun e => if s.mode.ranges then (s.lookup e).map (fun a => a.facts.range) else none⟩

theorem analysis_sound (hs : Sound s) : (analysis s).Sound := by
  constructor
  · intro n x k hk ρ
    simp only [analysis] at hk
    split at hk <;> try contradiction
    obtain ⟨a, hit, rfl⟩ := Option.map_eq_some_iff.mp hk
    exact Bits.bounds_sound ((hs.live hit).2.2.2.2 ρ).1
      (wordWidth_iff.mp (width_valid (hs.live hit).1)).1
  · intro n x r hr ρ
    simp only [analysis] at hr
    split at hr <;> try contradiction
    obtain ⟨a, hit, rfl⟩ := Option.map_eq_some_iff.mp hr
    exact ((hs.live hit).2.2.2.2 ρ).2

end Fission.Solver.Word.DAG
