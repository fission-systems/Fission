import FissionFormal.Solver.Masks

/-! Arithmetic transfers from known_bits.rs. The sets of possible bits
are Boolean characteristic functions, including the incoming carry or borrow. -/

namespace Fission.Solver.Word.Bits

variable {w : Nat} {a b a' b' : Bits w} {x y : BitVec w}

abbrev Choices := Bool → Bool

def choices (a : Bits w) (i : Nat) : Choices :=
  fun bit => if bit then !a.zeros.getLsbD i else !a.ones.getLsbD i

def image (f : Bool → Bool → Bool → Bool) (p q r : Choices) : Choices :=
  fun z => decide (∃ x y c, p x ∧ q y ∧ r c ∧ f x y c = z)

theorem image_mem {p q r : Choices} {x y c : Bool} (f : Bool → Bool → Bool → Bool)
    (hx : p x) (hy : q y) (hc : r c) : image f p q r (f x y c) := by
  exact decide_eq_true ⟨x,y,c,hx,hy,hc,rfl⟩

def nextBit (sub x y c : Bool) : Bool :=
  if sub then (!x && (y || c)) || (y && c)
  else (x && y) || (c && (x ^^ y))

/-- Materialize each two-element set before propagating it to the next bit. -/
def cached (f : Choices) : Choices :=
  let lo := f false
  let hi := f true
  fun b => if b then hi else lo

theorem cached_eq (f : Choices) : cached f = f := by
  funext b
  cases b <;> rfl

def incoming (sub : Bool) (a b : Bits w) : Nat → Choices
  | 0 => Bool.not
  | i+1 => cached (image (nextBit sub) (choices a i) (choices b i) (incoming sub a b i))

def result (sub : Bool) (a b : Bits w) (i : Nat) : Choices :=
  image (fun u v c => u ^^ v ^^ c) (choices a i) (choices b i) (incoming sub a b i)

def pack (f : Nat → Bool) : (n : Nat) → BitVec n
  | 0 => 0
  | n+1 => BitVec.cons (f n) (pack f n)

@[simp] theorem pack_bit (f : Nat → Bool) (i : Nat) (hi : i < w) :
    (pack f w)[i] = f i := by
  induction w with
  | zero => omega
  | succ n ih =>
    rw [pack, BitVec.getElem_cons]
    split
    · subst i; rfl
    · exact ih _

def ripple (sub : Bool) (a b : Bits w) : Bits w :=
  ⟨pack (fun i => !(result sub a b i true)) w, pack (fun i => !(result sub a b i false)) w⟩

theorem choice_mem (h : a.contains x) (i : Nat) : choices a i (x.getLsbD i) := by
  have := point h i
  unfold choices
  grind

/-- The complement of a borrow is the carry into x + ~y + 1. -/
def concrete (sub : Bool) (x y : BitVec w) (i : Nat) : Bool :=
  if sub then !(BitVec.carry i x (~~~y) true) else BitVec.carry i x y false

theorem step (sub : Bool) (hi : i < w) :
    concrete sub x y (i+1) = nextBit sub (x.getLsbD i) (y.getLsbD i) (concrete sub x y i) := by
  cases sub <;> simp only [concrete, nextBit, Bool.false_eq_true, ite_false, ite_true,
    BitVec.carry_succ, BitVec.getLsbD_eq_getElem hi, BitVec.getElem_not, Bool.atLeastTwo] <;> grind

theorem incoming_mem (hx : a.contains x) (hy : b.contains y) (sub : Bool) (hi : i ≤ w) :
    incoming sub a b i (concrete sub x y i) := by
  induction i with
  | zero => simp [incoming, concrete]
  | succ i ih =>
    rw [step sub (by omega : i < w), incoming, cached_eq]
    exact image_mem _ (choice_mem hx _) (choice_mem hy _) (ih (by omega))

def arith (sub : Bool) (x y : BitVec w) := if sub then x - y else x + y

theorem arith_bit (sub : Bool) (hi : i < w) :
    (arith sub x y)[i] = (x.getLsbD i ^^ y.getLsbD i ^^ concrete sub x y i) := by
  rw [BitVec.getLsbD_eq_getElem hi, BitVec.getLsbD_eq_getElem hi]
  cases sub
  · simp [arith, concrete, BitVec.getElem_add]
  · have he : x - y = x + ~~~y + (BitVec.ofBool true).setWidth w := by
      rw [BitVec.sub_eq_add_neg, BitVec.neg_eq_not_add, BitVec.add_assoc]
      simp [BitVec.ofNat_eq_ofNat]
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_setWidth]
      rfl
    simp only [arith, ite_true, he, BitVec.getElem_add_add_bool, BitVec.getElem_not, concrete]
    grind

theorem ripple_sound (hx : a.contains x) (hy : b.contains y) (sub : Bool) :
    (ripple sub a b).contains (arith sub x y) := by
  intro i hi
  have hr : result sub a b i (arith sub x y)[i] := by
    rw [arith_bit sub hi]
    exact image_mem (fun u v c => u ^^ v ^^ c) (choice_mem hx _) (choice_mem hy _)
      (incoming_mem hx hy sub (by omega))
  simp only [ripple, pack_bit]
  grind

def Included (p q : Choices) := ∀ z, p z = true → q z = true

theorem image_mono {p q r p' q' r' : Choices} (f : Bool → Bool → Bool → Bool)
    (hp : Included p p') (hq : Included q q') (hr : Included r r') :
    Included (image f p q r) (image f p' q' r') := by
  intro z hz
  obtain ⟨x,y,c,hx,hy,hc,h⟩ := of_decide_eq_true hz
  exact decide_eq_true ⟨x,y,c,hp _ hx,hq _ hy,hr _ hc,h⟩

theorem choices_mono (h : a.Refines a') (hi : i < w) :
    Included (choices a i) (choices a' i) := by
  specialize h i hi
  intro z
  simp only [choices, BitVec.getLsbD_eq_getElem hi]
  grind

theorem ripple_mono (ha : a.Refines a') (hb : b.Refines b') (sub : Bool) :
    (ripple sub a b).Refines (ripple sub a' b') := by
  have h : ∀ i, i ≤ w → Included (incoming sub a b i) (incoming sub a' b' i) := by
    intro i hi
    induction i with
    | zero => exact fun _ e => e
    | succ i ih =>
      simp only [incoming, cached_eq]
      exact image_mono _ (choices_mono ha hi) (choices_mono hb hi) (ih (by omega))
  intro i hi
  have hm : Included (result sub a b i) (result sub a' b' i) :=
    image_mono _ (choices_mono ha hi) (choices_mono hb hi) (h i (by omega))
  have hf := hm false
  have ht := hm true
  simp only [ripple, pack_bit]
  grind


/-- Count the contiguous low run, stopping permanently at the first gap. -/
def prefixZeros (z : BitVec w) : Nat → Nat
  | 0 => 0
  | n+1 => let k := prefixZeros z n
           if k = n ∧ z.getLsbD n then n+1 else k

theorem prefix_spec (z : BitVec w) (n : Nat) :
    prefixZeros z n ≤ n ∧
    ∀ k, k ≤ prefixZeros z n ↔ k ≤ n ∧ ∀ j, j < k → z.getLsbD j = true := by
  induction n with
  | zero => simp [prefixZeros]
  | succ n ih =>
    rw [prefixZeros]
    split
    · rename_i h
      have hall := ((ih.2 n).mp (by omega)).2
      exact ⟨by omega, fun k => ⟨fun hk => ⟨hk, fun j hj => by
        by_cases he : j = n
        · exact he.symm ▸ h.2
        · exact hall j (by omega)⟩, fun hk => hk.1⟩⟩
    · rename_i h
      refine ⟨by omega, fun k => ?_⟩
      rw [ih.2]
      constructor
      · exact fun e => ⟨by omega, e.2⟩
      · rintro ⟨hk,he⟩
        refine ⟨?_, he⟩
        by_cases hl : k ≤ n
        · exact hl
        have hn := (ih.2 n).mpr ⟨by omega, fun i hi => he i (by omega)⟩
        exact False.elim (h ⟨by omega, he n (by omega)⟩)

def trailing (a : Bits w) := prefixZeros a.zeros w

theorem trailing_mono (h : a.Refines b) : b.trailing ≤ a.trailing := by
  obtain ⟨hle, hall⟩ := ((prefix_spec b.zeros w).2 b.trailing).mp (Nat.le_refl _)
  apply ((prefix_spec a.zeros w).2 b.trailing).mpr
  refine ⟨hle, fun j hj => ?_⟩
  have hw : j < w := by omega
  have hb := hall j hj
  rw [BitVec.getLsbD_eq_getElem hw] at hb ⊢
  exact (h j hw).1 hb

theorem trailing_dvd (hx : a.contains x) : 2^a.trailing ∣ x.toNat := by
  have hall := ((prefix_spec a.zeros w).2 a.trailing).mp (Nat.le_refl _)
  apply Nat.dvd_of_mod_eq_zero
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_mod_two_pow, BitVec.testBit_toNat]
  by_cases h : i < a.trailing
  · simp [(point hx i).1 (hall.2 i h)]
  · simp [h]

def product (a b : Bits w) : Bits w :=
  ⟨pack (fun i => decide (i < a.trailing + b.trailing)) w, 0⟩

theorem product_sound (hx : a.contains x) (hy : b.contains y) :
    (product a b).contains (x * y) := by
  have hd := Nat.mul_dvd_mul (trailing_dvd hx) (trailing_dvd hy)
  rw [← Nat.pow_add] at hd
  obtain ⟨k,hk⟩ := hd
  intro i hi
  simp only [product, pack_bit, decide_eq_true_eq]
  refine ⟨fun hz => ?_, by simp⟩
  rw [BitVec.getElem_eq_testBit_toNat, BitVec.toNat_mul, hk, Nat.testBit_mod_two_pow,
    Nat.testBit_two_pow_mul]
  simp [Nat.not_le_of_lt hz]

theorem product_mono (ha : a.Refines a') (hb : b.Refines b') :
    (product a b).Refines (product a' b') := by
  have := trailing_mono ha
  have := trailing_mono hb
  intro i hi
  simp [product]
  omega

end Fission.Solver.Word.Bits
