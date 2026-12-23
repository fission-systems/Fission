import FissionFormal.Solver.AIG

/-! The seven-AND full adder and low-bit ripple loop. The circuit is
expressed over Bit so that blast_sound applies to each output. -/
namespace Fission.Solver.AIG

def fullAdder (a b cin : Bit) : Bit × Bit :=
  let both := a.conj b
  let neither := a.neg.conj b.neg
  let different := both.neg.conj neither.neg
  let carried := different.conj cin
  let cleared := different.neg.conj cin.neg
  ((carried.neg.conj cleared.neg), (both.neg.conj carried.neg).neg)

theorem fullAdder_sound (a b c : Bit) (v : Values) :
    ((fullAdder a b c).1.eval v).toNat + 2 * ((fullAdder a b c).2.eval v).toNat =
    (a.eval v).toNat + (b.eval v).toNat + (c.eval v).toNat := by
  simp only [fullAdder, Bit.eval]
  cases a.eval v <;> cases b.eval v <;> cases c.eval v <;> rfl

/-- Natural value of the first n bits, with zero extension at missing bits. -/
def low (v : Values) (xs : List Bit) : Nat → Nat
  | 0 => 0
  | i + 1 => low v xs i + 2^i * ((bitAt xs i).eval v).toNat

def value (v : Values) : List Bit → Nat
  | [] => 0
  | a :: xs => (a.eval v).toNat + 2 * value v xs

theorem value_append (v : Values) (xs : List Bit) (b : Bit) :
    value v (xs ++ [b]) = value v xs + 2^xs.length * (b.eval v).toNat := by
  induction xs with
  | nil => simp [value]
  | cons x xs ih =>
    simp only [List.cons_append, value, ih, List.length_cons, Nat.pow_succ]
    rw [Nat.mul_comm (2 ^ xs.length) 2, Nat.mul_assoc]
    omega

def ripple (a b : List Bit) (cin : Bit) : Nat → List Bit × Bit
  | 0 => ([], cin)
  | i + 1 =>
    let (bits, c) := ripple a b cin i
    let (s, carry) := fullAdder (bitAt a i) (bitAt b i) c
    (bits ++ [s], carry)

@[simp] theorem ripple_length (a b : List Bit) (c : Bit) (n : Nat) :
    (ripple a b c n).1.length = n := by
  induction n <;> simp [ripple, *]

theorem ripple_exact (a b : List Bit) (cin : Bit) (n : Nat) (v : Values) :
    value v (ripple a b cin n).1 + 2^n * ((ripple a b cin n).2.eval v).toNat =
      low v a n + low v b n + (cin.eval v).toNat := by
  induction n with
  | zero => simp [ripple, low, value]
  | succ i ih =>
    have step := congrArg (fun k => 2^i * k)
      (fullAdder_sound (bitAt a i) (bitAt b i) (ripple a b cin i).2 v)
    simp only [Nat.mul_add, ← Nat.mul_assoc] at step
    simp only [ripple, value_append, ripple_length, low, Nat.pow_succ]
    omega

theorem value_lt (v : Values) (xs : List Bit) : value v xs < 2^xs.length := by
  induction xs with
  | nil => simp [value]
  | cons a xs ih =>
    simp only [value, List.length_cons, Nat.pow_succ]
    cases a.eval v <;> simp <;> omega

theorem ripple_mod (a b : List Bit) (cin : Bit) (v : Values) :
    let n := max a.length b.length
    value v (ripple a b cin n).1 =
      (low v a n + low v b n + (cin.eval v).toNat) % 2^n := by
  dsimp only
  have h := value_lt v (ripple a b cin (max a.length b.length)).1
  rw [ripple_length] at h
  rw [← ripple_exact, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt h]

end Fission.Solver.AIG
