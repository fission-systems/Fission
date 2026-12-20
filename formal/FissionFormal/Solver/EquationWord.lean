import FissionFormal.Solver.Word

/-! Arithmetic behind equations.rs. All words are residues. The term
width w and the reduced width n are related by k + n = w. -/
namespace Fission.Solver.Word.Equation
variable {w n k : Nat}

def odd (a : BitVec w) := a.toNat % 2 = 1

def newton (a : BitVec w) : Nat → BitVec w
  | 0 => 1
  | j+1 =>
    let b := newton a j
    b * (2 - a*b)

theorem newton_error {a : BitVec w} (ha : odd a) (j : Nat) :
    ∃ d : BitVec w, 1 - a * newton a j = BitVec.ofNat w (2^(2^j)) * d := by
  induction j with
  | zero =>
    have h := Nat.mod_add_div a.toNat 2
    rw [ha] at h
    have e := congrArg (BitVec.ofNat w) h
    simp only [BitVec.ofNat_add, BitVec.ofNat_mul, BitVec.ofNat_toNat, BitVec.setWidth_eq] at e
    refine ⟨-BitVec.ofNat w (a.toNat / 2), ?_⟩
    change 1 - a * 1 = 2 * _
    change 1 + 2 * BitVec.ofNat w (a.toNat / 2) = a at e
    grind
  | succ j ih =>
    obtain ⟨d,hd⟩ := ih
    refine ⟨d*d, ?_⟩
    rw [newton, Nat.pow_succ 2 j, Nat.mul_two, Nat.pow_add, BitVec.ofNat_mul]
    rw [show 1 - a * (newton a j * (2 - a * newton a j)) =
      (1 - a * newton a j) * (1 - a * newton a j) by grind, hd]
    grind

theorem inverse_sound {a : BitVec w} (hw : w ≤ 64) (ha : odd a) :
    a * newton a 6 = 1 := by
  obtain ⟨d,hd⟩ := newton_error ha 6
  have z : BitVec.ofNat w (2^(2^6)) = 0 := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ofNat]
    exact Nat.mod_eq_zero_of_dvd (Nat.pow_dvd_pow 2 hw)
  rw [z] at hd
  grind

def up (w k : Nat) (x : BitVec n) := BitVec.ofNat w (2^k * x.toNat)
def down (n k : Nat) (x : BitVec w) := BitVec.ofNat n (x.toNat / 2^k)

theorem up_nat (h : k+n = w) (z : Nat) :
    up w k (BitVec.ofNat n z) = BitVec.ofNat w (2^k*z) := by
  subst w
  apply BitVec.eq_of_toNat_eq
  simp only [up, BitVec.toNat_ofNat, Nat.pow_add, Nat.mul_mod_mul_left, Nat.mod_mod]

theorem up_toNat (h : k+n = w) (x : BitVec n) :
    (up w k x).toNat = 2^k * x.toNat := by
  subst w
  rw [up, BitVec.toNat_ofNat, Nat.pow_add, Nat.mul_mod_mul_left, Nat.mod_eq_of_lt x.isLt]

theorem recover (x : BitVec w) (h : k+n = w) (hx : 2^k ∣ x.toNat) :
    up w k (down n k x) = x := by
  rw [down, up_nat h, Nat.mul_div_cancel' hx, BitVec.ofNat_toNat, BitVec.setWidth_eq]

theorem up_add (h : k+n = w) (x y : BitVec n) :
    up w k (x+y) = up w k x + up w k y := by
  have e : BitVec.ofNat n (x.toNat+y.toNat) = x+y := by
    rw [BitVec.ofNat_add, BitVec.ofNat_toNat, BitVec.ofNat_toNat, BitVec.setWidth_eq,
      BitVec.setWidth_eq]
  rw [← e, up_nat h, Nat.mul_add, BitVec.ofNat_add]
  rfl

theorem up_mul (h : k+n = w) (a : BitVec n) (x : BitVec w) :
    up w k (a * x.setWidth n) = up w k a * x := by
  have e : BitVec.ofNat n (a.toNat*x.toNat) = a * x.setWidth n := by
    rw [BitVec.ofNat_mul, BitVec.ofNat_toNat, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  rw [← e, up_nat h, ← Nat.mul_assoc, BitVec.ofNat_mul, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  rfl

theorem up_zero_iff (h : k+n = w) (x : BitVec n) : up w k x = 0 ↔ x = 0 := by
  have ht := up_toNat h x
  constructor
  · intro he
    rw [he] at ht
    apply BitVec.eq_of_toNat_eq
    change 0 = 2^k * x.toNat at ht
    exact (Nat.mul_eq_zero.mp ht.symm).resolve_left (Nat.ne_of_gt (Nat.two_pow_pos k))
  · rintro rfl
    simp [up]

/-- Every choice of the high k bits gives a model of the same low constraint. -/
theorem free_high (h : k+n = w) (lo : BitVec n) (hi : BitVec k) :
    (BitVec.ofNat w (hi.toNat * 2^n + lo.toNat)).setWidth n = lo := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_setWidth, BitVec.toNat_ofNat, Nat.mod_mod_of_dvd _
    (Nat.pow_dvd_pow 2 (by omega)), Nat.mul_comm hi.toNat, Nat.mul_add_mod, Nat.mod_eq_of_lt lo.isLt]

/-- A single reduced pivot constrains exactly one residue class. -/
theorem class_iff (h : k+n = w) (hn : n ≤ 64) (a b : BitVec n) (ha : odd a)
    (x : BitVec w) :
    up w k a * x + up w k b = 0 ↔ x.setWidth n = -(newton a 6) * b := by
  rw [← up_mul h, ← up_add h, up_zero_iff h]
  have := inverse_sound hn ha
  grind

theorem reconstruct (h : k+n = w) (hn : n ≤ 64) (a b : BitVec n) (ha : odd a)
    (hi : BitVec k) :
    up w k a * BitVec.ofNat w (hi.toNat * 2^n + (-(newton a 6) * b).toNat) + up w k b = 0 := by
  rw [class_iff h hn a b ha, free_high h]

end Fission.Solver.Word.Equation
