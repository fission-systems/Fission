import FissionFormal.Solver.EquationForm

namespace Fission.Solver.Word.Equation
variable {w n k : Nat} {ts : Terms w}

/-- The greatest common two-adic exponent up to the width. -/
def divides (ts : Terms w) (k : Nat) : Bool :=
  ts.all fun t => decide (2^k ∣ t.2.toNat)

theorem divides_iff : divides ts k ↔ ∀ t ∈ ts, 2^k ∣ t.2.toNat := by
  simp [divides]

def common (ts : Terms w) : Nat → Nat
  | 0 => 0
  | k+1 => if divides ts (k+1) then k+1 else common ts k

theorem common_spec (ts : Terms w) (limit : Nat) :
    common ts limit ≤ limit ∧ divides ts (common ts limit) ∧
    ∀ i ≤ limit, divides ts i → i ≤ common ts limit := by
  induction limit with
  | zero => simp [common, divides_iff]
  | succ m ih =>
    rw [common]
    split
    · exact ⟨Nat.le_refl _, ‹_›, fun _ h _ => h⟩
    · refine ⟨by omega, ih.2.1, ?_⟩
      intro i hi hd
      have : i ≠ m+1 := by rintro rfl; contradiction
      exact ih.2.2 i (by omega) hd

theorem common_lt (ts : Terms w) (hne : ∃ t ∈ ts, t.2 ≠ 0) :
    common ts w < w := by
  obtain ⟨t,ht,hn⟩ := hne
  have spec := common_spec ts w
  apply Nat.lt_of_le_of_ne spec.1
  intro he
  have hd := divides_iff.mp spec.2.1 t ht
  rw [he] at hd
  exact hn (BitVec.eq_of_toNat_eq (Nat.eq_zero_of_dvd_of_lt hd t.2.isLt))

def low (n : Nat) (e : Expr w) : Expr n :=
  if h : w = n then h ▸ e else .slice e 0 n

theorem low_eval (ρ : Env) (e : Expr w) (hn : n ≤ w) :
    (low n e).eval ρ = (e.eval ρ).setWidth n := by
  unfold low
  split
  · subst n; simp
  · exact (BitVec.setWidth_eq_extractLsb' hn).symm

def divideTerms (n k : Nat) (ts : Terms w) : Terms n :=
  ts.map fun t => (low n t.1, down n k t.2)

theorem divide_total (ρ : Env) (h : k+n = w) (hd : divides ts k) :
    up w k (total ρ (divideTerms n k ts)) = total ρ ts := by
  induction ts with
  | nil => simp [total, divideTerms, up]
  | cons t ts ih =>
    rcases t with ⟨e,a⟩
    have ht := divides_iff.mp hd
    have ha := ht (e,a) (by simp)
    have hs := (divides_iff (ts := ts) (k := k)).mpr
      (fun t ht' => ht t (List.mem_cons_of_mem _ ht'))
    rw [show divideTerms n k ((e,a)::ts) = (low n e, down n k a)::divideTerms n k ts from rfl,
      total, up_add h, ih hs, low_eval ρ e (by omega), up_mul h, recover a h ha, total]

def divide (n k : Nat) (f : Form w) : Form n :=
  ⟨down n k f.c, divideTerms n k f.ts⟩

theorem divide_iff (ρ : Env) (f : Form w) (h : k+n = w) (hd : divides f.ts k) :
    f.value ρ = 0 ↔ 2^k ∣ f.c.toNat ∧ (divide n k f).value ρ = 0 := by
  have ht := divide_total ρ h hd
  have necessary (hz : f.value ρ = 0) : 2^k ∣ f.c.toNat := by
    let z := total ρ (divideTerms n k f.ts)
    have eq : up w k (-z) + total ρ f.ts = 0 := by
      rw [← ht, ← up_add h]
      exact (up_zero_iff h _).mpr (by unfold z; grind)
    have he : f.c = up w k (-z) := by unfold Form.value at hz; grind
    rw [he, up_toNat h]
    exact Nat.dvd_mul_right _ _
  have scale (hc : 2^k ∣ f.c.toNat) : up w k ((divide n k f).value ρ) = f.value ρ := by
    rw [Form.value, divide, up_add h, recover f.c h hc, ht]
    rfl
  constructor
  · intro hz
    exact ⟨necessary hz, (up_zero_iff h _).mp ((scale (necessary hz)).trans hz)⟩
  · rintro ⟨hc,hz⟩
    exact (scale hc).symm.trans ((up_zero_iff h _).mpr hz)

/-- If any coefficient survives, maximal division exposes an odd pivot. -/
theorem has_odd (h : k+n = w) (hk : common ts w = k) (hn : 0 < n) :
    ∃ t ∈ divideTerms n k ts, odd t.2 := by
  have spec := common_spec ts w
  rw [hk] at spec
  apply Classical.byContradiction
  intro no
  suffices divides ts (k+1) by have := spec.2.2 (k+1) (by omega) this; omega
  apply divides_iff.mpr
  intro t ht
  have mem : (low n t.1, down n k t.2) ∈ divideTerms n k ts :=
    List.mem_map.mpr ⟨t,ht,rfl⟩
  have he : ¬ odd (down n k t.2) := fun ho => no ⟨_,mem,ho⟩
  unfold odd at he
  have even : 2 ∣ (down n k t.2).toNat := Nat.dvd_of_mod_eq_zero (by omega)
  have eq := up_toNat h (down n k t.2)
  rw [recover t.2 h (divides_iff.mp spec.2.1 t ht)] at eq
  rw [eq, Nat.pow_succ]
  exact Nat.mul_dvd_mul_left _ even

end Fission.Solver.Word.Equation
