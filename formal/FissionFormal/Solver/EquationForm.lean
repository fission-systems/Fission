import FissionFormal.Solver.EquationWord

/-! Same-width affine shells over typed words. An atom can be any
expression, including a nonlinear product that shares variables with others. -/
namespace Fission.Solver.Word.Equation
variable {w : Nat}

abbrev Term (w : Nat) := Expr w × BitVec w
abbrev Terms (w : Nat) := List (Term w)

def total (ρ : Env) : Terms w → BitVec w
  | [] => 0
  | (e,a)::ts => a * e.eval ρ + total ρ ts

structure Form (w : Nat) where
  c : BitVec w
  ts : Terms w

def Form.value (ρ : Env) (f : Form w) := f.c + total ρ f.ts

def insert (e : Expr w) (a : BitVec w) : Terms w → Terms w
  | [] => if a = 0 then [] else [(e,a)]
  | (t,b)::ts =>
    if e = t then (if a+b = 0 then ts else (e,a+b)::ts)
    else (t,b)::insert e a ts

theorem insert_sound (ρ : Env) (e : Expr w) (a : BitVec w) (ts : Terms w) :
    total ρ (insert e a ts) = a * e.eval ρ + total ρ ts := by
  induction ts with
  | nil => simp only [insert]; split <;> simp_all [total]
  | cons t ts ih =>
    rcases t with ⟨x,b⟩
    rw [insert]
    split
    · subst x
      split <;> simp only [total] <;> grind
    · simp only [total, ih]
      grind

def accumulate (s : BitVec w) (acc : Terms w) : Terms w → Terms w
  | [] => acc
  | (e,a)::ts => accumulate s (insert e (s*a) acc) ts

theorem accumulate_sound (ρ : Env) (s : BitVec w) (acc ts : Terms w) :
    total ρ (accumulate s acc ts) = total ρ acc + s * total ρ ts := by
  induction ts generalizing acc with
  | nil => simp [accumulate, total]
  | cons t ts ih =>
    rcases t with ⟨e,a⟩
    rw [accumulate, ih, insert_sound, total]
    grind

def combine (f g : Form w) (s : BitVec w) : Form w :=
  ⟨f.c + s*g.c, accumulate s f.ts g.ts⟩

theorem combine_sound (ρ : Env) (f g : Form w) (s : BitVec w) :
    (combine f g s).value ρ = f.value ρ + s * g.value ρ := by
  simp only [Form.value, combine, accumulate_sound]
  grind

def atom (e : Expr w) : Form w := ⟨0,[(e,1)]⟩

theorem atom_sound (ρ : Env) (e : Expr w) : (atom e).value ρ = e.eval ρ := by
  simp [Form.value, atom, total]

def shell (op : Bin) (x y : Expr w) (f g : Form w) : Form w :=
  match op with
  | .add => combine f g 1
  | .sub => combine f g (-1)
  | .mul =>
    match x.literal, y.literal with
    | some a, _ => combine ⟨0,[]⟩ g a
    | _, some b => combine ⟨0,[]⟩ f b
    | _, _ => atom (.bin op x y)
  | _ => atom (.bin op x y)

theorem shell_sound (ρ : Env) (op : Bin) (x y : Expr w) {f g : Form w}
    (hx : f.value ρ = x.eval ρ) (hy : g.value ρ = y.eval ρ) :
    (shell op x y f g).value ρ = op.eval (x.eval ρ) (y.eval ρ) := by
  cases op <;> simp only [shell, combine_sound, hx, hy, atom_sound, Expr.eval, Bin.eval]
  case mul =>
    split
    · rename_i h
      rw [combine_sound, hy, literal_spec h]
      simp [Form.value, total, Expr.eval]
    · rename_i h _
      rw [combine_sound, hx, literal_spec h]
      simp [Form.value, total, Expr.eval, BitVec.mul_comm]
    · exact atom_sound _ _
  all_goals grind

def form {w : Nat} (e : Expr w) : Form w :=
  match e with
  | .lit a => ⟨a,[]⟩
  | .bin op x y => shell op x y (form x) (form y)
  | _ => atom e

theorem form_sound (ρ : Env) (e : Expr w) : (form e).value ρ = e.eval ρ := by
  induction e <;> simp only [form]
  case bin l r => exact shell_sound ρ _ _ _ l r
  case lit => simp [Form.value, total, Expr.eval]
  all_goals exact atom_sound _ _

def normalize (x y : Expr w) := combine (form x) (form y) (-1)

theorem normalize_iff (ρ : Env) (x y : Expr w) :
    (normalize x y).value ρ = 0 ↔ x.eval ρ = y.eval ρ := by
  rw [normalize, combine_sound, form_sound, form_sound]
  grind

end Fission.Solver.Word.Equation
