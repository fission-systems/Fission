import FissionFormal.PCode.Flow
import FissionFormal.Solver.Word

/-! Symbolic execution of a block. Some bytes of the start state depend on an
input `ρ`. The run keeps an expression for each value that may depend on it,
and one decision for each conditional branch on such a value. A path is the
decisions of one run and the state it ends in.

`paths_exact`: every input satisfies exactly one path of a block.
`trace_run`: that path ends where the concrete run of that input ends. -/

namespace Fission.PCode.Symbolic
open Execution Solver.Word
open Solver (Env)

/-- A value that is the same for every input, or an expression over the input. -/
inductive Sym (w : Nat) where
  | known (x : BitVec w)
  | expr (e : Expr w)

def Sym.toExpr : Sym w → Expr w
  | .known x => .lit x
  | .expr e => e

def Sym.isKnown : Sym w → Bool
  | .known _ => true
  | .expr _ => false

def Sym.eval (ρ : Env) (v : Sym w) : BitVec w := v.toExpr.eval ρ

/-- Apply an operation to values, or build its expression when one is symbolic. -/
def Sym.map₂ (f : BitVec u → BitVec u → BitVec w) (g : Expr u → Expr u → Expr w) :
    Sym u → Sym u → Sym w
  | .known x, .known y => .known (f x y)
  | x, y => .expr (g x.toExpr y.toExpr)

theorem map₂_eval {f : BitVec u → BitVec u → BitVec w} {g : Expr u → Expr u → Expr w}
    (h : ∀ x y, (g x y).eval ρ = f (x.eval ρ) (y.eval ρ)) (x y : Sym u) :
    (Sym.map₂ f g x y).eval ρ = f (x.eval ρ) (y.eval ρ) := by
  cases x <;> cases y <;> first | rfl | exact h ..

/-! ### Bytes and words -/

abbrev SState := Space → Nat → Sym 8

/-- The state that the input `ρ` gives. -/
def SState.at (σ : SState) (ρ : Env) : State := fun space i => (σ space i).eval ρ

/-- A state in which some bytes are inputs. `input` numbers them. -/
def begin (s : State) (input : Space → Nat → Option Nat) : SState := fun space i =>
  match input space i with
  | some k => .expr (.var k)
  | none => .known (s space i)

theorem begin_at (s : State) (input : Space → Nat → Option Nat) (ρ : Env) (space : Space) (i : Nat) :
    (begin s input).at ρ space i = ((input space i).map fun k => (ρ k).setWidth 8).getD (s space i) := by
  simp only [SState.at, begin]
  cases input space i <;> rfl

/-- The bytes of a word, least significant first. -/
abbrev SWord (n : Nat) := Fin n → Sym 8

def SWord.at (v : SWord n) (ρ : Env) : Word n := pack n fun i => (v i).eval ρ

def SWord.const (w : Word n) : SWord n := fun i => .known (unpack n w i)

theorem const_at (w : Word n) : (SWord.const w).at ρ = w := pack_unpack n w

def join : (n : Nat) → (Fin n → Expr 8) → Expr (8 * n)
  | 0, _ => .lit 0
  | n + 1, bytes => .concat (join n fun i => bytes i.succ) (bytes 0)

theorem join_eval (n : Nat) (bytes : Fin n → Expr 8) :
    (join n bytes).eval ρ = pack n fun i => (bytes i).eval ρ := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [join, Expr.eval, ih, pack]

/-- A word is symbolic when one of its bytes is. -/
def SWord.whole (v : SWord n) : Sym (8 * n) :=
  if ∀ i, (v i).isKnown then .known (v.at fun _ => 0) else .expr (join n fun i => (v i).toExpr)

theorem whole_eval (v : SWord n) (ρ : Env) : v.whole.eval ρ = v.at ρ := by
  unfold SWord.whole
  split
  · rename_i known
    show pack n _ = pack n _
    congr 1
    funext i
    have := known i
    cases h : v i with
    | known x => rfl
    | expr e => rw [h] at this; cases this
  · exact join_eval ..

/-- The bytes of a value. All of them are symbolic when it is. -/
def Sym.bytes : Sym (8 * n) → SWord n
  | .known w => .const w
  | .expr e => fun i => .expr (.slice e (8 * i.val) 8)

theorem unpack_slice (n : Nat) (w : Word n) (i : Fin n) :
    unpack n w i = w.extractLsb' (8 * i.val) 8 := by
  induction n with
  | zero => exact i.elim0
  | succ n ih =>
    cases i using Fin.cases with
    | zero => rfl
    | succ i =>
      simp only [unpack, Fin.cases_succ, ih]
      apply BitVec.eq_of_getLsbD_eq
      intro j hj
      have := i.isLt
      simp only [BitVec.getLsbD_extractLsb', Fin.val_succ]
      rw [show 8 + (8 * i.val + j) = 8 * (i.val + 1) + j by omega]
      simp only [hj, decide_true, Bool.true_and]
      rw [show decide (8 * i.val + j < 8 * n) = true by simp; omega, Bool.true_and]

theorem bytes_at (v : Sym (8 * n)) (ρ : Env) : v.bytes.at ρ = v.eval ρ := by
  cases v with
  | known w => exact const_at w
  | expr e =>
    show pack n (fun i => (e.eval ρ).extractLsb' (8 * i.val) 8) = e.eval ρ
    simp only [← unpack_slice, pack_unpack]

def sread (e : Endian) (σ : SState) (p : Loc) (n : Nat) : SWord n :=
  fun i => σ p.space (p.offset + (lane e i).val)

theorem sread_at : (sread e σ p n).at ρ = read e (σ.at ρ) p n := rfl

def swrite (e : Endian) (σ : SState) (p : Loc) (n : Nat) (v : SWord n) : SState :=
  fun space addr =>
    if h : space = p.space ∧ p.offset ≤ addr ∧ addr < p.offset + n then
      v (lane e ⟨addr - p.offset, by omega⟩)
    else σ space addr

theorem swrite_at (e : Endian) (σ : SState) (p : Loc) (n : Nat) (v : SWord n) (ρ : Env) :
    (swrite e σ p n v).at ρ = write e (σ.at ρ) p n (v.at ρ) := by
  funext space addr
  simp only [SState.at, swrite, write, SWord.at, unpack_pack]
  split <;> rfl

/-! ### Operations -/

/-- Whether a word is not zero, as one bit. -/
def nonzero (e : Expr w) : Expr 1 := .cmp .neq e (.lit 0)

theorem nonzero_eval (e : Expr w) (ρ : Env) :
    (nonzero e).eval ρ = BitVec.ofBool (e.eval ρ != 0) := rfl

def sign (e : Expr w) : Expr 1 := .slice e (w - 1) 1

theorem sign_eval (e : Expr w) (ρ : Env) : (sign e).eval ρ = BitVec.ofBool (e.eval ρ).msb := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  obtain rfl : i = 0 := by omega
  simp [sign, Expr.eval, BitVec.msb_eq_getLsbD_last]

/-- The one-bit expression of a test. An unsigned sum carries out when it is
below an operand. A signed sum overflows when its sign is neither operand's. A
signed difference overflows when the operands differ in sign and its own is
not the first one's. -/
def testExpr (t : Test) (x y : Expr w) : Expr 1 :=
  match t with
  | .eq => .cmp .eq x y
  | .ne => .cmp .neq x y
  | .ult => .cmp .ult x y
  | .ule => .cmp .ule x y
  | .slt => .cmp .slt x y
  | .sle => .cmp .sle x y
  | .carry => .cmp .ult (.bin .add x y) x
  | .scarry => sign (.bin .band (.bin .xor x (.bin .add x y)) (.bin .xor y (.bin .add x y)))
  | .sborrow => sign (.bin .band (.bin .xor x (.bin .sub x y)) (.bin .xor x y))
  | .and => .bin .band (nonzero x) (nonzero y)
  | .or => .bin .bor (nonzero x) (nonzero y)
  | .xor => .bin .xor (nonzero x) (nonzero y)

/-- The expression means the test, at every width and for all operands. -/
theorem testExpr_eval (t : Test) (x y : Expr w) (ρ : Env) :
    (testExpr t x y).eval ρ = BitVec.ofBool (t.eval (x.eval ρ) (y.eval ρ)) := by
  have bools : ∀ a b : Bool, BitVec.ofBool a &&& BitVec.ofBool b = BitVec.ofBool (a && b) ∧
      BitVec.ofBool a ||| BitVec.ofBool b = BitVec.ofBool (a || b) ∧
      BitVec.ofBool a ^^^ BitVec.ofBool b = BitVec.ofBool (a != b) := by decide
  cases t with
  | eq | ne | ult | ule | slt | sle => rfl
  | carry =>
    simp only [testExpr, Expr.eval, Bin.eval, Cmp.eval, Test.eval]
    congr 1
    generalize x.eval ρ = a, y.eval ρ = b
    have := a.isLt
    have := b.isLt
    simp only [BitVec.ult, BitVec.uaddOverflow, BitVec.toNat_add, decide_eq_decide]
    by_cases h : a.toNat + b.toNat < 2 ^ w
    · rw [Nat.mod_eq_of_lt h]; omega
    · rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]; omega
  | scarry =>
    simp only [testExpr, sign_eval, Expr.eval, Bin.eval, Test.eval, BitVec.saddOverflow_eq]
    simp only [BitVec.msb_and, BitVec.msb_xor]
    generalize (x.eval ρ).msb = a, (y.eval ρ).msb = b, (x.eval ρ + y.eval ρ).msb = c
    revert a b c; decide
  | sborrow =>
    simp only [testExpr, sign_eval, Expr.eval, Bin.eval, Test.eval, BitVec.ssubOverflow_eq]
    simp only [BitVec.msb_and, BitVec.msb_xor]
    generalize (x.eval ρ).msb = a, (y.eval ρ).msb = b, (x.eval ρ - y.eval ρ).msb = c
    revert a b c; decide
  | and => exact (bools ..).1
  | or => exact (bools ..).2.1
  | xor => exact (bools ..).2.2

/-- One bit as a byte. -/
def flag (b : Expr 1) : Expr 8 := .concat (.lit 0#7) b

theorem flag_eval (b : Bool) (e : Expr 1) (h : e.eval ρ = BitVec.ofBool b) :
    (flag e).eval ρ = Fission.PCode.ofBool 8 b := by
  simp only [flag, Expr.eval, h]
  cases b <;> rfl

def sfetch (l : Layout) (σ : SState) (p : Loc) (n : Nat) : Except Fault (SWord n) :=
  match check l .read p n with
  | some f => .error f
  | none => .ok (sread l.endian σ p n)

def soperand (l : Layout) (σ : SState) : Input n → Except Fault (SWord n)
  | .imm w => .ok (.const w)
  | .slot src => sfetch l σ src.loc n

/-- COPY and STORE move bytes. The other operations read whole words, so one
symbolic byte makes the result symbolic. -/
def seval (l : Layout) (σ : SState) : Op n m → Except Fault (SWord m)
  | .copy _ x | .store _ x => soperand l σ x
  | .load _ ptr => do
    let x ← sfetch l σ (ram ptr) n
    return x.whole.bytes
  | .intAdd _ a b => do
    let x ← soperand l σ a
    let y ← soperand l σ b
    return (Sym.map₂ Fission.PCode.add (.bin .add) x.whole y.whole).bytes
  | .test t _ a b => do
    let x ← soperand l σ a
    let y ← soperand l σ b
    return Sym.bytes (n := 1) <| Sym.map₂ (fun x y => Fission.PCode.ofBool 8 (t.eval x y))
      (fun x y => flag (testExpr t x y)) x.whole y.whole

def sexecute (l : Layout) (σ : SState) (op : Op n m) : Except Fault SState :=
  if 1 ≤ n ∧ n ≤ 8 then
    match seval l σ op with
    | .error f => .error f
    | .ok w =>
      match check l .write op.dst m with
      | some f => .error f
      | none => .ok (swrite l.endian σ op.dst m w)
  else .error (.invalidWidth n)

theorem sfetch_at : (sfetch l σ p n).map (·.at ρ) = fetch l (σ.at ρ) p n := by
  unfold sfetch fetch
  cases check l .read p n <;> rfl

theorem soperand_at (x : Input n) : (soperand l σ x).map (·.at ρ) = operand l (σ.at ρ) x := by
  cases x with
  | imm w => exact congrArg Except.ok (const_at w)
  | slot => exact sfetch_at

theorem seval_at (op : Op n m) : (seval l σ op).map (·.at ρ) = eval l (σ.at ρ) op := by
  cases op with
  | copy | store => exact soperand_at _
  | load _ ptr =>
    simp only [seval, eval, ← sfetch_at]
    cases sfetch l σ (ram ptr) n with
    | error => rfl
    | ok x => exact congrArg Except.ok ((bytes_at ..).trans (whole_eval ..))
  | intAdd _ a b =>
    simp only [seval, eval, ← soperand_at]
    cases soperand l σ a with
    | error => rfl
    | ok x =>
      cases soperand l σ b with
      | error => rfl
      | ok y =>
        refine congrArg Except.ok ((bytes_at ..).trans ((map₂_eval (fun _ _ => rfl) ..).trans ?_))
        simp only [whole_eval]
  | test t _ a b =>
    simp only [seval, eval, ← soperand_at]
    cases soperand l σ a with
    | error => rfl
    | ok x =>
      cases soperand l σ b with
      | error => rfl
      | ok y =>
        refine congrArg Except.ok ((bytes_at ..).trans ((map₂_eval (fun x y => ?_) ..).trans ?_))
        · exact flag_eval _ _ (testExpr_eval ..)
        · simp only [whole_eval]

/-- A symbolic step gives each input the state its concrete step gives, and
refuses the accesses the concrete step refuses. -/
theorem sexecute_at (op : Op n m) :
    (sexecute l σ op).map (fun τ => τ.at ρ) = execute l (σ.at ρ) op := by
  unfold sexecute execute
  split
  · rw [← seval_at]
    cases seval l σ op with
    | error => rfl
    | ok w =>
      simp only [Except.map]
      cases check l .write op.dst m with
      | some => rfl
      | none => exact congrArg Except.ok (swrite_at ..)
  · rfl

/-! ### Paths -/

def sword (l : Layout) (σ : SState) (x : Input n) : Except Fault (Sym (8 * n)) :=
  if 1 ≤ n ∧ n ≤ 8 then (soperand l σ x).map (·.whole) else .error (.invalidWidth n)

theorem sword_at (x : Input n) : (sword l σ x).map (·.eval ρ) = word l (σ.at ρ) x := by
  unfold sword word
  split
  · rw [← soperand_at]
    cases soperand l σ x with
    | error => rfl
    | ok v => exact congrArg Except.ok (whole_eval ..)
  · rfl

/-- Where control goes without a decision. -/
inductive Step where
  | seq
  | index (i : Nat)
  | leave (a : Sym 64)

def Step.of : Dest → Step
  | .index i => .index i
  | .leave a => .leave (.known a)

def Step.at (ρ : Env) : Step → Move
  | .seq => .seq
  | .index i => .to (.index i)
  | .leave a => .to (.leave (a.eval ρ))

/-- A fork goes on in order when its condition is 0. -/
inductive Turn where
  | step (s : Step)
  | fork (c : Expr 1) (s : Step)

def isTrue (ρ : Env) (c : Expr 1) : Bool := c.eval ρ == 1#1

def Turn.at (ρ : Env) : Turn → Move
  | .step s => s.at ρ
  | .fork c s => if isTrue ρ c then s.at ρ else .seq

theorem nonzero_true (e : Expr w) : isTrue ρ (nonzero e) = (e.eval ρ != 0) := by
  rw [isTrue, nonzero_eval]
  cases e.eval ρ != 0 <;> rfl

/-- One operation. A conditional branch forks when its operand is symbolic. -/
def sact (l : Layout) (σ : SState) : Cell → Except (Stop × Option Nat) (SState × Turn)
  | .data _ op => match sexecute l σ op with
    | .ok τ => .ok (τ, .step .seq)
    | .error f => .error (.fault f, f.byte l op.width)
  | .goto d => .ok (σ, .step (.of d))
  | .cond n c d => match sword l σ c with
    | .ok (.known w) => .ok (σ, .step (if w = 0 then .seq else .of d))
    | .ok (.expr e) => .ok (σ, .fork (nonzero e) (.of d))
    | .error f => .error (.fault f, f.byte l fun _ => n)
  | .jump n a => match sword l σ a with
    | .ok (.known w) => .ok (σ, .step (.leave (.known (w.setWidth 64))))
    | .ok (.expr e) => .ok (σ, .step (.leave (.expr (.slice e 0 64))))
    | .error f => .error (.fault f, f.byte l fun _ => n)
  | .unsupported => .error (.unsupported, none)

theorem of_at (d : Dest) : (Step.of d).at ρ = .to d := by cases d <;> rfl

/-- For each input, a symbolic operation does what the concrete one does. -/
theorem sact_at (c : Cell) :
    (sact l σ c).map (fun r => (r.1.at ρ, r.2.at ρ)) = act l (σ.at ρ) c := by
  cases c with
  | data n op =>
    simp only [sact, act, ← sexecute_at]
    cases sexecute l σ op <;> rfl
  | goto d => exact congrArg (fun m => Except.ok (σ.at ρ, m)) (of_at d)
  | unsupported => rfl
  | cond n c d =>
    simp only [sact, act, ← sword_at]
    cases sword l σ c with
    | error => rfl
    | ok v =>
      cases v with
      | known w =>
        refine congrArg (fun m => Except.ok (σ.at ρ, m)) ?_
        show Step.at ρ (if w = 0 then .seq else .of d) = if w = 0 then .seq else .to d
        split
        · rfl
        · exact of_at d
      | expr e =>
        refine congrArg (fun m => Except.ok (σ.at ρ, m)) ?_
        show (if isTrue ρ (nonzero e) then (Step.of d).at ρ else .seq) =
          if e.eval ρ = 0 then .seq else .to d
        rw [of_at, nonzero_true]
        by_cases h : e.eval ρ = 0 <;> simp [h]
  | jump n a =>
    simp only [sact, act, ← sword_at]
    cases sword l σ a with
    | error => rfl
    | ok v =>
      cases v with
      | known w => rfl
      | expr e =>
        refine congrArg (fun a => Except.ok (σ.at ρ, Move.to (.leave a))) ?_
        show (e.eval ρ).extractLsb' 0 64 = (e.eval ρ).setWidth 64
        apply BitVec.eq_of_getLsbD_eq
        intro j hj
        simp [hj]

inductive SExit where
  | next
  | jump (a : Sym 64)
  | stop (reason : Stop) (refused : Option Nat)

def SExit.at (ρ : Env) : SExit → Exit
  | .next => .next
  | .jump a => .jump (a.eval ρ)
  | .stop r x => .stop r x

structure SHalt where
  state : SState
  steps : Nat
  exit : SExit

def SHalt.at (ρ : Env) (h : SHalt) : Halt := ⟨h.state.at ρ, h.steps, h.exit.at ρ⟩

/-- What a run found out about its input at one conditional branch. -/
structure Decision where
  cond : Expr 1
  taken : Bool

def Decision.holds (ρ : Env) (d : Decision) : Bool := isTrue ρ d.cond == d.taken

/-- Decisions in the order of the run. No `halt` means that the fuel ran out. -/
structure Path where
  decisions : List Decision
  halt : Option SHalt

/-- The path condition: the input makes every decision of the path. -/
def Path.holds (ρ : Env) (p : Path) : Bool := p.decisions.all (·.holds ρ)

def Path.at (ρ : Env) (p : Path) : Option Halt := p.halt.map (·.at ρ)

def Path.after (p : Path) : Path :=
  { p with halt := p.halt.map fun h => { h with steps := 1 + h.steps } }

def Path.assume (c : Expr 1) (taken : Bool) (p : Path) : Path :=
  { p with decisions := ⟨c, taken⟩ :: p.decisions }

/-- The one path of the run of `ρ`, as an interpreter with shadow expressions
finds it: the input picks the branches, the expressions say why. -/
def trace (l : Layout) (code : List Cell) (ρ : Env) (fuel : Nat) (σ : SState) (i : Nat) : Path :=
  match code[i]? with
  | none => ⟨[], some ⟨σ, 0, .next⟩⟩
  | some c => match fuel with
    | 0 => ⟨[], none⟩
    | fuel + 1 =>
      let go (τ : SState) : Step → Path
        | .seq => (trace l code ρ fuel τ (i + 1)).after
        | .index j => (trace l code ρ fuel τ j).after
        | .leave a => ⟨[], some ⟨τ, 1, .jump a⟩⟩
      match sact l σ c with
      | .error (r, x) => ⟨[], some ⟨σ, 0, .stop r x⟩⟩
      | .ok (τ, .step s) => go τ s
      | .ok (τ, .fork c s) =>
        if isTrue ρ c then (go τ s).assume c true else (go τ .seq).assume c false

/-- Every path, both sides of each fork. No input is involved. -/
def paths (l : Layout) (code : List Cell) (fuel : Nat) (σ : SState) (i : Nat) : List Path :=
  match code[i]? with
  | none => [⟨[], some ⟨σ, 0, .next⟩⟩]
  | some c => match fuel with
    | 0 => [⟨[], none⟩]
    | fuel + 1 =>
      let go (τ : SState) : Step → List Path
        | .seq => (paths l code fuel τ (i + 1)).map .after
        | .index j => (paths l code fuel τ j).map .after
        | .leave a => [⟨[], some ⟨τ, 1, .jump a⟩⟩]
      match sact l σ c with
      | .error (r, x) => [⟨[], some ⟨σ, 0, .stop r x⟩⟩]
      | .ok (τ, .step s) => go τ s
      | .ok (τ, .fork c s) => (go τ s).map (.assume c true) ++ (go τ .seq).map (.assume c false)

theorem after_at (p : Path) : p.after.at ρ = (p.at ρ).map (.after 1) := by
  simp only [Path.at, Path.after, Option.map_map]
  rfl

/-- The path of an input ends where the concrete run of that input ends, with
the same bytes, step count and exit. -/
theorem trace_run (l : Layout) (code : List Cell) (ρ : Env) (fuel : Nat) (σ : SState) (i : Nat) :
    (trace l code ρ fuel σ i).at ρ = go l code fuel (σ.at ρ) i := by
  induction fuel generalizing σ i with
  | zero =>
    unfold trace go
    cases code[i]? <;> rfl
  | succ fuel ih =>
    rw [trace, go_succ]
    cases code[i]? with
    | none => rfl
    | some c =>
      simp only [← sact_at (ρ := ρ)]
      cases sact l σ c with
      | error => rfl
      | ok r =>
        obtain ⟨τ, t⟩ := r
        simp only [Except.map]
        cases t with
        | step s =>
          cases s with
          | seq | index => simp only [Turn.at, Step.at, after_at, ih]
          | leave => rfl
        | fork c s =>
          simp only [Turn.at]
          split
          · cases s with
            | seq | index =>
              simp only [Step.at, ← ih, ← after_at]; rfl
            | leave => rfl
          · simp only [← ih, ← after_at]; rfl

theorem holds_after (p : Path) : p.after.holds ρ = p.holds ρ := rfl

theorem holds_assume (p : Path) :
    (p.assume c b).holds ρ = ((isTrue ρ c == b) && p.holds ρ) := rfl

/-- Of all paths of a block, an input satisfies the condition of its own path
and of no other, and that path is listed once. -/
theorem paths_exact (l : Layout) (code : List Cell) (ρ : Env) (fuel : Nat) (σ : SState) (i : Nat) :
    (paths l code fuel σ i).filter (fun p => p.holds ρ) = [trace l code ρ fuel σ i] := by
  have after : ∀ ps : List Path, (ps.map Path.after).filter (·.holds ρ) =
      (ps.filter (·.holds ρ)).map .after := by
    intro ps; rw [List.filter_map]; rfl
  have same : ∀ (c : Expr 1) (b : Bool) (ps : List Path), isTrue ρ c = b →
      (ps.map (Path.assume c b)).filter (·.holds ρ) = (ps.filter (·.holds ρ)).map (.assume c b) := by
    intro c b ps h
    rw [List.filter_map]; congr 2; funext p; simp [holds_assume, h]
  have other : ∀ (c : Expr 1) (b : Bool) (ps : List Path), isTrue ρ c = !b →
      (ps.map (Path.assume c b)).filter (·.holds ρ) = [] := by
    intro c b ps h
    rw [List.filter_eq_nil_iff]
    intro p hp
    obtain ⟨q, _, rfl⟩ := List.mem_map.mp hp
    simp [holds_assume, h]
  induction fuel generalizing σ i with
  | zero =>
    unfold paths trace
    cases code[i]? <;> rfl
  | succ fuel ih =>
    rw [paths, trace]
    cases code[i]? with
    | none => rfl
    | some c =>
      simp only
      cases sact l σ c with
      | error => rfl
      | ok r =>
        obtain ⟨τ, t⟩ := r
        cases t with
        | step s =>
          cases s with
          | seq | index => simp only [after, ih, List.map_cons, List.map_nil]
          | leave => rfl
        | fork c s =>
          simp only [List.filter_append]
          by_cases h : isTrue ρ c
          · rw [same _ _ _ (by simp [h]), other _ _ _ (by simp [h])]
            cases s with
            | seq | index =>
              simp only [after, ih, List.map_cons, List.map_nil, List.append_nil, ite_eq_left h]
            | leave => simp only [ite_eq_left h]; rfl
          · rw [other _ _ _ (by simp [h]), same _ _ _ (by simp [h])]
            simp only [after, ih, List.map_cons, List.map_nil, List.nil_append, ite_eq_right h]

theorem mem_paths : p ∈ paths l code fuel σ i ∧ p.holds ρ ↔ p = trace l code ρ fuel σ i := by
  have : p ∈ (paths l code fuel σ i).filter (·.holds ρ) ↔ p = trace l code ρ fuel σ i := by
    rw [paths_exact, List.mem_singleton]
  exact List.mem_filter.symm.trans this

/-- An input that satisfies a path's condition runs that path. -/
theorem path_run (h : p ∈ paths l code fuel σ i) (holds : p.holds ρ) :
    p.at ρ = go l code fuel (σ.at ρ) i := by
  rw [mem_paths.mp ⟨h, holds⟩, trace_run]

theorem one_path (l : Layout) (code : List Cell) (ρ : Env) (fuel : Nat) (σ : SState) (i : Nat) :
    ∃ p, (p ∈ paths l code fuel σ i ∧ p.holds ρ) ∧
      ∀ q ∈ paths l code fuel σ i, q.holds ρ → q = p := by
  exact ⟨_, mem_paths.mpr rfl, fun q hq h => mem_paths.mp ⟨hq, h⟩⟩

/-- Two inputs share a path exactly when one satisfies the other's condition. -/
theorem same_path : (trace l code ρ fuel σ i).holds ρ' ↔
    trace l code ρ' fuel σ i = trace l code ρ fuel σ i := by
  constructor
  · intro h
    exact (mem_paths.mp ⟨(mem_paths.mpr rfl).1, h⟩).symm
  · intro h
    rw [← h]
    exact (mem_paths.mpr rfl).2

/-- An input that makes the decisions of a path before some branch, and not the
one at that branch, runs the same way up to there and takes the other side. An
explorer that flips one decision of a path relies on this. -/
theorem flip (path : (trace l code ρ fuel σ i).decisions = before ++ ⟨c, b⟩ :: rest)
    (same : before.all fun d => d.holds ρ') (other : isTrue ρ' c = !b) :
    ∃ rest', (trace l code ρ' fuel σ i).decisions = before ++ ⟨c, !b⟩ :: rest' := by
  induction fuel generalizing σ i before with
  | zero =>
    unfold trace at path
    cases h : code[i]? <;> simp [h] at path
  | succ fuel ih =>
    rw [trace] at path ⊢
    cases h : code[i]? with
    | none => simp [h] at path
    | some op =>
      simp only [h] at path ⊢
      cases ha : sact l σ op with
      | error => simp [ha] at path
      | ok r =>
        obtain ⟨τ, t⟩ := r
        simp only [ha] at path ⊢
        cases t with
        | step s =>
          cases s with
          | seq | index => exact ih path same
          | leave => simp at path
        | fork d s =>
          simp only at path ⊢
          cases before with
          | nil =>
            -- The branch in question is this one.
            obtain ⟨rfl, rfl⟩ : d = c ∧ isTrue ρ d = b := by
              split at path <;> cases path <;> simp_all
            rw [other]
            cases isTrue ρ d <;> exact ⟨_, rfl⟩
          | cons x before =>
            rw [List.all_cons, Bool.and_eq_true, Decision.holds, beq_iff_eq] at same
            obtain ⟨here, same⟩ := same
            split at path
            · cases s with
              | seq | index =>
                obtain ⟨rfl, tail⟩ := List.cons.inj path
                obtain ⟨rest', e⟩ := ih tail same
                exact ⟨rest', by rw [ite_eq_left here]; exact congrArg _ e⟩
              | leave => cases before <;> cases path
            · obtain ⟨rfl, tail⟩ := List.cons.inj path
              obtain ⟨rest', e⟩ := ih tail same
              exact ⟨rest', by
                rw [ite_eq_right (show ¬ isTrue ρ' d = true by rw [here]; nofun)]
                exact congrArg _ e⟩

end Fission.PCode.Symbolic
