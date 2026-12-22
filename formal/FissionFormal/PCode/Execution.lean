import FissionFormal.PCode.Memory

/-! Straight-line scalar P-code with resolved RAM pointers and fixed access policy. -/

namespace Fission.PCode.Execution

inductive Access where
  | read | write
  deriving DecidableEq, Repr

structure Layout where
  endian : Endian
  permits : Access → Space → Nat → Bool

inductive Fault where
  | invalidWidth (bytes : Nat)
  | overflow (base : Loc)
  | denied (mode : Access) (base : Loc)
  deriving DecidableEq, Repr

inductive Stop where
  | fault (reason : Fault)
  | unsupported
  deriving DecidableEq, Repr

/-- A register or a unique temporary. Constants are inputs only. -/
inductive Slot where
  | reg (offset : Nat)
  | temp (offset : Nat)

def Slot.loc : Slot → Loc
  | .reg i => ⟨.register, i⟩
  | .temp i => ⟨.unique, i⟩

def ram (ptr : BitVec 64) : Loc := ⟨.ram, ptr.toNat⟩

inductive Input (n : Nat) where
  | imm (value : Word n)
  | slot (src : Slot)

/-- The operations that answer yes or no: comparisons, INT_CARRY, INT_SCARRY
and INT_SBORROW, and the boolean ones. BOOL_NEGATE is `eq` with zero. -/
inductive Test where
  | eq | ne | ult | ule | slt | sle | carry | scarry | sborrow | and | or | xor
  deriving DecidableEq, Repr

/-- The overflow tests compare the exact sum or difference with the range of
the width. A boolean operand is true when it is not zero. -/
def Test.eval (t : Test) (x y : BitVec w) : Bool :=
  match t with
  | .eq => x == y
  | .ne => x != y
  | .ult => x.ult y
  | .ule => x.ule y
  | .slt => x.slt y
  | .sle => x.sle y
  | .carry => x.uaddOverflow y
  | .scarry => x.saddOverflow y
  | .sborrow => x.ssubOverflow y
  | .and => x != 0 && y != 0
  | .or => x != 0 || y != 0
  | .xor => (x != 0) != (y != 0)

/-- Operands are `n` bytes, the result is `m`. -/
inductive Op (n : Nat) : Nat → Type where
  | copy (dst : Slot) (src : Input n) : Op n n
  | intAdd (dst : Slot) (a b : Input n) : Op n n
  | load (dst : Slot) (ptr : BitVec 64) : Op n n
  | store (ptr : BitVec 64) (src : Input n) : Op n n
  | test (t : Test) (dst : Slot) (a b : Input n) : Op n 1

def Op.dst : Op n m → Loc
  | .copy d _ | .intAdd d _ _ | .load d _ | .test _ d _ _ => d.loc
  | .store ptr _ => ram ptr

/-- Check the whole non-wrapping range before permitting any update. -/
def check (l : Layout) (a : Access) (p : Loc) (n : Nat) : Option Fault :=
  if p.offset + n > 2^64 then some (.overflow p)
  else if (List.range n).all (fun i => l.permits a p.space (p.offset + i)) then none
  else some (.denied a p)

theorem check_ok (l : Layout) (a : Access) (p : Loc) (n : Nat) :
    check l a p n = none ↔ p.offset + n ≤ 2^64 ∧
      ∀ i < n, l.permits a p.space (p.offset + i) = true := by
  unfold check
  split
  · rename_i h
    simp [Nat.not_le.mpr h]
  · simp_all [List.all_eq_true]

def fetch (l : Layout) (s : State) (p : Loc) (n : Nat) : Except Fault (Word n) :=
  match check l .read p n with
  | some f => .error f
  | none => .ok (read l.endian s p n)

def operand (l : Layout) (s : State) : Input n → Except Fault (Word n)
  | .imm w => .ok w
  | .slot src => fetch l s src.loc n

/-- Read all operands in the old state, even when the destination aliases an input. -/
def eval (l : Layout) (s : State) : Op n m → Except Fault (Word m)
  | .copy _ x | .store _ x => operand l s x
  | .load _ ptr => fetch l s (ram ptr) n
  | .intAdd _ a b => do
    let x ← operand l s a
    let y ← operand l s b
    return Fission.PCode.add x y
  | .test t _ a b => do
    let x ← operand l s a
    let y ← operand l s b
    return Fission.PCode.ofBool 8 (t.eval x y)

def execute (l : Layout) (s : State) (op : Op n m) : Except Fault State :=
  if 1 ≤ n ∧ n ≤ 8 then
    match eval l s op with
    | .error f => .error f
    | .ok w =>
      match check l .write op.dst m with
      | some f => .error f
      | none => .ok (write l.endian s op.dst m w)
  else .error (.invalidWidth n)

/-- Complete characterization of a successful step, including the value committed. -/
theorem execute_ok (l : Layout) (s t : State) (op : Op n m) :
    execute l s op = .ok t ↔
      (1 ≤ n ∧ n ≤ 8) ∧ check l .write op.dst m = none ∧
      ∃ w, eval l s op = .ok w ∧ t = write l.endian s op.dst m w := by
  unfold execute
  by_cases h : 1 ≤ n ∧ n ≤ 8
  · rw [ite_eq_left h]
    cases eval l s op <;> cases check l .write op.dst m <;> simp [h.1, h.2, eq_comm]
  · rw [ite_eq_right h]
    simp only [h, false_and, reduceCtorEq]

theorem execute_value {op : Op n m} (h : execute l s op = .ok t) (hv : eval l s op = .ok w) :
    read l.endian t op.dst m = w := by
  obtain ⟨_, _, v, he, rfl⟩ := (execute_ok _ _ _ _).mp h
  rw [hv] at he
  cases he
  exact read_write ..

theorem execute_frame {op : Op n m} (h : execute l s op = .ok t)
    (outside : Outside op.dst m space addr) : t space addr = s space addr := by
  obtain ⟨_, _, _, _, rfl⟩ := (execute_ok _ _ _ _).mp h
  exact write_frame _ _ _ _ outside

theorem intAdd_value (dst : Slot) (a b : Input n)
    (ha : operand l s a = .ok x) (hb : operand l s b = .ok y)
    (h : execute l s (.intAdd dst a b) = .ok t) :
    read l.endian t dst.loc n = Fission.PCode.add x y := by
  apply execute_value h
  simp only [eval, ha, hb]
  rfl

/-- A test writes one byte, 1 or 0. -/
theorem test_value (t : Test) (dst : Slot) (a b : Input n)
    (ha : operand l s a = .ok x) (hb : operand l s b = .ok y)
    (h : execute l s (.test t dst a b) = .ok u) :
    read l.endian u dst.loc 1 = if t.eval x y then 1#8 else 0#8 := by
  apply execute_value h
  simp only [eval, ha, hb]
  rfl

/-- A successful STORE followed by a successful LOAD returns the original word. -/
theorem store_load (ptr : BitVec 64) (src : Input n) (dst : Slot)
    (value : operand l s src = .ok w)
    (store : execute l s (.store ptr src) = .ok t)
    (load : execute l t (Op.load (n := n) dst ptr) = .ok u) :
    read l.endian u dst.loc n = w := by
  have stored := execute_value store value
  obtain ⟨_, _, v, hv, _⟩ := (execute_ok _ _ _ _).mp load
  have loaded := execute_value load hv
  simp only [eval, fetch] at hv
  split at hv
  · contradiction
  · cases hv
    exact loaded.trans stored

inductive Instr where
  | scalar (n : Nat) (op : Op n m)
  | unsupported

/-- A stop retains the successful prefix. The faulting instruction commits no bytes. -/
def run (l : Layout) (s : State) : List Instr → State × Option Stop
  | [] => (s, none)
  | .unsupported :: _ => (s, some .unsupported)
  | .scalar _ op :: rest =>
    match execute l s op with
    | .ok t => run l t rest
    | .error f => (s, some (.fault f))

/-- With a readable and writable RAM slice and a writable output, a two-step
round trip always completes. No premise assumes that execution succeeded. -/
theorem round_trip (l : Layout) (s : State) (ptr : BitVec 64) (dst : Slot) (w : Word n)
    (width : 1 ≤ n ∧ n ≤ 8)
    (hw : check l .write (ram ptr) n = none)
    (hr : check l .read (ram ptr) n = none)
    (hd : check l .write dst.loc n = none) :
    run l s [.scalar n (.store ptr (.imm w)), .scalar n (.load dst ptr)] =
      (write l.endian (write l.endian s (ram ptr) n w) dst.loc n w, none) := by
  simp [run, execute, width.1, width.2, eval, operand, fetch, Op.dst, hw, hr, hd, read_write]

theorem run_fault {op : Op n m} (h : execute l s op = .error f) (rest : List Instr) :
    run l s (.scalar n op :: rest) = (s, some (.fault f)) := by
  simp [run, h]

/-- A protected byte is invariant even across a partially completed sequence. -/
theorem run_protected (l : Layout) (s : State) (xs : List Instr)
    (h : l.permits .write space addr = false) : (run l s xs).1 space addr = s space addr := by
  induction xs generalizing s with
  | nil => rfl
  | cons i xs ih =>
    cases i with
    | unsupported => rfl
    | @scalar m n op =>
      cases he : execute l s op with
      | error f => simp [run, he]
      | ok t =>
        simp only [run, he, ih]
        apply execute_frame he
        have allowed := ((check_ok ..).mp ((execute_ok ..).mp he).2.1).2
        by_cases hs : space = op.dst.space
        · by_cases inside : op.dst.offset ≤ addr ∧ addr < op.dst.offset + m
          · have hw := allowed (addr - op.dst.offset) (by omega)
            rw [Nat.add_sub_of_le inside.1, ← hs, h] at hw
            contradiction
          · exact Or.inr (by omega)
        · exact Or.inl hs

theorem run_append (l : Layout) (s : State) (xs ys : List Instr) :
    run l s (xs ++ ys) =
      match run l s xs with
      | (t, none) => run l t ys
      | (t, some r) => (t, some r) := by
  induction xs generalizing s with
  | nil => rfl
  | cons i xs ih =>
    cases i with
    | unsupported => rfl
    | scalar n op => cases h : execute l s op <;> simp [run, h, ih]

end Fission.PCode.Execution
