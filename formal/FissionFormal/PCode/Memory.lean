import FissionFormal.PCode

/-! Byte-addressed storage for resolved P-code operands. Widths are in bytes. -/

namespace Fission.PCode.Execution

abbrev ByteVal := BitVec 8
abbrev Word (n : Nat) := BitVec (8 * n)

inductive Space where
  | register | unique | ram
  deriving DecidableEq, Repr

structure Loc where
  space : Space
  offset : Nat
  deriving DecidableEq, Repr

abbrev State := Space → Nat → ByteVal

inductive Endian where
  | little | big
  deriving DecidableEq

/-- Convert a byte index between significance order and address order. -/
def lane (e : Endian) (i : Fin n) : Fin n :=
  match e with
  | .little => i
  | .big => i.rev

theorem lane_twice (e : Endian) (i : Fin n) : lane e (lane e i) = i := by
  cases e <;> simp [lane]

def pack : (n : Nat) → (Fin n → ByteVal) → Word n
  | 0, _ => 0
  | n + 1, bytes => pack n (fun i => bytes i.succ) ++ bytes 0

def unpack : (n : Nat) → Word n → Fin n → ByteVal
  | 0, _, i => Fin.elim0 i
  | n + 1, w, i => Fin.cases (w.extractLsb' 0 8)
      (unpack n (w.extractLsb' 8 (8 * n))) i

theorem pack_unpack (n : Nat) (w : Word n) : pack n (unpack n w) = w := by
  induction n with
  | zero => apply BitVec.eq_of_getElem_eq; simp
  | succ n ih =>
    simp only [pack, unpack, Fin.cases_zero, Fin.cases_succ, ih]
    apply BitVec.eq_of_getElem_eq
    intro i hi
    rw [BitVec.getElem_append]
    split
    · rw [BitVec.getElem_extractLsb', Nat.zero_add] <;> rfl
    · rw [BitVec.getElem_extractLsb', show 8 + (i - 8) = i by omega]
      rfl

theorem unpack_pack (n : Nat) (bytes : Fin n → ByteVal) : unpack n (pack n bytes) = bytes := by
  induction n with
  | zero => funext i; exact Fin.elim0 i
  | succ n ih =>
    funext i
    cases i using Fin.cases <;>
      simp [pack, unpack, BitVec.extractLsb'_append_eq_left,
        BitVec.extractLsb'_append_eq_right, ih]

def read (e : Endian) (s : State) (p : Loc) (n : Nat) : Word n :=
  pack n fun i => s p.space (p.offset + (lane e i).val)

/-- Update exactly the addressed bytes. Reads through overlapping aliases see the change. -/
def write (e : Endian) (s : State) (p : Loc) (n : Nat) (w : Word n) : State :=
  fun space addr =>
    if h : space = p.space ∧ p.offset ≤ addr ∧ addr < p.offset + n then
      unpack n w (lane e ⟨addr - p.offset, by omega⟩)
    else s space addr

theorem write_byte (e : Endian) (s : State) (p : Loc) (w : Word n) (i : Fin n) :
    write e s p n w p.space (p.offset + i.val) = unpack n w (lane e i) := by
  simp [write, i.isLt]

theorem read_write (e : Endian) (s : State) (p : Loc) (n : Nat) (w : Word n) :
    read e (write e s p n w) p n = w := by
  simp only [read, write_byte, lane_twice, pack_unpack]

def Outside (p : Loc) (n : Nat) (space : Space) (addr : Nat) : Prop :=
  space ≠ p.space ∨ addr < p.offset ∨ p.offset + n ≤ addr

theorem write_frame (e : Endian) (s : State) (p : Loc) (w : Word n)
    (h : Outside p n space addr) : write e s p n w space addr = s space addr := by
  apply dite_eq_right
  unfold Outside at h
  grind

theorem read_disjoint (e : Endian) (s : State) (p q : Loc) (w : Word n) (m : Nat)
    (h : q.space ≠ p.space ∨ q.offset + m ≤ p.offset ∨ p.offset + n ≤ q.offset) :
    read e (write e s p n w) q m = read e s q m := by
  unfold read
  congr 1
  funext i
  apply write_frame
  have := (lane e i).isLt
  unfold Outside
  grind

end Fission.PCode.Execution
