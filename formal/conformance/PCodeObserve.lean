import FissionFormal.PCode.Flow

/-! Execute only the Lean P-code model. No expected value is supplied.
`pcode_vectors.py` describes the program format. -/

open Fission.PCode.Execution

private def bad (what text : String) : IO α := throw (IO.userError s!"invalid {what} {text.quote}")

private def nat (s : String) : IO Nat := do
  let some n := s.toNat? | bad "number" s
  if n ≥ 2^64 then bad "u64" s
  return n

private def spaceOf : String → IO Space
  | "r" => return .register
  | "u" => return .unique
  | "m" => return .ram
  | s => bad "space" s

private def slot (s : String) : IO Slot := do
  let i ← nat (s.drop 1).toString
  match (s.take 1).toString with
  | "r" => return .reg i
  | "u" => return .temp i
  | _ => bad "slot" s

private def input (n : Nat) (s : String) : IO (Input n) := do
  if s.startsWith "i" then return .imm (BitVec.ofNat _ (← nat (s.drop 1).toString))
  return .slot (← slot s)

private def pointer (s : String) : IO (BitVec 64) := return BitVec.ofNat 64 (← nat s)

/-- `@a` is guest address `a`, `+k` and `-k` are distances in operations. -/
private def target (s : String) : IO Target := do
  let k ← nat (s.drop 1).toString
  match (s.take 1).toString with
  | "@" => return .addr (BitVec.ofNat 64 k)
  | "+" => return .rel k
  | "-" => return .rel (-k)
  | _ => bad "target" s

private def sized (n : Nat) (s : String) : List String → IO Ctl
  | ["copy", d, a] => return .data n (.copy (← slot d) (← input n a))
  | ["add", d, a, b] => return .data n (.intAdd (← slot d) (← input n a) (← input n b))
  | ["load", d, p] => return .data n (.load (← slot d) (← pointer p))
  | ["store", p, a] => return .data n (.store (← pointer p) (← input n a))
  | ["cond", a, t] => return .cond n (← input n a) (← target t)
  | ["jump", a] | ["ret", a] => return .jump n (← input n a)
  | _ => bad "operation" s

private def operation (s : String) : IO Ctl := do
  match s.splitOn ":" with
  | ["goto", t] => return .goto (← target t)
  | kind :: size :: args => sized (← nat size) s (kind :: args)
  | _ => bad "operation" s

private def insn (s : String) : IO (List Ctl) :=
  if s == "-" then return [] else (s.splitOn ";").mapM operation

private def hexDigit (c : Char) : IO Nat := do
  let some i := "0123456789abcdef".toList.findIdx? (· == c) | bad "hex digit" c.toString
  return i

private def bytes (s : String) : IO (Array (BitVec 8)) := do
  let rec go : List Char → Array (BitVec 8) → IO (Array (BitVec 8))
    | [], out => return out
    | [_], _ => bad "hex string" s
    | a :: b :: rest, out => do
      go rest (out.push (BitVec.ofNat 8 (16 * (← hexDigit a) + (← hexDigit b))))
  go s.toList #[]

private def hex (b : BitVec 8) : String :=
  let digits := Nat.toDigits 16 b.toNat
  String.ofList (if digits.length == 1 then '0' :: digits else digits)

private structure Window where
  space : Space
  offset : Nat
  bytes : Array (BitVec 8)

private def window (s : String) : IO Window := do
  let [name, offset, data] := s.splitOn ":" | bad "window" s
  let w : Window := ⟨← spaceOf name, ← nat offset, ← bytes data⟩
  if w.bytes.isEmpty then bad "window" s
  return w

private def initial (ws : List Window) : State := fun space i =>
  (ws.findSome? fun w => if w.space == space && w.offset ≤ i then w.bytes[i - w.offset]? else none).getD 0

private def page (s : String) : IO (Nat × String) := do
  let [n, p] := s.splitOn "=" | bad "page" s
  unless ["n", "r", "w", "rw"].contains p do bad "permission" p
  return (← nat n, p)

/-- Only RAM is guarded. A byte without a page allows nothing. -/
private def permits (pages : List (Nat × String)) (a : Access) (space : Space) (i : Nat) : Bool :=
  space != .ram || match pages.lookup (i / 0x1000) with
    | some p => p.contains (if a == .read then 'r' else 'w')
    | none => false

private def exit : Exit → IO String
  | .next => return "ok"
  | .jump a => return s!"j@{a.toNat}"
  | .stop (.fault (.denied .read _)) (some i) => return s!"r@{i}"
  | .stop (.fault (.denied .write _)) (some i) => return s!"w@{i}"
  | .stop reason _ => bad "stop" s!"{repr reason}"

def main : IO Unit := do
  let stdin ← IO.getStdin
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    let [id, endian, pages, windows, insns] := line.trimAscii.toString.splitOn " "
      | bad "program" line
    let endian ← match endian with
      | "le" => pure Endian.little
      | "be" => pure Endian.big
      | _ => bad "byte order" endian
    let pages ← if pages == "-" then pure [] else (pages.splitOn ",").mapM page
    let windows ← (windows.splitOn ",").mapM window
    let insns ← (insns.splitOn "|").mapM insn
    let some (h, ended) := runInsns ⟨endian, permits pages⟩ insns 4096 (initial windows)
      | bad "program that does not end" line
    let seen := windows.map fun w =>
      String.join ((List.range w.bytes.size).map fun i => hex (h.state w.space (w.offset + i)))
    IO.println s!"{id} {h.steps} {ended} {← exit h.exit} {String.intercalate "," seen}"
