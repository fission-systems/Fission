import FissionFormal.PCode.Symbolic

/-! Execute only the Lean P-code model. No expected value is supplied.
`pcode_vectors.py` describes the program format. -/

open Fission.PCode.Execution Fission.PCode.Symbolic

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

private def tests : List (String × Test) :=
  [("eq", .eq), ("ne", .ne), ("ult", .ult), ("ule", .ule), ("slt", .slt), ("sle", .sle),
   ("carry", .carry), ("scarry", .scarry), ("sborrow", .sborrow),
   ("and", .and), ("or", .or), ("xor", .xor)]

private def sized (n : Nat) (s : String) : List String → IO Ctl
  | ["copy", d, a] => return .data n (.copy (← slot d) (← input n a))
  | ["add", d, a, b] => return .data n (.intAdd (← slot d) (← input n a) (← input n b))
  | ["load", d, p] => return .data n (.load (← slot d) (← pointer p))
  | ["store", p, a] => return .data n (.store (← pointer p) (← input n a))
  | ["not", d, a] => return .data n (.test .eq (← slot d) (← input n a) (.imm 0))
  | ["cond", a, t] => return .cond n (← input n a) (← target t)
  | ["jump", a] | ["ret", a] => return .jump n (← input n a)
  | [name, d, a, b] => do
    let some t := tests.lookup name | bad "operation" s
    return .data n (.test t (← slot d) (← input n a) (← input n b))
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

/-- The entries of a list, which is `-` when it is empty. -/
private def entries (s : String) : List String := if s == "-" then [] else s.splitOn ","

private def place (s : String) : IO (Space × Nat) :=
  return (← spaceOf (s.take 1).toString, ← nat (s.drop 1).toString)

private def exit : Exit → IO String
  | .next => return "ok"
  | .jump a => return s!"j@{a.toNat}"
  | .stop (.fault (.denied .read _)) (some i) => return s!"r@{i}"
  | .stop (.fault (.denied .write _)) (some i) => return s!"w@{i}"
  | .stop reason _ => bad "stop" s!"{repr reason}"

private def shown (windows : List Window) (between : String) (s : State) : String :=
  String.intercalate between (windows.map fun w =>
    String.join ((List.range w.bytes.size).map fun i => hex (s w.space (w.offset + i))))

private structure Program where
  layout : Layout
  windows : List Window
  insns : List (List Ctl)
  inputs : List (Space × Nat)
  probes : List (Array (BitVec 8))

private def fuel := 4096

/-- The path of the run from `probe`, put to every probe: the first decision
that one does not make, or the bytes that it ends with. -/
private def row (p : Program) (probe : Array (BitVec 8)) : IO String := do
  let env (probe : Array (BitVec 8)) : Fission.Solver.Env := fun k => (probe[k]?.getD 0).setWidth _
  let start := begin (initial p.windows) fun space i => p.inputs.idxOf? (space, i)
  let path := trace p.layout (flatten 0 p.insns) (env probe) fuel start 0
  let some halt := path.halt | throw (IO.userError "a path that does not end")
  let cells := p.probes.map fun other =>
    match path.decisions.findIdx? (!·.holds (env other)) with
    | some k => toString k
    | none => "=" ++ shown p.windows "." (halt.state.at (env other))
  let ended ← exit (halt.exit.at (env probe))
  return s!"{halt.steps}:{ended}:{path.decisions.length}:{String.intercalate "|" cells}"

private def program (endian pages windows insns inputs probes : String) : IO Program := do
  let endian ← match endian with
    | "le" => pure Endian.little
    | "be" => pure Endian.big
    | _ => bad "byte order" endian
  let pages ← (entries pages).mapM page
  let windows ← (windows.splitOn ",").mapM window
  let insns ← (insns.splitOn "|").mapM insn
  return ⟨⟨endian, permits pages⟩, windows, insns, ← (entries inputs).mapM place,
    ← (entries probes).mapM bytes⟩

private def answer (line : String) : IO String := do
  let [id, endian, pages, windows, insns, inputs, probes] :=
    line.trimAscii.toString.splitOn " " | bad "program" line
  let p ← program endian pages windows insns inputs probes
  let some (h, ended) := runInsns p.layout p.insns fuel (initial p.windows)
    | bad "program that does not end" line
  let rows ← p.probes.mapM (row p)
  let paths := if rows.isEmpty then "-" else String.intercalate "/" rows
  return s!"{id} {h.steps} {ended} {← exit h.exit} {shown p.windows "," h.state} {paths}"

def main : IO Unit := do
  let stdin ← IO.getStdin
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    IO.println (← answer line)
