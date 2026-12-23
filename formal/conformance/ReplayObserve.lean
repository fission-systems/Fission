import FissionFormal.Replay.Travel
import FissionFormal.Replay.Checkpoint

/-! Execute only the Lean model of time travel. No expected value is supplied.
`replay_vectors.py` describes the session format. -/

open Fission.Replay

private def bad (what text : String) : IO α := throw (IO.userError s!"invalid {what} {text.quote}")

private def nat (s : String) : IO Nat := do
  let some n := s.toNat? | bad "number" s
  if n ≥ 2^64 then bad "u64" s
  return n

/-- A register or an address of the window. -/
private def below (limit : Nat) (s : String) : IO Nat := do
  let n ← nat s
  if n ≥ limit then bad "index" s
  return n

/-- The counter of the next instruction, and the registers. -/
private structure Core where
  at_ : Nat
  registers : Nat → Nat

-- Memory is keyed by a number: 32 bytes, then the labels of each, then those
-- of the four registers' bytes. A set of labels is a number with a bit for each.
private abbrev Guest := Machine Core Nat Nat
private abbrev Does := Effect Core Nat Nat
private def marks := 32
private def registerMarks (r : Nat) := 2 * marks + 8 * r
private def cells := registerMarks 4

private def union (m : Guest) (start count : Nat) : Nat :=
  (List.range count).foldl (fun found i => found ||| m.mem (start + i)) 0

private def word (m : Guest) (start : Nat) : Nat :=
  (List.range 8).foldr (fun i high => m.mem (start + i) + 256 * high) 0

private def each (start count : Nat) (v : Nat → Nat) : List (Nat × Nat) :=
  (List.range count).map fun i => (start + i, v i)

private def store (at_ count value labels : Nat) : List (Nat × Nat) :=
  each at_ count (fun i => value >>> (8 * i) % 256) ++ each (marks + at_) count fun _ => labels

private def assign (registers : Nat → Nat) (r value : Nat) : Nat → Nat :=
  fun i => if i = r then value else registers i

/-- One instruction. The result has the labels of all bytes that went into it. -/
private def instruction (s : String) : IO Does := do
  let [kind, r, at_] := s.splitOn ":" | bad "instruction" s
  let r ← below 4 r
  let at_ ← below (marks - 7) at_
  let stored (count : Nat) : Does := fun m =>
    (⟨m.rest.at_ + 1, m.rest.registers⟩,
      store at_ count (m.rest.registers r) (union m (registerMarks r) count))
  match kind with
  | "s1" => return stored 1
  | "s2" => return stored 2
  | "s4" => return stored 4
  | "s8" => return stored 8
  | "load" => return fun m =>
    (⟨m.rest.at_ + 1, assign m.rest.registers r (word m at_)⟩,
      each (registerMarks r) 8 fun _ => union m (marks + at_) 8)
  | "add" => return fun m =>
    (⟨m.rest.at_ + 1, m.rest.registers⟩,
      store at_ 8 (m.rest.registers r + word m at_) (union m (registerMarks r) 8 ||| union m (marks + at_) 8))
  | _ => bad "instruction" s

/-- After the last instruction the program jumps back to its first. -/
private def guest (program : Array Does) : Does := fun m =>
  match program[m.rest.at_]? with
  | some does => does m
  | none => (⟨0, m.rest.registers⟩, [])

private def start : Guest := ⟨⟨0, fun r => 0x0102030405060708 * (r + 3)⟩, fun _ => 0⟩

/-- Every value of a memory that this program looks at. -/
private def table (mem : Nat → Nat) : Array Nat := Array.ofFn fun i : Fin cells => mem i

private def look (known : Array Nat) (mem : Nat → Nat) (i : Nat) : Nat := known[i]?.getD (mem i)

private theorem look_table (mem : Nat → Nat) : look (table mem) mem = mem := by
  funext i
  simp only [look, table, Array.getElem?_ofFn]
  split <;> rfl

/-- The same machine. A read no longer goes through all earlier writes. -/
private def settled (m : Machine α Nat Nat) : Machine α Nat Nat :=
  let known := table m.mem
  { m with mem := look known m.mem }

private theorem settled_eq (m : Machine α Nat Nat) : settled m = m := by
  simp only [settled, look_table]

private def hexed (digits n : Nat) : String :=
  let text := Nat.toDigits 16 n
  String.ofList (List.replicate (digits - text.length) '0' ++ text)

private def shownRegisters (core : Core) : String :=
  ".".intercalate ((List.range 4).map fun r => hexed 16 (core.registers r))

private def range (m : Guest) (digits start count : Nat) : String :=
  String.join ((List.range count).map fun i => hexed digits (m.mem (start + i)))

private def shown (step : Nat) (m : Guest) : String :=
  ":".intercalate [toString step, toString m.rest.at_, shownRegisters m.rest, range m 2 0 marks,
    range m 1 (registerMarks 0) 32, range m 1 marks marks]

/-- A change by hand. A value that is written has no label. -/
private def touch (s : String) : List String → IO (Option Does)
  | ["hand", r, value, at_, byte] => do
    let r ← below 4 r
    let value ← nat value
    let at_ ← below marks at_
    let byte ← below 256 byte
    return some fun m => (⟨m.rest.at_, assign m.rest.registers r value⟩,
      each (registerMarks r) 8 (fun _ => 0) ++ [(at_, byte), (marks + at_, 0)])
  | ["mark", at_, count, label] => do
    let at_ ← below marks at_
    let count ← nat count
    let label ← below 4 label
    if at_ + count > marks then bad "range" s
    return some fun m => (m.rest, each (marks + at_) count fun _ => 1 <<< label)
  | _ => return none

private abbrev Trip := Session Core Nat Nat

/-- What a session does is one action of the model, or a record that leaves
no space for any other snapshot. -/
private def actions (s : String) : IO (Trip → List (Action Core Nat Nat)) := do
  let fields := s.splitOn ":"
  if let some e ← touch s fields then return fun _ => [.change e]
  match fields with
  | ["run", n] | ["step", n] => let n ← nat n; return fun _ => [.go n]
  | ["record"] => return fun _ => [.record]
  | ["seek", target] => let target ← nat target; return fun _ => [.seek target]
  | ["squeeze"] => return fun trip => .record :: List.replicate trip.held.length .evict
  | _ => bad "action" s

/-- Each byte that a snapshot's writes changed: its first old and last new value. -/
private def changes (writes : List (Write Nat Nat)) : String :=
  let unwritten := Array.replicate cells 0
  let olds := writes.foldr (fun w values => values.setIfInBounds w.key w.old) unwritten
  let news := writes.foldl (fun values w => values.setIfInBounds w.key w.new) unwritten
  let part (name : String) (digits base count : Nat) := (List.range count).filterMap fun i =>
    let (old, new) := (olds[base + i]!, news[base + i]!)
    if old = new then none else some s!"{name}{i}={hexed digits old}>{hexed digits new}"
  let entries := part "l" 1 marks marks ++ part "m" 2 0 marks ++ part "r" 1 (registerMarks 0) 32
  if entries.isEmpty then "-" else ";".intercalate entries

private def snapshot (first : Bool) (x : Snapshot Core Nat Nat) : String :=
  s!"{x.step}:{x.changed.toNat}:{shownRegisters x.rest}:{if first then "-" else changes x.writes}"

private def travel (does : Does) (cap : Nat) (list : List String) : IO String := do
  let mut trip : Trip := .new start
  let mut rows := #[]
  for s in list do
    let mut verdict := "+"
    for action in (← actions s) trip do
      match trip.act does cap action with
      | some next => trip := { next with now := settled next.now }
      | none => verdict := "-"
    rows := rows.push s!"{verdict}{shown trip.step trip.now}:{".".intercalate (trip.held.map (toString ·.step))}"
  let held := match trip.held with
    | [] => []
    | x :: rest => snapshot true x :: rest.map (snapshot false)
  return s!"{"|".intercalate rows.toList} {"/".intercalate held}"

/-- The number of steps is part of the machine here, so that a load restores it. -/
private def branch (does : Does) (list : List String) : IO String := do
  let mut bench : Bench (Nat × Core) Nat Nat := ⟨⟨(0, start.rest), start.mem⟩, []⟩
  let lifted (tick : Nat) (e : Does) : Effect (Nat × Core) Nat Nat := fun m =>
    let (rest, writes) := e ⟨m.rest.2, m.mem⟩
    ((m.rest.1 + tick, rest), writes)
  let mut rows := #[]
  for s in list do
    let fields := s.splitOn ":"
    let move ← match ← touch s fields, fields with
      | some e, _ => pure (.change (lifted 0 e))
      | none, ["run", n] | none, ["step", n] => pure (.go (← nat n))
      | none, ["save"] => pure .save
      | none, ["load", i] => pure (.load (← below bench.saved.length i))
      | none, _ => bad "action" s
    let next := bench.act (lifted 1 does) move
    bench := { next with now := settled next.now }
    rows := rows.push s!"+{shown bench.now.rest.1 ⟨bench.now.rest.2, bench.now.mem⟩}:-"
  return s!"{"|".intercalate rows.toList} -"

private def answer (line : String) : IO String := do
  let [id, kind, cap, _, program, list] := line.splitOn " " | bad "session" line
  let does := guest (← (program.splitOn ",").mapM instruction).toArray
  let list := list.splitOn ","
  match kind with
  | "travel" => return s!"{id} {← travel does (← nat cap) list}"
  | "branch" => return s!"{id} {← branch does list}"
  | _ => bad "kind" kind

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    stdout.putStrLn (← answer line.trimAsciiEnd.toString)
