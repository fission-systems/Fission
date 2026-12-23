import FissionFormal.Replay.Travel
import FissionFormal.Replay.Checkpoint

open Fission.Replay

-- One register, which counts steps. Step `n` writes `n` over cell `n % 2`.
private def guest : Effect Nat Nat Nat := fun m => (m.rest + 1, [((m.rest + 1) % 2, m.rest + 1)])
private def start : Machine Nat Nat Nat := ⟨0, fun _ => 0⟩
private def poke (key value : Nat) : Effect Nat Nat Nat := fun m => (m.rest, [(key, value)])

/-- The step, the register, the first two cells and cell 9, which only a change writes. -/
private def seen (m : Machine Nat Nat Nat) (step : Nat) : List Nat := [step, m.rest, m.mem 0, m.mem 1, m.mem 9]

private def session (cap : Nat) (acts : List (Action Nat Nat Nat)) : Session Nat Nat Nat :=
  (after guest cap start acts).1

private def now (acts : List (Action Nat Nat Nat)) (cap := 100) : List Nat :=
  let s := session cap acts
  seen s.now s.step

private def held (acts : List (Action Nat Nat Nat)) (cap := 100) : List (Nat × Bool) :=
  (session cap acts).held.map fun x => (x.step, x.changed)

private def refuses (acts : List (Action Nat Nat Nat)) (target : Nat) (cap := 100) : Bool :=
  ((session cap acts).seek guest target).isNone

#guard now [.go 3] == [3, 3, 2, 3, 0]
#guard held [.go 3] == [(0, false)]

-- Back to a step without a snapshot, ahead over one, and onto one.
private def three : List (Action Nat Nat Nat) := [.go 2, .record, .go 3, .record, .go 1]
#guard held three == [(0, false), (2, false), (5, false)]
#guard now (three ++ [.seek 3]) == [3, 3, 2, 3, 0]
#guard now (three ++ [.seek 1]) == [1, 1, 0, 1, 0]
#guard now (three ++ [.seek 1, .seek 5]) == [5, 5, 4, 5, 0]
#guard now (three ++ [.seek 1, .seek 7]) == [7, 7, 6, 7, 0]
#guard now (three ++ [.seek 1, .seek 6]) == now three

-- A change belongs to its step. Going there and on gives it again.
private def poked : List (Action Nat Nat Nat) := [.go 2, .change (poke 9 7), .go 2, .record]
#guard held poked == [(0, false), (2, true), (4, false)]
#guard now (poked ++ [.seek 1]) == [1, 1, 0, 1, 0]
#guard now (poked ++ [.seek 1, .seek 3]) == [3, 3, 2, 3, 7]
-- A run from before it goes without it, and what was recorded after it is gone.
#guard now (poked ++ [.seek 1, .go 2]) == [3, 3, 2, 3, 0]
#guard held (poked ++ [.seek 1, .go 2]) == [(0, false)]
#guard now (poked ++ [.seek 1, .go 2, .seek 4]) == [4, 4, 4, 3, 0]
-- A run that stops before it keeps it.
#guard held (poked ++ [.seek 0, .go 1]) == held poked
#guard now (poked ++ [.seek 0, .go 1, .seek 2]) == [2, 2, 2, 1, 7]
-- A new change at an earlier step ends the old future.
#guard held (poked ++ [.seek 1, .change (poke 9 5)]) == [(0, false), (1, true)]
#guard now (poked ++ [.seek 1, .change (poke 9 5), .seek 0, .seek 4]) == [4, 4, 4, 3, 5]
-- A second one at the same step comes after the first.
#guard now [.go 1, .change (poke 9 5), .change (poke 9 6), .seek 0, .seek 1] == [1, 1, 0, 1, 6]

-- With room for two, the start is forgotten and cannot be reached. A refusal changes nothing.
#guard held three 2 == [(2, false), (5, false)]
#guard refuses three 1 2 && !refuses three 2 2 && !refuses three 1
#guard now (three ++ [.seek 1]) 2 == now three
#guard now (three ++ [.seek 2]) 2 == [2, 2, 2, 1, 0]

-- To save space the oldest snapshots go, but never the one that was recorded or restored last.
#guard held (three ++ [.evict]) == [(2, false), (5, false)]
#guard held (three ++ [.evict, .evict, .evict]) == [(5, false)]
#guard held (three ++ [.seek 2, .evict, .evict]) == [(2, false), (5, false)]

-- A snapshot holds the writes since the one before it, with the values they replaced.
#guard (session 100 three).held.map (fun x => x.writes.map fun w => (w.key, w.old, w.new)) ==
  [[], [(1, 0, 1), (0, 0, 2)], [(1, 1, 3), (0, 2, 4), (1, 3, 5)]]

/-- The machine after some moves with checkpoints. -/
private def benched (moves : List (Move Nat Nat Nat)) : List Nat :=
  let b := moves.foldl (Bench.act guest) ⟨start, []⟩
  seen b.now b.now.rest

private def branches : List (Move Nat Nat Nat) := [.go 1, .save, .change (poke 9 7), .go 1, .save, .go 1]
#guard benched branches == [3, 3, 2, 3, 7]
#guard benched (branches ++ [.load 0]) == [1, 1, 0, 1, 0]
#guard benched (branches ++ [.load 0, .go 1]) == [2, 2, 2, 1, 0]
#guard benched (branches ++ [.load 0, .go 1, .load 1]) == [2, 2, 2, 1, 7]
