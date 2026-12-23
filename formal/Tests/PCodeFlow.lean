import FissionFormal.PCode.Flow

open Fission.PCode.Execution

private def zeroed : State := fun _ _ => 0
private def open' : Layout := ⟨.little, fun _ _ _ => true⟩
-- RAM byte 9 refuses writes.
private def hole : Layout := ⟨.big, fun a sp i => !(sp == .ram && a == .write && i == 9)⟩

private def mark (i : Nat) : Ctl :=
  .data 1 (.intAdd (.reg i) (.slot (.reg i)) (.imm 1))

private def isNext : Exit → Bool
  | .next => true
  | _ => false

private def leaves (a : BitVec 64) : Exit → Bool
  | .jump b => a == b
  | _ => false

private def refuses (i : Nat) : Exit → Bool
  | .stop (.fault (.denied ..)) x => x == some i
  | _ => false

/-- Both meanings of a block, checked against each other and an expectation. -/
private def shows (l : Layout) (xs : List (List Ctl)) (steps ended : Nat) (exit : Exit → Bool)
    (registers : List (BitVec 8)) : Bool :=
  let same (h : Halt) := h.steps == steps && exit h.exit &&
    (List.range registers.length).map (h.state .register) == registers
  match runBlock l xs 100 zeroed, runInsns l xs 100 zeroed with
  | some flat, some (alone, k) => same flat && same alone && k == ended
  | _, _ => false

-- Distances count from the branch. The end of the instruction is allowed.
#guard resolve 3 1 (-1) == some 0
#guard resolve 3 1 0 == some 1
#guard resolve 3 1 2 == some 3
#guard resolve 3 1 3 == none
#guard resolve 3 1 (-2) == none

#guard shows open' [[mark 0, .goto (.rel 2), mark 1], [], [mark 2]] 3 3 isNext [1, 0, 1]
-- A loop in the second instruction goes back to its own start, not the block's.
#guard shows open' [[mark 0], [mark 1, .data 1 (.store 0 (.slot (.reg 1))),
    .data 1 (.intAdd (.reg 2) (.slot (.reg 1)) (.imm 0xfd)), .cond 1 (.slot (.reg 2)) (.rel (-3))]]
  13 2 isNext [1, 3, 0]
-- Address 1 is guest code, not the next operation.
#guard shows open' [[mark 0, .goto (.addr 1), mark 1], [mark 2]] 2 0 (leaves 1) [1, 0, 0]
#guard shows open' [[mark 0], [.jump 2 (.imm 0xffff)], [mark 1]] 2 1 (leaves 0xffff) [1, 0]
-- Any byte of the condition decides.
#guard shows open' [[.cond 2 (.imm 0x100) (.rel 2), mark 0], [mark 1]] 2 2 isNext [0, 1]
#guard shows open' [[.cond 2 (.imm 0) (.rel 2), mark 0], [mark 1]] 3 2 isNext [1, 1]
-- The base of the refused store is 8. What ran before it stays.
#guard shows hole [[mark 0], [mark 1, .data 4 (.store 8 (.imm 1)), mark 1]] 2 1 (refuses 9) [1, 1]
-- A distance out of the instruction stops there, and so does width 9.
#guard shows open' [[mark 0], [.goto (.rel 2)]] 1 1
  (fun | .stop .unsupported none => true | _ => false) [1]
#guard shows open' [[mark 0], [.jump 9 (.imm 0)]] 1 1
  (fun | .stop (.fault (.invalidWidth 9)) none => true | _ => false) [1]

-- A branch to itself never ends, whatever the fuel.
#guard (runBlock open' [[.goto (.rel 0)]] 1000 zeroed).isNone
#guard (runInsns open' [[.goto (.rel 0)]] 1000 zeroed).isNone
