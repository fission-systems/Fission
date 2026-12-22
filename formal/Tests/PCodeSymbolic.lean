import FissionFormal.PCode.Symbolic

open Fission.PCode.Execution Fission.PCode.Symbolic
open Fission.Solver (Env)

private def zeroed : State := fun _ _ => 0
-- RAM byte 9 refuses writes.
private def hole : Layout := ⟨.little, fun a sp i => !(sp == .ram && a == .write && i == 9)⟩

private def mark (i : Nat) : Ctl :=
  .data 1 (.intAdd (.reg i) (.slot (.reg i)) (.imm 1))

private def test (t : Test) (n : Nat) (dst : Nat) (a b : Input n) : Ctl := .data n (.test t (.reg dst) a b)

private def reg (i : Nat) : Input n := .slot (.reg i)

-- Registers 0 and 1 are the inputs.
private def start : SState := begin zeroed fun space i => if space == .register && i < 2 then some i else none
private def env (x y : Nat) : Env := fun | 0 => .ofNat _ x | _ => .ofNat _ y

private def run (xs : List (List Ctl)) (x y : Nat) : Path := trace hole (flatten 0 xs) (env x y) 100 start 0
private def every (xs : List (List Ctl)) : List Path := paths hole (flatten 0 xs) 100 start 0

private def sides (p : Path) : List Bool := p.decisions.map (·.taken)

/-- The first `n` registers where the path of `p` takes the inputs `x` and `y`. -/
private def leaves (p : Path) (x y n : Nat) : Option (List Nat) :=
  (p.at (env x y)).map fun h => (List.range n).map fun i => (h.state .register i).toNat

-- What each test answers, and that its expression says so.
private def answers (t : Test) (x y : BitVec 8) (b : Bool) : Bool :=
  t.eval x y == b && (testExpr t (.lit x) (.lit y)).eval (env 0 0) == BitVec.ofBool b

#guard answers .carry 0xff 1 true && answers .carry 0xfe 1 false
#guard answers .scarry 0x7f 1 true && answers .scarry 0x80 0xff true && answers .scarry 0xff 1 false
#guard answers .sborrow 0x80 1 true && answers .sborrow 0 0x80 true && answers .sborrow 0 1 false
#guard answers .slt 0x80 0 true && answers .ult 0x80 0 false && answers .sle 5 5 true
-- 1 and 2 are both true and share no bit.
#guard answers .and 1 2 true && answers .xor 1 2 false && answers .or 0 0 false

-- `if (r0 < 5) goto end; r3 += 1`, then `if (r1) goto end; r4 += 1`.
private def two : List (List Ctl) :=
  [[test .ult 1 2 (reg 0) (.imm 5), .cond 1 (reg 2) (.rel 2), mark 3],
   [.cond 1 (reg 1) (.rel 2), mark 4]]

#guard sides (run two 4 0) == [true, false]
#guard leaves (run two 4 0) 4 0 5 == some [4, 0, 1, 0, 1]
-- The path of 4 also tells where 3 ends. It does not hold for 5, whose path differs first at 0.
#guard (run two 4 0).holds (env 3 0) && leaves (run two 4 0) 3 0 5 == some [3, 0, 1, 0, 1]
#guard !(run two 4 0).holds (env 5 0) && sides (run two 5 0) == [false, false]
#guard ((run two 4 0).decisions.findIdx? (!·.holds (env 4 7))) == some 1

-- Four paths, and each input satisfies one of them.
#guard (every two).length == 4
#guard (List.range 256).all fun x => ((every two).filter (·.holds (env x (x / 7)))).length == 1

-- A known condition decides nothing. One symbolic byte of a condition is enough.
#guard sides (run [[.cond 1 (.imm 1) (.rel 2), mark 3]] 1 0) == []
#guard sides (run [[.cond 2 (reg 1) (.rel 2), mark 3]] 0 0) == [false]

-- `do r0 -= 1 while (r0)`: one decision per round, and the path is that of 3 alone.
private def loop : List (List Ctl) :=
  [[.data 1 (.intAdd (.reg 0) (reg 0) (.imm 0xff)), .cond 1 (reg 0) (.rel (-1))]]
#guard sides (run loop 3 0) == [true, true, false]
#guard (List.range 256).filter (fun x => (run loop 3 0).holds (env x 0)) == [3]
-- The run of 0 needs 256 rounds. A path without an end says nothing about a state.
#guard (run loop 0 0).halt.isNone && (run loop 0 0).decisions.length == 50

-- One side is refused after its first operation, which stays.
private def refused : List (List Ctl) :=
  [[.cond 1 (reg 0) (.rel 3), mark 3, .data 4 (.store 8 (reg 0))], [mark 4]]
#guard leaves (run refused 0 7) 0 7 5 == some [0, 7, 0, 1, 0]
#guard leaves (run refused 1 7) 1 7 5 == some [1, 7, 0, 0, 1]
#guard match (run refused 0 7).at (env 0 7) with
  | some ⟨_, 2, .stop (.fault (.denied ..)) (some 9)⟩ => true
  | _ => false

-- An address that depends on the input is an expression of the path.
#guard match (run [[.jump 2 (reg 0)]] 0x34 0x12).at (env 0x35 0x12) with
  | some ⟨_, 1, .jump a⟩ => a == 0x1235
  | _ => false
