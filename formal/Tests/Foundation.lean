import FissionFormal.Foundation.BitVector

open Fission.Foundation

#guard (decode 0 0).isNone
#guard (decode 65 0).isNone
#guard decode 1 3 == some 1
#guard decode 32 0x100000001 == some 1
#guard decode 64 0xffffffffffffffff == some 0xffffffffffffffff
#guard masked 32 0x100000000 == 0
#guard (1#1 + 1#1 == 0) && (1#1).uaddOverflow 1
#guard 0#32 - 1 == 0xffffffff
#guard (0x7fffffff#32).saddOverflow 1
#guard (0x80000000#32).ssubOverflow 1
#guard (0x8000000000000000#64 * 2) == 0
#guard (1#1).toInt == -1
#guard (1#1).signExtend 64 == 0xffffffffffffffff
#guard (1#1).setWidth 64 == 1
#guard ((0xf0000000#32 ++ 0xf#32).extractLsb' 28 8) == 0
#guard ((0xaaaa5555#32 ++ 0xf0000000#32).extractLsb' 28 8) == 0x5f
#guard (0xff#8 &&& 0x55) ^^^ (0x80 ||| 0x01) == 0xd4
#guard shl 1#64 63 == 0x8000000000000000
#guard shl 1#64 0xffffffffffffffff == 0
#guard 0xffffffff#32 >>> 32 == 0
#guard (0x80000000#32).sshiftRight 33 == 0xffffffff
#guard (1#1).sshiftRight 1 == 1
#guard (0x80000000#32).rotateLeft 33 == 1
#guard (1#64).rotateRight 65 == 0x8000000000000000

private def divisionEdges (w : Nat) : Bool :=
  let m := BitVec.intMin w
  let ones := BitVec.allOnes w
  Evaluator.udiv m 0 == 0 && Evaluator.urem m 0 == 0 &&
  Evaluator.sdiv m 0 == 0 && Evaluator.srem m 0 == 0 &&
  SMT.udiv m 0 == ones && SMT.urem m 0 == m &&
  SMT.sdiv m 0 == 1 && SMT.sdiv (0#w) 0 == ones &&
  SMT.srem m 0 == m && SMT.smod m 0 == m &&
  Evaluator.sdiv m ones == m && Evaluator.srem m ones == 0 &&
  SMT.sdiv m ones == m && SMT.srem m ones == 0 && SMT.smod m ones == 0

#guard divisionEdges 1 && divisionEdges 32 && divisionEdges 64
#guard SMT.srem (-5#32) 3 == -2
#guard SMT.smod (-5#32) 3 == 1
