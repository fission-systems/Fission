import FissionFormal.Solver.Cache
import FissionFormal.Solver.Host

namespace Tests.Structural
open Fission.Solver Fission.Solver.Word

private def x : Expr 8 := .var 0
private def y : Expr 8 := .var 1
private def c : Expr 1 := .var 2
private def k (n : Nat) : Expr 8 := .lit (BitVec.ofNat 8 n)
private def b (op : Bin) (a d : Expr 8) := Expr.bin op a d
private def norm {w} (e : Expr w) := pass structuralOnly e

-- Merged constants wrap at the node width, including zero recipes.
#guard norm (b .add (b .add x (k 253)) (k 3)) == x
#guard norm (b .add (k 5) (b .add (k 253) x)) == b .add x (k 2)
#guard norm (b .add (b .add x (k 2)) (k 3)) == b .add x (k 5)
#guard norm (b .add (k 3) (b .add (k 253) x)) == x
#guard norm (b .add (b .sub x y) y) == x
#guard norm (b .add y (b .sub x y)) == x
#guard norm (b .sub (b .add x y) y) == x
#guard norm (b .sub (b .add y x) y) == x
#guard norm (b .sub (b .add x (k 1)) (k 3)) == b .add x (k 254)
#guard norm (b .sub (b .sub x (k 253)) (k 3)) == x
#guard norm (b .sub (b .sub x (k 254)) (k 3)) == b .sub x (k 1)
#guard norm (b .sub (b .add x (k 2)) (k 2)) == x
#guard norm (b .add (b .sub x y) x) == b .add (b .sub x y) x
#guard norm (b .add (b .add (k 2) x) (k 1)) == b .add (b .add (k 2) x) (k 1)

private def both (op : Bin) (a d expected : Expr 8) : Bool :=
  norm (b op a d) == expected && norm (b op d a) == expected

#guard both .xor (b .xor x y) y x && both .xor (b .xor y x) y x
#guard both .xor (b .xor x (k 7)) (k 5) (b .xor x (k 2))
#guard both .xor (b .xor (k 7) x) (k 5) (b .xor x (k 2))
#guard both .xor (b .xor x (k 3)) (k 3) x
-- The right nested XOR has no literal to merge. Keep the original order.
#guard norm (b .xor (k 3) (b .xor x y)) == b .xor (k 3) (b .xor x y)
#guard both .mul x (k 0) (k 0) && both .mul x (k 1) x
#guard both .band x (k 0) (k 0) && both .band x (k 255) x
#guard both .bor x (k 0) x && both .bor x (k 255) (k 255)
#guard norm (b .band x x) == x && norm (b .bor x x) == x
#guard norm (b .mul (k 128) (k 2)) == k 0
#guard norm (b .band (k 170) (k 15)) == k 10
#guard norm (b .bor (k 170) (k 15)) == k 175
#guard norm (b .udiv (k 1) (k 0)) == b .udiv (k 1) (k 0)

private def cmpCase (op : Cmp) (same diff : BitVec 1) : Bool :=
  norm (.cmp op x x) == .lit same &&
  norm (.cmp op (k 128) (k 127)) == .lit diff &&
  norm (.cmp op x y) == Expr.cmp op x y

#guard cmpCase .eq 1 0 && cmpCase .neq 0 1
#guard cmpCase .ult 0 0 && cmpCase .ule 1 0
#guard cmpCase .slt 0 1 && cmpCase .sle 1 1 && cmpCase .sgt 0 0
#guard [Bin.shl, .lshr, .ashr].all fun op => norm (b op x (k 0)) == x
#guard norm (b .shl x (k 8)) == k 0 && norm (b .lshr x (k 255)) == k 0
#guard norm (b .ashr x (k 8)) == b .ashr x (k 8)
#guard norm (b .ashr (k 128) (k 8)) == k 255 && norm (b .ashr (k 127) (k 9)) == k 0
#guard norm (b .ashr (k 128) (k 2)) == k 224
#guard norm (b .shl (k 1) (k 7)) == k 128 && norm (b .lshr (k 128) (k 7)) == k 1
#guard norm (.bin .shl (.lit 1#64) (.lit 0xffffffffffffffff)) == .lit 0

#guard norm (.concat (k 170) (k 85)) == .lit 0xaa55
#guard norm (.slice x 0 8) == x
#guard norm (.slice (.slice x 2 5) 1 3) == .slice x 3 3
#guard norm (.slice (.concat x y) 8 8) == x
#guard norm (.slice (.concat x y) 0 8) == y
#guard norm (.slice (.concat x y) 7 2) == .slice (.concat x y) 7 2
#guard norm (.slice (.concat (k 1) (k 128)) 7 2) == .lit 3
#guard extract 1 (.concat x y) 8 8 == .slice x 0 8
#guard extract 0 x 0 8 == .slice x 0 8
#guard norm (.mux (.lit 1) x y) == x && norm (.mux (.lit 0) x y) == y
#guard norm (.mux c x x) == x
#guard norm (.mux c (.lit 1#1) (.lit 0#1)) == c
#guard norm (.mux c (.lit 0#1) (.lit 1#1)) == .bin .xor c (.lit 1)
#guard norm (.mux (.bin .xor c (.lit 1)) (.lit 0#1) (.lit 1#1)) == c
#guard norm (.mux (.bin .xor (.lit 1) c) (.lit 0#1) (.lit 1#1)) == c
#guard norm (.mux (.lit 1) c x) == .mux (.lit 1) c x
#guard norm (.mux (.lit 0) c x) == x
#guard norm (.mixed .add c (k 0)) == .mixed .add c (k 0)

#guard hostFold .mul 8 0x101 0x1ff == some 255
#guard hostFold .lshr 8 0x180 1 == some 64
#guard hostFold .ashr 8 0x180 1 == some 192
#guard hostFold .ashr 8 0x180 0xff == some 255
#guard hostFold .shl 64 1 64 == some 0
#guard hostCompare .sgt 8 0x180 0x7f == 0
#guard hostCompare .ult 8 0x100 1 == 1

private def wideTree : Nat → Expr 8
  | 0 => x
  | n+1 => let t := wideTree n; b .add t t

-- 4095 visits fit, a unary-width shift adds one, a second exceeds the cap.
private def limit := b .shl (wideTree 11) x
private def over := b .shl limit x
#guard scan limit == some 8 && (scan over).isNone
#guard scan (.slice over 2 4) == some 4
#guard scan (.cmp .eq over over) == some 1
#guard early (.lit 1) x limit (fun _ => x) (fun _ => limit) == some x
#guard (early (.lit 0) over y (fun _ => over) (fun _ => y)).isNone
#guard (early (.lit 1) c x (fun _ => c) (fun _ => x)).isNone

private def rejected {w} (e : Expr w) : Bool :=
  match checked structuralOnly e true with
  | .error .unsupported => true
  | _ => false

#guard rejected (.lit 0#0) && rejected (.lit 0#65)
#guard rejected (.slice x 7 2) && rejected (.slice x 0 0)
#guard rejected (.slice x 0xffffffff 1)
#guard rejected (.concat (.lit 0#64) c)
#guard rejected (.mixed .add x y)

private def exactFact (n : BitVec 8) : Known 8 :=
  ⟨⟨~~~n, n⟩, ⟨n.toNat, n.toNat⟩, ⟨n.toInt, n.toInt⟩⟩

private def a := exactFact 128
private def d := exactFact 127
private def unknown : Known 8 := ⟨⟨0, 0⟩, ⟨0, 255⟩, ⟨-128, 127⟩⟩

#guard knownCompare .eq a d == some false && knownCompare .eq a a == some true
#guard knownCompare .neq a d == some true && knownCompare .neq a a == some false
#guard knownCompare .ult a d == some false && knownCompare .ult d a == some true
#guard knownCompare .ule a a == some true && knownCompare .ule a d == some false
#guard knownCompare .slt a d == some true && knownCompare .slt d a == some false
#guard knownCompare .sle a a == some true && knownCompare .sle d a == some false
#guard knownCompare .sgt a d == some false && knownCompare .sgt d a == some true
-- The signed minimum gives two determinate comparisons even against top.
#guard knownCompare .sle a unknown == some true && knownCompare .sgt a unknown == some false
#guard [Cmp.eq, .neq, .ult, .ule, .slt, .sle, .sgt].all fun op =>
  (knownCompare op (exactFact 42) unknown).isNone
#guard (Range.interval 42#8 42).singleton == some 42
#guard (Range.interval 42#8 43).singleton.isNone
#guard (Range.wrapped 128#8 0).singleton.isNone
#guard (Range.empty (w := 1)).singleton.isNone && (Range.full (w := 1)).singleton.isNone

private def root := b .mul x (k 1)
private def warm := (intern structuralOnly (Cache.empty 1) root).1

#guard warm.lookup root == some x && warm.remaining == 0
#guard (intern structuralOnly warm root).2 == x
#guard (intern structuralOnly warm (b .sub x x)).1.lookup (b .sub x x) == none
#guard (run structuralOnly warm root true false).2 == root
#guard (run structuralOnly warm root false true).2 == root
#guard (run structuralOnly warm root true true).2 == x

-- The low bit after a left shift is zero. Structural matching alone
-- cannot see through the outer mask. Restrict the facts to this root.
private def lowBit := b .band (b .shl x (k 1)) (k 1)

private def isLowBit {w} (e : Expr w) : Bool :=
  if h : w = 8 then rewidth e h == lowBit else false

private def fromBits : Analysis :=
  { structuralOnly with
    known := fun {w} e =>
      if isLowBit e then some ⟨⟨BitVec.allOnes w, 0⟩, ⟨0, 0⟩, ⟨0, 0⟩⟩ else none }

private def fromRange : Analysis where
  known := fun e =>
    if isLowBit e then some ⟨⟨0, 0⟩, ⟨0, 255⟩, ⟨-128, 127⟩⟩ else none
  range := fun e => if isLowBit e then some (.interval 0 0) else none

#guard norm lowBit == lowBit && pass fromBits lowBit == k 0
#guard (knownFold fromRange lowBit).isNone && pass fromRange lowBit == k 0

-- An identity alias is sound but distinct from the recomputed x.
private def seeded := (Cache.empty 2).insert root root
#guard (intern structuralOnly seeded root).2 == root &&
  (intern structuralOnly seeded root).1.remaining == 1

-- Materialization failure returns the input but keeps the new alias.
private def failedRead := run structuralOnly (Cache.empty 1) root true false
#guard failedRead.2 == root && failedRead.1.lookup root == some x

end Tests.Structural
