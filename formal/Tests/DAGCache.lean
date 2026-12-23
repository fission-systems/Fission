import FissionFormal.Solver.DAGCache

namespace Tests.DAGCache
open Fission.Solver.Word Fission.Solver.Word.DAG

private def both : Mode := ⟨true, true⟩
private def off : Mode := ⟨false, false⟩
private def v : Expr 4 := .var 7
private def one : Expr 4 := .lit 1
private def max4 : Expr 4 := .lit 15
private def wrap : Expr 4 := .bin .add one max4
private def put {w} (e : Expr w) : Event := .put 100 ⟨w,e⟩
private def build (m : Mode) := [put v, put one, put max4, put wrap].foldl step (empty m)
private def s := build both

-- An incomplete parent never gets a slot. Full tables can reuse old IDs.
#guard (insert (empty both) 10 wrap).2.isNone
#guard (insert (step (empty both) (put one)) 10 wrap).2.isNone
#guard s.next == 4
#guard (insert s 0 wrap).2 == some 3
#guard (insert s 4 (.var (w := 4) 8)).2.isNone
#guard (insert s 5 (.var (w := 4) 8)).2 == some 4
#guard (insert s 5 (.var (w := 5) 7)).2 == some 4
#guard (insert s 5 (.bin .add one one)).2 == some 4
#guard (insert s 5 (.bin .add max4 one)).2 == some 4
#guard (insert s 5 (.slice v 1 4)).2.isNone
#guard (insert s 5 (.mixed .add v one)).2.isNone
#guard (insert s 5 (.var (w := 0) 0)).2.isNone
#guard (insert s 5 (.var (w := 65) 0)).2.isNone
#guard (insert s 5 (.var (w := 64) 0)).2 == some 4

-- Synthetic frontier to exercise the sentinel without allocating 2^32 cells.
#guard (insert {s with next := 2^32 - 1} (2^32) (.var (w := 1) 1)).2.isNone
#guard (insert {s with next := 2^32 - 2} (2^32) (.var (w := 1) 1)).2 == some (2^32 - 2)
#guard (configure s false both).2
#guard !(configure s true off).2
#guard !(configure (empty both) false off).2
#guard (configure (empty both) true off).1.mode == off
#guard ((analysis s).range wrap).bind Range.singleton == some 0
#guard ((analysis s).known wrap).any (fun k => k.unsigned.hi == 0)
#guard ((analysis (build ⟨true,false⟩)).range wrap).isNone
#guard ((analysis (build ⟨true,false⟩)).known wrap).any (fun k => k.unsigned.hi == 0)
#guard ((analysis (build ⟨false,true⟩)).known wrap).isNone
#guard ((analysis (build ⟨false,true⟩)).range wrap).bind Range.singleton == some 0
#guard ((analysis (build off)).known wrap).isNone
#guard ((analysis (build off)).range wrap).isNone

-- The consumer can use a cached bound on a nonliteral child.
private def mask : Expr 4 := .bin .band v one
private def more := [put mask, put (.lit 2#4), .setMode true off].foldl step s
#guard pass (analysis more) (.cmp .ult mask (.lit 2)) == .lit 1
#guard (insert more 0 wrap).2 == some 3
#guard ((analysis more).range wrap).bind Range.singleton == some 0

-- Check the order of operands and the last edge of a three-child node.
private def flag : Expr 1 := .lit 1
private def pair : Expr 8 := .concat one max4
private def high : Expr 4 := .slice pair 4 4
private def choice : Expr 4 := .mux flag high max4
private def partialStore := [put flag, put pair].foldl step s
private def fullStore := [put high, put choice, put (.mixed .add flag max4)].foldl step partialStore
#guard (insert partialStore 100 choice).2.isNone
#guard (insert partialStore 100 (.mux flag one high)).2.isNone
#guard ((analysis fullStore).range pair).bind Range.singleton == some 31
#guard ((analysis fullStore).range high).bind Range.singleton == some 1
#guard ((analysis fullStore).range choice).bind Range.singleton == some 1
#guard ((analysis fullStore).range (.mixed .add flag max4)).bind Range.singleton == some 0

end Tests.DAGCache
