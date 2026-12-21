import FissionFormal.Solver.BitBlast
import FissionFormal.Solver.RUP

/-! Executable conformance fixtures. Inputs carry no expected results.
CNF witnesses are found by bounded enumeration, independently of CDCL. -/
namespace Tests.CircuitObserve
open Fission.Solver.AIG

private def x : Lit := ⟨1, false⟩
private def y : Lit := ⟨2, false⟩
private def c : Lit := ⟨3, false⟩
private def d : Lit := ⟨4, false⟩
private def e : Lit := ⟨5, false⟩
private def inputs : Graph := [.input, .input]
private def first : Graph := .gate x y.flip :: .input :: inputs
private def last : Graph := [.gate d c]
private def graph := last ++ first

private def env (a : Nat) : Values := fun i => a.testBit (i - 1)
private def edge (n : Nat) : Lit := ⟨n / 2, n.testBit 0⟩
private def sign (l : Lit) (neg : Bool) := if neg then l.flip else l
private def pack (v : Values) (ls : List Lit) :=
  ls.foldr (fun l n => (l.read v).toNat + 2 * n) 0

private def names : Names := ⟨id, id, fun _ h => h, fun _ _ => rfl⟩
private def swap (i : Nat) := if i = 9 then 1 else if i = 1 then 9 else i
private def sparse : Names := ⟨swap, swap, by unfold swap; intros; grind,
  by unfold swap; intros; grind⟩

private def holds (a : Nat) (f : Formula) : Bool :=
  f.all fun clause => clause.any (Lit.read (env a))

private def witness (g : Graph) (roots : List Lit) (n a : Nat) : Option Nat :=
  let f := encode names g roots
  (List.range (2 ^ (g.length - n))).findSome? fun aux =>
    let mask := a + 2^n * aux
    if holds mask f then some mask else none

private def bits (w n : Nat) : List Bit :=
  (List.range w).map fun i => .wire (sign zero (n.testBit i))

private def word (op : String) (u v a b : Nat) : Nat × Nat :=
  let l := bits u a
  let r := bits v b
  if op == "equal" then (1, ((equalBits l r).eval (env 0)).toNat)
  else
    let cin := Bit.wire (sign zero (b.testBit v))
    let (out, _) := ripple l r cin (max u v)
    (out.length, value (env 0) out)

private def unit (a b : Nat) : Bool :=
  let start := [sign x (a == 0)]
  let stop := [sign y (b == 0)]
  let forward := [x.flip, y]
  let backward := [x, y.flip]
  RUP.conflict [start, forward, backward, stop] []
    [start, if a == 0 then backward else forward, stop]

private def proof (a b : Nat) : Bool :=
  let l := sign x (a == 0)
  let pair := [l, y]
  let f := [pair, [y.flip], [l.flip]]
  let beginSteps : List RUP.Step := [.add [l] [[y.flip], pair], .delete pair]
  let finish := RUP.Step.add [] [[l], [l.flip]]
  let tail := if b == 0 then [finish] else if b == 1 then [.delete [l], finish] else []
  RUP.check f (beginSteps ++ tail)

private def refute (a b : Nat) : Bool :=
  let chosen := if a == 0 then x else y
  let other := sign chosen (b == 1)
  let (g, roots) := blastAll inputs [.conj (.wire x) (.wire y), .wire other]
  let f := encode names g roots
  RUP.check f [.add [] [[c], [c.flip, chosen], [other]]]

private def formula (op : String) (a b : Nat) : IO (Nat × Nat) := do
  let p := Bit.conj (.wire x) (.wire y)
  let q := Bit.xor (.wire x) (.wire y)
  let (g, roots) := blastAll inputs [p, if b == 0 then q else q.neg]
  if op == "blast" then return (roots.length, pack (run (env a) g) roots)
  return (1, (witness g roots 2 a).isSome.toNat)

private def observeBool (op : String) (a b : Nat) : IO Bool := do
  let v := env a
  let l := Bit.wire x
  let r := Bit.wire y
  match op with
  | "polarity" => return (edge b).flip.read v
  | "or" => return (l.disj r).eval v
  | "xor" => return (l.xor r).eval v
  | "mux" => return (l.mux r (.wire c)).eval v
  | "rename" => return (rename sparse ⟨if b < 2 then 9 else 2, b.testBit 0⟩).read v
  | "gate" => return holds a (clauses names 3 (.gate (sign x (b.testBit 0)) (sign y (b.testBit 1))))
  | "assert" => return holds a (assertLit names (edge b))
  | "delta" => return holds a (delta names first.length last)
  | "graph" => return holds a (defs names graph)
  | "sat" => return (witness graph [sign e (b == 1)] 3 a).isSome
  | "unit" => return unit a b
  | "proof" => return proof a b
  | "refute" => return refute a b
  | _ => throw (IO.userError "unknown circuit")

def observe (op : String) (u v a b : Nat) : IO (Nat × Nat) := do
  match op with
  | "equal" | "ripple" => return word op u v a b
  | "blast" | "query" => formula op a b
  | "sharing" =>
    let (g, t) := addAnd inputs x y.flip
    let (h, u') := addAnd g y.flip (sign x (b != 0))
    let same := t == u' && g.length == h.length
    return (3, pack (run (env a) h) [t, u'] + 4 * same.toNat)
  | "and" =>
    let (g, out) := addAnd inputs (edge (b / 6)) (edge (b % 6))
    let code := 2 * out.idx + out.inv.toNat
    return (4, 2 * code + (out.read (run (env a) g)).toNat)
  | "adder" =>
    let (s, carry) := fullAdder (.wire x) (.wire y) (.wire c)
    return (2, (s.eval (env a)).toNat + 2 * (carry.eval (env a)).toNat)
  | "project" =>
    let some mask := witness graph [] 3 a | throw (IO.userError "missing model")
    let projected := project names (env mask)
    let recovered := pack (run projected graph) [d, e]
    unless recovered == pack projected [d, e] do throw (IO.userError "bad projection")
    return (2, recovered)
  | _ => return (1, (← observeBool op a b).toNat)

end Tests.CircuitObserve
