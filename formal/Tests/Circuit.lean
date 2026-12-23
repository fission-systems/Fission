import FissionFormal.Solver.BitBlast
import FissionFormal.Solver.RUP

namespace Tests.Circuit
open Fission.Solver.AIG

private def a : Lit := ⟨1, false⟩
private def b : Lit := ⟨2, false⟩
private def z : Lit := ⟨3, false⟩
private def inputs : Graph := [.input, .input]
private def shared : Graph := .gate a b.flip :: inputs
private def x : Values := fun i => i == 1

#guard (addAnd inputs a zero).2 == zero
#guard (addAnd inputs zero.flip b).2 == b
#guard (addAnd inputs a a.flip).2 == zero
#guard (addAnd inputs b b).2 == b
#guard (addAnd shared b.flip a).2 == z
#guard (addAnd shared b.flip a).1.length == 3
#guard (addAnd shared b a).1.length == 4
#guard z.read (run x shared)
#guard !(z.flip.read (run x shared))

-- Local rewrites, in both operand orders and all phases of an existing gate.
private def signs (l : Lit) : List Lit := [l, l.flip]
private def grown (g : Graph) (p : Graph × Lit) : Nat := p.1.length - g.length
#guard (signs a).all fun p => (signs b).all fun q =>
  let (g, inner) := addAnd inputs p q
  let (h, other) := addAnd g p q.flip
  addAnd h p inner == (h, inner) && addAnd h inner p == (h, inner) &&
  addAnd h p.flip inner == (h, zero) && addAnd h p inner.flip == (h, other) &&
  addAnd h p.flip inner.flip == (h, p.flip)
-- Restriction to a new pair appends one gate. Its operands are not rewritten again.
#guard addAnd shared a z.flip == (.gate a b :: shared, ⟨4, false⟩)

private def three : Graph := .input :: inputs
private def s : Lit := ⟨3, false⟩
private def parity := addXor three a b
private def choice := addIte three s a b
#guard grown three parity == 3 && grown three choice == 3
#guard (signs a).all fun p => (signs b).all fun q =>
  let out := if p.inv ^^ q.inv then parity.2.flip else parity.2
  addXor parity.1 p q == (parity.1, out) && addXor parity.1 q p == (parity.1, out)
#guard (signs a).all fun t => (signs b).all fun e =>
  let (g, out) := addIte three s t e
  addIte g s.flip e t == (g, out) && addIte g s t.flip e.flip == (g, out.flip) &&
  addIte g s.flip e.flip t.flip == (g, out.flip)
-- The arms are gated in the caller's order, whatever the selector's phase.
#guard (signs s).all fun c => (signs a).all fun t => (signs b).all fun e =>
  match (addIte three c t e).1 with
  | _ :: .gate g y :: .gate f x :: _ => (f, x.idx, g, y.idx) == (c, a.idx, c.flip, b.idx)
  | _ => false
#guard [zero, zero.flip].all fun k => (signs s).all fun c => (signs a).all fun d =>
  grown three (addIte three c k d) == 1 && grown three (addIte three c d k) == 1

private def u := Bit.wire a
private def v := Bit.wire b
private def select := Bit.mux u (u.xor v) v
private def lowered := blast inputs select
private def many := blastAll inputs [u.conj v.neg, v.neg.conj u, select]
#guard many.2.map (Lit.read (run x many.1)) == [true, true, true]
#guard (blastAll inputs [u.conj v.neg, v.neg.conj u]).1.length == 3
#guard lowered.2.read (run x lowered.1)
#guard !(lowered.2.read (run (fun _ => true) lowered.1))
#guard (equalBits [u] [u,v]).eval x
#guard !(equalBits [u] [u,u]).eval x
#guard (equalBits [] []).eval x
#guard value x (ripple [u,u] [u] v 2).1 == 0
#guard (ripple [u,u] [u] v 2).2.eval x
#guard value x (ripple [u] [u,v,v] u 3).1 == 3

-- Non-identity numbering. AIG 1,2,3 become CNF 2,3,4.
private def names : Names := ⟨Nat.succ, Nat.pred, fun _ _ => Nat.succ_pos _, fun _ _ => rfl⟩
private def p : Lit := ⟨4, false⟩
#guard assertLit names zero.flip == []
#guard assertLit names zero == [[]]
#guard encode names shared [z.flip] ==
  [[p.flip, b], [p.flip, z.flip], [b.flip, z, p], [p.flip]]
#guard delta names 3 [.gate z a] ==
  [[⟨5, true⟩, p], [⟨5, true⟩, b], [p.flip, b.flip, ⟨5, false⟩]]
#guard project names (liftModel names (run x shared)) 3

private def units : Formula := [[a], [a.flip]]
#guard RUP.check units [.add [] units]
#guard !(RUP.check units [])
#guard !(RUP.check units [.delete [a], .add [] units])
#guard !(RUP.check [[a]] [.add [] units])
#guard !(RUP.check [[a, b]] [.add [] [[a, b]]])
#guard !(RUP.check [[a]] [.add [a.flip] [[a]], .add [] units])
#guard RUP.check [[a, b], [b.flip], [a.flip]]
  [.add [a] [[a, b], [b.flip]], .delete [a, b], .add [] units]

end Tests.Circuit
