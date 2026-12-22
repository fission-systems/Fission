import FissionFormal.Solver.Soundness
import Tests.CircuitObserve

/-! Execute only the Lean model. No expected value or rule label is supplied. -/

open Fission.Foundation Fission.Solver Fission.Solver.Word

private def ruleName : Rule → String
  | .addFold => "add.fold"
  | .addZeroLeft => "add.zero_left"
  | .addZeroRight => "add.zero_right"
  | .subFold => "sub.fold"
  | .subZeroRight => "sub.zero_right"
  | .subSelf => "sub.self"
  | .xorFold => "xor.fold"
  | .xorZeroLeft => "xor.zero_left"
  | .xorZeroRight => "xor.zero_right"
  | .xorSelf => "xor.self"

private def payload (s : String) : IO Raw := do
  let some n := s.toNat? | throw (IO.userError "expected unsigned payload")
  if n ≥ 2^64 then throw (IO.userError "payload outside u64")
  return BitVec.ofNat 64 n

private def leaf (w : Nat) (s : String) : IO Node := do
  if s == "x" || s == "y" then return ⟨true, some w, none⟩
  return ⟨true, some w, some (w, ← payload s)⟩

private def operand (i j : Nat) (a b : String) : Option String :=
  if i == 0 then some a else if i == j then some b else none

#guard operand 2 1 "x" "y" == none
#guard operand 1 0 "x" "x" == none

private def localResult (op : Op) (wa wb : Nat) (a b : String) : IO String := do
  let x ← leaf wa a
  let y ← leaf wb b
  let j := if wa == wb && a == b then 0 else 1
  let d : Dag := fun i => if i == 0 then x else y
  let some (rule, recipe) := localRewrite d op 0 j | return "- miss 0 0"
  match recipe with
  | .existing i =>
    let some name := operand i j a b | throw (IO.userError "node outside operand pair")
    let some w := pureWidth d i | throw (IO.userError "invalid existing node")
    return s!"{ruleName rule} {name} {w} 0"
  | .const w k => return s!"{ruleName rule} const {w} {k.toNat}"

private def treeResult {w : Nat} (op : String) (e : Expr w) : IO String := do
  let out := pass structuralOnly e
  if out == e then return "- miss 0 0"
  let some k := out.literal | throw (IO.userError "unexpected nonconstant result")
  return s!"{op}.fold const {w} {k.toNat}"

private def observe (op : String) (wa wb : Nat) (a b : String) : IO String := do
  if op.startsWith "circuit." then
    let some x := a.toNat? | throw (IO.userError "invalid circuit input")
    let some y := b.toNat? | throw (IO.userError "invalid circuit selector")
    let (width, val) ← Tests.CircuitObserve.observe (op.drop 8).toString wa wb x y
    return s!"{op} observation {width} {val}"
  let localOp : Option Op := match op with
    | "add" => some .add
    | "sub" => some .sub
    | "xor" => some .xor
    | _ => none
  if wa != wb || !(wordWidth wa) then
    let some k := localOp | throw (IO.userError "unsupported local shape")
    return ← localResult k wa wb a b
  if let some k := localOp then
    if a.toNat?.isNone || b.toNat?.isNone then return ← localResult k wa wb a b
  let term := fun (s : String) => show IO (Expr wa) from do
    if s == "x" then return .var 0
    if s == "y" then return .var 1
    return .lit ((← payload s).setWidth wa)
  let x ← term a
  let y ← term b
  if op == "budget_add" then
    let e := Expr.bin .add x y
    let .ok out := checked structuralOnly e false | throw (IO.userError "budget failure")
    if out != e then throw (IO.userError "budget fallback changed the input")
    return s!"pass.intern_failure original {wa} 0"
  let result ← match op with
    | "add" => treeResult op (.bin .add x y)
    | "sub" => treeResult op (.bin .sub x y)
    | "xor" => treeResult op (.bin .xor x y)
    | "mul" => treeResult op (.bin .mul x y)
    | "and" => treeResult op (.bin .band x y)
    | "or" => treeResult op (.bin .bor x y)
    | "shl" => treeResult op (.bin .shl x y)
    | "lshr" => treeResult op (.bin .lshr x y)
    | "ashr" => treeResult op (.bin .ashr x y)
    | "eq" => treeResult op (.cmp .eq x y)
    | "neq" => treeResult op (.cmp .neq x y)
    | "ult" => treeResult op (.cmp .ult x y)
    | "ule" => treeResult op (.cmp .ule x y)
    | "slt" => treeResult op (.cmp .slt x y)
    | "sle" => treeResult op (.cmp .sle x y)
    | "sgt" => treeResult op (.cmp .sgt x y)
    | _ => throw (IO.userError "unknown operation")
  if let some k := localOp then
    if result != (← localResult k wa wb a b) then
      throw (IO.userError "snapshot and tree disagree")
  return result

def main : IO Unit := do
  let input ← IO.getStdin
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let [id, op, wa, wb, a, b] := line.trimAscii.toString.splitOn " "
      | throw (IO.userError "malformed vector")
    let some u := wa.toNat? | throw (IO.userError "invalid left width")
    let some v := wb.toNat? | throw (IO.userError "invalid right width")
    let result ← observe op u v a b
    IO.println s!"{id} {result}"
