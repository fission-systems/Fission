import FissionFormal.Replay.Machine

/-! A debugging session over a recorded run, as `ttd_seek` and the functions
around it in `fission-emulator` do it. Definitions only. -/

namespace Fission.Replay

/-- A recorded step. `writes` are those since the snapshot before it, and
`changed` says that the machine was changed at this step after it got there. -/
structure Snapshot (Rest Key Val : Type) where
  step : Nat
  rest : Rest
  writes : List (Write Key Val)
  changed : Bool

/-- `anchor` is the step last recorded or restored, and `trace` the writes
since then. `held` is in the order of the steps. -/
structure Session (Rest Key Val : Type) where
  now : Machine Rest Key Val
  step : Nat
  anchor : Nat
  trace : List (Write Key Val)
  held : List (Snapshot Rest Key Val)

inductive Action (Rest Key Val : Type) where
  /-- Run some instructions, all at once or one by one. -/
  | go (n : Nat)
  /-- Record the current step. -/
  | record
  /-- Change the machine by hand. -/
  | change (e : Effect Rest Key Val)
  | seek (target : Nat)
  /-- Forget the oldest snapshot to save space, unless it is the anchor. Rust
  does this right after it recorded, when the anchor is the newest one. -/
  | evict

variable {Rest Key Val : Type} [DecidableEq Key]

/-- A session starts with one snapshot. -/
def Session.new (start : Machine Rest Key Val) : Session Rest Key Val :=
  ⟨start, 0, 0, [], [⟨0, start.rest, [], false⟩]⟩

/-- Forget the snapshots from step `k` on. -/
def Session.drop (s : Session Rest Key Val) (k : Nat) : Session Rest Key Val :=
  { s with held := s.held.filter (·.step < k) }

/-- Run `n` instructions. The recording stays as it is. -/
def Session.advance (guest : Effect Rest Key Val) (s : Session Rest Key Val) :
    Nat → Session Rest Key Val
  | 0 => s
  | n + 1 =>
    let (now, writes) := guest.act s.now
    ({ s with now, step := s.step + 1, trace := s.trace ++ writes } : Session Rest Key Val).advance guest n

/-- The first snapshot that the machine ran past since its anchor and that
satisfies `p`. -/
def Session.passed (s : Session Rest Key Val) (p : Snapshot Rest Key Val → Bool) : Option Nat :=
  (s.held.find? fun x => s.anchor < x.step && x.step ≤ s.step && p x).map (·.step)

/-- A run that went over a change without it leaves the recording there. -/
def Session.settle (s : Session Rest Key Val) : Session Rest Key Val :=
  match s.passed (·.changed) with
  | some k => s.drop k
  | none => s

/-- Forget what was passed, so that `trace` can become a snapshot's writes. -/
def Session.clear (s : Session Rest Key Val) : Session Rest Key Val :=
  match s.passed fun _ => true with
  | some k => s.drop k
  | none => s

/-- The recorder makes room for one more when it holds `cap`. -/
def room (cap : Nat) (held : List (Snapshot Rest Key Val)) : List (Snapshot Rest Key Val) :=
  if cap ≤ held.length then held.tail else held

/-- Record the current step. A snapshot that is there already takes the new
writes after its own, and counts as changed. -/
def Session.commit (cap : Nat) (changed : Bool) (s : Session Rest Key Val) : Session Rest Key Val :=
  let before := s.held.filter (·.step < s.step)
  let held := match s.held.find? (·.step == s.step) with
    | some x => before ++ [⟨s.step, s.now.rest, x.writes ++ s.trace, true⟩]
    | none => room cap before ++ [⟨s.step, s.now.rest, s.trace, changed⟩]
  { s with anchor := s.step, trace := [], held }

def Session.alter (e : Effect Rest Key Val) (s : Session Rest Key Val) : Session Rest Key Val :=
  let (now, writes) := e.act s.now
  { s with now, trace := s.trace ++ writes }

/-- The writes of the snapshots after step `a` and up to step `b`. -/
def between (held : List (Snapshot Rest Key Val)) (a b : Nat) : List (Write Key Val) :=
  (held.filter fun x => a < x.step && x.step ≤ b).flatMap (·.writes)

/-- Put the machine of a snapshot back. Memory goes through the anchor: take
the traced writes back, then those of whole snapshots, or make those again. -/
def Session.restore (s : Session Rest Key Val) (x : Snapshot Rest Key Val) : Session Rest Key Val :=
  let base := undo s.now.mem s.trace
  let mem := redo (undo base (between s.held x.step s.anchor)) (between s.held s.anchor x.step)
  { s with now := ⟨x.rest, mem⟩, step := x.step, anchor := x.step, trace := [] }

/-- Whether a snapshot says something about the way to `target` that running
on from here would miss. -/
def Session.recorded (s : Session Rest Key Val) (target : Nat) : Bool :=
  (s.passed (·.changed)).isSome || s.held.any fun x => s.step < x.step && x.step ≤ target

/-- Go to a step, or refuse. -/
def Session.seek (guest : Effect Rest Key Val) (s : Session Rest Key Val) (target : Nat) :
    Option (Session Rest Key Val) :=
  if s.step ≤ target && !s.recorded target then some (s.advance guest (target - s.step))
  else (s.held.filter (·.step ≤ target)).getLast?.map fun x =>
    (s.restore x).advance guest (target - x.step)

/-- One action. `none` is a refusal. -/
def Session.act (guest : Effect Rest Key Val) (cap : Nat) (s : Session Rest Key Val) :
    Action Rest Key Val → Option (Session Rest Key Val)
  | .go n => some (s.advance guest n).settle
  | .record => some (s.clear.commit cap false)
  | .change e => some ((s.alter e).clear.commit cap true)
  | .seek target => s.seek guest target
  | .evict => some (if s.held.head?.any (·.step < s.anchor) then { s with held := s.held.tail } else s)

/-- Forget the changes from step `k` on. -/
def Plan.cut (p : Plan Rest Key Val) (k : Nat) : Plan Rest Key Val :=
  fun i => if i < k then p i else []

/-- One more change at step `k`, which ends what was planned after it. -/
def Plan.add (p : Plan Rest Key Val) (k : Nat) (e : Effect Rest Key Val) : Plan Rest Key Val :=
  fun i => if i < k then p i else if i = k then p i ++ [e] else []

/-- The changes left after a run from step `a` over the next `n` steps: all of
them, or those before the first one it went over. -/
def Plan.over (p : Plan Rest Key Val) (a n : Nat) : Plan Rest Key Val :=
  match (List.range' (a + 1) n).find? fun k => !(p k).isEmpty with
  | some k => p.cut k
  | none => p

/-- The change that changes nothing. -/
def idle : Effect Rest Key Val := fun m => (m.rest, [])

/-- The changes that belong to the timeline after an action that was not
refused. Recording again without a move in between counts as a change. -/
def Action.plan (s : Session Rest Key Val) (p : Plan Rest Key Val) :
    Action Rest Key Val → Plan Rest Key Val
  | .go n => p.over s.step n
  | .record => if s.anchor = s.step then p.add s.step idle else p.cut (s.step + 1)
  | .change e => p.add s.step e
  | .seek _ | .evict => p

/-- A whole session, and the changes that belong to its timeline at the end.
A refused action changes neither. -/
def play (guest : Effect Rest Key Val) (cap : Nat) :
    List (Action Rest Key Val) → Session Rest Key Val × Plan Rest Key Val →
      Session Rest Key Val × Plan Rest Key Val
  | [], at_ => at_
  | a :: rest, (s, p) =>
    play guest cap rest (match s.act guest cap a with
      | some t => (t, a.plan s p)
      | none => (s, p))

end Fission.Replay
