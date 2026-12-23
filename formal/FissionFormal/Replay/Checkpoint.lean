import FissionFormal.Replay.Machine

/-! Checkpoints that hold the whole machine, as the explorer of symbolic runs
keeps one at each branch. Going back to one drops what happened since, and
nothing else. -/

namespace Fission.Replay

/-- What is done to a machine with checkpoints. -/
inductive Move (Rest Key Val : Type) where
  | go (n : Nat)
  | change (e : Effect Rest Key Val)
  | save
  /-- Go back to the checkpoint that was saved as number `i`. It stays. -/
  | load (i : Nat)

variable {Rest Key Val : Type} [DecidableEq Key]

/-- A machine with the machines of its checkpoints. -/
structure Bench (Rest Key Val : Type) where
  now : Machine Rest Key Val
  saved : List (Machine Rest Key Val)

def Bench.act (guest : Effect Rest Key Val) (b : Bench Rest Key Val) :
    Move Rest Key Val → Bench Rest Key Val
  | .go n => { b with now := (List.replicate n guest).foldl (fun m e => e.apply m) b.now }
  | .change e => { b with now := e.apply b.now }
  | .save => { b with saved := b.saved ++ [b.now] }
  | .load i => { b with now := b.saved[i]?.getD b.now }

/-- The same for what was done to the machine since the start, and nothing
of the machine itself: a load returns to the list at the save. -/
def trail (guest : Effect Rest Key Val) :
    List (Effect Rest Key Val) × List (List (Effect Rest Key Val)) → Move Rest Key Val →
      List (Effect Rest Key Val) × List (List (Effect Rest Key Val))
  | (done, saved), .go n => (done ++ List.replicate n guest, saved)
  | (done, saved), .change e => (done ++ [e], saved)
  | (done, saved), .save => (done, saved ++ [done])
  | (done, saved), .load i => (saved[i]?.getD done, saved)

/-- After any moves the machine is the start with exactly the effects of its
trail, those of abandoned branches left out. -/
theorem checkpoints (guest : Effect Rest Key Val) (start : Machine Rest Key Val)
    (moves : List (Move Rest Key Val)) :
    (moves.foldl (Bench.act guest) ⟨start, []⟩).now =
      (moves.foldl (trail guest) ([], [])).1.foldl (fun m e => e.apply m) start := by
  let run := fun es : List (Effect Rest Key Val) => es.foldl (fun m e => e.apply m) start
  suffices ∀ (b : Bench Rest Key Val) t, b.now = run t.1 → b.saved = t.2.map run →
      (moves.foldl (Bench.act guest) b).now = run (moves.foldl (trail guest) t).1 from
    this ⟨start, []⟩ ([], []) rfl rfl
  induction moves with
  | nil => exact fun _ _ h _ => h
  | cons m moves ih =>
    intro b (done, saved) now held
    refine ih _ _ ?_ ?_
    · cases m with
      | go n => simp [Bench.act, trail, run, now]
      | change e => simp [Bench.act, trail, run, now]
      | save => exact now
      | load i =>
        simp only [Bench.act, trail, held, List.getElem?_map]
        cases saved[i]? <;> simp [now]
    · cases m <;> simp [Bench.act, trail, held, now]

end Fission.Replay
