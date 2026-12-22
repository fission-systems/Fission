/-! A machine whose steps can be taken back.

Part of the machine is small and saved whole (`rest`: the program counter and
the registers). Memory is large, so only its writes are kept, each with the
value it replaced. The theorems hold for every choice of the four types and
for every guest whose step depends on the machine alone. -/

namespace Fission.Replay

structure Machine (Rest Key Val : Type) where
  rest : Rest
  mem : Key → Val

structure Write (Key Val : Type) where
  key : Key
  old : Val
  new : Val

/-- What one instruction, or one change by hand, does to a machine: the new
`rest` and the values it writes to memory, in order. -/
abbrev Effect (Rest Key Val : Type) := Machine Rest Key Val → Rest × List (Key × Val)

variable {Rest Key Val : Type} [DecidableEq Key]

def put (mem : Key → Val) (k : Key) (v : Val) : Key → Val := fun x => if x = k then v else mem x

/-- The writes as the recorder sees them, with the values they replace. -/
def traced (mem : Key → Val) : List (Key × Val) → List (Write Key Val)
  | [] => []
  | (k, v) :: rest => ⟨k, mem k, v⟩ :: traced (put mem k v) rest

/-- Make writes again, oldest first. -/
def redo (mem : Key → Val) (ws : List (Write Key Val)) : Key → Val :=
  ws.foldl (fun m w => put m w.key w.new) mem

/-- Take writes back, newest first. -/
def undo (mem : Key → Val) (ws : List (Write Key Val)) : Key → Val :=
  ws.foldr (fun w m => put m w.key w.old) mem

/-- The machine after an effect, and the writes that led there. -/
def Effect.act (e : Effect Rest Key Val) (m : Machine Rest Key Val) :
    Machine Rest Key Val × List (Write Key Val) :=
  let (rest, values) := e m
  let writes := traced m.mem values
  (⟨rest, redo m.mem writes⟩, writes)

abbrev Effect.apply (e : Effect Rest Key Val) (m : Machine Rest Key Val) : Machine Rest Key Val :=
  (e.act m).1

abbrev Effect.writes (e : Effect Rest Key Val) (m : Machine Rest Key Val) : List (Write Key Val) :=
  (e.act m).2

/-- `ws` leads from one memory to the other, and back. -/
structure Leads (a : Key → Val) (ws : List (Write Key Val)) (b : Key → Val) : Prop where
  forth : redo a ws = b
  back : undo b ws = a

theorem Leads.none (a : Key → Val) : Leads a [] a := ⟨rfl, rfl⟩

theorem Leads.append {a b c : Key → Val} {us vs : List (Write Key Val)}
    (h : Leads a us b) (k : Leads b vs c) : Leads a (us ++ vs) c := by
  constructor
  · rw [redo, List.foldl_append]
    exact (congrArg (redo · vs) h.forth).trans k.forth
  · rw [undo, List.foldr_append]
    exact (congrArg (undo · us) k.back).trans h.back

theorem put_back (mem : Key → Val) (k : Key) (v : Val) : put (put mem k v) k (mem k) = mem := by
  funext x
  by_cases h : x = k <;> simp [put, h]

/-- What was traced leads from the memory before to the memory after. -/
theorem traced_leads (mem : Key → Val) (kvs : List (Key × Val)) :
    Leads mem (traced mem kvs) (redo mem (traced mem kvs)) := by
  refine ⟨rfl, ?_⟩
  induction kvs generalizing mem with
  | nil => rfl
  | cons kv rest ih =>
    have := ih (put mem kv.1 kv.2)
    simp only [undo, redo, traced, List.foldr_cons, List.foldl_cons] at this ⊢
    rw [this]
    exact put_back ..

theorem Effect.leads (e : Effect Rest Key Val) (m : Machine Rest Key Val) :
    Leads m.mem (e.writes m) (e.apply m).mem := traced_leads ..

theorem put_comm (mem : Key → Val) {j k : Key} (h : j ≠ k) (v w : Val) :
    put (put mem j v) k w = put (put mem k w) j v := by
  funext x
  simp only [put]
  grind

theorem undo_put {k : Key} {ws : List (Write Key Val)} (h : ∀ w ∈ ws, k ≠ w.key)
    (mem : Key → Val) (v : Val) : undo (put mem k v) ws = put (undo mem ws) k v := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    have := ih fun w hw => h w (List.mem_cons_of_mem _ hw)
    simp only [undo, List.foldr_cons] at this ⊢
    rw [this, put_comm _ (h w List.mem_cons_self)]

theorem redo_put {k : Key} {ws : List (Write Key Val)} (h : ∀ w ∈ ws, k ≠ w.key)
    (mem : Key → Val) (v : Val) : redo (put mem k v) ws = put (redo mem ws) k v := by
  induction ws generalizing mem with
  | nil => rfl
  | cons w ws ih =>
    simp only [redo, List.foldl_cons] at ih ⊢
    rw [put_comm _ (h w List.mem_cons_self), ih fun w hw => h w (List.mem_cons_of_mem _ hw)]

/-- Rust keeps the writes to memory and to the labels in two lists, and takes
them back one list after the other. No key is in both, so that is the same. -/
theorem undo_split (p : Key → Bool) (mem : Key → Val) (ws : List (Write Key Val)) :
    undo (undo mem (ws.filter fun w => p w.key)) (ws.filter fun w => !p w.key) = undo mem ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    cases hw : p w.key
    · simpa [hw, undo] using congrArg (put · w.key w.old) ih
    · have apart : ∀ v ∈ ws.filter (fun v => !p v.key), w.key ≠ v.key := by
        intro v hv e
        simp [← e, hw] at hv
      have := (undo_put apart (undo mem (ws.filter fun w => p w.key)) w.old).trans
        (congrArg (put · w.key w.old) ih)
      simpa [hw, undo] using this

/-- The same for writes that are made again. -/
theorem redo_split (p : Key → Bool) (mem : Key → Val) (ws : List (Write Key Val)) :
    redo (redo mem (ws.filter fun w => p w.key)) (ws.filter fun w => !p w.key) = redo mem ws := by
  induction ws generalizing mem with
  | nil => rfl
  | cons w ws ih =>
    cases hw : p w.key
    · have apart : ∀ v ∈ ws.filter (fun v => p v.key), w.key ≠ v.key := by
        intro v hv e
        simp [← e, hw] at hv
      have := (congrArg (redo · (ws.filter fun w => !p w.key)) (redo_put apart mem w.new)).symm.trans
        (ih (put mem w.key w.new))
      simpa [hw, redo] using this
    · simpa [hw, redo] using ih (put mem w.key w.new)

/-- The changes made by hand at each step, in order. -/
abbrev Plan (Rest Key Val : Type) := Nat → List (Effect Rest Key Val)

/-- The machine at step `n` of a run from the start that never travelled. The
changes of a step are made when the run arrives there. -/
def line (guest : Effect Rest Key Val) (start : Machine Rest Key Val) (p : Plan Rest Key Val) :
    Nat → Machine Rest Key Val
  | 0 => (p 0).foldl (fun m e => e.apply m) start
  | n + 1 => (p (n + 1)).foldl (fun m e => e.apply m) (guest.apply (line guest start p n))

/-- Only the changes up to a step matter to the machine there. -/
theorem line_congr {guest : Effect Rest Key Val} {start : Machine Rest Key Val}
    {p q : Plan Rest Key Val} {n : Nat} (h : ∀ k ≤ n, p k = q k) :
    line guest start p n = line guest start q n := by
  induction n with
  | zero => simp only [line, h 0 (Nat.le_refl 0)]
  | succ n ih => simp only [line, h (n + 1) (Nat.le_refl _), ih fun k hk => h k (by omega)]

theorem line_next {guest : Effect Rest Key Val} {start : Machine Rest Key Val}
    {p : Plan Rest Key Val} {n : Nat} (h : p (n + 1) = []) :
    line guest start p (n + 1) = guest.apply (line guest start p n) := by
  simp only [line, h, List.foldl_nil]

end Fission.Replay
