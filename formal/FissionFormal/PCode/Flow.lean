import FissionFormal.PCode.Observe

/-! Control flow in a translation block. The reference meaning runs guest
instructions one after another. The interpreter runs one flat list of
operations instead. `flat_block` proves that both give the same result. -/

namespace Fission.PCode.Execution

/-- P-code encodes a destination in one of two spaces: a constant counts
operations from the branch itself, an address names guest code. -/
inductive Target where
  | rel (delta : Int)
  | addr (a : BitVec 64)

inductive Ctl where
  | data (n : Nat) (op : Op n m)
  | goto (t : Target)
  | cond (n : Nat) (c : Input n) (t : Target)
  /-- BRANCHIND and RETURN. -/
  | jump (n : Nat) (a : Input n)
  | unsupported

/-- Where control goes: an operation index in the running list, or guest code. -/
inductive Dest where
  | index (i : Nat)
  | leave (a : BitVec 64)

/-- An operation whose destination, if any, is resolved. -/
inductive Cell where
  | data (n : Nat) (op : Op n m)
  | goto (d : Dest)
  | cond (n : Nat) (c : Input n) (d : Dest)
  | jump (n : Nat) (a : Input n)
  | unsupported

/-- The operation `delta` away from operation `i` of `count`. The end of the
instruction is a destination too. Nothing outside the instruction is. -/
def resolve (count i : Nat) (delta : Int) : Option Nat :=
  if 0 ≤ i + delta ∧ i + delta ≤ count then some (i + delta).toNat else none

theorem resolve_spec : resolve count i delta = some j ↔ (j : Int) = i + delta ∧ j ≤ count := by
  unfold resolve
  split <;> simp only [Option.some.injEq, reduceCtorEq, false_iff] <;> omega

def Target.place (base count i : Nat) : Target → Option Dest
  | .addr a => some (.leave a)
  | .rel d => (resolve count i d).map (.index <| base + ·)

/-- Resolve operation `i` of an instruction that starts at `base` in the flat list. -/
def Ctl.place (base count i : Nat) : Ctl → Cell
  | .data n op => .data n op
  | .goto t => (t.place base count i).elim .unsupported .goto
  | .cond n c t => (t.place base count i).elim .unsupported (.cond n c)
  | .jump n a => .jump n a
  | .unsupported => .unsupported

def cells (base : Nat) (ops : List Ctl) : List Cell :=
  ops.mapIdx fun i op => op.place base ops.length i

/-- The interpreter's list: every instruction placed after the ones before it. -/
def flatten (base : Nat) : List (List Ctl) → List Cell
  | [] => []
  | ops :: rest => cells base ops ++ flatten (base + ops.length) rest

inductive Exit where
  | next
  | jump (a : BitVec 64)
  | stop (reason : Stop) (refused : Option Nat)

/-- `steps` counts the operations that completed. -/
structure Halt where
  state : State
  steps : Nat
  exit : Exit

def Halt.after (n : Nat) (h : Halt) : Halt := { h with steps := n + h.steps }

inductive Move where
  | seq
  | to (d : Dest)

/-- A control operand is a word of 1 to 8 bytes, read whole. -/
def word (l : Layout) (s : State) (x : Input n) : Except Fault (Word n) :=
  if 1 ≤ n ∧ n ≤ 8 then operand l s x else .error (.invalidWidth n)

/-- One operation: the new state and where control goes. -/
def act (l : Layout) (s : State) : Cell → Except (Stop × Option Nat) (State × Move)
  | .data _ op => match execute l s op with
    | .ok t => .ok (t, .seq)
    | .error f => .error (.fault f, f.byte l op.width)
  | .goto d => .ok (s, .to d)
  | .cond n c d => match word l s c with
    | .ok w => .ok (s, if w = 0 then .seq else .to d)
    | .error f => .error (.fault f, f.byte l fun _ => n)
  | .jump n a => match word l s a with
    | .ok w => .ok (s, .to (.leave (w.setWidth 64)))
    | .error f => .error (.fault f, f.byte l fun _ => n)
  | .unsupported => .error (.unsupported, none)

/-- Run from operation `i`. `none` means that `fuel` operations did not finish. -/
def go (l : Layout) (code : List Cell) (fuel : Nat) (s : State) (i : Nat) : Option Halt :=
  match code[i]? with
  | none => some ⟨s, 0, .next⟩
  | some c => match fuel with
    | 0 => none
    | fuel + 1 => match act l s c with
      | .error (r, x) => some ⟨s, 0, .stop r x⟩
      | .ok (t, .seq) => (go l code fuel t (i + 1)).map (.after 1)
      | .ok (t, .to (.index j)) => (go l code fuel t j).map (.after 1)
      | .ok (t, .to (.leave a)) => some ⟨t, 1, .jump a⟩

/-- The interpreter's run of a block. -/
def runBlock (l : Layout) (xs : List (List Ctl)) (fuel : Nat) (s : State) : Option Halt :=
  go l (flatten 0 xs) fuel s 0

/-- The reference meaning: each instruction runs alone, and the next one
starts only where the previous one ended without leaving. The number counts
the instructions that ended this way. -/
def runInsns (l : Layout) : List (List Ctl) → Nat → State → Option (Halt × Nat)
  | [], _, s => some (⟨s, 0, .next⟩, 0)
  | ops :: rest, fuel, s =>
    match go l (cells 0 ops) fuel s 0 with
    | none => none
    | some h => match h.exit with
      | .next => (runInsns l rest (fuel - h.steps) h.state).map fun (r, k) => (r.after h.steps, k + 1)
      | _ => some (h, 0)

/-! ### Placement -/

theorem after_zero (h : Halt) : h.after 0 = h := by simp [Halt.after]

theorem after_after (h : Halt) : (h.after n).after m = h.after (m + n) := by
  simp [Halt.after, Nat.add_assoc]

def Move.shift (base : Nat) : Move → Move
  | .to (.index j) => .to (.index (base + j))
  | m => m

theorem place_zero (t : Target) :
    t.place base count i = (t.place 0 count i).map fun
      | .index j => .index (base + j)
      | d => d := by
  cases t with
  | addr => rfl
  | rel d => simp only [Target.place]; cases resolve count i d <;> simp

/-- Placement moves destinations inside the instruction and changes nothing else. -/
theorem act_place (l : Layout) (s : State) (op : Ctl) :
    act l s (op.place base count i) =
      (act l s (op.place 0 count i)).map fun (t, m) => (t, m.shift base) := by
  cases op with
  | data n op => simp only [Ctl.place, act]; cases execute l s op <;> rfl
  | jump n a => simp only [Ctl.place, act]; cases word l s a <;> rfl
  | unsupported => rfl
  | goto t =>
    simp only [Ctl.place]; rw [place_zero]
    rcases t.place 0 count i with _ | _ | _ <;> rfl
  | cond n c t =>
    simp only [Ctl.place]; rw [place_zero]
    rcases t.place 0 count i with _ | _ | _
    · rfl
    all_goals
      simp only [Option.map_some, Option.elim_some, act]
      cases word l s c with
      | error => rfl
      | ok w =>
        by_cases h : w = 0
        · simp only [ite_eq_left h]; rfl
        · simp only [ite_eq_right h]; rfl

/-- A relative branch never leaves its instruction. -/
theorem act_inside (l : Layout) (s : State) (op : Ctl)
    (h : act l s (op.place 0 count i) = .ok (t, .to (.index j))) : j ≤ count := by
  have placed : ∀ t : Target, t.place 0 count i = some (.index j) → j ≤ count := by
    intro t ht
    cases t with
    | addr => simp [Target.place] at ht
    | rel d =>
      simp only [Target.place, Option.map_eq_some_iff] at ht
      obtain ⟨k, hk, he⟩ := ht
      have := (resolve_spec.mp hk).2
      simp only [Dest.index.injEq] at he
      omega
  cases op with
  | data n op => simp only [Ctl.place, act] at h; split at h <;> cases h
  | jump n a => simp only [Ctl.place, act] at h; split at h <;> cases h
  | unsupported => cases h
  | goto t =>
    simp only [Ctl.place] at h
    cases ht : t.place 0 count i with
    | none => rw [ht] at h; cases h
    | some d => rw [ht] at h; cases h; exact placed t ht
  | cond n c t =>
    simp only [Ctl.place] at h
    cases ht : t.place 0 count i with
    | none => rw [ht] at h; cases h
    | some d =>
      rw [ht] at h
      simp only [Option.elim_some, act] at h
      split at h
      · split at h <;> cases h
        exact placed t ht
      · cases h

theorem cells_get (base : Nat) (ops : List Ctl) (i : Nat) :
    (cells base ops)[i]? = ops[i]?.map (·.place base ops.length i) := by
  simp [cells]

/-- Inside a longer list an instruction runs as it does alone. Where it ends,
the list goes on right after it. -/
theorem go_inside (l : Layout) (code : List Cell) (ops : List Ctl) (base : Nat)
    (here : ∀ k < ops.length, code[base + k]? = (cells base ops)[k]?)
    (fuel : Nat) (s : State) (i : Nat) (hi : i ≤ ops.length) :
    go l code fuel s (base + i) =
      match go l (cells 0 ops) fuel s i with
      | none => none
      | some h => match h.exit with
        | .next => (go l code (fuel - h.steps) h.state (base + ops.length)).map (.after h.steps)
        | _ => some h := by
  induction fuel generalizing s i with
  | zero =>
    rcases Nat.lt_or_eq_of_le hi with lt | rfl
    · have hop : ops[i]? = some ops[i] := List.getElem?_eq_getElem lt
      have hc := here i lt
      rw [cells_get, hop] at hc
      have h0 := cells_get 0 ops i
      rw [hop] at h0
      unfold go
      simp only [hc, h0, Option.map_some]
    · have h0 : (cells 0 ops)[ops.length]? = none := by simp [cells_get]
      have : go l (cells 0 ops) 0 s ops.length = some ⟨s, 0, .next⟩ := by unfold go; simp only [h0]
      simp only [this, Nat.sub_zero]
      cases go l code 0 s (base + ops.length) <;> simp [after_zero]
  | succ fuel ih =>
    rcases Nat.lt_or_eq_of_le hi with lt | rfl
    · have hop : ops[i]? = some ops[i] := List.getElem?_eq_getElem lt
      have hc := here i lt
      rw [cells_get, hop] at hc
      have h0 := cells_get 0 ops i
      rw [hop] at h0
      -- Both sides take one step, then the induction hypothesis applies.
      have next : ∀ t j, j ≤ ops.length →
          (go l code fuel t (base + j)).map (Halt.after 1) =
            match (go l (cells 0 ops) fuel t j).map (Halt.after 1) with
            | none => none
            | some h => match h.exit with
              | .next => (go l code (fuel + 1 - h.steps) h.state (base + ops.length)).map
                  (.after h.steps)
              | _ => some h := by
        intro t j hj
        rw [ih t j hj]
        cases go l (cells 0 ops) fuel t j with
        | none => rfl
        | some h =>
          obtain ⟨u, n, e⟩ := h
          cases e with
          | next =>
            simp only [Option.map_some, Halt.after, Option.map_map]
            rw [show fuel + 1 - (1 + n) = fuel - n by omega]
            congr 1
            funext r
            simp [Halt.after, Nat.add_assoc]
          | jump => rfl
          | stop => rfl
      rw [go, go]
      simp only [hc, h0, Option.map_some]
      rw [act_place]
      cases ha : act l s (ops[i].place 0 ops.length i) with
      | error e => rfl
      | ok r =>
        obtain ⟨t, m⟩ := r
        cases m with
        | seq => exact next t (i + 1) lt
        | to d =>
          cases d with
          | leave a => rfl
          | index j => exact next t j (act_inside l s _ ha)
    · have h0 : (cells 0 ops)[ops.length]? = none := by simp [cells_get]
      have : go l (cells 0 ops) (fuel + 1) s ops.length = some ⟨s, 0, .next⟩ := by
        unfold go; simp only [h0]
      simp only [this, Nat.sub_zero]
      cases go l code (fuel + 1) s (base + ops.length) <;> simp [after_zero]

theorem flatten_run (l : Layout) (pre : List Cell) (xs : List (List Ctl)) (fuel : Nat) (s : State) :
    go l (pre ++ flatten pre.length xs) fuel s pre.length =
      (runInsns l xs fuel s).map Prod.fst := by
  induction xs generalizing pre fuel s with
  | nil =>
    have : (pre ++ flatten pre.length [])[pre.length]? = none := by simp [flatten]
    unfold go
    simp only [this, runInsns, Option.map_some]
  | cons ops rest ih =>
    have len : (cells pre.length ops).length = ops.length := by simp [cells]
    have here : ∀ k < ops.length,
        (pre ++ flatten pre.length (ops :: rest))[pre.length + k]? = (cells pre.length ops)[k]? := by
      intro k hk
      rw [List.getElem?_append_right (by omega), flatten,
        List.getElem?_append_left (by omega)]
      congr 1; omega
    have run := go_inside l _ ops pre.length here fuel s 0 (Nat.zero_le _)
    rw [Nat.add_zero] at run
    rw [run, runInsns]
    cases go l (cells 0 ops) fuel s 0 with
    | none => rfl
    | some h =>
      obtain ⟨t, n, e⟩ := h
      cases e with
      | jump => rfl
      | stop => rfl
      | next =>
        have tail := ih (pre ++ cells pre.length ops) (fuel - n) t
        rw [List.length_append, len, List.append_assoc] at tail
        simp only [flatten, tail, Option.map_map]
        rfl

/-- The flat list the interpreter runs means the same as running the block's
instructions one after another. -/
theorem flat_block (l : Layout) (xs : List (List Ctl)) (fuel : Nat) (s : State) :
    runBlock l xs fuel s = (runInsns l xs fuel s).map Prod.fst := by
  simpa [runBlock] using flatten_run l [] xs fuel s

/-! ### Runs -/

theorem go_succ : go l code (fuel + 1) s i =
    match code[i]? with
    | none => some ⟨s, 0, .next⟩
    | some c => match act l s c with
      | .error (r, x) => some ⟨s, 0, .stop r x⟩
      | .ok (t, .seq) => (go l code fuel t (i + 1)).map (.after 1)
      | .ok (t, .to (.index j)) => (go l code fuel t j).map (.after 1)
      | .ok (t, .to (.leave a)) => some ⟨t, 1, .jump a⟩ := by
  rw [go]

theorem go_zero : go l code 0 s i = some r ↔ code[i]? = none ∧ r = ⟨s, 0, .next⟩ := by
  unfold go
  cases code[i]? <;> simp [eq_comm]

/-- More fuel never changes a finished run, so its result is well defined. -/
theorem go_fuel (h : go l code f s i = some r) (le : f ≤ g) : go l code g s i = some r := by
  induction f generalizing g s i r with
  | zero =>
    obtain ⟨hc, rfl⟩ := go_zero.mp h
    unfold go
    simp only [hc]
  | succ f ih =>
    obtain ⟨g, rfl⟩ : ∃ k, g = k + 1 := ⟨g - 1, by omega⟩
    have le : f ≤ g := by omega
    rw [go_succ] at h ⊢
    cases hc : code[i]? with
    | none => simpa only [hc] using h
    | some c =>
      simp only [hc] at h ⊢
      split at h
      · exact h
      · obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        rw [ih hr le]; rfl
      · obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        rw [ih hr le]; rfl
      · exact h

/-- Every operation but a data one leaves the state as it was. -/
theorem act_control (h : act l s c = .ok (t, m)) (control : ∀ n m (op : Op n m), c ≠ .data n op) :
    t = s := by
  cases c with
  | data n op => exact absurd rfl (control n _ op)
  | goto => cases h; rfl
  | unsupported => cases h
  | cond n x d => simp only [act] at h; split at h <;> cases h; rfl
  | jump n x => simp only [act] at h; split at h <;> cases h; rfl

/-- A guest address is a destination as it stands. No value of it is a distance. -/
theorem place_addr : (Target.addr a).place base count i = some (.leave a) := rfl

/-- Leaving ends the run there, with the state of that moment. -/
theorem go_leave (here : code[i]? = some c) (leaves : act l s c = .ok (t, .to (.leave a))) :
    go l code (fuel + 1) s i = some ⟨t, 1, .jump a⟩ := by
  simp only [go_succ, here, leaves]

theorem act_goto : act l s (.goto d) = .ok (s, .to d) := rfl

/-- A conditional branch reads one word, and goes on only when that is zero. -/
theorem act_cond {c : Input n} (h : word l s c = .ok w) :
    act l s (.cond n c d) = .ok (s, if w = 0 then .seq else .to d) := by
  simp only [act, h]

/-- BRANCHIND and RETURN leave the block for the zero-extended word they read. -/
theorem act_jump {a : Input n} (h : word l s a = .ok w) :
    act l s (.jump n a) = .ok (s, .to (.leave (w.setWidth 64))) := by
  simp only [act, h]

/-- A word is zero exactly when all its bytes are, in either byte order. So a
conditional branch is taken when any byte of its operand is not zero. -/
theorem read_zero (e : Endian) (s : State) (p : Loc) (n : Nat) :
    read e s p n = 0 ↔ ∀ i < n, s p.space (p.offset + i) = 0 := by
  have zero : ∀ n (i : Fin n), unpack n 0 i = 0 := by
    intro n
    induction n with
    | zero => exact fun i => i.elim0
    | succ n ih =>
      intro i
      cases i using Fin.cases with
      | zero => simp [unpack]
      | succ i => simpa [unpack] using ih i
  constructor
  · intro h i hi
    have := congrFun (unpack_pack n fun i => s p.space (p.offset + (lane e i).val)) (lane e ⟨i, hi⟩)
    rw [show pack n (fun i => s p.space (p.offset + (lane e i).val)) = 0 from h, zero] at this
    simpa [lane_twice] using this.symm
  · intro h
    have : (fun i : Fin n => s p.space (p.offset + (lane e i).val)) = unpack n 0 := by
      funext i; rw [zero, h _ (lane e i).isLt]
    rw [read, this, pack_unpack]

/-- A write-protected byte survives every run, however often it loops and
wherever it leaves the block. -/
theorem go_protected (closed : l.permits .write space addr = false)
    (h : go l code fuel s i = some r) : r.state space addr = s space addr := by
  induction fuel generalizing s i r with
  | zero => obtain ⟨_, rfl⟩ := go_zero.mp h; rfl
  | succ fuel ih =>
    have step : ∀ {c t m}, act l s c = .ok (t, m) → t space addr = s space addr := by
      intro c t m hc
      by_cases data : ∃ n m, ∃ op : Op n m, c = .data n op
      · obtain ⟨n, m, op, rfl⟩ := data
        have := run_protected l s [.scalar n op] closed
        simp only [act] at hc
        split at hc <;> cases hc
        rename_i he
        simpa [run, he] using this
      · rw [act_control hc fun n m op e => data ⟨n, m, op, e⟩]
    rw [go_succ] at h
    split at h
    · cases h; rfl
    · split at h
      · cases h; rfl
      · rename_i ha
        obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact (ih hr).trans (step ha)
      · rename_i ha
        obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact (ih hr).trans (step ha)
      · rename_i ha
        cases h
        exact step ha

def Instr.ctl : Instr → Ctl
  | .scalar n op => .data n op
  | .unsupported => .unsupported

theorem ctl_scalar : (Instr.scalar n op).ctl = .data n op := rfl

def Outcome.exit (o : Outcome) : Exit :=
  match o.stop with
  | none => .next
  | some r => .stop r o.refused

theorem single_line (l : Layout) (xs : List Instr) (fuel : Nat) (s : State)
    (enough : xs.length ≤ fuel) :
    runBlock l (xs.map fun x => [x.ctl]) fuel s =
      let o := observe l s xs
      some ⟨o.state, o.completed, o.exit⟩ := by
  rw [flat_block]
  induction xs generalizing fuel s with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨fuel, rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by simp at enough; omega⟩
    replace enough : xs.length ≤ fuel := by simpa using enough
    cases x with
    | unsupported => rfl
    | scalar n op =>
      have one : go l (cells 0 [.data n op]) (fuel + 1) s 0 =
          match execute l s op with
          | .ok t => some ⟨t, 1, .next⟩
          | .error f => some ⟨s, 0, .stop (.fault f) (f.byte l op.width)⟩ := by
        unfold go
        simp only [cells, Ctl.place, List.mapIdx_cons, List.mapIdx_nil, List.getElem?_cons_zero, act]
        cases execute l s op with
        | error => rfl
        | ok t => unfold go; rfl
      simp only [List.map_cons, ctl_scalar, runInsns, one, observe]
      cases execute l s op with
      | error => rfl
      | ok t =>
        have rest := ih fuel t enough
        simp only [Nat.add_sub_cancel, Option.map_map]
        rw [show (Prod.fst ∘ fun x : Halt × Nat => (x.1.after 1, x.2 + 1)) =
          Halt.after 1 ∘ Prod.fst from rfl, ← Option.map_map, rest]
        simp [Halt.after, Outcome.exit, Nat.add_comm]

/-- Without branches a block is the straight-line run of FVI-15 and FVI-16,
however its operations are grouped into instructions. -/
theorem straight_line (l : Layout) (xs : List (List Instr)) (fuel : Nat) (s : State)
    (enough : xs.flatten.length ≤ fuel) :
    runBlock l (xs.map (·.map Instr.ctl)) fuel s =
      let o := observe l s xs.flatten
      some ⟨o.state, o.completed, o.exit⟩ := by
  have plain : ∀ base count i (x : Instr), x.ctl.place base count i = x.ctl.place 0 0 0 := by
    intro _ _ _ x; cases x <;> rfl
  have grouped : ∀ (xs : List (List Instr)) base,
      flatten base (xs.map (·.map Instr.ctl)) = xs.flatten.map (·.ctl.place 0 0 0) := by
    intro xs
    induction xs with
    | nil => intro _; rfl
    | cons ops rest ih =>
      intro base
      simp only [List.map_cons, flatten, ih, List.flatten_cons, List.map_append]
      congr 1
      apply List.ext_getElem? fun i => ?_
      simp only [cells_get, List.getElem?_map]
      cases ops[i]? with
      | none => rfl
      | some x => simp [plain base]
  have single : (xs.flatten.map fun x => [x.ctl]) =
      (xs.flatten.map fun x => [x]).map (·.map Instr.ctl) := by rw [List.map_map]; rfl
  have alone : ∀ ys : List Instr, (ys.map fun x => [x]).flatten = ys := by
    intro ys
    induction ys with
    | nil => rfl
    | cons y ys ih => simp only [List.map_cons, List.flatten_cons, ih, List.singleton_append]
  rw [← single_line l xs.flatten fuel s enough]
  unfold runBlock
  rw [single, grouped, grouped, alone]

theorem byte_denied {width : Access → Nat} (h : check l a p (width a) = some f)
    (denied : f = .denied b q) :
    ∃ x, f.byte l width = some x ∧ q.offset ≤ x ∧ l.permits b q.space x = false ∧
      ∀ y, q.offset ≤ y → y < x → l.permits b q.space y = true := by
  subst denied
  obtain ⟨rfl, rfl, _, x, hx⟩ := (check_denied ..).mp h
  obtain ⟨low, _, bad, before⟩ := (refused_spec ..).mp hx
  exact ⟨x, hx, low, bad, before⟩

/-- A run stopped by a denial names a byte the layout refuses. All earlier
bytes of the requested range were allowed. -/
theorem go_refused (h : go l code fuel s i = some r)
    (stopped : r.exit = .stop (.fault (.denied a p)) y) :
    ∃ x, y = some x ∧ p.offset ≤ x ∧ l.permits a p.space x = false ∧
      ∀ z, p.offset ≤ z → z < x → l.permits a p.space z = true := by
  induction fuel generalizing s i r with
  | zero => obtain ⟨_, rfl⟩ := go_zero.mp h; cases stopped
  | succ fuel ih =>
    rw [go_succ] at h
    split at h
    · cases h; cases stopped
    · rename_i c _
      split at h
      · rename_i ha
        cases h
        cases stopped
        have control : ∀ {n} {x : Input n}, word l s x = .error (.denied a p) →
            check l a p n = some (.denied a p) := by
          intro n x hw
          unfold word at hw
          split at hw
          · cases x with
            | imm => cases hw
            | slot src =>
              have : execute l s (Op.copy (n := n) src (.slot src)) = .error (.denied a p) := by
                rename_i width
                simp only [execute, ite_eq_left width, eval, hw]
              have denied := execute_denied this
              cases a <;> exact denied
          · cases hw
        cases c with
        | data n op =>
          simp only [act] at ha
          split at ha <;> cases ha
          rename_i he
          exact byte_denied (execute_denied he) rfl
        | goto => cases ha
        | unsupported => cases ha
        | cond n x d =>
          simp only [act] at ha
          split at ha <;> cases ha
          rename_i hw
          exact byte_denied (control hw) rfl
        | jump n x =>
          simp only [act] at ha
          split at ha <;> cases ha
          rename_i hw
          exact byte_denied (control hw) rfl
      · obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact ih hr stopped
      · obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact ih hr stopped
      · cases h; cases stopped

theorem write_write (e : Endian) (s : State) (p : Loc) (n : Nat) (v w : Word n) :
    write e (write e s p n v) p n w = write e s p n w := by
  funext space addr
  unfold write
  split <;> rfl

/-- Subtract one, then branch back while the slot is not zero. -/
def countdown (n : Nat) (d : Slot) : List Ctl :=
  [.data n (.intAdd d (.slot d) (.imm (BitVec.allOnes _))), .cond n (.slot d) (.rel (-1))]

/-- A loop ends after as many rounds as its counter says, for every counter. -/
theorem countdown_run (l : Layout) (d : Slot) (width : 1 ≤ n ∧ n ≤ 8)
    (hr : check l .read d.loc n = none) (hw : check l .write d.loc n = none)
    (s : State) (positive : read l.endian s d.loc n ≠ 0)
    (enough : 2 * (read l.endian s d.loc n).toNat ≤ fuel) :
    runBlock l [countdown n d] fuel s =
      some ⟨write l.endian s d.loc n 0, 2 * (read l.endian s d.loc n).toNat, .next⟩ := by
  have code : flatten 0 [countdown n d] =
      [.data n (.intAdd d (.slot d) (.imm (BitVec.allOnes _))), .cond n (.slot d) (.index 0)] := rfl
  unfold runBlock
  rw [code]
  generalize hk : (read l.endian s d.loc n).toNat = k at enough ⊢
  induction k generalizing s fuel with
  | zero => exact absurd (BitVec.eq_of_toNat_eq (by simpa using hk)) positive
  | succ k ih =>
    obtain ⟨fuel, rfl⟩ : ∃ f, fuel = f + 1 + 1 := ⟨fuel - 2, by omega⟩
    have less : (read l.endian s d.loc n + BitVec.allOnes _).toNat = k := by
      have := (read l.endian s d.loc n).isLt
      rw [BitVec.toNat_add, BitVec.toNat_allOnes, hk]
      rw [hk] at this
      rw [show k + 1 + (2 ^ (8 * n) - 1) = k + 2 ^ (8 * n) by omega, Nat.add_mod_right,
        Nat.mod_eq_of_lt (by omega)]
    generalize hv : read l.endian s d.loc n + BitVec.allOnes _ = v at less
    have add : act l s (.data n (.intAdd d (.slot d) (.imm (BitVec.allOnes _)))) =
        .ok (write l.endian s d.loc n v, .seq) := by
      simp only [act, execute, ite_eq_left width, eval, operand, fetch, hr, Op.dst, hw]
      rw [← hv]; rfl
    have test : act l (write l.endian s d.loc n v) (.cond n (.slot d) (.index 0)) =
        .ok (write l.endian s d.loc n v, if v = 0 then .seq else .to (.index 0)) := by
      simp only [act, word, ite_eq_left width, operand, fetch, hr, read_write]
    rw [go_succ]
    simp only [List.getElem?_cons_zero, add, Nat.zero_add]
    rw [go_succ]
    simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, test]
    by_cases zero : v = 0
    · have : k = 0 := by rw [← less, zero]; simp
      subst this
      simp only [ite_eq_left zero]
      unfold go
      simp [Halt.after, zero]
    · simp only [ite_eq_right zero]
      rw [ih (write l.endian s d.loc n v) (by rwa [read_write]) (by rwa [read_write]) (by omega)]
      simp only [write_write, Option.map_some, Halt.after, Option.some.injEq, Halt.mk.injEq,
        and_true, true_and]
      omega

end Fission.PCode.Execution
