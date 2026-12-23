import FissionFormal.Replay.Session

/-! Any order of actions leaves the machine of a run that never travelled. -/

namespace Fission.Replay

variable {Rest Key Val : Type}

/-! ## The changes of a timeline -/

section
variable {p : Plan Rest Key Val} {e : Effect Rest Key Val} {i k : Nat}

theorem cut_before (h : i < k) : p.cut k i = p i := ite_eq_left h
theorem cut_after (h : k ≤ i) : p.cut k i = [] := ite_eq_right (Nat.not_lt.mpr h)
theorem add_before (h : i < k) : p.add k e i = p i := ite_eq_left h
theorem add_at : p.add k e k = p k ++ [e] := by simp [Plan.add]
theorem add_after (h : k < i) : p.add k e i = [] := by
  rw [Plan.add, ite_eq_right (by omega), ite_eq_right (by omega)]

theorem over_cut (p : Plan Rest Key Val) (a n : Nat) :
    p.over a n = p ∨ ∃ k, p.over a n = p.cut k := by
  unfold Plan.over
  split
  · exact .inr ⟨_, rfl⟩
  · exact .inl rfl

end

/-! ## Lists in the order of the steps -/

theorem first_found {α : Type} {f : α → Nat} {l : List α} {pr : α → Bool} {x : α}
    (sorted : l.Pairwise (f · < f ·)) (h : l.find? pr = some x) :
    x ∈ l ∧ pr x = true ∧ ∀ y ∈ l, pr y = true → f x ≤ f y := by
  obtain ⟨px, as, bs, rfl, none⟩ := List.find?_eq_some_iff_append.mp h
  refine ⟨by simp, px, fun y hy py => ?_⟩
  have later := (List.pairwise_cons.mp (List.pairwise_append.mp sorted).2.1).1
  rcases List.mem_append.mp hy with hy | hy
  · simpa [py] using none y hy
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact Nat.le_refl _
    · exact Nat.le_of_lt (later y hy)

theorem last_found {α : Type} {f : α → Nat} {l : List α} {pr : α → Bool} {x : α}
    (sorted : l.Pairwise (f · < f ·)) (h : (l.filter pr).getLast? = some x) :
    x ∈ l ∧ pr x = true ∧ ∀ y ∈ l, pr y = true → f y ≤ f x := by
  obtain ⟨as, has⟩ := List.getLast?_eq_some_iff.mp h
  have hx : x ∈ l.filter pr := by simp [has]
  refine ⟨(List.mem_filter.mp hx).1, (List.mem_filter.mp hx).2, fun y hy py => ?_⟩
  have order := sorted.filter pr
  rw [has] at order
  have hy : y ∈ as ++ [x] := has ▸ List.mem_filter.mpr ⟨hy, py⟩
  rcases List.mem_append.mp hy with hy | hy
  · exact Nat.le_of_lt ((List.pairwise_append.mp order).2.2 y hy x (by simp))
  · cases List.mem_singleton.mp hy; exact Nat.le_refl _

/-! ## The writes between two steps -/

theorem between_self (held : List (Snapshot Rest Key Val)) (a : Nat) : between held a a = [] := by
  have : held.filter (fun x => a < x.step && x.step ≤ a) = [] := by
    simp only [List.filter_eq_nil_iff]; grind
  rw [between, this, List.flatMap_nil]

theorem between_congr {held kept : List (Snapshot Rest Key Val)} {a b c : Nat}
    {pr : Snapshot Rest Key Val → Bool} (hk : kept = held.filter pr)
    (h : ∀ x ∈ held, a < x.step → (x.step ≤ b ↔ x.step ≤ c ∧ pr x = true)) :
    between kept a c = between held a b := by
  subst hk
  unfold between
  rw [List.filter_filter]
  congr 1
  apply List.filter_congr
  intro x hx
  have := h x hx
  grind

theorem between_push {held : List (Snapshot Rest Key Val)} {n : Snapshot Rest Key Val}
    {a : Nat} (h : a < n.step) :
    between (held ++ [n]) a n.step = between held a n.step ++ n.writes := by
  simp [between, List.filter_append, h]

theorem between_before {held : List (Snapshot Rest Key Val)} {n : Snapshot Rest Key Val}
    {a b : Nat} (h : b < n.step) : between (held ++ [n]) a b = between held a b := by
  have : ¬ n.step ≤ b := by omega
  simp [between, List.filter_append, this]

/-- A sorted list up to a step that it holds ends with that snapshot. -/
theorem split_at {held : List (Snapshot Rest Key Val)} {x : Snapshot Rest Key Val}
    (sorted : held.Pairwise (·.step < ·.step)) (hx : x ∈ held) :
    held.filter (·.step ≤ x.step) = held.filter (·.step < x.step) ++ [x] := by
  induction held with
  | nil => cases hx
  | cons h held ih =>
    obtain ⟨first, sorted⟩ := List.pairwise_cons.mp sorted
    rcases List.mem_cons.mp hx with rfl | hx
    · have le : held.filter (·.step ≤ x.step) = [] := by
        simp only [List.filter_eq_nil_iff]; grind
      have lt : held.filter (·.step < x.step) = [] := by
        simp only [List.filter_eq_nil_iff]; grind
      simp [le, lt]
    · have := first x hx
      simp [ih sorted hx, this, Nat.le_of_lt this]

theorem between_last {held : List (Snapshot Rest Key Val)} {x : Snapshot Rest Key Val} {a : Nat}
    (sorted : held.Pairwise (·.step < ·.step)) (hx : x ∈ held) (h : a < x.step) :
    between held a x.step = between (held.filter (·.step < x.step)) a x.step ++ x.writes := by
  rw [← between_push h, ← split_at sorted hx]
  exact (between_congr rfl fun y _ _ => by simp).symm

variable [DecidableEq Key]

/-- What every session keeps true of itself. `kept` and `marked` say that the
changes of the timeline are those that the held snapshots know of, as far back
as they go, and `quiet` that the machine has run past none since its anchor. -/
structure Good (guest : Effect Rest Key Val) (start : Machine Rest Key Val)
    (s : Session Rest Key Val) (p : Plan Rest Key Val) : Prop where
  now : s.now = line guest start p s.step
  le : s.anchor ≤ s.step
  base : ∃ x ∈ s.held, x.step = s.anchor
  trace : Leads (line guest start p s.anchor).mem s.trace s.now.mem
  sorted : s.held.Pairwise (·.step < ·.step)
  rest : ∀ x ∈ s.held, x.rest = (line guest start p x.step).rest
  tiles : ∀ x ∈ s.held, ∀ y ∈ s.held, x.step ≤ y.step →
    Leads (line guest start p x.step).mem (between s.held x.step y.step) (line guest start p y.step).mem
  marked : ∀ x ∈ s.held, x.changed = true → p x.step ≠ []
  kept : ∀ x ∈ s.held, ∀ k, x.step ≤ k → p k ≠ [] → ∃ y ∈ s.held, y.step = k ∧ y.changed = true
  quiet : ∀ k, s.anchor < k → k ≤ s.step → p k = []

variable {guest : Effect Rest Key Val} {start : Machine Rest Key Val}
  {s t : Session Rest Key Val} {p q : Plan Rest Key Val}

theorem new_good : Good guest start (Session.new start) fun _ => [] where
  now := rfl
  le := Nat.le_refl 0
  base := ⟨_, List.mem_singleton_self _, rfl⟩
  trace := Leads.none _
  sorted := List.pairwise_singleton ..
  rest x hx := by cases List.mem_singleton.mp hx; rfl
  tiles x hx y hy _ := by
    cases List.mem_singleton.mp hx
    cases List.mem_singleton.mp hy
    exact Leads.none _
  marked x hx h := by cases List.mem_singleton.mp hx; cases h
  kept _ _ _ _ h := absurd rfl h
  quiet _ _ _ := rfl

/-! ## One action at a time -/

/-- Forgetting the end of a recording, and the changes there. -/
theorem Good.drop {k : Nat} (h : Good guest start s p) (hk : s.anchor < k)
    (same : ∀ i, i ≤ s.step ∨ i < k → q i = p i) (gone : ∀ i, k ≤ i → q i = []) :
    Good guest start (s.drop k) q := by
  have at_ : ∀ i, i ≤ s.step ∨ i < k → line guest start q i = line guest start p i :=
    fun i hi => line_congr fun j hj => same j (by omega)
  have mem : ∀ x, x ∈ (s.drop k).held ↔ x ∈ s.held ∧ x.step < k := by simp [Session.drop]
  have anchor := at_ s.anchor (.inr hk)
  refine ⟨?_, h.le, ?_, ?_, h.sorted.filter _, ?_, ?_, ?_, ?_, ?_⟩
  · exact h.now.trans (at_ _ (.inl (Nat.le_refl _))).symm
  · obtain ⟨x, hx, e⟩ := h.base
    exact ⟨x, (mem x).mpr ⟨hx, by omega⟩, e⟩
  · show Leads (line guest start q s.anchor).mem s.trace s.now.mem
    rw [anchor]; exact h.trace
  · intro x hx
    obtain ⟨hx, lt⟩ := (mem x).mp hx
    rw [at_ _ (.inr lt)]; exact h.rest x hx
  · intro x hx y hy le
    obtain ⟨hx, xk⟩ := (mem x).mp hx
    obtain ⟨hy, yk⟩ := (mem y).mp hy
    have : between (s.drop k).held x.step y.step = between s.held x.step y.step :=
      between_congr rfl fun z _ _ => by simp only [decide_eq_true_eq]; omega
    rw [at_ _ (.inr xk), at_ _ (.inr yk), this]
    exact h.tiles x hx y hy le
  · intro x hx c
    obtain ⟨hx, lt⟩ := (mem x).mp hx
    rw [same _ (.inr lt)]; exact h.marked x hx c
  · intro x hx i le c
    have ik : i < k := Nat.lt_of_not_le fun ki => c (gone i ki)
    rw [same i (.inr ik)] at c
    obtain ⟨y, hy, e, hc⟩ := h.kept x ((mem x).mp hx).1 i le c
    exact ⟨y, (mem y).mpr ⟨hy, by omega⟩, e, hc⟩
  · intro i lo hi
    rw [same i (.inl hi)]; exact h.quiet i lo hi

theorem Good.advance {n : Nat} (h : Good guest start s p)
    (still : ∀ k, s.step < k → k ≤ s.step + n → p k = []) : Good guest start (s.advance guest n) p := by
  induction n generalizing s with
  | zero => exact h
  | succ n ih =>
    have next : p (s.step + 1) = [] := still _ (by omega) (by omega)
    refine ih ⟨?_, Nat.le_succ_of_le h.le, h.base, ?_, h.sorted, h.rest, h.tiles, h.marked, h.kept, ?_⟩
      fun k lo hi => still k (by simp only at lo; omega) (by simp only at hi; omega)
    · show guest.apply s.now = _
      rw [line_next next, h.now]
    · exact h.trace.append (guest.leads s.now)
    · intro k lo hi
      by_cases e : k = s.step + 1
      · exact e ▸ next
      · exact h.quiet k lo (by simp only at hi; omega)

theorem advance_step (n : Nat) (s : Session Rest Key Val) :
    (s.advance guest n).step = s.step + n ∧ (s.advance guest n).anchor = s.anchor ∧
      (s.advance guest n).held = s.held := by
  induction n generalizing s with
  | zero => exact ⟨rfl, rfl, rfl⟩
  | succ n ih =>
    obtain ⟨a, b, c⟩ := ih { s with
      now := guest.apply s.now, step := s.step + 1, trace := s.trace ++ guest.writes s.now }
    exact ⟨a.trans (by simp only; omega), b, c⟩

theorem advance_drop (n k : Nat) (s : Session Rest Key Val) :
    (s.drop k).advance guest n = (s.advance guest n).drop k := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih => exact ih { s with
      now := guest.apply s.now, step := s.step + 1, trace := s.trace ++ guest.writes s.now }

omit [DecidableEq Key] in
theorem passed_some {pr : Snapshot Rest Key Val → Bool} {k : Nat}
    (sorted : s.held.Pairwise (·.step < ·.step)) (h : s.passed pr = some k) :
    s.anchor < k ∧ k ≤ s.step ∧ (∃ x ∈ s.held, x.step = k ∧ pr x = true) ∧
      ∀ y ∈ s.held, s.anchor < y.step → y.step ≤ s.step → pr y = true → k ≤ y.step := by
  obtain ⟨x, hx, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨mem, sat, first⟩ := first_found sorted hx
  simp only [Bool.and_eq_true, decide_eq_true_eq] at sat first
  exact ⟨sat.1.1, sat.1.2, ⟨x, mem, rfl, sat.2⟩, fun y hy lo hi py => first y hy ⟨⟨lo, hi⟩, py⟩⟩

omit [DecidableEq Key] in
theorem passed_none {pr : Snapshot Rest Key Val → Bool} (h : s.passed pr = none) :
    ∀ y ∈ s.held, s.anchor < y.step → y.step ≤ s.step → pr y = false := by
  intro y hy lo hi
  have := List.find?_eq_none.mp (Option.map_eq_none_iff.mp h) y hy
  simpa [lo, hi] using this

/-- A machine at rest has run past no change. -/
theorem Good.unpassed (h : Good guest start s p) : s.passed (·.changed) = none := by
  cases e : s.passed (·.changed) with
  | none => rfl
  | some k =>
    obtain ⟨lo, hi, ⟨x, hx, rfl, c⟩, _⟩ := passed_some h.sorted e
    exact absurd (h.quiet _ lo hi) (h.marked x hx c)

theorem Good.go (n : Nat) (h : Good guest start s p) :
    Good guest start (s.advance guest n).settle (p.over s.step n) := by
  obtain ⟨step, anchor, held⟩ := advance_step (guest := guest) n s
  unfold Plan.over
  cases e : (List.range' (s.step + 1) n).find? fun k => !(p k).isEmpty with
  | none =>
    have still : ∀ k, s.step < k → k ≤ s.step + n → p k = [] := by
      intro k lo hi
      simpa using List.find?_eq_none.mp e k (List.mem_range'_1.mpr ⟨by omega, by omega⟩)
    have := h.advance still
    simp only [Session.settle, this.unpassed]
    exact this
  | some k =>
    obtain ⟨mem, sat, first⟩ := first_found (f := id) List.pairwise_lt_range' e
    have ⟨lo, hi⟩ := List.mem_range'_1.mp mem
    have at_k : p k ≠ [] := by simpa using sat
    have good : Good guest start (s.drop k) (p.cut k) :=
      h.drop (by have := h.le; omega) (fun i hi => cut_before (by omega)) fun i hi => cut_after hi
    have good := good.advance (n := n) fun i low high => by
      simp only [Session.drop] at low high
      by_cases ik : i < k
      · have := first i (List.mem_range'_1.mpr ⟨by omega, by omega⟩)
        have none : p i = [] := by
          cases c : p i with
          | nil => rfl
          | cons => simp [c] at this; omega
        rw [cut_before ik, none]
      · exact cut_after (by omega)
    rw [advance_drop] at good
    have : (s.advance guest n).passed (·.changed) = some k := by
      obtain ⟨x, hx, ex⟩ := h.base
      obtain ⟨y, hy, ey, cy⟩ := h.kept x hx k (by have := h.le; omega) at_k
      cases e : (s.advance guest n).passed (·.changed) with
      | none =>
        have := passed_none e y (held ▸ hy) (by have := h.le; omega) (by omega)
        simp [cy] at this
      | some j =>
        obtain ⟨lo', hi', ⟨x, hx, ex, cx⟩, least⟩ := passed_some (held ▸ h.sorted) e
        have jk := least y (held ▸ hy) (by have := h.le; omega) (by omega) cy
        have pj := h.marked x (held ▸ hx) cx
        have low : s.step < j := by
          refine Nat.lt_of_not_le fun c => pj ?_
          rw [ex]; exact h.quiet j (by omega) c
        have := first j (List.mem_range'_1.mpr ⟨by omega, by omega⟩) (by simpa [ex] using pj)
        simp only [id] at this
        exact congrArg some (by omega)
    simp only [Session.settle, this]
    exact good

/-- What clearing the way for a snapshot leaves. -/
theorem Good.clear (h : Good guest start s p) :
    ∃ r, Good guest start s.clear r ∧ (∀ k ≤ s.step, r k = p k) ∧
      ∀ x ∈ s.clear.held, x.step ≤ s.anchor ∨ s.step < x.step := by
  unfold Session.clear
  cases e : s.passed fun _ => true with
  | none =>
    refine ⟨p, h, fun _ _ => rfl, fun x hx => ?_⟩
    by_cases lo : x.step ≤ s.anchor
    · exact .inl lo
    · refine .inr (Nat.lt_of_not_le fun hi => ?_)
      simpa using passed_none e x hx (by omega) hi
  | some k =>
    obtain ⟨lo, hi, _, least⟩ := passed_some h.sorted e
    refine ⟨p.cut (s.step + 1), h.drop lo (fun i c => cut_before (by omega)) (fun i c => ?_),
      fun i c => cut_before (by omega), fun x hx => ?_⟩
    · by_cases c' : i < s.step + 1
      · rw [cut_before c']; exact h.quiet i (by omega) (by omega)
      · exact cut_after (by omega)
    · simp only [Session.drop, List.mem_filter, decide_eq_true_eq] at hx
      have := least x hx.1
      grind

theorem Good.tail (h : Good guest start s p) (keep : ∃ x ∈ s.held.tail, x.step = s.anchor) :
    Good guest start { s with held := s.held.tail } p := by
  cases e : s.held with
  | nil => simp [e] at keep
  | cons a rest =>
    rw [e, List.tail_cons] at keep
    have sorted := h.sorted
    rw [e] at sorted
    obtain ⟨first, sorted⟩ := List.pairwise_cons.mp sorted
    have mem : ∀ x ∈ rest, x ∈ s.held := fun x hx => e ▸ List.mem_cons_of_mem _ hx
    refine ⟨h.now, h.le, keep, h.trace, sorted, fun x hx => h.rest x (mem x hx), ?_,
      fun x hx => h.marked x (mem x hx), ?_, h.quiet⟩
    · intro x hx y hy le
      have := h.tiles x (mem x hx) y (mem y hy) le
      have out : ¬ x.step < a.step := by have := first x hx; omega
      rw [e] at this
      simpa [between, out] using this
    · intro x hx k le c
      obtain ⟨y, hy, ey, cy⟩ := h.kept x (mem x hx) k le c
      rw [e] at hy
      rcases List.mem_cons.mp hy with rfl | hy
      · have := first x hx; omega
      · exact ⟨y, hy, ey, cy⟩

/-- A new last snapshot at the current step. -/
theorem Good.push {m : Machine Rest Key Val} {ws : List (Write Key Val)} {c : Bool}
    (h : Good guest start s p) (hm : m = line guest start q s.step)
    (same : ∀ k < s.step, q k = p k) (gone : ∀ k, s.step < k → q k = [])
    (hc : c = true ↔ q s.step ≠ [])
    (hw : ∀ x ∈ s.held, x.step < s.step → Leads (line guest start p x.step).mem
      (between (s.held.filter (·.step < s.step)) x.step s.step ++ ws) m.mem) :
    Good guest start ⟨m, s.step, s.step, [],
      s.held.filter (·.step < s.step) ++ [⟨s.step, m.rest, ws, c⟩]⟩ q := by
  have at_ : ∀ i < s.step, line guest start q i = line guest start p i :=
    fun i hi => line_congr fun j hj => same j (by omega)
  have mem : ∀ x, x ∈ s.held.filter (·.step < s.step) ++ [⟨s.step, m.rest, ws, c⟩] →
      (x ∈ s.held ∧ x.step < s.step) ∨ x = ⟨s.step, m.rest, ws, c⟩ := by simp
  refine ⟨hm, Nat.le_refl _, ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩,
    hm ▸ Leads.none _, ?_, ?_, ?_, ?_, ?_, fun k lo hi => absurd lo (Nat.not_lt.mpr hi)⟩
  · refine List.pairwise_append.mpr ⟨h.sorted.filter _, List.pairwise_singleton .., ?_⟩
    intro x hx y hy
    cases List.mem_singleton.mp hy
    simpa using (List.mem_filter.mp hx).2
  · intro x hx
    rcases mem x hx with ⟨hx, lt⟩ | rfl
    · rw [at_ _ lt]; exact h.rest x hx
    · exact congrArg Machine.rest hm
  · intro x hx y hy le
    rcases mem y hy with ⟨hy, yl⟩ | rfl
    · rcases mem x hx with ⟨hx, xl⟩ | rfl
      · have : between (s.held.filter (·.step < s.step)) x.step y.step = between s.held x.step y.step :=
          between_congr rfl fun z _ _ => by simp only [decide_eq_true_eq]; omega
        rw [between_before (by exact yl), at_ _ xl, at_ _ yl, this]
        exact h.tiles x hx y hy le
      · exact absurd yl (Nat.not_lt.mpr le)
    · rcases mem x hx with ⟨hx, xl⟩ | rfl
      · rw [between_push (by exact xl), at_ _ xl]
        exact hm ▸ hw x hx xl
      · rw [between_self]; exact Leads.none _
  · intro x hx cx
    rcases mem x hx with ⟨hx, xl⟩ | rfl
    · rw [same _ xl]; exact h.marked x hx cx
    · exact hc.mp cx
  · intro x hx k le ck
    rcases Nat.lt_trichotomy k s.step with lt | rfl | gt
    · rcases mem x hx with ⟨hx, _⟩ | rfl
      · obtain ⟨y, hy, ey, cy⟩ := h.kept x hx k le (same k lt ▸ ck)
        exact ⟨y, List.mem_append_left _ (List.mem_filter.mpr ⟨hy, by simpa [ey] using lt⟩), ey, cy⟩
      · exact absurd lt (Nat.not_lt.mpr le)
    · exact ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl, hc.mpr ck⟩
    · exact absurd (gone k gt) ck

/-- Recording a machine that differs from the timeline's by the changes that
`q` has at this step. -/
theorem Good.commit {m : Machine Rest Key Val} {ws : List (Write Key Val)} {c : Bool} (cap : Nat)
    (h : Good guest start s p) (clear : ∀ x ∈ s.held, x.step ≤ s.anchor ∨ s.step < x.step)
    (hm : m = line guest start q s.step) (hw : Leads (line guest start p s.anchor).mem ws m.mem)
    (same : ∀ k < s.step, q k = p k) (gone : ∀ k, s.step < k → q k = [])
    (hc : s.anchor < s.step → (c = true ↔ q s.step ≠ [])) (again : s.anchor = s.step → q s.step ≠ []) :
    Good guest start (({ s with now := m, trace := ws } : Session Rest Key Val).commit cap c) q := by
  unfold Session.commit
  cases e : s.held.find? (·.step == s.step) with
  | some x =>
    have hx := List.mem_of_find?_eq_some e
    have ex : x.step = s.step := by simpa using List.find?_some e
    have ea : s.anchor = s.step := by
      have := clear x hx
      have := h.le
      omega
    refine h.push hm same gone (iff_of_true rfl (again ea)) fun y hy lt => ?_
    have way := h.tiles y hy x hx (by omega)
    rw [between_last h.sorted hx (by omega), ex, ← ea] at way
    rw [← List.append_assoc, ← ea]
    exact way.append hw
  | none =>
    obtain ⟨b, hb, eb⟩ := h.base
    have lt : s.anchor < s.step := by
      have := List.find?_eq_none.mp e b hb
      have := h.le
      grind
    have good := h.push (ws := ws) (c := c) hm same gone (hc lt) fun y hy yl => by
      have ya : y.step ≤ s.anchor := by have := clear y hy; omega
      have way := h.tiles y hy b hb (by omega)
      have : between (s.held.filter (·.step < s.step)) y.step s.step = between s.held y.step s.anchor :=
        between_congr rfl fun z hz _ => by
          have := clear z hz; simp only [decide_eq_true_eq]; omega
      rw [eb, ← this] at way
      exact way.append hw
    simp only [room]
    split
    · have ne : s.held.filter (·.step < s.step) ≠ [] :=
        List.ne_nil_of_mem (List.mem_filter.mpr ⟨hb, by simpa [eb] using lt⟩)
      rw [← List.tail_append_of_ne_nil ne]
      exact good.tail ⟨_, by
        rw [List.tail_append_of_ne_nil ne]
        exact List.mem_append_right _ (List.mem_singleton_self _), rfl⟩
    · exact good

omit [DecidableEq Key] in
theorem clear_fields (s : Session Rest Key Val) :
    s.clear.now = s.now ∧ s.clear.step = s.step ∧ s.clear.anchor = s.anchor ∧ s.clear.trace = s.trace := by
  unfold Session.clear
  split <;> exact ⟨rfl, rfl, rfl, rfl⟩

theorem alter_clear (e : Effect Rest Key Val) (s : Session Rest Key Val) :
    (s.alter e).clear = s.clear.alter e := by
  have : (s.alter e).passed (fun _ => true) = s.passed fun _ => true := rfl
  unfold Session.clear
  rw [this]
  split <;> rfl

/-- One more change at a step comes last there. -/
theorem line_add {n : Nat} (e : Effect Rest Key Val) (h : ∀ k ≤ n, p k = q k) :
    line guest start (q.add n e) n = e.apply (line guest start p n) := by
  cases n with
  | zero => simp [line, add_at, h 0 (Nat.le_refl 0)]
  | succ n =>
    have : line guest start (q.add (n + 1) e) n = line guest start p n :=
      line_congr fun k hk => (add_before (by omega)).trans (h k (by omega)).symm
    simp [line, this, add_at, h (n + 1) (Nat.le_refl _)]

theorem Good.change (cap : Nat) (e : Effect Rest Key Val) (h : Good guest start s p) :
    Good guest start ((s.alter e).clear.commit cap true) (p.add s.step e) := by
  obtain ⟨r, good, same, clear⟩ := h.clear
  obtain ⟨now, step, anchor, trace⟩ := clear_fields s
  rw [alter_clear, ← step]
  refine good.commit cap (by rwa [anchor, step]) ?_ (good.trace.append (e.leads _)) ?_ ?_ ?_ ?_
  · rw [line_add e (p := r) (q := p) (by rw [step]; exact same), ← good.now]; rfl
  · exact fun k hk => (add_before hk).trans (same k (by omega)).symm
  · exact fun k hk => add_after hk
  · exact fun _ => iff_of_true rfl (by simp [add_at])
  · exact fun _ => by simp [add_at]

theorem Good.record (cap : Nat) (h : Good guest start s p) :
    Good guest start (s.clear.commit cap false)
      (if s.anchor = s.step then p.add s.step idle else p.cut (s.step + 1)) := by
  obtain ⟨r, good, same, clear⟩ := h.clear
  obtain ⟨now, step, anchor, trace⟩ := clear_fields s
  have le := h.le
  rw [← step, ← anchor]
  split
  · rename_i ea
    refine good.commit cap (by rwa [anchor, step]) ?_ good.trace ?_ ?_ (fun lt => by omega) ?_
    · rw [line_add idle (p := r) (q := p) (by rw [step]; exact same), ← good.now]; rfl
    · exact fun k hk => (add_before hk).trans (same k (by omega)).symm
    · exact fun k hk => add_after hk
    · exact fun _ => by simp [add_at]
  · rename_i ne
    have none : (p.cut (s.clear.step + 1)) s.clear.step = [] :=
      (cut_before (by omega)).trans (h.quiet _ (by omega) (by omega))
    refine good.commit cap (by rwa [anchor, step]) ?_ good.trace ?_ ?_ ?_ (fun c => absurd c ne)
    · exact good.now.trans (line_congr fun k hk =>
        (same k (by omega)).trans (cut_before (by omega)).symm)
    · exact fun k hk => (cut_before (by omega)).trans (same k (by omega)).symm
    · exact fun k hk => cut_after (by omega)
    · exact fun _ => by simp [none]

theorem Good.restore {x : Snapshot Rest Key Val} (h : Good guest start s p) (hx : x ∈ s.held) :
    Good guest start (s.restore x) p ∧ (s.restore x).now = line guest start p x.step := by
  obtain ⟨b, hb, eb⟩ := h.base
  have base : undo s.now.mem s.trace = (line guest start p s.anchor).mem := h.trace.back
  have now : (s.restore x).now = line guest start p x.step := by
    simp only [Session.restore, base, h.rest x hx]
    rcases Nat.le_total x.step s.anchor with le | le
    · have none : between s.held s.anchor x.step = [] := by
        have : s.held.filter (fun y => s.anchor < y.step && y.step ≤ x.step) = [] := by
          simp only [List.filter_eq_nil_iff]; grind
        rw [between, this, List.flatMap_nil]
      have way := (h.tiles x hx b hb (by omega)).back
      rw [eb] at way
      rw [none, way]; rfl
    · have none : between s.held x.step s.anchor = [] := by
        have : s.held.filter (fun y => x.step < y.step && y.step ≤ s.anchor) = [] := by
          simp only [List.filter_eq_nil_iff]; grind
        rw [between, this, List.flatMap_nil]
      have way := (h.tiles b hb x hx (by omega)).forth
      rw [eb] at way
      rw [none]
      show Machine.mk _ (redo (line guest start p s.anchor).mem _) = _
      rw [way]
  refine ⟨⟨now, Nat.le_refl _, ⟨x, hx, rfl⟩, ?_, h.sorted, h.rest, h.tiles, h.marked, h.kept,
    fun k lo hi => absurd lo (Nat.not_lt.mpr hi)⟩, now⟩
  rw [now]; exact Leads.none _

theorem Good.seek {target : Nat} (h : Good guest start s p) (ht : s.seek guest target = some t) :
    Good guest start t p ∧ t.step = target := by
  unfold Session.seek at ht
  split at ht
  · rename_i on
    cases ht
    simp only [Session.recorded, h.unpassed, Bool.and_eq_true, decide_eq_true_eq] at on
    obtain ⟨le, none⟩ := on
    refine ⟨h.advance fun k lo hi => ?_, (advance_step ..).1.trans (by omega)⟩
    cases c : p k with
    | nil => rfl
    | cons =>
      obtain ⟨x, hx, ex⟩ := h.base
      obtain ⟨y, hy, ey, _⟩ := h.kept x hx k (by have := h.le; omega) (by simp [c])
      simp only [Option.isSome_none, Bool.false_or, Bool.not_eq_true', List.any_eq_false,
        Bool.and_eq_true, decide_eq_true_eq] at none
      exact absurd ⟨by omega, by omega⟩ (none y hy)
  · obtain ⟨x, hx, rfl⟩ := Option.map_eq_some_iff.mp ht
    obtain ⟨mem, le, last⟩ := last_found h.sorted hx
    simp only [decide_eq_true_eq] at le last
    refine ⟨(h.restore mem).1.advance fun k lo hi => ?_, (advance_step ..).1.trans ?_⟩
    · simp only [Session.restore] at lo hi
      cases c : p k with
      | nil => rfl
      | cons =>
        obtain ⟨y, hy, ey, _⟩ := h.kept x mem k (by omega) (by simp [c])
        have := last y hy (by omega)
        omega
    · simp only [Session.restore]; omega

theorem Good.evict (h : Good guest start s p) :
    Good guest start (if s.held.head?.any (·.step < s.anchor) then { s with held := s.held.tail } else s) p := by
  split
  · rename_i old
    refine h.tail ?_
    obtain ⟨x, hx, ex⟩ := h.base
    cases e : s.held with
    | nil => simp [e] at old
    | cons a rest =>
      rw [e] at hx old
      rcases List.mem_cons.mp hx with rfl | hx
      · simp [ex] at old
      · exact ⟨x, hx, ex⟩
  · exact h

theorem Good.act {cap : Nat} {a : Action Rest Key Val} (h : Good guest start s p)
    (ht : s.act guest cap a = some t) : Good guest start t (a.plan s p) := by
  cases a with
  | go n => cases ht; exact h.go n
  | record => cases ht; exact h.record cap
  | change e => cases ht; exact h.change cap e
  | seek target => exact (h.seek ht).1
  | evict => cases ht; exact h.evict

theorem Good.play {cap : Nat} (acts : List (Action Rest Key Val)) (h : Good guest start s p) :
    Good guest start (play guest cap acts (s, p)).1 (play guest cap acts (s, p)).2 := by
  induction acts generalizing s p with
  | nil => exact h
  | cons a acts ih =>
    unfold Replay.play
    cases e : s.act guest cap a with
    | none => exact ih h
    | some t => exact ih (h.act e)

/-! ## What a session guarantees -/

/-- A session from its first snapshot on, with the changes of its timeline. -/
abbrev after (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) : Session Rest Key Val × Plan Rest Key Val :=
  play guest cap acts (Session.new start, fun _ => [])

theorem after_good (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) :
    Good guest start (after guest cap start acts).1 (after guest cap start acts).2 :=
  new_good.play acts

/-- Whatever was done, the machine is that of a run from the start that never
travelled and had the timeline's changes made at their steps. -/
theorem travel (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) :
    let (s, p) := after guest cap start acts
    s.now = line guest start p s.step :=
  (after_good guest cap start acts).now

/-- A seek arrives at its target, with the machine of that step. -/
theorem seek_lands (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (target : Nat) (t : Session Rest Key Val) :
    let (s, p) := after guest cap start acts
    s.seek guest target = some t → t.step = target ∧ t.now = line guest start p target := by
  intro ht
  obtain ⟨good, step⟩ := (after_good guest cap start acts).seek ht
  exact ⟨step, step ▸ good.now⟩

theorem Good.refused {target : Nat} (h : Good guest start s p) :
    s.seek guest target = none ↔ ∀ x ∈ s.held, target < x.step := by
  obtain ⟨b, hb, eb⟩ := h.base
  have le := h.le
  unfold Session.seek
  split
  · rename_i on
    simp only [Bool.and_eq_true, decide_eq_true_eq] at on
    refine iff_of_false (by simp) fun c => ?_
    have := c b hb
    omega
  · simp

/-- A seek is refused exactly when every held snapshot is after its target. -/
theorem seek_refused (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (target : Nat) :
    let (s, _) := after guest cap start acts
    s.seek guest target = none ↔ ∀ x ∈ s.held, target < x.step :=
  (after_good guest cap start acts).refused

theorem seek_held {target : Nat} (ht : s.seek guest target = some t) : t.held = s.held := by
  unfold Session.seek at ht
  split at ht
  · cases ht; exact (advance_step ..).2.2
  · obtain ⟨x, _, rfl⟩ := Option.map_eq_some_iff.mp ht
    exact (advance_step ..).2.2

/-- Going anywhere and back is always possible and changes nothing. -/
theorem seek_back (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (target : Nat) (t : Session Rest Key Val) :
    let (s, _) := after guest cap start acts
    s.seek guest target = some t →
      ∃ u, t.seek guest s.step = some u ∧ u.step = s.step ∧ u.now = s.now := by
  intro ht
  have good := after_good guest cap start acts
  have there := (good.seek ht).1
  cases hu : t.seek guest (after guest cap start acts).1.step with
  | none =>
    obtain ⟨b, hb, eb⟩ := good.base
    have := there.refused.mp hu b (seek_held ht ▸ hb)
    have := good.le
    omega
  | some u =>
    obtain ⟨back, step⟩ := there.seek hu
    exact ⟨u, rfl, step, by rw [back.now, step, good.now]⟩

/-- The snapshots are in the order of their steps and hold the machines of
those steps: `rest` as it was, memory as the writes since the one before. -/
theorem snapshots (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (old : List (Snapshot Rest Key Val))
    (x y : Snapshot Rest Key Val) (new : List (Snapshot Rest Key Val)) :
    let (s, p) := after guest cap start acts
    s.held = old ++ x :: y :: new →
      x.step < y.step ∧ x.rest = (line guest start p x.step).rest ∧
        y.rest = (line guest start p y.step).rest ∧
        Leads (line guest start p x.step).mem y.writes (line guest start p y.step).mem := by
  intro e
  have good := after_good guest cap start acts
  have hx : x ∈ (after guest cap start acts).1.held := by rw [e]; simp
  have hy : y ∈ (after guest cap start acts).1.held := by rw [e]; simp
  have sorted := good.sorted
  rw [e] at sorted
  obtain ⟨_, sorted, before⟩ := List.pairwise_append.mp sorted
  obtain ⟨xs, sorted⟩ := List.pairwise_cons.mp sorted
  have ys := (List.pairwise_cons.mp sorted).1
  have lt := xs y (by simp)
  refine ⟨lt, good.rest x hx, good.rest y hy, ?_⟩
  have none : between (after guest cap start acts).1.held x.step y.step = y.writes := by
    have a : old.filter (fun z => x.step < z.step && z.step ≤ y.step) = [] := by
      simp only [List.filter_eq_nil_iff]
      intro z hz
      have := before z hz x (by simp)
      grind
    have c : new.filter (fun z => x.step < z.step && z.step ≤ y.step) = [] := by
      simp only [List.filter_eq_nil_iff]
      intro z hz
      have := ys z hz
      grind
    rw [e]
    simp [between, List.filter_append, a, c, lt]
  exact none ▸ good.tiles x hx y hy (Nat.le_of_lt lt)

/-- The machine after `n` steps without any change. -/
def plain (guest : Effect Rest Key Val) (start : Machine Rest Key Val) : Nat → Machine Rest Key Val
  | 0 => start
  | n + 1 => guest.apply (plain guest start n)

def Action.isChange : Action Rest Key Val → Bool
  | .change _ => true
  | _ => false

theorem line_plain (h : ∀ k, ∀ e ∈ p k, e = idle) (n : Nat) :
    line guest start p n = plain guest start n := by
  have still : ∀ (es : List (Effect Rest Key Val)) (m : Machine Rest Key Val),
      (∀ e ∈ es, e = idle) → es.foldl (fun m e => e.apply m) m = m := by
    intro es
    induction es with
    | nil => exact fun _ _ => rfl
    | cons e es ih =>
      intro m he
      rw [List.foldl_cons, he e (by simp)]
      exact ih m fun e h => he e (List.mem_cons_of_mem _ h)
  induction n with
  | zero => exact still _ _ (h 0)
  | succ n ih => rw [line, still _ _ (h _), ih]; rfl

theorem play_idle {cap : Nat} (acts : List (Action Rest Key Val))
    (calm : ∀ a ∈ acts, a.isChange = false) (h : ∀ k, ∀ e ∈ p k, e = idle) :
    ∀ k, ∀ e ∈ (play guest cap acts (s, p)).2 k, e = idle := by
  induction acts generalizing s p with
  | nil => exact h
  | cons a acts ih =>
    have rest := fun b hb => calm b (List.mem_cons_of_mem _ hb)
    have cut : ∀ n k, ∀ e ∈ p.cut n k, e = idle := by
      intro n k e he
      unfold Plan.cut at he
      split at he
      · exact h k e he
      · cases he
    unfold play
    split
    · refine ih rest ?_
      cases a with
      | go n =>
        show ∀ k, ∀ e ∈ p.over s.step n k, e = idle
        rcases over_cut p s.step n with e | ⟨k, e⟩ <;> rw [e]
        · exact h
        · exact cut k
      | record =>
        simp only [Action.plan]
        split
        · intro k e he
          unfold Plan.add at he
          split at he
          · exact h k e he
          · split at he
            · rcases List.mem_append.mp he with he | he
              · exact h k e he
              · exact List.mem_singleton.mp he
            · cases he
        · exact cut _
      | change e => simpa [Action.isChange] using calm _ List.mem_cons_self
      | seek _ => exact h
      | evict => exact h
    · exact ih rest h

/-- Without changes by hand, the machine is that of the program alone. -/
theorem untouched (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (calm : ∀ a ∈ acts, a.isChange = false) :
    let (s, _) := after guest cap start acts
    s.now = plain guest start s.step :=
  (after_good guest cap start acts).now.trans
    (line_plain (play_idle acts calm fun _ _ h => absurd h List.not_mem_nil) _)

omit [DecidableEq Key] in
theorem commit_length {cap : Nat} {c : Bool} (hc : 1 ≤ cap) (h : s.held.length ≤ cap) :
    (s.commit cap c).held.length ≤ cap := by
  have short := List.length_filter_le (fun x : Snapshot Rest Key Val => x.step < s.step) s.held
  unfold Session.commit
  cases e : s.held.find? (·.step == s.step) with
  | some x =>
    have hx := List.mem_of_find?_eq_some e
    have ex : x.step = s.step := by simpa using List.find?_some e
    have : (s.held.filter (·.step < s.step)).length < s.held.length := by
      refine List.length_filter_lt_length_iff_exists.mpr ⟨x, hx, ?_⟩
      simp [ex]
    simp only [List.length_append, List.length_singleton]
    omega
  | none =>
    simp only [List.length_append, List.length_singleton, room]
    split
    · simp only [List.length_tail]; omega
    · omega

/-- The recorder never holds more than its limit. -/
theorem bounded (guest : Effect Rest Key Val) (cap : Nat) (start : Machine Rest Key Val)
    (acts : List (Action Rest Key Val)) (hc : 1 ≤ cap) :
    (after guest cap start acts).1.held.length ≤ cap := by
  have dropped : ∀ (s : Session Rest Key Val) k, (s.drop k).held.length ≤ s.held.length :=
    fun s k => List.length_filter_le ..
  have clear : ∀ s : Session Rest Key Val, s.clear.held.length ≤ s.held.length := by
    intro s; unfold Session.clear; split
    · exact dropped ..
    · exact Nat.le_refl _
  suffices ∀ (s : Session Rest Key Val) p, s.held.length ≤ cap →
      (play guest cap acts (s, p)).1.held.length ≤ cap from this _ _ hc
  induction acts with
  | nil => exact fun _ _ h => h
  | cons a acts ih =>
    intro s p h
    unfold play
    split
    · rename_i t ht
      refine ih _ _ ?_
      cases a with
      | go n =>
        cases ht
        have : (s.advance guest n).held = s.held := (advance_step ..).2.2
        unfold Session.settle
        split
        · exact Nat.le_trans (dropped ..) (this ▸ h)
        · exact this ▸ h
      | record => cases ht; exact commit_length hc (Nat.le_trans (clear s) h)
      | change e => cases ht; exact commit_length hc (Nat.le_trans (clear _) h)
      | seek target => exact seek_held ht ▸ h
      | evict =>
        cases ht
        split
        · simp only [List.length_tail]; omega
        · exact h
    · exact ih _ _ h

end Fission.Replay
