/-
  Routstr.Eviction — slot pressure (PROTOCOL-V3.md §8.4, residual risk 13).

  Follows routstr-core `routstr/confidential_ws.py`: `_idle_used`, `_evictable_unused`, `_unused_victim`,
  `_victim`, `_claim_slot`. The per-connection predicates the code computes from timers and flags
  (`_unused_busy`, `_evict_min_age`, the `_idle_used` filters) are abstracted into two booleans per
  connection (`idleUsedOk`, `evictableU`): the selection rules only ever read those, so the abstraction is
  exact for the choice of victim. The deposit consequence (row 13, always charged) is proved in
  `Routstr.Money.evicted_charged`. Core Lean only; no axioms.
-/
namespace Routstr.Eviction

/-- A slot holder. `slotAt` = `h2_slot_at` (smaller = older); `settled` = `h2_settled > 0` (used);
`idleUsedOk` = the rest of `_idle_used`'s filter (no request in flight, none being reserved or queued,
not already evicted, `h2_idle_since` set); `idleSince` = `h2_idle_since`; `evictableU` = past its minimum
age and not `_unused_busy` (`_evictable_unused`, read only for unused connections). -/
structure Conn where
  id : Nat
  addr : Nat
  slotAt : Nat
  settled : Bool
  idleUsedOk : Bool
  idleSince : Nat
  evictableU : Bool
deriving Repr, DecidableEq

/-- The first element of least key (Python's `min` and `_idle_used`'s strict `<` keep the first). -/
def argmin {α} (key : α → Nat) : List α → Option α
  | [] => none
  | x :: xs =>
    match argmin key xs with
    | none => some x
    | some y => if key y < key x then some y else some x

theorem argmin_cons_ne_none {α} (key : α → Nat) (x : α) (xs : List α) : argmin key (x :: xs) ≠ none := by
  simp only [argmin]; split
  · simp
  · split <;> simp

theorem argmin_mem {α} (key : α → Nat) : ∀ (l : List α) (v : α), argmin key l = some v → v ∈ l
  | [], v, h => by simp [argmin] at h
  | x :: xs, v, h => by
    simp only [argmin] at h
    split at h
    · cases h; simp
    · rename_i y hy
      split at h
      · cases h; exact List.mem_cons_of_mem _ (argmin_mem key xs _ hy)
      · cases h; simp

theorem argmin_le {α} (key : α → Nat) : ∀ (l : List α) (v : α), argmin key l = some v → ∀ c ∈ l, key v ≤ key c
  | [], v, h => by simp [argmin] at h
  | x :: xs, v, h => by
    intro c hc
    simp only [argmin] at h
    split at h
    · rename_i hn
      cases h
      cases hc with
      | head => exact Nat.le_refl _
      | tail _ hc' =>
        exfalso
        cases xs with
        | nil => cases hc'
        | cons z zs => exact argmin_cons_ne_none key z zs hn
    · rename_i y hy
      have := argmin_le key xs y hy
      split at h
      · cases h
        cases hc with
        | head => omega
        | tail _ hc' => exact this c hc'
      · cases h
        cases hc with
        | head => exact Nat.le_refl _
        | tail _ hc' => have := this c hc'; omega

theorem argmin_isSome {α} (key : α → Nat) : ∀ (l : List α), l ≠ [] → (argmin key l).isSome
  | [], h => absurd rfl h
  | x :: xs, _ => by
    cases h : argmin key (x :: xs) with
    | none => exact absurd h (argmin_cons_ne_none key x xs)
    | some _ => rfl

/-- `_evictable_unused` -/
def evictables (cs : List Conn) : List Conn := cs.filter fun c => !c.settled && c.evictableU

/-- How many of `ev` an address holds (`len(by_addr[a])`). -/
def cnt (ev : List Conn) (a : Nat) : Nat := (ev.filter fun c => c.addr == a).length

def maxOf : List Nat → Nat
  | [] => 0
  | x :: xs => max x (maxOf xs)

theorem le_maxOf : ∀ (l : List Nat) (x : Nat), x ∈ l → x ≤ maxOf l
  | [], _, h => by cases h
  | y :: ys, x, h => by
    simp only [maxOf]
    cases h with
    | head => omega
    | tail _ h' => have := le_maxOf ys x h'; omega

/-- `most = max(len(g) for g in by_addr.values())` -/
def most (ev : List Conn) : Nat := maxOf (ev.map fun c => cnt ev c.addr)

theorem cnt_le_most (ev : List Conn) (c : Conn) (hc : c ∈ ev) : cnt ev c.addr ≤ most ev :=
  le_maxOf _ _ (List.mem_map.mpr ⟨c, hc, rfl⟩)

theorem cnt_pos_le_most (ev : List Conn) (a : Nat) (h : 0 < cnt ev a) : cnt ev a ≤ most ev := by
  unfold cnt at h
  obtain ⟨c, hc⟩ := List.exists_mem_of_length_pos h
  rw [List.mem_filter] at hc
  have := cnt_le_most ev c hc.1
  simp at hc
  rw [hc.2] at this; exact this

/-- In scope: `None` = any address, `some a` = only address `a`. -/
def inScope (scope : Option Nat) (c : Conn) : Bool := match scope with | none => true | some a => c.addr == a

/-- `_unused_victim(addr_key, asking)`: the oldest of the address holding the most evictable unused
connections (ties: the oldest connection), or the asking address's own oldest when it holds at least as
many as any. Returns the victim and its address's count (`unused_at_address`). -/
def unusedVictim (cs : List Conn) (scope asking : Option Nat) : Option (Conn × Nat) :=
  let ev := (evictables cs).filter (inScope scope)
  let m := most ev
  let general := (argmin (·.slotAt) (ev.filter fun c => cnt ev c.addr == m)).map fun v => (v, m)
  match asking with
  | some a =>
    if 0 < cnt ev a ∧ m ≤ cnt ev a then
      (argmin (·.slotAt) (ev.filter fun c => c.addr == a)).map fun v => (v, cnt ev a)
    else general
  | none => general

/-- `_idle_used(addr_key)`: the longest-idle used connection with nothing under way. -/
def idleUsed (cs : List Conn) (scope : Option Nat) : Option Conn :=
  argmin (·.idleSince) (cs.filter fun c => c.settled && c.idleUsedOk && inScope scope c)

/-- `_victim`: a used idle one first (count 0), else an unused one. -/
def victim (cs : List Conn) (scope asking : Option Nat) : Option (Conn × Nat) :=
  match idleUsed cs scope with
  | some u => some (u, 0)
  | none => unusedVictim cs scope asking

structure Limits where
  unusedPerIp : Nat
  activePerIp : Nat
  maxSessions : Nat

/-- Which rule a full setup uses and the victim it picks (`_claim_slot`), given the asking address's
unused and active counts and the node's count. `none`: no limit full; `some (rule, victim?)`. -/
def pick (cs : List Conn) (a unusedA activeA active : Nat) (L : Limits) : Option (Nat × Option (Conn × Nat)) :=
  if 0 < L.unusedPerIp ∧ L.unusedPerIp ≤ unusedA then some (1, unusedVictim cs (some a) none)
  else if 0 < L.activePerIp ∧ L.activePerIp ≤ activeA then some (2, victim cs (some a) none)
  else if L.maxSessions ≤ active then some (3, victim cs none (some a))
  else none

/-! ### Properties (§8.4) -/

theorem map_pair_eq {v : Conn} {c k : Nat} {o : Option Conn} (h : o.map (fun w => (w, k)) = some (v, c)) :
    o = some v ∧ c = k := by
  cases o with
  | none => simp at h
  | some w => simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at h; exact ⟨by rw [h.1], h.2.symm⟩

/-- What `_unused_victim` returns, unfolded: the asking address's own oldest (when it holds at least as
many as any), or the oldest among the addresses holding the most. -/
theorem unusedVictim_spec (cs : List Conn) (s as : Option Nat) (v : Conn) (c : Nat)
    (h : unusedVictim cs s as = some (v, c)) :
    (∃ a, as = some a ∧ 0 < cnt ((evictables cs).filter (inScope s)) a ∧
      most ((evictables cs).filter (inScope s)) ≤ cnt ((evictables cs).filter (inScope s)) a ∧
      argmin (·.slotAt) (((evictables cs).filter (inScope s)).filter (·.addr == a)) = some v ∧
      c = cnt ((evictables cs).filter (inScope s)) a) ∨
    (argmin (·.slotAt) (((evictables cs).filter (inScope s)).filter
        fun x => cnt ((evictables cs).filter (inScope s)) x.addr == most ((evictables cs).filter (inScope s)))
      = some v ∧ c = most ((evictables cs).filter (inScope s))) := by
  unfold unusedVictim at h
  generalize (evictables cs).filter (inScope s) = ev at h ⊢
  simp only at h
  split at h
  · rename_i a
    split at h
    · rename_i hown
      exact Or.inl ⟨a, rfl, hown.1, hown.2, map_pair_eq h⟩
    · exact Or.inr (map_pair_eq h)
  · exact Or.inr (map_pair_eq h)

theorem unusedVictim_mem (cs : List Conn) (s as : Option Nat) (v : Conn) (c : Nat)
    (hv : unusedVictim cs s as = some (v, c)) :
    v ∈ (evictables cs).filter (inScope s) := by
  rcases unusedVictim_spec cs s as v c hv with ⟨_, _, _, _, hx, _⟩ | ⟨hx, _⟩
  · exact (List.mem_filter.mp (argmin_mem _ _ v hx)).1
  · exact (List.mem_filter.mp (argmin_mem _ _ v hx)).1

theorem victim_cases (cs : List Conn) (s as : Option Nat) (v : Conn) (c : Nat)
    (hv : victim cs s as = some (v, c)) :
    (idleUsed cs s = some v ∧ c = 0) ∨ (idleUsed cs s = none ∧ unusedVictim cs s as = some (v, c)) := by
  unfold victim at hv
  split at hv
  · rename_i u hu
    simp only [Option.some.injEq, Prod.mk.injEq] at hv
    obtain ⟨rfl, rfl⟩ := hv
    exact Or.inl ⟨hu, rfl⟩
  · rename_i hn; exact Or.inr ⟨hn, hv⟩

theorem idleUsed_mem (cs : List Conn) (s : Option Nat) (v : Conn) (h : idleUsed cs s = some v) :
    v ∈ cs ∧ v.settled = true ∧ inScope s v = true := by
  have := argmin_mem _ _ _ h
  simp only [List.mem_filter, Bool.and_eq_true] at this
  exact ⟨this.1, this.2.1.1, this.2.2⟩

theorem pick_cases (cs : List Conn) (a ua aa n : Nat) (L : Limits) (k : Nat) (x : Option (Conn × Nat))
    (h : pick cs a ua aa n L = some (k, x)) :
    (k = 1 ∧ x = unusedVictim cs (some a) none) ∨ (k = 2 ∧ x = victim cs (some a) none) ∨
    (k = 3 ∧ x = victim cs none (some a)) := by
  unfold pick at h
  split at h
  · simp only [Option.some.injEq, Prod.mk.injEq] at h; exact Or.inl ⟨h.1.symm, h.2.symm⟩
  · split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h; exact Or.inr (Or.inl ⟨h.1.symm, h.2.symm⟩)
    · split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h; exact Or.inr (Or.inr ⟨h.1.symm, h.2.symm⟩)
      · cases h

/-- **At most one connection per setup, and it is a slot holder** (a setup's `pick` names at most one
victim; `_claim_slot` evicts only that one). -/
theorem pick_one (cs : List Conn) (a ua aa n : Nat) (L : Limits) (k : Nat) (v : Conn) (c : Nat)
    (h : pick cs a ua aa n L = some (k, some (v, c))) : v ∈ cs := by
  have hev : ∀ s as, unusedVictim cs s as = some (v, c) → v ∈ cs := by
    intro s as hv
    have := unusedVictim_mem cs s as v c hv
    simp only [evictables, List.mem_filter] at this; exact this.1.1
  have hvic : ∀ s as, victim cs s as = some (v, c) → v ∈ cs := by
    intro s as hv
    rcases victim_cases cs s as v c hv with ⟨hu, _⟩ | ⟨_, hu⟩
    · exact (idleUsed_mem cs s v hu).1
    · exact hev s as hu
  rcases pick_cases cs a ua aa n L k _ h with ⟨_, hx⟩ | ⟨_, hx⟩ | ⟨_, hx⟩
  · exact hev _ _ hx.symm
  · exact hvic _ _ hx.symm
  · exact hvic _ _ hx.symm

/-- **Rules 1 and 2 close a connection of the asking address only.** -/
theorem rule12_own (cs : List Conn) (a ua aa n : Nat) (L : Limits) (k : Nat) (v : Conn) (c : Nat)
    (h : pick cs a ua aa n L = some (k, some (v, c))) (hk : k = 1 ∨ k = 2) : v.addr = a := by
  have hev : ∀ as, unusedVictim cs (some a) as = some (v, c) → v.addr = a := by
    intro as hv
    have := unusedVictim_mem cs (some a) as v c hv
    simp only [List.mem_filter, inScope, beq_iff_eq] at this; exact this.2
  rcases pick_cases cs a ua aa n L k _ h with ⟨_, hx⟩ | ⟨_, hx⟩ | ⟨h3, _⟩
  · exact hev _ hx.symm
  · rcases victim_cases cs _ _ v c hx.symm with ⟨hu, _⟩ | ⟨_, hu⟩
    · have := (idleUsed_mem cs _ v hu).2.2; simp [inScope] at this; exact this
    · exact hev _ hu
  · omega

/-- **A used idle connection goes before any unused one** (rules 2 and 3): whenever one is eligible in
scope, the victim is used, and it is the longest idle of them. -/
theorem used_first (cs : List Conn) (scope asking : Option Nat) (v : Conn) (c : Nat)
    (h : victim cs scope asking = some (v, c))
    (hu : ∃ u ∈ cs, u.settled = true ∧ u.idleUsedOk = true ∧ inScope scope u = true) :
    v.settled = true ∧ ∀ u ∈ cs, u.settled = true → u.idleUsedOk = true → inScope scope u = true →
      v.idleSince ≤ u.idleSince := by
  rcases victim_cases cs scope asking v c h with ⟨hv, _⟩ | ⟨hn, _⟩
  · refine ⟨(idleUsed_mem cs scope v hv).2.1, ?_⟩
    intro w hw h1 h2 h3
    exact argmin_le _ _ _ hv w (by simp [List.mem_filter, hw, h1, h2, h3])
  · exfalso
    obtain ⟨u, hu1, hu2, hu3, hu4⟩ := hu
    have hne : (cs.filter fun c => c.settled && c.idleUsedOk && inScope scope c) ≠ [] := by
      intro he; have : u ∈ (cs.filter fun c => c.settled && c.idleUsedOk && inScope scope c) := by
        simp [List.mem_filter, hu1, hu2, hu3, hu4]
      rw [he] at this; cases this
    have := argmin_isSome (·.idleSince) _ hne
    unfold idleUsed at hn; rw [hn] at this; cases this

/-- The evictable unused connections of the whole node (rule 3's scope). -/
def evAll (cs : List Conn) : List Conn := (evictables cs).filter (inScope none)

theorem cnt_le_most' (ev : List Conn) (b : Nat) : cnt ev b ≤ most ev ∨ cnt ev b = 0 := by
  by_cases hb : 0 < cnt ev b
  · exact Or.inl (cnt_pos_le_most ev b hb)
  · exact Or.inr (by omega)

theorem cnt_le_most_all (ev : List Conn) (b : Nat) : cnt ev b ≤ most ev := by
  rcases cnt_le_most' ev b with h | h <;> omega

theorem cnt_pos_of_mem (ev : List Conn) (c : Conn) (hc : c ∈ ev) : 0 < cnt ev c.addr := by
  unfold cnt; exact List.length_pos_of_mem (a := c) (by simp [List.mem_filter, hc])

/-- The facts about an unused victim chosen under node pressure (rule 3, `_unused_victim(None, asking)`).
(a) never a connection of an address holding fewer evictable unused connections than the asking address;
(b) the oldest of its own address; (c) a lone one only when no address holds more than one; (d) between
addresses that hold as many, the oldest — unless it is the asking address's own. -/
theorem unused_victim_facts (cs : List Conn) (a : Nat) (v : Conn) (k : Nat)
    (h : unusedVictim cs none (some a) = some (v, k)) :
    v ∈ evAll cs ∧ k = cnt (evAll cs) v.addr ∧
    cnt (evAll cs) a ≤ cnt (evAll cs) v.addr ∧
    (∀ c ∈ evAll cs, c.addr = v.addr → v.slotAt ≤ c.slotAt) ∧
    (cnt (evAll cs) v.addr = 1 → ∀ b, cnt (evAll cs) b ≤ 1) ∧
    (v.addr ≠ a → ∀ c ∈ evAll cs, cnt (evAll cs) c.addr = cnt (evAll cs) v.addr → v.slotAt ≤ c.slotAt) := by
  have hcm := cnt_le_most_all (evAll cs)
  unfold evAll at hcm ⊢
  rcases unusedVictim_spec cs none (some a) v k h with ⟨a', ha', hpos, hge, hx, hk⟩ | ⟨hx, hk⟩
  · have haa : a' = a := (Option.some.inj ha').symm
    subst haa
    have hm := List.mem_filter.mp (argmin_mem _ _ _ hx)
    have hva : v.addr = a' := by simpa using hm.2
    have hle := argmin_le _ _ _ hx
    refine ⟨hm.1, by rw [hva]; exact hk, by rw [hva]; exact Nat.le_refl _, ?_, ?_, ?_⟩
    · intro c hc hca; exact hle c (List.mem_filter.mpr ⟨hc, by simp [hca, hva]⟩)
    · intro h1 b; have := hcm b; rw [hva] at h1; omega
    · intro hne; exact absurd hva hne
  · have hm := List.mem_filter.mp (argmin_mem _ _ _ hx)
    have hle := argmin_le _ _ _ hx
    have hvm : cnt ((evictables cs).filter (inScope none)) v.addr = most ((evictables cs).filter (inScope none)) := by
      simpa using hm.2
    refine ⟨hm.1, by rw [hvm]; exact hk, by rw [hvm]; exact hcm a, ?_, ?_, ?_⟩
    · intro c hc hca
      exact hle c (List.mem_filter.mpr ⟨hc, by simp [hca, hvm]⟩)
    · intro h1 b; have := hcm b; omega
    · intro _ c hc hcc
      exact hle c (List.mem_filter.mpr ⟨hc, by simp [hcc, hvm]⟩)

/-- **Griefing an honest spare (§8.4 "What it costs", simplest form).** For a lone unused connection `v`
of another address to be closed for a setup from `a` under node pressure: no used idle connection is
eligible, the asking address holds no evictable unused connection, no address holds more than one, and
every other evictable unused connection is at least as young as `v`. So a party that wants `v` to pay must
keep every other slot busy or filled with younger unused connections, one per address — each of which ends
charged D unless it is used, and a used one would be closed first. -/
theorem griefing (cs : List Conn) (a : Nat) (v : Conn) (k : Nat)
    (h : victim cs none (some a) = some (v, k)) (hv : v.settled = false)
    (hlone : cnt (evAll cs) v.addr = 1) (hother : v.addr ≠ a) :
    idleUsed cs none = none ∧ cnt (evAll cs) a = 0 ∧ (∀ b, cnt (evAll cs) b ≤ 1) ∧
      ∀ c ∈ evAll cs, v.slotAt ≤ c.slotAt := by
  rcases victim_cases cs none (some a) v k h with ⟨hu, _⟩ | ⟨hn, hu⟩
  · rw [(idleUsed_mem cs none v hu).2.1] at hv; cases hv
  · obtain ⟨_, _, _, _, hl, hold⟩ := unused_victim_facts cs a v k hu
    have hall := hl hlone
    refine ⟨hn, ?_, hall, ?_⟩
    · rcases unusedVictim_spec cs none (some a) v k hu with ⟨a', ha', _, _, hx, _⟩ | ⟨hx, _⟩
      · have haa : a' = a := (Option.some.inj ha').symm
        subst haa
        have hm := List.mem_filter.mp (argmin_mem _ _ _ hx)
        exact absurd (by simpa using hm.2) hother
      · -- the general branch was taken, so the own branch's condition failed
        unfold unusedVictim at hu
        simp only at hu
        have hmost : most (evAll cs) ≤ 1 := by
          have key : ∀ l : List Conn, maxOf (l.map fun c => cnt (evAll cs) c.addr) ≤ 1 := by
            intro l; induction l with
            | nil => simp [maxOf]
            | cons x xs ih => simp only [List.map, maxOf]; have := hall x.addr; omega
          exact key _
        rcases Nat.eq_zero_or_pos (cnt (evAll cs) a) with h0 | hpos
        · exact h0
        exfalso
        have hown : 0 < cnt ((evictables cs).filter (inScope none)) a ∧
            most ((evictables cs).filter (inScope none)) ≤ cnt ((evictables cs).filter (inScope none)) a := by
          unfold evAll at hpos hmost; omega
        rw [ite_eq_left_of_eq_true _ _ (eq_true hown)] at hu
        obtain ⟨hx', _⟩ := map_pair_eq hu
        have hm := List.mem_filter.mp (argmin_mem _ _ _ hx')
        exact hother (by simpa using hm.2)
    · intro c hc
      exact hold hother c hc (by have := hall c.addr; have := cnt_pos_of_mem _ c hc; omega)

/-! ### Concrete runs, and where the spec's summary sentences are too strong -/

def mk (id addr slotAt : Nat) (settled : Bool := false) (idleSince : Nat := 0) : Conn :=
  ⟨id, addr, slotAt, settled, settled, idleSince, !settled⟩

/-- Non-vacuity: address 1 holds two spares, address 2 one older spare, a setup from address 3: the
oldest of address 1 goes (it holds the most), not the older lone spare of address 2. -/
example : victim [mk 1 2 5, mk 2 1 10, mk 3 1 20] none (some 3) = some (mk 2 1 10, 2) := by decide

/-- A hoarder's setup closes its own oldest (asking address 1 holds as many as any). -/
example : victim [mk 1 2 5, mk 2 1 10, mk 3 2 7, mk 4 1 20] none (some 1) = some (mk 2 1 10, 2) := by decide

/-- A used idle connection goes before any spare, here of an address holding no spare at all. -/
example : victim [mk 1 2 5, mk 2 1 10, mk 9 7 1 true 3] none (some 1) = some (mk 9 7 1 true 3, 0) := by decide

/-- Scope of §8.4's wording: "a setup never closes a connection of an address that holds fewer
evictable unused connections than the asking address itself" holds for unused victims only: under node
pressure a *used* idle connection of an address holding none is closed while the asker holds two. (Free
for its client: it holds no deposit. The sentence should say "an unused connection".) -/
example :
    let cs := [mk 1 1 5, mk 2 1 6, mk 9 7 1 true 3]
    let ev := (evictables cs).filter (inScope none)
    victim cs none (some 1) = some (mk 9 7 1 true 3, 0) ∧ cnt ev 7 < cnt ev 1 := by decide

/-- Scope of §8.4's wording: "between addresses that hold as many, the oldest goes first" yields to
the asking-address rule: address 2's spare is older, both hold one, and the asker's own (younger) spare is
closed. Rule 3 says so explicitly; the summary sentence does not. -/
example : victim [mk 1 2 5, mk 2 1 10] none (some 1) = some (mk 2 1 10, 1) := by decide

/-- Scope of §8.4's wording: "a lone unused connection is closed only when no address holds more than one"
holds under node pressure (rule 3); under the address limits (rules 1, 2) a setup closes its own lone spare
while other addresses hold many. -/
example :
    pick [mk 1 1 5, mk 2 2 6, mk 3 2 7] 1 1 16 3 ⟨12, 16, 32⟩ = some (2, some (mk 1 1 5, 1)) := by decide

end Routstr.Eviction
