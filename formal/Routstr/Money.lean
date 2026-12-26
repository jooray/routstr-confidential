/-
  Routstr.Money — the money rules of routstr-confidential protocol v3.

  Covers SECURITY-CLAIMS.md claims 15 (an honest node never charges a request more than the reservation
  it announced) and 16 (no cheap exit by a provoked provider close), PROTOCOL-V3.md §8 (deposit, fees,
  reservation), §5.4.1 (the GOAWAY window), §5.4.2, §12.4, §12.9, §12.10 (every table).

  Code followed (the enforcement points):
  * routstr-core `routstr/confidential.py`: `reserve`, `reserve_image`, `frozen_cost_msats`, `settle_cost`,
    `flat_cost`, `abandon_fee_msat`, `connection_deposit_msat`.
  * routstr-core `routstr/confidential_ws.py`: `_fee`, `_settlement_kind`, `_planned_settlement`,
    `_finalize_unsettled`, `_h2_deposit_verdict`, `_h2_end_deposit`, `_h2_phase_deadline`,
    `_on_sidecar_text` (`upstream_closed` → `provider_closed`).
  * crypto/relay `h2_session.rs`: `goaway_window`, `H2::server_record` (`late_from`), `early_from`, `flush`
    (`late_write`, `LATE_WRITE_MARGIN`, `risky_ctl_written`, `settings_acked`, owed PING ACKs),
    `tcp_closed` (`close_may_be_clients`, `CLIENT_RECORD_ANSWER`), `client_frames_before_request`;
    `h2.rs: MIN_IDLE_SECS`.
  * crypto/client `src/request-outcome.ts` (`REQUEST_OUTCOME_RULES`, `disclosureCeiling`,
    `requestOutcomeProblems`) and crypto/conformance/request-outcome-vectors.json.

  Not modelled: the node's ordering of the deposit verdict and a settlement that is still writing
  (`_h2_finish_deposit(decide=…)` reads the verdict under `state.lock`, 9015dde0): `endMoney` is sequential
  (verdict, then finalization) and assumes the database writes succeed. That race is in `formal/tla/NodeMoney`.

  Amounts are `Nat` msat. Rates are `Nat` msat per 1000 tokens (the code uses floats; the abstraction keeps
  the order of every comparison, which is all the theorems use). Times are `Nat` milliseconds.
  Core Lean only; no axioms.
-/
set_option linter.unusedSimpArgs false

namespace Routstr.Money

/-! ## A. Fees and the size of a reservation (§8.3, §12.4, §12.10 "Size of a chat reservation") -/

/-- The fees of the signed offer a request names (§12.1, §12.4: echoed in every `request`). -/
structure Fees where
  /-- `session_fee_msat` -/
  session : Nat
  /-- `abandon_fee_msat` as published -/
  abandon : Nat
deriving Repr, DecidableEq

/-- §12.8 offer field table: "the offer's abandon fee (never below the session fee)". The node enforces it
when it publishes (`confidential.py: abandon_fee_msat()` returns `max(fee, session_fee_msat())`) and
when it reserves (`abandon = max(terms.abandon_fee_msat, fee)`). -/
def Fees.WF (f : Fees) : Prop := f.session ≤ f.abandon

/-- "the session fee if still due" (§8.3, §12.10): due until the connection's first settlement.
`settledBefore` = the connection already had a settlement (`h2_settled > 0`). -/
def feeDue (f : Fees) (settledBefore : Bool) : Nat := if settledBefore then 0 else f.session

/-- §8.3 / §12.4 / §12.10: the fee part of every reservation, `max(session fee if still due, abandon fee)`. -/
def specFeePart (f : Fees) (settledBefore : Bool) : Nat := max (feeDue f settledBefore) f.abandon

/-- `confidential.py: reserve / reserve_image`: `max_cost += max(fee, abandon)` with the FULL offer session
fee `fee` and `abandon = max(terms.abandon_fee_msat, fee)`. -/
def codeFeePart (f : Fees) : Nat := max f.session (max f.abandon f.session)

/-- The spec's fee part and the code's agree exactly when the abandon fee is never below the session fee. -/
theorem feePart_agree (f : Fees) (h : f.WF) (sb : Bool) : specFeePart f sb = codeFeePart f := by
  unfold specFeePart codeFeePart feeDue Fees.WF at *
  cases sb <;> simp <;> omega

/-- Necessity of `Fees.WF` for that agreement: after the first settlement, with an abandon fee below the
session fee, the code reserves more fee than the spec's formula says. -/
example : specFeePart ⟨500, 100⟩ true ≠ codeFeePart ⟨500, 100⟩ := by decide

/-- The abandon fee as the node charges it (`confidential_ws.py: _fee(billing, "abandon_fee_msat")`, before
its clamp to the reservation): `max(billing.abandon_fee_msat, billing.session_fee_msat)` where the first is
`max(terms.abandon, terms.session)` and the second the session fee *still due*. -/
def codeAbandon (f : Fees) (sb : Bool) : Nat := max (max f.abandon f.session) (feeDue f sb)

/-- The abandon ceiling of §12.10 ("max(abandon fee, session fee if still due)") and of the clients
(`driver.ts`: `abandonFeeMsat: Math.max(sessionFee, ABANDON_FEE_ONLY)`). -/
def specAbandon (f : Fees) (sb : Bool) : Nat := max f.abandon (feeDue f sb)

theorem abandon_agree (f : Fees) (h : f.WF) (sb : Bool) : codeAbandon f sb = specAbandon f sb := by
  unfold codeAbandon specAbandon feeDue Fees.WF at *
  cases sb <;> simp <;> omega

/-- Necessity of `Fees.WF`: on a later request (fee no longer due) the node would keep the full session fee
as "abandon fee", above the ceiling the clients hold it to. -/
example : codeAbandon ⟨500, 100⟩ true = 500 ∧ specAbandon ⟨500, 100⟩ true = 100 := by decide

/-- `⌈x / 1000⌉` -/
def cdiv1000 (x : Nat) : Nat := (x + 999) / 1000

theorem cdiv1000_mono {a b : Nat} (h : a ≤ b) : cdiv1000 a ≤ cdiv1000 b :=
  Nat.div_le_div_right (Nat.add_le_add_right h 999)

/-- A provider's usage report (π_C3S-verified): prompt, completion, cached reads and cache writes. -/
structure Usage where
  prompt : Nat
  completion : Nat
  cached : Nat
  written : Nat
deriving Repr

/-- The four rates of one price entry or one tier (msat per 1000 tokens): `in`, `cache_write` (effective
write rate: `in` when the offer has none, as `frozen_cost_msats` reads it), `cached_in`, `out`. -/
structure Rates where
  rin : Nat
  rcw : Nat
  rcached : Nat
  rout : Nat
deriving Repr, DecidableEq

/-- A row of `tiers` (§12.1): the rates of a request whose prompt has more than `above` tokens. -/
structure Tier where
  above : Nat
  rates : Rates
deriving Repr, DecidableEq

/-- The frozen terms of a chat request (§12.10 "Size of a chat reservation"): the signed context length
`L`, the entry's own rates (`rin`, `rcw`, `rcached`, `rout`), the entry's `tiers` (§12.1, 0 to 4 rows),
the pinned `max_tokens`, the offer's `reserve_margin_tokens`, and the node's `min_request_msat`. -/
structure ChatTerms where
  L : Nat
  rin : Nat
  rcw : Nat
  rcached : Nat
  rout : Nat
  maxTokens : Nat
  margin : Nat
  minReq : Nat
  tiers : List Tier
deriving Repr

/-- The entry's own rates. -/
def ChatTerms.own (t : ChatTerms) : Rates := ⟨t.rin, t.rcw, t.rcached, t.rout⟩

/-- §12.1 `tiers`, as the spec states them: the rates of a request with `prompt_tokens` = `p` are those of
the last tier with `above` < `p`, for all its tokens; with no such tier, the entry's own. -/
def selectRates : Rates → List Tier → Nat → Rates
  | R, [], _ => R
  | R, tr :: rest, p => selectRates (if tr.above < p then tr.rates else R) rest p

def ChatTerms.ratesFor (t : ChatTerms) (p : Nat) : Rates := selectRates t.own t.tiers p

/-- What the spec requires of `tiers` that the proofs use: `above` strictly increasing. (The spec also
asks for at most 4 rows, `above` ≥ 32 000 and below `L`; none of that is needed for the bound.) -/
def TiersOK (t : ChatTerms) : Prop := (t.tiers.map Tier.above).Pairwise (· < ·)

instance (t : ChatTerms) : Decidable (TiersOK t) := inferInstanceAs (Decidable (List.Pairwise _ _))

/-- The numerator of `⌈x / 1000⌉` at rates `R` for usage `u`. `confidential.py: frozen_cost_msats`: cached
reads clamped to the prompt, cache writes to what is left, cached rate never above `in`. -/
def Rates.cost (R : Rates) (u : Usage) : Nat :=
  let c := min u.cached u.prompt
  let w := min u.written (u.prompt - c)
  (u.prompt - c - w) * R.rin + c * min R.rcached R.rin + w * R.rcw + u.completion * R.rout

/-- The usage term of the reservation at rates `R` for prompts up to `cover`:
`cover · max(in, cache_write) + (max_tokens + margin) · out`. -/
def Rates.term (R : Rates) (t : ChatTerms) (cover : Nat) : Nat :=
  cover * max R.rin R.rcw + (t.maxTokens + t.margin) * R.rout

/-- The terms of §12.10: the rates in force, each with the longest prompt they cover (the next tier's
`above`, or `L` after the last tier). -/
def tierTerms (t : ChatTerms) : Rates → List Tier → List Nat
  | R, [] => [R.term t t.L]
  | R, tr :: rest => R.term t tr.above :: tierTerms t tr.rates rest

def listMax : List Nat → Nat
  | [] => 0
  | x :: xs => max x (listMax xs)

theorem le_listMax {x : Nat} {l : List Nat} (h : x ∈ l) : x ≤ listMax l := by
  induction l with
  | nil => simp at h
  | cons y ys ih =>
    simp only [List.mem_cons] at h
    rcases h with rfl | h
    · exact Nat.le_max_left _ _
    · exact Nat.le_trans (ih h) (Nat.le_max_right _ _)

/-- `⌈(max over the entry's own rates and every tier of (cover · max(in, cache_write) + (max_tokens + margin) · out)) / 1000⌉`
(§12.10). With no tiers: `⌈(L · max(in, cache_write) + (max_tokens + margin) · out) / 1000⌉`. -/
def usageBound (t : ChatTerms) : Nat :=
  cdiv1000 (listMax (tierTerms t t.own t.tiers))

/-- §12.10: `max(min_request_msat, usageBound) + max(session fee if still due, abandon fee)`; the code adds
`codeFeePart` (equal under `Fees.WF`, `feePart_agree`). -/
def chatReserved (t : ChatTerms) (f : Fees) : Nat := max t.minReq (usageBound t) + codeFeePart f

/-- §12.4: images reserve `msat_per_image × count` plus the same fee part (`reserve_image`). -/
def imagesReserved (imagesMsat : Nat) (f : Fees) : Nat := imagesMsat + codeFeePart f

/-- `confidential.py: frozen_cost_msats`, at the rates the prompt selects (§12.1 `tiers`). -/
def usageCost (t : ChatTerms) (u : Usage) : Nat :=
  cdiv1000 ((t.ratesFor u.prompt).cost u)

/-! ### A.1 No tiers: the old definitions -/

theorem usageBound_nil (t : ChatTerms) (h : t.tiers = []) :
    usageBound t = cdiv1000 (t.L * max t.rin t.rcw + (t.maxTokens + t.margin) * t.rout) := by
  simp [usageBound, h, tierTerms, listMax, Rates.term, ChatTerms.own]

theorem usageCost_nil (t : ChatTerms) (u : Usage) (h : t.tiers = []) :
    usageCost t u =
      cdiv1000 ((u.prompt - min u.cached u.prompt - min u.written (u.prompt - min u.cached u.prompt)) * t.rin
        + min u.cached u.prompt * min t.rcached t.rin + min u.written (u.prompt - min u.cached u.prompt) * t.rcw
        + u.completion * t.rout) := by
  simp [usageCost, ChatTerms.ratesFor, h, selectRates, Rates.cost, ChatTerms.own]

/-! ### A.2 The usage never exceeds the reservation bound -/

/-- Rates `R` applied to a usage whose prompt is within `cover` cost at most the term of `R` and `cover`. -/
theorem rates_cost_le_term (R : Rates) (t : ChatTerms) (u : Usage) (cover : Nat)
    (hp : u.prompt ≤ cover) (hc : u.completion ≤ t.maxTokens + t.margin) :
    R.cost u ≤ R.term t cover := by
  unfold Rates.cost Rates.term
  dsimp only
  generalize hM : max R.rin R.rcw = M
  have h1 : R.rin ≤ M := hM ▸ Nat.le_max_left _ _
  have h2 : R.rcw ≤ M := hM ▸ Nat.le_max_right _ _
  have h3 : min R.rcached R.rin ≤ M := Nat.le_trans (Nat.min_le_right _ _) h1
  generalize hc' : min u.cached u.prompt = c
  generalize hw : min u.written (u.prompt - c) = w
  have hcp : c ≤ u.prompt := hc' ▸ Nat.min_le_right _ _
  have hwp : w ≤ u.prompt - c := hw ▸ Nat.min_le_right _ _
  have e1 : (u.prompt - c - w) * R.rin ≤ (u.prompt - c - w) * M := Nat.mul_le_mul (Nat.le_refl _) h1
  have e2 : c * min R.rcached R.rin ≤ c * M := Nat.mul_le_mul (Nat.le_refl _) h3
  have e3 : w * R.rcw ≤ w * M := Nat.mul_le_mul (Nat.le_refl _) h2
  have e4 : u.completion * R.rout ≤ (t.maxTokens + t.margin) * R.rout := Nat.mul_le_mul hc (Nat.le_refl _)
  have hsum : (u.prompt - c - w) * M + c * M + w * M = u.prompt * M := by
    rw [← Nat.add_mul, ← Nat.add_mul]; congr 1; omega
  have e5 : u.prompt * M ≤ cover * M := Nat.mul_le_mul hp (Nat.le_refl _)
  omega

theorem selectRates_of_none (R : Rates) (ts : List Tier) (p : Nat) (h : ∀ x ∈ ts, ¬ x.above < p) :
    selectRates R ts p = R := by
  induction ts generalizing R with
  | nil => rfl
  | cons x xs ih =>
    have hx := h x (by simp)
    simp only [selectRates, hx, ↓reduceIte]
    exact ih R (fun y hy => h y (by simp [hy]))

/-- The selected rates' term is in the list of terms, for a prompt within `L` and `above` increasing:
the rates in force are `R`, covering up to the first tier's `above`, or up to `L` if there is none. -/
theorem selected_term_mem (t : ChatTerms) (p : Nat) (hpL : p ≤ t.L) :
    ∀ (ts : List Tier) (R : Rates), (ts.map Tier.above).Pairwise (· < ·) →
      ∃ cover, p ≤ cover ∧ (selectRates R ts p).term t cover ∈ tierTerms t R ts := by
  intro ts
  induction ts with
  | nil => intro R _; exact ⟨t.L, hpL, by simp [selectRates, tierTerms]⟩
  | cons x xs ih =>
    intro R hpw
    simp only [List.map_cons, List.pairwise_cons] at hpw
    by_cases hx : x.above < p
    · obtain ⟨c, hc, hm⟩ := ih x.rates hpw.2
      refine ⟨c, hc, ?_⟩
      simp only [selectRates, hx, ↓reduceIte, tierTerms, List.mem_cons]
      exact Or.inr hm
    · have hnone : ∀ y ∈ xs, ¬ y.above < p := by
        intro y hy hlt
        have := hpw.1 y.above (List.mem_map_of_mem hy)
        omega
      refine ⟨x.above, by omega, ?_⟩
      simp only [selectRates, hx, ↓reduceIte, tierTerms, List.mem_cons]
      rw [selectRates_of_none R xs p hnone]
      exact Or.inl rfl

/-- **The usage never exceeds the reservation, with tiers.** A usage within the signed `L` (prompt) and
`max_tokens` + margin (completion) costs, at the rates its prompt selects (§12.1 `tiers`: the last tier
with `above` < prompt, for all tokens), at most the usage part of the reservation, the maximum over the
entry's own rates and every tier (§12.10). Needs `above` increasing (`TiersOK`). With `tiers = []` it is
the old statement (`usageBound_nil`, `usageCost_nil`). -/
theorem usageCost_le_bound (t : ChatTerms) (u : Usage) (hok : TiersOK t)
    (hp : u.prompt ≤ t.L) (hc : u.completion ≤ t.maxTokens + t.margin) :
    usageCost t u ≤ usageBound t := by
  unfold usageCost usageBound
  apply cdiv1000_mono
  obtain ⟨cover, hcov, hmem⟩ := selected_term_mem t u.prompt hp t.tiers t.own hok
  exact Nat.le_trans (rates_cost_le_term _ t u cover hcov hc) (le_listMax hmem)

/-- Non-vacuity and necessity (`price-tier-vectors.json`, entry `one`, 1 000 000 context): a 1 000 000-token
prompt costs 1 524 672 msat at the tier's rates. That is within the reservation of the node with tiers
(1 899 672), above what a client that ignores `tiers` computes (633 224): it refuses the reservation
before it sends a record, as §12.1 says. The model's `usageCost` is the vector value 384 062 for 256 001
tokens, and 128 020 (the entry's own rates) for 256 000. -/
example :
    let t : ChatTerms := ⟨1000000, 500, 625, 50, 2000, 4096, 16, 0, [⟨256000, ⟨1500, 1875, 150, 6000⟩⟩]⟩
    let t0 : ChatTerms := { t with tiers := [] }
    let u : Usage := ⟨1000000, 4112, 0, 0⟩
    TiersOK t ∧ usageBound t = 1899672 ∧ usageBound t0 = 633224 ∧ usageCost t u = 1524672 ∧
      usageBound t0 < usageCost t u ∧ usageCost t u ≤ usageBound t ∧
      usageCost t ⟨256001, 10, 0, 0⟩ = 384062 ∧ usageCost t ⟨256000, 10, 0, 0⟩ = 128020 := by
  decide +kernel

/-- The own rates can be the dearest term (entry `dip`: a tier that is cheaper in output): the maximum, not
the last tier, is the reservation. -/
example :
    let t : ChatTerms := ⟨200000, 100, 100, 10, 9000, 60000, 0, 0, [⟨190000, ⟨110, 110, 10, 100⟩⟩]⟩
    usageBound t = 559000 := by decide +kernel

/-! ## B. Per-request settlement (§12.10 "Per request") and claim 15 -/

inductive Kind | chat | images
deriving Repr, DecidableEq

/-- What the client disclosed or accepted, and the node settles (§5.4, §12.8, §12.10). -/
inductive Answer
  /-- chat 2xx (`disclose`) with valid token counts; `cost` = the usage at the frozen rates, no fee -/
  | usage (cost : Nat)
  /-- chat 2xx whose usage lacks `prompt_tokens`/`completion_tokens` as non-negative integers -/
  | usageNoCounts
  /-- image 2xx (`accept`): a flat settlement -/
  | accept
  /-- `disclose_head` with this `:status` -/
  | errorHead (status : Nat)
  /-- `disclose_reset`: the provider refused the stream unprocessed -/
  | refusal
  /-- token usage on an image request (a flat settlement on a chat request is `accept` on `.chat`) -/
  | wrongKind
deriving Repr, DecidableEq

/-- What one request's settlement depends on. `reserved` is `request_ok.reserved_msats` (an honest node
always announces it: `_on_sidecar_text`, `request_ok`). `imagesMsat` = `msat_per_image × count`. -/
structure Req where
  kind : Kind
  fees : Fees
  settledBefore : Bool
  reserved : Nat
  imagesMsat : Nat
deriving Repr

def Req.due (r : Req) : Nat := feeDue r.fees r.settledBefore

/-- 429/503 and 401/402/403 (`PROVIDER_REFUSAL_STATUSES`). -/
def refusalStatus (s : Nat) : Bool := s == 401 || s == 402 || s == 403 || s == 429 || s == 503

/-- `UNBILLED_ERROR_STATUSES = range(400, 500) | {503}` -/
def unbilledStatus (s : Nat) : Bool := (400 ≤ s && s < 500) || s == 503

/-- §12.10 "Per request", the rows of a settlement, as the spec states them (no clamp anywhere):
* settled 2xx: usage at the frozen rates (chat) or `msat_per_image × count` (images), plus the session fee
  if still due;
* a chat 2xx without counts, or a settlement of the wrong kind: the reservation;
* a refusal: the session fee if still due;
* an error head: 429/503/401/402/403 the session fee if still due; any other 4xx the abandon fee; another
  5xx the reservation, but the abandon fee before `body_released`; images never more than
  `msat_per_image × count + max(session fee if still due, abandon fee)`. -/
def specSettle (r : Req) (released : Bool) : Answer → Nat
  | .usage c => if r.kind = .chat then c + r.due else r.reserved
  | .usageNoCounts => r.reserved
  | .accept => if r.kind = .images then r.imagesMsat + r.due else r.reserved
  | .errorHead s =>
    let base :=
      if refusalStatus s then r.due
      else if s < 500 then specAbandon r.fees r.settledBefore
      else if !released then specAbandon r.fees r.settledBefore
      else r.reserved
    if r.kind = .images then min base (r.imagesMsat + max r.due r.fees.abandon) else base
  | .refusal => r.due
  | .wrongKind => r.reserved

/-- The node's settlement (`confidential_ws.py: _settlement_kind` → `_planned_settlement`; the costs of
`settle_cost`, `flat_cost` and `_fee` are each clamped to `billing.reserved_msats`). -/
def nodeSettle (r : Req) (released : Bool) : Answer → Nat
  | .wrongKind => r.reserved
  | .accept => if r.kind = .images then min (r.imagesMsat + r.due) r.reserved else r.reserved
  | .refusal => min r.due r.reserved
  | .errorHead s =>
    if unbilledStatus s then
      (if refusalStatus s then min r.due r.reserved
       else min (codeAbandon r.fees r.settledBefore) r.reserved)
    else if !released then min (codeAbandon r.fees r.settledBefore) r.reserved
    else r.reserved
  | .usage c => if r.kind = .images then r.reserved else min (c + r.due) r.reserved
  | .usageNoCounts => r.reserved

/-- **Claim 15 (settled requests).** An honest node never charges a settled request more than the
reservation it announced in `request_ok`, for every row of §12.10 and either side of `body_released`.
Holds by the clamps of `settle_cost`/`flat_cost`/`_fee`. No assumptions. -/
theorem claim15_settle (r : Req) (rel : Bool) (a : Answer) : nodeSettle r rel a ≤ r.reserved := by
  cases a <;> simp only [nodeSettle] <;> (try split) <;> (try split) <;> (try split) <;> omega

/-- The reservation an honest node announces (`reserve`, `reserve_image`). For chat the usage part is
`max(min_request_msat, usageBound)`. -/
def Req.Honest (r : Req) (t : ChatTerms) : Prop :=
  match r.kind with
  | .chat => r.reserved = chatReserved t r.fees
  | .images => r.reserved = imagesReserved r.imagesMsat r.fees

/-- **Code = spec.** Under `Fees.WF`, an honest reservation and a usage within the reservation's own
bound (chat: `cost ≤ usageBound`), the node's clamped settlement equals the spec's unclamped table for
every answer and both sides of `body_released`. So the spec's per-request table and the clamps agree on
every honest input, and the spec's table alone stays within the reservation there. -/
theorem nodeSettle_eq_spec (r : Req) (t : ChatTerms) (h : r.fees.WF) (hr : r.Honest t)
    (rel : Bool) (a : Answer) (hu : ∀ c, a = .usage c → c ≤ usageBound t)
    (hs : ∀ s, a = .errorHead s → 400 ≤ s ∧ s ≤ 599) :
    nodeSettle r rel a = specSettle r rel a := by
  have hab := abandon_agree r.fees h r.settledBefore
  have hdue : r.due ≤ r.fees.session := by
    unfold Req.due feeDue; split <;> omega
  unfold Fees.WF at h
  unfold Req.Honest chatReserved imagesReserved codeFeePart at hr
  have hsa : specAbandon r.fees r.settledBefore = r.fees.abandon := by
    unfold specAbandon; unfold Req.due at hdue; omega
  cases a with
  | usage c =>
    have hc := hu c rfl
    cases hk : r.kind <;> simp only [nodeSettle, specSettle, hk] <;> simp [hk] at hr ⊢ <;> omega
  | usageNoCounts => simp [nodeSettle, specSettle]
  | accept =>
    cases hk : r.kind <;> simp only [nodeSettle, specSettle, hk] <;> simp [hk] at hr ⊢ <;> omega
  | errorHead s =>
    have hs' := hs s rfl
    simp only [nodeSettle, specSettle, hab, hsa]
    cases hk : r.kind <;> simp only [hk] at hr ⊢ <;>
      cases hs1 : refusalStatus s <;> cases hs2 : unbilledStatus s <;> cases rel <;>
      simp_all [refusalStatus, unbilledStatus] <;> (repeat' split) <;> omega
  | refusal =>
    cases hk : r.kind <;> simp only [nodeSettle, specSettle] <;> simp [hk] at hr <;> omega
  | wrongKind => simp [nodeSettle, specSettle]

/-- **Images bound (§12.10).** An image request is never charged more than
`msat_per_image × count + max(session fee if still due, abandon fee)`, whatever it is settled with. -/
theorem images_bound (r : Req) (t : ChatTerms) (h : r.fees.WF) (hr : r.Honest t) (hk : r.kind = .images)
    (rel : Bool) (a : Answer) :
    nodeSettle r rel a ≤ r.imagesMsat + max r.due r.fees.abandon := by
  have := claim15_settle r rel a
  have hdue : r.due ≤ r.fees.session := by unfold Req.due feeDue; split <;> omega
  unfold Req.Honest at hr; rw [hk] at hr
  unfold imagesReserved codeFeePart Fees.WF at *
  omega

/-- **Necessity of the clamp.** The spec's per-request row "settled 2xx: usage at the frozen
rates plus the session fee if still due" has no cap; a provider that reports more than the pinned bounds
(prompt above the signed `L`, completion above `max_tokens` + margin: `_warn_completion_overshoot`) makes
the unclamped charge exceed the reservation. Claim 15 holds only because `settle_cost` clamps. -/
example :
    let t : ChatTerms := ⟨1000, 1000, 1000, 0, 1000, 10, 0, 0, []⟩
    let f : Fees := ⟨0, 0⟩
    let r : Req := ⟨.chat, f, false, chatReserved t f, 0⟩
    specSettle r true (.usage (usageCost t ⟨5000, 10, 0, 0⟩)) > r.reserved ∧
    nodeSettle r true (.usage (usageCost t ⟨5000, 10, 0, 0⟩)) = r.reserved := by decide +kernel


/-! ## C. The `request_outcome` ceiling per reason (§12.10) and the node's `_finalize_unsettled` -/

/-- `request_outcome.reason` (§12.10). -/
inductive Reason
  | requestReceived | settlementFailed | settledWithoutReceipt | unattested | providerRefused
  | providerUnreachable | sidecarFailure | evicted | requestAbandoned | notStarted | nodeStopping
deriving Repr, DecidableEq

/-- The ceiling kinds of `request-outcome-vectors.json` `rules`. -/
inductive Ceil | zero | sessionFee | abandonFee | reservation | disclosure
deriving Repr, DecidableEq

/-- §12.10 "The ceiling per reason" = `REQUEST_OUTCOME_RULES` (request-outcome.ts) = the vectors' `rules`
(checked byte for byte against the JSON in `test/MoneyVectors.lean`). `none`: the node never names the
reason then. `after` = a `body_released` arrived. -/
def rule : Reason → Bool → Option Ceil
  | .requestReceived, false => none
  | .requestReceived, true => some .reservation
  | .settlementFailed, false => some .zero
  | .settlementFailed, true => some .reservation
  | .settledWithoutReceipt, _ => some .disclosure
  | .unattested, _ => some .zero
  | .providerRefused, false => some .sessionFee
  | .providerRefused, true => none
  | .providerUnreachable, false => some .zero
  | .providerUnreachable, true => none
  | .sidecarFailure, _ => some .zero
  | .evicted, false => some .abandonFee
  | .evicted, true => none
  | .requestAbandoned, false => some .abandonFee
  | .requestAbandoned, true => none
  | .notStarted, false => some .zero
  | .notStarted, true => none
  | .nodeStopping, _ => some .zero

/-- What the client itself disclosed, as `request-outcome.ts: Disclosure`. -/
inductive CDisc
  | refusal
  | errorHead (status : Nat) (imagesMsat : Option Nat)
  | usage (usageMsat : Nat)
  | images (imagesMsat : Nat)
deriving Repr, DecidableEq

/-- `request-outcome.ts: disclosureCeiling` (TS `Math.ceil` is the identity on the integers here).
`none` = a status outside 400..599 (the client cannot price it). -/
def disclosureCeiling (d : CDisc) (released : Bool) (reserved : Option Nat) (sessionDue abandon : Nat) :
    Option Nat :=
  let m : Option Nat :=
    match d with
    | .refusal => some sessionDue
    | .errorHead s im =>
      if s < 400 || s > 599 then none
      else
        let b := if refusalStatus s then sessionDue
          else if s < 500 || !released then abandon
          else reserved.getD sessionDue
        some (match im with | some i => min b (i + abandon) | none => b)
    | .usage u => some (u + sessionDue)
    | .images i => some (i + sessionDue)
  m.map fun x => if released then x else min x abandon

/-- The client context of `requestOutcomeProblems`: `sessionDue` = the session fee if still due,
`abandon` = max(the offer's abandon fee, the session fee if still due). -/
structure OCtx where
  released : Bool
  /-- the bound of the `reservation` ceiling: `request_ok.reserved_msats`, else the outcome's own -/
  reserved : Option Nat
  /-- `request_ok.reserved_msats` alone (what `disclosureCeiling` reads: none announced → session fee) -/
  announced : Option Nat
  sessionDue : Nat
  abandon : Nat
  disclosure : Option CDisc
deriving Repr

/-- The most the client accepts for a reason (the cost part of `requestOutcomeProblems`); `none` when the
reason is never named then (always a problem) or when there is no bound (untracked reservation). The
returned `Option (Option Nat)`: outer `none` = reason not allowed; inner `none` = no bound. -/
def ceilingFor (rsn : Reason) (c : OCtx) : Option (Option Nat) :=
  match rule rsn c.released with
  | none => none
  | some .zero => some (some 0)
  | some .sessionFee => some (some c.sessionDue)
  | some .abandonFee => some (some c.abandon)
  | some .reservation => some c.reserved
  | some .disclosure =>
    let m := match c.disclosure with
      | some d => disclosureCeiling d c.released c.announced c.sessionDue c.abandon
      | none => none
    some (match m with | some x => some x | none => if c.released then c.reserved else some c.abandon)

/-- The cost is within the client's ceiling for that reason. -/
def withinCeiling (rsn : Reason) (c : OCtx) (cost : Nat) : Prop :=
  match ceilingFor rsn c with
  | none => False
  | some none => True
  | some (some m) => cost ≤ m

/-- A sidecar fault the node maps to a request reason (`_H2_SIDECAR_FAULTS`). -/
inductive SFault | upstream | node
deriving Repr, DecidableEq

def SFault.reason : SFault → Reason
  | .upstream => .providerUnreachable
  | .node => .sidecarFailure

/-- The node's state of a request it finalizes without a receipt (`_finalize_unsettled`'s inputs).
`engaged`: the sidecar accepted it (`request_ok`), cleared by `_h2_end_deposit` when the deposit is charged
for it, which also sets `depositForRequest`. -/
structure FinState where
  released : Bool
  failedSettlement : Bool
  fault : Option SFault
  evicted : Bool
  engaged : Bool
  depositForRequest : Bool
  /-- N itself stops in an orderly way (§12.10 row 14, per-request table); false after a crash -/
  nodeStopping : Bool
  /-- the client held up the answer's frames, or N ended the sidecar's socket itself: a lost sidecar may be
  the client's doing (`_sidecar_failed_alone` is false) -/
  clientMayHaveCaused : Bool := false
deriving Repr, DecidableEq

/-- `confidential_ws.py: _finalize_unsettled`, branch for branch (the database writes assumed to succeed).
Returns the stated reason and `cost_msats`. -/
def finalizeUnsettled (r : Req) (s : FinState) : Reason × Nat :=
  if s.nodeStopping && !s.failedSettlement then (.nodeStopping, 0)
  else if s.released && !s.failedSettlement && s.fault == some .node && !s.clientMayHaveCaused then
    (.sidecarFailure, 0)
  else if s.released then (if s.failedSettlement then .settlementFailed else .requestReceived, r.reserved)
  else if s.failedSettlement then (.settlementFailed, 0)
  else match s.fault with
    | some f => (f.reason, 0)
    | none =>
      if s.engaged && min (codeAbandon r.fees r.settledBefore) r.reserved > 0 then
        (if s.evicted then .evicted else .requestAbandoned, min (codeAbandon r.fees r.settledBefore) r.reserved)
      else if s.depositForRequest then (if s.evicted then .evicted else .requestAbandoned, 0)
      else if s.engaged then (.requestAbandoned, 0)
      else (.notStarted, 0)

/-- The client's context for request `r` as an honest client builds it (`driver.ts`): it saw the
announced reservation. -/
def Req.octx (r : Req) (released : Bool) (d : Option CDisc) : OCtx :=
  ⟨released, some r.reserved, some r.reserved, r.due, max r.fees.abandon r.due, d⟩

/-- **Table consistency (finalized without a receipt).** For every state the node can be in, the reason
`_finalize_unsettled` states is one the ceiling table allows on that side of `body_released`, and its cost
is within that reason's ceiling — under `Fees.WF` (the abandon fee is never below the session fee). -/
theorem finalize_within_ceiling (r : Req) (s : FinState) (h : r.fees.WF) (d : Option CDisc) :
    withinCeiling (finalizeUnsettled r s).1 (r.octx s.released d) (finalizeUnsettled r s).2 := by
  have hab : codeAbandon r.fees r.settledBefore = max r.fees.abandon r.due := by
    rw [abandon_agree r.fees h]; rfl
  unfold finalizeUnsettled
  by_cases hns : (s.nodeStopping && !s.failedSettlement) = true
  · simp [hns, withinCeiling, ceilingFor, rule]
  simp only [hns, ↓reduceIte]
  cases hrel : s.released
  · cases hfs : s.failedSettlement
    · cases hfl : s.fault with
      | some f =>
        cases f <;> simp [withinCeiling, ceilingFor, rule, Req.octx, SFault.reason, hrel]
      | none =>
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, hab]
        split
        · split <;> (simp only [withinCeiling, ceilingFor, rule, Req.octx, hrel]; omega)
        · split
          · split <;> simp [withinCeiling, ceilingFor, rule, Req.octx, hrel]
          · split <;> simp [withinCeiling, ceilingFor, rule, Req.octx, hrel]
    · simp [withinCeiling, ceilingFor, rule, Req.octx, hrel]
  · cases hfs : s.failedSettlement
    · cases hc : s.clientMayHaveCaused <;> rcases hf : s.fault with _ | (_ | _) <;>
        simp [withinCeiling, ceilingFor, rule, Req.octx]
    · simp [withinCeiling, ceilingFor, rule, Req.octx]

/-- **A sidecar that dies under a request the provider has costs its client nothing** (2026-12-26): with no
settlement begun and nothing the client did behind it, the reservation goes back as `sidecar_failure`. -/
theorem sidecar_death_is_free (r : Req) (s : FinState) (hrel : s.released = true)
    (hfs : s.failedSettlement = false) (hq : s.nodeStopping = false) (hf : s.fault = some .node)
    (hc : s.clientMayHaveCaused = false) : finalizeUnsettled r s = (.sidecarFailure, 0) := by
  simp [finalizeUnsettled, hrel, hfs, hq, hf, hc]

/-- **No other fault is**: once the provider has the request and the node is not stopping, a release in
full needs the sidecar's own failure and a client that did not hold the relay up. A client that stalls
the socket until it breaks, or that leaves, pays the reservation. -/
theorem released_request_free_only_by_sidecar (r : Req) (s : FinState) (hrel : s.released = true)
    (hq : s.nodeStopping = false) (hr : 0 < r.reserved) (h0 : (finalizeUnsettled r s).2 = 0) :
    s.fault = some .node ∧ s.clientMayHaveCaused = false ∧ s.failedSettlement = false := by
  cases hfs : s.failedSettlement <;> cases hc : s.clientMayHaveCaused <;>
    rcases hf : s.fault with _ | (_ | _) <;>
    simp [finalizeUnsettled, hrel, hq, hfs, hc, hf] at h0 ⊢ <;> omega

/-- Necessity of `Fees.WF` for that consistency: with an abandon fee below the session
fee, an abandoned request after the connection's first settlement is charged the full session fee by the
node (`_fee` takes `billing.abandon_fee_msat = max(terms.abandon, terms.session)`), above the ceiling. -/
example :
    let r : Req := ⟨.chat, ⟨500, 100⟩, true, 9000, 0⟩
    let s : FinState := ⟨false, false, none, false, true, false, false, false⟩
    finalizeUnsettled r s = (.requestAbandoned, 500) ∧
      ¬ withinCeiling .requestAbandoned (r.octx false none) 500 := by
  refine ⟨by decide, ?_⟩
  simp [withinCeiling, ceilingFor, rule, Req.octx, Req.due, feeDue]

/-- `CDisc` of an `Answer`, as the client tracks it (`OpenRequest.disclosure`). -/
def Answer.cdisc (r : Req) : Answer → Option CDisc
  | .usage c => some (.usage c)
  | .accept => some (.images r.imagesMsat)
  | .errorHead s => some (.errorHead s (if r.kind = .images then some r.imagesMsat else none))
  | .refusal => some .refusal
  | _ => none

/-- The answer is of the request's kind (a usage only for chat, an `accept` only for images); a settlement
of the wrong kind is charged its reservation by both tables and the client tracks no disclosure for it. -/
def Answer.Fits (a : Answer) (r : Req) : Prop :=
  (r.kind = .images → ∀ c, a ≠ .usage c) ∧ (r.kind = .chat → a ≠ .accept)

/-- **Table consistency (`settled_without_receipt`).** A settlement written in the database whose deposit
release failed (`_settle`, `back is None`) states `settled_without_receipt` with the settlement's own cost.
That cost is within the ceiling "what C's disclosure implies", on both sides of `body_released`, for every
disclosure an honest client can make there: before `body_released` only an error head or a refusal
(§12.10 text; the sidecar takes no `disclose`/`accept` before the request is written in full). Needs
`Fees.WF` and the honest reservation. -/
theorem settledWithoutReceipt_within (r : Req) (t : ChatTerms) (h : r.fees.WF) (hr : r.Honest t)
    (rel : Bool) (a : Answer) (hu : ∀ c, a = .usage c → c ≤ usageBound t)
    (hs : ∀ s, a = .errorHead s → 400 ≤ s ∧ s ≤ 599)
    (hbefore : rel = false → (a = .refusal ∨ ∃ s, a = .errorHead s))
    (hd : (a.cdisc r).isSome) (hfit : a.Fits r) :
    withinCeiling .settledWithoutReceipt (r.octx rel (a.cdisc r)) (nodeSettle r rel a) := by
  rw [nodeSettle_eq_spec r t h hr rel a hu hs]
  have hdue : r.due ≤ r.fees.session := by unfold Req.due feeDue; split <;> omega
  unfold Fees.WF at h
  unfold Req.Honest chatReserved imagesReserved codeFeePart at hr
  have hsa : specAbandon r.fees r.settledBefore = r.fees.abandon := by
    unfold specAbandon; unfold Req.due at hdue; omega
  have hmx : max r.fees.abandon r.due = r.fees.abandon := by omega
  have hmx2 : max r.due r.fees.abandon = r.fees.abandon := by omega
  cases a with
  | usage c =>
    cases rel
    · rcases hbefore rfl with h1 | ⟨_, h1⟩ <;> cases h1
    · cases hk : r.kind
      · simp [withinCeiling, ceilingFor, rule, Req.octx, Answer.cdisc, disclosureCeiling, specSettle, hk]
      · exact absurd rfl (hfit.1 hk c)
  | accept =>
    cases rel
    · rcases hbefore rfl with h1 | ⟨_, h1⟩ <;> cases h1
    · cases hk : r.kind
      · exact absurd rfl (hfit.2 hk)
      · simp [withinCeiling, ceilingFor, rule, Req.octx, Answer.cdisc, disclosureCeiling, specSettle, hk]
  | errorHead s =>
    have hs' := hs s rfl
    have hrng : (decide (s < 400) || decide (s > 599)) = false := by simp; omega
    cases hk : r.kind <;> cases rel <;> cases hrs : refusalStatus s <;> by_cases h5 : s < 500 <;>
      simp [withinCeiling, ceilingFor, rule, Req.octx, Answer.cdisc, disclosureCeiling, specSettle,
        hk, hsa, hmx, hmx2, hrng, hrs, h5] <;> omega
  | refusal =>
    cases hk : r.kind <;> cases rel <;>
      simp [withinCeiling, ceilingFor, rule, Req.octx, Answer.cdisc, disclosureCeiling, specSettle, hk] <;>
      omega
  | usageNoCounts => simp [Answer.cdisc] at hd
  | wrongKind => simp [Answer.cdisc] at hd

/-- The guard "only an error head or a refusal settles before `body_released`" is load-bearing for the
ceiling: were the node to settle a usage disclosed before `body_released`, `_settlement_kind` would charge
usage + session fee (it consults `released` only for 5xx error heads), above the abandon-fee ceiling. -/
example :
    let r : Req := ⟨.chat, ⟨300, 500⟩, false, 9000, 0⟩
    nodeSettle r false (.usage 1000) = 1300 ∧
      ¬ withinCeiling .settledWithoutReceipt (r.octx false (some (.usage 1000))) 1300 := by
  refine ⟨by decide, ?_⟩
  simp [withinCeiling, ceilingFor, rule, Req.octx, disclosureCeiling, Req.due, feeDue]


/-! ## D. Connection-level money over a sequence of requests (§8.1, §8.3, §12.10) -/

/-- A request of a connection that did not end it: refused (`request_refused`: nothing held), or settled
with a receipt (`_settle`, `_h2_request_done`). A settlement carries the request's kind, its announced
reservation, `msat_per_image × count`, the disclosed answer and whether `body_released` came first. -/
inductive Step
  | refused
  | settled (kind : Kind) (reserved imagesMsat : Nat) (a : Answer) (released : Bool)
deriving Repr

/-- The connection's money while it lives: `h2_settled`, whether the deposit is still held, the total
charged for requests, and the session-fee part of those charges (`Req.due` of each settlement). -/
structure CState where
  settled : Nat
  depositHeld : Bool
  charged : Nat
  feePart : Nat
  reservedSum : Nat
deriving Repr

/-- The setup reserved the deposit (§8.1); nothing settled yet. -/
def CState.init : CState := ⟨0, true, 0, 0, 0⟩

/-- One step. A settlement freezes `settledBefore := h2_settled > 0` (`_h2_reserve: fee_due =
state.h2_settled == 0`), is charged `nodeSettle`, and the connection's first settlement releases the
deposit (`_settle` → `_h2_finish_deposit(charge=False)`). -/
def CState.step (f : Fees) (st : CState) : Step → CState
  | .refused => st
  | .settled k res im a rel =>
    let r : Req := ⟨k, f, decide (st.settled > 0), res, im⟩
    ⟨st.settled + 1, false, st.charged + nodeSettle r rel a, st.feePart + r.due, st.reservedSum + res⟩

def run (f : Fees) (steps : List Step) : CState := steps.foldl (CState.step f) CState.init

/-- Invariant of every run: the deposit is held exactly while nothing has settled; the session-fee part
is the session fee once something has settled and 0 before; every charge is within the reservations. -/
def CState.Inv (f : Fees) (st : CState) : Prop :=
  (st.depositHeld = true ↔ st.settled = 0) ∧
  (st.settled = 0 → st.feePart = 0) ∧ (st.settled > 0 → st.feePart = f.session) ∧
  st.charged ≤ st.reservedSum

theorem CState.inv_step (f : Fees) (st : CState) (s : Step) (h : st.Inv f) : (st.step f s).Inv f := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  cases s with
  | refused => exact ⟨h1, h2, h3, h4⟩
  | settled k res im a rel =>
    have hc := claim15_settle ⟨k, f, decide (st.settled > 0), res, im⟩ rel a
    simp only [CState.step, CState.Inv, Req.due, feeDue]
    refine ⟨by simp, by omega, ?_, by simp at hc ⊢; omega⟩
    intro _
    by_cases hs : st.settled > 0
    · simp [hs, h3 hs]
    · have : st.settled = 0 := by omega
      simp [this, h2 this]

theorem run_inv (f : Fees) (steps : List Step) : (run f steps).Inv f := by
  unfold run
  suffices ∀ st : CState, st.Inv f → (steps.foldl (CState.step f) st).Inv f from
    this _ ⟨by simp [CState.init], by simp [CState.init], by simp [CState.init], by simp [CState.init]⟩
  induction steps with
  | nil => intro st h; exact h
  | cons s rest ih => intro st h; exact ih _ (CState.inv_step f st s h)

/-- **The session fee is charged at most once per connection** (§8.3): over any sequence of requests, the
session-fee parts of all settlements add up to at most one session fee. -/
theorem sessionFee_once (f : Fees) (steps : List Step) : (run f steps).feePart ≤ f.session := by
  obtain ⟨_, h2, h3, _⟩ := run_inv f steps
  by_cases h : (run f steps).settled > 0
  · rw [h3 h]; exact Nat.le_refl _
  · rw [h2 (by omega)]; exact Nat.zero_le _

/-- **The deposit is released exactly by the first settlement** (§8.1): it is held after a run iff no
request of it settled. -/
theorem deposit_held_iff (f : Fees) (steps : List Step) :
    (run f steps).depositHeld = true ↔ (run f steps).settled = 0 := (run_inv f steps).1

/-- Non-vacuity: two settled chat requests and a refusal; the fee is paid with the first only. -/
example :
    let f : Fees := ⟨300, 500⟩
    let st := run f [.settled .chat 9000 0 (.usage 1000) true, .refused,
                     .settled .chat 9000 0 (.usage 700) true]
    st.charged = 2000 ∧ st.feePart = 300 ∧ st.depositHeld = false := by decide

/-! ## E. The deposit at a connection's end (§12.10 deposit table) and claim 16 -/

/-- `state.h2_fault`: set from the sidecar's `error.fault` (`upstream` → `provider_unreachable`, `node` →
`sidecar_failure`), from the node finding the sidecar's socket lost (`sidecar_failure`), or from
`closed upstream_closed` with no request in flight and without `after_client_frames`
(`provider_closed`: `_on_sidecar_text`). -/
inductive DFault | providerUnreachable | sidecarFailure | providerClosed
deriving Repr, DecidableEq

/-- How a connection with no request in flight ended, for the deposit's reason (`_run_h2_session: ended`). -/
inductive Ended | unused | idle | setupTimeout | evicted
deriving Repr, DecidableEq

inductive DReason
  | requestSettled | providerUnreachable | sidecarFailure | providerClosed | nodeFailure | notStarted
  | requestReceived | evicted | requestAbandoned | unused | idle | setupTimeout | nodeStopping
deriving Repr, DecidableEq

/-- What the node knows when the connection ends (`_h2_deposit_verdict`'s inputs). `billing`: the request
in flight, if any, as (finalized, `body_released`). -/
structure EndObs where
  settled : Bool
  fault : Option DFault
  nodeFailed : Bool
  ready : Bool
  refused5xx : Bool
  billing : Option (Bool × Bool)
  ended : Ended
  /-- N itself stops in an orderly way (row 14) -/
  nodeStopping : Bool
deriving Repr, DecidableEq

def DFault.reason : DFault → DReason
  | .providerUnreachable => .providerUnreachable
  | .sidecarFailure => .sidecarFailure
  | .providerClosed => .providerClosed

def Ended.reason : Ended → DReason
  | .unused => .unused | .idle => .idle | .setupTimeout => .setupTimeout | .evicted => .evicted

/-- `confidential_ws.py: _h2_deposit_verdict`, line for line: (charge?, reason). Rows of §12.10:
settled → released; faults (rows 3, 4, 5); node failure (row 6, settlement); not started (row 2); a 5xx
refusal with none accepted since (row 6); a finalized request (row 6); `body_released` (row 7); evicted
(row 13); a request in flight (row 9); else rows 10–12. Row 14 (`node_stopping`) comes right after
`settled` (row 1) and `ready` (row 2: not ready is `not_started`), before every other row. -/
def depositVerdict (o : EndObs) : Bool × DReason :=
  if o.settled then (false, .requestSettled)
  else if o.nodeStopping && o.ready then (false, .nodeStopping)
  else match o.fault with
  | some f => (false, f.reason)
  | none =>
    if o.nodeFailed then (false, .nodeFailure)
    else if !o.ready then (false, .notStarted)
    else if o.refused5xx then (false, .nodeFailure)
    else match o.billing with
      | some (true, _) => (false, .nodeFailure)
      | some (false, true) => (false, .requestReceived)
      | _ =>
        if o.ended = .evicted then (true, .evicted)
        else if o.billing.isSome then (true, .requestAbandoned)
        else (true, o.ended.reason)

/-- §12.10 deposit table: the reasons that release (`DEPOSIT_RELEASED_REASONS` of the clients, less the
historical `provider_refused`/`evicted_released`). -/
def DReason.releases : DReason → Bool
  | .requestSettled | .providerUnreachable | .sidecarFailure | .providerClosed | .nodeFailure | .notStarted
  | .requestReceived | .nodeStopping => true
  | _ => false

/-- The verdict charges exactly for the reasons the deposit table marks **charged**. -/
theorem verdict_matches_table (o : EndObs) : (depositVerdict o).1 = !(depositVerdict o).2.releases := by
  unfold depositVerdict
  split
  · rfl
  · split
    · rfl
    · split
      · rename_i f _; cases f <;> rfl
      · split; · rfl
        split; · rfl
        split; · rfl
        split
        · rfl
        · rfl
        · split; · rfl
          split; · rfl
          cases o.ended <;> rfl

/-- **Row 13, "always charged" (§8.4), holds only after rows 1–8.** An evicted connection with no
settlement and none of rows 2–8 is charged `evicted`. -/
theorem evicted_charged (o : EndObs) (hs : o.settled = false) (hf : o.fault = none)
    (hn : o.nodeFailed = false) (hr : o.ready = true) (h5 : o.refused5xx = false)
    (hq : o.nodeStopping = false)
    (hb : o.billing = none ∨ o.billing = some (false, false)) (he : o.ended = .evicted) :
    depositVerdict o = (true, .evicted) := by
  unfold depositVerdict
  rcases hb with hb | hb <;> simp [hs, hf, hn, hr, h5, hq, hb, he]

/-- An evicted unused connection's deposit is charged unless an earlier row applies: the node releases it
when it had refused a request of it with a 5xx (row 6 comes first; §8.4, §12.10 row 13 "checked after rows
1 to 8"). -/
example : depositVerdict ⟨false, none, false, true, true, none, .evicted, false⟩ = (false, .nodeFailure) := by
  decide

/-- The request still in flight at the connection's end, and its finalization state (before
`_h2_end_deposit` touches it). -/
structure Last where
  req : Req
  fin : FinState
deriving Repr

/-- `_run_h2_session`'s `finally`: `_h2_end_deposit` (verdict; when it charges a deposit for a request in
flight it sets `engaged := False`, `h2_deposit_for_request := True`), then `_finalize`. Returns the
deposit's charge and the request's (reason, cost). -/
def endMoney (D : Nat) (depositHeld : Bool) (o : EndObs) (last : Option Last) :
    Nat × Option (Reason × Nat) :=
  let charge := depositHeld && (depositVerdict o).1
  ( if charge then D else 0,
    last.map fun l =>
      if charge then finalizeUnsettled l.req { l.fin with engaged := false, depositForRequest := true }
      else finalizeUnsettled l.req l.fin )

/-- The observation is consistent with the request in flight (`billing` mirrors `last`). -/
def EndObs.Agrees (o : EndObs) (last : Option Last) : Prop :=
  o.billing = last.map (fun l => (false, l.fin.released)) ∧
  ∀ l ∈ last, l.fin.failedSettlement = false

/-- **Row 9: never both the deposit and the abandon fee for one abandoned request** (§8.3, §12.10). When
the deposit is charged at the end of a connection with a request in flight, that request costs nothing;
and a request written in full (`body_released`) never coincides with a charged deposit (row 7). -/
theorem row9_exclusive (D : Nat) (o : EndObs) (l : Last) (hag : o.Agrees (some l))
    (hc : (depositVerdict o).1 = true) :
    l.fin.released = false ∧ ∀ rc, (endMoney D true o (some l)).2 = some rc → rc.2 = 0 := by
  obtain ⟨hb, hfs⟩ := hag
  have hfs' := hfs l (by simp)
  have hrel : l.fin.released = false := by
    cases hr : l.fin.released
    · rfl
    · exfalso
      revert hc
      simp only [Option.map] at hb
      unfold depositVerdict
      rw [hb, hr]
      split; · simp
      split; · simp
      split; · simp
      split; · simp
      split; · simp
      split; · simp
      simp
  refine ⟨hrel, ?_⟩
  intro rc hrc
  simp only [endMoney, hc, Bool.true_and, ↓reduceIte, Option.map] at hrc
  cases hrc
  unfold finalizeUnsettled
  simp only [hrel, hfs', Bool.false_eq_true, ↓reduceIte, Bool.false_and]
  split
  · rfl
  · split <;> simp

/-- **Total bound** (claims 15 and §8.1 together): over a connection's whole life the client pays at most
the deposit plus the reservations of its accepted requests. -/
theorem conn_total_bound (f : Fees) (D : Nat) (steps : List Step) (o : EndObs) (last : Option Last) :
    let st := run f steps
    let m := endMoney D st.depositHeld o last
    st.charged + m.1 + (match m.2 with | some rc => rc.2 | none => 0) ≤
      D + st.reservedSum + (match last with | some l => l.req.reserved | none => 0) := by
  intro st m
  have h4 : st.charged ≤ st.reservedSum := (run_inv f steps).2.2.2
  have hD : m.1 ≤ D := by simp only [m, endMoney]; split <;> omega
  have hl : (match m.2 with | some rc => rc.2 | none => 0) ≤
      (match last with | some l => l.req.reserved | none => 0) := by
    simp only [m, endMoney]
    cases last with
    | none => simp
    | some l =>
      simp only [Option.map]
      have key : ∀ s : FinState, (finalizeUnsettled l.req s).2 ≤ l.req.reserved := by
        intro s; unfold finalizeUnsettled
        repeat' split
        all_goals simp <;> omega
      split <;> exact key _
  omega

/-! ### E.1 Claim 16: which ends a client can cause, and what each costs -/

/-- A control record of the client on a framing-"2" connection (§12.6): SETTINGS ACK or PING ACK.
`owed`: a server record arrived since the previous PING ACK (`h2_session.rs: flush`, `ping_ack_mark`).
`badTag`: the record's GCM tag is wrong. π_WIN proves the CTR ciphertext only, never the tag
(`zkbench/src/statements.rs`, "What the circuits do not check"), so S cannot see this. -/
inductive CtlKind | settingsAck | pingAck
deriving Repr, DecidableEq

structure CtlWrite where
  kind : CtlKind
  owed : Bool
  badTag : Bool
deriving Repr, DecidableEq

/-- `h2_session.rs: flush`: the connection's first SETTINGS ACK and an owed PING ACK leave
`risky_ctl_written` unset; every other control record sets it. The argument is `settings_acked`. -/
def riskyScan : Bool → List CtlWrite → Bool
  | _, [] => false
  | acked, w :: ws =>
    match w.kind with
    | .settingsAck => if acked then true else riskyScan true ws
    | .pingAck => if w.owed then riskyScan acked ws else true

/-- `settings_acked` after the writes: set by the connection's first SETTINGS ACK. -/
def ackedAfter : Bool → List CtlWrite → Bool
  | acked, [] => acked
  | acked, w :: ws => ackedAfter (acked || w.kind == .settingsAck) ws

/-- `h2_session.rs: CLIENT_RECORD_ANSWER`, in ms. -/
def clientRecordAnswerMs : Nat := 10000

/-- What the sidecar sees of a provider close of a connection that carried no request (`tcp_closed`):
the client's control records written (`ws`, in order), the time from N's last write of a client record to
the close's arrival (`sinceLast`, ms; `none` when no client record was written: on such a connection every
client record is a control record, so `sinceLast = none` iff `ws = []`), and whether server records
arrived after the head (`serverAfterHead`). -/
structure CloseObs where
  ws : List CtlWrite
  sinceLast : Option Nat
  serverAfterHead : Bool
deriving Repr

/-- The marking of risky control records alone (`risky_ctl_written`): the sidecar's rule before the close
timing was taken into account. -/
def riskyOnly (c : CloseObs) : Bool := riskyScan false c.ws

/-- `client_frames_before_request` on a connection that carried no request: `after_client_frames` of the
sidecar's `closed upstream_closed`. (a) a risky control record; (b) the close arrived less than
`CLIENT_RECORD_ANSWER` after N's last write of any client record, the exempt ones included
(`close_may_be_clients`). A close for a SETTINGS never acknowledged is not marked: the clients hold the
first SETTINGS ACK until their first request, so marking it would charge honest spares; instead framing "2"
is offered only for a provider that keeps such a connection open (H5, `Provider.Timely`). -/
def afterClientFrames (c : CloseObs) : Bool :=
  riskyScan false c.ws ||
  (match c.sinceLast with | some t => decide (t < clientRecordAnswerMs) | none => false)

/-- A provider's reactions to the client's control records (the provider assumptions this needs).
`badTagCloses`: RFC 8446 §5.2 (MUST: `bad_record_mac` and close) — the gates' `h2-t-bad-tag` relies on it.
`extraSettingsAckCloses`: an unsolicited SETTINGS ACK is a connection error (RFC 9113 §6.5).
`settingsTimeoutCloses`: the provider closes when its SETTINGS is never acknowledged (RFC 9113 §6.5.3,
SETTINGS_TIMEOUT, a MAY).
`pingTimeoutCloses`: the provider closes an idle connection whose PING went unanswered (a keep-alive
check). N cannot read the provider's records, so it cannot tell a withheld PING ACK from an idle
connection. -/
structure Provider where
  badTagCloses : Bool
  extraSettingsAckCloses : Bool
  settingsTimeoutCloses : Bool
  pingTimeoutCloses : Bool := false
deriving Repr

/-- The provider closes the connection in reaction to one of these control records. -/
def Provider.reactsOn (p : Provider) : Bool → List CtlWrite → Bool
  | _, [] => false
  | acked, w :: ws =>
    if w.badTag && p.badTagCloses then true
    else match w.kind with
      | .settingsAck => if acked && p.extraSettingsAckCloses then true else p.reactsOn true ws
      | .pingAck => p.reactsOn acked ws

/-- The provider closes the connection after these control records: in reaction to one of them, or for
a SETTINGS it sent that was never acknowledged. -/
def Provider.closesOn (p : Provider) (acked : Bool) (ws : List CtlWrite) : Bool :=
  p.reactsOn acked ws || (p.settingsTimeoutCloses && !ackedAfter acked ws)

/-- **The timing assumptions on an honest provider's close** (what the new marking needs; §5.6):
* `react`: a close in reaction to a client record (a wrong GCM tag, RFC 8446 §5.2; an unsolicited SETTINGS
  ACK, RFC 9113 §6.5) reaches N less than `CLIENT_RECORD_ANSWER` (10 s) after N's last write of a client
  record. The provider answers a record it rejects within a round trip, and N's last write is no earlier
  than the rejected record, so the bound holds a fortiori for the last write.
* `h5`: the provider does not close a connection for its SETTINGS being unacknowledged within
  `h2.idle_secs` (§5.6 H5, checked by `provider-profile-check.py --h2` on a connection that idles with the
  ACK held, as the clients' spares do; the node ends an idle connection earlier).
* `h12`: nor for its PINGs going unanswered (§5.6 H12, a connection that idles answering no PING). -/
def Provider.Timely (p : Provider) (c : CloseObs) : Prop :=
  (p.reactsOn false c.ws = true → ∃ t, c.sinceLast = some t ∧ t < clientRecordAnswerMs) ∧
  p.settingsTimeoutCloses = false ∧ p.pingTimeoutCloses = false

/-- The ends of a connection that had no settled request, as the node then sees them. -/
inductive End
  /-- the client closed its socket, failed a proof, broke a protocol rule (no `fault`) -/
  | clientGone
  /-- the node's idle timer: no request in flight for `idle_timeout_s` -/
  | nodeIdle
  /-- 600 s without `head_written` -/
  | setupTimeout
  /-- an unused connection (no request accepted) whose provider closed after the client's control
  records: the sidecar's `closed upstream_closed` (+ `after_client_frames`) -/
  | providerClosedAfterCtl (c : CloseObs)
  /-- an accepted request not yet written in full, the provider closed early and nothing was disclosed
  within 60 s (§5.4.2): `upstream_closed_early`, then the sidecar's `error` without `fault` -/
  | earlyCloseUndisclosed
  /-- the provider closed the open connection on its own (a restart, its idle timer); the sidecar marks it
  by the same rule (`c`) -/
  | providerOwnClose (c : CloseObs)
  /-- an unused connection whose client withheld its answer to a PING of the provider (it writes nothing,
  so `c` holds only what it wrote before); a keep-alive provider then closes it -/
  | providerClosedOnWithheldPing (c : CloseObs)
  /-- the provider closed the connection while a `request` of the client waited for or was in its
  reservation (the node's session loop keeps no idle deadline then; a Cashu token whose mint answers late
  makes the reservation slow at the client's choice) -/
  | providerCloseWhileReserving
  /-- a newer setup closed the connection under slot pressure (§8.4) -/
  | evicted
  /-- N itself stops in an orderly way (a restart, an update; §12.10 row 14). A crash is not this end -/
  | nodeStopping
  /-- the sidecar reported `fault: "upstream"` / `"node"`, or its socket was lost -/
  | fault (f : SFault)
deriving Repr

/-- What the node observes for each end, given whether a request is in flight (`accepted`) — the
sidecar's frames as `main.rs`/`h2_session.rs` send them and `_on_sidecar_text` reads them. -/
def End.obs (e : End) (accepted : Bool) : EndObs :=
  let b : Option (Bool × Bool) := if accepted then some (false, false) else none
  match e with
  | .clientGone => ⟨false, none, false, true, false, b, .unused, false⟩
  | .nodeIdle => ⟨false, none, false, true, false, none, .idle, false⟩
  | .setupTimeout => ⟨false, none, false, true, false, b, .setupTimeout, false⟩
  | .providerClosedAfterCtl c =>
    ⟨false, if !accepted && !afterClientFrames c then some .providerClosed else none,
      false, true, false, b, .unused, false⟩
  | .earlyCloseUndisclosed => ⟨false, none, false, true, false, b, .unused, false⟩
  | .providerOwnClose c =>
    ⟨false, if !accepted && !afterClientFrames c then some .providerClosed else none,
      false, true, false, b, .unused, false⟩
  | .providerClosedOnWithheldPing c =>
    ⟨false, if !accepted && !afterClientFrames c then some .providerClosed else none,
      false, true, false, b, .unused, false⟩
  | .providerCloseWhileReserving => ⟨false, none, false, true, false, b, .unused, false⟩
  | .evicted => ⟨false, none, false, true, false, b, .evicted, false⟩
  | .nodeStopping => ⟨false, none, false, true, false, b, .unused, true⟩
  | .fault f => ⟨false, some (match f with | .upstream => .providerUnreachable | .node => .sidecarFailure),
      false, true, false, b, .unused, false⟩

/-- The ends the client alone can bring about with an honest node, sidecar and provider. For
`providerClosedAfterCtl c` the provider must actually close on the client's records `c.ws` (in reaction
to one of them, or for a SETTINGS the client never acknowledged). -/
def End.ClientCaused (p : Provider) : End → Bool
  | .clientGone | .nodeIdle | .setupTimeout | .earlyCloseUndisclosed | .providerCloseWhileReserving => true
  | .providerClosedAfterCtl c => p.closesOn false c.ws
  | .providerClosedOnWithheldPing _ => p.pingTimeoutCloses
  | _ => false

/-- The marking of risky control records covers every closing reaction to records with honest tags,
when the provider does not enforce SETTINGS_TIMEOUT. It does not cover a wrong tag (the examples below),
which is why the close timing is part of the rule; a SETTINGS never acknowledged is H5's. -/
theorem risky_covers_honest_tags (p : Provider) (acked : Bool) (ws : List CtlWrite)
    (hw : ∀ w ∈ ws, w.badTag = false) (hcl : p.reactsOn acked ws = true) : riskyScan acked ws = true := by
  induction ws generalizing acked with
  | nil => simp [Provider.reactsOn] at hcl
  | cons w ws ih =>
    have hwb := hw w (by simp)
    have hws : ∀ w ∈ ws, w.badTag = false := fun x hx => hw x (by simp [hx])
    simp only [Provider.reactsOn, hwb, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hcl
    simp only [riskyScan]
    cases hk : w.kind <;> simp only [hk] at hcl ⊢
    · cases acked
      · simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hcl ⊢
        exact ih true hws hcl
      · simp
    · cases ho : w.owed
      · simp
      · simp only [↓reduceIte]; exact ih acked hws hcl

/-! ### D.1 Row 14: N itself stops in an orderly way (§12.10) -/

/-- **Row 14, deposit.** When N stops in an orderly way on a connection with no settled request and a
ready sidecar, the deposit is released (`node_stopping`), whatever else the node saw (a fault, a refused
5xx, a request in flight, an eviction, the client having left): the row comes right after rows 1 and 2. -/
theorem nodeStopping_deposit (o : EndObs) (hs : o.settled = false) (hr : o.ready = true)
    (hq : o.nodeStopping = true) : depositVerdict o = (false, .nodeStopping) := by
  simp [depositVerdict, hs, hr, hq]

/-- Row 1 comes first: a settled connection's verdict is `request_settled`, row 14 or not. -/
theorem settled_before_nodeStopping (o : EndObs) (hs : o.settled = true) :
    depositVerdict o = (false, .requestSettled) := by
  simp [depositVerdict, hs]

/-- **Row 14, request and deposit together.** For a request in flight whose settlement had not begun,
the end `nodeStopping` (before or after `body_released`, with a deposit held or not) releases the deposit
and the request in full, naming `node_stopping`: neither is charged, so never both. -/
theorem nodeStopping_money (D : Nat) (dh : Bool) (r : Req) (fin : FinState)
    (hfs : fin.failedSettlement = false) (hq : fin.nodeStopping = true) :
    endMoney D dh (End.nodeStopping.obs true) (some ⟨r, fin⟩) = (0, some (.nodeStopping, 0)) := by
  cases dh <;> simp [endMoney, End.obs, depositVerdict, finalizeUnsettled, hfs, hq]

/-- Without a request in flight the deposit alone is released. -/
theorem nodeStopping_money_idle (D : Nat) (dh : Bool) :
    endMoney D dh (End.nodeStopping.obs false) none = (0, none) := by
  cases dh <;> simp [endMoney, End.obs, depositVerdict]

/-- **Row 14 is not a way to be charged**, whatever the other fields say: with the node stopping, a
ready sidecar and nothing settled, the verdict never charges. -/
theorem nodeStopping_never_charges (o : EndObs) (hs : o.settled = false) (hr : o.ready = true)
    (hq : o.nodeStopping = true) : (depositVerdict o).1 = false := by
  rw [nodeStopping_deposit o hs hr hq]

/-- Row 14 beats the rows after it, which charge or name another reason: an evicted connection (row 13),
a request in flight (row 9), a request written in full (row 7), a fault (rows 3, 4), a 5xx refusal (row 6)
all release `node_stopping`; and a request written in full is released, not charged (the per-request
table: "N bears what the provider bills"). -/
example :
    depositVerdict ⟨false, none, false, true, false, some (false, true), .evicted, true⟩ = (false, .nodeStopping) ∧
    depositVerdict ⟨false, some .providerUnreachable, false, true, true, some (false, false), .unused, true⟩ =
      (false, .nodeStopping) ∧
    let r : Req := ⟨.chat, ⟨300, 500⟩, false, 9000, 0⟩
    finalizeUnsettled r ⟨true, false, none, false, true, false, true, false⟩ = (.nodeStopping, 0) ∧
    finalizeUnsettled r ⟨false, false, none, false, true, false, true, false⟩ = (.nodeStopping, 0) ∧
    finalizeUnsettled r ⟨true, false, none, false, true, false, false, false⟩ = (.requestReceived, 9000) := by
  decide

/-- Rows 1 and 2 come before row 14: a connection whose sidecar was never reachable (`ready` false) is
`not_started`, one that settled is `request_settled`. -/
example :
    depositVerdict ⟨false, none, false, false, false, none, .unused, true⟩ = (false, .notStarted) ∧
    depositVerdict ⟨true, none, false, true, false, none, .unused, true⟩ = (false, .requestSettled) := by
  decide

/-- The settlement that had begun is not cut by row 14: a billing write that failed after `body_released`
stays `settlement_failed` and costs the reservation, as before. -/
example :
    let r : Req := ⟨.chat, ⟨300, 500⟩, false, 9000, 0⟩
    finalizeUnsettled r ⟨true, true, none, false, true, false, true, false⟩ = (.settlementFailed, 9000) := by decide

/-- **Claim 16 / §8.1 (no cheap exit).** With an honest node and sidecar and a provider whose close obeys
`Provider.Timely`, an end the client caused on a connection with no settlement charges the deposit,
whatever control records it wrote (wrong GCM tags included). The provider's close of an unused connection
after the client's records is never read as row 5 (`provider_closed`, released): a reaction to a record
comes within `CLIENT_RECORD_ANSWER` of N's last write of a client record, which the sidecar marks
(`after_client_frames`), and a close for a SETTINGS the client never acknowledged does not happen (H5). -/
theorem claim16_deposit (p : Provider) (e : End) (accepted : Bool) (hc : e.ClientCaused p = true)
    (htime : ∀ c, e = .providerClosedAfterCtl c → p.Timely c) (h12 : p.pingTimeoutCloses = false) :
    (depositVerdict (e.obs accepted)).1 = true := by
  cases e with
  | clientGone => cases accepted <;> decide
  | providerCloseWhileReserving => cases accepted <;> decide
  | providerClosedOnWithheldPing c => simp [End.ClientCaused, h12] at hc
  | nodeIdle => cases accepted <;> decide
  | setupTimeout => cases accepted <;> decide
  | earlyCloseUndisclosed => cases accepted <;> decide
  | providerClosedAfterCtl c =>
    obtain ⟨hreact, hpre, -⟩ := htime c rfl
    simp only [End.ClientCaused, Provider.closesOn, Bool.or_eq_true, Bool.and_eq_true,
      Bool.not_eq_true'] at hc
    have hflag : afterClientFrames c = true := by
      rcases hc with hr | ⟨ht, hna⟩
      · obtain ⟨t, hs, hlt⟩ := hreact hr
        simp [afterClientFrames, hs, hlt]
      · rw [hpre] at ht; cases ht
    cases accepted <;> simp [End.obs, hflag, depositVerdict, Ended.reason]
  | providerOwnClose c => simp [End.ClientCaused] at hc
  | evicted => simp [End.ClientCaused] at hc
  | nodeStopping => simp [End.ClientCaused] at hc
  | fault f => simp [End.ClientCaused] at hc

/-- The timing assumption is satisfiable for the provoking client: the connection's first SETTINGS ACK
with a wrong tag, the provider's `bad_record_mac` and close 70 ms later. Charged. -/
example :
    let p : Provider := ⟨true, true, false, false⟩
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false true], some 70, true⟩
    End.ClientCaused p (.providerClosedAfterCtl c) = true ∧ p.reactsOn false c.ws = true ∧
    (depositVerdict ((End.providerClosedAfterCtl c).obs false)).1 = true := by decide

/-- Non-vacuity: a client that sends a second SETTINGS ACK (honest tags) and has the provider close the
unused connection is charged, by the risky marking alone, however late the close. -/
example :
    let p : Provider := ⟨true, true, false, false⟩
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false false, CtlWrite.mk .settingsAck false false],
      some 200000, true⟩
    p.closesOn false c.ws = true ∧ riskyOnly c = true ∧
    (depositVerdict ((End.providerClosedAfterCtl c).obs false)).1 = true := by decide

/-- Row 5 stays reachable for the provider's own close of an idle connection: the first SETTINGS ACK
written long before (200 s), nothing of the client's since. Released, `provider_closed`. -/
example :
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false false], some 200000, true⟩
    afterClientFrames c = false ∧
    depositVerdict ((End.providerOwnClose c).obs false) = (false, .providerClosed) := by decide

/-- Necessity of the risky marking: a sidecar that exempted every SETTINGS ACK (not just the first) and
did not look at the close timing would read a late close after a second SETTINGS ACK as row 5. -/
example :
    let ws := [CtlWrite.mk .settingsAck false false, CtlWrite.mk .settingsAck false false]
    let lax : List CtlWrite → Bool := fun _ => false
    (depositVerdict ⟨false, if !lax ws then some .providerClosed else none, false, true, false, none,
      .unused, false⟩).1 = false := by decide

/-- **Necessity of the close timing (without the new rule).** With the risky marking alone, the
connection's first SETTINGS ACK — exempt from it — sent with a flipped GCM tag bit makes an RFC 8446
provider close with `bad_record_mac`; the close is unmarked, the node sets `provider_closed` (row 5) and
releases the deposit. The same works with an owed PING ACK. The sidecar's rule marks both. -/
example :
    let p : Provider := ⟨true, true, false, false⟩
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false true], some 70, true⟩
    let old : EndObs := ⟨false, if !riskyOnly c then some .providerClosed else none, false, true, false,
      none, .unused, false⟩
    End.ClientCaused p (.providerClosedAfterCtl c) = true ∧ depositVerdict old = (false, .providerClosed) ∧
    afterClientFrames c = true := by decide

example :
    let p : Provider := ⟨true, true, false, false⟩
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false false, CtlWrite.mk .pingAck true true], some 70, true⟩
    End.ClientCaused p (.providerClosedAfterCtl c) = true ∧ riskyOnly c = false ∧
    afterClientFrames c = true := by decide

/-- **Necessity of H5's unacknowledged idle.** A provider that enforces SETTINGS_TIMEOUT closes a
connection whose client never acknowledges its SETTINGS; the client wrote nothing, so the sidecar cannot
mark the close, and it is row 5 (released). The sidecar does not mark it on purpose (honest spares hold the
ACK); such a provider fails H5 and is not offered framing "2". -/
example :
    let p : Provider := ⟨true, true, true, false⟩
    let c : CloseObs := ⟨[], none, true⟩
    End.ClientCaused p (.providerClosedAfterCtl c) = true ∧ ¬ p.Timely c ∧
    depositVerdict ((End.providerClosedAfterCtl c).obs false) = (false, .providerClosed) := by
  refine ⟨by decide, ?_, by decide⟩
  intro ⟨_, h, _⟩; cases h

/-- **Necessity of H12** (counterexample of the 2026-12-08 review). A keep-alive provider that closes an
idle connection whose PING went unanswered lets the client end an unused connection as the provider's
own close: it withholds the PING ACK, so nothing of it is written and the sidecar cannot mark the close
(row 5, released). Such a provider fails H12 and is not offered framing "2". -/
example :
    let p : Provider := ⟨true, true, false, true⟩
    let c : CloseObs := ⟨[], none, true⟩
    End.ClientCaused p (.providerClosedOnWithheldPing c) = true ∧ ¬ p.Timely c ∧
    depositVerdict ((End.providerClosedOnWithheldPing c).obs false) = (false, .providerClosed) := by
  refine ⟨by decide, ?_, by decide⟩
  intro ⟨_, _, h⟩; cases h

/-- A provider close while a request of the client waits for its reservation is not row 5: the deposit
is charged (`unused`), the client having chosen the credential that made the reservation slow. Before
2026-12-08 the node read it as the provider closing an idle connection and released the deposit. -/
example : depositVerdict (End.providerCloseWhileReserving.obs false) = (true, .unused) := by decide

/-- **Necessity of the timing assumption.** A provider that rejected a record only after
`CLIENT_RECORD_ANSWER` would make the close row 5 again: `Provider.Timely` is a real hypothesis. -/
example :
    let p : Provider := ⟨true, true, false, false⟩
    let c : CloseObs := ⟨[CtlWrite.mk .settingsAck false true], some 10000, true⟩
    End.ClientCaused p (.providerClosedAfterCtl c) = true ∧ ¬ p.Timely c ∧
    depositVerdict ((End.providerClosedAfterCtl c).obs false) = (false, .providerClosed) := by
  refine ⟨by decide, ?_, by decide⟩
  intro ⟨h, _⟩
  obtain ⟨t, ht, hlt⟩ := h (by decide)
  simp at ht; subst ht; simp [clientRecordAnswerMs] at hlt

/-- **Claim 16, request form (after the first settlement).** On a connection whose deposit a settlement
already released, a request the sidecar accepted that ends before `body_released` without a disclosed
answer and without a fault (the client left, failed a proof, or provoked an early close) costs
`min(abandon ceiling, reserved)` = the abandon fee (`_fee` clamp), never less; an eviction that cuts it
(no deposit paid for it) names `evicted` with the same cost. -/
theorem claim16_request (r : Req) (h : r.fees.WF) (hsb : r.settledBefore = true) (ev : Bool) :
    finalizeUnsettled r ⟨false, false, none, ev, true, false, false, false⟩ =
      if min r.fees.abandon r.reserved > 0 then
        (if ev then .evicted else .requestAbandoned, min r.fees.abandon r.reserved)
      else (.requestAbandoned, 0) := by
  have hab : codeAbandon r.fees true = r.fees.abandon := by
    unfold codeAbandon feeDue Fees.WF at *; simp; omega
  unfold finalizeUnsettled
  simp [hsb, hab]

/-- **Claim 16 holds with the request form on a first request**: the deposit is charged and the request is
released in full (row 9), for every client-caused end with a request in flight
(`claim16_deposit` + `row9_exclusive`). Non-vacuity on a concrete request: -/
example :
    let r : Req := ⟨.chat, ⟨300, 500⟩, false, 9000, 0⟩
    let l : Last := ⟨r, ⟨false, false, none, false, true, false, false, false⟩⟩
    endMoney 2000 true (End.earlyCloseUndisclosed.obs true) (some l) =
      (2000, some (.requestAbandoned, 0)) := by decide

/-- **An eviction never makes a request cheaper than leaving it** (row 13; counterexample of the
2026-12-08 review). A framing-"1.1" request 1 still without its ClientHello may be evicted, also by its
own client's newer setup. With a deposit held, the deposit pays for it and the request is released; with
none (`connection_deposit_msat` 0) it keeps the abandon fee, as when its client leaves. -/
theorem evicted_request_pays_as_abandoned :
    let r : Req := ⟨.chat, ⟨300, 5000⟩, false, 9000, 0⟩
    let fin : FinState := ⟨false, false, none, true, true, false, false, false⟩
    let left : FinState := ⟨false, false, none, false, true, false, false, false⟩
    endMoney 0 false (End.evicted.obs true) (some ⟨r, fin⟩) = (0, some (.evicted, 5000)) ∧
    endMoney 0 false (End.clientGone.obs true) (some ⟨r, left⟩) = (0, some (.requestAbandoned, 5000)) ∧
    endMoney 2000 true (End.evicted.obs true) (some ⟨r, fin⟩) = (2000, some (.evicted, 0)) := by
  decide

/-- **An eviction never makes an accepted request cheaper than its client leaving, in general** (any
fees, any deposit `D` held or not, first request or later). For a request in flight and not yet written in
full, with no fault and no deposit charged for it yet, the deposit charge and the request's cost are the
same whether the connection ended `evicted` or the client left; only the stated reason differs. With a
deposit held both charge `D` and release the request; with none both keep the abandon fee. -/
theorem evicted_never_cheaper (D : Nat) (dh : Bool) (r : Req) (fin : FinState)
    (hrel : fin.released = false) (hfs : fin.failedSettlement = false) (hfl : fin.fault = none)
    (heng : fin.engaged = true) (hdep : fin.depositForRequest = false) (hq : fin.nodeStopping = false) :
    (endMoney D dh (End.evicted.obs true) (some ⟨r, { fin with evicted := true }⟩)).1 =
      (endMoney D dh (End.clientGone.obs true) (some ⟨r, { fin with evicted := false }⟩)).1 ∧
    ((endMoney D dh (End.evicted.obs true) (some ⟨r, { fin with evicted := true }⟩)).2.map (·.2)) =
      ((endMoney D dh (End.clientGone.obs true) (some ⟨r, { fin with evicted := false }⟩)).2.map (·.2)) := by
  cases dh <;> simp [endMoney, End.obs, depositVerdict, finalizeUnsettled, hrel, hfs, hfl, heng, hdep, hq] <;> split <;> rfl

/-- **A provoked 4xx settles at the abandon fee, 0 by default** (§8.4, "A request the provider answers"). A request whose body the
provider rejects (a 400 for a malformed private part of the JSON body) is answered with an error head the
client can disclose (§5.4.2: "which costs what the same rejection costs after a complete body"). That is a
settlement: it releases the deposit (§8.1) and costs the abandon fee (§12.10). With the node's default
fees (`CONFIDENTIAL_SESSION_FEE_MSAT` = `CONFIDENTIAL_ABANDON_FEE_MSAT` = 0, settings.py) the connection —
2PC, handshake, a slot held for up to the idle limit — costs the client nothing, while §8.4 "What it
costs" says holding a slot costs D. -/
example :
    let f : Fees := ⟨0, 0⟩
    let st := run f [.settled .chat 9000 0 (.errorHead 400) true]
    st.charged = 0 ∧ st.depositHeld = false := by decide

/-! ### E.2 Row 5 by idling: the node's idle timer must fire before the provider's idle close -/

/-- The node's idle deadline after `head_written` (s): `_h2_phase_deadline`:
`min(idle_timeout, max(10, h2.idle_secs − SIDECAR_IDLE_MARGIN_S))`. -/
def nodeIdleS (idleTimeoutS idleSecs : Nat) : Nat := min idleTimeoutS (max 10 (idleSecs - 10))

/-- `h2.rs: MIN_IDLE_SECS`: the smallest `h2.idle_secs` an offer may carry. -/
def minIdleSecs : Nat := 20

/-- `H2Block::validate` (sidecar) and `checkH2Offer` (clients): `h2.idle_secs` in `20..=3600`. The node's
idle time `idle_secs − 10` is then at least 10 s. -/
def IdleSecsValid (idleSecs : Nat) : Prop := minIdleSecs ≤ idleSecs ∧ idleSecs ≤ 3600

instance (idleSecs : Nat) : Decidable (IdleSecsValid idleSecs) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- **Idle is charged, not row 5** (§8.2, §12.10 rows 5 vs 10). Times in ms. The provider's first byte
arrives at `pa`; the sidecar writes the head at `hw ≥ pa` and tells the node `since_answer_ms = hw − pa`
with `head_written`, which the node learns at `hs ≥ hw`. The node counts the first idle time from
`hs − (hw − pa)` and closes `nodeIdleS` later. The provider's idle close is sent no sooner than `pIdle`
after its last activity, which is no earlier than its handshake (`pa`): its idle or preface timer may run
from there, not from the head. If `pIdle ≥ h2.idle_secs` (H5 read as a timing bound), the offer's
`h2.idle_secs` passed validation (`IdleSecsValid`: at least 20) and the node learns `head_written` less
than 10 s after the write, the node's idle close comes strictly first, however late the client let the
head go out: an idling client pays row 10. -/
theorem node_idle_first (pa hw hs idleTimeoutS idleSecs pIdle provClose : Nat)
    (hpa : pa ≤ hw) (hhs : hw ≤ hs) (hlat : hs < hw + 10000) (hvalid : IdleSecsValid idleSecs)
    (hP : idleSecs * 1000 ≤ pIdle) (hpc : pa + pIdle ≤ provClose) :
    (hs - (hw - pa)) + nodeIdleS idleTimeoutS idleSecs * 1000 < provClose := by
  have hsecs : 20 ≤ idleSecs := hvalid.1
  unfold nodeIdleS
  have : min idleTimeoutS (max 10 (idleSecs - 10)) ≤ idleSecs - 10 := by omega
  have : min idleTimeoutS (max 10 (idleSecs - 10)) * 1000 ≤ (idleSecs - 10) * 1000 :=
    Nat.mul_le_mul this (Nat.le_refl _)
  omega

/-- **Necessity of counting from the provider's first byte** (counterexample of the 2026-12-08 review).
Counted from `head_written` alone, a client that holds `release_head` back 20 s (well inside the 600 s a
head may take) makes a provider whose idle timer runs from its handshake close first: row 5, the deposit
released for a connection the client never used. -/
example :
    let pa := 0; let hw := 20000; let hs := 20005; let idleSecs := 300
    let provClose := pa + idleSecs * 1000
    IdleSecsValid idleSecs ∧ provClose < hs + nodeIdleS 290 idleSecs * 1000 ∧
      (hs - (hw - pa)) + nodeIdleS 290 idleSecs * 1000 < provClose := by decide

/-- **Necessity of the minimum of 20.** With `h2.idle_secs` below 20 the node idles
`max(10, idle_secs − 10) = 10` s, no margin left: at `idle_secs = 10` the node's deadline equals the
provider's earliest idle close, and the provider's close, delivered as soon as the head is written plus
its idle, beats the node's timer by the `head_written` latency: row 5, deposit released, for a client
that only waited. The offer validation refuses such an offer. -/
example : let hw := 0; let hs := 5; let provClose := hw + 10 * 1000
    provClose < hs + nodeIdleS 120 10 * 1000 ∧ ¬ IdleSecsValid 10 ∧ ¬ IdleSecsValid 19 ∧
    IdleSecsValid 20 := by decide

/-! ## F. The GOAWAY window (§5.4.1) -/

/-- `h2_session.rs: goaway_window`: `W = min(30 s, h2.idle_secs / 4)`, in ms. -/
def windowMs (idleSecs : Nat) : Nat := min 30000 (idleSecs * 1000 / 4)

/-- The window rule as the sidecar enforces it, for a GOAWAY that reached N **before the request's first
record was written** (`H2::server_record`: `late_from` is the first record with
`now ≥ min(ok_at + W, last_req_write + idle)`; a GOAWAY there or later refuses nothing). `lastWrite` = N's
last write of the head or of a request record (`last_req_write`; control records excluded). -/
def windowAccepts (idleSecs okAt lastWrite t : Nat) : Bool :=
  decide (t < okAt + windowMs idleSecs) && decide (t < lastWrite + idleSecs * 1000)

/-- The raced GOAWAY (`early_from`): it arrived at `t ≤ okAt`, at most `W` before `request_ok`, less than
`idle_secs` after `lastWrite` (as of its arrival), and the request is not marked. -/
def racedAccepts (idleSecs okAt lastWrite t : Nat) (marked : Bool) : Bool :=
  !marked && decide (t ≤ okAt) && decide (okAt - t ≤ windowMs idleSecs) &&
    decide (t < lastWrite + idleSecs * 1000)

/-- H5 as §5.4.1 uses it: a provider's idle GOAWAY is sent no sooner than `pIdle ≥ h2.idle_secs` after the
provider's last activity; N's head and request records are activity once received (`provAct ≥ lastWrite`);
the GOAWAY reaches N no earlier than it is sent. -/
def IdleGoaway (idleSecs lastWrite t : Nat) : Prop :=
  ∃ provAct pIdle sent, lastWrite ≤ provAct ∧ idleSecs * 1000 ≤ pIdle ∧ provAct + pIdle ≤ sent ∧ sent ≤ t

/-- **The idle stall is closed** (§5.4.1, risk 12): a GOAWAY that is the provider's idle close is never
accepted by the window rule nor as a raced GOAWAY, whatever the client did with its accepted request.
So a client cannot end an accepted request for the session fee by waiting for the idle close. -/
theorem idle_goaway_refused (idleSecs okAt lastWrite t : Nat) (marked : Bool)
    (h : IdleGoaway idleSecs lastWrite t) :
    windowAccepts idleSecs okAt lastWrite t = false ∧ racedAccepts idleSecs okAt lastWrite t marked = false := by
  obtain ⟨pa, pi, se, h1, h2, h3, h4⟩ := h
  have : ¬ t < lastWrite + idleSecs * 1000 := by omega
  simp [windowAccepts, racedAccepts, this]

/-- Non-vacuity: a provider shutdown GOAWAY 5 s after `request_ok` on a 300 s connection is accepted, and a
GOAWAY that raced `request_ok` by 200 ms too. -/
example : windowAccepts 300 100000 90000 105000 = true ∧ racedAccepts 300 100000 90000 99800 false = true := by
  decide

/-- The window's numbers (§5.4.1): 5 s at the smallest valid `idle_secs` (20), 30 s from 120 s up. -/
example : windowMs 20 = 5000 ∧ windowMs 120 = 30000 ∧ windowMs 300 = 30000 ∧ windowMs 3600 = 30000 := by decide

theorem window_lower (idleSecs : Nat) (h : IdleSecsValid idleSecs) : 5000 ≤ windowMs idleSecs := by
  have := h.1; unfold windowMs; unfold minIdleSecs at this; omega

theorem window_below_idle (idleSecs : Nat) (h : 10 ≤ idleSecs) : windowMs idleSecs < idleSecs * 1000 := by
  unfold windowMs; omega

/-- **Why control records must not count as activity.** A variant that took `lastWrite` to include the
client's control records accepts the provider's idle GOAWAY when the provider does not count control
records: head at 0, a control record at 290 s, `request_ok` at 299 s, idle GOAWAY at 300 s
(`idle_secs` 300). The real rule refuses it. -/
example :
    let idle := 300; let headAt := 0; let ctlAt := 290000; let okAt := 299000; let t := 300000
    IdleGoaway idle headAt t ∧
    windowAccepts idle okAt ctlAt t = true ∧ windowAccepts idle okAt headAt t = false :=
  ⟨⟨0, 300000, 300000, by omega, by omega, by omega, by omega⟩, by decide, by decide⟩

/-- The window's edge: a GOAWAY counts when received less than W after N sent `request_ok` (§5.4.1); the
sidecar refuses one at exactly `ok_at + W` (`now >= cutoff` → `late_from`). -/
example : windowAccepts 300 0 0 30000 = false := by decide

/-- `h2_session.rs: LATE_WRITE_MARGIN`, in ms. -/
def lateMarginMs : Nat := 5000

/-- `late_write` (§5.4.1), parametric in the margin: a GOAWAY after the request's first write is not a
refusal when that write came `idle_secs − margin` or more after `lastWrite`. -/
def lateWriteWith (margin idleSecs lastWrite firstWrite : Nat) : Bool :=
  decide (lastWrite + idleSecs * 1000 ≤ firstWrite + margin)

/-- The sidecar's rule: the margin is `LATE_WRITE_MARGIN` (5 s). -/
def lateWrite (idleSecs lastWrite firstWrite : Nat) : Bool := lateWriteWith lateMarginMs idleSecs lastWrite firstWrite

/-- **The late-write rule needs only H5 as stated, and a one-way delay below the margin.** A provider
idle GOAWAY that arrives *after* the request's first write means the provider decided before that write
reached it (else the write would have been activity): `sent < firstWrite + d`, `d` the N→U delay. With
`pIdle ≥ idle_secs` (H5) and `d ≤ LATE_WRITE_MARGIN`, such a GOAWAY always has `lateWrite` set and is
refused. -/
theorem lateWrite_closes_stall (idleSecs lastWrite firstWrite d provAct pIdle sent : Nat)
    (hAct : lastWrite ≤ provAct) (hP : idleSecs * 1000 ≤ pIdle) (hS : provAct + pIdle ≤ sent)
    (hBefore : sent < firstWrite + d) (hd : d ≤ lateMarginMs) :
    lateWrite idleSecs lastWrite firstWrite = true := by
  unfold lateWrite lateWriteWith; simp; omega

/-- **Necessity of the margin (without it).** With the rule `idle_secs` or more (margin 0) and H5 only as
stated (`pIdle ≥ idle_secs`), a client that releases its first record just before `lastWrite + idle_secs`
crosses the provider's idle GOAWAY in flight (here 50 ms one way): the GOAWAY arrives after the first
write, the write is not late, and the GOAWAY (NO_ERROR, below the stream) would be accepted as the
provider's refusal. With the margin the same write is late. -/
example :
    let idle := 300; let lastWrite := 0; let firstWrite := 299980; let d := 50
    let provAct := 0; let pIdle := 300000; let sent := 300000
    provAct + pIdle ≤ sent ∧ sent < firstWrite + d ∧ lateWriteWith 0 idle lastWrite firstWrite = false ∧
    lateWrite idle lastWrite firstWrite = true := by
  decide

/-- The margin does not make an honest early write late: a first write 6 s before `lastWrite + idle_secs`
is not late, so a GOAWAY after it can still refuse the request. -/
example : lateWrite 300 0 294000 = false ∧ lateWrite 300 0 295000 = true := by decide

end Routstr.Money
