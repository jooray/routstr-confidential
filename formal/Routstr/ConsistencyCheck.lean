/-
  The per-stage consistency check of the node-only authenticated garbling
  (`docs/TWOPC-NODE-GARBLING.md` §4; SECURITY-CLAIMS claim 2).

  N (the garbler) holds the wire masks λ, authenticated to C by IT-MACs under C's key Δ_B:
  C holds the key `K_w`, N the MAC `M_w`, with `K_w = M_w ⊕ λ_w·Δ_B` (in GF(2^128)).
  For an AND gate `k = (i, j → o)` with N's authenticated product bit `t_k`, C observes pointer bits Λ and
  the check bit is

      e_k = λ_o ⊕ t_k ⊕ Λ_i·λ_j ⊕ Λ_j·λ_i ⊕ Λ_o ⊕ Λ_i·Λ_j.

  What this file proves:
  1. `gate_check_iff`: with `t_k = λ_i·λ_j` (the product check), `e_k = 0` iff the values `z = Λ ⊕ λ`
     satisfy `z_o = z_i ∧ z_j`: the check is exactly "this AND gate was evaluated correctly".
  2. `mac_identity`: in any commutative ring, `K_tot − Σχ^k(M_o + M_t + Λ_i M_j + Λ_j M_i) = Δ · E`
     where `E = Σ χ^k e_k`. This is the algebra that turns C's test into a test of `Δ·E`.
     `bitsum_xor`, `bitsum_and`: in characteristic 2 the ring value of `e_k` is the XOR above.
  3. `passing_keys_le`: for `E ≠ 0` the number of keys Δ for which the projected test passes against a
     value N fixed without knowledge of Δ is at most `2^(n-m)` (field of `2^n` elements, `m`-bit
     projection), out of `2^(n-1)` admissible keys (lsb Δ = 1): probability `≤ 2^(1-m)`, i.e. `2^-63`
     for the 64-bit rows. `kos_leak_does_not_help`: a KOS leak of `c` bits of Δ, unnoticed with
     probability `2^-c`, gives the same `2^-63`.

  Assumed, not proven here (cited in the docstrings): GF(2^128) is a field (multiplication by `E ≠ 0` is
  injective); N fixes the compared value before it knows Δ_B (the ordering argument of §4, "N has no
  choice after the challenge"); the event "E = 0 although some e_k ≠ 0" has probability ≤ n_s/2^128 over
  χ_s (a nonzero polynomial of degree < n_s has fewer than n_s roots).
-/
namespace Routstr.ConsistencyCheck

/-! ## 1. One AND gate -/

/-- The check bit `e_k` of `TWOPC-NODE-GARBLING.md` §4, over `Bool` (⊕ = `^^`, · = `&&`). -/
def eBit (mi mj mo t Pi Pj Po : Bool) : Bool :=
  mo ^^ t ^^ (Pi && mj) ^^ (Pj && mi) ^^ Po ^^ (Pi && Pj)

/-- **Per-gate soundness and completeness.** If N's product bit is honest (`t = λ_i ∧ λ_j`, what the
product check establishes up to ε_QS), then `e_k = 0` exactly when the wire values `z = Λ ⊕ λ` that C's
pointer bits encode satisfy `z_o = z_i ∧ z_j`. -/
theorem gate_check_iff (mi mj mo Pi Pj Po : Bool) :
    eBit mi mj mo (mi && mj) Pi Pj Po = false ↔
      (Po ^^ mo) = ((Pi ^^ mi) && (Pj ^^ mj)) := by
  revert mi mj mo Pi Pj Po; decide

/-- Necessity of the product check: with a wrong product bit, a correctly evaluated gate fails the
check, and a wrongly evaluated one passes. -/
example : eBit false false false true false false false = true ∧
    ((false ^^ false) = ((false ^^ false) && (false ^^ false))) := by decide
example : eBit false false false true false false true = false ∧
    ¬ ((true ^^ false) = ((false ^^ false) && (false ^^ false))) := by decide

/-! ## 2. The IT-MAC identity (any commutative ring) -/

section Ring
variable {R : Type} [Lean.Grind.CommRing R]

/-- One AND gate as C and N see it: `c` is χ^k, the `K`s are C's keys, the `M`s N's MACs, `l*` the masks
(as ring elements 0/1), `L*` C's pointer bits, `t` the product bit. -/
structure Gate (R : Type) where
  c : R
  Mi : R
  Mj : R
  Mo : R
  Mt : R
  li : R
  lj : R
  lo : R
  t : R
  Li : R
  Lj : R
  Lo : R

/-- C's key of a wire: `K = M + λ·Δ`. -/
def key (D M l : R) : R := M + l * D

/-- The ring value of `e_k`. -/
def eVal (g : Gate R) : R := g.lo + g.t + g.Li * g.lj + g.Lj * g.li + g.Lo + g.Li * g.Lj

/-- N's side of the check: `Σχ^k (M_o + M_t + Λ_i M_j + Λ_j M_i)`. -/
def macSide : List (Gate R) → R
  | [] => 0
  | g :: gs => g.c * (g.Mo + g.Mt + g.Li * g.Mj + g.Lj * g.Mi) + macSide gs

/-- C's side: `K_tot = Σχ^k (K_o + K_t + Λ_i K_j + Λ_j K_i) + Δ·Σχ^k (Λ_o + Λ_i Λ_j)`. -/
def keySide (D : R) : List (Gate R) → R
  | [] => 0
  | g :: gs =>
      g.c * (key D g.Mo g.lo + key D g.Mt g.t + g.Li * key D g.Mj g.lj + g.Lj * key D g.Mi g.li)
        + D * (g.c * (g.Lo + g.Li * g.Lj)) + keySide D gs

/-- `E = Σ χ^k e_k`. -/
def eSum : List (Gate R) → R
  | [] => 0
  | g :: gs => g.c * eVal g + eSum gs

/-- **The MAC identity.** C's side minus N's side is `Δ · E`, for every assignment of keys, masks,
product bits and pointer bits. So the test `macSide = keySide` is the test `Δ·E = 0`: it passes for an
honest evaluation (`E = 0`) whatever Δ is, and for a wrong one only when Δ·E hits the value N committed
to. (Over GF(2^128) `−` is `+`.) -/
theorem mac_identity (D : R) (gs : List (Gate R)) :
    keySide D gs - macSide gs = D * eSum gs := by
  induction gs with
  | nil => simp only [keySide, macSide, eSum]; grind
  | cons g gs ih =>
    simp only [keySide, macSide, eSum, key, eVal]
    grind

/-- Completeness: an honest evaluation (every `e_k = 0`) passes for every key Δ. -/
theorem honest_passes (D : R) (gs : List (Gate R)) (h : ∀ g ∈ gs, eVal g = 0) :
    keySide D gs = macSide gs := by
  have hE : eSum gs = 0 := by
    induction gs with
    | nil => rfl
    | cons g gs ih =>
      simp only [eSum]
      rw [h g (by simp), ih (fun g' hg' => h g' (by simp [hg']))]
      grind
  have := mac_identity D gs
  rw [hE] at this
  grind

/-- Bits as ring elements. -/
def bit (b : Bool) : R := if b then 1 else 0

/-- In characteristic 2, `+` on bits is XOR. -/
theorem bitsum_xor (h2 : (1 : R) + 1 = 0) (a b : Bool) :
    (bit (a ^^ b) : R) = bit a + bit b := by
  cases a <;> cases b <;> simp [bit] <;> grind

/-- `·` on bits is AND. -/
theorem bitsum_and (a b : Bool) : (bit (a && b) : R) = bit a * bit b := by
  cases a <;> cases b <;> simp [bit] <;> grind

/-- In characteristic 2 the ring value `eVal` of a gate whose fields are bits is the bit `eBit`. -/
theorem eVal_bits (h2 : (1 : R) + 1 = 0) (c Mi Mj Mo Mt : R) (mi mj mo t Pi Pj Po : Bool) :
    eVal ({ c, Mi, Mj, Mo, Mt, li := bit mi, lj := bit mj, lo := bit mo, t := bit t,
            Li := bit Pi, Lj := bit Pj, Lo := bit Po } : Gate R)
      = bit (eBit mi mj mo t Pi Pj Po) := by
  simp only [eVal, eBit, bitsum_xor h2, bitsum_and]

end Ring

/-! ## 3. Counting the keys that pass a wrong evaluation

The field GF(2^n) is modelled as the naturals below `2^n` with an abstract multiplication `mul`. The
hypothesis `hinj` is the field property (multiplication by a nonzero element is injective; GF(2^128)
with mpz2's irreducible modulus). The projection to the low `m` bits is `y % 2^m` (π of §4: rows and
`Y_N` travel as their low 64 bits). N's committed value `c` does not depend on Δ (§4, "N has no choice
after the challenge"); so the passing keys are the Δ with `π(Δ·E) = c`. -/

/-- Pigeonhole for a duplicate-free list of naturals below `n`. -/
theorem nodup_length_le (n : Nat) (l : List Nat) (hl : l.Nodup) (hb : ∀ x ∈ l, x < n) :
    l.length ≤ n := by
  induction n generalizing l with
  | zero =>
    cases l with
    | nil => simp
    | cons x xs => exact absurd (hb x (by simp)) (by omega)
  | succ n ih =>
    have hsub : ∀ x ∈ l.erase n, x < n := by
      intro x hx
      have hxl : x ∈ l := List.mem_of_mem_erase hx
      have hne : x ≠ n := by
        intro hxn
        subst hxn
        exact (List.Nodup.mem_erase_iff hl).mp hx |>.1 rfl
      have := hb x hxl
      omega
    have h1 := ih (l.erase n) (hl.erase n) hsub
    have h2 : (l.erase n).length ≥ l.length - 1 := by
      rw [List.length_erase]
      split <;> omega
    omega

/-- Injective maps preserve `Nodup`. -/
theorem nodup_map_of_inj {f : Nat → Nat} (l : List Nat) (hl : l.Nodup)
    (hf : ∀ a ∈ l, ∀ b ∈ l, f a = f b → a = b) : (l.map f).Nodup := by
  induction l with
  | nil => simp
  | cons x xs ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map] at *
    refine ⟨?_, ih hl.2 (fun a ha b hb h => hf a (by simp [ha]) b (by simp [hb]) h)⟩
    rintro ⟨y, hy, hxy⟩
    have := hf y (by simp [hy]) x (by simp) hxy
    subst this
    exact hl.1 hy

/-- **At most `2^(n-m)` keys pass.** For a nonzero `E` (`hinj`: multiplication by `E` is injective on
the field), every duplicate-free family of keys `Δ` that all satisfy `π(Δ·E) = c` has at most
`2^(n-m)` members. With the admissible keys being the `2^(n-1)` values with lsb 1 (mpz2 fixes lsb Δ = 1),
a uniform Δ passes with probability at most `2^(n-m) / 2^(n-1) = 2^(1-m)`: `2^-63` for `n = 128`,
`m = 64` (the bound of §4). -/
theorem passing_keys_le (n m : Nat) (hm : m ≤ n) (mul : Nat → Nat → Nat) (E c : Nat)
    (hrange : ∀ a, a < 2 ^ n → mul a E < 2 ^ n)
    (hinj : ∀ a b, a < 2 ^ n → b < 2 ^ n → mul a E = mul b E → a = b)
    (keys : List Nat) (hnd : keys.Nodup) (hk : ∀ Δ ∈ keys, Δ < 2 ^ n)
    (hpass : ∀ Δ ∈ keys, mul Δ E % 2 ^ m = c) :
    keys.length ≤ 2 ^ (n - m) := by
  -- Δ ↦ (Δ·E) / 2^m is injective on the passing keys (the low m bits are all c), and lands below 2^(n-m).
  let g : Nat → Nat := fun Δ => mul Δ E / 2 ^ m
  have hpow : 2 ^ n = 2 ^ (n - m) * 2 ^ m := by
    rw [← Nat.pow_add]; congr 1; omega
  have hmpos : 0 < 2 ^ m := Nat.two_pow_pos m
  have hginj : ∀ a ∈ keys, ∀ b ∈ keys, g a = g b → a = b := by
    intro a ha b hb hab
    apply hinj a b (hk a ha) (hk b hb)
    have e1 := Nat.div_add_mod (mul a E) (2 ^ m)
    have e2 := Nat.div_add_mod (mul b E) (2 ^ m)
    rw [hpass a ha] at e1
    rw [hpass b hb] at e2
    simp only [g] at hab
    rw [← e1, ← e2, hab]
  have hgb : ∀ x ∈ keys.map g, x < 2 ^ (n - m) := by
    intro x hx
    simp only [List.mem_map] at hx
    obtain ⟨Δ, hΔ, rfl⟩ := hx
    have := hrange Δ (hk Δ hΔ)
    rw [hpow] at this
    exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact this)
  have := nodup_length_le (2 ^ (n - m)) (keys.map g) (nodup_map_of_inj keys hnd hginj) hgb
  simpa using this

/-- The resulting probability: `2^(n-m)` passing keys among `2^(n-1)` admissible ones is
`2^(1-m)`; for the 64-bit rows over GF(2^128) that is exactly `2^-63` (stated multiplicatively:
`passing · 2^63 ≤ admissible`). -/
theorem two_pow_minus_63 : 2 ^ (128 - 64) * 2 ^ 63 = 2 ^ (128 - 1) := by decide

/-- A KOS leak of `c` bits of Δ_B (§4: "also when KOS leaked c bits of Δ_B; that leak goes unnoticed
with probability 2^-c"): conditioned on the leak, the admissible keys are `2^(127-c)`, of which at most
`2^64` pass; the joint probability `2^-c · 2^64 / 2^(127-c)` is again `2^-63`. Stated without
fractions: `2^64 · 2^63 = 2^c · 2^(127-c)` (numerator times `2^63` equals denominator). -/
theorem kos_leak_does_not_help (c : Nat) (hc : c ≤ 127) :
    2 ^ 64 * 2 ^ 63 = 2 ^ c * 2 ^ (127 - c) := by
  rw [← Nat.pow_add, ← Nat.pow_add]; congr 1; omega

/-! ## A concrete field: GF(2^8) with the AES modulus, 4-bit projection

A runnable cross-check of `passing_keys_le` on a real field (not part of the proof):
the largest number of keys with lsb 1 that pass for any `E ≠ 0` and any `c` is at most
`2^(8-4) = 16` out of 128 admissible ones (probability `2^-3 = 2^(1-4)`). -/

/-- Multiplication in GF(2^8) = GF(2)[x]/(x^8+x^4+x^3+x+1). -/
def gf8mulAux : Nat → Nat → Nat → Nat → Nat
  | 0, _, _, r => r
  | k + 1, a, b, r =>
    let r := if b % 2 == 1 then r ^^^ a else r
    let a' := (a * 2) % 256
    let a' := if a / 128 % 2 == 1 then a' ^^^ 0x1b else a'
    gf8mulAux k a' (b / 2) r

def gf8mul (a b : Nat) : Nat := gf8mulAux 8 a b 0

/-- max over E ≠ 0 and c < 16 of #{Δ odd : low4(Δ·E) = c}. -/
def gf8MaxPassing : Nat := Id.run do
  let mut best := 0
  for E in [1:256] do
    for c in [0:16] do
      let mut cnt := 0
      for Δ in [0:256] do
        if Δ % 2 == 1 && gf8mul Δ E % 16 == c then cnt := cnt + 1
      if cnt > best then best := cnt
  return best

/-- `#eval gf8MaxPassing` prints 16: the bound `2^(n-m)` is reached and not exceeded. -/
example : gf8mul 0x57 0x83 = 0xc1 := by decide  -- the FIPS-197 §4.2 example

end Routstr.ConsistencyCheck
