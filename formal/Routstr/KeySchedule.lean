/-
# The two-party TLS 1.3 key schedule `split-public-3`: who can learn what

Module of the routstr-confidential formalization (protocol v3).
Sources: `PROTOCOL-V3.md` §3.2, §4, §4.1, §5.2, §7, §10 (risk 7); `docs/TWOPC-DESIGN.md` (Goal, Idea,
Stages, Session flow, Security model, "Assumptions: both parties see IS_k", "The anchors", ECtF);
`docs/TWOPC-NODE-GARBLING.md` §2, §4; `paper/paper.md` §2 (P1, P2) and §4;
code: `crypto/twopc/src/circuits.rs` (`build_split`, `DIG_STAGE`, the digest blocks of `digest_blocks`),
`crypto/twopc/src/lib.rs` (`OutKind`: who gets which output), `crypto/cu-crypto/src/keyschedule.rs`.

Three parts.

* Part 1: a symbolic (Dolev–Yao) model of the key schedule. The 2PC is an ideal functionality that hands each
  party exactly its column of the table "Goal" of `TWOPC-DESIGN.md`. Theorems: N cannot derive C's traffic
  secrets, prompt or response (claim 1 / P2), C cannot derive `K_0`, `IV_0` or the API key (claim 7 / P1),
  even with extra records on the wire (risk 7) or an eavesdropper's view; the honest runs work; and the
  assumptions are load-bearing (equal inner digests, a leaked `OS_k`, C alone running the handshake,
  C colluding with N, a provider that reflects the key).
* Part 2: the commit-then-open key share (claim 7, §4.1) as a small game over an abstract additive group.
* Part 3: the arithmetic of the leakage bound (claim 3) and of the soundness bound (claim 2).

Lean core only. No `sorry`, no `axiom`.
-/

namespace Routstr.KeySchedule

/-! ## Part 1: symbolic model -/

/-- Public constants. `ivSha`: the SHA-256 initial chaining value. `salt`: the HS salt
`derived_es = Derive-Secret(HKDF-Extract(0,0), "derived", "")`, a public constant
(`circuits.rs`: `derived_es`). `zeros`: the 32 zero bytes, the IKM of the MS extraction. `thSH`, `thSF`:
the transcript hashes (public between C and N: N relays the flights and verifies them with `c_hs`, `s_hs`).
`emptyHash`: SHA256(""), context of "derived". `emptyCtx`: the empty context of "key", "iv",
"traffic upd". The `l…` constants are the HKDF labels (each including the output length of its
`HkdfLabel`, `circuits.rs:544-548`). `other n`: further public constants (any public byte string). -/
inductive Lbl where
  | ivSha | salt | zeros | thSH | thSF | emptyHash | emptyCtx
  | lcHs | lsHs | lDerived | lcAp | lsAp | lKey | lIv | lUpd
  | other (n : Nat)
  deriving DecidableEq, Repr

/-- Atoms that are not public constants. `xC`, `xN`: the additive shares of the ECDHE x-coordinate
(`Z = x_C + x_N mod p`, stage A1). `apiKey`: the provider credential (plaintext of the head record only,
§5.2 / §6.1). `prompt`, `response`: C's request content and U's answer. The rest are public values:
`usage` and `errHead` (what C discloses through π_C3S / π_WIN, §5.4, §7), `headTpl` (the public head
template that π_NK covers), `keyUpdMsg` (the KeyUpdate N writes after the head), `srvFlight` (U's
EncryptedExtensions, Certificate, CertificateVerify, Finished: public certificate data), `cFin` (C's
Finished, a function of `c_hs` and `thSF`; modelled as a public atom, which only gives N more). -/
inductive Atom where
  | xC | xN | apiKey | prompt | response
  | usage | errHead | headTpl | keyUpdMsg | srvFlight | cFin
  deriving DecidableEq, Repr

/-- Terms. Every constructor is free (injective, pairwise distinct): this is the symbolic idealization of
the primitives (see `Assumptions` below).

* `f c b`: the SHA-256 compression function, chaining value `c`, message block `b`.
* `ipad k`, `opad k`: the 64-byte HMAC key block `k ⊕ ipad`, `k ⊕ opad` (XOR with a public constant:
  invertible, rules `unIpad`, `unOpad`).
* `pad d`: the outer HMAC message block `d ‖ 0x80 ‖ 0… ‖ len` (invertible).
* `blk l c`: the inner HKDF-Expand-Label block (`HkdfLabel(len, "tls13 " ‖ label, context) ‖ 0x01`, padded),
  label `l`, context `c` (invertible: both parts can be read off).
* `sha t`: the full SHA-256 hash of `t` (the anchors `h1`, `h2`, `hk`; one-way).
* `add a b`: the field addition `a + b mod p` of the two shares (rules `addL`, `addR`: subtraction).
* `pair a b`: concatenation.
* `enc k iv n m`: the AES-128-GCM record with key `k`, static IV `iv`, sequence number `n`, plaintext `m`.

Truncation (`K_0` is the first 16 bytes of its HKDF output, `IV_0` the first 12) is abstracted away: a
party who learns a term learns the whole untruncated output. That only gives the adversary more, so
non-derivability results are conservative. -/
inductive Term where
  | lit (l : Lbl)
  | atom (a : Atom)
  | f (c b : Term)
  | ipad (k : Term)
  | opad (k : Term)
  | pad (d : Term)
  | blk (l c : Term)
  | sha (t : Term)
  | add (a b : Term)
  | pair (a b : Term)
  | enc (k iv : Term) (n : Nat) (m : Term)
  deriving DecidableEq, Repr

open Term

/-! ### Split HMAC and the key schedule (`TWOPC-DESIGN.md`, Idea and Stages; `circuits.rs:build_split`) -/

/-- `IS_k = f(IV, k ⊕ ipad)`: the inner pad state. Public for the four secret keys (stage outputs). -/
def IS (k : Term) : Term := f (lit .ivSha) (ipad k)
/-- `OS_k = f(IV, k ⊕ opad)`: the outer pad state. Never leaves the circuit. -/
def OS (k : Term) : Term := f (lit .ivSha) (opad k)
/-- The inner digest `f(IS_k, m)`, computed by both parties in the clear for the public messages. -/
def inner (k m : Term) : Term := f (IS k) m
/-- `HMAC(k, m) = f(OS_k, pad(f(IS_k, m)))` for a one-block message (every HMAC of the schedule). -/
def hmac (k m : Term) : Term := f (OS k) (pad (inner k m))

/-- The nine inner-digest messages, in the order of `circuits.rs` `dig[0..9]` / `DIG_STAGE`:
`d_c, d_s, d_der` (under `IS_HS`), `d_0` (under `IS_dHS`), `d_c0, d_s0` (under `IS_MS`),
`d_key, d_iv, d_upd` (under `IS_c0`). -/
inductive Slot where
  | dc | ds | dder | d0 | dc0 | ds0 | dkey | div | dupd
  deriving DecidableEq, Repr

/-- The honest messages (`circuits.rs:540-548`, `digest_blocks`; `cu-crypto/src/keyschedule.rs`). -/
def honest : Slot → Term
  | .dc => blk (lit .lcHs) (lit .thSH)
  | .ds => blk (lit .lsHs) (lit .thSH)
  | .dder => blk (lit .lDerived) (lit .emptyHash)
  | .d0 => lit .zeros
  | .dc0 => blk (lit .lcAp) (lit .thSF)
  | .ds0 => blk (lit .lsAp) (lit .thSF)
  | .dkey => blk (lit .lKey) (lit .emptyCtx)
  | .div => blk (lit .lIv) (lit .emptyCtx)
  | .dupd => blk (lit .lUpd) (lit .emptyCtx)

/- The schedule as a function of the message assignment `M`; `M = honest` is the protocol. Other `M`
model a collision of inner digests (assumption (3) of §4) by making two slots' messages equal. -/
section Sched
variable (M : Slot → Term)

/-- `Z = x_C + x_N mod p` (stage A1; the circuit adds `x_C' = x_C + δ` and `ρ`, which is the same sum,
§4.1 "N's circuit input"). -/
def Z : Term := add (atom .xC) (atom .xN)
/-- `HS = HMAC(salt, Z)`, the one HMAC with a secret message, whole in the circuit (stage A1). -/
def HS : Term := hmac (lit .salt) Z
def cHS : Term := hmac HS (M .dc)
def sHS : Term := hmac HS (M .ds)
/-- The derived secret `dHS = Derive-Secret(HS, "derived", "")`. -/
def dHS : Term := hmac HS (M .dder)
/-- `MS = HKDF-Extract(dHS, 0^32) = HMAC(dHS, 0^32)`. -/
def MS : Term := hmac (dHS M) (M .d0)
def cAP0 : Term := hmac (MS M) (M .dc0)
def sAP0 : Term := hmac (MS M) (M .ds0)
/-- `K_0`, `IV_0`, `c_ap_1` from `c_ap_0` (stage B2) use the slots `dkey`, `div`, `dupd`. -/
def K0 : Term := hmac (cAP0 M) (M .dkey)
def IV0 : Term := hmac (cAP0 M) (M .div)
def cAP1 : Term := hmac (cAP0 M) (M .dupd)
/-- Anchors (stage B2, public): `h1 = SHA256(c_ap_1)`, `h2 = SHA256(s_ap_0)`, `hk = SHA256(K_0 ‖ IV_0)`. -/
def h1 : Term := sha (cAP1 M)
def h2 : Term := sha (sAP0 M)
def hk : Term := sha (pair (K0 M) (IV0 M))
end Sched

/-- Record key and IV of a traffic secret that a party holds in the clear (RFC 8446 §7.3), computed
outside the circuit by the party that holds the secret (C for `c_ap_1`, `s_ap_0`; both for
`c_hs`, `s_hs`). Same labels as `K_0`, `IV_0`, which are exactly `rkey c_ap_0`, `riv c_ap_0`. -/
def rkey (s : Term) : Term := hmac s (honest .dkey)
def riv (s : Term) : Term := hmac s (honest .div)

theorem K0_is_rkey : K0 honest = rkey (cAP0 honest) := rfl
theorem IV0_is_riv : IV0 honest = riv (cAP0 honest) := rfl

/-! ### The wire (everything N relays) -/

section Wire
variable (M : Slot → Term)
/-- U's handshake flight under `s_hs` (N decrypts it to verify it, §3.2). -/
def srvFlightRec : Term := enc (rkey (sHS M)) (riv (sHS M)) 0 (atom .srvFlight)
/-- C's Finished under `c_hs`. -/
def cFinRec : Term := enc (rkey (cHS M)) (riv (cHS M)) 0 (atom .cFin)
/-- The connection head (§5.2, §6.1): one record under `K_0`, `IV_0`, the public template and the key. -/
def headRec : Term := enc (K0 M) (IV0 M) 0 (pair (atom .headTpl) (atom .apiKey))
/-- The KeyUpdate N writes in the same write (epoch 0, sequence 1). -/
def kuRec : Term := enc (K0 M) (IV0 M) 1 (atom .keyUpdMsg)
/-- C's request record under `c_ap_1` (epoch 1, PROTOCOL-V3 §5.1; `TWOPC-DESIGN.md` Epochs). -/
def reqRec : Term := enc (rkey (cAP1 M)) (riv (cAP1 M)) 0 (atom .prompt)
/-- U's response record under `s_ap_0`: the answer and the usage event that C later discloses. -/
def respRec : Term := enc (rkey (sAP0 M)) (riv (sAP0 M)) 0 (pair (atom .response) (atom .usage))
def wire : List Term := [srvFlightRec M, cFinRec M, headRec M, kuRec M, reqRec M, respRec M]
end Wire

/-- Public atoms: what π_WIN / π_C3S disclose (`usage`, `errHead`: public bytes chosen by the grammar of
§5.4, never the prompt or the response) and public protocol data. -/
def publicAtoms : List Term :=
  [atom .usage, atom .errHead, atom .headTpl, atom .keyUpdMsg, atom .srvFlight, atom .cFin]

/-- **The ideal 2PC functionality** (the column of each party in `TWOPC-DESIGN.md`, "Goal";
`lib.rs`/`circuits.rs` `OutKind`): public outputs `IS_HS`, `c_hs`, `s_hs`, `IS_dHS`, `IS_MS`, `IS_c0`,
`h1`, `h2`, `hk` to both; `s_ap_0`, `c_ap_1` (`ToC`) to C; `K_0 ‖ IV_0` (`ToN`) to N. Each party keeps
its own additive share. That the real `split-public-3` realizes this functionality (no party learns more
than its column, up to the 3-bit selective-failure leak) is what claims 2, 3, 5 and 6 of
`docs/SECURITY-CLAIMS.md` argue (not prove); this model takes it as given. -/
def publicOutputs (M : Slot → Term) : List Term :=
  [IS HS, cHS M, sHS M, IS (dHS M), IS (MS M), IS (cAP0 M), h1 M, h2 M, hk M]

def outC (M : Slot → Term) : List Term := atom .xC :: sAP0 M :: cAP1 M :: publicOutputs M
def outN (M : Slot → Term) : List Term := atom .xN :: K0 M :: IV0 M :: publicOutputs M

/-- C's initial knowledge: its 2PC outputs and share, its prompt, every record on the wire, the public
data. -/
def knowC (M : Slot → Term) : List Term := atom .prompt :: outC M ++ wire M ++ publicAtoms
/-- N's initial knowledge: its 2PC outputs and share, the API key, every record it relays, the public
data (including what C discloses). -/
def knowN (M : Slot → Term) : List Term := atom .apiKey :: outN M ++ wire M ++ publicAtoms

/-! ### Deduction -/

/-- Dolev–Yao deduction: a party knowing the terms `K` can build any term with any constructor
(composition; `lit` constants are public), invert the invertible encodings (`ipad`, `opad`, `pad`,
`blk`, `pair`), subtract a known share from a sum, and decrypt a record given its key and IV. There is
no rule that inverts `f` or `sha` (one-wayness) and none that decrypts without the key. -/
inductive Derives (K : List Term) : Term → Prop where
  | know {t} : t ∈ K → Derives K t
  | lit (l) : Derives K (lit l)
  | f {a b} : Derives K a → Derives K b → Derives K (f a b)
  | ipad {a} : Derives K a → Derives K (ipad a)
  | opad {a} : Derives K a → Derives K (opad a)
  | pad {a} : Derives K a → Derives K (pad a)
  | blk {a b} : Derives K a → Derives K b → Derives K (blk a b)
  | sha {a} : Derives K a → Derives K (sha a)
  | add {a b} : Derives K a → Derives K b → Derives K (add a b)
  | pair {a b} : Derives K a → Derives K b → Derives K (pair a b)
  | enc {k iv m} (n) : Derives K k → Derives K iv → Derives K m → Derives K (enc k iv n m)
  | unIpad {a} : Derives K (ipad a) → Derives K a
  | unOpad {a} : Derives K (opad a) → Derives K a
  | unPad {a} : Derives K (pad a) → Derives K a
  | blkL {a b} : Derives K (blk a b) → Derives K a
  | blkR {a b} : Derives K (blk a b) → Derives K b
  | fst {a b} : Derives K (pair a b) → Derives K a
  | snd {a b} : Derives K (pair a b) → Derives K b
  | addL {a b} : Derives K (add a b) → Derives K a → Derives K b
  | addR {a b} : Derives K (add a b) → Derives K b → Derives K a
  | dec {k iv n m} : Derives K (enc k iv n m) → Derives K k → Derives K iv → Derives K m

/-! ### The invariant (non-derivability by a closed predicate)

`good opq A t`: `t` is either "opaque known" (`opq t`: a term the party holds without being able to
build it, e.g. a public `IS_k`) or built by constructors from good parts, with the atoms allowed by `A`.
`decompOK` says that decomposing an opaque term yields only good parts. If every known term is good and
every opaque term decomposes well, every derivable term is good (`inv_sound`). -/

section Inv
variable (opq : Term → Bool) (A : Atom → Bool)

def good : Term → Bool
  | .lit _ => true
  | .atom a => opq (.atom a) || A a
  | .f a b => opq (.f a b) || (good a && good b)
  | .ipad a => opq (.ipad a) || good a
  | .opad a => opq (.opad a) || good a
  | .pad a => opq (.pad a) || good a
  | .blk a b => opq (.blk a b) || (good a && good b)
  | .sha a => opq (.sha a) || good a
  | .add a b => opq (.add a b) || (good a && good b)
  | .pair a b => opq (.pair a b) || (good a && good b)
  | .enc k iv n m => opq (.enc k iv n m) || (good k && good iv && good m)

def decompOK : Term → Bool
  | .ipad a | .opad a | .pad a => good opq A a
  | .blk a b | .pair a b => good opq A a && good opq A b
  | .add a b => (!good opq A a || good opq A b) && (!good opq A b || good opq A a)
  | .enc k iv _ m => !(good opq A k && good opq A iv) || good opq A m
  | _ => true
end Inv

theorem good_of_opq {opq A t} (h : opq t = true) : good opq A t = true := by
  cases t <;> simp [good, h]

/-- **Soundness of the invariant.** If every opaque term decomposes into good parts and every term of
`K` is good, then every term derivable from `K` is good. Hence a term that is not good is not derivable. -/
theorem inv_sound {opq A} (hok : ∀ t, opq t = true → decompOK opq A t = true)
    {K : List Term} (hK : ∀ t ∈ K, good opq A t = true) {t : Term} (h : Derives K t) :
    good opq A t = true := by
  induction h with
  | know h => exact hK _ h
  | lit => rfl
  | f _ _ ha hb => simp [good, ha, hb]
  | ipad _ ha | opad _ ha | pad _ ha | sha _ ha => simp [good, ha]
  | blk _ _ ha hb | add _ _ ha hb | pair _ _ ha hb => simp [good, ha, hb]
  | enc _ _ _ _ hk hiv hm => simp [good, hk, hiv, hm]
  | @unIpad a _ ih =>
    simp only [good, Bool.or_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simpa [decompOK] using this
    · exact h
  | @unOpad a _ ih =>
    simp only [good, Bool.or_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simpa [decompOK] using this
    · exact h
  | @unPad a _ ih =>
    simp only [good, Bool.or_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simpa [decompOK] using this
    · exact h
  | @blkL a b _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simp [decompOK] at this; exact this.1
    · exact h.1
  | @blkR a b _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simp [decompOK] at this; exact this.2
    · exact h.2
  | @fst a b _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simp [decompOK] at this; exact this.1
    · exact h.1
  | @snd a b _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h; simp [decompOK] at this; exact this.2
    · exact h.2
  | @addL a b _ _ ih ia =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h
      simp only [decompOK, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at this
      rcases this.1 with h' | h'
      · rw [ia] at h'; cases h'
      · exact h'
    · exact h.2
  | @addR a b _ _ ih ib =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h
      simp only [decompOK, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at this
      rcases this.2 with h' | h'
      · rw [ib] at h'; cases h'
      · exact h'
    · exact h.1
  | @dec k iv n m _ _ _ ih ik iiv =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih
    rcases ih with h | h
    · have := hok _ h
      simp only [decompOK, Bool.or_eq_true, Bool.not_eq_true'] at this
      rcases this with h' | h'
      · rw [ik, iiv] at h'; cases h'
      · exact h'
    · exact h.2

/-- Corollary used by every secrecy theorem. -/
theorem not_derives_of_not_good {opq A} (hok : ∀ t, opq t = true → decompOK opq A t = true)
    {K : List Term} (hK : ∀ t ∈ K, good opq A t = true) {s : Term} (hs : good opq A s = false) :
    ¬ Derives K s := by
  intro h; have := inv_sound hok hK h; rw [hs] at this; cases this

/-- A record under key `k`, IV `iv`, any sequence number, any plaintext. -/
def recUnder (k iv : Term) : Term → Bool
  | .enc k' iv' _ _ => decide (k' = k) && decide (iv' = iv)
  | _ => false

theorem recUnder_eq {k iv t} (h : recUnder k iv t = true) : ∃ n m, t = enc k iv n m := by
  cases t <;> simp [recUnder] at h
  next k' iv' n m => exact ⟨n, m, by rw [h.1, h.2]⟩

/-- Decomposition of a record under a key the party does not have is always fine. -/
theorem decompOK_rec {opq A k iv n m} (hk : good opq A k = false) :
    decompOK opq A (enc k iv n m) = true := by
  simp [decompOK, hk]

/-! ### N's view (claim 1, P2) -/

abbrev H := honest

/-- Opaque terms N holds: its 2PC outputs and every record under a key it does not hold. The record
classes are **all** records under `c_hs`/`s_hs`-independent keys of C and U: any record under
`c_ap_1`'s or `s_ap_0`'s key, with any sequence number and any plaintext (C's prompt in any
fragmentation, U's answer to any request, including one N injected, risk 7). -/
def opqN (t : Term) : Bool :=
  decide (t ∈ outN H) || recUnder (rkey (cAP1 H)) (riv (cAP1 H)) t
    || recUnder (rkey (sAP0 H)) (riv (sAP0 H)) t

/-- N's allowed atoms: its share, the API key and the public atoms. -/
def atomsN : Atom → Bool
  | .xN | .apiKey | .usage | .errHead | .headTpl | .keyUpdMsg | .srvFlight | .cFin => true
  | .xC | .prompt | .response => false

theorem rkey_cAP1_bad_N : good opqN atomsN (rkey (cAP1 H)) = false := by decide
theorem rkey_sAP0_bad_N : good opqN atomsN (rkey (sAP0 H)) = false := by decide

theorem outN_decomp : (outN H).all (decompOK opqN atomsN) = true := by decide

theorem okN : ∀ t, opqN t = true → decompOK opqN atomsN t = true := by
  intro t h
  simp only [opqN, Bool.or_eq_true, decide_eq_true_eq] at h
  rcases h with (h | h) | h
  · exact List.all_eq_true.mp outN_decomp t h
  · obtain ⟨n, m, rfl⟩ := recUnder_eq h; exact decompOK_rec rkey_cAP1_bad_N
  · obtain ⟨n, m, rfl⟩ := recUnder_eq h; exact decompOK_rec rkey_sAP0_bad_N

theorem knowN_good : (knowN H).all (good opqN atomsN) = true := by decide

/-- The secrets of C, of the joint schedule and of the circuit, none of which N may derive. -/
def secretsVsN : List Term :=
  [cAP1 H, sAP0 H, atom .prompt, atom .response, Z, HS, MS H, dHS H, cAP0 H, atom .xC,
   OS HS, OS (dHS H), OS (MS H), OS (cAP0 H), rkey (cAP1 H), riv (cAP1 H), rkey (sAP0 H),
   riv (sAP0 H)]

theorem secretsVsN_bad : secretsVsN.all (fun s => !good opqN atomsN s) = true := by decide

/-- **Claim 1 / P2 (in the model).** With the ideal 2PC of `TWOPC-DESIGN.md` "Goal", N, which knows its
share `x_N`, `K_0`, `IV_0`, the API key, every public stage output (`IS_HS`, `IS_dHS`, `IS_MS`,
`IS_c0`, `c_hs`, `s_hs`, `h1`, `h2`, `hk`), every record on the wire and every disclosed public value,
derives none of: `c_ap_1`, `s_ap_0`, the prompt, the response, `Z`, `HS`, `dHS`, `MS`, `c_ap_0`, `x_C`,
any `OS_k`, the record keys and IVs of `c_ap_1` and `s_ap_0`.
Covers SECURITY-CLAIMS claim 1 and claim 4 (public `IS_k` reveals no output that is not N's), §4;
assumptions: free constructors (`f`, `sha` one-way, `f` injective on the distinct digest messages,
AEAD secure), the ideal 2PC (claims 2, 3, 5, 6). -/
theorem N_cannot_derive (s : Term) (hs : s ∈ secretsVsN) : ¬ Derives (knowN H) s := by
  apply not_derives_of_not_good okN (List.all_eq_true.mp knowN_good)
  have := List.all_eq_true.mp secretsVsN_bad s hs
  simpa using this

/-- **Risk 7 (§10) and "every byte on the wire".** Give N, besides its knowledge, any further terms that
are either (a) records or other terms N can compose itself (more epoch-0 records under `K_0`, HEADERS
that move the HPACK entry, a different body in framing "1.1"), or (b) any record under the keys of
`c_ap_1` or `s_ap_0` with any plaintext (U's answers to N's injected requests, any of C's records).
N still derives neither `c_ap_1` nor `s_ap_0` nor the prompt nor the response nor the API key's
protection is affected. Risk 7's "it cannot reveal the prompt" holds in the model. -/
theorem N_extra_records (extra : List Term)
    (hx : ∀ e ∈ extra, Derives (knowN H) e ∨ recUnder (rkey (cAP1 H)) (riv (cAP1 H)) e = true
      ∨ recUnder (rkey (sAP0 H)) (riv (sAP0 H)) e = true)
    (s : Term) (hs : s ∈ secretsVsN) : ¬ Derives (extra ++ knowN H) s := by
  apply not_derives_of_not_good okN
  · intro t ht
    rcases List.mem_append.mp ht with h | h
    · rcases hx t h with d | r | r
      · exact inv_sound okN (List.all_eq_true.mp knowN_good) d
      · exact good_of_opq (by simp [opqN, r])
      · exact good_of_opq (by simp [opqN, r])
    · exact List.all_eq_true.mp knowN_good t h
  · have := List.all_eq_true.mp secretsVsN_bad s hs
    simpa using this

/-! ### C's view (claim 7, P1) -/

/-- Opaque terms C holds: its 2PC outputs and every record under `K_0`, `IV_0` with any plaintext and
any sequence number (the head, the KeyUpdate, and any further epoch-0 record N writes). -/
def opqC (t : Term) : Bool :=
  decide (t ∈ outC H) || recUnder (K0 H) (IV0 H) t

def atomsC : Atom → Bool
  | .xC | .prompt | .response | .usage | .errHead | .headTpl | .keyUpdMsg | .srvFlight | .cFin => true
  | .xN | .apiKey => false

theorem K0_bad_C : good opqC atomsC (K0 H) = false := by decide

theorem outC_decomp : (outC H).all (decompOK opqC atomsC) = true := by decide

theorem okC : ∀ t, opqC t = true → decompOK opqC atomsC t = true := by
  intro t h
  simp only [opqC, Bool.or_eq_true, decide_eq_true_eq] at h
  rcases h with h | h
  · exact List.all_eq_true.mp outC_decomp t h
  · obtain ⟨n, m, rfl⟩ := recUnder_eq h; exact decompOK_rec K0_bad_C

theorem knowC_good : (knowC H).all (good opqC atomsC) = true := by decide

def secretsVsC : List Term :=
  [K0 H, IV0 H, atom .apiKey, cAP0 H, Z, HS, dHS H, MS H, atom .xN,
   OS HS, OS (dHS H), OS (MS H), OS (cAP0 H)]

theorem secretsVsC_bad : secretsVsC.all (fun s => !good opqC atomsC s) = true := by decide

/-- **Claim 7 / P1 (in the model).** C, which knows its share, `s_ap_0`, `c_ap_1`, every public stage
output (`IS_c0` included), every record on the wire (the head record with the key, under `K_0`) and the
public data, derives none of `K_0`, `IV_0`, the API key, `c_ap_0`, `Z`, `HS`, `dHS`, `MS`, `x_N`, any
`OS_k`. Since C's knowledge already contains every record N sends to U, this is also P1's "even if it
sees every byte N sends to U", i.e. C colluding with an eavesdropper (`C_and_eve_cannot`).
Same assumptions as `N_cannot_derive`. -/
theorem C_cannot_derive (s : Term) (hs : s ∈ secretsVsC) : ¬ Derives (knowC H) s := by
  apply not_derives_of_not_good okC (List.all_eq_true.mp knowC_good)
  have := List.all_eq_true.mp secretsVsC_bad s hs
  simpa using this

/-- **P1 with extra epoch-0 records and an eavesdropper.** Give C, besides its knowledge, everything an
eavesdropper between N and U sees (the wire, again) and any number of further records under `K_0` with
any plaintext (N may write more, risk 7; each may carry the key again), and any term C composes. C still
derives neither `K_0`, `IV_0` nor the API key. -/
theorem C_and_eve_cannot (extra : List Term)
    (hx : ∀ e ∈ extra, Derives (knowC H) e ∨ recUnder (K0 H) (IV0 H) e = true)
    (s : Term) (hs : s ∈ secretsVsC) : ¬ Derives (extra ++ wire H ++ knowC H) s := by
  apply not_derives_of_not_good okC
  · intro t ht
    simp only [List.mem_append] at ht
    rcases ht with (h | h) | h
    · rcases hx t h with d | r
      · exact inv_sound okC (List.all_eq_true.mp knowC_good) d
      · exact good_of_opq (by simp [opqC, r])
    · exact List.all_eq_true.mp knowC_good t (by simp [knowC, h])
    · exact List.all_eq_true.mp knowC_good t h
  · have := List.all_eq_true.mp secretsVsC_bad s hs
    simpa using this

/-! ### Positive checks (non-vacuity): synthesis -/

/-- Synthesis by composition only (a decision procedure for the composition fragment). -/
def synth (K : List Term) : Term → Bool
  | .lit _ => true
  | .atom a => decide (Term.atom a ∈ K)
  | .f a b => decide (Term.f a b ∈ K) || (synth K a && synth K b)
  | .ipad a => decide (Term.ipad a ∈ K) || synth K a
  | .opad a => decide (Term.opad a ∈ K) || synth K a
  | .pad a => decide (Term.pad a ∈ K) || synth K a
  | .blk a b => decide (Term.blk a b ∈ K) || (synth K a && synth K b)
  | .sha a => decide (Term.sha a ∈ K) || synth K a
  | .add a b => decide (Term.add a b ∈ K) || (synth K a && synth K b)
  | .pair a b => decide (Term.pair a b ∈ K) || (synth K a && synth K b)
  | .enc k iv n m => decide (Term.enc k iv n m ∈ K) || (synth K k && synth K iv && synth K m)

theorem synth_sound {K : List Term} : ∀ {t}, synth K t = true → Derives K t := by
  intro t h
  induction t with
  | lit l => exact .lit l
  | atom a => exact .know (by simpa [synth] using h)
  | f a b iha ihb =>
    simp only [synth, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .f (iha h.1) (ihb h.2)
  | ipad a ih =>
    simp only [synth, Bool.or_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .ipad (ih h)
  | opad a ih =>
    simp only [synth, Bool.or_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .opad (ih h)
  | pad a ih =>
    simp only [synth, Bool.or_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .pad (ih h)
  | blk a b iha ihb =>
    simp only [synth, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .blk (iha h.1) (ihb h.2)
  | sha a ih =>
    simp only [synth, Bool.or_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .sha (ih h)
  | add a b iha ihb =>
    simp only [synth, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .add (iha h.1) (ihb h.2)
  | pair a b iha ihb =>
    simp only [synth, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .pair (iha h.1) (ihb h.2)
  | enc k iv n m ihk ihiv ihm =>
    simp only [synth, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with h | h
    · exact .know h
    · exact .enc n (ihk h.1.1) (ihiv h.1.2) (ihm h.2)

/-- Decrypt a record on `K` whose key and IV are synthesizable. -/
theorem derive_dec {K : List Term} {k iv n m} (hr : enc k iv n m ∈ K)
    (hk : synth K k = true) (hiv : synth K iv = true) : Derives K m :=
  .dec (.know hr) (synth_sound hk) (synth_sound hiv)

/-- **Non-vacuity, C.** C derives its record keys, reads U's response, and checks the anchors `h1`, `h2`
against its own secrets (the anchors it got from the 2PC equal `sha` of what it holds). -/
theorem C_reads_response : Derives (knowC H) (atom .response) :=
  .fst (derive_dec (by decide : respRec H ∈ knowC H) (by decide) (by decide))
theorem C_builds_request : Derives (knowC H) (reqRec H) := synth_sound (by decide)
theorem C_checks_anchors : synth (knowC H) (h1 H) = true ∧ synth (knowC H) (h2 H) = true ∧
    h1 H = sha (cAP1 H) ∧ h2 H = sha (sAP0 H) := by decide
/-- C can also read the handshake flight (it has `s_hs`). -/
theorem C_reads_flight : Derives (knowC H) (atom .srvFlight) :=
  derive_dec (by decide : srvFlightRec H ∈ knowC H) (by decide) (by decide)

/-- **Non-vacuity, N.** N builds the head record (π_NK's witness `K_0 ‖ IV_0` and the key), checks `hk`,
verifies U's flight with `s_hs`, and reads the usage C disclosed. -/
theorem N_builds_head : synth (knowN H) (headRec H) = true ∧ synth (knowN H) (hk H) = true := by decide
theorem N_reads_flight : Derives (knowN H) (atom .srvFlight) :=
  derive_dec (by decide : srvFlightRec H ∈ knowN H) (by decide) (by decide)
theorem N_has_usage : Derives (knowN H) (atom .usage) := .know (by decide)

/-- Consistency of the honest outputs: `K_0` and `IV_0` are the record key and IV of `c_ap_0`,
`c_ap_1` is the KeyUpdate of `c_ap_0` (RFC 8446 §7.2), and the C-side and N-side views of the public
outputs are the same list. -/
theorem honest_consistent :
    K0 H = rkey (cAP0 H) ∧ IV0 H = riv (cAP0 H) ∧ cAP1 H = hmac (cAP0 H) (blk (lit .lUpd) (lit .emptyCtx))
    ∧ (outC H).drop 3 = (outN H).drop 3 := ⟨rfl, rfl, rfl, rfl⟩

/-! ### Assumption (3): distinct inner digests under one key -/

/-- The key each slot's digest is computed under. -/
def slotKey : Slot → Nat
  | .dc | .ds | .dder => 0   -- IS_HS
  | .d0 => 1                 -- IS_dHS
  | .dc0 | .ds0 => 2         -- IS_MS
  | .dkey | .div | .dupd => 3  -- IS_c0

def allSlots : List Slot := [.dc, .ds, .dder, .d0, .dc0, .ds0, .dkey, .div, .dupd]

/-- **Assumption (3) holds for the honest messages, as stated in §4:** messages under one key are
pairwise different (they differ in their fixed labels). With `f` injective (free constructor) the
inner digests are then pairwise different. The spec's justification is exactly this plus collision
resistance of `f` under a known chaining value. -/
theorem honest_distinct :
    ∀ a ∈ allSlots, ∀ b ∈ allSlots, slotKey a = slotKey b → honest a = honest b → a = b := by decide

/-- Identify the message of slot `t` with that of slot `s`: the symbolic form of an inner-digest
collision `f(IS_k, m_s) = f(IS_k, m_t)`. -/
def collide (s t : Slot) : Slot → Term := fun x => if x = t then honest s else honest x

/-- **Necessity of assumption (3), B1** (`TWOPC-DESIGN.md` Assumptions (3): "d_c0 = d_s0 would make
c_ap_0 = s_ap_0, which C holds, and give C K_0"). If the digests of "c ap traffic" and
"s ap traffic" coincide, C derives `K_0` and reads the API key from the head record: P1 fails. -/
theorem collision_B1_breaks_P1 : Derives (knowC (collide .dc0 .ds0)) (atom .apiKey) :=
  .snd (derive_dec (by decide : headRec (collide .dc0 .ds0) ∈ knowC (collide .dc0 .ds0))
    (by decide) (by decide))

/-- **Necessity of assumption (3), A2.** If the "derived" digest equals `d_c` (the `c_hs` message),
the derived secret equals `c_hs`, which N holds: N derives `MS`, `c_ap_1`, `s_ap_0` and reads the
prompt and the response: P2 fails. -/
theorem collision_A2_breaks_P2 :
    Derives (knowN (collide .dc .dder)) (atom .prompt) ∧
    Derives (knowN (collide .dc .dder)) (atom .response) :=
  ⟨derive_dec (by decide : reqRec (collide .dc .dder) ∈ knowN (collide .dc .dder)) (by decide)
      (by decide),
   .fst (derive_dec (by decide : respRec (collide .dc .dder) ∈ knowN (collide .dc .dder))
      (by decide) (by decide))⟩

/-- The same with `d_s`: C holds `s_hs` too, so C would get `MS` and then `K_0` and the key. -/
theorem collision_A2s_breaks_P1 : Derives (knowC (collide .ds .dder)) (atom .apiKey) :=
  .snd (derive_dec (by decide : headRec (collide .ds .dder) ∈ knowC (collide .ds .dder))
    (by decide) (by decide))

/-- **Necessity of assumption (3), B2** (not among the examples the spec gives, covered by its general
statement): if `d_upd = d_key`, then `c_ap_1 = K_0` (untruncated), which C holds. In the model C then
has `K_0`; with the (public) head template as known plaintext, AES under a known key also yields the
counter blocks and so `IV_0` (outside this symbolic model). -/
theorem collision_B2_gives_K0 : Derives (knowC (collide .dkey .dupd)) (K0 (collide .dkey .dupd)) :=
  synth_sound (by decide)

/-- **Public `IS_k` is harmless only because `OS_k` stays hidden.** Give N `OS_MS` and it derives
`s_ap_0` and `c_ap_0`, then `c_ap_1`, and reads prompt and response. -/
theorem OS_leak_breaks_P2 :
    Derives (OS (MS H) :: knowN H) (atom .prompt) ∧ Derives (OS (MS H) :: knowN H) (atom .response) :=
  ⟨derive_dec (by decide : reqRec H ∈ OS (MS H) :: knowN H) (by decide) (by decide),
   .fst (derive_dec (by decide : respRec H ∈ OS (MS H) :: knowN H) (by decide) (by decide))⟩

/-- Likewise `OS_c0` given to C yields `K_0` and the key. -/
theorem OS_leak_breaks_P1 : Derives (OS (cAP0 H) :: knowC H) (atom .apiKey) :=
  .snd (derive_dec (by decide : headRec H ∈ OS (cAP0 H) :: knowC H) (by decide) (by decide))

/-! ### Why two parties: collusion and the single-party handshake (`TWOPC-DESIGN.md`, Goal) -/

/-- **C running the handshake alone breaks P1.** If C knew `Z` (it ran ECDHE alone, or, Part 2, it chose
the joint key share as a point whose scalar it knows), it derives `K_0` and reads the key from the head
record it sees. This is the attack the 2PC exists to prevent. -/
theorem C_alone_breaks_P1 : Derives (Z :: knowC H) (atom .apiKey) :=
  .snd (derive_dec (by decide : headRec H ∈ Z :: knowC H) (by decide) (by decide))

/-- **C colluding with N** (the non-collusion assumption): their joint knowledge yields `Z`, `c_ap_0`,
every `OS_k` and the key. Expected; the protocol protects each party against the other only. -/
theorem C_and_N_collude :
    Derives (knowC H ++ knowN H) Z ∧ Derives (knowC H ++ knowN H) (cAP0 H) ∧
    Derives (knowC H ++ knowN H) (OS (MS H)) ∧ Derives (knowC H ++ knowN H) (atom .apiKey) :=
  ⟨synth_sound (by decide), synth_sound (by decide), synth_sound (by decide), synth_sound (by decide)⟩

/-- **The provider assumption of P1** (`paper.md` §8: "U does not send the key back to C", provider
profile item 8): if U's response reflects the key, C reads it. Not a property of the key schedule;
shown so that the theorem `C_cannot_derive` is not read as covering it. -/
theorem reflection_breaks_P1 :
    Derives (enc (rkey (sAP0 H)) (riv (sAP0 H)) 1 (atom .apiKey) :: knowC H) (atom .apiKey) :=
  derive_dec (k := rkey (sAP0 H)) (iv := riv (sAP0 H)) (n := 1) (List.mem_cons_self ..)
    (by decide) (by decide)

/-- **Necessity of N not holding the response key and of C disclosing only public bytes.** A disclosure
that contained the response (a C that discloses the wrong window) gives it to N. -/
theorem disclosure_must_be_public : Derives (atom .response :: knowN H) (atom .response) :=
  .know (by simp)

/-! ## Part 2: the key share, commit-then-open (§4.1 "The key share"; claim 7) -/

/-- An abelian group, written additively (the P-256 group of points; no curve arithmetic needed). -/
structure AddGrp (G : Type) where
  add : G → G → G
  neg : G → G
  zero : G
  add_assoc : ∀ a b c, add (add a b) c = add a (add b c)
  add_comm : ∀ a b, add a b = add b a
  zero_add : ∀ a, add zero a = a
  neg_add : ∀ a, add (neg a) a = zero

namespace AddGrp
variable {G : Type} (g : AddGrp G)
def sub (a b : G) : G := g.add a (g.neg b)

theorem add_left_cancel {c a b : G} (h : g.add c a = g.add c b) : a = b := by
  have h' : g.add (g.neg c) (g.add c a) = g.add (g.neg c) (g.add c b) := by rw [h]
  rw [← g.add_assoc, ← g.add_assoc, g.neg_add, g.zero_add, g.zero_add] at h'
  exact h'

theorem sub_add (t p : G) : g.add (g.sub t p) p = t := by
  unfold sub; rw [g.add_assoc, g.neg_add, g.add_comm, g.zero_add]
end AddGrp

/-- One run of the key-share step with target `T` (a point whose scalar C knows). C's strategy:
`com`, the value its commitment binds (chosen before `P_N`, so it is not a function of `P_N`), and
`opening : G → G`, what it opens to after seeing `P_N`. With `binding`, N accepts an opening only if it
equals the committed value (SHA-256 commitment, binding: `TWOPC-DESIGN.md` Session flow step 3; the
code: `rogue_key_share_aborts`). C wins if N accepts and `P_C + P_N = T`. -/
def wins {G} (g : AddGrp G) (binding : Bool) (T com : G) (opening : G → G) (pN : G) : Prop :=
  (binding = true → opening pN = com) ∧ g.add (opening pN) pN = T

/-- **C cannot choose the joint share.** With a binding commitment, whatever C committed to, at most
one value of `P_N` lets it hit the target: two winning `P_N` are equal. With `P_N = a_N·G` uniform
(N's honest draw), C wins with probability at most 1/|G|. -/
theorem commit_binds {G} (g : AddGrp G) (T com : G) (opening : G → G) (p q : G)
    (hp : wins g true T com opening p) (hq : wins g true T com opening q) : p = q := by
  obtain ⟨hp1, hp2⟩ := hp; obtain ⟨hq1, hq2⟩ := hq
  rw [hp1 rfl] at hp2; rw [hq1 rfl] at hq2
  exact g.add_left_cancel (hp2.trans hq2.symm)

/-- Counting form: over any enumeration of the group without repetition, at most one `P_N` wins. -/
theorem commit_count {G} [DecidableEq G] (g : AddGrp G) (T com : G) (opening : G → G)
    (elems : List G) (hnd : elems.Nodup) :
    (elems.filter (fun p => decide (opening p = com) && decide (g.add (opening p) p = T))).length ≤ 1 := by
  generalize hl : elems.filter _ = l
  have hsub : ∀ x ∈ l, wins g true T com opening x := by
    intro x hx; rw [← hl] at hx
    simp only [List.mem_filter, Bool.and_eq_true, decide_eq_true_eq] at hx
    exact ⟨fun _ => hx.2.1, hx.2.2⟩
  have hnd' : l.Nodup := hl ▸ hnd.filter _
  match l, hsub, hnd' with
  | [], _, _ => simp
  | [_], _, _ => simp
  | x :: y :: r, hs, hn =>
    have hxy := commit_binds g T com opening x y (hs x (by simp)) (hs y (by simp))
    simp [List.nodup_cons, hxy] at hn

/-- **Necessity of the order (commit before `P_N`).** Without the commitment (or with one that does not
bind), C opens `P_C = T − P_N` and wins for every `P_N`. This is the rogue-key choice the commitment
prevents. With `T = t·G` for a `t` C knows, C then knows the joint scalar and hence `Z`, and
`C_alone_breaks_P1` gives it the API key. -/
theorem rogue_without_binding {G} (g : AddGrp G) (T com : G) (pN : G) :
    wins g false T com (fun p => g.sub T p) pN := ⟨by simp, g.sub_add T pN⟩

/-- A concrete group for non-vacuity: the integers. -/
def intGrp : AddGrp Int where
  add := (· + ·)
  neg := (- ·)
  zero := 0
  add_assoc := by intros; omega
  add_comm := by intros; omega
  zero_add := by intros; omega
  neg_add := by intros; omega

/-- Non-vacuity: an honest C (opens what it committed) wins exactly when `P_N` is the one value
`T − com`, and the rogue strategy wins for an arbitrary `P_N`. -/
example : wins intGrp true 10 3 (fun _ => 3) 7 ∧ ¬ wins intGrp true 10 3 (fun _ => 3) 8 ∧
    wins intGrp false 10 3 (fun p => intGrp.sub 10 p) 12345 := by
  refine ⟨⟨fun _ => rfl, rfl⟩, fun h => ?_, rogue_without_binding _ _ _ _⟩
  have := h.2; simp [intGrp] at this

/-- Counting example over `Fin 8` with addition mod 8: the honest C wins for exactly one of the 8 values
of `P_N`; the rogue strategy without binding for all 8. -/
example : ((List.finRange 8).filter (fun p : Fin 8 => decide ((3 : Fin 8) + p = 5))).length = 1 ∧
    ((List.finRange 8).filter (fun p : Fin 8 => decide ((5 - p) + p = (5 : Fin 8)))).length = 8 := by
  decide

/-! ## Part 3: bounds (claims 2 and 3), arithmetic only -/

/-! ### (i) Leakage: eight outcomes improve the best guess by a factor of at most 8 -/

def lsum (l : List Nat) : Nat := l.foldr (· + ·) 0
def lmax (l : List Nat) : Nat := l.foldr max 0

theorem le_lmax {a : Nat} : ∀ {l : List Nat}, a ∈ l → a ≤ lmax l
  | b :: l, h => by
    simp only [lmax, List.foldr_cons] at *
    rcases List.mem_cons.mp h with h | h
    · subst h; exact Nat.le_max_left _ _
    · exact Nat.le_trans (le_lmax h) (Nat.le_max_right _ _)

theorem lmax_le {b : Nat} : ∀ {l : List Nat}, (∀ a ∈ l, a ≤ b) → lmax l ≤ b
  | [], _ => Nat.zero_le _
  | x :: l, h => by
    simp only [lmax, List.foldr_cons]
    exact Nat.max_le.mpr ⟨h x (by simp), lmax_le (fun a ha => h a (by simp [ha]))⟩

theorem le_lsum {a : Nat} : ∀ {l : List Nat}, a ∈ l → a ≤ lsum l
  | b :: l, h => by
    simp only [lsum, List.foldr_cons] at *
    rcases List.mem_cons.mp h with h | h
    · subst h; omega
    · have := le_lsum (l := l) h; simp only [lsum] at this; omega

theorem lsum_le {b : Nat} : ∀ {l : List Nat}, (∀ a ∈ l, a ≤ b) → lsum l ≤ l.length * b
  | [], _ => by simp [lsum]
  | x :: l, h => by
    have hx := h x (by simp)
    have ih := lsum_le (l := l) (fun a ha => h a (by simp [ha]))
    simp only [lsum, List.foldr_cons, List.length_cons] at *
    rw [Nat.succ_mul]; omega

/-- **Generic leakage lemma.** For a secret `X` ranging over `xs`, an observable `O` ranging over `os`
(`m = |os|` values), and Nat weights `w x o` (the joint probabilities scaled to a common denominator),
the success probability of the best guess of `X` after seeing `O`, `Σ_o max_x w(x,o)`, is at most `m`
times the best guess without it, `max_x Σ_o w(x,o)`. This is the bound of Dodis, Ostrovsky, Reyzin and
Smith (`H̃∞(X|O) ≥ H∞(X) − log₂ m`) that `TWOPC-DESIGN.md` (Leakage) and claim 3 use. -/
theorem leakage {X O : Type} (xs : List X) (os : List O) (w : X → O → Nat) :
    lsum (os.map fun o => lmax (xs.map fun x => w x o)) ≤
      os.length * lmax (xs.map fun x => lsum (os.map fun o => w x o)) := by
  have h := lsum_le (l := os.map fun o => lmax (xs.map fun x => w x o))
    (b := lmax (xs.map fun x => lsum (os.map fun o => w x o))) (by
      intro a ha
      obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ha
      apply lmax_le
      intro c hc
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
      exact Nat.le_trans (le_lsum (List.mem_map_of_mem ho)) (le_lmax (List.mem_map_of_mem hx)))
  simpa using h

/-- The eight outcomes N observes after preprocessing (`TWOPC-DESIGN.md`, Leakage table; §4). -/
inductive Outcome where
  | ectfAbort | abortA1 | abortA2 | abortA3 | finishedFail | abortB1 | abortB2 | success
  deriving DecidableEq, Repr

def allOutcomes : List Outcome :=
  [.ectfAbort, .abortA1, .abortA2, .abortA3, .finishedFail, .abortB1, .abortB2, .success]

theorem allOutcomes_complete : ∀ o : Outcome, o ∈ allOutcomes := by intro o; cases o <;> decide
theorem allOutcomes_nodup : allOutcomes.Nodup := by decide
theorem allOutcomes_card : allOutcomes.length = 8 := rfl

/-- **Claim 3 (arithmetic part).** Whatever the joint distribution of a connection's secret and the
outcome N observes, the best guess improves by a factor of at most 8 = 2^3 (3 bits). Assumes the
idealized abort model (N observes one of these eight outcomes and nothing else), which is argued, not
proven. -/
theorem leak_at_most_8 {X : Type} (xs : List X) (w : X → Outcome → Nat) :
    lsum (allOutcomes.map fun o => lmax (xs.map fun x => w x o)) ≤
      8 * lmax (xs.map fun x => lsum (allOutcomes.map fun o => w x o)) :=
  allOutcomes_card ▸ leakage xs allOutcomes w

/-- Tightness (non-vacuity): a secret with 8 equally likely values, revealed completely by the outcome,
attains the factor 8. -/
example :
    let xs := allOutcomes
    let w : Outcome → Outcome → Nat := fun x o => if x = o then 1 else 0
    lsum (allOutcomes.map fun o => lmax (xs.map fun x => w x o)) = 8 ∧
      lmax (xs.map fun x => lsum (allOutcomes.map fun o => w x o)) = 1 := by decide

/-- The numbers of claim 3: a 256-bit secret keeps 253 bits; an AES-128 key `8·2^-128 = 2^-125`. -/
example : 256 - 3 = 253 ∧ 8 * 2 ^ 125 = 2 ^ 128 := by decide

/-- If the three preprocessing observations (KOS check, product check, openings) were counted as
outcomes of their own, the count would be 11, and `log₂ 11 > 3`: the 3-bit figure rests on their
being predicates on fresh OT keys only, as the spec argues. -/
example : 2 ^ 3 < 11 := by decide

/-! ### (ii) The soundness bound (claim 2; `TWOPC-NODE-GARBLING.md` §4) -/

/-- AND gates per stage, from `circuits.rs:build_split` (`and_end` = [87674, 196696, 262376, 349727,
479022], printed by the test `split_circuit_matches_reference`, run 2026-12-07). -/
def nAnd : List Nat := [87674, 109022, 65680, 87351, 129295]

theorem nAnd_total : lsum nAnd = 479022 := by decide
/-- "below 2^18" (§4): in fact every stage is below 2^17. -/
theorem nAnd_small : nAnd.all (· < 2 ^ 17) = true := by decide

/-- The second term of the bound, in units of 2^-128: `6(n0+n1+n2) + 12(n3+n4) = 4 174 008`. -/
def term2 : Nat := 6 * (87674 + 109022 + 65680) + 12 * (87351 + 129295)
theorem term2_val : term2 = 4174008 := by decide
theorem term2_from_nAnd : term2 = 6 * lsum (nAnd.take 3) + 12 * lsum (nAnd.drop 3) := by decide
/-- "the second term is about 2^-106": `2^21 < term2 < 2^22`, i.e. it lies in (2^-107, 2^-106). -/
theorem term2_about : 2 ^ 21 < term2 ∧ term2 < 2 ^ 22 := by decide

/-- The bound `5·2^-63 + term2·2^-128 + ε ≤ 2^-60.6`, with `ε = E·2^-128`, multiplied by 2^128 and
raised to the 5th power: `(5·2^65 + term2 + E)^5 ≤ 2^337` (as `2^-60.6 = 2^(-303/5)` and
`5·128 − 303 = 337`). -/
def boundHolds (E : Nat) : Bool := (5 * 2 ^ 65 + term2 + E) ^ 5 ≤ 2 ^ 337

/-- The largest admissible `ε_QS`, in units of 2^-128: `E_max ≈ 2^63.15`, i.e. `ε_QS ≤ 2^-64.85`. -/
def Emax : Nat := 10257557129002381820

set_option exponentiation.threshold 2000 in
/-- **Claim 2 (arithmetic).** The bound holds exactly for `ε_QS ≤ E_max·2^-128 ≈ 2^-64.85` and fails
for any larger `ε_QS`. The documents do not state `ε_QS`; for QuickSilver's batched check over
GF(2^128) it is of the order `n/2^128 ≈ 2^-109` for the 479 022 gates (an estimate, not in the docs),
well inside the margin. -/
theorem bound_exact : boundHolds Emax = true ∧ boundHolds (Emax + 1) = false := by decide

set_option exponentiation.threshold 2000 in
/-- The first term alone: `5·2^-63 ≤ 2^-60.6` (`5^5 = 3125 ≤ 4096 = 2^12`), with margin. -/
theorem five_stages : (5 * 2 ^ 65) ^ 5 ≤ 2 ^ 337 ∧ 5 ^ 5 ≤ 2 ^ 12 := by decide

set_option exponentiation.threshold 2000 in
/-- With `ε_QS = 479 022·2^-128` (the order of the product check's error) the bound holds. -/
theorem bound_with_qs_estimate : boundHolds 479022 = true := by decide

set_option exponentiation.threshold 2000 in
/-- 2^-60.6 is not an over-rounding: the bound fails at 2^-60.7 (`(5·2^65)^10 > 2^(1280-607)`), so the
first term alone is above 2^-60.7. -/
theorem not_60_7 : (5 * 2 ^ 65) ^ 10 > 2 ^ 673 := by decide

set_option exponentiation.threshold 2000 in
/-- **Accumulation over k connections.** `k·2^-60.6`: after 2^20 connections exactly 2^-40.6
(`(2^20)^5·2^-303 = 2^-203 = (2^-40.6)^5`); after a billion (10^9 < 2^30) at most 2^-30.6. -/
theorem accumulate : (2 ^ 20) ^ 5 * 2 ^ 203 = 2 ^ 303 ∧ 10 ^ 9 < 2 ^ 30 := by decide

end Routstr.KeySchedule
