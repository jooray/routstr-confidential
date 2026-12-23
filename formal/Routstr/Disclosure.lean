/-!
# Routstr.Disclosure — what N bills from is the provider's answer to *this* request

Protocol v3 (PROTOCOL-V3.md §5.3.1, §5.4, §5.4.1, §5.6 H8/H9, §7.1, §10 risks 5, 12, §12.8);
SECURITY-CLAIMS claims 10, 11, 12. Code: crypto/relay/src/h2.rs (`parse_usage_tail`, `usage_event`,
`parse_error_head`, `parse_refusal`), h2_session.rs (`on_disclose`, `on_disclose_head`,
`on_disclose_reset`, `epoch_floor`, `record_windows`), usage_rule.rs, main.rs (`validate_r`).

Model. Bytes are `Nat`s (< 256 where it matters). The provider's server plaintext (after the handshake,
in the interval) is the encoding of a list of HTTP/2 frames; server records are a segmentation of it
that N cannot see into. A disclosure `R` is, by π_C3S / π_WIN soundness (assumed: hypotheses `R = …`),
the true plaintext of the covered records. H9 ("a record starts at a frame boundary") is the hypothesis
`R ++ T = encAll gs` with `gs` the provider's frames from that boundary.

Sections: (A) frames and their parser, (B) the usage tail grammar and the SSE line lemma, (C) usage tail
soundness (claim 10), (D) cross-request (§5.3.1), (E) error head and refusal (claim 11, risks 5/12),
(F) the epoch claim (claim 12), (G) the usage event allow-list on a JSON AST, (H) the framing "1.1"
grammar and the clients' window choice (run on crypto/conformance/usage-window-vectors.json by
formal/test/DisclosureVectors.lean), non-vacuity examples.

No axioms beyond Lean's core (`propext`, `Classical.choice`, `Quot.sound`); every cryptographic or
provider assumption is a hypothesis of the theorem that uses it.
-/

namespace Routstr.Disclosure

abbrev Bytes := List Nat

def MAXF : Nat := 16384

structure Frame where
  ty : Nat
  flags : Nat
  stream : Nat
  payload : Bytes
deriving DecidableEq, Repr

def Frame.WF (f : Frame) : Prop :=
  f.payload.length ≤ MAXF ∧ f.stream < 4294967296 ∧ f.ty < 256 ∧ f.flags < 256 ∧
    ∀ b ∈ f.payload, b < 256

def hdr (f : Frame) : Bytes :=
  [f.payload.length / 65536 % 256, f.payload.length / 256 % 256, f.payload.length % 256,
   f.ty, f.flags, f.stream / 16777216 % 256, f.stream / 65536 % 256, f.stream / 256 % 256,
   f.stream % 256]

def enc (f : Frame) : Bytes := hdr f ++ f.payload

def encAll : List Frame → Bytes
  | [] => []
  | f :: fs => enc f ++ encAll fs

def parseFramesF : Nat → Bytes → Option (List Frame)
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, b0 :: b1 :: b2 :: ty :: fl :: s0 :: s1 :: s2 :: s3 :: rest =>
    let len := b0 * 65536 + b1 * 256 + b2
    if MAXF < len then none
    else if rest.length < len then none
    else (parseFramesF fuel (rest.drop len)).map
      (fun fs => ⟨ty, fl, s0 * 16777216 + s1 * 65536 + s2 * 256 + s3, rest.take len⟩ :: fs)
  | _ + 1, _ => none

def frames (r : Bytes) : Option (List Frame) := parseFramesF r.length r

theorem length_encAll_ge (fs : List Frame) : fs.length ≤ (encAll fs).length := by
  induction fs with
  | nil => simp [encAll]
  | cons f fs ih => simp [encAll, enc, hdr]; omega

theorem stream_bytes (s : Nat) (hs : s < 4294967296) :
    s / 16777216 % 256 * 16777216 + s / 65536 % 256 * 65536 + s / 256 % 256 * 256 + s % 256 = s := by
  have h1 : s / 16777216 % 256 = s / 16777216 := Nat.mod_eq_of_lt (by omega)
  have h2 : s / 65536 % 256 = s / 65536 - s / 16777216 * 256 := by omega
  have h3 : s / 256 % 256 = s / 256 - s / 65536 * 256 := by omega
  omega

theorem parseFramesF_encAll (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) :
    ∀ n, fs.length ≤ n → parseFramesF n (encAll fs) = some fs := by
  induction fs with
  | nil => intro n _; cases n <;> simp [encAll, parseFramesF]
  | cons f fs ih =>
    intro n hn
    cases n with
    | zero => simp at hn
    | succ n =>
      have hf := hwf f (by simp)
      obtain ⟨hl, hs, ht, hfl, -⟩ := hf
      have ih' := ih (fun g hg => hwf g (by simp [hg])) n (by simp at hn; omega)
      have hlen : f.payload.length / 65536 % 256 * 65536 + f.payload.length / 256 % 256 * 256
          + f.payload.length % 256 = f.payload.length := by unfold MAXF at hl; omega
      have hst : f.stream / 16777216 % 256 * 16777216 + f.stream / 65536 % 256 * 65536
          + f.stream / 256 % 256 * 256 + f.stream % 256 = f.stream := stream_bytes f.stream hs
      simp only [encAll, enc, hdr, List.cons_append, List.nil_append, parseFramesF]
      rw [hlen, hst]
      have h1 : ¬ MAXF < f.payload.length := by omega
      have h2 : ¬ (f.payload ++ encAll fs).length < f.payload.length := by simp
      simp only [h1, h2, ite_false, List.drop_left, ih', Option.map_some, List.take_left]

theorem frames_encAll (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) :
    frames (encAll fs) = some fs :=
  parseFramesF_encAll fs hwf _ (length_encAll_ge fs)

/-- The parser's output re-encodes to its input (for byte-valued input). -/
theorem parseFramesF_sound : ∀ (n : Nat) (r : Bytes) (fs : List Frame),
    (∀ b ∈ r, b < 256) → parseFramesF n r = some fs → r = encAll fs ∧ ∀ f ∈ fs, f.WF := by
  intro n
  induction n with
  | zero =>
    intro r fs _ h
    cases r with
    | nil => simp [parseFramesF] at h; subst h; simp [encAll]
    | cons _ _ => simp [parseFramesF] at h
  | succ n ih =>
    intro r fs hb h
    match r, h with
    | [], h => simp [parseFramesF] at h; subst h; simp [encAll]
    | b0 :: b1 :: b2 :: ty :: fl :: s0 :: s1 :: s2 :: s3 :: rest, h =>
      simp only [parseFramesF] at h
      split at h
      · simp at h
      · split at h
        · simp at h
        · rename_i hm hlt
          cases hp : parseFramesF n (List.drop (b0 * 65536 + b1 * 256 + b2) rest) with
          | none => simp [hp] at h
          | some gs =>
            simp [hp] at h
            subst h
            have hbr : ∀ b ∈ rest, b < 256 := fun b hb' => hb b (by simp [hb'])
            have hb0 := hb b0 (by simp); have hb1 := hb b1 (by simp); have hb2 := hb b2 (by simp)
            have hty := hb ty (by simp); have hfl := hb fl (by simp)
            have hs0 := hb s0 (by simp); have hs1 := hb s1 (by simp)
            have hs2 := hb s2 (by simp); have hs3 := hb s3 (by simp)
            obtain ⟨ih1, ih2⟩ := ih _ gs (fun b hb' => hbr b (List.mem_of_mem_drop hb')) hp
            have hlen : (List.take (b0 * 65536 + b1 * 256 + b2) rest).length = b0 * 65536 + b1 * 256 + b2 := by
              simp; omega
            refine ⟨?_, ?_⟩
            · simp only [encAll, enc, hdr, List.cons_append, List.nil_append]
              rw [← ih1, List.take_append_drop, hlen]
              simp only [List.cons.injEq]
              refine ⟨?_, ?_, ?_, trivial, trivial, ?_, ?_, ?_, ?_, trivial⟩ <;> omega
            · intro f hf
              simp at hf
              rcases hf with hf | hf
              · subst hf; refine ⟨by simp [MAXF] at *; omega, by simp; omega, hty, hfl, ?_⟩
                intro b hb'; exact hbr b (List.mem_of_mem_take hb')
              · exact ih2 f hf
    | [_], h | [_, _], h | [_, _, _], h | [_, _, _, _], h | [_, _, _, _, _], h
    | [_, _, _, _, _, _], h | [_, _, _, _, _, _, _], h | [_, _, _, _, _, _, _, _], h =>
      simp [parseFramesF] at h

theorem frames_sound (r : Bytes) (fs : List Frame) (hb : ∀ b ∈ r, b < 256)
    (h : frames r = some fs) : r = encAll fs ∧ ∀ f ∈ fs, f.WF :=
  parseFramesF_sound _ r fs hb h

theorem hdr_length (f : Frame) : (hdr f).length = 9 := by simp [hdr]

/-- Frame-level prefix: if the encodings agree as a prefix, so do the frame lists. -/
theorem encAll_prefix : ∀ (hs gs : List Frame) (T : Bytes),
    (∀ f ∈ hs, f.WF) → (∀ f ∈ gs, f.WF) → encAll hs ++ T = encAll gs →
    ∃ ts, gs = hs ++ ts ∧ T = encAll ts := by
  intro hs
  induction hs with
  | nil => intro gs T _ _ h; exact ⟨gs, rfl, by simpa [encAll] using h⟩
  | cons h hs ih =>
    intro gs T hwh hwg heq
    cases gs with
    | nil =>
      simp [encAll, enc, hdr] at heq
    | cons g gs =>
      simp only [encAll, enc, List.append_assoc] at heq
      obtain ⟨hh, rest⟩ := List.append_inj heq (by simp [hdr_length])
      have wh := hwh h (by simp); have wg := hwg g (by simp)
      obtain ⟨hl1, hs1, ht1, hf1, -⟩ := wh
      obtain ⟨hl2, hs2, ht2, hf2, -⟩ := wg
      simp only [hdr, List.cons.injEq] at hh
      obtain ⟨e0, e1, e2, e3, e4, e5, e6, e7, e8, -⟩ := hh
      have hlen : h.payload.length = g.payload.length := by unfold MAXF at *; omega
      have hstr : h.stream = g.stream := by omega
      obtain ⟨hp, rest2⟩ := List.append_inj rest hlen
      have hg : h = g := by
        cases h; cases g; simp_all
      subst hg
      obtain ⟨ts, h1, h2⟩ := ih gs T (fun f hf => hwh f (by simp [hf]))
        (fun f hf => hwg f (by simp [hf])) rest2
      exact ⟨ts, by simp [h1], h2⟩

end Routstr.Disclosure

namespace Routstr.Disclosure

theorem encAll_append (a b : List Frame) : encAll (a ++ b) = encAll a ++ encAll b := by
  induction a with
  | nil => simp [encAll]
  | cons f fs ih => simp [encAll, ih]

theorem encAll_bytes (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) : ∀ b ∈ encAll fs, b < 256 := by
  induction fs with
  | nil => simp [encAll]
  | cons f fs ih =>
    intro b hb
    obtain ⟨_, hs, ht, hfl, hp⟩ := hwf f (by simp)
    simp only [encAll, enc, hdr, List.mem_append, List.mem_cons] at hb
    rcases hb with ((hb | hb | hb | hb | hb | hb | hb | hb | hb | hb) | hb) | hb
    all_goals first
      | (subst hb; omega)
      | exact hp b hb
      | exact ih (fun g hg => hwf g (by simp [hg])) b hb
      | simp at hb

/-- The first byte of every encoded frame is 0: a frame is at most 2^14 bytes. -/
theorem encAll_head (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) :
    encAll fs = [] ∨ ∃ r, encAll fs = 0 :: r := by
  cases fs with
  | nil => simp [encAll]
  | cons f fs =>
    right
    obtain ⟨hl, -⟩ := hwf f (by simp)
    have h0 : f.payload.length / 65536 % 256 = 0 := by unfold MAXF at hl; omega
    simp only [encAll, enc, hdr, List.cons_append, h0]
    exact ⟨_, rfl⟩

/-! ### Byte constants -/

/-- `data: ` -/
def dataSp : Bytes := [100, 97, 116, 97, 58, 32]
/-- `\ndata: ` -/
def lfData : Bytes := 10 :: dataSp
/-- `\n\ndata: [DONE]\n\n` -/
def doneTail : Bytes := [10, 10] ++ dataSp ++ [91, 68, 79, 78, 69, 93, 10, 10]

/-! ### Frame kinds (h2.rs constants) -/
def tDATA : Nat := 0
def tHEADERS : Nat := 1
def tRST : Nat := 3
def tSETTINGS : Nat := 4
def tPING : Nat := 6
def tGOAWAY : Nat := 7
def tWU : Nat := 8
def tCONT : Nat := 9
def probeKinds : List Nat := [1, 9, 0, 3, 8]

/-- The interleaved frames the usage tail grammar skips (h2.rs `parse_usage_tail`, the arms after
DATA/HEADERS on the stream): SETTINGS (len % 6 = 0, flags ⊆ ACK), PING (len 8), GOAWAY (len ≥ 8) on
stream 0, WINDOW_UPDATE (len 4) on stream 0 or the stream, complete frames of the probe stream 1 of the
kinds a GET response consists of. -/
def skippable (s : Nat) (f : Frame) : Bool :=
  (f.ty == tSETTINGS && f.stream == 0 && f.payload.length % 6 == 0 && (f.flags == 0 || f.flags == 1)) ||
  (f.ty == tPING && f.stream == 0 && f.payload.length == 8) ||
  (f.ty == tGOAWAY && f.stream == 0 && 8 ≤ f.payload.length) ||
  (f.ty == tWU && f.payload.length == 4 && (f.stream == 0 || f.stream == s)) ||
  (f.stream == 1 && probeKinds.contains f.ty && s != 1)

/-- One frame of the usage tail walk (h2.rs `parse_usage_tail`, loop body). State: `ended`. Output:
the new state and the event-stream text the frame adds. -/
def tailStep (s : Nat) (ended : Bool) (f : Frame) : Option (Bool × Bytes) :=
  if f.ty = tDATA ∧ f.stream = s then
    if ended ∨ ¬ (f.flags = 0 ∨ f.flags = 1) then none else some (f.flags = 1, f.payload)
  else if f.ty = tHEADERS ∧ f.stream = s then
    if ended ∨ f.flags ≠ 5 then none else some (true, [])
  else if skippable s f then some (ended, []) else none

def tailWalk (s : Nat) : Bool → List Frame → Option (Bool × Bytes)
  | e, [] => some (e, [])
  | e, f :: fs =>
    match tailStep s e f with
    | none => none
    | some (e', t) =>
      match tailWalk s e' fs with
      | none => none
      | some (e'', t') => some (e'', t ++ t')

/-- `R` starts with the header of a DATA frame on the stream (h2.rs: `parse_header(r)` is DATA on
`stream`; the length is checked by the walk). -/
def isDataHdr (r : Bytes) (s : Nat) : Bool :=
  match r with
  | _ :: _ :: _ :: ty :: _ :: s0 :: s1 :: s2 :: s3 :: _ =>
    ty == 0 && s0 * 16777216 + s1 * 65536 + s2 * 256 + s3 == s
  | _ => false

/-- Where R's event-stream text starts (h2.rs `parse_usage_tail`, before the loop): at `\ndata: ` the
text runs to the first 0 byte; else R must start with a DATA frame header on the stream. -/
def usageStart (r : Bytes) (s : Nat) : Option (Bytes × Bytes) :=
  if List.isPrefixOf lfData r then
    some ((r.take (r.takeWhile (· != 0)).length).drop 1, r.drop (r.takeWhile (· != 0)).length)
  else if isDataHdr r s then some ([], r) else none

/-- The executable usage tail grammar: h2.rs `parse_usage_tail`, returning the SSE text. The loop is
written as "parse all frames, then walk them": both reject exactly when some frame header is
truncated, too long, extends past `R`, or is not allowed; the text is the same. The UTF-8 check is left
out (it only rejects more). -/
def parseUsageTail (r : Bytes) (s : Nat) : Option Bytes :=
  match usageStart r s with
  | none => none
  | some (text0, rest) =>
    match frames rest with
    | none => none
    | some fs =>
      match tailWalk s false fs with
      | some (true, t) => if (text0 ++ t).contains 0 then none else some (text0 ++ t)
      | _ => none

/-- h2.rs `usage_event`, the text part: exactly `data: U\n\ndata: [DONE]\n\n`, U without LF, and U
accepted by the event rule `acc` (JSON + allow-list, usage_rule.rs; modelled below as `usageAccept`). -/
def usageEvent (acc : Bytes → Bool) (text : Bytes) : Option Bytes :=
  let U := (text.drop 6).take (text.length - 22)
  if text = dataSp ++ U ++ doneTail ∧ 10 ∉ U ∧ acc U = true then some U else none

theorem usageEvent_spec {acc text U} (h : usageEvent acc text = some U) :
    text = dataSp ++ U ++ doneTail ∧ 10 ∉ U ∧ acc U = true := by
  unfold usageEvent at h
  dsimp only at h
  split at h
  · rename_i hc; simp at h; subst h; exact hc
  · simp at h

/-! ### The provider's event stream (§5.4, H8) -/

def block (J : Bytes) : Bytes := dataSp ++ J ++ [10, 10]

def blocks : List Bytes → Bytes
  | [] => []
  | J :: Js => block J ++ blocks Js

/-- The SSE text of one chat stream: `data: J_1\n\n … data: J_m\n\ndata: [DONE]\n\n`. -/
def sse (Js : List Bytes) : Bytes := blocks Js ++ dataSp ++ [91, 68, 79, 78, 69, 93, 10, 10]

theorem blocks_append (a b : List Bytes) : blocks (a ++ b) = blocks a ++ blocks b := by
  induction a with
  | nil => simp [blocks]
  | cons J Js ih => simp [blocks, ih]

theorem sse_snoc (Js : List Bytes) (J : Bytes) :
    sse (Js ++ [J]) = (blocks Js ++ (dataSp ++ J)) ++ doneTail := by
  simp [sse, blocks_append, blocks, block, doneTail]

/-- "Empty or ends with LF". -/
def EndsLF (X : Bytes) : Prop := X = [] ∨ ∃ X0, X = X0 ++ [10]

theorem blocks_endsLF (Js : List Bytes) : EndsLF (blocks Js) := by
  rcases List.eq_nil_or_concat Js with h | ⟨Js', J, h⟩
  · left; simp [h, blocks]
  · right; subst h; exact ⟨blocks Js' ++ dataSp ++ J ++ [10], by simp [blocks_append, blocks, block]⟩

theorem lf_mem_of_endsLF {A bs X : Bytes} (hX : X = A ++ bs) (hE : EndsLF X) (hbs : bs ≠ []) :
    10 ∈ bs := by
  rcases hE with h | ⟨X0, h⟩
  · subst h; simp at hX; exact absurd hX.2 hbs
  · have := congrArg List.getLast? (hX.symm.trans h)
    rw [List.getLast?_append, List.getLast?_concat] at this
    cases hb : bs.getLast? with
    | none => simp_all
    | some x =>
      simp [hb] at this; subst this
      exact List.mem_of_getLast? hb

/-- The line lemma (weak form): a LF-free suffix `D'` of `X ++ D`, with `X` empty or ending in LF,
is a suffix of `D`. -/
theorem lf_split_weak {X D A D' : Bytes} (hX : EndsLF X) (hD' : 10 ∉ D') (h : X ++ D = A ++ D') :
    D' <:+ D := by
  rcases List.append_eq_append_iff.mp h with ⟨as, _, hD⟩ | ⟨bs, hXb, hDb⟩
  · exact ⟨as, hD.symm⟩
  · by_cases hb : bs = []
    · subst hb; simp at hDb; rw [hDb]; exact List.suffix_refl _
    · exact absurd (hDb ▸ List.mem_append_left D (lf_mem_of_endsLF hXb hX hb)) hD'

/-- The line lemma (strong form): both sides line-aligned, both tails LF-free ⇒ equal tails. -/
theorem lf_split {X D A D' : Bytes} (hX : EndsLF X) (hA : EndsLF A) (hD : 10 ∉ D) (hD' : 10 ∉ D')
    (h : X ++ D = A ++ D') : D = D' := by
  rcases List.append_eq_append_iff.mp h with ⟨as, hA', hD2⟩ | ⟨bs, hXb, hDb⟩
  · by_cases ha : as = []
    · subst ha; simpa using hD2
    · exact absurd (hD2 ▸ List.mem_append_left D' (lf_mem_of_endsLF hA' hA ha)) hD
  · by_cases hb : bs = []
    · subst hb; simpa using hDb.symm
    · exact absurd (hDb ▸ List.mem_append_left D (lf_mem_of_endsLF hXb hX hb)) hD'

theorem dataSp_noLF : 10 ∉ dataSp := by decide

/-- **The key combinatorial fact (claim 10).** If a suffix of the provider's SSE text is
`data: U\n\ndata: [DONE]\n\n` with `U` LF-free, then the stream has at least one event, `U` is a
suffix of the last event `J_m`, and `U = J_m` exactly when the suffix starts at a line start (the text
before it is empty or ends with LF). Model output lives inside the `J_i` (JSON-escaped: no raw LF), so it
cannot fake a tail. -/
theorem sse_tail (Js : List Bytes) (Y U : Bytes) (hJ : ∀ J ∈ Js, 10 ∉ J) (hU : 10 ∉ U)
    (h : sse Js = Y ++ (dataSp ++ U ++ doneTail)) :
    ∃ Js' J, Js = Js' ++ [J] ∧ U <:+ J ∧ (EndsLF Y → U = J) := by
  rcases List.eq_nil_or_concat Js with h0 | ⟨Js', J, hc⟩
  · subst h0
    have := congrArg List.length h
    simp [sse, blocks, dataSp, doneTail] at this; omega
  · subst hc
    simp only [List.concat_eq_append] at *
    refine ⟨Js', J, rfl, ?_, ?_⟩
    · rw [sse_snoc] at h
      have h2 : blocks Js' ++ (dataSp ++ J) = Y ++ (dataSp ++ U) :=
        List.append_cancel_right (by simpa [List.append_assoc] using h)
      have hD' : 10 ∉ dataSp ++ U := by simp [List.mem_append, dataSp_noLF, hU]
      have hs := lf_split_weak (blocks_endsLF Js') hD' h2
      have hl := hs.length_le
      simp at hl
      exact List.suffix_of_suffix_length_le (List.suffix_append_of_suffix (List.suffix_refl U) |>.trans hs)
        (List.suffix_append dataSp J) (by omega)
    · intro hY
      rw [sse_snoc] at h
      have h2 : blocks Js' ++ (dataSp ++ J) = Y ++ (dataSp ++ U) :=
        List.append_cancel_right (by simpa [List.append_assoc] using h)
      have hJ' : 10 ∉ J := hJ J (by simp)
      have := lf_split (blocks_endsLF Js') hY (by simp [dataSp_noLF, hJ'])
        (by simp [dataSp_noLF, hU]) h2
      exact (List.append_cancel_left this).symm

end Routstr.Disclosure

namespace Routstr.Disclosure

/-- The DATA payload bytes of stream `s`, in order: the stream's event-stream text. -/
def dataText (s : Nat) (fs : List Frame) : Bytes :=
  (fs.filter (fun f => f.ty == 0 && f.stream == s)).flatMap Frame.payload

theorem dataText_append (s : Nat) (a b : List Frame) :
    dataText s (a ++ b) = dataText s a ++ dataText s b := by
  simp [dataText, List.filter_append, List.flatMap_append]

theorem dataText_cons (s : Nat) (f : Frame) (fs : List Frame) :
    dataText s (f :: fs) = (if f.ty = 0 ∧ f.stream = s then f.payload else []) ++ dataText s fs := by
  by_cases h : f.ty = 0 ∧ f.stream = s
  · simp [dataText, h]
  · have : (f.ty == 0 && f.stream == s) = false := by
      simp only [Bool.and_eq_false_iff, beq_eq_false_iff_ne]; omega
    simp [dataText, this, h]

/-- The provider ends stream `s` with this frame (END_STREAM on DATA or HEADERS). -/
def EndsStream (s : Nat) (f : Frame) : Prop :=
  f.stream = s ∧ (f.ty = 0 ∨ f.ty = 1) ∧ f.flags % 2 = 1

/-- What an accepted walk guarantees: its text is exactly the stream's DATA payloads among the walked
frames; it ended only at an END_STREAM of the stream; every walked frame is on stream 0, 1 or `s`. -/
theorem tailWalk_spec (s : Nat) : ∀ (fs : List Frame) (e e' : Bool) (t : Bytes),
    tailWalk s e fs = some (e', t) →
    t = dataText s fs ∧ (e' = true → e = true ∨ ∃ f ∈ fs, EndsStream s f) ∧
    ∀ f ∈ fs, f.stream = s ∨ f.stream = 0 ∨ f.stream = 1 := by
  intro fs
  induction fs with
  | nil => intro e e' t h; simp [tailWalk] at h; obtain ⟨rfl, rfl⟩ := h; simp [dataText]
  | cons f fs ih =>
    intro e e' t h
    simp only [tailWalk] at h
    cases hs : tailStep s e f with
    | none => simp [hs] at h
    | some p =>
      obtain ⟨e1, t1⟩ := p
      cases hw : tailWalk s e1 fs with
      | none => simp [hs, hw] at h
      | some q =>
        obtain ⟨e2, t2⟩ := q
        simp [hs, hw] at h
        obtain ⟨he, ht⟩ := h
        subst ht
        rw [← he]
        obtain ⟨ih1, ih2, ih3⟩ := ih e1 e2 t2 hw
        unfold tailStep at hs
        rw [dataText_cons]
        by_cases hd : f.ty = tDATA ∧ f.stream = s
        · simp only [hd, and_self, ite_true] at hs
          split at hs
          · simp at hs
          · rename_i hc
            simp at hs; obtain ⟨rfl, rfl⟩ := hs
            have hd' : f.ty = 0 ∧ f.stream = s := hd
            refine ⟨by simp [hd', ih1], ?_, ?_⟩
            · intro he
              rcases ih2 he with h1 | h1
              · right; exact ⟨f, by simp, hd.2, Or.inl hd.1, by simp at h1; omega⟩
              · right; obtain ⟨g, hg, hg2⟩ := h1; exact ⟨g, by simp [hg], hg2⟩
            · intro g hg; simp at hg
              rcases hg with rfl | hg
              · left; exact hd.2
              · exact ih3 g hg
        · simp only [hd, ite_false] at hs
          have hd' : ¬ (f.ty = 0 ∧ f.stream = s) := hd
          simp only [hd', ite_false, List.nil_append]
          by_cases hh : f.ty = tHEADERS ∧ f.stream = s
          · simp only [hh, and_self, ite_true] at hs
            split at hs
            · simp at hs
            · rename_i hc
              simp at hs; obtain ⟨rfl, rfl⟩ := hs
              refine ⟨ih1, ?_, ?_⟩
              · intro _; right
                refine ⟨f, by simp, hh.2, Or.inr hh.1, ?_⟩
                simp at hc; omega
              · intro g hg; simp at hg
                rcases hg with rfl | hg
                · left; exact hh.2
                · exact ih3 g hg
          · simp only [hh, ite_false] at hs
            split at hs
            · rename_i hk
              simp at hs; obtain ⟨rfl, rfl⟩ := hs
              refine ⟨ih1, ?_, ?_⟩
              · intro he
                rcases ih2 he with h1 | h1
                · left; exact h1
                · right; obtain ⟨g, hg, hg2⟩ := h1; exact ⟨g, by simp [hg], hg2⟩
              · intro g hg; simp at hg
                rcases hg with rfl | hg
                · simp [skippable, tSETTINGS, tPING, tGOAWAY, tWU] at hk; omega
                · exact ih3 g hg
            · simp at hs

/-- Unfolding the entry of `parseUsageTail`. -/
theorem parseUsageTail_spec {r : Bytes} {s : Nat} {text : Bytes}
    (h : parseUsageTail r s = some text) :
    ∃ text0 rest fs t,
      ((List.isPrefixOf lfData r = true ∧ text0 = (r.take (r.takeWhile (· != 0)).length).drop 1 ∧
          rest = r.drop (r.takeWhile (· != 0)).length) ∨
        (List.isPrefixOf lfData r = false ∧ isDataHdr r s = true ∧ text0 = [] ∧ rest = r)) ∧
      frames rest = some fs ∧ tailWalk s false fs = some (true, t) ∧ text = text0 ++ t ∧ 0 ∉ text := by
  unfold parseUsageTail at h
  cases hst : usageStart r s with
  | none => simp [hst] at h
  | some p =>
    obtain ⟨text0, rest⟩ := p
    simp only [hst] at h
    cases hfr : frames rest with
    | none => simp [hfr] at h
    | some fs =>
      simp only [hfr] at h
      cases hw : tailWalk s false fs with
      | none => simp [hw] at h
      | some q =>
        obtain ⟨e, t⟩ := q
        cases e with
        | false => simp [hw] at h
        | true =>
          simp only [hw] at h
          split at h
          · simp at h
          · rename_i hz
            simp only [Option.some.injEq] at h
            subst h
            refine ⟨text0, rest, fs, t, ?_, hfr, hw, rfl, by simpa using hz⟩
            unfold usageStart at hst
            by_cases hp : List.isPrefixOf lfData r = true
            · simp only [hp, ite_true, Option.some.injEq, Prod.mk.injEq] at hst
              exact Or.inl ⟨hp, hst.1.symm, hst.2.symm⟩
            · have hp' : List.isPrefixOf lfData r = false := Bool.eq_false_iff.mpr hp
              simp only [hp', ite_false, Bool.false_eq_true] at hst
              by_cases hd : isDataHdr r s = true
              · simp only [hd, ite_true, Option.some.injEq, Prod.mk.injEq] at hst
                exact Or.inr ⟨hp', hd, hst.1.symm, hst.2.symm⟩
              · simp [hd] at hst

/-- The provider's side of claim 10 (§5.4, H8): stream `s` carries a chat SSE whose events contain no
raw LF and no NUL (JSON text; model output only inside the `J_i`). `fs` are the frames N has received;
the stream's DATA so far is a prefix of the SSE, and once the provider ended the stream (END_STREAM) it is
all of it. -/
structure HonestChat (s : Nat) (Js : List Bytes) (fs : List Frame) : Prop where
  noLF : ∀ J ∈ Js, 10 ∉ J
  noNul : ∀ J ∈ Js, 0 ∉ J
  isPrefix : dataText s fs <+: sse Js
  complete : (∃ f ∈ fs, EndsStream s f) → dataText s fs = sse Js

theorem dataText_take_drop (s i : Nat) (fs : List Frame) :
    dataText s fs = dataText s (fs.take i) ++ dataText s (fs.drop i) := by
  rw [← dataText_append, List.take_append_drop]

/-- **Usage tail soundness, R starting at a frame boundary (claim 10, §5.4).** `R` is the plaintext
from the start of the provider's frame `i` to the last byte N holds (π_C3S soundness: R is the true
plaintext of the covered records; a start at a frame boundary is the case H9-style alignment gives).
If N's grammar accepts R and the usage event U, then U is a suffix of the provider's last event `J_m` of
this request's stream, and U = J_m when the text before R on the stream ends at a line start (always so
when the provider starts DATA frames at event boundaries).

Assumptions: `HonestChat` (H8), well-formed frames. No axioms.

Gap against §5.4 ("the disclosed event is always a whole event"): a DATA frame may start inside the last
event, and then this theorem gives only `U <:+ J_m`. That such a proper suffix is not accepted by
`usageAccept` (it starts inside a JSON string) is the JSON parser's property and is not proved here
(see `mid_event_frame_start`). -/
theorem usage_tail_sound_at_frame (acc : Bytes → Bool) (s : Nat) (Js : List Bytes)
    (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) (hon : HonestChat s Js fs) (i : Nat)
    (text U : Bytes) (hp : parseUsageTail (encAll (fs.drop i)) s = some text)
    (hu : usageEvent acc text = some U) :
    ∃ Js' J, Js = Js' ++ [J] ∧ U <:+ J ∧ (EndsLF (dataText s (fs.take i)) → U = J) := by
  have hwfd : ∀ f ∈ fs.drop i, f.WF := fun f hf => hwf f (List.mem_of_mem_drop hf)
  obtain ⟨text0, rest, gs, t, hstart, hfr, hw, htext, _⟩ := parseUsageTail_spec hp
  obtain ⟨hT, hU, _⟩ := usageEvent_spec hu
  -- R starts with a 0 byte (or is empty), so the LF branch is impossible.
  have hnot : List.isPrefixOf lfData (encAll (fs.drop i)) = false := by
    rcases encAll_head _ hwfd with h0 | ⟨r', h0⟩ <;> rw [h0] <;> simp [lfData, List.isPrefixOf]
  rcases hstart with ⟨h1, -⟩ | ⟨-, -, rfl, rfl⟩
  · rw [hnot] at h1; exact absurd h1 (by simp)
  · rw [frames_encAll _ hwfd] at hfr
    cases hfr
    obtain ⟨ht, hend, -⟩ := tailWalk_spec s _ false true t hw
    have hend' := hend rfl
    simp only [Bool.false_eq_true, false_or] at hend'
    obtain ⟨f, hf, hfe⟩ := hend'
    have hall := hon.complete ⟨f, List.mem_of_mem_drop hf, hfe⟩
    rw [dataText_take_drop s i] at hall
    simp only [List.nil_append] at htext
    rw [htext, ht] at hT
    rw [hT] at hall
    exact sse_tail Js _ U hon.noLF hU hall.symm

theorem sse_noNul (Js : List Bytes) (h : ∀ J ∈ Js, 0 ∉ J) : 0 ∉ sse Js := by
  have hb : ∀ Js : List Bytes, (∀ J ∈ Js, 0 ∉ J) → 0 ∉ blocks Js := by
    intro Js
    induction Js with
    | nil => simp [blocks]
    | cons J Js ih =>
      intro h
      simp only [blocks, block, List.mem_append, not_or]
      exact ⟨⟨⟨by decide, h J (by simp)⟩, by decide⟩, ih (fun J' hJ' => h J' (by simp [hJ']))⟩
  simp only [sse, List.mem_append, not_or]
  exact ⟨⟨hb Js h, by decide⟩, by decide⟩

theorem takeWhile_text (p q : Bytes) (hp : ∀ x ∈ p, x ≠ 0) (hq : q = [] ∨ ∃ q', q = 0 :: q') :
    (p ++ q).takeWhile (· != 0) = p := by
  rw [List.takeWhile_append_of_pos (by intro a ha; simpa using hp a ha)]
  rcases hq with rfl | ⟨q', rfl⟩ <;> simp

/-- **Usage tail soundness, R starting at the LF inside a DATA frame of the stream (claim 10).** The
start of R lies inside the payload of a DATA frame `f` of stream `s` (`f.payload = p1 ++ p2`,
R = p2 ++ the following frames). Then an accepted disclosure yields exactly U = J_m.

Note the hypothesis "the LF lies inside a DATA frame of the request's stream": N does not (cannot) check
it; see `lf_start_counterexample` for what happens when it is false. -/
theorem usage_tail_sound_lf (acc : Bytes → Bool) (s : Nat) (Js : List Bytes)
    (pre post : List Frame) (f : Frame) (p1 p2 : Bytes)
    (hwf : ∀ g ∈ pre ++ f :: post, g.WF) (hon : HonestChat s Js (pre ++ f :: post))
    (hf : f.ty = 0 ∧ f.stream = s) (hpay : f.payload = p1 ++ p2) (hne : p2 ≠ [])
    (text U : Bytes) (hp : parseUsageTail (p2 ++ encAll post) s = some text)
    (hu : usageEvent acc text = some U) :
    ∃ Js' J, Js = Js' ++ [J] ∧ U = J := by
  have hwfp : ∀ g ∈ post, g.WF := fun g hg => hwf g (by simp [hg])
  obtain ⟨text0, rest, gs, t, hstart, hfr, hw, htext, _⟩ := parseUsageTail_spec hp
  obtain ⟨hT, hU, _⟩ := usageEvent_spec hu
  -- the stream's DATA text has no NUL, so neither has p2
  have hdt : dataText s (pre ++ f :: post) = dataText s pre ++ (p1 ++ p2) ++ dataText s post := by
    rw [dataText_append, dataText_cons]; simp [hf, hpay]
  have hp2 : ∀ x ∈ p2, x ≠ 0 := by
    intro x hx h0; subst h0
    obtain ⟨z, hz⟩ := hon.isPrefix
    apply sse_noNul Js hon.noNul
    rw [← hz, hdt]; simp [hx]
  rcases hstart with ⟨hpre, rfl, rfl⟩ | ⟨hpre, hd, rfl, rfl⟩
  · -- the LF branch
    rw [takeWhile_text p2 _ hp2 (encAll_head post hwfp)] at hfr htext
    simp only [List.take_left, List.drop_left] at hfr htext
    rw [frames_encAll _ hwfp] at hfr
    cases hfr
    obtain ⟨ht, hend, -⟩ := tailWalk_spec s _ false true t hw
    obtain ⟨g, hg, hge⟩ := (hend rfl).resolve_left (by simp)
    have hall := hon.complete ⟨g, by simp [hg], hge⟩
    -- p2 starts with LF
    obtain ⟨p2', hp2'⟩ : ∃ p2', p2 = 10 :: p2' := by
      cases p2 with
      | nil => exact absurd rfl hne
      | cons b bs =>
        simp [lfData, List.isPrefixOf] at hpre
        exact ⟨bs, by rw [hpre.1]⟩
    subst hp2'
    rw [hdt] at hall
    simp only [List.drop_one, List.tail_cons] at htext
    rw [htext, ht] at hT
    have : sse Js = (dataText s pre ++ p1 ++ [10]) ++ (dataSp ++ U ++ doneTail) := by
      rw [← hall, ← hT]; simp
    obtain ⟨Js', J, h1, -, h3⟩ := sse_tail Js _ U hon.noLF hU this
    exact ⟨Js', J, h1, h3 (Or.inr ⟨_, rfl⟩)⟩
  · -- not the LF branch: R's first byte is text (not 0), so no frame header can start there
    exfalso
    cases p2 with
    | nil => exact hne rfl
    | cons b bs =>
      have hb : b ≠ 0 := hp2 b (by simp)
      have hb256 : b < 256 := (hwf f (by simp)).2.2.2.2 b (by simp [hpay])
      simp only [List.cons_append] at hfr
      unfold frames at hfr
      generalize hR : bs ++ encAll post = R' at hfr
      match R', hfr with
      | b1 :: b2 :: ty :: fl :: s0 :: s1 :: s2 :: s3 :: rest, hfr =>
        simp only [List.length_cons, parseFramesF] at hfr
        have : MAXF < b * 65536 + b1 * 256 + b2 := by unfold MAXF; omega
        simp [this] at hfr
      | [], hfr | [_], hfr | [_, _], hfr | [_, _, _], hfr | [_, _, _, _], hfr
      | [_, _, _, _, _], hfr | [_, _, _, _, _, _], hfr | [_, _, _, _, _, _, _], hfr =>
        simp [parseFramesF] at hfr

end Routstr.Disclosure

namespace Routstr.Disclosure

/-! ## (2) Cross-request: request k+1 cannot be billed with request k's usage (§5.3.1, last paragraph) -/

/-- The stream of request `n` (h2.rs `request_stream`). -/
def reqStream (n : Nat) : Nat := 2 * n + 1

/-- **A frame of another request's stream refuses the disclosure (§5.3.1, §5.4 "a frame on any stream
other than 0, 1 and the request's is refused").** If the frames walked from a frame boundary contain a
frame of stream `t ∉ {0, 1, s}` (e.g. a late frame of request k's stream `2k+1` inside the interval of
request k+1, stream `2k+3`), N's grammar rejects. -/
theorem other_stream_refused (s : Nat) (gs : List Frame) (hwf : ∀ g ∈ gs, g.WF) (g : Frame)
    (hg : g ∈ gs) (hother : g.stream ≠ s ∧ g.stream ≠ 0 ∧ g.stream ≠ 1) :
    parseUsageTail (encAll gs) s = none := by
  cases h : parseUsageTail (encAll gs) s with
  | none => rfl
  | some text =>
    exfalso
    obtain ⟨text0, rest, fs, t, hst, hfr, hw, -, -⟩ := parseUsageTail_spec h
    have hnot : List.isPrefixOf lfData (encAll gs) = false := by
      rcases encAll_head _ hwf with h0 | ⟨r', h0⟩ <;> rw [h0] <;> simp [lfData, List.isPrefixOf]
    rcases hst with ⟨h1, -⟩ | ⟨-, -, -, rfl⟩
    · rw [hnot] at h1; simp at h1
    · rw [frames_encAll _ hwf] at hfr
      cases hfr
      obtain ⟨-, -, h3⟩ := tailWalk_spec s _ false true t hw
      rcases h3 g hg with h | h | h <;> omega

/-- **Cross-request soundness (§5.3.1).** For request `n+1` (stream `2(n+1)+1`), whatever the provider
sent on request `n`'s stream, an accepted disclosure that starts at a frame boundary yields a suffix of
the last event of stream `2(n+1)+1` (equal to it when line-aligned): the usage comes from the request's
own stream. The hypothesis is only about the request's own stream. -/
theorem cross_request (acc : Bytes → Bool) (n : Nat) (Js : List Bytes) (fs : List Frame)
    (hwf : ∀ f ∈ fs, f.WF) (hon : HonestChat (reqStream (n + 1)) Js fs) (i : Nat) (text U : Bytes)
    (hp : parseUsageTail (encAll (fs.drop i)) (reqStream (n + 1)) = some text)
    (hu : usageEvent acc text = some U) :
    ∃ Js' J, Js = Js' ++ [J] ∧ U <:+ J ∧ (EndsLF (dataText (reqStream (n + 1)) (fs.take i)) → U = J) :=
  usage_tail_sound_at_frame acc _ Js fs hwf hon i text U hp hu

/-- The interval rule (§5.4, h2_session.rs `on_disclose`: `first_abs ≥ s_k`). Frames are located by the
server record they start in. If every frame of request `n`'s stream arrived before `S_{n+1}` (requests
are sequential: `request` n+1 is accepted only after n's settlement, and n's disclosure ran to the last
record N held, END_STREAM included) and the disclosure covers only records `≥ first ≥ S_{n+1}`, then
none of request `n`'s frames is covered.

This is arithmetic over its two hypotheses: `hprev` (every frame of request `n`'s stream arrived before
`S_{n+1}`: sequential requests, the provider's H8) and `hfirst` (the code's check `first ≥ s_k`) are the
content of the claim. It does not derive them. -/
theorem interval_excludes_previous (located : List (Nat × Frame)) (n S first : Nat)
    (hprev : ∀ p ∈ located, p.2.stream = reqStream n → p.1 < S) (hfirst : S ≤ first) :
    ∀ p ∈ located.filter (fun p => first ≤ p.1), p.2.stream ≠ reqStream n := by
  intro p hp heq
  simp only [List.mem_filter, decide_eq_true_eq] at hp
  have := hprev p hp.1 heq
  omega

theorem reqStream_ne (n : Nat) : reqStream n ≠ reqStream (n + 1) ∧ reqStream n ≠ 0 ∧
    (n ≥ 1 → reqStream n ≠ 1) := by
  unfold reqStream; omega

/-! ### Necessity: the stream check is load-bearing -/

/-- A grammar without the stream check on DATA (any DATA frame not on the probe stream counts). -/
def tailStepLoose (s : Nat) (ended : Bool) (f : Frame) : Option (Bool × Bytes) :=
  if f.ty = tDATA ∧ f.stream ≠ 1 then
    if ended ∨ ¬ (f.flags = 0 ∨ f.flags = 1) then none else some (f.flags = 1, f.payload)
  else tailStep s ended f

def tailWalkLoose (s : Nat) : Bool → List Frame → Option (Bool × Bytes)
  | e, [] => some (e, [])
  | e, f :: fs =>
    match tailStepLoose s e f with
    | none => none
    | some (e', t) =>
      match tailWalkLoose s e' fs with
      | none => none
      | some (e'', t') => some (e'', t ++ t')

/-- ASCII text as bytes (kernel-reducible; for the examples). -/
def strB (x : String) : Bytes := x.toList.map Char.toNat

/-- Request 1's (stream 3) usage event, and request 2's (stream 5). -/
def U3 : Bytes := strB "{\"u\":3}"
def U5 : Bytes := strB "{\"u\":5}"
def dataF (s fl : Nat) (p : Bytes) : Frame := ⟨tDATA, fl, s, p⟩

/-- Without the stream check, frames of request 1 (stream 3) followed by an empty END_STREAM DATA of
request 2 (stream 5) would yield request 1's usage for request 2. With the check, N refuses. -/
theorem stream_check_load_bearing :
    let fs := [dataF 3 0 (block U3), dataF 3 0 (dataSp ++ strB "[DONE]\n\n"), dataF 5 1 []]
    tailWalkLoose 5 false fs = some (true, dataSp ++ U3 ++ doneTail) ∧
    usageEvent (fun _ => true) (dataSp ++ U3 ++ doneTail) = some U3 ∧
    parseUsageTail (encAll fs) 5 = none := by
  decide

/-! ### Why H8 forbids frames after END_STREAM: the LF start does not name its stream -/

/-- **The cross-request claim needs H8 in the LF-start case.** A provider that
(against RFC 9113 §5.1, a DATA frame on a closed stream) repeats request 1's tail in a late DATA frame of
stream 3 inside request 2's interval, just before request 2's empty END_STREAM frame. R starts at the LF
inside that late frame: the text before the first 0 byte is taken as the request's event text without
any stream id, and N accepts request 1's usage for request 2 although stream 5 honestly carried `U5`.
Such a provider breaks H8 (§5.6: no frame on a stream after its END_STREAM), which §5.3.1 names as the
assumption this rests on. -/
theorem lf_start_counterexample :
    let late := dataF 3 0 (strB "x\ndata: " ++ U3 ++ doneTail)
    let fs := [dataF 5 0 (block U5 ++ dataSp ++ strB "[DONE]\n\n"), late, dataF 5 1 []]
    -- stream 5 is an honest chat stream with last event U5
    dataText 5 fs = sse [U5] ∧
    -- R = from the LF inside the late stream-3 frame to the end
    parseUsageTail ((10 :: dataSp ++ U3 ++ doneTail) ++ encAll [dataF 5 1 []]) 5
      = some (dataSp ++ U3 ++ doneTail) ∧
    usageEvent (fun _ => true) (dataSp ++ U3 ++ doneTail) = some U3 ∧ U3 ≠ U5 := by
  decide

/-- The frame-boundary DATA start in the middle of an event: the grammar does
not require the DATA frame that starts R to start at an event boundary, so R may begin at a `data: `
*inside* the last event's JSON (a label string like `"model":"data: x"`). The disclosed U is then a
proper suffix of `J_m` (theorem `usage_tail_sound_at_frame` gives only `U <:+ J_m` there). It is
harmless only because such a suffix is never valid JSON (it starts inside a string: an odd number of
unescaped quotes), which is the JSON parser's property, not the grammar's. -/
theorem mid_event_frame_start :
    let J := strB "{\"model\":\"data: \"}"
    let fs := [dataF 3 0 (strB "data: {\"model\":\""), dataF 3 0 (strB "data: \"}\n\ndata: [DONE]\n\n"),
               dataF 3 1 []]
    dataText 3 fs = sse [J] ∧
    parseUsageTail (encAll (fs.drop 1)) 3 = some (dataSp ++ strB "\"}" ++ doneTail) ∧
    usageEvent (fun _ => true) (dataSp ++ strB "\"}" ++ doneTail) = some (strB "\"}") := by
  decide

end Routstr.Disclosure

namespace Routstr.Disclosure

/-! ## (3) Error head and refusal disclosures (claim 11, §5.4, §5.4.1, risks 5 and 12) -/

/-- The frames allowed before a response head (h2.rs `parse_error_head`, prefix loop): exactly the
skippable kinds of the usage tail grammar (same arms in h2.rs). -/
def beforeHead (s : Nat) (f : Frame) : Bool :=
  !(f.ty == tHEADERS && f.stream == s) && skippable s f

/-- h2.rs `parse_error_head`, list form: R is a sequence of complete frames, the last one HEADERS on the
stream with END_HEADERS (flags 4 or 5), the ones before it allowed; the block's `:status` (decoded by
`status`, an abstraction of `hpack::response_status`) is 400..599. -/
def parseErrorHead (status : Bytes → Option Nat) (r : Bytes) (s : Nat) : Option Nat :=
  match frames r with
  | none => none
  | some fs =>
    match fs.getLast? with
    | none => none
    | some h =>
      if fs.dropLast.all (beforeHead s) && h.ty == tHEADERS && h.stream == s &&
          (h.flags == 4 || h.flags == 5) then
        match status h.payload with
        | some st => if 400 ≤ st ∧ st < 600 then some st else none
        | none => none
      else none

/-- 31-bit last-stream-id and 32-bit codes of a payload (big-endian). -/
def be32 (b : Bytes) (o : Nat) : Nat :=
  match b.drop o with
  | a :: c :: d :: e :: _ => a * 16777216 + c * 65536 + d * 256 + e
  | _ => 0

/-- The refusing frame (h2.rs `parse_refusal`): RST_STREAM(REFUSED_STREAM = 7) on the stream (only when
`rstAllowed`, i.e. a record of the request was written), or GOAWAY(NO_ERROR) on stream 0 with
last-stream-id below the stream. -/
def isRefusal (s : Nat) (rstAllowed : Bool) (f : Frame) : Bool :=
  (f.ty == tRST && f.stream == s && f.payload.length == 4 && be32 f.payload 0 == 7 && rstAllowed) ||
  (f.ty == tGOAWAY && f.stream == 0 && 8 ≤ f.payload.length && be32 f.payload 0 % 2147483648 < s &&
    be32 f.payload 4 == 0)

/-- Frames allowed before the refusal (h2.rs `parse_refusal`, the `ok` arms). -/
def beforeRefusal (s : Nat) (f : Frame) : Bool :=
  (f.ty == tSETTINGS && f.stream == 0 && f.payload.length % 6 == 0 && (f.flags == 0 || f.flags == 1)) ||
  (f.ty == tPING && f.stream == 0 && f.payload.length == 8) ||
  (f.ty == tGOAWAY && f.stream == 0 && 8 ≤ f.payload.length && s ≤ be32 f.payload 0 % 2147483648) ||
  (f.ty == tWU && f.payload.length == 4 && (f.stream == 0 || f.stream == s)) ||
  (f.stream == 1 && probeKinds.contains f.ty)

/-- h2.rs `parse_refusal`, list form; returns the refusing frame. -/
def parseRefusal (r : Bytes) (s : Nat) (rstAllowed : Bool) : Option Frame :=
  if s = 1 ∨ s = 0 then none else
  match frames r with
  | none => none
  | some fs =>
    match fs.getLast? with
    | none => none
    | some h =>
      if isRefusal s rstAllowed h && fs.dropLast.all (fun f => !isRefusal s rstAllowed f && beforeRefusal s f)
      then some h else none

theorem getLast?_split {fs : List Frame} {h : Frame} (hl : fs.getLast? = some h) :
    fs = fs.dropLast ++ [h] := by
  have hne : fs ≠ [] := by intro h0; subst h0; simp at hl
  have := List.dropLast_concat_getLast hne
  rw [List.getLast?_eq_some_getLast hne] at hl
  cases hl
  exact this.symm

/-- Bytes of a prefix of the provider's plaintext are bytes. -/
theorem prefix_bytes {R T : Bytes} {gs : List Frame} (hwf : ∀ g ∈ gs, g.WF) (hR : R ++ T = encAll gs) :
    ∀ b ∈ R, b < 256 := fun b hb => encAll_bytes gs hwf b (hR ▸ List.mem_append_left T hb)

/-- The walk from a frame boundary visits exactly the provider's frames: if R is a prefix of the
encoding of the provider's frames `gs` (R starts at a frame boundary, H9) and R parses as frames `fs`,
then `fs` is a prefix of `gs`. -/
theorem walk_is_provider_frames {R T : Bytes} {gs fs : List Frame} (hwf : ∀ g ∈ gs, g.WF)
    (hR : R ++ T = encAll gs) (hfr : frames R = some fs) : ∃ ts, gs = fs ++ ts := by
  obtain ⟨h1, h2⟩ := frames_sound R fs (prefix_bytes hwf hR) hfr
  subst h1
  obtain ⟨ts, hts, -⟩ := encAll_prefix fs gs T h2 hwf hR
  exact ⟨ts, hts⟩

/-- **Error head soundness (claim 11, §5.4 `disclose_head`).** Under H9 (server record `i` starts at a
frame boundary of the provider's frame stream: R, the plaintext from its byte 0 by π_WIN soundness, is a
prefix of the encoding of the provider's frames `gs` from there), an accepted `disclose_head` shows a
HEADERS frame the provider really sent on the request's stream, with END_HEADERS and the decoded
`:status` in 400..599, and before it (from record `i` on) the provider sent nothing on the stream but
WINDOW_UPDATE. Assumptions: H9 (as the hypothesis `hR`), π_WIN soundness (R is the plaintext).

What it does not say: anything about the records between `S_k` and record `i`, which the client chooses
(`record ≥ S_k`). That the disclosed head is the stream's response, not a second `:status` after a 2xx
the client skipped, rests on the provider speaking HTTP/2: after a final response a stream carries DATA
and at most one trailer block, and a trailer has no pseudo-header (RFC 9113 §8.1, §8.3.2). A provider that
sent a `:status 4xx` HEADERS after a `200` on the same stream could be disclosed as an error head
(`error_head_after_a_2xx` below). -/
theorem error_head_sound (status : Bytes → Option Nat) (s : Nat) (hs : s ≠ 0 ∧ s ≠ 1)
    (gs : List Frame) (hwf : ∀ g ∈ gs, g.WF) (R T : Bytes) (hR : R ++ T = encAll gs) (st : Nat)
    (hacc : parseErrorHead status R s = some st) :
    ∃ pre h rest, gs = pre ++ h :: rest ∧ h.ty = tHEADERS ∧ h.stream = s ∧
      (h.flags = 4 ∨ h.flags = 5) ∧ status h.payload = some st ∧ 400 ≤ st ∧ st < 600 ∧
      ∀ g ∈ pre, g.stream = s → g.ty = tWU := by
  unfold parseErrorHead at hacc
  cases hfr : frames R with
  | none => simp [hfr] at hacc
  | some fs =>
    simp only [hfr] at hacc
    cases hl : fs.getLast? with
    | none => simp [hl] at hacc
    | some h =>
      simp only [hl] at hacc
      split at hacc
      · rename_i hc
        simp only [Bool.and_eq_true, beq_iff_eq, Bool.or_eq_true, List.all_eq_true] at hc
        obtain ⟨⟨⟨hpre, hty⟩, hst⟩, hfl⟩ := hc
        cases hsta : status h.payload with
        | none => simp [hsta] at hacc
        | some st' =>
          simp only [hsta] at hacc
          split at hacc
          · rename_i hrange
            cases hacc
            obtain ⟨ts, hts⟩ := walk_is_provider_frames hwf hR hfr
            refine ⟨fs.dropLast, h, ts, ?_, hty, hst, hfl, hsta, hrange.1, hrange.2, ?_⟩
            · rw [hts, getLast?_split hl]; simp
            · intro g hg hgs
              have := hpre g hg
              simp [beforeHead, skippable, tHEADERS, tSETTINGS, tPING, tGOAWAY, tWU, probeKinds] at this
              simp [tWU]; omega
          · simp at hacc
      · simp at hacc

/-- The provider refused stream `s` without processing it, in the sense of RFC 9113 §8.7 (assumed):
in the provider's frame stream, the first frame on `s` that is not a WINDOW_UPDATE is
RST_STREAM(REFUSED_STREAM) on `s`, or a GOAWAY(NO_ERROR) with last-stream-id below `s` comes before any
such frame. -/
def RefusedBeforeAnswer (s : Nat) (rstAllowed : Bool) (full : List Frame) : Prop :=
  ∃ pre h rest, full = pre ++ h :: rest ∧ isRefusal s rstAllowed h = true ∧
    ∀ g ∈ pre, g.stream = s → g.ty = tWU

/-- **Refusal soundness (§5.4.1 `disclose_reset`).** `full = before ++ gs`: the provider's frames, `gs`
from the start of record `i`. Hypotheses: H9 for record `i` (`hR`: R is a prefix of the encoding of `gs`),
and *causality with `i ≤ S_k`*: the provider sent nothing on the request's stream before record `i`
(it cannot answer a stream before N wrote the request's first record, which N writes only after
counting `S_k ≥ i` records). Then the provider's frame stream shows a refusal before any answer on the
stream: nothing on it but WINDOW_UPDATE, then the refusing frame. With RFC 9113 §8.7 the request was not
processed.

Not in the statement: `rstAllowed` is only "a record of the request was written". The sidecar's further
rule since 6a07038 (an RST_STREAM counts only in a server record `S_k` or later, since an earlier one
resets a stream the provider had not seen yet; PROTOCOL-V3.md §5.4.1, §12.8) needs record indices, which
this model does not have. -/
theorem refusal_sound (s : Nat) (rstAllowed : Bool) (before gs : List Frame)
    (hwf : ∀ g ∈ gs, g.WF) (causal : ∀ g ∈ before, g.stream ≠ s)
    (R T : Bytes) (hR : R ++ T = encAll gs) (h : Frame)
    (hacc : parseRefusal R s rstAllowed = some h) :
    RefusedBeforeAnswer s rstAllowed (before ++ gs) := by
  unfold parseRefusal at hacc
  split at hacc
  · simp at hacc
  · rename_i hs
    cases hfr : frames R with
    | none => simp [hfr] at hacc
    | some fs =>
      simp only [hfr] at hacc
      cases hl : fs.getLast? with
      | none => simp [hl] at hacc
      | some h' =>
        simp only [hl] at hacc
        split at hacc
        · rename_i hc
          cases hacc
          simp only [Bool.and_eq_true, List.all_eq_true] at hc
          obtain ⟨hrf, hpre⟩ := hc
          obtain ⟨ts, hts⟩ := walk_is_provider_frames hwf hR hfr
          refine ⟨before ++ fs.dropLast, h, ts, ?_, hrf, ?_⟩
          · rw [hts, getLast?_split hl]; simp
          · intro g hg hgs
            simp only [List.mem_append] at hg
            rcases hg with hg | hg
            · exact absurd hgs (causal g hg)
            · have := (hpre g hg)
              simp [beforeRefusal, isRefusal, tSETTINGS, tPING, tGOAWAY, tWU, tRST, probeKinds] at this
              simp [tWU]; omega
        · simp at hacc

/-! ### The zero bytes of a frame header (the risk 5/12 mitigation) -/

/-- A record whose first byte is not 0 is never walked: the frame length field would be ≥ 2^16 > 2^14.
So a walk can never start inside JSON text (which has no 0 byte). -/
theorem frames_nonzero_start (b : Nat) (r : Bytes) (hb : b ≠ 0) (hb' : b < 256) :
    frames (b :: r) = none := by
  unfold frames
  match r with
  | b1 :: b2 :: ty :: fl :: s0 :: s1 :: s2 :: s3 :: rest =>
    simp only [List.length_cons, parseFramesF]
    have : MAXF < b * 65536 + b1 * 256 + b2 := by unfold MAXF; omega
    simp [this]
  | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _] | [_, _, _, _, _] | [_, _, _, _, _, _]
  | [_, _, _, _, _, _, _] => simp [parseFramesF]

theorem errorHead_nonzero_start (status : Bytes → Option Nat) (b : Nat) (r : Bytes) (s : Nat)
    (hb : b ≠ 0) (hb' : b < 256) : parseErrorHead status (b :: r) s = none := by
  simp [parseErrorHead, frames_nonzero_start b r hb hb']

theorem refusal_nonzero_start (b : Nat) (r : Bytes) (s : Nat) (rst : Bool)
    (hb : b ≠ 0) (hb' : b < 256) : parseRefusal (b :: r) s rst = none := by
  unfold parseRefusal; split
  · rfl
  · simp [frames_nonzero_start b r hb hb']

/-- A usage tail cannot start at a frame header inside text either: only the LF form starts in text. -/
theorem usageTail_nonzero_start (b : Nat) (r : Bytes) (s : Nat) (hb : b ≠ 0) (hb' : b < 256)
    (hlf : b ≠ 10) : parseUsageTail (b :: r) s = none := by
  cases h : parseUsageTail (b :: r) s with
  | none => rfl
  | some text =>
    exfalso
    obtain ⟨text0, rest, fs, t, hst, hfr, -, -, -⟩ := parseUsageTail_spec h
    rcases hst with ⟨h1, -⟩ | ⟨-, -, -, rfl⟩
    · simp [lfData, List.isPrefixOf] at h1; omega
    · rw [frames_nonzero_start b r hb hb'] at hfr; simp at hfr

/-- **Which zero bytes the walk requires.** Every frame header an accepted walk passes has byte 0 = 0
(length ≤ 2^14) and, for the streams the walk accepts (0, 1 or the request's `s`), bytes 5, 6, 7 = 0
when `s < 2^8` (and byte 8 = 0 on stream 0). So a fabricated header needs four 0 bytes at fixed
offsets (0, 5, 6, 7); JSON text has none. -/
theorem header_zero_bytes (f : Frame) (hwf : f.WF) (s : Nat) (hs : s < 256)
    (hst : f.stream = s ∨ f.stream = 0 ∨ f.stream = 1) :
    ∃ b1 b2 b8, hdr f = [0, b1, b2, f.ty, f.flags, 0, 0, 0, b8] ∧ b1 ≤ 64 ∧
      (f.stream = 0 → b8 = 0) := by
  obtain ⟨hl, -⟩ := hwf
  unfold MAXF at hl
  refine ⟨f.payload.length / 256 % 256, f.payload.length % 256, f.stream % 256, ?_, ?_, ?_⟩
  · simp only [hdr, List.cons.injEq]
    refine ⟨by omega, trivial, trivial, trivial, trivial, by omega, by omega, by omega, trivial⟩
  · omega
  · intro h0; rw [h0]
  all_goals omega

/-! ### Necessity of H9 (risk 5, risk 12): a record that does not start at a frame boundary -/

/-- A minimal `:status` decoder for the examples: the indexed static-table forms (RFC 7541 Appendix A:
8 → 200, 9 → 204, 10 → 206, 11 → 304, 12 → 400, 13 → 404, 14 → 500), the form `hpack::response_status`
accepts too. -/
def staticStatus : Bytes → Option Nat
  | [b] => if b = 0x88 then some 200 else if b = 0x89 then some 204 else if b = 0x8a then some 206
    else if b = 0x8b then some 304 else if b = 0x8c then some 400 else if b = 0x8d then some 404
    else if b = 0x8e then some 500 else none
  | _ => none

/-- A fabricated error head: the bytes of `HEADERS(END_HEADERS, stream 3, block 0x8c = :status 400)`. -/
def fakeHead : Bytes := encAll [⟨tHEADERS, 4, 3, [0x8c]⟩]

/-- **Necessity of H9 / risk 5.** If the model's output could hold raw bytes, a DATA payload of the
answer (stream 3, a 200 response) could contain `fakeHead`. A server record starting inside that payload
(not at a frame boundary) then walks to a fabricated HEADERS frame with `:status` 400 that the provider
never sent: the request would settle for the 400's price. -/
theorem fabricated_error_head :
    let gs : List Frame := [⟨tHEADERS, 4, 3, [0x88]⟩, ⟨tDATA, 0, 3, strB "ab" ++ fakeHead⟩, ⟨tDATA, 1, 3, []⟩]
    -- R: from the record's byte 0, which falls at offset 2 inside the DATA payload
    parseErrorHead staticStatus fakeHead 3 = some 400 ∧
    (encAll gs).drop (10 + 9 + 2) = fakeHead ++ encAll [⟨tDATA, 1, 3, []⟩] ∧
    -- the provider sent no HEADERS frame with status 400
    (∀ g ∈ gs, g.ty = tHEADERS → staticStatus g.payload = some 200) := by
  decide

/-- **What `error_head_sound` leaves to the provider** (2026-12-08 review): on a stream that answered `200`
and sent DATA, a later HEADERS frame with `:status 400`, disclosed from its own record, is accepted as the
error head. An HTTP/2 provider never sends it (RFC 9113 §8.1: no second final response, trailers carry no
pseudo-header); the theorem's guarantee starts at the disclosed record. -/
theorem error_head_after_a_2xx :
    let full : List Frame := [⟨tHEADERS, 4, 3, [0x88]⟩, ⟨tDATA, 0, 3, strB "hi"⟩, ⟨tHEADERS, 5, 3, [0x8c]⟩]
    parseErrorHead staticStatus (encAll (full.drop 2)) 3 = some 400 ∧
      (full.head?.map (fun f => staticStatus f.payload)) = some (some 200) := by
  decide

/-- **The mitigation (§5.4: "a frame header (with its zero bytes) … which JSON text never has").** If
every DATA payload is 0-free text (JSON), then a record starting anywhere strictly inside a DATA payload
cannot start an accepted error head, refusal or frame-start usage tail. -/
theorem no_walk_from_text (status : Bytes → Option Nat) (s : Nat) (rst : Bool) (t rest : Bytes)
    (ht : t ≠ []) (hz : 0 ∉ t) (hb : ∀ b ∈ t, b < 256) :
    parseErrorHead status (t ++ rest) s = none ∧ parseRefusal (t ++ rest) s rst = none := by
  cases t with
  | nil => exact absurd rfl ht
  | cons b bs =>
    have hb0 : b ≠ 0 := fun h => hz (h ▸ List.mem_cons_self)
    have hb1 : b < 256 := hb b List.mem_cons_self
    exact ⟨errorHead_nonzero_start status b _ s hb0 hb1, refusal_nonzero_start b _ s rst hb0 hb1⟩

/-- **The gap the zero-byte argument leaves.** It covers text only. Binary bytes of the
provider (frame headers, HPACK blocks whose Huffman code yields 0 bytes for digit strings, SETTINGS,
PING, WINDOW_UPDATE payloads, GOAWAY debug data) are not excluded: a record that starts inside a GOAWAY's
debug data that happens to hold `fakeHead` walks to a fabricated 400. Only H9 excludes it. (C does not
choose these bytes, so the residual is a provider-behaviour assumption, not a client attack.) -/
theorem fabricated_from_binary :
    let goaway : Frame := ⟨tGOAWAY, 0, 0, [127, 255, 255, 255, 0, 0, 0, 0] ++ fakeHead⟩
    let gs : List Frame := [goaway, ⟨tHEADERS, 5, 3, [0x88]⟩]
    (encAll gs).drop (9 + 8) = fakeHead ++ encAll [⟨tHEADERS, 5, 3, [0x88]⟩] ∧
    parseErrorHead staticStatus fakeHead 3 = some 400 := by
  decide

/-- **Necessity of `i ≤ S_k` for a refusal (§5.4.1 "starting at a record after S_k is refused").** The
provider answered stream 3 (HEADERS 200, DATA) and later reset it with REFUSED_STREAM (an RFC
violation, or a reset after a response). A walk that starts after the answer accepts the refusal;
the provider's frame stream does not show a refusal before an answer. -/
theorem refusal_needs_interval_start :
    let rst : Frame := ⟨tRST, 0, 3, [0, 0, 0, 7]⟩
    let full : List Frame := [⟨tHEADERS, 4, 3, [0x88]⟩, ⟨tDATA, 0, 3, strB "data: x"⟩, rst]
    parseRefusal (encAll [rst]) 3 true = some rst ∧
    parseRefusal (encAll full) 3 true = none ∧
    ¬ (∀ g ∈ full.take 2, g.stream = 3 → g.ty = tWU) := by
  decide

/-- Non-vacuity: an honest error head after a WINDOW_UPDATE and a probe-stream frame in its record. -/
theorem error_head_example :
    parseErrorHead staticStatus
      (encAll [⟨tWU, 0, 0, [0, 0, 1, 0]⟩, ⟨tDATA, 1, 1, strB "x"⟩, ⟨tHEADERS, 4, 3, [0x8d]⟩]) 3
      = some 404 := by decide

/-- Non-vacuity: honest refusals (both forms). -/
theorem refusal_examples :
    parseRefusal (encAll [⟨tSETTINGS, 0, 0, []⟩, ⟨tRST, 0, 3, [0, 0, 0, 7]⟩]) 3 true
      = some ⟨tRST, 0, 3, [0, 0, 0, 7]⟩ ∧
    parseRefusal (encAll [⟨tGOAWAY, 0, 0, [0, 0, 0, 1, 0, 0, 0, 0]⟩]) 3 false
      = some ⟨tGOAWAY, 0, 0, [0, 0, 0, 1, 0, 0, 0, 0]⟩ ∧
    -- RST only once a record of the request was written; REFUSED_STREAM only; GOAWAY NO_ERROR only
    parseRefusal (encAll [⟨tRST, 0, 3, [0, 0, 0, 7]⟩]) 3 false = none ∧
    parseRefusal (encAll [⟨tRST, 0, 3, [0, 0, 0, 8]⟩]) 3 true = none ∧
    parseRefusal (encAll [⟨tGOAWAY, 0, 0, [0, 0, 0, 1, 0, 0, 0, 2]⟩]) 3 true = none ∧
    parseRefusal (encAll [⟨tGOAWAY, 0, 0, [0, 0, 0, 3, 0, 0, 0, 0]⟩]) 3 true = none := by
  decide

end Routstr.Disclosure

namespace Routstr.Disclosure

/-! ## (4) The epoch claim (claim 12, §7.1) -/

/-- zkbench `MAX_SERVER_KEY_UPDATES`. -/
def MAX_KU : Nat := 16

/-- h2_session.rs `epoch_floor`: the index of the first record of the claimed epoch; refused when
`key_updates > 16`, when exactly one of `key_updates`, `epoch_start` is 0, or when the floor is past the
records received. -/
def epochFloor (ku es hs received : Nat) : Option Nat :=
  if MAX_KU < ku ∨ ¬ ((ku = 0) ↔ (es = 0)) then none
  else if hs + es ≤ received then some (hs + es) else none

/-- Every claim N's bounds admit, listed. -/
def claimsList (hs received : Nat) : List (Nat × Nat) :=
  (0, 0) :: (List.range 16).flatMap (fun k => (List.range (received - hs)).map (fun e => (k + 1, e + 1)))

theorem epochFloor_some_iff (ku es hs received : Nat) (hle : hs ≤ received) :
    (epochFloor ku es hs received).isSome ↔ (ku, es) ∈ claimsList hs received := by
  unfold epochFloor claimsList MAX_KU
  simp only [List.mem_cons, Prod.mk.injEq, List.mem_flatMap, List.mem_range, List.mem_map]
  constructor
  · intro h
    split at h
    · simp at h
    · rename_i h1
      split at h
      · rename_i h2
        by_cases hk : ku = 0
        · left; exact ⟨hk, by omega⟩
        · right; exact ⟨ku - 1, by omega, es - 1, by omega, by omega, by omega⟩
      · simp at h
  · intro h
    rcases h with ⟨rfl, rfl⟩ | ⟨k, hk, e, he, h1, h2⟩
    · simp [hle]
    · have h3 : ¬ (16 < ku ∨ ¬ ((ku = 0) ↔ (es = 0))) := by omega
      rw [ite_eq_right_of_eq_false _ _ (eq_false h3), ite_eq_left_of_eq_true _ _ (eq_true (by omega))]; rfl

/-- **The number of epoch claims C can try** for one disclosure: `1 + 16·(received − hs)`, at most
`17 ×` the application records received (§7.1: "17 counts, one start per record N holds"). -/
theorem sum_range_const (n c : Nat) : ((List.range n).map (fun _ => c)).sum = n * c := by
  induction n with
  | zero => simp
  | succ n ih => rw [List.range_succ, List.map_append, List.sum_append, ih]; simp [Nat.succ_mul]

theorem claims_count (hs received : Nat) :
    (claimsList hs received).length = 1 + 16 * (received - hs) := by
  simp [claimsList, List.length_flatMap, sum_range_const]
  omega

theorem claims_le (hs received : Nat) : (claimsList hs received).length ≤ 17 * (received - hs + 1) := by
  rw [claims_count]; omega

/-- The provider's true key epochs: for server record `j`, the KeyUpdate count of its epoch and the
index of the epoch's first record. -/
structure Epochs where
  hs : Nat
  epochOf : Nat → Nat × Nat

/-- A claim `(ku, es)` is right for record `j`. -/
def Epochs.Right (E : Epochs) (ku es j : Nat) : Prop := E.epochOf j = (ku, E.hs + es)

/-- The circuit's decryption: record `j`'s ciphertext (N's own relay buffer) under the key after `ku`
server KeyUpdates and sequence number `seq` (§7.1). Abstract. -/
abbrev Dec := Nat → Nat → Nat → Bytes

/-- The plaintext the circuit compares with the disclosed bytes, for a claim and covered records. -/
def assemble (dec : Dec) (hs ku es : Nat) (js : List Nat) : Bytes :=
  js.flatMap (fun j => dec ku (j - (hs + es)) j)

/-- **Assumption (§7.1, "a pseudorandom string that does is negligible").** For every claim N's bounds
admit (at most 17 × records, `claims_count`), a claim that is wrong for some covered record makes the
circuit's plaintext (pseudorandom: AES-GCM under a key or nonce the provider did not use) fail the strict
grammar `G`. Stated per claim; the union bound over the finitely many admissible claims is what makes it
negligible. Not an axiom: a hypothesis of `epoch_sound`. -/
def WrongKeyNeverParses (E : Epochs) (dec : Dec) (G : Bytes → Bool) (received : Nat) : Prop :=
  ∀ ku es, (epochFloor ku es E.hs received).isSome →
    ∀ js : List Nat, (∃ j ∈ js, ¬ E.Right ku es j) → G (assemble dec E.hs ku es js) = false

theorem flatMap_congr' {f g : Nat → Bytes} : ∀ js : List Nat, (∀ j ∈ js, f j = g j) →
    js.flatMap f = js.flatMap g
  | [], _ => rfl
  | j :: js, h => by
    simp only [List.flatMap_cons]
    rw [h j (by simp), flatMap_congr' js (fun k hk => h k (by simp [hk]))]

/-- **The epoch claim gains C nothing (claim 12).** If N's bounds admit the claim (`epochFloor`), every
covered record is in the claimed epoch's range (`≥` the floor, received), the proof shows the circuit's
plaintext equals the disclosed `R`, and `R` parses, then the claim is right for every covered record and
`R` is the provider's true plaintext. Assumption: `WrongKeyNeverParses` for the admissible claims, and
`htrue`: decrypting under the true epoch gives the provider's plaintext `pt`. -/
theorem epoch_sound (E : Epochs) (dec : Dec) (G : Bytes → Bool) (pt : Nat → Bytes) (received : Nat)
    (htrue : ∀ j ku st, E.epochOf j = (ku, st) → dec ku (j - st) j = pt j)
    (hwk : WrongKeyNeverParses E dec G received)
    (ku es fl : Nat) (hfl : epochFloor ku es E.hs received = some fl) (js : List Nat) (R : Bytes)
    (hproof : R = assemble dec E.hs ku es js) (hG : G R = true) :
    (∀ j ∈ js, E.Right ku es j) ∧ R = js.flatMap pt := by
  have hright : ∀ j ∈ js, E.Right ku es j := by
    intro j hj
    refine Classical.byContradiction fun hw => ?_
    have := hwk ku es (by simp [hfl]) js ⟨j, hj, hw⟩
    rw [← hproof] at this
    simp [this] at hG
  refine ⟨hright, ?_⟩
  rw [hproof]
  unfold assemble
  exact flatMap_congr' js (fun j hj => htrue j ku (E.hs + es) (hright j hj))

/-- The bounds are what keep the claims finite: without them (no `ku ≤ 16`, no `floor ≤ received`), for
every `n` there is a further admissible claim, so no union bound applies and C could search an
unbounded space for a wrong-key plaintext that parses. With them, `claims_count`. -/
theorem unbounded_without_checks (n : Nat) :
    ∃ ku es, n < es ∧ (ku = 0 ↔ es = 0) ∧ epochFloor ku es 2 (n + 2) = none := by
  refine ⟨1, n + 1, by omega, by omega, ?_⟩
  unfold epochFloor MAX_KU; simp; omega

/-- The "both 0 or both above 0" rule only trims the count (to `1 + 16n` from `17(n+1)`): it is not
load-bearing for soundness (a mixed claim is a wrong claim, refused by the same assumption). -/
theorem both_zero_rule_trims (hs received : Nat) :
    (claimsList hs received).length + 16 + (received - hs) = 17 * (received - hs + 1) := by
  rw [claims_count]; omega

/-- Non-vacuity: concrete bounds as h2_session.rs `an_epoch_start_out_of_range_is_refused` uses. -/
theorem epochFloor_examples :
    epochFloor 0 0 2 5 = some 2 ∧ epochFloor 1 3 2 5 = some 5 ∧ epochFloor 1 4 2 5 = none ∧
    epochFloor 0 1 2 5 = none ∧ epochFloor 1 0 2 5 = none ∧ epochFloor 17 1 2 5 = none ∧
    epochFloor 16 1 2 5 = some 3 ∧ (claimsList 2 5).length = 49 := by
  decide

/-- Non-vacuity for `epoch_sound`: one epoch (no KeyUpdate), a toy cipher (`dec` returns the
plaintext for the true key, else 0xff bytes), a grammar that needs a 0 byte first. -/
theorem epoch_sound_nonvacuous :
    let E : Epochs := ⟨2, fun _ => (0, 2)⟩
    let dec : Dec := fun ku _ j => if ku = 0 then [0, j] else [255, 255]
    let G : Bytes → Bool := fun b => b.head? == some 0
    WrongKeyNeverParses E dec G 4 ∧ G (assemble dec 2 0 0 [2, 3]) = true := by
  refine ⟨?_, by decide⟩
  intro ku es hfl js ⟨j, hj, hw⟩
  have hku : ku ≠ 0 := by
    intro h0; subst h0
    unfold epochFloor MAX_KU at hfl
    have hes : es = 0 := by
      by_cases he : es = 0
      · exact he
      · simp [he] at hfl
    subst hes
    exact hw rfl
  cases js with
  | nil => simp at hj
  | cons j0 js => simp [assemble, hku]

end Routstr.Disclosure

namespace Routstr.Disclosure

/-! ## (5) The usage event rule (§5.4, usage_rule.rs) on a small JSON AST

An executable JSON parser over bytes (objects keep their member list, so a repeated key is seen and
refused, as `usage_rule::parse_event` does) and the allow-list `check_usage_event`. Approximations, all
harmless for the shared vectors: a `\u` escape is kept as one code unit (a key spelled with a `\u`
escape of an ASCII letter equals the plain key, as in serde_json; non-ASCII escapes are not merged with
raw UTF-8), and numbers are compared exactly (serde reads them as f64 first: `|x| < 2^53` can differ for
values within 0.5 of 2^53 with a fraction). -/

inductive JV where
  | null
  | bool (b : Bool)
  | num (neg : Bool) (int : List Nat) (frac : Option (List Nat)) (exp : Option (Bool × List Nat))
  | str (s : List Nat)
  | arr (xs : List JV)
  | obj (ms : List (List Nat × JV))

def isWs (b : Nat) : Bool := b == 32 || b == 9 || b == 10 || b == 13
def skipWs (r : Bytes) : Bytes := r.dropWhile isWs
def isDigit (b : Nat) : Bool := 48 ≤ b && b ≤ 57

def hexVal (b : Nat) : Option Nat :=
  if 48 ≤ b ∧ b ≤ 57 then some (b - 48)
  else if 97 ≤ b ∧ b ≤ 102 then some (b - 87)
  else if 65 ≤ b ∧ b ≤ 70 then some (b - 55) else none

/-- A JSON string body after the opening quote. -/
def parseStrBody : Nat → Bytes → List Nat → Option (List Nat × Bytes)
  | 0, _, _ => none
  | _ + 1, [], _ => none
  | n + 1, b :: r, acc =>
    if b = 34 then some (acc.reverse, r)
    else if b = 92 then
      match r with
      | e :: r' =>
        if e = 34 ∨ e = 92 ∨ e = 47 then parseStrBody n r' (e :: acc)
        else if e = 98 then parseStrBody n r' (8 :: acc)
        else if e = 102 then parseStrBody n r' (12 :: acc)
        else if e = 110 then parseStrBody n r' (10 :: acc)
        else if e = 114 then parseStrBody n r' (13 :: acc)
        else if e = 116 then parseStrBody n r' (9 :: acc)
        else if e = 117 then
          match r' with
          | h1 :: h2 :: h3 :: h4 :: r'' =>
            match hexVal h1, hexVal h2, hexVal h3, hexVal h4 with
            | some a, some b', some c, some d => parseStrBody n r'' ((a * 4096 + b' * 256 + c * 16 + d) :: acc)
            | _, _, _, _ => none
          | _ => none
        else none
      | [] => none
    else if b < 32 then none
    else parseStrBody n r (b :: acc)

def digits (r : Bytes) : List Nat × Bytes := ((r.takeWhile isDigit).map (· - 48), r.dropWhile isDigit)

/-- JSON number grammar: `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`. -/
def parseNum (r : Bytes) : Option (JV × Bytes) :=
  let (neg, r1) := match r with | 45 :: t => (true, t) | _ => (false, r)
  let intPart : Option (List Nat × Bytes) :=
    match r1 with
    | 48 :: t => some ([0], t)
    | _ => let (ds, t) := digits r1; if ds.isEmpty then none else some (ds, t)
  match intPart with
  | none => none
  | some (ip, r2) =>
    let fracPart : Option (Option (List Nat) × Bytes) :=
      match r2 with
      | 46 :: t => let (ds, t') := digits t; if ds.isEmpty then none else some (some ds, t')
      | _ => some (none, r2)
    match fracPart with
    | none => none
    | some (fp, r3) =>
      let expPart : Option (Option (Bool × List Nat) × Bytes) :=
        match r3 with
        | e :: t =>
          if e = 101 ∨ e = 69 then
            let (en, t1) := match t with | 45 :: u => (true, u) | 43 :: u => (false, u) | _ => (false, t)
            let (ds, t2) := digits t1
            if ds.isEmpty then none else some (some (en, ds), t2)
          else some (none, r3)
        | [] => some (none, r3)
      match expPart with
      | none => none
      | some (ep, r4) => some (.num neg ip fp ep, r4)

mutual
def parseVal : Nat → Bytes → Option (JV × Bytes)
  | 0, _ => none
  | n + 1, r =>
    match skipWs r with
    | 110 :: 117 :: 108 :: 108 :: t => some (.null, t)
    | 116 :: 114 :: 117 :: 101 :: t => some (.bool true, t)
    | 102 :: 97 :: 108 :: 115 :: 101 :: t => some (.bool false, t)
    | 34 :: t => (parseStrBody (t.length + 1) t []).map (fun p => (.str p.1, p.2))
    | 91 :: t =>
      match skipWs t with
      | 93 :: t' => some (.arr [], t')
      | _ => parseElems n t []
    | 123 :: t =>
      match skipWs t with
      | 125 :: t' => some (.obj [], t')
      | _ => parseMembers n t []
    | r' => parseNum r'
def parseElems : Nat → Bytes → List JV → Option (JV × Bytes)
  | 0, _, _ => none
  | n + 1, r, acc =>
    match parseVal n r with
    | none => none
    | some (v, r1) =>
      match skipWs r1 with
      | 44 :: r2 => parseElems n r2 (v :: acc)
      | 93 :: r2 => some (.arr (v :: acc).reverse, r2)
      | _ => none
def parseMembers : Nat → Bytes → List (List Nat × JV) → Option (JV × Bytes)
  | 0, _, _ => none
  | n + 1, r, acc =>
    match skipWs r with
    | 34 :: t =>
      match parseStrBody (t.length + 1) t [] with
      | none => none
      | some (k, r1) =>
        match skipWs r1 with
        | 58 :: r2 =>
          match parseVal n r2 with
          | none => none
          | some (v, r3) =>
            match skipWs r3 with
            | 44 :: r4 => parseMembers n r4 ((k, v) :: acc)
            | 125 :: r4 =>
              let ms := ((k, v) :: acc).reverse
              -- usage_rule::parse_event: a key repeated in one object refuses the event
              if (ms.map Prod.fst).Nodup then some (.obj ms, r4) else none
            | _ => none
        | _ => none
    | _ => none
end

/-- Parse a whole JSON text (whitespace around it allowed, nothing else). -/
def parseJson (r : Bytes) : Option JV :=
  match parseVal (2 * r.length + 2) r with
  | some (v, rest) => if skipWs rest = [] then some v else none
  | none => none

def digitsVal (ds : List Nat) : Nat := ds.foldl (fun a d => a * 10 + d) 0

def TWO53 : Nat := 9007199254740992

/-- An unsigned integer every implementation reads alike (usage_rule.rs `uint`): digits only, below
2^53. `-0`, `5.0`, `1e1` are not (serde reads them as floats). -/
def JV.uint : JV → Bool
  | .num false ip none none => digitsVal ip < TWO53
  | _ => false

/-- usage_rule.rs `plain_number`: magnitude below 2^53 (exact rational comparison). -/
def JV.plain : JV → Bool
  | .num _ ip fp ep =>
    let fd := fp.getD []
    let m := digitsVal (ip ++ fd)
    let e : Int := (match ep with | some (true, ds) => -(digitsVal ds : Int) | some (false, ds) => (digitsVal ds : Int) | none => 0) - fd.length
    if m = 0 then true
    else if 0 ≤ e then (e.toNat ≤ 16 && m * 10 ^ e.toNat < TWO53)
    else if (ip ++ fd).length ≤ (-e).toNat then true
    else m < TWO53 * 10 ^ (-e).toNat
  | _ => false

def isAlpha (b : Nat) : Bool := (65 ≤ b && b ≤ 90) || (97 ≤ b && b ≤ 122)
def isAlnum (b : Nat) : Bool := isAlpha b || isDigit b

def finishReasons : List (List Nat) :=
  [strB "stop", strB "length", strB "tool_calls", strB "content_filter", strB "function_call"]
def emptyTextFields : List (List Nat) :=
  [strB "content", strB "reasoning", strB "reasoning_content", strB "refusal"]
def labelFields : List (List Nat) :=
  [strB "id", strB "object", strB "model", strB "provider", strB "service_tier", strB "system_fingerprint"]

def isIdent (s : List Nat) : Bool := 1 ≤ s.length && s.length ≤ 32 && s.all (fun b => isAlpha b || b == 95)
def isLabelStr (s : List Nat) : Bool :=
  s.length ≤ 128 && s.all (fun b => isAlnum b || (strB " ._:/@+-").contains b)

def JV.isNull : JV → Bool | .null => true | _ => false
def JV.strIn (p : List Nat → Bool) : JV → Bool | .str s => p s | _ => false
def JV.isEmptyArr : JV → Bool | .arr [] => true | _ => false

def deltaMemberOK (k : List Nat) (v : JV) : Bool :=
  if k = strB "role" then v.isNull || v.strIn (· == strB "assistant")
  else if k = strB "tool_calls" then v.isNull || v.isEmptyArr
  else if emptyTextFields.contains k then v.isNull || v.strIn (· == [])
  else false

def choiceMemberOK (k : List Nat) (v : JV) : Bool :=
  if k = strB "index" then v.uint
  else if k = strB "finish_reason" then v.isNull || v.strIn finishReasons.contains
  else if k = strB "native_finish_reason" then v.isNull || v.strIn isIdent
  else if k = strB "logprobs" then v.isNull
  else if k = strB "delta" then
    match v with
    | .obj ds => ds.all (fun p => deltaMemberOK p.1 p.2)
    | _ => false
  else false

/-- usage_rule.rs `check_choice`. -/
def checkChoice : JV → Bool
  | .obj ms => ms.all (fun p => choiceMemberOK p.1 p.2)
  | _ => false

def keyOK (k : List Nat) : Bool := 1 ≤ k.length && k.length ≤ 64 && k.all (fun b => isAlnum b || b == 95)

/-- usage_rule.rs `numeric_object`; the argument is the number of levels still allowed (3 for `usage`). -/
def numObj : Nat → JV → Bool
  | 0, _ => false
  | n + 1, .obj ms => ms.all (fun p => keyOK p.1 &&
      match p.2 with
      | .null => true
      | .bool _ => true
      | .num _ _ _ _ => p.2.plain
      | .obj _ => numObj n p.2
      | _ => false)
  | _ + 1, _ => false

def lookup (k : List Nat) : List (List Nat × JV) → Option JV
  | [] => none
  | (k', v) :: ms => if k = k' then some v else lookup k ms

/-- One top-level member. Checking `choices` and `usage` at every member (not only at the one a lookup
finds) is the same as usage_rule.rs once repeated keys are refused, which `parseJson` does. -/
def topMemberOK (k : List Nat) (x : JV) : Bool :=
  if k = strB "choices" then
    match x with
    | .arr cs => cs.length ≤ 1 && cs.all checkChoice
    | _ => false
  else if k = strB "usage" then numObj 3 x
  else if k = strB "created" then x.uint
  else if k = strB "cost" then x.isNull || x.plain || numObj 3 x
  else if labelFields.contains k then x.isNull || x.strIn isLabelStr
  else false

/-- usage_rule.rs `check_usage_event`. -/
def checkUsageEvent : JV → Bool
  | .obj ms =>
    ms.all (fun p => topMemberOK p.1 p.2) &&
    (lookup (strB "choices") ms).isSome &&
    (match lookup (strB "usage") ms with
     | some (.obj us) =>
       (match lookup (strB "prompt_tokens") us with | some x => x.uint | none => false) &&
       (match lookup (strB "completion_tokens") us with | some x => x.uint | none => false)
     | _ => false)
  | _ => false

/-- The event rule `acc` of `usageEvent`: parse (no repeated key) and the allow-list. -/
def usageAccept (U : Bytes) : Bool :=
  match parseJson U with
  | some v => checkUsageEvent v
  | none => false

/-! ### Why a disclosure carries no response text (§5.4) -/

mutual
def JV.strs : JV → List (List Nat)
  | .str s => [s]
  | .arr xs => strsL xs
  | .obj ms => strsM ms
  | _ => []
def strsL : List JV → List (List Nat)
  | [] => []
  | x :: xs => x.strs ++ strsL xs
def strsM : List (List Nat × JV) → List (List Nat)
  | [] => []
  | (_, x) :: ms => x.strs ++ strsM ms
end

theorem strsM_eq (ms : List (List Nat × JV)) : strsM ms = ms.flatMap (fun p => p.2.strs) := by
  induction ms with
  | nil => simp [strsM]
  | cons p ms ih => obtain ⟨k, x⟩ := p; simp [strsM, ih]

theorem strsL_eq (xs : List JV) : strsL xs = xs.flatMap JV.strs := by
  induction xs with
  | nil => simp [strsL]
  | cons x xs ih => simp [strsL, ih]

theorem strs_obj (ms : List (List Nat × JV)) : (JV.obj ms).strs = ms.flatMap (fun p => p.2.strs) := by
  rw [JV.strs, strsM_eq]

/-- The strings a choice may carry (§5.4): empty, `assistant`, a finish reason, an identifier. -/
def ChoiceStr (x : List Nat) : Prop :=
  x = [] ∨ x = strB "assistant" ∨ x ∈ finishReasons ∨ isIdent x = true

theorem uint_strs {v : JV} (h : v.uint = true) : v.strs = [] := by
  cases v <;> simp [JV.uint, JV.strs] at h ⊢

theorem plain_strs {v : JV} (h : v.plain = true) : v.strs = [] := by
  cases v <;> simp [JV.plain, JV.strs] at h ⊢

theorem nullOr_strs {v : JV} {p : List Nat → Bool} (h : (v.isNull || v.strIn p) = true) :
    ∀ x ∈ v.strs, p x = true := by
  cases v <;> simp [JV.isNull, JV.strIn, JV.strs] at h ⊢
  exact h

theorem numObj_strs : ∀ (n : Nat) (v : JV), numObj n v = true → v.strs = [] := by
  intro n
  induction n with
  | zero => intro v h; simp [numObj] at h
  | succ n ih =>
    intro v h
    cases v with
    | obj ms =>
      rw [strs_obj]
      simp only [numObj, List.all_eq_true] at h
      simp only [List.flatMap_eq_nil_iff]
      intro p hp
      have := h p hp
      obtain ⟨k, x⟩ := p
      simp only [Bool.and_eq_true] at this
      obtain ⟨-, hx⟩ := this
      cases x with
      | null => simp [JV.strs]
      | bool _ => simp [JV.strs]
      | num _ _ _ _ => simp [JV.strs]
      | obj _ => exact ih _ hx
      | str _ => simp at hx
      | arr _ => simp at hx
    | _ => simp [numObj] at h

/-- **A choice the rule accepts carries no response text (§5.4, "Why this discloses no response
text").** Every string value anywhere in an accepted choice is empty, `assistant`, one of the five
finish reasons, or an identifier `[A-Za-z_]{1,32}` (and every key is one of the fixed names). -/
theorem choice_no_text (c : JV) (h : checkChoice c = true) : ∀ x ∈ c.strs, ChoiceStr x := by
  cases c with
  | obj ms =>
    rw [strs_obj]
    simp only [checkChoice, List.all_eq_true] at h
    intro x hx
    simp only [List.mem_flatMap] at hx
    obtain ⟨⟨k, v⟩, hp, hx⟩ := hx
    have hk := h _ hp
    simp only [choiceMemberOK] at hk
    split at hk
    · rw [uint_strs hk] at hx; simp at hx
    · split at hk
      · exact Or.inr (Or.inr (Or.inl (by simpa using nullOr_strs hk x hx)))
      · split at hk
        · exact Or.inr (Or.inr (Or.inr (nullOr_strs hk x hx)))
        · split at hk
          · cases v <;> simp [JV.isNull] at hk; simp [JV.strs] at hx
          · split at hk
            · cases v with
              | obj ds =>
                rw [strs_obj] at hx
                simp only [List.all_eq_true] at hk
                simp only [List.mem_flatMap] at hx
                obtain ⟨⟨dk, dv⟩, hdp, hdx⟩ := hx
                have hd := hk _ hdp
                simp only [deltaMemberOK] at hd
                split at hd
                · exact Or.inr (Or.inl (by simpa using nullOr_strs hd x hdx))
                · split at hd
                  · cases dv with
                    | null => simp [JV.strs] at hdx
                    | arr xs => cases xs <;> simp [JV.isNull, JV.isEmptyArr] at hd; simp [JV.strs, strsL] at hdx
                    | _ => simp [JV.isNull, JV.isEmptyArr] at hd
                  · split at hd
                    · exact Or.inl (by simpa using nullOr_strs hd x hdx)
                    · simp at hd
              | _ => simp at hk
            · simp at hk
  | _ => simp [checkChoice] at h

/-- Every string in an accepted usage event is a choice string (above) or a label of the top-level
allow-list (`[A-Za-z0-9 ._:/@+-]{0,128}`); `usage` and `cost` carry no string at all. -/
theorem event_no_text (v : JV) (h : checkUsageEvent v = true) :
    ∀ x ∈ v.strs, ChoiceStr x ∨ isLabelStr x = true := by
  cases v with
  | obj ms =>
    rw [strs_obj]
    simp only [checkUsageEvent, Bool.and_eq_true, List.all_eq_true] at h
    obtain ⟨⟨htop, hch⟩, -⟩ := h
    intro x hx
    simp only [List.mem_flatMap] at hx
    obtain ⟨⟨k, y⟩, hp, hx⟩ := hx
    have hk := htop _ hp
    simp only [topMemberOK] at hk
    split at hk
    · -- `choices`: every element is an accepted choice
      cases y with
      | arr cs =>
        rw [JV.strs, strsL_eq] at hx
        simp only [Bool.and_eq_true, List.all_eq_true] at hk
        simp only [List.mem_flatMap] at hx
        obtain ⟨c, hc, hxc⟩ := hx
        exact Or.inl (choice_no_text c (hk.2 c hc) x hxc)
      | _ => simp at hk
    · split at hk
      · rw [numObj_strs 3 y hk] at hx; simp at hx
      · split at hk
        · rw [uint_strs hk] at hx; simp at hx
        · split at hk
          · simp only [Bool.or_eq_true] at hk
            rcases hk with (hk | hk) | hk
            · cases y <;> simp [JV.isNull] at hk; simp [JV.strs] at hx
            · rw [plain_strs hk] at hx; simp at hx
            · rw [numObj_strs 3 y hk] at hx; simp at hx
          · split at hk
            · exact Or.inr (nullOr_strs hk x hx)
            · simp at hk
  | _ => simp [checkUsageEvent] at h

end Routstr.Disclosure

namespace Routstr.Disclosure

set_option maxRecDepth 100000

/-! ## Framing "1.1": the sidecar's usage window grammar (main.rs `validate_r`) and the clients' window
choice (crypto/client/src/http1.ts `extractR`), executable, for `usage-window-vectors.json` -/

def CRLF : Bytes := [13, 10]

/-- Index of the first CRLF. -/
def findCRLF : Bytes → Option Nat
  | 13 :: 10 :: _ => some 0
  | _ :: r => (findCRLF r).map (· + 1)
  | [] => none

def isHex (b : Nat) : Bool := isDigit b || (97 ≤ b && b ≤ 102) || (65 ≤ b && b ≤ 70)
def hexNum (ds : Bytes) : Nat := ds.foldl (fun a d => a * 16 + (hexVal d).getD 0) 0

/-- The chunk loop of `validate_r`: returns the de-chunked data. -/
def chunks11 : Nat → Bytes → Bytes → Option Bytes
  | 0, _, _ => none
  | fuel + 1, rest, acc =>
    match findCRLF rest with
    | none => none
    | some nl =>
      let line := rest.take nl
      if line.isEmpty || 16 < line.length || !line.all isHex then none else
      let len := hexNum line
      let r1 := rest.drop (nl + 2)
      if len = 0 then (if r1 = CRLF then some acc else none)
      else if r1.length < len + 2 then none
      else if (r1.drop len).take 2 ≠ CRLF then none
      else chunks11 fuel (r1.drop (len + 2)) (acc ++ r1.take len)

def isPrefixB (p r : Bytes) : Bool := List.isPrefixOf p r

/-- Index of the last occurrence of `p` in `r`. -/
def rfind (p r : Bytes) : Option Nat :=
  ((List.range (r.length + 1)).filter (fun i => isPrefixB p (r.drop i))).getLast?

def isTrimWs (b : Nat) : Bool := b == 32 || (9 ≤ b && b ≤ 13)
def trimB (r : Bytes) : Bytes := ((r.dropWhile isTrimWs).reverse.dropWhile isTrimWs).reverse

def doneLine : Bytes := dataSp ++ strB "[DONE]\n\n"

/-- main.rs `validate_r` (framing "1.1" usage disclosure): returns the usage event. -/
def validateR11 (r : Bytes) : Option JV :=
  let start : Option (Bytes × Bytes) :=
    if isPrefixB lfData r then
      (findCRLF r).map (fun e => ((r.take e).drop 1, r.drop (e + 2)))
    else some ([], r)
  match start with
  | none => none
  | some (d0, rest) =>
    match chunks11 (rest.length + 1) rest d0 with
    | none => none
    | some text =>
      if !(List.isSuffixOf doneLine text) then none else
      let before := text.take (text.length - doneLine.length)
      let st : Option Nat :=
        match rfind lfData before with
        | some i => some (i + 7)
        | none => if isPrefixB dataSp before then some 6 else none
      match st with
      | none => none
      | some st =>
        match parseJson (trimB (before.drop st)) with
        | some v => if checkUsageEvent v then some v else none
        | none => none

/-- http1.ts `parseChunks`: chunk starts and data, or none. -/
def parseChunksTS : Nat → Bytes → Nat → Option (List (Nat × Bytes))
  | 0, _, _ => none
  | fuel + 1, b, off =>
    match findCRLF (b.drop off) with
    | none => none
    | some nl =>
      let line := trimB ((b.drop off).take nl)
      if line.isEmpty || !line.all isHex then none else
      let len := hexNum line
      let ds := off + nl + 2
      if len = 0 then (if b.length = ds + 2 then some [] else none)
      else if b.length < ds + len + 2 then none
      else if (b.drop (ds + len)).take 2 ≠ CRLF then none
      else (parseChunksTS fuel b (ds + len + 2)).map (fun cs => (off, (b.drop ds).take len) :: cs)

def chunksOf (b : Bytes) : Option (List (Nat × Bytes)) := parseChunksTS (b.length + 1) b 0

/-- http1.ts `usageEventOf`. -/
def usageEventOfTS (joined : Bytes) : Option JV :=
  let tail := [10, 10] ++ doneLine
  if !(isPrefixB dataSp joined) || !(List.isSuffixOf tail joined) || joined.length < 6 + tail.length then none
  else
    let line := (joined.drop 6).take (joined.length - 6 - tail.length)
    if line.contains 10 || line.contains 13 then none else
    let ev := trimB line
    if ev.isEmpty then none else
    match parseJson ev with
    | some v => if checkUsageEvent v then some v else none
    | none => none

/-- http1.ts `dechunkLineStart`. -/
def dechunkLineStart (r : Bytes) : Option Bytes :=
  if r.take 7 ≠ lfData then none else
  match findCRLF r with
  | none => none
  | some e =>
    match chunksOf (r.drop (e + 2)) with
    | none => none
    | some cs => some ((r.take e).drop 1 ++ (cs.map (·.2)).flatten)

def httpDigitAt (b : Bytes) (i : Nat) : Bool := match b[i]? with | some d => isDigit d | none => false

/-- http1.ts `finalHeadOffset`. -/
def finalHeadOffset (b : Bytes) : Nat → Nat → Nat
  | 0, off => off
  | fuel + 1, off =>
    let l := b.drop off
    if isPrefixB (strB "HTTP/1.") l && httpDigitAt l 7 && l[8]? == some 32 && l[9]? == some 49 &&
        httpDigitAt l 10 && httpDigitAt l 11 then
      match (List.range (b.length)).find? (fun i => off ≤ i && isPrefixB (strB "\r\n\r\n") (b.drop i)) with
      | none => off
      | some e => finalHeadOffset b fuel (e + 4)
    else off

/-- http1.ts `extractR`: the window the client discloses (none: no window holds the event alone). -/
def extractR (b : Bytes) : Option Bytes :=
  let hs := finalHeadOffset b (b.length + 1) 0
  let bodyStart := match (List.range b.length).find? (fun i => hs ≤ i && i + 3 < b.length &&
      isPrefixB (strB "\r\n\r\n") (b.drop i)) with
    | some i => i + 4
    | none => 0
  let body := b.drop bodyStart
  match chunksOf body with
  | none => none
  | some all =>
    let cands := ((List.range (body.length + 1)).reverse.filter
      (fun i => i + 7 ≤ body.length && body.length - i ≤ 65536 && body[i]? == some 10 && body[i+1]? == some 100))
    match cands.find? (fun i => match dechunkLineStart (body.drop i) with
        | some j => (usageEventOfTS j).isSome
        | none => false) with
    | some i => some (body.drop i)
    | none =>
      match all.reverse.find? (fun c => match chunksOf (body.drop c.1) with
          | some cs => (usageEventOfTS (cs.map (·.2)).flatten).isSome
          | none => false) with
      | some c => some (body.drop c.1)
      | none => none

/-! ## Non-vacuity of the framing-"2" usage tail theorems -/

def Jcontent : Bytes := strB "{\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}"
def Jusage : Bytes := strB "{\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}"

/-- A Venice-shaped honest stream 3: a content event, the usage event, `[DONE]`, an empty END_STREAM
frame (h2.rs `venice_tail`). -/
def honestFrames : List Frame :=
  [dataF 3 0 (block Jcontent), dataF 3 0 (block Jusage), dataF 3 0 doneLine, dataF 3 1 []]

theorem honest_example_hyps :
    (∀ f ∈ honestFrames, f.WF) ∧ HonestChat 3 [Jcontent, Jusage] honestFrames := by
  refine ⟨?_, ⟨by decide, by decide, ?_, fun _ => by decide⟩⟩
  · intro f hf
    simp [honestFrames] at hf
    rcases hf with rfl | rfl | rfl | rfl <;>
      refine ⟨by decide, by decide, by decide, by decide, by decide⟩
  · exact ⟨[], by decide⟩

/-- **Non-vacuity of `usage_tail_sound_at_frame`:** the honest stream's tail from frame 1 is accepted
by the grammar and yields the provider's last event (event rule abstracted to "accept"; the real rule
`usageAccept` is run on the same event by `#eval` in formal/test/DisclosureVectors.lean: kernel
reduction of the JSON parser is too slow for `decide`). -/
theorem honest_example_accepts :
    parseUsageTail (encAll (honestFrames.drop 1)) 3 = some (dataSp ++ Jusage ++ doneTail) ∧
    usageEvent (fun _ => true) (dataSp ++ Jusage ++ doneTail) = some Jusage ∧
    -- a start at frame 0 (with the content event) is refused: the text is not one event
    usageEvent (fun _ => true) ((parseUsageTail (encAll honestFrames) 3).getD []) = none ∧
    -- disclosing it as request 2's (stream 5) is refused
    parseUsageTail (encAll (honestFrames.drop 1)) 5 = none := by
  decide

/-- Non-vacuity of `usage_tail_sound_lf`: the usage event behind the LF inside the content frame. -/
theorem honest_example_lf :
    let f := dataF 3 0 (block Jcontent ++ block Jusage)
    let post := [dataF 3 0 doneLine, dataF 3 1 []]
    parseUsageTail ((10 :: dataSp ++ Jusage ++ [10, 10]) ++ encAll post) 3
      = some (dataSp ++ Jusage ++ doneTail) ∧
    f.payload = (dataSp ++ Jcontent ++ [10]) ++ (10 :: dataSp ++ Jusage ++ [10, 10]) := by
  decide

end Routstr.Disclosure
