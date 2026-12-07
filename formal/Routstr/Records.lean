/-!
# Routstr.Records — claim 9 at the byte level (protocol v3)

SECURITY-CLAIMS.md claim 9: "C cannot send U a request N did not price: every HEADERS record is proven
whole, frames cannot hide in DATA records or move by TLS padding, the suffix ends the body". This file
shows that what the provider parses from C's records is exactly what N checked.

Sources: PROTOCOL-V3.md §5.1–§5.3.1, §6, §7.1, §12.6 (windows table), §12.7; RFC 8446 §5.2/§5.4
(TLSInnerPlaintext, deprotection), §4.6.3 (KeyUpdate); RFC 9113 §4.1 (frame header).
Code: `crypto/relay/src/h2.rs` (`frame_header`, `windows_for`, `Ctl`, `request_block`),
`crypto/relay/src/h2_session.rs` (`client_bytes`: classification; `batch_windows`/`next_batch`: π_WIN
windows; `flush`: in-order writes), `crypto/relay/src/main.rs` (`relay_body`, `final_record_params`:
framing "1.1"), `crypto/zkbench/src/statements.rs` (`build_pi_win`: windows of the AES-CTR plaintext of
N's own ciphertext; the GCM tag is not proven), `crypto/client/src/h2.ts` (`checkPiWinParams`).

Model.
* A record is its ciphertext without the tag; its inner length is the ciphertext length (CTR mode).
* `Chan.ptx e s ct` is the CTR plaintext at KeyUpdate epoch `e`, sequence number `s`; `Chan.tagOk` the
  provider's tag check. Nothing else is assumed about the cipher.
* The provider: TLS deprotection (strip zeros, last non-zero byte = type), KeyUpdates, aborts, then the
  HTTP/2 frame parser over the concatenated application data (frames may span records).
* N: the sidecar's classifier and its π_WIN windows; π_WIN soundness is the hypothesis `PiWinSound`.

Main results: `claim9` (framing "2", end to end), `claim9_framing2`, `no_hidden_headers`,
`only_allowed_frames`, `h11_body` (framing "1.1"), `body_ends_with_suffix`; necessity counterexamples
`padding_counterexample`, `length_field_counterexample`, `window_update_would_pass`.
-/

namespace Routstr.Records

/-- Bytes are modelled as `List Nat`. Every byte the protocol produces is below 256, but no theorem needs
that bound except the frame header encoding, where it is part of `FH.Valid`. `Nat` keeps `omega` and
kernel `decide` simple (no `UInt8` wrap-around to reason about). -/
abbrev Bytes := List Nat

/-- RFC 8446 §5.2/§5.4, the receiver of a protected record: `TLSInnerPlaintext = content ‖ ContentType ‖
zeros`; strip trailing zero bytes, the last non-zero byte is the content type, the rest is the content.
An all-zero plaintext is an `unexpected_message` error (`none`). -/
def deprotect (inner : Bytes) : Option (Nat × Bytes) :=
  match inner.reverse.dropWhile (· == 0) with
  | [] => none
  | t :: rest => some (t, rest.reverse)

/-- A plaintext that ends in `0x17` deprotects to application data with no padding stripped. -/
theorem deprotect_app (x : Bytes) : deprotect (x ++ [23]) = some (23, x) := by
  simp [deprotect]

/-- The content of a deprotected record is at least one byte shorter than the plaintext, and exactly one
byte shorter only when there was no padding (the plaintext is `content ‖ type`). -/
theorem deprotect_len (pt : Bytes) (t : Nat) (c : Bytes) (h : deprotect pt = some (t, c)) :
    c.length + 1 ≤ pt.length ∧ (c.length + 1 = pt.length → pt = c ++ [t]) := by
  unfold deprotect at h
  have hs := List.takeWhile_append_dropWhile (p := (· == 0)) (l := pt.reverse)
  split at h
  · simp at h
  · rename_i t' rest heq
    simp at h
    obtain ⟨rfl, rfl⟩ := h
    rw [heq] at hs
    have hl := congrArg List.length hs
    simp at hl
    refine ⟨by simp; omega, ?_⟩
    intro hc
    simp at hc
    have : (List.takeWhile (fun x => x == 0) pt.reverse).length = 0 := by omega
    rw [List.length_eq_zero_iff] at this
    rw [this] at hs
    simp at hs
    have := congrArg List.reverse hs
    simp at this
    rw [← this]

/-- An HTTP/2 frame header (RFC 9113 §4.1): 24-bit length, type, flags, R + 31-bit stream id. -/
structure FH where
  len : Nat
  ty : Nat
  flags : Nat
  stream : Nat
deriving DecidableEq, Repr

/-- `h2.rs` `frame_header`: big-endian length, type, flags, stream with the R bit cleared (`s[0] & 0x7f`). -/
def FH.enc (h : FH) : Bytes :=
  [h.len / 65536 % 256, h.len / 256 % 256, h.len % 256, h.ty, h.flags,
   h.stream / 16777216 % 128, h.stream / 65536 % 256, h.stream / 256 % 256, h.stream % 256]

/-- The provider's frame-header parse (RFC 9113 §4.1): the R bit is ignored on receipt. -/
def FH.dec : Bytes → Option (FH × Bytes)
  | a :: b :: c :: t :: f :: s0 :: s1 :: s2 :: s3 :: rest =>
      some (⟨a * 65536 + b * 256 + c, t, f, (s0 % 128) * 16777216 + s1 * 65536 + s2 * 256 + s3⟩, rest)
  | _ => none

/-- Field ranges under which `FH.dec` inverts `FH.enc`. -/
def FH.Valid (h : FH) : Prop := h.len < 16777216 ∧ h.ty < 256 ∧ h.flags < 256 ∧ h.stream < 2147483648

theorem FH.dec_enc (h : FH) (hv : h.Valid) (rest : Bytes) : FH.dec (h.enc ++ rest) = some (h, rest) := by
  obtain ⟨len, ty, fl, st⟩ := h
  simp only [FH.Valid] at hv
  simp only [FH.enc, FH.dec, List.cons_append, List.nil_append, Option.some.injEq, Prod.mk.injEq, FH.mk.injEq, and_true]
  exact ⟨by omega, trivial, trivial, by omega⟩

/-- A frame as the provider sees it: header and the `len` payload bytes that follow. -/
structure Frame where
  hdr : FH
  payload : Bytes
deriving DecidableEq, Repr

def Frame.enc (f : Frame) : Bytes := f.hdr.enc ++ f.payload

/-- A frame whose header fields are in range and whose payload has the header's length. -/
def Frame.WF (f : Frame) : Prop := f.hdr.Valid ∧ f.payload.length = f.hdr.len

/-- The provider's HTTP/2 frame layer over the concatenated application-data content of C's records
(frames may span records): read a 9-byte header, then `len` payload bytes; repeat. Returns the complete
frames and the unconsumed (incomplete) rest. `fuel` bounds the number of frames. -/
def parseF : Nat → Bytes → List Frame × Bytes
  | 0, s => ([], s)
  | n+1, s =>
    match FH.dec s with
    | none => ([], s)
    | some (h, rest) =>
      if h.len ≤ rest.length then
        let r := parseF n (rest.drop h.len)
        (⟨h, rest.take h.len⟩ :: r.1, r.2)
      else ([], s)

/-- `parseF` with enough fuel (every frame is at least 9 bytes). -/
def parseFrames (s : Bytes) : List Frame × Bytes := parseF s.length s

theorem parseF_nil (n : Nat) : parseF n [] = ([], []) := by
  cases n <;> simp [parseF, FH.dec]

theorem parseF_cons (n : Nat) (f : Frame) (hf : f.WF) (rest : Bytes) :
    parseF (n+1) (f.enc ++ rest) = (f :: (parseF n rest).1, (parseF n rest).2) := by
  obtain ⟨hv, hl⟩ := hf
  simp only [parseF, Frame.enc, List.append_assoc, FH.dec_enc _ hv]
  simp [← hl]

theorem parseF_frames : ∀ (fs : List Frame) (n : Nat), (∀ f ∈ fs, f.WF) → fs.length ≤ n →
    parseF n (fs.map Frame.enc).flatten = (fs, [])
  | [], n, _, _ => by simp [parseF_nil]
  | f :: fs, n, hwf, hn => by
    obtain ⟨m, rfl⟩ : ∃ m, n = m + 1 := ⟨n - 1, by simp at hn; omega⟩
    simp only [List.map_cons, List.flatten_cons]
    rw [parseF_cons m f (hwf f (by simp))]
    rw [parseF_frames fs m (fun g hg => hwf g (by simp [hg])) (by simp at hn; omega)]

theorem enc_len (f : Frame) : 9 ≤ f.enc.length := by simp [Frame.enc, FH.enc]

theorem flatten_len_ge : ∀ (fs : List Frame), fs.length ≤ (fs.map Frame.enc).flatten.length
  | [] => by simp
  | f :: fs => by
    have := enc_len f; have := flatten_len_ge fs
    simp only [List.map_cons, List.flatten_cons, List.length_append, List.length_cons]; omega

/-- The provider parses a concatenation of well-formed frames back into exactly those frames, with nothing left. -/
theorem parseFrames_frames (fs : List Frame) (hwf : ∀ f ∈ fs, f.WF) :
    parseFrames (fs.map Frame.enc).flatten = (fs, []) :=
  parseF_frames fs _ hwf (flatten_len_ge fs)

/-- One π_WIN window, by plaintext position: the plaintext of record `seq` at `[off, off + |exp|)` equals
`exp`. (`statements.rs` `WinWindow` carries a block-aligned ciphertext slice `ct` at `off` and a
`sel_start` inside it; the absolute position `off + sel_start` is what is modelled here.) -/
structure Win where
  seq : Nat
  off : Nat
  exp : Bytes
deriving DecidableEq, Repr

/-- `h2.rs` `windows_for(seq, payload, head, tail)` (PROTOCOL-V3.md §12.6 table): the record's plaintext
starts with `head` and ends with `tail ‖ 0x17` as its last byte; one whole-record window when the two
cover the record, else a head window (if `head` is non-empty) and a last-bytes window. -/
def windowsFor (seq inner : Nat) (head tail : Bytes) : List Win :=
  let last := tail ++ [23]
  if head.length + last.length = inner then [⟨seq, 0, head ++ last⟩]
  else (if head.isEmpty then [] else [⟨seq, 0, head⟩]) ++ [⟨seq, inner - last.length, last⟩]

/-- The window's bytes equal the plaintext at its position (the equality π_WIN proves). -/
def Win.holds (pt : Bytes) (w : Win) : Bool := (pt.drop w.off).take w.exp.length == w.exp

theorem take_eq_len {pt e : Bytes} (h : pt.take e.length = e) : e.length ≤ pt.length := by
  have := congrArg List.length h; simp at this; omega

/-- What the windows of one record give: its plaintext is `head ‖ mid ‖ tail ‖ 0x17`, with `mid` of the
remaining length. This is the byte-level content of PROTOCOL-V3.md §5.1 rule 3. -/
theorem windows_spec (seq : Nat) (pt head tail : Bytes)
    (hfit : head.length + tail.length + 1 ≤ pt.length)
    (hw : ∀ w ∈ windowsFor seq pt.length head tail, w.holds pt = true) :
    ∃ mid, pt = head ++ mid ++ tail ++ [23] ∧ mid.length = pt.length - head.length - tail.length - 1 := by
  unfold windowsFor at hw
  simp only at hw
  split at hw
  · rename_i heq
    have h := hw ⟨seq, 0, head ++ (tail ++ [23])⟩ (by simp)
    simp [Win.holds] at h
    refine ⟨[], ?_, ?_⟩
    · simp at heq
      rw [List.take_of_length_le (show pt.length ≤ head.length + (tail.length + 1) by omega)] at h
      simp [h]
    · simp at heq ⊢; omega
  · rename_i hne
    have hl := hw ⟨seq, pt.length - (tail ++ [23]).length, tail ++ [23]⟩ (by simp)
    simp only [Win.holds, beq_iff_eq] at hl
    have hhead : pt.take head.length = head := by
      by_cases he : head.isEmpty
      · simp at he; simp [he]
      · have h := hw ⟨seq, 0, head⟩ (by simp [he])
        simpa [Win.holds] using h
    -- the last |tail|+1 bytes
    have hlen : (tail ++ [23]).length ≤ pt.length := by simp; omega
    have hdrop : pt.drop (pt.length - (tail ++ [23]).length) = tail ++ [23] := by
      rw [List.take_of_length_le (by simp; omega)] at hl; exact hl
    let A := pt.take (pt.length - (tail ++ [23]).length)
    have hA : pt = A ++ (tail ++ [23]) := by
      rw [← hdrop]; simp [A]
    have hAh : A.take head.length = head := by
      simp only [A, List.take_take]
      rw [Nat.min_def]; split
      · exact hhead
      · exfalso; rename_i hlt; simp only [List.length_append, List.length_singleton] at hlt hfit; omega
    refine ⟨A.drop head.length, ?_, ?_⟩
    · conv => lhs; rw [hA]
      conv => lhs; rw [← List.take_append_drop head.length A, hAh]
      simp
    · simp [A]; omega

/-- The declared control frames (`h2.rs` `Ctl`; §12.6 `ctl`). There is no WINDOW_UPDATE (§5.1 rule 4). -/
inductive Ctl
  | settingsAck
  | pingAck
  | rstStream
deriving DecidableEq, Repr

def Ctl.plen : Ctl → Nat
  | .settingsAck => 0
  | .pingAck => 8
  | .rstStream => 4

def Ctl.ty : Ctl → Nat
  | .settingsAck => 4
  | .pingAck => 6
  | .rstStream => 3

def Ctl.flags : Ctl → Nat
  | .settingsAck => 1
  | .pingAck => 1
  | .rstStream => 0

/-- `h2.rs` `Ctl::from_name`: `"window_update"` and anything else is `none`. -/
def Ctl.fromName : String → Option Ctl
  | "settings_ack" => some .settingsAck
  | "ping_ack" => some .pingAck
  | "rst_stream" => some .rstStream
  | _ => none

/-- `h2.rs` `Ctl::header`: SETTINGS ACK and PING ACK on stream 0, RST_STREAM on the request's stream. -/
def Ctl.hdr (c : Ctl) (stream : Nat) : FH :=
  ⟨c.plen, c.ty, c.flags, match c with | .rstStream => stream | _ => 0⟩

/-- How the sidecar classified a record (`h2_session.rs` `RecKind`, with what `batch_windows` reads from
the request in flight: its stream, public block and suffix). -/
inductive Cls
  | ctl (c : Ctl) (stream : Nat)
  | headers (stream : Nat) (block : Bytes)
  | data (stream : Nat) (last : Bool) (suffix : Bytes)
deriving DecidableEq, Repr

/-- The frame header N expects for a record of this class and inner length (`batch_windows`): DATA's
length field is `inner − 10`, its flags `01` on the last record. -/
def Cls.hdr : Cls → Nat → FH
  | .ctl c st, _ => c.hdr st
  | .headers st b, _ => ⟨b.length, 1, 4, st⟩
  | .data st last _, inner => ⟨inner - 10, 0, if last then 1 else 0, st⟩

/-- The bytes pinned from offset 0 (`batch_windows`): the header, or the whole HEADERS frame. -/
def Cls.head (c : Cls) (inner : Nat) : Bytes :=
  match c with
  | .headers _ b => (c.hdr inner).enc ++ b
  | _ => (c.hdr inner).enc

/-- The bytes pinned before the last byte: the suffix for the last DATA record. -/
def Cls.tail : Cls → Bytes
  | .data _ true s => s
  | _ => []

/-- The length rules `client_bytes` (h2_session.rs) enforces when it classifies a record: a control record
has inner length `10 + payload` (10, 18, 14); a HEADERS record `9 + |block| + 1`; a DATA record at
least 11 (no empty DATA frame) and, if last, `10 + |suffix|`; every record at most `2^14 + 1`. -/
def Cls.fits : Cls → Nat → Bool
  | .ctl c st, inner => inner == 10 + c.plen && decide (st < 2147483648)
  | .headers st b, inner => inner == 10 + b.length && decide (inner ≤ 16385) && decide (st < 2147483648)
  | .data st last sfx, inner =>
      decide (11 ≤ inner) && decide (inner ≤ 16385) && decide (st < 2147483648) &&
      (!last || decide (10 + sfx.length ≤ inner))

/-- What a frame's payload must be for its class. -/
def Cls.PayloadOk : Cls → Bytes → Prop
  | .ctl c _, p => p.length = c.plen
  | .headers _ b, p => p = b
  | .data _ true sfx, p => sfx <:+ p
  | .data _ false _, _ => True

/-- The windows `batch_windows` (h2_session.rs) builds for a record of this class. -/
def Cls.windows (c : Cls) (seq inner : Nat) : List Win :=
  windowsFor seq inner (c.head inner) c.tail

/-- The frame a proven record's plaintext holds. -/
def frameOf (c : Cls) (pt : Bytes) : Frame := ⟨c.hdr pt.length, (pt.dropLast).drop 9⟩

theorem frameOf_eq (c : Cls) (pt p : Bytes) (hp : pt = (c.hdr pt.length).enc ++ p ++ [23]) :
    frameOf c pt = ⟨c.hdr pt.length, p⟩ := by
  have h9 : (c.hdr pt.length).enc.length = 9 := by simp [FH.enc]
  simp only [frameOf, Frame.mk.injEq, true_and]
  conv => lhs; rw [hp]
  rw [List.dropLast_concat, List.drop_append_of_le_length (by omega)]
  simp [← h9]

/-- **One record, one frame.** If a record fits its class's length rule and every window N built for it
holds on its plaintext, the plaintext is exactly one frame with the header N expected followed by
`0x17` (so no padding), and the payload is what the class requires. -/
theorem record_frame (c : Cls) (seq : Nat) (pt : Bytes) (hfit : c.fits pt.length = true)
    (hw : ∀ w ∈ c.windows seq pt.length, w.holds pt = true) :
    pt = (frameOf c pt).enc ++ [23] ∧ (frameOf c pt).WF ∧ c.PayloadOk (frameOf c pt).payload := by
  have h9 : ∀ h : FH, h.enc.length = 9 := fun h => by simp [FH.enc]
  cases c with
  | ctl c st =>
    simp only [Cls.fits, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hfit
    obtain ⟨mid, hpt, hm⟩ := windows_spec seq pt _ _ (by simp [Cls.head, Cls.tail, h9]; omega) hw
    simp only [Cls.head, Cls.tail, List.append_nil] at hpt hm
    have hf := frameOf_eq (.ctl c st) pt mid (by simpa [Cls.hdr] using hpt)
    rw [hf]
    refine ⟨by simpa [Frame.enc, Cls.hdr] using hpt, ⟨?_, ?_⟩, ?_⟩
    · cases c <;> simp [Cls.hdr, Ctl.hdr, Ctl.plen, Ctl.ty, Ctl.flags, FH.Valid] <;> omega
    · simp [Cls.hdr, Ctl.hdr, h9] at hm ⊢; omega
    · simp [Cls.PayloadOk, h9] at hm ⊢; omega
  | headers st b =>
    simp only [Cls.fits, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hfit
    obtain ⟨mid, hpt, hm⟩ := windows_spec seq pt _ _ (by simp [Cls.head, Cls.tail, h9]; omega) hw
    simp only [Cls.head, Cls.tail, List.append_nil, List.length_append, h9] at hpt hm
    have hmid : mid = [] := by rw [← List.length_eq_zero_iff]; omega
    subst hmid
    have hf := frameOf_eq (.headers st b) pt b (by simpa using hpt)
    rw [hf]
    refine ⟨by simpa [Frame.enc] using hpt, ⟨?_, ?_⟩, ?_⟩
    · simp [Cls.hdr, FH.Valid]; omega
    · simp [Cls.hdr]
    · simp [Cls.PayloadOk]
  | data st last sfx =>
    simp only [Cls.fits, Bool.and_eq_true, decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true'] at hfit
    obtain ⟨⟨⟨h11, h16⟩, hst⟩, hl⟩ := hfit
    have htl : (Cls.data st last sfx).tail.length + 10 ≤ pt.length := by
      cases last <;> simp [Cls.tail] at hl ⊢ <;> omega
    obtain ⟨mid, hpt, hm⟩ := windows_spec seq pt _ _ (by simp [Cls.head, h9]; omega) hw
    simp only [Cls.head] at hpt hm
    have hf := frameOf_eq (.data st last sfx) pt (mid ++ (Cls.data st last sfx).tail) (by simpa using hpt)
    rw [hf]
    refine ⟨by simpa [Frame.enc] using hpt, ⟨?_, ?_⟩, ?_⟩
    · simp [Cls.hdr, FH.Valid]; split <;> omega
    · simp [Cls.hdr, h9] at hm ⊢; omega
    · cases last
      · simp [Cls.PayloadOk]
      · simp [Cls.PayloadOk, Cls.tail]

/-- The client→provider record channel after the connection head (epoch 0 = `c_ap_1`).
`ptx e s ct` is the AES-GCM CTR-mode plaintext of ciphertext `ct` (tag excluded) at key epoch `e`
(KeyUpdates of C since `c_ap_1`) and sequence number `s`; `tagOk` is whether the provider's GCM tag
check passes. π_WIN proves facts about `ptx 0 s ct` only, never the tag (`statements.rs`
`build_pi_win`). CTR mode preserves length. Nothing else is assumed about the cipher. -/
structure Chan where
  ptx : Nat → Nat → Bytes → Bytes
  tagOk : Nat → Nat → Bytes → Bool
  ptx_len : ∀ e s ct, (ptx e s ct).length = ct.length

/-- A KeyUpdate handshake message (RFC 8446 §4.6.3): type 24, length 1, `update_requested` 0 or 1. -/
def isKeyUpdate (c : Bytes) : Bool := c == [24, 0, 0, 1, 0] || c == [24, 0, 0, 1, 1]

/-- The provider's TLS receive loop over C's records, in the order N writes them (`flush` writes its
queue front first): a bad tag, an alert, any non-KeyUpdate handshake message or an all-zero plaintext
ends the connection (`true`); application data is appended; a KeyUpdate moves to the next key epoch
with the sequence number reset. Returns the application-data byte stream and whether it ended in an
abort. -/
def provRecv (C : Chan) : Nat → Nat → List Bytes → Bytes × Bool
  | _, _, [] => ([], false)
  | e, s, r :: rs =>
    if C.tagOk e s r then
      match deprotect (C.ptx e s r) with
      | some (23, c) => let x := provRecv C e (s + 1) rs; (c ++ x.1, x.2)
      | some (22, c) => if isKeyUpdate c then provRecv C (e + 1) 0 rs else ([], true)
      | _ => ([], true)
    else ([], true)

/-- How many records, from the first, pass the provider's tag check under epoch 0. -/
def goodRun (C : Chan) : Nat → List Bytes → Nat
  | _, [] => 0
  | s, r :: rs => if C.tagOk 0 s r then goodRun C (s + 1) rs + 1 else 0

/-- Every record fits its class and every window N built for it holds on its epoch-0 plaintext at its
own sequence number (what verified π_WINs give under the soundness assumption `PiWinSound`). -/
def Proven (C : Chan) : Nat → List (Cls × Bytes) → Prop
  | _, [] => True
  | s, (c, ct) :: rs =>
      (c.fits ct.length = true ∧ ∀ w ∈ c.windows s ct.length, w.holds (C.ptx 0 s ct) = true) ∧ Proven C (s + 1) rs

/-- The frames the records carry (one per record). -/
def provFrames (C : Chan) : Nat → List (Cls × Bytes) → List Frame
  | _, [] => []
  | s, (c, ct) :: rs => frameOf c (C.ptx 0 s ct) :: provFrames C (s + 1) rs

/-- The provider's application-data stream is the concatenation of the records' frames, up to the first
record whose GCM tag fails (π_WIN does not cover the tag; such a record ends the connection). In
particular the provider never leaves key epoch 0: a proven last byte `0x17` is never a KeyUpdate. -/
theorem provRecv_proven (C : Chan) : ∀ (recs : List (Cls × Bytes)) (s : Nat), Proven C s recs →
    provRecv C 0 s (recs.map Prod.snd) =
      ((((provFrames C s recs).take (goodRun C s (recs.map Prod.snd))).map Frame.enc).flatten,
       decide (goodRun C s (recs.map Prod.snd) < recs.length))
  | [], s, _ => by simp [provRecv, goodRun, provFrames]
  | (c, ct) :: rs, s, ⟨⟨hfit, hw⟩, hrest⟩ => by
    have hl := C.ptx_len 0 s ct
    obtain ⟨hpt, -, -⟩ := record_frame c s (C.ptx 0 s ct) (by rw [hl]; exact hfit) (by rw [hl]; exact hw)
    have ih := provRecv_proven C rs (s + 1) hrest
    simp only [List.map_cons, provRecv, goodRun, provFrames]
    by_cases ht : C.tagOk 0 s ct = true
    · have hd : deprotect (C.ptx 0 s ct) = some (23, (frameOf c (C.ptx 0 s ct)).enc) := by
        conv => lhs; rw [hpt]
        exact deprotect_app _
      simp only [ht, ite_true, hd]
      rw [ih]
      simp [List.take_succ_cons]
    · simp [ht]

/-- A frame matches a classified record: well formed, the expected header, an allowed payload. -/
def Matches (x : Cls × Bytes) (f : Frame) : Prop :=
  f.WF ∧ f.hdr = x.1.hdr x.2.length ∧ x.1.PayloadOk f.payload

def AllMatch : List (Cls × Bytes) → List Frame → Prop
  | [], [] => True
  | x :: xs, f :: fs => Matches x f ∧ AllMatch xs fs
  | _, _ => False

theorem provFrames_match (C : Chan) : ∀ (recs : List (Cls × Bytes)) (s : Nat), Proven C s recs →
    AllMatch recs (provFrames C s recs)
  | [], _, _ => by simp [provFrames, AllMatch]
  | (c, ct) :: rs, s, ⟨⟨hfit, hw⟩, hrest⟩ => by
    have hl := C.ptx_len 0 s ct
    obtain ⟨-, hwf, hok⟩ := record_frame c s (C.ptx 0 s ct) (by rw [hl]; exact hfit) (by rw [hl]; exact hw)
    refine ⟨⟨hwf, ?_, hok⟩, provFrames_match C rs (s + 1) hrest⟩
    simp [frameOf, hl]

theorem AllMatch.mem : ∀ {recs : List (Cls × Bytes)} {fs : List Frame} (k : Nat), AllMatch recs fs →
    ∀ f ∈ fs.take k, ∃ x ∈ recs, Matches x f
  | [], [], _, _, f, hf => by simp at hf
  | x :: xs, g :: gs, k, ⟨hm, hrest⟩, f, hf => by
    cases k with
    | zero => simp at hf
    | succ k =>
      simp only [List.take_succ_cons, List.mem_cons] at hf
      rcases hf with rfl | hf
      · exact ⟨x, by simp, hm⟩
      · obtain ⟨y, hy, hmy⟩ := AllMatch.mem k hrest f hf
        exact ⟨y, by simp [hy], hmy⟩
  | [], _ :: _, _, h, _, _ => by simp [AllMatch] at h
  | _ :: _, [], _, h, _, _ => by simp [AllMatch] at h

theorem AllMatch.wf : ∀ {recs : List (Cls × Bytes)} {fs : List Frame}, AllMatch recs fs → ∀ f ∈ fs, f.WF := by
  intro recs fs h f hf
  have := AllMatch.mem fs.length h f (by simpa using hf)
  obtain ⟨_, _, hm, _⟩ := this
  exact hm

/-- **Claim 9, framing "2", main theorem** (SECURITY-CLAIMS.md claim 9; PROTOCOL-V3.md §5.1, §5.3, §12.6).
If every record C sent after the head passes the π_WIN windows N built for its class (sound proofs),
then the provider's HTTP/2 parse of the application data it decrypted is exactly one frame per record
(for the records before any bad tag), with nothing left over, and frame `i` has exactly the header N
expected for record `i` and a payload its class allows (HEADERS = the public block, the last DATA
ends with the suffix and carries END_STREAM through its header, control payloads of the fixed
length). Assumptions: none beyond the hypothesis `Proven` (see `PiWinSound`). -/
theorem claim9_framing2 (C : Chan) (recs : List (Cls × Bytes)) (hP : Proven C 0 recs) :
    let k := goodRun C 0 (recs.map Prod.snd)
    let out := provRecv C 0 0 (recs.map Prod.snd)
    out.2 = decide (k < recs.length) ∧
    parseFrames out.1 = ((provFrames C 0 recs).take k, []) ∧
    AllMatch recs (provFrames C 0 recs) := by
  intro k out
  have hm := provFrames_match C recs 0 hP
  have hr := provRecv_proven C recs 0 hP
  refine ⟨by simp [out, hr, k], ?_, hm⟩
  simp only [out, hr]
  apply parseFrames_frames
  intro f hf
  exact hm.wf f (List.mem_of_mem_take hf)

theorem cls_hdr_ty (c : Cls) (inner : Nat) :
    (c.hdr inner).ty = 0 ∨ (c.hdr inner).ty = 1 ∨ (c.hdr inner).ty = 3 ∨ (c.hdr inner).ty = 4 ∨ (c.hdr inner).ty = 6 := by
  cases c with
  | ctl c st => cases c <;> simp [Cls.hdr, Ctl.hdr, Ctl.ty]
  | headers => simp [Cls.hdr]
  | data => simp [Cls.hdr]

/-- **No hidden HEADERS** (claim 9; §5.1 rule 3). Every frame the provider parses that carries a header
block fragment (HEADERS 1, PUSH_PROMISE 5, CONTINUATION 9) is a HEADERS frame whose block is exactly a
public block that was proven whole, so the credential reference `be` (indexed field 62) reaches the
provider's HPACK decoder only inside a proven public block. -/
theorem no_hidden_headers (C : Chan) (recs : List (Cls × Bytes)) (hP : Proven C 0 recs) :
    ∀ f ∈ (parseFrames (provRecv C 0 0 (recs.map Prod.snd)).1).1,
      (f.hdr.ty = 1 ∨ f.hdr.ty = 5 ∨ f.hdr.ty = 9) →
      ∃ st b ct, (Cls.headers st b, ct) ∈ recs ∧ f.payload = b ∧ f.hdr = ⟨b.length, 1, 4, st⟩ := by
  intro f hf hty
  obtain ⟨-, hparse, hm⟩ := claim9_framing2 C recs hP
  rw [hparse] at hf
  obtain ⟨⟨c, ct⟩, hx, -, hh, hok⟩ := AllMatch.mem _ hm f hf
  cases c with
  | ctl c st => cases c <;> simp [Cls.hdr, Ctl.hdr, Ctl.ty] at hh <;> simp [hh] at hty
  | data st last sfx => simp [Cls.hdr] at hh; simp [hh] at hty
  | headers st b => exact ⟨st, b, ct, hx, hok, by simpa [Cls.hdr] using hh⟩

/-- **No other frame** (§5.1 rule 4): every parsed frame is the expected one of some record, hence of type
DATA, HEADERS, RST_STREAM, SETTINGS (ACK) or PING (ACK); never WINDOW_UPDATE (8) or CONTINUATION (9). -/
theorem only_allowed_frames (C : Chan) (recs : List (Cls × Bytes)) (hP : Proven C 0 recs) :
    ∀ f ∈ (parseFrames (provRecv C 0 0 (recs.map Prod.snd)).1).1,
      ∃ x ∈ recs, f.hdr = x.1.hdr x.2.length ∧ x.1.PayloadOk f.payload ∧ f.hdr.ty ≠ 8 ∧ f.hdr.ty ≠ 9 := by
  intro f hf
  obtain ⟨-, hparse, hm⟩ := claim9_framing2 C recs hP
  rw [hparse] at hf
  obtain ⟨x, hx, -, hh, hok⟩ := AllMatch.mem _ hm f hf
  refine ⟨x, hx, hh, hok, ?_⟩
  rcases cls_hdr_ty x.1 x.2.length with h | h | h | h | h <;> rw [hh, h] <;> simp

/-- What N fixed for a request at `request_ok` (§3.3, §12.4): stream `2k+1`, public block, `body_len`, suffix. -/
structure ReqSpec where
  stream : Nat
  block : Bytes
  bodyLen : Nat
  suffix : Bytes
deriving DecidableEq, Repr

structure ReqSt where
  spec : ReqSpec
  records : Nat
  dataBytes : Nat
  complete : Bool
deriving DecidableEq, Repr

/-- What C sends N after `head_written`: a `request`, a `ctl` declaration, or a TLS record (ciphertext, tag stripped). -/
inductive Ev
  | request (q : ReqSpec)
  | ctl (name : String)
  | record (ct : Bytes)

/-- `h2_session.rs` `max_records`: `3 + body_len / 4096` (HEADERS included in framing "2"). -/
def maxRecords (bodyLen : Nat) : Nat := 3 + bodyLen / 4096

def ctlStream (req : Option ReqSt) : Nat := match req with | some q => q.spec.stream | none => 0

/-- `h2_session.rs` `client_bytes` + `on_ctl`: classify each record by position and length, or refuse.
Simplifications: a new `request` is admitted once the previous one is complete (N really waits for its
settlement); the control-record budget (16, one per 10 s) and buffer limits are not modelled; a
request stream is below 2^31 (`request_stream(n) = 2n+1`). -/
def classify : Option ReqSt → Option Ctl → List Ev → Except String (List (Cls × Bytes))
  | _, _, [] => .ok []
  | req, nc, .request q :: evs =>
      if req.all (·.complete) && nc.isNone && decide (q.stream < 2147483648) then
        classify (some ⟨q, 0, 0, false⟩) none evs
      else .error "request refused"
  | req, nc, .ctl name :: evs =>
      match Ctl.fromName name with
      | none => .error "unknown control frame"
      | some c => if nc.isSome then .error "ctl must come right before its record" else classify req (some c) evs
  | req, nc, .record ct :: evs =>
      if !(decide (10 ≤ ct.length) && decide (ct.length ≤ 16385)) then .error "a client record does not hold one HTTP/2 frame" else
      match nc with
      | some c =>
        if ct.length != 10 + c.plen then .error "the record is not the declared control frame"
        else if c == .rstStream && !(req.any (·.complete)) then .error "RST_STREAM without a complete request in flight"
        else
          match classify req none evs with
          | .ok rest => .ok ((.ctl c (ctlStream req), ct) :: rest)
          | .error e => .error e
      | none =>
        match req with
        | none => .error "a client record outside a request"
        | some q =>
          if q.complete then .error "a client record outside a request" else
          if q.records == 0 then
            if ct.length != 9 + q.spec.block.length + 1 then .error "the request's first record is not its HEADERS frame"
            else
              match classify (some { q with records := 1 }) none evs with
              | .ok rest => .ok ((.headers q.spec.stream q.spec.block, ct) :: rest)
              | .error e => .error e
          else
            let n := ct.length - 10
            if q.dataBytes + n > q.spec.bodyLen then .error "the request body exceeds its declared length" else
            let last := q.dataBytes + n == q.spec.bodyLen
            if n == 0 || (last && decide (n < q.spec.suffix.length)) then .error "an empty DATA frame, or a last one shorter than the pinned suffix" else
            if q.records + 1 > maxRecords q.spec.bodyLen then .error "the request arrives in too many records" else
              match classify (some { q with records := q.records + 1, dataBytes := q.dataBytes + n, complete := last }) none evs with
              | .ok rest => .ok ((.data q.spec.stream last q.spec.suffix, ct) :: rest)
              | .error e => .error e

def StreamOk (req : Option ReqSt) : Prop := ∀ q, req = some q → q.spec.stream < 2147483648

/-- Every record `classify` accepts satisfies the length rules `Cls.fits` the main theorem needs. -/
theorem classify_fits : ∀ (evs : List Ev) (req : Option ReqSt) (nc : Option Ctl) (recs : List (Cls × Bytes)),
    StreamOk req → classify req nc evs = .ok recs → ∀ x ∈ recs, x.1.fits x.2.length = true
  | [], _, _, recs, _, h => by simp [classify] at h; subst h; simp
  | .request q :: evs, req, nc, recs, _, h => by
    simp only [classify] at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      exact classify_fits evs _ none recs (fun q' hq => by simp at hq; subst hq; exact hc.2) h
    · simp at h
  | .ctl name :: evs, req, nc, recs, hs, h => by
    simp only [classify] at h
    split at h
    · simp at h
    · split at h
      · simp at h
      · exact classify_fits evs req _ recs hs h
  | .record ct :: evs, req, nc, recs, hs, h => by
    simp only [classify] at h
    split at h
    · simp at h
    · rename_i hlen
      simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not, Nat.not_le] at hlen
      split at h
      · rename_i c
        split at h
        · simp at h
        · rename_i hpl
          split at h
          · simp at h
          · split at h
            · rename_i rest hr
              simp at h; subst h
              intro x hx
              simp at hx
              rcases hx with rfl | hx
              · simp only [Cls.fits, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
                simp at hpl
                refine ⟨hpl, ?_⟩
                cases req with
                | none => simp [ctlStream]
                | some q => exact hs q rfl
              · exact classify_fits evs req none rest hs hr x hx
            · simp at h
      · split at h
        · simp at h
        · rename_i q
          have hq := hs q rfl
          split at h
          · simp at h
          · split at h
            · split at h
              · simp at h
              · rename_i hb
                split at h
                · rename_i rest hr
                  simp at h; subst h
                  intro x hx
                  simp at hx
                  rcases hx with rfl | hx
                  · simp at hb
                    simp only [Cls.fits, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
                    omega
                  · exact classify_fits evs _ none rest (fun q' hq' => by simp at hq'; subst hq'; exact hq) hr x hx
                · simp at h
            · split at h
              · simp at h
              · rename_i hn
                split at h
                · simp at h
                · split at h
                  · simp at h
                  · split at h
                    · rename_i rest hr
                      simp at h; subst h
                      intro x hx
                      simp at hx
                      rcases hx with rfl | hx
                      · rename_i hz _ _
                        simp only [Bool.or_eq_true, beq_iff_eq, Bool.and_eq_true, decide_eq_true_eq, not_or, not_and, Nat.not_lt] at hz
                        simp only [Cls.fits, Bool.and_eq_true, decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true']
                        refine ⟨⟨⟨by omega, by omega⟩, hq⟩, ?_⟩
                        have := hz.1
                        by_cases hl : q.dataBytes + (ct.length - 10) = q.spec.bodyLen
                        · right; have := hz.2 hl; omega
                        · left; simpa using hl
                      · exact classify_fits evs _ none rest (fun q' hq' => by simp at hq'; subst hq'; exact hq) hr x hx
                    · simp at h

/-- Every window of every record holds (epoch 0, own sequence number). -/
def WindowsHold (C : Chan) : Nat → List (Cls × Bytes) → Prop
  | _, [] => True
  | s, (c, ct) :: rs => (∀ w ∈ c.windows s ct.length, w.holds (C.ptx 0 s ct) = true) ∧ WindowsHold C (s + 1) rs

theorem proven_of (C : Chan) : ∀ (recs : List (Cls × Bytes)) (s : Nat),
    (∀ x ∈ recs, x.1.fits x.2.length = true) → WindowsHold C s recs → Proven C s recs
  | [], _, _, _ => trivial
  | (c, ct) :: rs, s, hf, ⟨hw, hrest⟩ =>
    ⟨⟨hf (c, ct) (by simp), hw⟩, proven_of C rs (s + 1) (fun x hx => hf x (by simp [hx])) hrest⟩

theorem windowsFor_seq (seq inner : Nat) (head tail : Bytes) : ∀ w ∈ windowsFor seq inner head tail, w.seq = seq := by
  intro w hw
  unfold windowsFor at hw
  simp only at hw
  split at hw
  · simp at hw; subst hw; rfl
  · simp only [List.mem_append, List.mem_singleton] at hw
    rcases hw with hw | hw
    · split at hw <;> simp at hw; subst hw; rfl
    · subst hw; rfl

/-- All π_WIN windows N builds for the classified records, each with N's own ciphertext of its record (`WinWindow.ct`). -/
def sidecarParams : Nat → List (Cls × Bytes) → List (Win × Bytes)
  | _, [] => []
  | s, (c, ct) :: rs => (c.windows s ct.length).map (·, ct) ++ sidecarParams (s + 1) rs

/-- **Assumption: π_WIN soundness** (SECURITY-CLAIMS.md claim 8; PROTOCOL-V3.md §7.1; `statements.rs`
`build_pi_win`). If a π_WIN over a batch of windows verifies, then for every window the CTR plaintext
of N's own ciphertext under the anchored secret `c_ap_1` (no KeyUpdates) at the window's sequence
number equals the expected bytes. It rests on QuickSilver/VOLE-ZK soundness, on mpz2's implementation
and on the anchor `h1 = SHA256(c_ap_1)` binding the secret. A hypothesis, not an axiom. -/
structure PiWinSound (C : Chan) (verified : List (Win × Bytes) → Prop) : Prop where
  sound : ∀ batch, verified batch → ∀ p ∈ batch, p.1.holds (C.ptx 0 p.1.seq p.2) = true

theorem windowsHold_of_params (C : Chan) : ∀ (recs : List (Cls × Bytes)) (s : Nat),
    (∀ p ∈ sidecarParams s recs, p.1.holds (C.ptx 0 p.1.seq p.2) = true) → WindowsHold C s recs
  | [], _, _ => trivial
  | (c, ct) :: rs, s, h => by
    refine ⟨fun w hw => ?_, windowsHold_of_params C rs (s + 1) (fun p hp => h p (by simp [sidecarParams, hp]))⟩
    have := h (w, ct) (by simp [sidecarParams]; left; exact hw)
    simpa [windowsFor_seq _ _ _ _ w hw] using this

/-- **Claim 9, end to end (framing "2").** For any record sequence the sidecar's classifier accepts, if
every π_WIN window N built lies in a verified batch (`next_batch`: consecutive disjoint batches),
then under `PiWinSound` the conclusions of `claim9_framing2` and `no_hidden_headers` hold. -/
theorem claim9_end_to_end (C : Chan) (verified : List (Win × Bytes) → Prop) (hsound : PiWinSound C verified)
    (evs : List Ev) (recs : List (Cls × Bytes)) (hcls : classify none none evs = .ok recs)
    (hver : ∀ p ∈ sidecarParams 0 recs, ∃ batch, verified batch ∧ p ∈ batch) :
    let k := goodRun C 0 (recs.map Prod.snd)
    let out := provRecv C 0 0 (recs.map Prod.snd)
    out.2 = decide (k < recs.length) ∧
    parseFrames out.1 = ((provFrames C 0 recs).take k, []) ∧
    AllMatch recs (provFrames C 0 recs) ∧
    (∀ f ∈ (parseFrames out.1).1, (f.hdr.ty = 1 ∨ f.hdr.ty = 5 ∨ f.hdr.ty = 9) →
      ∃ st b ct, (Cls.headers st b, ct) ∈ recs ∧ f.payload = b ∧ f.hdr = ⟨b.length, 1, 4, st⟩) := by
  have hP : Proven C 0 recs := by
    apply proven_of C recs 0 (classify_fits evs none none recs (by simp [StreamOk]) hcls)
    apply windowsHold_of_params
    intro p hp
    obtain ⟨b, hb, hpb⟩ := hver p hp
    exact hsound.sound b hb p hpb
  exact ⟨(claim9_framing2 C recs hP).1, (claim9_framing2 C recs hP).2.1, (claim9_framing2 C recs hP).2.2,
    no_hidden_headers C recs hP⟩

/-- N's count of body bytes in framing "1.1" (`relay_body`): `inner − 1` per record (padding included). -/
def counted (cts : List Bytes) : Nat := (cts.map (·.length - 1)).sum

/-- The records' plaintexts at one epoch, each without its last byte. -/
def plainRun (C : Chan) (e : Nat) : Nat → List Bytes → Bytes
  | _, [] => []
  | s, r :: rs => (C.ptx e s r).dropLast ++ plainRun C e (s + 1) rs

theorem plainRun_append (C : Chan) (e : Nat) : ∀ (xs : List Bytes) (s : Nat) (y : Bytes),
    plainRun C e s (xs ++ [y]) = plainRun C e s xs ++ (C.ptx e (s + xs.length) y).dropLast
  | [], s, y => by simp [plainRun]
  | x :: xs, s, y => by
    simp only [List.cons_append, plainRun, plainRun_append C e xs (s + 1) y, List.append_assoc, List.length_cons]
    rw [show s + 1 + xs.length = s + (xs.length + 1) by omega]

/-- Whatever C's records hold (padding, KeyUpdates, alerts, bad tags), the provider gets at most `counted`
application bytes, and exactly that many only if nothing aborted and every record was application
data without padding at epoch 0. -/
theorem recv_le (C : Chan) : ∀ (cts : List Bytes) (e s : Nat), (∀ r ∈ cts, 2 ≤ r.length) →
    (provRecv C e s cts).1.length ≤ counted cts ∧
    ((provRecv C e s cts).1.length = counted cts →
      (provRecv C e s cts).2 = false ∧ (provRecv C e s cts).1 = plainRun C e s cts)
  | [], e, s, _ => by simp [provRecv, counted, plainRun]
  | r :: rs, e, s, h2 => by
    have hr : 2 ≤ r.length := h2 r (by simp)
    have h2' : ∀ x ∈ rs, 2 ≤ x.length := fun x hx => h2 x (by simp [hx])
    have hl := C.ptx_len e s r
    have hc : counted (r :: rs) = (r.length - 1) + counted rs := by simp [counted]
    rw [hc]
    simp only [provRecv]
    split
    · split
      · rename_i c hd
        obtain ⟨ih1, ih2⟩ := recv_le C rs e (s + 1) h2'
        obtain ⟨hd1, hd2⟩ := deprotect_len _ _ _ hd
        simp only [List.length_append]
        refine ⟨by omega, fun heq => ?_⟩
        have hc1 : c.length + 1 = (C.ptx e s r).length := by omega
        obtain ⟨hab, hrun⟩ := ih2 (by omega)
        refine ⟨hab, ?_⟩
        simp only [plainRun, hrun, hd2 hc1, List.dropLast_concat]
      · rename_i c hd
        obtain ⟨ih1, -⟩ := recv_le C rs (e + 1) 0 h2'
        split
        · refine ⟨by omega, fun heq => ?_⟩; omega
        · simp; omega
      · simp; omega
    · simp; omega

/-- `main.rs` `relay_body` (framing "1.1"): each record has inner length ≥ 2 (payload ≥ 18) and fits a TLS
record; the counted bytes never exceed `body_len`; at most `max_records` records; the record that
completes `body_len` carries exactly `|suffix|` counted bytes. `[]` at the end: the body is complete. -/
def h11Relay (bodyLen : Nat) (sfx : Bytes) : Nat → Nat → List Bytes → Bool
  | b, _, [] => b == bodyLen
  | b, k, r :: rs =>
    decide (2 ≤ r.length) && decide (r.length ≤ 16385) && decide (b + (r.length - 1) ≤ bodyLen) &&
    decide (k + 1 ≤ maxRecords bodyLen) &&
    (b + (r.length - 1) != bodyLen || r.length - 1 == sfx.length) &&
    h11Relay bodyLen sfx (b + (r.length - 1)) (k + 1) rs

theorem h11Relay_sum (L : Nat) (sfx : Bytes) : ∀ (cts : List Bytes) (b k : Nat), h11Relay L sfx b k cts = true →
    (∀ r ∈ cts, 2 ≤ r.length) ∧ b + counted cts = L ∧ k + cts.length ≤ max k (maxRecords L)
  | [], b, k, h => by simp [h11Relay] at h; simp [counted, h]; omega
  | r :: rs, b, k, h => by
    simp only [h11Relay, Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨⟨⟨⟨h2, -⟩, hle⟩, hk⟩, -⟩, hrest⟩ := h
    obtain ⟨ih1, ih2, ih3⟩ := h11Relay_sum L sfx rs _ _ hrest
    refine ⟨fun x hx => ?_, ?_, ?_⟩
    · simp at hx; rcases hx with rfl | hx; exact h2; exact ih1 x hx
    · simp [counted] at ih2 ⊢; omega
    · simp; omega

theorem h11Relay_last (L : Nat) (sfx : Bytes) : ∀ (init : List Bytes) (fin : Bytes) (b k : Nat),
    h11Relay L sfx b k (init ++ [fin]) = true → fin.length - 1 = sfx.length
  | [], fin, b, k, h => by
    simp only [List.nil_append, h11Relay, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, Bool.or_eq_true,
      bne_iff_ne, ne_eq] at h
    obtain ⟨⟨-, hor⟩, hb⟩ := h
    rcases hor with hne | hs
    · exact absurd hb hne
    · exact hs
  | x :: xs, fin, b, k, h => by
    simp only [List.cons_append, h11Relay, Bool.and_eq_true] at h
    exact h11Relay_last L sfx xs fin _ _ h.2

/-- **Framing "1.1"** (PROTOCOL-V3.md §6.2, §12.7, §5.3.1 last bullet). The head pins `Content-Length:
body_len` and `Connection: close` (π_NK). If N's `relay_body` accepted the records and the final
record's single whole-record window (`final_record_params`: `suffix ‖ 0x17`) holds, then the provider's
application data is at most `body_len` bytes (so nothing beyond `body_len` can form a second request);
if it reached `body_len` (the only way the provider has a complete body), nothing aborted and the body
ends with the suffix. TLS padding, a client KeyUpdate or an alert in an unproven body record can only
make the body shorter (a stall). Also: at most `3 + body_len/4096` records. No extra assumption on the
provider's KeyUpdate handling is needed. -/
theorem h11_body (C : Chan) (init : List Bytes) (fin : Bytes) (bodyLen : Nat) (sfx : Bytes)
    (hN : h11Relay bodyLen sfx 0 0 (init ++ [fin]) = true)
    (hW : ∀ w ∈ windowsFor init.length fin.length sfx [], w.holds (C.ptx 0 init.length fin) = true) :
    (provRecv C 0 0 (init ++ [fin])).1.length ≤ bodyLen ∧
    ((provRecv C 0 0 (init ++ [fin])).1.length = bodyLen →
      (provRecv C 0 0 (init ++ [fin])).2 = false ∧ sfx <:+ (provRecv C 0 0 (init ++ [fin])).1) ∧
    init.length + 1 ≤ maxRecords bodyLen := by
  obtain ⟨h2, hsum, hcount⟩ := h11Relay_sum bodyLen sfx _ 0 0 hN
  have hlast := h11Relay_last bodyLen sfx init fin 0 0 hN
  obtain ⟨hle, heq⟩ := recv_le C (init ++ [fin]) 0 0 h2
  refine ⟨by omega, fun he => ?_, by simp at hcount; omega⟩
  obtain ⟨hab, hrun⟩ := heq (by omega)
  refine ⟨hab, ?_⟩
  rw [hrun, plainRun_append]
  have hfl : 2 ≤ fin.length := h2 fin (by simp)
  have hl := C.ptx_len 0 init.length fin
  obtain ⟨mid, hpt, hm⟩ := windows_spec init.length (C.ptx 0 init.length fin) sfx []
    (by simp; omega) (by rw [hl]; exact hW)
  have : mid = [] := by rw [← List.length_eq_zero_iff]; simp at hm; omega
  subst this
  simp only [Nat.zero_add]
  rw [hpt]
  simp

/-- An honest "1.1" client (full records of 16 380 content bytes and the suffix alone) fits the record bound. -/
theorem honest_h11_fits (b s : Nat) (hs : s ≤ b) : (b - s + 16379) / 16380 + 1 ≤ maxRecords b := by
  simp only [maxRecords]; omega

/-- An honest "2" client (HEADERS, DATA records of at most 16 375 bytes, one more to fit the suffix) fits the bound. -/
theorem honest_h2_fits (b : Nat) : 1 + (b + 16374) / 16375 + 1 ≤ maxRecords b := by
  simp only [maxRecords]; omega

def Cls.isData : Cls → Bool
  | .data .. => true
  | _ => false

theorem matches_isData (x : Cls × Bytes) (f : Frame) (h : Matches x f) : x.1.isData = (f.hdr.ty == 0) := by
  obtain ⟨-, hh, -⟩ := h
  rw [hh]
  rcases x with ⟨c, ct⟩
  cases c with
  | ctl c st => cases c <;> simp [Cls.isData, Cls.hdr, Ctl.hdr, Ctl.ty]
  | headers => simp [Cls.isData, Cls.hdr]
  | data => simp [Cls.isData, Cls.hdr]

theorem AllMatch.filter : ∀ {xs : List (Cls × Bytes)} {fs : List Frame}, AllMatch xs fs →
    AllMatch (xs.filter (·.1.isData)) (fs.filter (·.hdr.ty == 0))
  | [], [], _ => by simp [AllMatch]
  | x :: xs, f :: fs, ⟨hm, hr⟩ => by
    have ih := AllMatch.filter hr
    have hd := matches_isData x f hm
    by_cases hx : x.1.isData = true
    · have hf : (f.hdr.ty == 0) = true := by rw [← hd]; exact hx
      simp only [List.filter_cons, hx, hf, ite_true]
      exact ⟨hm, ih⟩
    · have hf : ¬ (f.hdr.ty == 0) = true := by rw [← hd]; exact hx
      simp only [List.filter_cons, hx, hf]
      simpa using ih
  | [], _ :: _, h => by simp [AllMatch] at h
  | _ :: _, [], h => by simp [AllMatch] at h

theorem AllMatch.getLast : ∀ {xs : List (Cls × Bytes)} {fs : List Frame} {x : Cls × Bytes}, AllMatch xs fs →
    xs.getLast? = some x → ∃ init f, fs = init ++ [f] ∧ Matches x f
  | [], [], _, _, h => by simp at h
  | [y], [f], x, ⟨hm, _⟩, h => by simp at h; subst h; exact ⟨[], f, rfl, hm⟩
  | y :: y' :: ys, f :: fs, x, ⟨_, hr⟩, h => by
    obtain ⟨init, g, hfs, hm⟩ := AllMatch.getLast hr (by simpa using h)
    exact ⟨f :: init, g, by simp [hfs], hm⟩
  | [_], [], _, h, _ => by simp [AllMatch] at h
  | [_], _ :: _ :: _, _, h, _ => by simp [AllMatch] at h
  | _ :: _ :: _, [], _, h, _ => by simp [AllMatch] at h
  | [], _ :: _, _, h, _ => by simp [AllMatch] at h

/-- **(6) The canonical suffix ends the body** (§5.3): the provider's request body, the DATA payloads in
order, ends with the suffix when the last DATA record is classified last (whatever the private prefix). -/
theorem body_ends_with_suffix (recs : List (Cls × Bytes)) (fs : List Frame) (hm : AllMatch recs fs)
    (st : Nat) (sfx ct : Bytes) (hlast : (recs.filter (·.1.isData)).getLast? = some (.data st true sfx, ct)) :
    sfx <:+ ((fs.filter (·.hdr.ty == 0)).map (·.payload)).flatten := by
  obtain ⟨init, f, hfs, -, -, hok⟩ := AllMatch.getLast hm.filter hlast
  rw [hfs]
  simp only [List.map_append, List.map_cons, List.map_nil, List.flatten_append, List.flatten_cons,
    List.flatten_nil, List.append_nil]
  exact List.IsSuffix.trans hok (List.suffix_append _ _)


/-- A class names an accepted request: its stream, block and suffix are those of a `request` N admitted. -/
def ClsFromReq (S : List ReqSpec) : Cls → Prop
  | .ctl .rstStream st => ∃ q ∈ S, st = q.stream
  | .ctl _ _ => True
  | .headers st b => ∃ q ∈ S, st = q.stream ∧ b = q.block
  | .data st _ sfx => ∃ q ∈ S, st = q.stream ∧ sfx = q.suffix

/-- Every class `classify` emits comes from an admitted `request` (stream, block, suffix). -/
theorem classify_from_req (S : List ReqSpec) : ∀ (evs : List Ev) (req : Option ReqSt) (nc : Option Ctl) (recs : List (Cls × Bytes)),
    (∀ q, req = some q → q.spec ∈ S) → (∀ q, Ev.request q ∈ evs → q ∈ S) →
    classify req nc evs = .ok recs → ∀ x ∈ recs, ClsFromReq S x.1
  | [], _, _, recs, _, _, h => by simp [classify] at h; subst h; simp
  | .request q :: evs, req, nc, recs, _, hS, h => by
    simp only [classify] at h
    split at h
    · exact classify_from_req S evs _ none recs (fun q' hq => by simp at hq; subst hq; exact hS q (by simp))
        (fun q' hq => hS q' (by simp [hq])) h
    · simp at h
  | .ctl name :: evs, req, nc, recs, hr, hS, h => by
    simp only [classify] at h
    split at h
    · simp at h
    · split at h
      · simp at h
      · exact classify_from_req S evs req _ recs hr (fun q' hq => hS q' (by simp [hq])) h
  | .record ct :: evs, req, nc, recs, hr, hS, h => by
    have hS' : ∀ q, Ev.request q ∈ evs → q ∈ S := fun q' hq => hS q' (by simp [hq])
    simp only [classify] at h
    split at h
    · simp at h
    · split at h
      · rename_i c
        split at h
        · simp at h
        · split at h
          · simp at h
          · rename_i hrst
            split at h
            · rename_i rest hrc
              simp at h; subst h
              intro x hx
              simp at hx
              rcases hx with rfl | hx
              · cases c with
                | rstStream =>
                  cases req with
                  | none => simp at hrst
                  | some q => exact ⟨q.spec, hr q rfl, rfl⟩
                | settingsAck => simp [ClsFromReq]
                | pingAck => simp [ClsFromReq]
              · exact classify_from_req S evs req none rest hr hS' hrc x hx
            · simp at h
      · split at h
        · simp at h
        · rename_i q
          have hq := hr q rfl
          split at h
          · simp at h
          · split at h
            · split at h
              · simp at h
              · split at h
                · rename_i rest hrc
                  simp at h; subst h
                  intro x hx
                  simp at hx
                  rcases hx with rfl | hx
                  · exact ⟨q.spec, hq, rfl, rfl⟩
                  · exact classify_from_req S evs _ none rest (fun q' hq' => by simp at hq'; subst hq'; exact hq) hS' hrc x hx
                · simp at h
            · split at h
              · simp at h
              · split at h
                · simp at h
                · split at h
                  · simp at h
                  · split at h
                    · rename_i rest hrc
                      simp at h; subst h
                      intro x hx
                      simp at hx
                      rcases hx with rfl | hx
                      · exact ⟨q.spec, hq, rfl, rfl⟩
                      · exact classify_from_req S evs _ none rest (fun q' hq' => by simp at hq'; subst hq'; exact hq) hS' hrc x hx
                    · simp at h

/-- The `request`s C sent (and N admitted, in this model) in an event list. -/
def requestsOf (evs : List Ev) : List ReqSpec :=
  evs.filterMap (fun e => match e with | .request q => some q | _ => none)

theorem mem_requestsOf (evs : List Ev) (q : ReqSpec) (h : Ev.request q ∈ evs) : q ∈ requestsOf evs := by
  simp only [requestsOf, List.mem_filterMap]
  exact ⟨_, h, rfl⟩

/-- **Claim 9 (framing "2"), the complete statement.** Records the sidecar's classifier accepted and
whose π_WIN windows all verified (in batches), under `PiWinSound`:
1. the provider parses exactly one frame per record (up to the first bad GCM tag, after which it
   aborts), with nothing left over, each with the header N expected and an allowed payload;
2. every frame carrying a header block is a HEADERS frame `END_HEADERS` on the stream of an admitted
   request, and its block is that request's public block (so the credential reference `be` is used
   only there);
3. every frame is on stream 0 or on the stream of an admitted request. -/
theorem claim9 (C : Chan) (verified : List (Win × Bytes) → Prop) (hsound : PiWinSound C verified)
    (evs : List Ev) (recs : List (Cls × Bytes)) (hcls : classify none none evs = .ok recs)
    (hver : ∀ p ∈ sidecarParams 0 recs, ∃ batch, verified batch ∧ p ∈ batch) :
    let k := goodRun C 0 (recs.map Prod.snd)
    let out := provRecv C 0 0 (recs.map Prod.snd)
    out.2 = decide (k < recs.length) ∧
    parseFrames out.1 = ((provFrames C 0 recs).take k, []) ∧
    AllMatch recs (provFrames C 0 recs) ∧
    (∀ f ∈ (parseFrames out.1).1, (f.hdr.ty = 1 ∨ f.hdr.ty = 5 ∨ f.hdr.ty = 9) →
      ∃ q ∈ requestsOf evs, f.hdr = ⟨q.block.length, 1, 4, q.stream⟩ ∧ f.payload = q.block) ∧
    (∀ f ∈ (parseFrames out.1).1, f.hdr.stream = 0 ∨ ∃ q ∈ requestsOf evs, f.hdr.stream = q.stream) := by
  intro k out
  obtain ⟨h1, h2, h3, -⟩ := claim9_end_to_end C verified hsound evs recs hcls hver
  have hfrom := classify_from_req (requestsOf evs) evs none none recs (by simp)
    (mem_requestsOf evs) hcls
  refine ⟨h1, h2, h3, ?_, ?_⟩
  · intro f hf hty
    rw [h2] at hf
    obtain ⟨⟨c, ct⟩, hx, -, hh, hok⟩ := AllMatch.mem _ h3 f hf
    have hc := hfrom (c, ct) hx
    cases c with
    | ctl c st => cases c <;> simp [Cls.hdr, Ctl.hdr, Ctl.ty] at hh <;> simp [hh] at hty
    | data st last sfx => simp [Cls.hdr] at hh; simp [hh] at hty
    | headers st b =>
      obtain ⟨q, hq, rfl, rfl⟩ := hc
      exact ⟨q, hq, by simpa [Cls.hdr] using hh, hok⟩
  · intro f hf
    rw [h2] at hf
    obtain ⟨⟨c, ct⟩, hx, -, hh, -⟩ := AllMatch.mem _ h3 f hf
    have hc := hfrom (c, ct) hx
    rw [hh]
    cases c with
    | ctl c st =>
      cases c with
      | rstStream => obtain ⟨q, hq, rfl⟩ := hc; exact Or.inr ⟨q, hq, by simp [Cls.hdr, Ctl.hdr]⟩
      | settingsAck => left; simp [Cls.hdr, Ctl.hdr]
      | pingAck => left; simp [Cls.hdr, Ctl.hdr]
    | headers st b => obtain ⟨q, hq, rfl, -⟩ := hc; exact Or.inr ⟨q, hq, by simp [Cls.hdr]⟩
    | data st last sfx => obtain ⟨q, hq, rfl, -⟩ := hc; exact Or.inr ⟨q, hq, by simp [Cls.hdr]⟩

/-! ## Executable checks: an honest request and the attacks of PROTOCOL-V3.md §13 / `v3-check.sh` -/

/-- The identity cipher: plaintext = ciphertext, every tag good (enough to run the byte-level rules). -/
def idChan : Chan := ⟨fun _ _ ct => ct, fun _ _ _ => true, fun _ _ _ => rfl⟩

def exAppJson : Bytes := [97,112,112,108,105,99,97,116,105,111,110,47,106,115,111,110]
/-- `h2.rs` `request_block(host, path)`: `83 87 01 <len> <host> 04 <len> <path> 0f 10 10 "application/json" be`. -/
def exRequestBlock (host path : Bytes) : Bytes :=
  [0x83, 0x87, 0x01, host.length] ++ host ++ [0x04, path.length] ++ path ++ [0x0f, 0x10, 16] ++ exAppJson ++ [0xbe]
/-- The public block for host `h`, path `/c`. -/
def exBlk : Bytes := exRequestBlock [104] [47, 99]
/-- A suffix `,"m":"x"}`. -/
def exSfx : Bytes := [44,34,109,34,58,34,120,34,125]
/-- An attacker's block: `GET`, `https`, `:authority h`, `:path /`, and `be` (the credential, index 62). -/
def exHiddenBlock : Bytes := [0x82, 0x87, 0x01, 1, 104, 0x84, 0xbe]
/-- That block as a HEADERS frame (END_STREAM|END_HEADERS) on stream 5. -/
def exHiddenFrame : Bytes := (FH.mk 7 1 5 5).enc ++ exHiddenBlock

/-- A record plaintext: frame header, payload, `0x17`, `pad` zero bytes of TLS padding. -/
def mkRec (h : FH) (p : Bytes) (pad : Nat := 0) : Bytes := h.enc ++ p ++ [23] ++ List.replicate pad 0

def exD1 : Bytes := [123,34,97,34]
def exD2 : Bytes := [58,49] ++ exSfx
def q3 (bodyLen : Nat) : ReqSpec := ⟨3, exBlk, bodyLen, exSfx⟩

/-- An honest request 1 (stream 3) with a SETTINGS ACK before it, a PING ACK inside it and an
RST_STREAM after it. -/
def honestEvs : List Ev :=
  [.request (q3 15), .ctl "settings_ack", .record (mkRec ⟨0,4,1,0⟩ []),
   .record (mkRec ⟨29,1,4,3⟩ exBlk), .record (mkRec ⟨4,0,0,3⟩ exD1),
   .ctl "ping_ack", .record (mkRec ⟨8,6,1,0⟩ [1,2,3,4,5,6,7,8]),
   .record (mkRec ⟨11,0,1,3⟩ exD2), .ctl "rst_stream", .record (mkRec ⟨4,3,0,3⟩ [0,0,0,8])]

def run (evs : List Ev) : Option (List (Cls × Bytes)) :=
  match classify none none evs with | .ok r => some r | .error _ => none

/-- The provider's parse of what N would write (identity cipher). -/
def view (evs : List Ev) : List Frame × Bytes :=
  match run evs with
  | some recs => parseFrames (provRecv idChan 0 0 (recs.map Prod.snd)).1
  | none => ([], [])

def honestRecs : List (Cls × Bytes) := match classify none none honestEvs with | .ok r => r | .error _ => []
theorem honest_classified : classify none none honestEvs = .ok honestRecs := rfl
theorem honest_windows : ∀ p ∈ sidecarParams 0 honestRecs, p.1.holds (idChan.ptx 0 p.1.seq p.2) = true := by decide

/-- The ideal π_WIN functionality (accepts exactly the true statements); sound by definition. -/
def idealVerifier (C : Chan) (batch : List (Win × Bytes)) : Prop := ∀ p ∈ batch, p.1.holds (C.ptx 0 p.1.seq p.2) = true
theorem idealVerifier_sound (C : Chan) : PiWinSound C (idealVerifier C) := ⟨fun _ h => h⟩

/-- **Non-vacuity of `claim9`**: the honest run satisfies every hypothesis. -/
theorem honest_nonvacuous : (parseFrames (provRecv idChan 0 0 (honestRecs.map Prod.snd)).1).2 = [] :=
  (claim9 idChan (idealVerifier idChan) (idealVerifier_sound idChan) honestEvs honestRecs honest_classified
    (fun _ hp => ⟨sidecarParams 0 honestRecs, honest_windows, hp⟩)).2.1 ▸ rfl

/-- The honest run as the provider parses it: six frames, one per record, nothing left. -/
theorem honest_view : view honestEvs =
  ([⟨⟨0,4,1,0⟩, []⟩, ⟨⟨29,1,4,3⟩, exBlk⟩, ⟨⟨4,0,0,3⟩, exD1⟩, ⟨⟨8,6,1,0⟩, [1,2,3,4,5,6,7,8]⟩,
    ⟨⟨11,0,1,3⟩, exD2⟩, ⟨⟨4,3,0,3⟩, [0,0,0,8]⟩], []) := by decide

/-- Weakened sidecars, for the necessity results: `noLastByte` drops the `0x17` from every window
(§5.1 rule 3's last-byte check); `noLenField` compares a DATA header only from byte 3 (type, flags,
stream), not its length field. -/
inductive Variant
  | full
  | noLastByte
  | noLenField
deriving DecidableEq

def Cls.windowsV : Variant → Cls → Nat → Nat → List Win
  | .full, c, seq, inner => c.windows seq inner
  | .noLastByte, c, seq, inner =>
      [⟨seq, 0, c.head inner⟩] ++ (if c.tail = [] then [] else [⟨seq, inner - 1 - c.tail.length, c.tail⟩])
  | .noLenField, c@(.data ..), seq, inner =>
      (c.windows seq inner).map (fun w => if w.off = 0 then ⟨seq, 3, w.exp.drop 3⟩ else w)
  | .noLenField, c, seq, inner => c.windows seq inner

def provenV (v : Variant) (C : Chan) (s : Nat) : List (Cls × Bytes) → Bool
  | [] => true
  | (c, ct) :: rs => c.fits ct.length && (c.windowsV v s ct.length).all (·.holds (C.ptx 0 s ct)) && provenV v C (s+1) rs

/-- The classifier accepts the records and every window of the given sidecar variant holds. -/
def checkV (v : Variant) (evs : List Ev) : Bool := match run evs with
  | some recs => provenV v idChan 0 recs
  | none => false

/-- The provider parses a HEADERS frame other than the public block. -/
def hasHiddenHeaders (evs : List Ev) : Bool :=
  (view evs).1.any (fun f => f.hdr.ty == 1 && f.payload != exBlk)

/-- TLS padding shift (`tls_padding_cannot_move_the_frame_boundary`): DATA record 1 claims
`len = inner − 10` but ends `0x17 ‖ 00×9`; the provider strips the padding, frame 1 swallows record 2's
DATA header, and the payload of record 2 becomes a HEADERS frame on stream 5 with the credential. -/
def padEvs : List Ev :=
  [.request (q3 37), .record (mkRec ⟨29,1,4,3⟩ exBlk),
   .record (mkRec ⟨12,0,0,3⟩ [120,120,120] 9),
   .record (mkRec ⟨25,0,1,3⟩ (exHiddenFrame ++ exSfx))]

/-- **Necessity of the last-byte check** (§5.1 rule 3): every window but the `0x17` holds, the classifier
accepts, and the provider parses a hidden HEADERS frame (stream 5, `be`) while stream 3 never ends. -/
theorem padding_counterexample :
    (run padEvs).isSome = true ∧ checkV .noLastByte padEvs = true ∧ checkV .full padEvs = false ∧
    hasHiddenHeaders padEvs = true ∧
    view padEvs = ([⟨⟨29,1,4,3⟩, exBlk⟩, ⟨⟨12,0,0,3⟩, [120,120,120,0,0,25,0,1,0,0,0,3]⟩,
                    ⟨⟨7,1,5,5⟩, exHiddenBlock⟩], exSfx) := by decide

/-- A DATA record whose length field is shorter than the record, a second frame in the rest
(`a_frame_hidden_in_a_data_record_is_refused`, last case). -/
def lenEvs : List Ev :=
  [.request (q3 26), .record (mkRec ⟨29,1,4,3⟩ exBlk),
   .record (mkRec ⟨1,0,0,3⟩ ([120] ++ exHiddenFrame)),
   .record (mkRec ⟨9,0,1,3⟩ exSfx)]

/-- **Necessity of the length field = inner − 10** (§5.1 rule 3, §12.6): it is not implied by the
type/flags/stream bytes and the last byte; without it a HEADERS frame hides in a DATA record. -/
theorem length_field_counterexample :
    (run lenEvs).isSome = true ∧ checkV .noLenField lenEvs = true ∧ checkV .full lenEvs = false ∧
    hasHiddenHeaders lenEvs = true := by decide

/-- A frame's bytes inside a properly framed DATA payload are body bytes: proven, harmless. -/
def innocentEvs : List Ev :=
  [.request (q3 25), .record (mkRec ⟨29,1,4,3⟩ exBlk),
   .record (mkRec ⟨16,0,0,3⟩ exHiddenFrame),
   .record (mkRec ⟨9,0,1,3⟩ exSfx)]
theorem innocent_is_harmless : checkV .full innocentEvs = true ∧ hasHiddenHeaders innocentEvs = false := by decide

/-- `wrong_suffix_or_header_block_is_refused`: another model in the suffix, another `:path`. -/
def wrongSfxEvs : List Ev :=
  [.request (q3 25), .record (mkRec ⟨29,1,4,3⟩ exBlk),
   .record (mkRec ⟨16,0,0,3⟩ exHiddenFrame),
   .record (mkRec ⟨9,0,1,3⟩ [44,34,109,34,58,34,121,34,125])]
def wrongPathEvs : List Ev :=
  [.request (q3 9), .record (mkRec ⟨29,1,4,3⟩ (exRequestBlock [104] [47, 107])),
   .record (mkRec ⟨9,0,1,3⟩ exSfx)]
theorem wrong_suffix_or_path_refused :
    (run wrongSfxEvs).isSome = true ∧ checkV .full wrongSfxEvs = false ∧
    (run wrongPathEvs).isSome = true ∧ checkV .full wrongPathEvs = false := by decide

/-- §5.3.1: a HEADERS record after the request is complete is refused before it is queued; so is a
WINDOW_UPDATE declaration. -/
def outsideEvs : List Ev :=
  [.request (q3 9), .record (mkRec ⟨29,1,4,3⟩ exBlk), .record (mkRec ⟨9,0,1,3⟩ exSfx),
   .record (mkRec ⟨7,1,5,5⟩ exHiddenBlock)]
def wuEvs : List Ev := [.request (q3 9), .ctl "window_update", .record (mkRec ⟨4,8,0,0⟩ [0,0,0,0])]
theorem outside_and_window_update_refused :
    (run outsideEvs).isNone = true ∧ (run wuEvs).isNone = true ∧ Ctl.fromName "window_update" = none := by decide

/-- §5.1 rule 5: a KeyUpdate (inner type 0x16) declared as a SETTINGS ACK of the right length is refused
by the whole-record window. -/
def kuEvs : List Ev := [.ctl "settings_ack", .record ([24,0,0,1,0,22] ++ List.replicate 4 0)]
theorem keyupdate_refused : (run kuEvs).isSome = true ∧ checkV .full kuEvs = false := by decide

/-- **(4) Why WINDOW_UPDATE is banned**: a WINDOW_UPDATE record with its header and last byte proven
would pass and carry a client-chosen increment (here 0: a connection error, RFC 9113 §6.9). It is
excluded at classification (`Ctl` has no such constructor; `only_allowed_frames`). -/
theorem window_update_would_pass :
    (windowsFor 0 14 (FH.mk 4 8 0 0).enc []).all (·.holds (mkRec ⟨4,8,0,0⟩ [0,0,0,0])) = true ∧
    parseFrames (provRecv idChan 0 0 [mkRec ⟨4,8,0,0⟩ [0,0,0,0]]).1 = ([⟨⟨4,8,0,0⟩, [0,0,0,0]⟩], []) := by decide

/-! ### Framing "1.1" -/

/-- A toy cipher whose next key epoch decrypts differently (a client KeyUpdate changes the key). -/
def toyChan : Chan :=
  ⟨fun e _ ct => if e = 0 then ct else ct.map (fun b => (b + e) % 256), fun _ _ _ => true,
   fun e _ ct => by by_cases h : e = 0 <;> simp [h]⟩
def exP : Bytes := [123,34,97,34,58,49]
def h11ok (init : List Bytes) (fin : Bytes) (L : Nat) : Bool :=
  h11Relay L exSfx 0 0 (init ++ [fin]) &&
  (windowsFor init.length fin.length exSfx []).all (·.holds (toyChan.ptx 0 init.length fin))

/-- Honest: the provider's body is `prefix ‖ suffix`, exactly `body_len` bytes (non-vacuity of `h11_body`). -/
theorem h11_honest : h11ok [exP ++ [23]] (exSfx ++ [23]) 15 = true ∧
    provRecv toyChan 0 0 [exP ++ [23], exSfx ++ [23]] = (exP ++ exSfx, false) := by decide

/-- TLS padding in a body record: N counts 8 bytes, the provider gets 6: the body is short (stall). -/
theorem h11_padding_stalls : h11ok [exP ++ [23, 0, 0]] (exSfx ++ [23]) 17 = true ∧
    (provRecv toyChan 0 0 [exP ++ [23, 0, 0], exSfx ++ [23]]).1.length = 15 := by decide

/-- A client KeyUpdate among the unproven body records: N accepts it (it cannot see the inner type),
the provider decrypts the final record under the next key, not the proven plaintext, and the body is
short anyway (N counted 5 bytes the provider never gets as data). -/
def kuRec : Bytes := [24,0,0,1,0,22]
theorem h11_keyupdate_harmless : h11ok [exP ++ [23], kuRec] (exSfx ++ [23]) 20 = true ∧
    toyChan.ptx 1 0 (exSfx ++ [23]) ≠ exSfx ++ [23] ∧
    (provRecv toyChan 0 0 [exP ++ [23], kuRec, exSfx ++ [23]]).1.length < 20 := by decide

/-- **Necessity of "content beyond body_len is refused"**: a record after the final one (a pipelined
`GET`) would put bytes after `body_len` in the provider's stream. -/
theorem h11_extra_record :
    h11Relay 15 exSfx 0 0 [exP ++ [23], exSfx ++ [23], [71,69,84,23]] = false ∧
    15 < (provRecv toyChan 0 0 [exP ++ [23], exSfx ++ [23], [71,69,84,23]]).1.length := by decide

end Routstr.Records

#print axioms Routstr.Records.claim9
#print axioms Routstr.Records.claim9_framing2
#print axioms Routstr.Records.no_hidden_headers
#print axioms Routstr.Records.only_allowed_frames
#print axioms Routstr.Records.h11_body
#print axioms Routstr.Records.body_ends_with_suffix
#print axioms Routstr.Records.padding_counterexample
#print axioms Routstr.Records.length_field_counterexample
#print axioms Routstr.Records.window_update_would_pass
#print axioms Routstr.Records.h11_keyupdate_harmless
