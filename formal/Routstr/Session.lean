/-!
# routstr-confidential v3: the sidecar's session state machine (`Routstr.Session`)

A faithful, executable transition system of the sidecar's per-connection state as enforced in
`crypto/relay/src/h2_session.rs` (framing "2") and the framing-"1.1" parts of `crypto/relay/src/main.rs`
(`request_11`, `relay_body`, `final_record_params`, the `ZkDone` branch), with the node's refusal counter
(`MAX_REFUSED_IN_A_ROW`, routstr-core `confidential_ws.py`). Spec: `PROTOCOL-V3.md` §3, §5.1, §5.3,
§5.3.1, §12.4, §12.6, §12.7, §12.9. Security claim covered: `docs/SECURITY-CLAIMS.md` claim 9, at the
state-machine level.

## What is modelled (code → model)
* `Session`/`H2` → `St`: lifecycle `Phase` (OPENED/ARMED/HANDSHAKE/AWAIT_HEAD/BODY/CLOSED; READY,
  REQUEST(n), RELEASED are `req = none`, `req = some q`, `q.released`), the record queue `queue`
  (`H2::queue`, FIFO in TLS sequence order), the π_WIN in flight `win` (`WinInflight`), `requests`,
  the request in flight `req` (`Req`: n, stream, body accounting, `complete`, `upto`, `written`,
  `released`, `refused`, `usage`, `settle_on`), `tcp_closed`, the control counters (`ctl_records`,
  `head_at`), `next_seq`, the deferred disclosure (`Session::deferred`).
* Every client record carries its class (`RecKind`: control kind / HEADERS / DATA / DATA-last,
  `Cls`), its owner (`req_idx > 0` ↔ `owner ≠ 0`), position, stream, and its **real plaintext**
  (`Frame`), which S cannot read.
* `step` = the handler for one event followed by `pump` (= `flush` then `next_batch`), as the main
  loop does after every client message, record and proof result. `flush` is iterated `writeOne`.
* Ghost state (not in the code, only for stating the claims): `wire` (what U received, newest first),
  `settled`, `errSettled`, `relMax` (the largest `upto` the client released per request),
  `noReqBatches`/`inflightNoReq` (π_WIN batches asked for with no request in flight), `outs`.

## Cryptographic assumption (no axioms)
π_WIN soundness is modelled as an **ideal functionality**: `onProveWin` marks a batch proven only if
every record in it really is the frame S expects for its class (`batchOK`/`winOK`); a client that cannot
prove gets `proofFail`. This stands for: π_WIN is sound (zkbench `pi_win`, SECURITY-CLAIMS "proof
soundness"), its windows cover the bytes §12.6's table lists, and the frame-header/last-byte/whole-record
windows determine the frame (the TLS-padding and hidden-frame arguments of `win.rs`, claim 9, are
assumed here, not re-proved). π_C3S and the disclosure checks are abstracted to a validity bit.

## Abstractions (sound for the safety properties proved)
* Record boundaries: one WebSocket message = whole records (`pending` not modelled); the buffer limit
  (`buffer_limit`, 413 `frame_too_large`) is not modelled (it only ends connections).
* The timing marks of §5.4.1/§5.4.2 (`ctl_written`, GOAWAY windows, `stall_from`, `late_write`) decide
  money, not what is written; they are not modelled. Server records are not modelled (they only feed
  disclosures); disclosures carry a validity bit.
* `max_lifetime`, `max_bytes`, idle/timeouts collapse into `timeout` / `closeWith`.
* `batchMax` abstracts the π_WIN size limits (`MAX_WIN_WINDOWS`, `MAX_WIN_BYTES`); at least 1 record.
* Framing "1.1" is a separate machine `H11`; its handshake-phase records are the `clientHello` event.
* The `Rules` flags exist only for the necessity counterexamples; every theorem is about `code`.
-/

set_option linter.deprecated false
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false

namespace Routstr.Session

/-- Declared control frames (`ctl` message, §12.6; `h2::Ctl`). -/
inductive Ctl | settingsAck | pingAck | rstStream
  deriving Repr, DecidableEq, Inhabited

/-- Frame payload length of a control frame (§5.3.1: SETTINGS ACK 0, PING ACK 8, RST_STREAM 4). -/
def Ctl.payloadLen : Ctl → Nat
  | .settingsAck => 0 | .pingAck => 8 | .rstStream => 4

/-- The class S assigns a client record at arrival (`RecKind` in h2_session.rs). -/
inductive Cls | ctl (c : Ctl) | headers | data (last : Bool)
  deriving Repr, DecidableEq, Inhabited

def Cls.isCtl : Cls → Bool | .ctl _ => true | _ => false

/-- What the record really carries (its plaintext), which S cannot see. -/
inductive Frame
  | settingsAck | pingAck | rst (stream : Nat)
  | headers (stream : Nat) (pinned : Bool)
  | data (stream len : Nat) (endStream suffixTail : Bool)
  | other
  deriving Repr, DecidableEq, Inhabited

structure Key where
  seq : Nat
  cls : Cls
  truth : Frame
  inner : Nat
  owner : Nat
  idx : Nat
  stream : Nat
  deriving Repr, DecidableEq, Inhabited

structure Rec where
  key : Key
  proven : Bool
  deriving Repr, DecidableEq, Inhabited

def streamOf (n : Nat) : Nat := 2 * n + 1

def winOK (k : Key) : Bool :=
  match k.cls, k.truth with
  | .ctl .settingsAck, .settingsAck => true
  | .ctl .pingAck, .pingAck => true
  | .ctl .rstStream, .rst s => s == k.stream
  | .headers, .headers s p => s == k.stream && p
  | .data last, .data s l e t => s == k.stream && l + 10 == k.inner && e == last && (!last || t)
  | _, _ => false


inductive Usage | none | ok | flat | err | refused
  deriving Repr, DecidableEq, Inhabited
inductive SettleOn | none | c3s | win | accept
  deriving Repr, DecidableEq, Inhabited

structure Req where
  n : Nat
  stream : Nat
  images : Bool
  bodyLen : Nat
  suffixLen : Nat
  records : Nat := 0
  dataBytes : Nat := 0
  complete : Bool := false
  upto : Nat := 0
  written : Nat := 0
  released : Bool := false
  refused : Bool := false
  usage : Usage := .none
  settleOn : SettleOn := .none
  deriving Repr, DecidableEq, Inhabited

inductive Win | none | records (c : Nat) | errorHead | refusal
  deriving Repr, DecidableEq, Inhabited

def Win.isNone : Win → Bool | .none => true | _ => false
def Win.isRecords : Win → Bool | .records _ => true | _ => false

inductive Disc | head (n : Nat) (valid : Bool) | reset (n : Nat) (valid : Bool) | accept (n : Nat)
  deriving Repr, DecidableEq, Inhabited

inductive Phase | opened | armed | handshake | awaitHead | body | closed
  deriving Repr, DecidableEq, Inhabited

inductive Out
  | requestOk (n stream : Nat) | requestRefused (n : Nat) | zkParams (count : Nat)
  | write (seq : Nat) | bodyReleased (n : Nat) | settled (n : Nat) (ok : Bool)
  | upstreamClosedEarly (n : Nat) | headWritten | closed (reason : String) | error (reason : String)
  deriving Repr, DecidableEq, Inhabited

structure Cfg where
  blockLen : Nat := 40
  maxRequests : Nat := 10
  batchMax : Nat := 2200
  maxBody : Nat := 8388608
  deriving Repr

structure Rules where
  outsideRequest : Bool := true
  wholeRequest : Bool := true
  rstAfterComplete : Bool := true
  ctlAllowance : Bool := true
  deriving Repr

def code : Rules := {}

structure St where
  phase : Phase := .opened
  settingsSeen : Bool := false
  nextCtl : Option Ctl := none
  queue : List Rec := []
  win : Win := .none
  requests : Nat := 0
  req : Option Req := none
  tcpClosed : Bool := false
  closedEarly : Bool := false
  now : Nat := 0
  headAt : Nat := 0
  ctlRecords : Nat := 0
  nextSeq : Nat := 0
  refusedRow : Nat := 0
  deferred : Option Disc := none
  wire : List Rec := []
  settled : List Nat := []
  errSettled : Bool := false
  relMax : Nat → Nat := fun _ => 0
  noReqBatches : Nat := 0
  inflightNoReq : Bool := false
  outs : List Out := []

inductive Ev
  | prep | clientHello | hsVerified | headWritten
  | settingsSeen (ok : Bool)
  | request (n bodyLen suffixLen : Nat) (images termsOk : Bool)
  | ctl (c : Ctl)
  | record (inner : Nat) (truth : Frame)
  | release (n upto : Nat)
  | proveWin | proveC3s | proofFail
  | disclose (n : Nat) (valid : Bool)
  | discloseHead (n : Nat) (valid : Bool)
  | discloseReset (n : Nat) (valid : Bool)
  | accept (n : Nat)
  | upstreamClose
  | tick (dt : Nat)
  | timeout
  deriving Repr, Inhabited

def maxRecords (bodyLen : Nat) : Nat := 3 + bodyLen / 4096
def ctlAllowance (age : Nat) : Nat := 16 + age / 10

def err (s : St) (why : String) : St := { s with phase := .closed, outs := .error why :: s.outs }
def closeWith (s : St) (why : String) : St := { s with phase := .closed, outs := .closed why :: s.outs }

def hist (s : St) : List Rec := s.wire.reverse ++ s.queue
def keys (s : St) : List Key := (hist s).map (·.key)

def enqueue (s : St) (k : Key) : St :=
  { s with queue := s.queue ++ [{ key := k, proven := false }], nextSeq := s.nextSeq + 1 }

def outside (R : Rules) (s : St) (inner : Nat) (truth : Frame) : St :=
  if R.outsideRequest then err s "a client record outside a request"
  else enqueue s ⟨s.nextSeq, .headers, truth, inner, 0, 0, streamOf (s.requests + 1)⟩

def onCtlRecord (R : Rules) (s : St) (c : Ctl) (inner : Nat) (truth : Frame) : St :=
  if inner ≠ 10 + c.payloadLen then err s "the record is not the declared control frame"
  else if R.rstAfterComplete && c == .rstStream && !(s.req.any (·.complete)) then
    err s "RST_STREAM without a complete request in flight"
  else if (s.queue.filter (·.key.cls.isCtl)).length ≥ 16 then err s "too many unproven control records"
  else if R.ctlAllowance && decide (s.ctlRecords ≥ ctlAllowance (s.now - s.headAt)) then
    err s "more control records than a connection may carry"
  else
    let stream := if c == .rstStream then (s.req.map (·.stream)).getD 0 else 0
    enqueue { s with ctlRecords := s.ctlRecords + 1 } ⟨s.nextSeq, .ctl c, truth, inner, 0, 0, stream⟩

def onReqRecord (R : Rules) (cfg : Cfg) (s : St) (inner : Nat) (truth : Frame) : St :=
  match s.req with
  | none => outside R s inner truth
  | some q =>
    if q.complete then outside R s inner truth
    else if q.records = 0 then
      if inner ≠ 9 + cfg.blockLen + 1 then err s "the request's first record is not its HEADERS frame"
      else enqueue { s with req := some { q with records := 1 } }
        ⟨s.nextSeq, .headers, truth, inner, q.n, 1, q.stream⟩
    else
      let n := inner - 10
      if q.dataBytes + n > q.bodyLen then err s "the request body exceeds its declared length"
      else
        let db := q.dataBytes + n
        let last := db == q.bodyLen
        if n = 0 ∨ (last = true ∧ n < q.suffixLen) then err s "an empty DATA frame, or a last one shorter than the suffix"
        else if q.records + 1 > maxRecords q.bodyLen then err s "too many records"
        else enqueue { s with req := some { q with records := q.records + 1, dataBytes := db, complete := last } }
          ⟨s.nextSeq, .data last, truth, inner, q.n, q.records + 1, q.stream⟩

def onRecord (R : Rules) (cfg : Cfg) (s : St) (inner : Nat) (truth : Frame) : St :=
  if s.phase ≠ .body then err s "a client record before the connection head was written"
  else if inner < 10 ∨ inner > 16385 then err s "a client record does not hold one HTTP/2 frame"
  else match s.nextCtl with
    | some c => onCtlRecord R { s with nextCtl := none } c inner truth
    | none => onReqRecord R cfg s inner truth

def requestProven (s : St) : Bool :=
  s.req.any (·.complete) && s.queue.all (fun r => r.key.owner == 0 || r.proven)

def writeOne (R : Rules) (s : St) : Option St :=
  match s.queue with
  | [] => none
  | r :: rest =>
    if !r.proven || s.tcpClosed then none
    else if r.key.owner == 0 then
      some { s with queue := rest, wire := r :: s.wire, outs := .write r.key.seq :: s.outs }
    else match s.req with
      | none => none
      | some q =>
        if R.wholeRequest && !requestProven s then none
        else if decide (r.key.idx > q.upto) || q.refused || q.usage != .none then none
        else
          let w := q.written + 1
          let rel := q.complete && w == q.records
          some { s with queue := rest, wire := r :: s.wire,
                        req := some { q with written := w, released := q.released || rel },
                        outs := (if rel then [Out.bodyReleased q.n] else []) ++ Out.write r.key.seq :: s.outs }

def flush (R : Rules) : Nat → St → St
  | 0, s => s
  | k + 1, s => match writeOne R s with
    | none => s
    | some s' => flush R k s'

def nextBatch (cfg : Cfg) (s : St) : St :=
  if !s.win.isNone then s
  else if s.req.any (!·.complete) then s
  else
    let k := s.queue.countP (!·.proven)
    if k = 0 then s
    else
      let c := min (max cfg.batchMax 1) k
      { s with win := .records c,
               noReqBatches := s.noReqBatches + (if s.req.isNone then 1 else 0),
               inflightNoReq := s.req.isNone,
               outs := .zkParams c :: s.outs }

def pump (R : Rules) (cfg : Cfg) (s : St) : St :=
  if s.phase ≠ .body then s else nextBatch cfg (flush R s.queue.length s)

def markProven : Nat → List Rec → List Rec
  | 0, l => l
  | _, [] => []
  | c + 1, r :: rs =>
    if r.proven then r :: markProven (c + 1) rs else { r with proven := true } :: markProven c rs

def batchOK : Nat → List Rec → Bool
  | 0, _ => true
  | _, [] => true
  | c + 1, r :: rs => if r.proven then batchOK (c + 1) rs else winOK r.key && batchOK c rs

def settle (cfg : Cfg) (s : St) (on : SettleOn) : St :=
  match s.req with
  | none => err s "verified with no disclosure waiting for it"
  | some q =>
    if q.settleOn != on then err { s with req := none } "verified with no disclosure waiting for it"
    else
      let isErr := q.usage == .err || q.usage == .refused
      let s1 := { s with req := none, settled := q.n :: s.settled, outs := .settled q.n (!isErr) :: s.outs }
      if isErr then closeWith { s1 with errSettled := true } "error_settled"
      else if s.tcpClosed then closeWith s1 "upstream_closed"
      else if s.requests ≥ cfg.maxRequests then closeWith s1 "max_requests"
      else s1

def onRequest (cfg : Cfg) (s : St) (n bodyLen suffixLen : Nat) (images termsOk : Bool) : St :=
  if s.phase ≠ .body then err s "request before the connection head was written"
  else if s.req.isSome then err s "a request is already in flight"
  else if s.tcpClosed then err s "the connection is closing"
  else if n ≠ s.requests + 1 then err s "wrong request number"
  else if !s.settingsSeen then err s "request before settings_seen"
  else if n > cfg.maxRequests then err s "request exceeds max_requests"
  else if !termsOk || decide (bodyLen ≤ suffixLen) || decide (bodyLen > cfg.maxBody) then
    let s1 := { s with refusedRow := s.refusedRow + 1, outs := .requestRefused n :: s.outs }
    if s1.refusedRow > 8 then err s1 "more than 8 refused requests in a row" else s1
  else { s with requests := n, refusedRow := 0,
                req := some { n, stream := streamOf n, images, bodyLen, suffixLen },
                outs := .requestOk n (streamOf n) :: s.outs }

def onRelease (s : St) (n upto : Nat) : St :=
  match s.req with
  | none => err s "release names no request in flight"
  | some q =>
    if q.n ≠ n then err s "release names no request in flight"
    else if upto > maxRecords q.bodyLen then err s "release upto exceeds what the request can hold"
    else { s with req := some { q with upto := max q.upto upto },
                  relMax := fun m => if m = n then max (s.relMax m) upto else s.relMax m }

def onCtl (s : St) (c : Ctl) : St :=
  if s.phase ≠ .body then err s "ctl before the connection head was written"
  else if s.nextCtl.isSome then err s "ctl must come right before its record"
  else { s with nextCtl := some c }

def onSettingsSeen (s : St) (ok : Bool) : St :=
  if s.phase ≠ .body then err s "settings_seen before the connection head was written"
  else if !ok then err s "h2_table_size"
  else { s with settingsSeen := true }

def onDisclose (s : St) (n : Nat) (valid : Bool) : St :=
  match s.req with
  | none => err s "disclose names no request in flight"
  | some q =>
    if q.n ≠ n then err s "disclose names no request in flight"
    else if !q.released || q.usage != .none then err s "disclose out of order or repeated"
    else if q.images then err s "an image request settles on accept"
    else if !valid then err s "bad usage disclosure"
    else { s with req := some { q with usage := .ok, settleOn := .c3s }, outs := .zkParams 0 :: s.outs }

def onDiscloseHead (s : St) (n : Nat) (valid : Bool) : St :=
  if !s.win.isNone || s.queue.any (!·.proven) then err s "disclose_head while client records are unproven"
  else match s.req with
    | none => err s "disclose_head names no request in flight"
    | some q =>
      if q.n ≠ n then err s "disclose_head names no request in flight"
      else if q.written = 0 then err s "disclose_head before any of the request reached the upstream"
      else if q.usage != .none then err s "disclose_head out of order or repeated"
      else if !valid then err s "bad error head"
      else { s with req := some { q with usage := .err, settleOn := .win }, win := .errorHead,
                    outs := .zkParams 0 :: s.outs }

def onDiscloseReset (s : St) (n : Nat) (valid : Bool) : St :=
  if !s.win.isNone then err s "disclose_reset while a proof of client records is running"
  else match s.req with
    | none => err s "disclose_reset names no request in flight"
    | some q =>
      if q.n ≠ n then err s "disclose_reset names no request in flight"
      else if q.usage != .none then err s "disclose_reset out of order or repeated"
      else if !valid then err s "bad refusal"
      else { s with req := some { q with refused := true, usage := .refused, settleOn := .win },
                    win := .refusal, outs := .zkParams 0 :: s.outs }

def onAccept (cfg : Cfg) (s : St) (n : Nat) : St :=
  if !s.win.isNone || s.queue.any (!·.proven) then err s "accept while client records are unproven"
  else match s.req with
    | none => err s "accept names no request in flight"
    | some q =>
      if q.n ≠ n then err s "accept names no request in flight"
      else if !q.images then err s "accept is for image requests only"
      else if !q.released || q.usage != .none then err s "accept out of order or repeated"
      else settle cfg { s with req := some { q with usage := .flat, settleOn := .accept } } .accept

def onDisc (cfg : Cfg) (s : St) : Disc → St
  | .head n v => onDiscloseHead s n v
  | .reset n v => onDiscloseReset s n v
  | .accept n => onAccept cfg s n

/-- `handle_control` in main.rs: a disclosure that overtakes a records π_WIN is deferred. -/
def deferOr (cfg : Cfg) (s : St) (d : Disc) : St :=
  if s.win.isRecords then
    if s.deferred.isSome then err s "a second disclosure while one waits"
    else { s with deferred := some d }
  else onDisc cfg s d

/-- `run_deferred` (main.rs). An `accept` or `disclose_head` needs every client record proven
(`onDiscloseHead`, `onAccept`): when the proof that just returned left records queued unproven (a control
record the client sent meanwhile), their π_WIN starts first (`prove_rest_first`, 6a07038) and the
disclosure stays deferred; it is handled when that proof returns. -/
def Disc.needsAll : Disc → Bool
  | .head _ _ => true
  | .accept _ => true
  | .reset _ _ => false

def runDeferred (R : Rules) (cfg : Cfg) (s : St) : St :=
  if s.win.isRecords then s
  else match s.deferred with
    | none => s
    | some d =>
      if d.needsAll && s.phase == .body && s.queue.any (!·.proven) then
        (if (nextBatch cfg s).win.isRecords then nextBatch cfg s
         else pump R cfg (onDisc cfg { s with deferred := none } d))
      else pump R cfg (onDisc cfg { s with deferred := none } d)

def onProveWin (R : Rules) (cfg : Cfg) (s : St) : St :=
  match s.win with
  | .none => err s "pi_win verified with nothing waiting for it"
  | .records c =>
    if s.queue.countP (!·.proven) < c then err s "π_WIN covered records that are no longer queued"
    else if !batchOK c s.queue then err s "π_WIN does not verify (a false statement)"
    else
      -- `proof_done`: a disclosure that overtook this proof goes first (`run_deferred`, which
      -- pumps after it), so a refused or answered request gets none of its records written
      -- and no `body_released` ahead of the provider's answer.
      if s.deferred.isSome then
        runDeferred R cfg { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }
      else pump R cfg { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }
  | .errorHead => settle cfg { s with win := .none } .win
  | .refusal => settle cfg { s with win := .none } .win

def onUpstreamClose (s : St) : St :=
  if s.phase ≠ .body then err s "the provider closed during the handshake"
  else
    let s1 := { s with tcpClosed := true }
    match s.req with
    | none => closeWith s1 "upstream_closed"
    | some q => if !q.released then { s1 with closedEarly := true, outs := .upstreamClosedEarly q.n :: s1.outs } else s1

def onTimeout (s : St) : St :=
  if s.req.isNone then closeWith s "idle" else err s "time limit"

def step (R : Rules) (cfg : Cfg) (s : St) (e : Ev) : St :=
  if s.phase = .closed then s else
  match e with
  | .prep => if s.phase = .opened then { s with phase := .armed } else err s "prep out of order"
  | .clientHello => if s.phase = .armed then { s with phase := .handshake } else err s "ClientHello out of order"
  | .hsVerified => if s.phase = .handshake then { s with phase := .awaitHead } else err s "handshake out of order"
  | .headWritten => if s.phase = .awaitHead then { s with phase := .body, headAt := s.now, outs := .headWritten :: s.outs }
                    else err s "head out of order"
  | .settingsSeen ok => pump R cfg (onSettingsSeen s ok)
  | .request n bl sl im ok => pump R cfg (onRequest cfg s n bl sl im ok)
  | .ctl c => pump R cfg (onCtl s c)
  | .record inner truth => pump R cfg (onRecord R cfg s inner truth)
  | .release n u => pump R cfg (onRelease s n u)
  | .proveWin => onProveWin R cfg s
  | .proveC3s => settle cfg s .c3s
  | .proofFail => err s "proof failed"
  | .disclose n v => pump R cfg (onDisclose s n v)
  | .discloseHead n v => pump R cfg (deferOr cfg s (.head n v))
  | .discloseReset n v => pump R cfg (deferOr cfg s (.reset n v))
  | .accept n => pump R cfg (deferOr cfg s (.accept n))
  | .upstreamClose => onUpstreamClose s
  | .tick dt => { s with now := s.now + dt }
  | .timeout => onTimeout s

def run (R : Rules) (cfg : Cfg) (s : St) : List Ev → St
  | [] => s
  | e :: es => run R cfg (step R cfg s e) es

def init : St := {}

/-! Honest run -/
def cfg0 : Cfg := { blockLen := 40, maxRequests := 10, batchMax := 2200, maxBody := 8388608 }

def hdr (n : Nat) : Ev := .record 50 (.headers (streamOf n) true)
def dat (n len : Nat) (last : Bool) : Ev := .record (len + 10) (.data (streamOf n) len last last)

def opening : List Ev := [.prep, .clientHello, .hsVerified, .headWritten, .ctl .settingsAck, .record 10 .settingsAck, .proveWin, .settingsSeen true]
def oneRequest (n : Nat) : List Ev :=
  [.request n 300 20 false true, hdr n, dat n 200 false, dat n 100 true, .release n 3, .proveWin, .disclose n true, .proveC3s]

def honest : List Ev := opening ++ oneRequest 1 ++ oneRequest 2


end Routstr.Session

namespace Routstr.Session

def firstUnprovenCtl : List Rec → Bool
  | [] => false
  | r :: rs => if r.proven then firstUnprovenCtl rs else r.key.cls.isCtl

structure View where
  phase : Phase
  queue : List Rec
  wire : List Rec
  win : Win
  requests : Nat
  req : Option Req
  now : Nat
  headAt : Nat
  ctlRecords : Nat
  nextSeq : Nat
  refusedRow : Nat
  settled : List Nat
  errSettled : Bool
  relMax : Nat → Nat
  noReqBatches : Nat
  inflightNoReq : Bool

def view (s : St) : View :=
  ⟨s.phase, s.queue, s.wire, s.win, s.requests, s.req, s.now, s.headAt, s.ctlRecords, s.nextSeq,
   s.refusedRow, s.settled, s.errSettled, s.relMax, s.noReqBatches, s.inflightNoReq⟩

def View.hist (v : View) : List Rec := v.wire.reverse ++ v.queue
def View.keys (v : View) : List Key := v.hist.map (·.key)

def ordR (a b : Rec) : Prop :=
  a.key.seq < b.key.seq ∧ (a.key.owner = b.key.owner → a.key.owner ≠ 0 → a.key.idx < b.key.idx)

def ClsOK (requests : Nat) (k : Key) : Prop :=
  (k.owner = 0 ↔ k.cls.isCtl = true) ∧
  (k.owner ≠ 0 → 1 ≤ k.owner ∧ k.owner ≤ requests ∧ k.stream = streamOf k.owner ∧ 1 ≤ k.idx ∧
     (k.cls = .headers ↔ k.idx = 1)) ∧
  (k.cls = .ctl .rstStream → ∃ n, 1 ≤ n ∧ n ≤ requests ∧ k.stream = streamOf n)

def provenCtl (r : Rec) : Bool := r.key.cls.isCtl && r.proven

structure CurOK (v : View) (q : Req) : Prop where
  n_eq : q.n = v.requests
  n_pos : 1 ≤ q.n
  stream : q.stream = streamOf q.n
  upto : q.upto = v.relMax q.n
  acctW : ((v.wire.reverse.map (·.key)).filter (·.owner == q.n)).map (·.idx) = List.range' 1 q.written
  acctQ : ((v.queue.map (·.key)).filter (·.owner == q.n)).map (·.idx)
            = List.range' (q.written + 1) (q.records - q.written)
  wle : q.written ≤ q.records
  compl : q.complete = true → (∃ k ∈ v.keys, k.owner = q.n ∧ k.cls = .data true) ∧ 2 ≤ q.records
  rel : q.released = true → q.written = q.records ∧ q.complete = true
  i2 : 0 < q.written → q.complete = true ∧ ∀ r ∈ v.queue, r.key.owner = q.n → r.proven = true
  settleRel : q.settleOn = .c3s ∨ q.settleOn = .accept → q.released = true
  settleWin : q.settleOn = .win → (q.usage = .err ∨ q.usage = .refused)
  recmax : q.records ≤ maxRecords q.bodyLen

structure InvV (cfg : Cfg) (v : View) : Prop where
  sorted : v.hist.Pairwise ordR
  seqlt : ∀ r ∈ v.hist, r.key.seq < v.nextSeq
  cls : ∀ k ∈ v.keys, ClsOK v.requests k
  rst : ∀ k ∈ v.keys, k.cls = .ctl .rstStream →
          ∃ d ∈ v.keys, d.cls = .data true ∧ d.owner ≠ 0 ∧ d.stream = k.stream ∧ d.seq < k.seq
  provenOk : ∀ r ∈ v.hist, r.proven = true → winOK r.key = true
  wireProven : ∀ r ∈ v.wire, r.proven = true
  wireRel : ∀ r ∈ v.wire, r.key.owner ≠ 0 → r.key.idx ≤ v.relMax r.key.owner
  relFuture : ∀ m, v.requests < m → v.relMax m = 0
  cur : ∀ q, v.req = some q → CurOK v q
  qown : ∀ r ∈ v.queue, r.key.owner ≠ 0 → r.key.owner = v.requests
  qclean : v.phase ≠ .closed → v.req = none → ∀ r ∈ v.queue, r.key.owner = 0
  setAll : v.phase ≠ .closed → v.req = none → ∀ m, 1 ≤ m → m ≤ v.requests → m ∈ v.settled
  setPrev : ∀ q, v.req = some q → ∀ m, 1 ≤ m → m < v.requests → m ∈ v.settled
  maxreq : v.requests ≤ cfg.maxRequests
  refRow : v.phase ≠ .closed → v.refusedRow ≤ 8
  errSet : v.errSettled = true → v.phase = .closed
  ctlCount : v.ctlRecords = v.keys.countP (·.cls.isCtl)
  allow : v.ctlRecords ≤ ctlAllowance (v.now - v.headAt)
  qctl : (v.queue.map (·.key)).countP (·.cls.isCtl) ≤ 16
  batches : v.noReqBatches ≤ v.hist.countP provenCtl + (if v.inflightNoReq then 1 else 0)
  inflight : v.inflightNoReq = true → v.win.isRecords = true ∧ firstUnprovenCtl v.queue = true
  winPos : ∀ c, v.win = .records c → 1 ≤ c
  pre : v.phase ≠ .body → v.phase ≠ .closed →
          v.wire = [] ∧ v.queue = [] ∧ v.ctlRecords = 0 ∧ v.requests = 0 ∧ v.req = none

def Inv (cfg : Cfg) (s : St) : Prop := InvV cfg (view s)

@[simp] theorem isCtl_ctl (c : Ctl) : (Cls.ctl c).isCtl = true := rfl
@[simp] theorem isCtl_headers : Cls.headers.isCtl = false := rfl
@[simp] theorem isCtl_data (b : Bool) : (Cls.data b).isCtl = false := rfl

theorem curOK_congr {v v' : View} {q : Req} (hc : CurOK v q)
    (hr : v'.requests = v.requests) (hm : v'.relMax = v.relMax) (hw : v'.wire = v.wire)
    (hq : v'.queue = v.queue) : CurOK v' q := by
  have hk : v'.keys = v.keys := by simp [View.keys, View.hist, hw, hq]
  exact { n_eq := by rw [hr]; exact hc.n_eq, n_pos := hc.n_pos, stream := hc.stream,
          upto := by rw [hm]; exact hc.upto, acctW := by rw [hw]; exact hc.acctW,
          acctQ := by rw [hq]; exact hc.acctQ, wle := hc.wle,
          compl := by rw [hk]; exact hc.compl, rel := hc.rel, i2 := by rw [hq]; exact hc.i2,
          settleRel := hc.settleRel, settleWin := hc.settleWin, recmax := hc.recmax }

/-! ## List lemmas -/

theorem markProven_keys : ∀ (c : Nat) (l : List Rec), (markProven c l).map (·.key) = l.map (·.key)
  | 0, l => by simp [markProven]
  | _ + 1, [] => by simp [markProven]
  | c + 1, r :: rs => by
    by_cases h : r.proven <;> simp [markProven, h, markProven_keys]

/-- Marking only raises proven flags: any key-predicate guarding `proven` survives. -/
theorem markProven_keep (P : Key → Prop) :
    ∀ (c : Nat) (l : List Rec), (∀ r ∈ l, P r.key → r.proven = true) →
      ∀ r ∈ markProven c l, P r.key → r.proven = true
  | 0, l, h => by simpa [markProven] using h
  | _ + 1, [], _ => by simp [markProven]
  | c + 1, r :: rs, h => by
    intro x hx hp
    by_cases hr : r.proven
    · simp [markProven, hr] at hx
      rcases hx with rfl | hx
      · exact hr
      · exact markProven_keep P (c+1) rs (fun y hy => h y (List.mem_cons_of_mem _ hy)) x hx hp
    · simp [markProven, hr] at hx
      rcases hx with rfl | hx
      · rfl
      · exact markProven_keep P c rs (fun y hy => h y (List.mem_cons_of_mem _ hy)) x hx hp

theorem markProven_ok :
    ∀ (c : Nat) (l : List Rec), (∀ r ∈ l, r.proven = true → winOK r.key = true) → batchOK c l = true →
      ∀ r ∈ markProven c l, r.proven = true → winOK r.key = true
  | 0, l, h, _ => by simpa [markProven] using h
  | _ + 1, [], _, _ => by simp [markProven]
  | c + 1, r :: rs, h, hb => by
    intro x hx hp
    by_cases hr : r.proven
    · simp [markProven, hr] at hx
      simp [batchOK, hr] at hb
      rcases hx with rfl | hx
      · exact h _ (by simp) hr
      · exact markProven_ok (c+1) rs (fun y hy => h y (List.mem_cons_of_mem _ hy)) hb x hx hp
    · simp [markProven, hr] at hx
      simp [batchOK, hr] at hb
      rcases hx with rfl | hx
      · exact hb.1
      · exact markProven_ok c rs (fun y hy => h y (List.mem_cons_of_mem _ hy)) hb.2 x hx hp

theorem markProven_countP_mono :
    ∀ (c : Nat) (l : List Rec), l.countP provenCtl ≤ (markProven c l).countP provenCtl
  | 0, l => by simp [markProven]
  | _ + 1, [] => by simp [markProven]
  | c + 1, r :: rs => by
    have ih1 := markProven_countP_mono (c+1) rs
    have ih2 := markProven_countP_mono c rs
    by_cases hr : r.proven
    · simp [markProven, hr, List.countP_cons]; omega
    · simp [markProven, hr, List.countP_cons, provenCtl]; split <;> omega

theorem markProven_countP_succ :
    ∀ (c : Nat) (l : List Rec), 1 ≤ c → firstUnprovenCtl l = true →
      l.countP provenCtl + 1 ≤ (markProven c l).countP provenCtl
  | 0, _, h, _ => by omega
  | _ + 1, [], _, h => by simp [firstUnprovenCtl] at h
  | c + 1, r :: rs, _, hf => by
    by_cases hr : r.proven
    · simp [firstUnprovenCtl, hr] at hf
      have := markProven_countP_succ (c+1) rs (by omega) hf
      simp [markProven, hr, List.countP_cons]; omega
    · simp [firstUnprovenCtl, hr] at hf
      have := markProven_countP_mono c rs
      simp [markProven, hr, List.countP_cons, provenCtl, hf]; omega

theorem firstUnprovenCtl_append (l : List Rec) (x : Rec) (h : firstUnprovenCtl l = true) :
    firstUnprovenCtl (l ++ [x]) = true := by
  induction l with
  | nil => simp [firstUnprovenCtl] at h
  | cons r rs ih =>
    by_cases hr : r.proven
    · simp [firstUnprovenCtl, hr] at h ⊢; exact ih h
    · simpa [firstUnprovenCtl, hr] using h

theorem firstUnprovenCtl_lt (l : List Rec) (h : firstUnprovenCtl l = true) :
    l.countP provenCtl < l.countP (fun r => r.key.cls.isCtl) := by
  induction l with
  | nil => simp [firstUnprovenCtl] at h
  | cons r rs ih =>
    by_cases hr : r.proven
    · simp [firstUnprovenCtl, hr] at h
      have := ih h
      simp only [List.countP_cons, provenCtl, hr, Bool.and_true]; split <;> omega
    · simp [firstUnprovenCtl, hr] at h
      have hle : rs.countP provenCtl ≤ rs.countP (fun r => r.key.cls.isCtl) := by
        apply List.countP_mono_left; intro x _ hx; simp [provenCtl] at hx; simp [hx.1]
      simp only [List.countP_cons, provenCtl, hr, h, Bool.and_false]; simp; omega

end Routstr.Session

namespace Routstr.Session

theorem hist_push {v v' : View} {x : Rec} (hw : v'.wire = v.wire) (hq : v'.queue = v.queue ++ [x]) :
    v'.hist = v.hist ++ [x] := by
  simp [View.hist, hw, hq]

theorem keys_push {v v' : View} {x : Rec} (hw : v'.wire = v.wire) (hq : v'.queue = v.queue ++ [x]) :
    v'.keys = v.keys ++ [x.key] := by
  simp [View.keys, hist_push hw hq]

theorem mem_keys {v : View} {k : Key} (h : k ∈ v.keys) : ∃ r ∈ v.hist, r.key = k := by
  simpa [View.keys] using h

theorem queue_sub_hist {v : View} {r : Rec} (h : r ∈ v.queue) : r ∈ v.hist := by
  simp [View.hist, h]

theorem wire_sub_hist {v : View} {r : Rec} (h : r ∈ v.wire) : r ∈ v.hist := by
  simp [View.hist, h]

theorem invV_close {cfg : Cfg} {v : View} (h : InvV cfg v) : InvV cfg { v with phase := .closed } where
  sorted := h.sorted
  seqlt := h.seqlt
  cls := h.cls
  rst := h.rst
  provenOk := h.provenOk
  wireProven := h.wireProven
  wireRel := h.wireRel
  relFuture := h.relFuture
  cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl
  qown := h.qown
  qclean := by simp
  setAll := by simp
  setPrev := h.setPrev
  maxreq := h.maxreq
  refRow := by simp
  errSet := by simp
  ctlCount := h.ctlCount
  allow := h.allow
  qctl := h.qctl
  batches := h.batches
  inflight := h.inflight
  winPos := h.winPos
  pre := by simp

theorem inv_err {cfg : Cfg} {s : St} (w : String) (h : Inv cfg s) : Inv cfg (err s w) :=
  invV_close h

theorem inv_closeWith {cfg : Cfg} {s : St} (w : String) (h : Inv cfg s) : Inv cfg (closeWith s w) :=
  invV_close h

theorem inv_of_view {cfg : Cfg} {s s' : St} (hv : view s' = view s) (h : Inv cfg s) : Inv cfg s' := by
  unfold Inv; rw [hv]; exact h

theorem inv_init (cfg : Cfg) : Inv cfg init where
  sorted := by simp [view, init, View.hist]
  seqlt := by simp [view, init, View.hist]
  cls := by simp [view, init, View.keys, View.hist]
  rst := by simp [view, init, View.keys, View.hist]
  provenOk := by simp [view, init, View.hist]
  wireProven := by simp [view, init]
  wireRel := by simp [view, init]
  relFuture := by simp [view, init]
  cur := by simp [view, init]
  qown := by simp [view, init]
  qclean := by simp [view, init]
  setAll := by simp [view, init]; intro m h1 h2; omega
  setPrev := by simp [view, init]
  maxreq := by simp [view, init]
  refRow := by simp [view, init]
  errSet := by simp [view, init]
  ctlCount := by simp [view, init, View.keys, View.hist]
  allow := by simp [view, init, ctlAllowance]
  qctl := by simp [view, init]
  batches := by simp [view, init]
  inflight := by simp [view, init]
  winPos := by simp [view, init]
  pre := by simp [view, init]

/-- Appending a control record (the `Some(c)` branch of `client_bytes`). -/
theorem invV_pushCtl {cfg : Cfg} {v v' : View} {k : Key} {c : Ctl} (h : InvV cfg v)
    (hb : v.phase = .body)
    (hw : v'.wire = v.wire) (hq : v'.queue = v.queue ++ [⟨k, false⟩])
    (hph : v'.phase = v.phase) (hwin : v'.win = v.win) (hreqs : v'.requests = v.requests)
    (hreq : v'.req = v.req) (hnow : v'.now = v.now) (hhead : v'.headAt = v.headAt)
    (hctl : v'.ctlRecords = v.ctlRecords + 1) (hns : v'.nextSeq = v.nextSeq + 1)
    (hrr : v'.refusedRow = v.refusedRow) (hset : v'.settled = v.settled) (hes : v'.errSettled = v.errSettled)
    (hrm : v'.relMax = v.relMax) (hnb : v'.noReqBatches = v.noReqBatches) (hin : v'.inflightNoReq = v.inflightNoReq)
    (hseq : k.seq = v.nextSeq) (hown : k.owner = 0) (hcls : k.cls = .ctl c)
    (hrst : c = .rstStream → ∃ q, v.req = some q ∧ q.complete = true ∧ k.stream = q.stream)
    (hqc : (v.queue.map (·.key)).countP (·.cls.isCtl) < 16)
    (ha : v.ctlRecords < ctlAllowance (v.now - v.headAt)) : InvV cfg v' := by
  have hh := hist_push hw hq
  have hk := keys_push (x := ⟨k, false⟩) hw hq
  simp only at hk
  constructor
  · rw [hh, List.pairwise_append]
    refine ⟨h.sorted, by simp, ?_⟩
    intro a ha b hb'
    simp at hb'; subst hb'
    refine ⟨by have := h.seqlt a ha; simp [hseq]; omega, ?_⟩
    intro he hne; simp [hown] at he; exact absurd he hne
  · rw [hh, hns]; intro r hr; simp at hr
    rcases hr with hr | rfl
    · have := h.seqlt r hr; omega
    · simp [hseq]
  · rw [hk, hreqs]; intro x hx; simp at hx
    rcases hx with hx | rfl
    · exact h.cls x hx
    · refine ⟨by simp [hown, hcls], by simp [hown], ?_⟩
      intro hc; rw [hcls] at hc; cases hc
      obtain ⟨q, hq1, _, hq3⟩ := hrst rfl
      have hc := h.cur q hq1
      exact ⟨q.n, hc.n_pos, by rw [hc.n_eq]; exact Nat.le_refl _, by rw [hq3, hc.stream]⟩
  · rw [hk]; intro x hx hxc; simp at hx
    rcases hx with hx | rfl
    · obtain ⟨d, hd, h1, h2, h3, h4⟩ := h.rst x hx hxc
      exact ⟨d, by simp [hd], h1, h2, h3, h4⟩
    · rw [hcls] at hxc; cases hxc
      obtain ⟨q, hq1, hq2, hq3⟩ := hrst rfl
      have hc := h.cur q hq1
      obtain ⟨⟨d, hd, hd1, hd2⟩, _⟩ := hc.compl hq2
      have hcd := (h.cls d hd).2.1 (by rw [hd1]; have := hc.n_pos; omega)
      obtain ⟨r, hr, rfl⟩ := mem_keys hd
      refine ⟨r.key, by simp [hd], hd2, by rw [hd1]; have := hc.n_pos; omega, ?_, ?_⟩
      · rw [hcd.2.2.1, hq3, hc.stream, hd1]
      · have := h.seqlt r hr; rw [hseq]; exact this
  · rw [hh]; intro r hr hp; simp at hr
    rcases hr with hr | rfl
    · exact h.provenOk r hr hp
    · simp at hp
  · rw [hw]; exact h.wireProven
  · rw [hw, hrm]; exact h.wireRel
  · rw [hreqs, hrm]; exact h.relFuture
  · intro q hq'; rw [hreq] at hq'
    have hc := h.cur q hq'
    have hnz : k.owner ≠ q.n := by rw [hown]; have := hc.n_pos; omega
    exact {
      n_eq := by rw [hreqs]; exact hc.n_eq
      n_pos := hc.n_pos
      stream := hc.stream
      upto := by rw [hrm]; exact hc.upto
      acctW := by rw [hw]; exact hc.acctW
      acctQ := by rw [hq]; simp [List.filter_append, hnz]; exact hc.acctQ
      wle := hc.wle
      compl := by
        intro hcomp; obtain ⟨⟨d, hd, h1⟩, h2⟩ := hc.compl hcomp
        exact ⟨⟨d, by rw [hk]; simp [hd], h1⟩, h2⟩
      rel := hc.rel
      i2 := by
        intro hw0; obtain ⟨h1, h2⟩ := hc.i2 hw0
        refine ⟨h1, ?_⟩; rw [hq]; intro r hr ho; simp at hr
        rcases hr with hr | rfl
        · exact h2 r hr ho
        · exact absurd ho hnz
      settleRel := hc.settleRel
      settleWin := hc.settleWin
      recmax := hc.recmax }
  · rw [hq, hreqs]; intro r hr ho; simp at hr
    rcases hr with hr | rfl
    · exact h.qown r hr ho
    · exact absurd hown ho
  · rw [hq, hph, hreq]; intro hp hr r hr'; simp at hr'
    rcases hr' with hr' | rfl
    · exact h.qclean hp hr r hr'
    · exact hown
  · rw [hph, hreq, hreqs, hset]; exact h.setAll
  · rw [hreq, hreqs, hset]; exact h.setPrev
  · rw [hreqs]; exact h.maxreq
  · rw [hph, hrr]; exact h.refRow
  · rw [hes, hph]; exact h.errSet
  · rw [hctl, hk, h.ctlCount]; simp [List.countP_append, hcls]
  · rw [hctl, hnow, hhead]; omega
  · rw [hq]; simp [List.countP_append, hcls]
    have := hqc; simp only [List.countP_map] at this; omega
  · rw [hnb, hh, hin]; simp [List.countP_append, provenCtl]; exact h.batches
  · rw [hin, hwin, hq]; intro hi; obtain ⟨h1, h2⟩ := h.inflight hi
    exact ⟨h1, firstUnprovenCtl_append _ _ h2⟩
  · rw [hwin]; exact h.winPos
  · rw [hph, hb]; simp

end Routstr.Session

namespace Routstr.Session

theorem cur_idx_le {v : View} {q : Req} (hc : CurOK v q) {x : Key} (hx : x ∈ v.keys) (ho : x.owner = q.n) :
    1 ≤ x.idx ∧ x.idx ≤ q.records := by
  have hw := hc.acctW; have hq := hc.acctQ; have := hc.wle
  simp only [View.keys, View.hist, List.map_append, List.mem_append] at hx
  rcases hx with hx | hx
  · have : x.idx ∈ ((v.wire.reverse.map (·.key)).filter (·.owner == q.n)).map (·.idx) :=
      List.mem_map.2 ⟨x, List.mem_filter.2 ⟨hx, by simp [ho]⟩, rfl⟩
    rw [hw, List.mem_range'] at this; omega
  · have : x.idx ∈ ((v.queue.map (·.key)).filter (·.owner == q.n)).map (·.idx) :=
      List.mem_map.2 ⟨x, List.mem_filter.2 ⟨hx, by simp [ho]⟩, rfl⟩
    rw [hq, List.mem_range'] at this; omega

/-- Appending a request record (HEADERS or DATA) of the open, incomplete request. -/
theorem invV_pushReq {cfg : Cfg} {v v' : View} {k : Key} {q q' : Req} (h : InvV cfg v)
    (hb : v.phase = .body)
    (hw : v'.wire = v.wire) (hq : v'.queue = v.queue ++ [⟨k, false⟩])
    (hph : v'.phase = v.phase) (hwin : v'.win = v.win) (hreqs : v'.requests = v.requests)
    (hreq0 : v.req = some q) (hreq : v'.req = some q') (hnow : v'.now = v.now) (hhead : v'.headAt = v.headAt)
    (hctl : v'.ctlRecords = v.ctlRecords) (hns : v'.nextSeq = v.nextSeq + 1)
    (hrr : v'.refusedRow = v.refusedRow) (hset : v'.settled = v.settled) (hes : v'.errSettled = v.errSettled)
    (hrm : v'.relMax = v.relMax) (hnb : v'.noReqBatches = v.noReqBatches) (hin : v'.inflightNoReq = v.inflightNoReq)
    (hnc : q.complete = false)
    (q1 : q'.n = q.n) (q2 : q'.stream = q.stream) (q3 : q'.upto = q.upto) (q4 : q'.written = q.written)
    (q5 : q'.records = q.records + 1) (q6 : q'.released = q.released) (q7 : q'.settleOn = q.settleOn)
    (q8 : q'.usage = q.usage) (q9 : q'.records ≤ maxRecords q'.bodyLen)
    (q10 : q'.complete = true → k.cls = .data true ∧ 1 ≤ q.records)
    (hseq : k.seq = v.nextSeq) (hown : k.owner = q.n) (hidx : k.idx = q.records + 1)
    (hstr : k.stream = q.stream) (hhd : k.cls = .headers ↔ q.records = 0) (hnctl : k.cls.isCtl = false) :
    InvV cfg v' := by
  have hh := hist_push hw hq
  have hk := keys_push (x := ⟨k, false⟩) hw hq
  simp only at hk
  have hc := h.cur q hreq0
  have hnpos := hc.n_pos
  have hrelF : q.released = false := by
    cases hr : q.released
    · rfl
    · have := (hc.rel hr).2; rw [hnc] at this; cases this
  constructor
  · rw [hh, List.pairwise_append]
    refine ⟨h.sorted, by simp, ?_⟩
    intro a ha b hb'
    simp at hb'; subst hb'
    refine ⟨by have := h.seqlt a ha; simp [hseq]; omega, ?_⟩
    intro he _
    have := cur_idx_le hc (x := a.key) (List.mem_map.2 ⟨a, ha, rfl⟩) (by rw [he, hown])
    simp [hidx]; omega
  · rw [hh, hns]; intro r hr; simp at hr
    rcases hr with hr | rfl
    · have := h.seqlt r hr; omega
    · simp [hseq]
  · rw [hk, hreqs]; intro x hx; simp at hx
    rcases hx with hx | rfl
    · exact h.cls x hx
    · refine ⟨by simp [hown, hnctl]; omega, ?_, ?_⟩
      · intro _
        refine ⟨by rw [hown]; exact hnpos, by rw [hown, hc.n_eq]; exact Nat.le_refl _,
          by rw [hstr, hown, hc.stream], by rw [hidx]; omega, ?_⟩
        rw [hhd, hidx]; omega
      · intro hcl; rw [hcl] at hnctl; simp at hnctl
  · rw [hk]; intro x hx hxc; simp at hx
    rcases hx with hx | rfl
    · obtain ⟨d, hd, h1, h2, h3, h4⟩ := h.rst x hx hxc
      exact ⟨d, by simp [hd], h1, h2, h3, h4⟩
    · rw [hxc] at hnctl; simp at hnctl
  · rw [hh]; intro r hr hp; simp at hr
    rcases hr with hr | rfl
    · exact h.provenOk r hr hp
    · simp at hp
  · rw [hw]; exact h.wireProven
  · rw [hw, hrm]; exact h.wireRel
  · rw [hreqs, hrm]; exact h.relFuture
  · intro q'' hq''; rw [hreq] at hq''; cases hq''
    exact {
      n_eq := by rw [hreqs, q1]; exact hc.n_eq
      n_pos := by rw [q1]; exact hnpos
      stream := by rw [q2, q1]; exact hc.stream
      upto := by rw [hrm, q3, q1]; exact hc.upto
      acctW := by rw [hw, q1, q4]; exact hc.acctW
      acctQ := by
        rw [hq, q1, q4, q5]
        simp only [List.map_append, List.filter_append, List.map_cons, List.map_nil]
        have hcq := hc.acctQ
        simp only [List.filter_cons, List.filter_nil, hown, beq_self_eq_true, ite_true, List.map_append,
          List.map_cons, List.map_nil, hidx]
        rw [hcq]
        have hwle := hc.wle
        have : q.records + 1 - q.written = (q.records - q.written) + 1 := by omega
        rw [this, List.range'_concat]; simp; omega
      wle := by rw [q4, q5]; have := hc.wle; omega
      compl := by
        intro hcomp; obtain ⟨h1, h2⟩ := q10 hcomp
        exact ⟨⟨k, by rw [hk]; simp, by rw [hown, q1], h1⟩, by rw [q5]; omega⟩
      rel := by intro hr; rw [q6, hrelF] at hr; cases hr
      i2 := by
        intro hw0; rw [q4] at hw0; have := (hc.i2 hw0).1; rw [hnc] at this; cases this
      settleRel := by
        intro hs; rw [q7] at hs; have := hc.settleRel hs; rw [hrelF] at this; cases this
      settleWin := by rw [q7, q8]; exact hc.settleWin
      recmax := q9 }
  · rw [hq, hreqs]; intro r hr ho; simp at hr
    rcases hr with hr | rfl
    · exact h.qown r hr ho
    · rw [hown, hc.n_eq]
  · rw [hreq]; intro _ h2; cases h2
  · rw [hreq]; intro _ h2; cases h2
  · intro q'' _; rw [hreqs, hset]; exact h.setPrev q hreq0
  · rw [hreqs]; exact h.maxreq
  · rw [hph, hrr]; exact h.refRow
  · rw [hes, hph]; exact h.errSet
  · rw [hctl, hk, h.ctlCount]; simp [List.countP_append, hnctl]
  · rw [hctl, hnow, hhead]; exact h.allow
  · rw [hq]; have := h.qctl; simp only [List.countP_map] at this; simp [List.countP_append, hnctl]; exact this
  · rw [hnb, hh, hin]; simp [List.countP_append, provenCtl]; exact h.batches
  · rw [hin, hwin, hq]; intro hi; obtain ⟨h1, h2⟩ := h.inflight hi
    exact ⟨h1, firstUnprovenCtl_append _ _ h2⟩
  · rw [hwin]; exact h.winPos
  · rw [hph, hb]; simp

end Routstr.Session

namespace Routstr.Session

theorem inv_onCtlRecord {cfg : Cfg} {s : St} {c : Ctl} {inner : Nat} {truth : Frame}
    (h : Inv cfg s) (hb : s.phase = .body) : Inv cfg (onCtlRecord code s c inner truth) := by
  unfold onCtlRecord
  split; · exact inv_err _ h
  split; · exact inv_err _ h
  rename_i hrst
  split; · exact inv_err _ h
  rename_i hqc
  split; · exact inv_err _ h
  rename_i ha
  simp only [code] at hrst ha
  unfold Inv; apply invV_pushCtl (v := view s) (c := c) h hb
  all_goals first | rfl | skip
  case hrst =>
    intro hc; subst hc
    simp at hrst
    match hq : s.req, hrst with
    | some q, hcomp => exact ⟨q, by simp [view, hq], by simpa [hq] using hcomp, by simp [hq]⟩
  case hqc =>
    simp only [List.countP_map]; rw [List.countP_eq_length_filter]; simp at hqc; exact hqc
  case ha => simp at ha; exact ha

theorem inv_onReqRecord {cfg : Cfg} {s : St} {inner : Nat} {truth : Frame}
    (h : Inv cfg s) (hb : s.phase = .body) : Inv cfg (onReqRecord code cfg s inner truth) := by
  unfold onReqRecord
  split
  · simp [outside, code]; exact inv_err _ h
  · rename_i q hq
    split
    · simp [outside, code]; exact inv_err _ h
    · rename_i hnc
      have hc := h.cur q hq
      split
      · split; · exact inv_err _ h
        rename_i hr0 _
        unfold Inv; apply invV_pushReq (v := view s) (q := q) h hb (hreq0 := hq) (hnc := by simpa using hnc)
        all_goals first | rfl | skip
        case q5 => simp [hr0]
        case q9 => simp [maxRecords]; omega
        case q10 => intro hh; simp at hh; rw [hh] at hnc; simp at hnc
        case hidx => simp [hr0]
        case hhd => simp [hr0]
      · rename_i hr0
        dsimp only
        by_cases h1 : q.dataBytes + (inner - 10) > q.bodyLen
        · rw [if_pos h1]; exact inv_err _ h
        rw [if_neg h1]
        by_cases h2 : (inner - 10 = 0 ∨ ((q.dataBytes + (inner-10)) == q.bodyLen) = true ∧ inner - 10 < q.suffixLen)
        · rw [if_pos h2]; exact inv_err _ h
        rw [if_neg h2]
        by_cases h3 : q.records + 1 > maxRecords q.bodyLen
        · rw [if_pos h3]; exact inv_err _ h
        rw [if_neg h3]
        unfold Inv; apply invV_pushReq (v := view s) (q := q) h hb (hreq0 := hq) (hnc := by simpa using hnc)
        all_goals first | rfl | skip
        case q9 => simp; omega
        case q10 => intro hl; simp at hl ⊢; refine ⟨hl, by omega⟩
        case hhd => simp [hr0]

theorem inv_onRecord {cfg : Cfg} {s : St} {inner : Nat} {truth : Frame}
    (h : Inv cfg s) : Inv cfg (onRecord code cfg s inner truth) := by
  unfold onRecord
  split; · exact inv_err _ h
  rename_i hb; simp at hb
  split; · exact inv_err _ h
  split
  · exact inv_onCtlRecord (s := { s with nextCtl := none }) (inv_of_view rfl h) hb
  · exact inv_onReqRecord h hb

end Routstr.Session

namespace Routstr.Session

theorem hist_pop {v v' : View} {r : Rec} {rest : List Rec} (hq0 : v.queue = r :: rest)
    (hw : v'.wire = r :: v.wire) (hq : v'.queue = rest) : v'.hist = v.hist := by
  simp [View.hist, hw, hq, hq0]

theorem keys_pop {v v' : View} {r : Rec} {rest : List Rec} (hq0 : v.queue = r :: rest)
    (hw : v'.wire = r :: v.wire) (hq : v'.queue = rest) : v'.keys = v.keys := by
  simp [View.keys, hist_pop hq0 hw hq]

theorem countP_le_cons {p : Key → Bool} (r : Rec) (rest : List Rec) :
    (rest.map (·.key)).countP p ≤ ((r :: rest).map (·.key)).countP p := by
  simp [List.countP_cons]

/-- Writing the front record to the provider (one iteration of `flush`). -/
theorem invV_pop {cfg : Cfg} {v v' : View} {r : Rec} {rest : List Rec} (h : InvV cfg v)
    (hq0 : v.queue = r :: rest) (hpr : r.proven = true)
    (hw : v'.wire = r :: v.wire) (hq : v'.queue = rest)
    (hph : v'.phase = v.phase) (hwin : v'.win = v.win) (hreqs : v'.requests = v.requests)
    (hnow : v'.now = v.now) (hhead : v'.headAt = v.headAt)
    (hctl : v'.ctlRecords = v.ctlRecords) (hns : v'.nextSeq = v.nextSeq)
    (hrr : v'.refusedRow = v.refusedRow) (hset : v'.settled = v.settled) (hes : v'.errSettled = v.errSettled)
    (hrm : v'.relMax = v.relMax) (hnb : v'.noReqBatches = v.noReqBatches) (hin : v'.inflightNoReq = v.inflightNoReq)
    (hreqcase : (r.key.owner = 0 ∧ v'.req = v.req) ∨
      (∃ q, v.req = some q ∧ r.key.owner ≠ 0 ∧ q.complete = true ∧
        (∀ x ∈ v.queue, x.key.owner = 0 ∨ x.proven = true) ∧ r.key.idx ≤ q.upto ∧
        v'.req = some { q with written := q.written + 1,
                               released := q.released || (q.complete && q.written + 1 == q.records) })) :
    InvV cfg v' := by
  have hh := hist_pop hq0 hw hq
  have hk := keys_pop hq0 hw hq
  have hrq : r ∈ v.queue := by rw [hq0]; simp
  have hsub : ∀ x ∈ rest, x ∈ v.queue := by intro x hx; rw [hq0]; simp [hx]
  -- the common part
  have hpre : v.phase ≠ .body → v.phase ≠ .closed → False := by
    intro h1 h2; have := (h.pre h1 h2).2.1; rw [this] at hq0; cases hq0
  rcases hreqcase with ⟨hown, hreq⟩ | ⟨q, hreq0, hown, hcomp, hall, hup, hreq⟩
  · constructor
    · rw [hh]; exact h.sorted
    · rw [hh, hns]; exact h.seqlt
    · rw [hk, hreqs]; exact h.cls
    · rw [hk]; exact h.rst
    · rw [hh]; exact h.provenOk
    · rw [hw]; intro x hx; simp at hx; rcases hx with rfl | hx; exact hpr; exact h.wireProven x hx
    · rw [hw, hrm]; intro x hx ho; simp at hx; rcases hx with rfl | hx; exact absurd hown ho; exact h.wireRel x hx ho
    · rw [hreqs, hrm]; exact h.relFuture
    · intro q hq'; rw [hreq] at hq'
      have hc := h.cur q hq'
      have hnz : r.key.owner ≠ q.n := by rw [hown]; have := hc.n_pos; omega
      exact {
        n_eq := by rw [hreqs]; exact hc.n_eq
        n_pos := hc.n_pos
        stream := hc.stream
        upto := by rw [hrm]; exact hc.upto
        acctW := by rw [hw]; simp [List.filter_append, hnz]; have := hc.acctW; simpa using this
        acctQ := by have := hc.acctQ; rw [hq0] at this; rw [hq]; simpa [List.filter_cons, hnz] using this
        wle := hc.wle
        compl := by rw [hk]; exact hc.compl
        rel := hc.rel
        i2 := by intro hw0; obtain ⟨h1, h2⟩ := hc.i2 hw0; exact ⟨h1, by rw [hq]; intro x hx; exact h2 x (hsub x hx)⟩
        settleRel := hc.settleRel
        settleWin := hc.settleWin
        recmax := hc.recmax }
    · rw [hq, hreqs]; intro x hx; exact h.qown x (hsub x hx)
    · rw [hq, hph, hreq]; intro h1 h2 x hx; exact h.qclean h1 h2 x (hsub x hx)
    · rw [hph, hreq, hreqs, hset]; exact h.setAll
    · rw [hreq, hreqs, hset]; exact h.setPrev
    · rw [hreqs]; exact h.maxreq
    · rw [hph, hrr]; exact h.refRow
    · rw [hes, hph]; exact h.errSet
    · rw [hctl, hk]; exact h.ctlCount
    · rw [hctl, hnow, hhead]; exact h.allow
    · rw [hq]; have := h.qctl; rw [hq0] at this; exact Nat.le_trans (countP_le_cons r rest) this
    · rw [hnb, hh, hin]; exact h.batches
    · rw [hin, hwin, hq]; intro hi; obtain ⟨h1, h2⟩ := h.inflight hi
      rw [hq0] at h2; simp [firstUnprovenCtl, hpr] at h2; exact ⟨h1, h2⟩
    · rw [hwin]; exact h.winPos
    · rw [hph]; intro h1 h2; exact absurd (hpre h1 h2) id
  · have hc := h.cur q hreq0
    have hnpos := hc.n_pos
    have hoq : r.key.owner = q.n := by rw [h.qown r hrq hown, hc.n_eq]
    -- the front record is the next one of the request
    have hacq := hc.acctQ
    rw [hq0] at hacq
    simp only [List.map_cons, List.filter_cons, hoq, beq_self_eq_true, ite_true, List.map_cons] at hacq
    have hpos : 0 < q.records - q.written := by
      cases hrw : q.records - q.written with
      | zero => rw [hrw] at hacq; simp at hacq
      | succ _ => omega
    have hidx : r.key.idx = q.written + 1 := by
      have : q.records - q.written = (q.records - q.written - 1) + 1 := by omega
      rw [this, List.range'_succ] at hacq; simp at hacq; exact hacq.1
    have hrest : ((rest.map (·.key)).filter (·.owner == q.n)).map (·.idx)
        = List.range' (q.written + 1 + 1) (q.records - (q.written + 1)) := by
      have : q.records - q.written = (q.records - (q.written + 1)) + 1 := by omega
      rw [this, List.range'_succ] at hacq; simp at hacq; simpa using hacq.2
    have hrelF : q.released = false := by
      cases hr : q.released
      · rfl
      · have := (hc.rel hr).1; omega
    constructor
    · rw [hh]; exact h.sorted
    · rw [hh, hns]; exact h.seqlt
    · rw [hk, hreqs]; exact h.cls
    · rw [hk]; exact h.rst
    · rw [hh]; exact h.provenOk
    · rw [hw]; intro x hx; simp at hx; rcases hx with rfl | hx; exact hpr; exact h.wireProven x hx
    · rw [hw, hrm]; intro x hx ho; simp at hx
      rcases hx with rfl | hx
      · rw [hoq, ← hc.upto]; exact hup
      · exact h.wireRel x hx ho
    · rw [hreqs, hrm]; exact h.relFuture
    · intro q' hq'; rw [hreq] at hq'; cases hq'
      exact {
        n_eq := by rw [hreqs]; exact hc.n_eq
        n_pos := hnpos
        stream := hc.stream
        upto := by rw [hrm]; exact hc.upto
        acctW := by
          rw [hw]; simp only [List.reverse_cons, List.map_append, List.filter_append]
          have := hc.acctW
          simp only [List.map_cons, List.map_nil, List.filter_cons, List.filter_nil, hoq, beq_self_eq_true,
            ite_true, List.map_append]
          rw [this, List.range'_concat]; simp [hidx]; omega
        acctQ := by rw [hq]; exact hrest
        wle := by simp; omega
        compl := by rw [hk]; exact hc.compl
        rel := by
          intro hr; simp [hrelF] at hr; simp; refine ⟨by omega, hcomp⟩
        i2 := by
          intro _; refine ⟨hcomp, ?_⟩; rw [hq]; intro x hx ho
          rcases hall x (hsub x hx) with h0 | h0
          · simp at ho; rw [h0] at ho; omega
          · exact h0
        settleRel := by
          intro hs; have := hc.settleRel hs; rw [hrelF] at this; cases this
        settleWin := hc.settleWin
        recmax := hc.recmax }
    · rw [hq, hreqs]; intro x hx; exact h.qown x (hsub x hx)
    · rw [hreq]; intro _ h2; cases h2
    · rw [hreq]; intro _ h2; cases h2
    · intro _ _; rw [hreqs, hset]; exact h.setPrev q hreq0
    · rw [hreqs]; exact h.maxreq
    · rw [hph, hrr]; exact h.refRow
    · rw [hes, hph]; exact h.errSet
    · rw [hctl, hk]; exact h.ctlCount
    · rw [hctl, hnow, hhead]; exact h.allow
    · rw [hq]; have := h.qctl; rw [hq0] at this; exact Nat.le_trans (countP_le_cons r rest) this
    · rw [hnb, hh, hin]; exact h.batches
    · rw [hin, hwin, hq]; intro hi; obtain ⟨h1, h2⟩ := h.inflight hi
      rw [hq0] at h2; simp [firstUnprovenCtl, hpr] at h2; exact ⟨h1, h2⟩
    · rw [hwin]; exact h.winPos
    · rw [hph]; intro h1 h2; exact absurd (hpre h1 h2) id

end Routstr.Session

namespace Routstr.Session

theorem inv_writeOne {cfg : Cfg} {s s' : St} (h : Inv cfg s) (hw : writeOne code s = some s') : Inv cfg s' := by
  unfold writeOne at hw
  split at hw
  · cases hw
  · rename_i r rest hq0
    split at hw
    · cases hw
    rename_i hpr
    simp at hpr
    split at hw
    · cases hw
      unfold Inv
      exact invV_pop (v := view s) h hq0 hpr.1 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl
        (Or.inl ⟨by simpa using (by assumption : (r.key.owner == 0) = true), rfl⟩)
    · rename_i hown
      split at hw
      · cases hw
      · rename_i q hreq
        split at hw
        · cases hw
        rename_i hrp
        split at hw
        · cases hw
        rename_i hguard
        cases hw
        simp [code, requestProven, hreq] at hrp
        simp at hguard hown
        unfold Inv
        exact invV_pop (v := view s) h hq0 hpr.1 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl
          (Or.inr ⟨q, hreq, hown, hrp.1, fun x hx => by
            have := hrp.2 x hx
            by_cases ho : x.key.owner = 0
            · exact Or.inl ho
            · exact Or.inr (by simp_all), by omega, rfl⟩)

theorem writeOne_phase {R : Rules} {s s' : St} (hw : writeOne R s = some s') : s'.phase = s.phase := by
  unfold writeOne at hw
  split at hw
  · cases hw
  · split at hw
    · cases hw
    split at hw
    · cases hw; rfl
    · split at hw
      · cases hw
      · split at hw
        · cases hw
        split at hw
        · cases hw
        cases hw; rfl

theorem inv_flush {cfg : Cfg} : ∀ (k : Nat) (s : St), Inv cfg s → Inv cfg (flush code k s) ∧ (flush code k s).phase = s.phase
  | 0, s, h => ⟨h, rfl⟩
  | k + 1, s, h => by
    unfold flush
    split
    · exact ⟨h, rfl⟩
    · rename_i s' hw
      have := inv_flush k s' (inv_writeOne h hw)
      exact ⟨this.1, by rw [this.2, writeOne_phase hw]⟩

theorem firstUnprovenCtl_of_all (l : List Rec) (hall : ∀ r ∈ l, r.key.cls.isCtl = true)
    (hk : 0 < l.countP (fun r => !r.proven)) : firstUnprovenCtl l = true := by
  induction l with
  | nil => simp at hk
  | cons r rs ih =>
    by_cases hr : r.proven
    · simp [firstUnprovenCtl, hr]
      apply ih (fun x hx => hall x (List.mem_cons_of_mem _ hx))
      simp [List.countP_cons, hr] at hk; simpa using hk
    · simp [firstUnprovenCtl, hr]; exact hall r (by simp)

theorem inv_nextBatch {cfg : Cfg} {s : St} (h : Inv cfg s) (hb : s.phase = .body) : Inv cfg (nextBatch cfg s) := by
  unfold nextBatch
  by_cases hwin : (!s.win.isNone) = true
  · rw [if_pos hwin]; exact h
  rw [if_neg hwin]
  by_cases hrq : s.req.any (!·.complete) = true
  · rw [if_pos hrq]; exact h
  rw [if_neg hrq]
  dsimp only
  by_cases hk : s.queue.countP (fun x => !x.proven) = 0
  · rw [if_pos hk]; exact h
  rw [if_neg hk]
  have hwn : s.win = .none := by cases hw : s.win <;> simp [hw, Win.isNone] at hwin ⊢
  have hinf : s.inflightNoReq = false := by
    cases hi : s.inflightNoReq
    · rfl
    · have := (h.inflight hi).1; simp [view, hwn, Win.isRecords] at this
  exact {
    sorted := h.sorted, seqlt := h.seqlt, cls := h.cls, rst := h.rst, provenOk := h.provenOk,
    wireProven := h.wireProven, wireRel := h.wireRel, relFuture := h.relFuture,
    cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl,
    qown := h.qown, qclean := h.qclean, setAll := h.setAll, setPrev := h.setPrev, maxreq := h.maxreq,
    refRow := h.refRow, errSet := h.errSet, ctlCount := h.ctlCount, allow := h.allow, qctl := h.qctl
    batches := by
      have := h.batches; simp [view, hinf, View.hist] at this
      simp [view, View.hist]; cases hr : s.req <;> simp_all <;> omega
    inflight := by
      simp [view, Win.isRecords]
      intro hn
      have hcl : ∀ r ∈ s.queue, r.key.owner = 0 :=
        h.qclean (by simp [view, hb]) (by simpa [view] using hn)
      apply firstUnprovenCtl_of_all
      · intro r hr
        have := (h.cls r.key (List.mem_map.2 ⟨r, queue_sub_hist (v := view s) hr, rfl⟩)).1
        exact this.1 (hcl r hr)
      · omega
    winPos := by simp [view]; omega
    pre := by simp [view, hb] }

theorem inv_pump {cfg : Cfg} {s : St} (h : Inv cfg s) : Inv cfg (pump code cfg s) := by
  unfold pump
  split; · exact h
  rename_i hb; simp at hb
  have := inv_flush (cfg := cfg) s.queue.length s h
  exact inv_nextBatch this.1 (by rw [this.2, hb])

end Routstr.Session

namespace Routstr.Session

/-- Removing the request (a settlement): the closed case and the READY case. -/
theorem invV_settle {cfg : Cfg} {v v' : View} {q : Req} (h : InvV cfg v) (hreq0 : v.req = some q)
    (hw : v'.wire = v.wire) (hq : v'.queue = v.queue)
    (hwin : v'.win = v.win) (hreqs : v'.requests = v.requests) (hreq : v'.req = none)
    (hnow : v'.now = v.now) (hhead : v'.headAt = v.headAt)
    (hctl : v'.ctlRecords = v.ctlRecords) (hns : v'.nextSeq = v.nextSeq)
    (hrr : v'.refusedRow = v.refusedRow) (hset : v'.phase ≠ .closed → v'.settled = q.n :: v.settled)
    (hrm : v'.relMax = v.relMax) (hnb : v'.noReqBatches = v.noReqBatches) (hin : v'.inflightNoReq = v.inflightNoReq)
    (hph : v'.phase = .closed ∨ (v'.phase = v.phase ∧ v'.errSettled = v.errSettled ∧ q.released = true))
    (hes : v'.errSettled = true → v'.phase = .closed) : InvV cfg v' := by
  have hc := h.cur q hreq0
  have hk : v'.keys = v.keys := by simp [View.keys, View.hist, hw, hq]
  have hh : v'.hist = v.hist := by simp [View.hist, hw, hq]
  have hopen : v'.phase ≠ .closed → v'.phase = v.phase ∧ q.released = true := by
    intro hne; rcases hph with h1 | ⟨h1, _, h3⟩
    · exact absurd h1 hne
    · exact ⟨h1, h3⟩
  constructor
  · rw [hh]; exact h.sorted
  · rw [hh, hns]; exact h.seqlt
  · rw [hk, hreqs]; exact h.cls
  · rw [hk]; exact h.rst
  · rw [hh]; exact h.provenOk
  · rw [hw]; exact h.wireProven
  · rw [hw, hrm]; exact h.wireRel
  · rw [hreqs, hrm]; exact h.relFuture
  · rw [hreq]; intro _ h2; cases h2
  · rw [hq, hreqs]; exact h.qown
  · intro hne _ r hr
    obtain ⟨_, hrel⟩ := hopen hne
    obtain ⟨hwr, _⟩ := hc.rel hrel
    rw [hq] at hr
    by_cases hne0 : r.key.owner = 0
    · exact hne0
    exfalso
    have hown := h.qown r hr hne0
    have hacq := hc.acctQ
    rw [hwr, Nat.sub_self] at hacq
    have : r.key.idx ∈ ((v.queue.map (·.key)).filter (·.owner == q.n)).map (·.idx) :=
      List.mem_map.2 ⟨r.key, List.mem_filter.2 ⟨List.mem_map.2 ⟨r, hr, rfl⟩, by simp [hown, hc.n_eq]⟩, rfl⟩
    rw [hacq] at this; simp at this
  · intro hne _ m h1 h2
    rw [hset hne]; rw [hreqs] at h2
    by_cases hm : m = v.requests
    · subst hm; rw [← hc.n_eq]; simp
    · exact List.mem_cons_of_mem _ (h.setPrev q hreq0 m h1 (by omega))
  · rw [hreq]; intro _ h2; cases h2
  · rw [hreqs]; exact h.maxreq
  · intro hne; rw [hrr]; exact h.refRow (by rw [← (hopen hne).1]; exact hne)
  · exact hes
  · rw [hctl, hk]; exact h.ctlCount
  · rw [hctl, hnow, hhead]; exact h.allow
  · rw [hq]; exact h.qctl
  · rw [hnb, hh, hin]; exact h.batches
  · rw [hin, hwin, hq]; exact h.inflight
  · rw [hwin]; exact h.winPos
  · intro h1 h2
    have := hopen h2
    rw [this.1] at h1 h2
    have := h.pre h1 h2; rw [hreq0] at this; simp at this

theorem inv_settle {cfg : Cfg} {s : St} {on : SettleOn} (hon : on ≠ .none) (h : Inv cfg s) :
    Inv cfg (settle cfg s on) := by
  unfold settle
  split
  · exact inv_err _ h
  · rename_i q hreq0
    have hc := h.cur q hreq0
    split
    · unfold Inv
      exact invV_settle (v := view s) h hreq0 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl (by simp [err, view]) rfl rfl rfl
        (Or.inl rfl) (by simp [err, view])
    · rename_i hso
      simp at hso
      dsimp only
      by_cases hErr : (q.usage == .err || q.usage == .refused) = true
      · rw [if_pos hErr]
        unfold Inv
        exact invV_settle (v := view s) h hreq0 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl (by simp [closeWith, view]) rfl rfl rfl
          (Or.inl rfl) (by simp [closeWith, view])
      rw [if_neg hErr]
      have hrel : q.released = true := by
        apply hc.settleRel
        cases hs : q.settleOn
        · rw [hs] at hso; exact absurd hso.symm hon
        · simp
        · have := hc.settleWin hs; simp at hErr; rcases this with h1 | h1 <;> simp_all
        · simp
      split
      · unfold Inv
        exact invV_settle (v := view s) h hreq0 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl (by simp [closeWith, view]) rfl rfl rfl
          (Or.inl rfl) (by simp [closeWith, view])
      split
      · unfold Inv
        exact invV_settle (v := view s) h hreq0 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl (by simp [closeWith, view]) rfl rfl rfl
          (Or.inl rfl) (by simp [closeWith, view])
      · unfold Inv
        exact invV_settle (v := view s) h hreq0 rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl (by simp [view]) rfl rfl rfl
          (Or.inr ⟨rfl, rfl, hrel⟩) (by intro he; exact h.errSet he)

end Routstr.Session

namespace Routstr.Session

theorem clsOK_mono {r r' : Nat} {k : Key} (h : ClsOK r k) (hle : r ≤ r') : ClsOK r' k := by
  obtain ⟨h1, h2, h3⟩ := h
  refine ⟨h1, fun ho => ?_, fun hc => ?_⟩
  · obtain ⟨a, b, c, d, e⟩ := h2 ho; exact ⟨a, by omega, c, d, e⟩
  · obtain ⟨n, a, b, c⟩ := h3 hc; exact ⟨n, a, by omega, c⟩

theorem invV_closeRow {cfg : Cfg} {v : View} (r : Nat) (h : InvV cfg v) :
    InvV cfg { v with phase := .closed, refusedRow := r } :=
  { invV_close h with refRow := by simp, cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl }

theorem inv_onRequest {cfg : Cfg} {s : St} {n bl sl : Nat} {im ok : Bool} (h : Inv cfg s) :
    Inv cfg (onRequest cfg s n bl sl im ok) := by
  unfold onRequest
  split; · exact inv_err _ h
  rename_i hb; simp at hb
  split; · exact inv_err _ h
  rename_i hreq; simp at hreq
  split; · exact inv_err _ h
  split; · exact inv_err _ h
  rename_i hn; simp at hn
  split; · exact inv_err _ h
  split; · exact inv_err _ h
  rename_i hmax; simp at hmax
  split
  · dsimp only
    split
    · exact invV_closeRow (s.refusedRow + 1) h
    · rename_i h9
      unfold Inv
      exact { h with
        cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl
        refRow := by intro _; simp [view]; omega }
  · unfold Inv
    have hcl := h.qclean (by simp [view, hb]) (by simpa [view] using hreq)
    have hown : ∀ k ∈ (view s).keys, k.owner ≤ s.requests := by
      intro k hk
      by_cases h0 : k.owner = 0
      · omega
      · exact ((h.cls k hk).2.1 h0).2.1
    have hnone : ∀ k ∈ (view s).keys, k.owner ≠ n := by
      intro k hk; have := hown k hk; omega
    exact {
      sorted := h.sorted, seqlt := h.seqlt
      cls := fun k hk => clsOK_mono (h.cls k hk) (by simp [view]; omega)
      rst := by
        intro k hk hc
        obtain ⟨d, hd, x⟩ := h.rst k hk hc
        exact ⟨d, hd, x⟩
      provenOk := h.provenOk, wireProven := h.wireProven, wireRel := h.wireRel
      relFuture := by intro m hm; exact h.relFuture m (by simp [view] at hm ⊢; omega)
      cur := by
        intro q hq; simp [view] at hq; subst hq
        exact {
          n_eq := by simp [view]
          n_pos := by simp; omega
          stream := rfl
          upto := by simp [view]; exact (h.relFuture n (by simp [view]; omega)).symm
          acctW := by
            simp only [List.range'_zero]
            rw [List.map_eq_nil_iff, List.filter_eq_nil_iff]
            intro k hk; simp
            exact hnone k (by simp [View.keys, View.hist, view] at hk ⊢; exact Or.inl hk)
          acctQ := by
            simp only [Nat.sub_self, List.range'_zero]
            rw [List.map_eq_nil_iff, List.filter_eq_nil_iff]
            intro k hk; simp
            exact hnone k (by simp [View.keys, View.hist, view] at hk ⊢; exact Or.inr hk)
          wle := by simp
          compl := by simp
          rel := by simp
          i2 := by simp
          settleRel := by simp
          settleWin := by simp
          recmax := by simp }
      qown := by intro r hr; simp [view] at hr; rw [hcl r hr]; simp
      qclean := by intro _ h2; simp [view] at h2
      setAll := by intro _ h2; simp [view] at h2
      setPrev := by
        intro q _ m h1 h2
        exact h.setAll (by simp [view, hb]) (by simpa [view] using hreq) m h1 (by simp [view] at h2 ⊢; omega)
      maxreq := by simp [view]; omega
      refRow := by simp [view]
      errSet := h.errSet, ctlCount := h.ctlCount, allow := h.allow, qctl := h.qctl
      batches := h.batches, inflight := h.inflight, winPos := h.winPos
      pre := by simp [view, hb] }

end Routstr.Session

namespace Routstr.Session

theorem invV_updReq {cfg : Cfg} {v v' : View} {q q' : Req} (h : InvV cfg v) (hreq0 : v.req = some q)
    (hw : v'.wire = v.wire) (hq : v'.queue = v.queue) (hph : v'.phase = v.phase)
    (hreqs : v'.requests = v.requests) (hreq : v'.req = some q')
    (hnow : v'.now = v.now) (hhead : v'.headAt = v.headAt)
    (hctl : v'.ctlRecords = v.ctlRecords) (hns : v'.nextSeq = v.nextSeq)
    (hrr : v'.refusedRow = v.refusedRow) (hset : v'.settled = v.settled) (hes : v'.errSettled = v.errSettled)
    (hnb : v'.noReqBatches = v.noReqBatches) (hin : v'.inflightNoReq = v.inflightNoReq)
    (hrm : ∀ m, v.relMax m ≤ v'.relMax m) (hrmF : ∀ m, m ≠ q.n → v'.relMax m = v.relMax m)
    (q1 : q'.n = q.n) (q2 : q'.stream = q.stream) (q3 : q'.upto = v'.relMax q.n) (q4 : q'.written = q.written)
    (q5 : q'.records = q.records) (q6 : q'.released = q.released) (qc : q'.complete = q.complete)
    (qb : q'.bodyLen = q.bodyLen)
    (hsr : q'.settleOn = .c3s ∨ q'.settleOn = .accept → q'.released = true)
    (hsw : q'.settleOn = .win → q'.usage = .err ∨ q'.usage = .refused)
    (hwin : v'.win = v.win ∨ (v.win = .none ∧ v'.win.isRecords = false)) : InvV cfg v' := by
  have hc := h.cur q hreq0
  have hk : v'.keys = v.keys := by simp [View.keys, View.hist, hw, hq]
  have hh : v'.hist = v.hist := by simp [View.hist, hw, hq]
  constructor
  · rw [hh]; exact h.sorted
  · rw [hh, hns]; exact h.seqlt
  · rw [hk, hreqs]; exact h.cls
  · rw [hk]; exact h.rst
  · rw [hh]; exact h.provenOk
  · rw [hw]; exact h.wireProven
  · rw [hw]; intro r hr ho; exact Nat.le_trans (h.wireRel r hr ho) (hrm _)
  · intro m hm; rw [hreqs] at hm
    have : m ≠ q.n := by rw [hc.n_eq]; omega
    rw [hrmF m this]; exact h.relFuture m hm
  · intro q'' hq''; rw [hreq] at hq''; cases hq''
    exact {
      n_eq := by rw [q1, hreqs]; exact hc.n_eq
      n_pos := by rw [q1]; exact hc.n_pos
      stream := by rw [q2, q1]; exact hc.stream
      upto := by rw [q3, q1]
      acctW := by rw [hw, q1, q4]; exact hc.acctW
      acctQ := by rw [hq, q1, q4, q5]; exact hc.acctQ
      wle := by rw [q4, q5]; exact hc.wle
      compl := by rw [hk, qc, q1, q5]; exact hc.compl
      rel := by rw [q6, q4, q5, qc]; exact hc.rel
      i2 := by rw [q4, qc, hq, q1]; exact hc.i2
      settleRel := hsr
      settleWin := hsw
      recmax := by rw [q5, qb]; exact hc.recmax }
  · rw [hq, hreqs]; exact h.qown
  · rw [hreq]; intro _ h2; cases h2
  · rw [hreq]; intro _ h2; cases h2
  · intro _ _; rw [hreqs, hset]; exact h.setPrev q hreq0
  · rw [hreqs]; exact h.maxreq
  · rw [hph, hrr]; exact h.refRow
  · rw [hes, hph]; exact h.errSet
  · rw [hctl, hk]; exact h.ctlCount
  · rw [hctl, hnow, hhead]; exact h.allow
  · rw [hq]; exact h.qctl
  · rw [hnb, hh, hin]; exact h.batches
  · rw [hin, hq]; intro hi
    rcases hwin with hwn | ⟨hwn, _⟩
    · rw [hwn]; exact h.inflight hi
    · have := (h.inflight hi).1; rw [hwn] at this; simp [Win.isRecords] at this
  · intro c hc'
    rcases hwin with hwn | ⟨_, hwn⟩
    · rw [hwn] at hc'; exact h.winPos c hc'
    · rw [hc'] at hwn; simp [Win.isRecords] at hwn
  · rw [hph]; intro h1 h2; have := h.pre h1 h2; rw [hreq0] at this; simp at this

theorem inv_onRelease {cfg : Cfg} {s : St} {n u : Nat} (h : Inv cfg s) : Inv cfg (onRelease s n u) := by
  unfold onRelease
  split
  · exact inv_err _ h
  · rename_i q hreq0
    split; · exact inv_err _ h
    rename_i hn; simp at hn
    split; · exact inv_err _ h
    have hc := h.cur q hreq0
    unfold Inv
    apply invV_updReq (v := view s) (q := q) h hreq0
    all_goals first | rfl | skip
    case hrm => intro m; simp [view]; split <;> omega
    case hrmF => intro m hm; simp [view]; intro he; subst he; exact absurd hn.symm hm
    case q3 => simp [view, hn, hc.upto]
    case hsr => exact hc.settleRel
    case hsw => exact hc.settleWin
    case hwin => exact Or.inl rfl
    all_goals intro m; simp [view]

theorem inv_simple {cfg : Cfg} {s s' : St} (h : Inv cfg s) (hv : view s' = view s) : Inv cfg s' := inv_of_view hv h

theorem inv_onCtl {cfg : Cfg} {s : St} {c : Ctl} (h : Inv cfg s) : Inv cfg (onCtl s c) := by
  unfold onCtl; split; exact inv_err _ h; split; exact inv_err _ h; exact inv_of_view rfl h

theorem inv_onSettingsSeen {cfg : Cfg} {s : St} {ok : Bool} (h : Inv cfg s) : Inv cfg (onSettingsSeen s ok) := by
  unfold onSettingsSeen; split; exact inv_err _ h; split; exact inv_err _ h; exact inv_of_view rfl h

theorem inv_onDisclose {cfg : Cfg} {s : St} {n : Nat} {ok : Bool} (h : Inv cfg s) : Inv cfg (onDisclose s n ok) := by
  unfold onDisclose
  split
  · exact inv_err _ h
  · rename_i q hreq0
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    rename_i hrel
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    have hc := h.cur q hreq0
    unfold Inv
    apply invV_updReq (v := view s) (q := q) h hreq0
    all_goals first | rfl | skip
    case q3 => exact hc.upto
    case hsr => intro _; simp at hrel; exact hrel.1
    case hsw => simp
    case hwin => exact Or.inl rfl
    all_goals intro m; simp [view]

theorem inv_onDiscloseHead {cfg : Cfg} {s : St} {n : Nat} {ok : Bool} (h : Inv cfg s) :
    Inv cfg (onDiscloseHead s n ok) := by
  unfold onDiscloseHead
  split; · exact inv_err _ h
  rename_i hwin
  split
  · exact inv_err _ h
  · rename_i q hreq0
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    have hc := h.cur q hreq0
    unfold Inv
    apply invV_updReq (v := view s) (q := q) h hreq0
    all_goals first | rfl | skip
    case q3 => exact hc.upto
    case hsr => simp
    case hsw => simp
    case hwin =>
      right; simp at hwin
      refine ⟨by cases hw : s.win <;> simp_all [Win.isNone, view], by simp [view, Win.isRecords]⟩
    all_goals intro m; simp [view]

theorem inv_onDiscloseReset {cfg : Cfg} {s : St} {n : Nat} {ok : Bool} (h : Inv cfg s) :
    Inv cfg (onDiscloseReset s n ok) := by
  unfold onDiscloseReset
  split; · exact inv_err _ h
  rename_i hwin
  split
  · exact inv_err _ h
  · rename_i q hreq0
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    have hc := h.cur q hreq0
    unfold Inv
    apply invV_updReq (v := view s) (q := q) h hreq0
    all_goals first | rfl | skip
    case q3 => exact hc.upto
    case hsr => simp
    case hsw => simp
    case hwin =>
      right; simp at hwin
      refine ⟨by cases hw : s.win <;> simp_all [Win.isNone, view], by simp [view, Win.isRecords]⟩
    all_goals intro m; simp [view]

theorem inv_onAccept {cfg : Cfg} {s : St} {n : Nat} (h : Inv cfg s) : Inv cfg (onAccept cfg s n) := by
  unfold onAccept
  split; · exact inv_err _ h
  split
  · exact inv_err _ h
  · rename_i q hreq0
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    rename_i hrel
    have hc := h.cur q hreq0
    apply inv_settle (by simp)
    unfold Inv
    apply invV_updReq (v := view s) (q := q) h hreq0
    all_goals first | rfl | skip
    case q3 => exact hc.upto
    case hsr => intro _; simp at hrel; exact hrel.1
    case hsw => simp
    case hwin => exact Or.inl rfl
    all_goals intro m; simp [view]

theorem inv_onDisc {cfg : Cfg} {s : St} (d : Disc) (h : Inv cfg s) : Inv cfg (onDisc cfg s d) := by
  cases d
  · exact inv_onDiscloseHead h
  · exact inv_onDiscloseReset h
  · exact inv_onAccept h

theorem inv_deferOr {cfg : Cfg} {s : St} (d : Disc) (h : Inv cfg s) : Inv cfg (deferOr cfg s d) := by
  unfold deferOr
  split
  · split; exact inv_err _ h; exact inv_of_view rfl h
  · exact inv_onDisc d h

theorem inv_runDeferred {cfg : Cfg} {s : St} (h : Inv cfg s) : Inv cfg (runDeferred code cfg s) := by
  unfold runDeferred
  by_cases h1 : s.win.isRecords = true
  · rw [if_pos h1]; exact h
  rw [if_neg h1]
  cases hd : s.deferred with
  | none => exact h
  | some d =>
    dsimp only
    by_cases hc : (d.needsAll && s.phase == Phase.body && s.queue.any (!·.proven)) = true
    · rw [if_pos hc]
      simp only [Bool.and_eq_true, beq_iff_eq] at hc
      by_cases h2 : (nextBatch cfg s).win.isRecords = true
      · rw [if_pos h2]; exact inv_nextBatch h hc.1.2
      · rw [if_neg h2]; exact inv_pump (inv_onDisc d (inv_of_view rfl h))
    · rw [if_neg hc]; exact inv_pump (inv_onDisc d (inv_of_view rfl h))

end Routstr.Session

namespace Routstr.Session

theorem mem_markProven : ∀ (c : Nat) (l : List Rec) (r : Rec), r ∈ markProven c l → ∃ r0 ∈ l, r0.key = r.key
  | 0, l, r, h => ⟨r, by simpa [markProven] using h, rfl⟩
  | _ + 1, [], r, h => by simp [markProven] at h
  | c + 1, x :: xs, r, h => by
    by_cases hx : x.proven
    · simp [markProven, hx] at h
      rcases h with rfl | h
      · exact ⟨r, by simp, rfl⟩
      · obtain ⟨r0, h1, h2⟩ := mem_markProven (c+1) xs r h; exact ⟨r0, by simp [h1], h2⟩
    · simp [markProven, hx] at h
      rcases h with rfl | h
      · exact ⟨x, by simp, rfl⟩
      · obtain ⟨r0, h1, h2⟩ := mem_markProven c xs r h; exact ⟨r0, by simp [h1], h2⟩

theorem pairwise_ordR_keys {l l' : List Rec} (hk : l'.map (·.key) = l.map (·.key)) (h : l.Pairwise ordR) :
    l'.Pairwise ordR := by
  have e : ∀ m : List Rec, m.Pairwise ordR ↔ (m.map (·.key)).Pairwise
      (fun a b => a.seq < b.seq ∧ (a.owner = b.owner → a.owner ≠ 0 → a.idx < b.idx)) := by
    intro m; rw [List.pairwise_map]; rfl
  rw [e] at h ⊢; rw [hk]; exact h

theorem inv_markProven {cfg : Cfg} {s : St} {c : Nat} (h : Inv cfg s) (hwin : s.win = .records c)
    (hb : batchOK c s.queue = true) :
    Inv cfg { s with queue := markProven c s.queue, win := .none, inflightNoReq := false } := by
  unfold Inv at h ⊢
  have hkq := markProven_keys c s.queue
  have hh : ((view { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }).hist.map (·.key))
      = (view s).hist.map (·.key) := by
    simp only [View.hist, view, List.map_append, hkq]
  have hk : (view { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }).keys
      = (view s).keys := hh
  have hmem : ∀ r ∈ (view { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }).hist,
      ∃ r0 ∈ (view s).hist, r0.key = r.key := by
    intro r hr
    simp [View.hist, view] at hr
    rcases hr with hr | hr
    · exact ⟨r, by simp [View.hist, view, hr], rfl⟩
    · obtain ⟨r0, h1, h2⟩ := mem_markProven c s.queue r hr
      exact ⟨r0, by simp [View.hist, view, h1], h2⟩
  have hqm : ∀ r ∈ markProven c s.queue, ∃ r0 ∈ s.queue, r0.key = r.key := mem_markProven c s.queue
  exact {
    sorted := pairwise_ordR_keys hh h.sorted
    seqlt := by intro r hr; obtain ⟨r0, h1, h2⟩ := hmem r hr; rw [← h2]; exact h.seqlt r0 h1
    cls := by rw [hk]; exact h.cls
    rst := by rw [hk]; exact h.rst
    provenOk := by
      intro r hr hp
      simp [View.hist, view] at hr
      rcases hr with hr | hr
      · exact h.provenOk r (by simp [View.hist, view, hr]) hp
      · exact markProven_ok c s.queue (fun x hx => h.provenOk x (queue_sub_hist (v := view s) hx)) hb r hr hp
    wireProven := h.wireProven, wireRel := h.wireRel, relFuture := h.relFuture
    cur := by
      intro q hq
      have hc := h.cur q hq
      exact {
        n_eq := hc.n_eq, n_pos := hc.n_pos, stream := hc.stream, upto := hc.upto, acctW := hc.acctW
        acctQ := by simp only [view]; rw [hkq]; exact hc.acctQ
        wle := hc.wle
        compl := by rw [hk]; exact hc.compl
        rel := hc.rel
        i2 := by
          intro hw0; obtain ⟨h1, h2⟩ := hc.i2 hw0
          exact ⟨h1, markProven_keep (fun k => k.owner = q.n) c s.queue h2⟩
        settleRel := hc.settleRel, settleWin := hc.settleWin, recmax := hc.recmax }
    qown := by intro r hr ho; obtain ⟨r0, h1, h2⟩ := hqm r hr; rw [← h2] at ho ⊢; exact h.qown r0 h1 ho
    qclean := by
      intro h1 h2 r hr; obtain ⟨r0, h3, h4⟩ := hqm r hr; rw [← h4]; exact h.qclean h1 h2 r0 h3
    setAll := h.setAll, setPrev := h.setPrev, maxreq := h.maxreq, refRow := h.refRow, errSet := h.errSet
    ctlCount := by rw [hk]; exact h.ctlCount
    allow := h.allow
    qctl := by simp only [view]; rw [hkq]; exact h.qctl
    batches := by
      have hb0 := h.batches
      simp only [View.hist, view, List.countP_append] at hb0 ⊢
      simp
      cases hi : s.inflightNoReq
      · simp [hi] at hb0
        have := markProven_countP_mono c s.queue; omega
      · simp [hi] at hb0
        have hf := (h.inflight hi).2
        have hc1 := h.winPos c hwin
        have := markProven_countP_succ c s.queue hc1 hf; simp [view] at hf; omega
    inflight := by simp [view]
    winPos := by simp [view]
    pre := by
      intro h1 h2; have := h.pre h1 h2
      simp only [view] at this ⊢
      refine ⟨this.1, ?_, this.2.2⟩
      rw [this.2.1]; cases c <;> simp [markProven] }

theorem inv_winNone {cfg : Cfg} {s : St} (h : Inv cfg s) (hw : s.win.isRecords = false) :
    Inv cfg { s with win := .none } := by
  unfold Inv at h ⊢
  exact { h with
    cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl
    inflight := by
      intro hi; have := (h.inflight hi).1; simp [view] at this; rw [hw] at this; cases this
    winPos := by simp [view] }

theorem inv_onProveWin {cfg : Cfg} {s : St} (h : Inv cfg s) : Inv cfg (onProveWin code cfg s) := by
  unfold onProveWin
  split
  · exact inv_err _ h
  · rename_i c hwin
    split; · exact inv_err _ h
    split; · exact inv_err _ h
    rename_i hb; simp at hb
    split
    · exact inv_runDeferred (inv_markProven h hwin hb)
    · exact inv_pump (inv_markProven h hwin hb)
  · exact inv_settle (by simp) (inv_winNone h (by simp_all [Win.isRecords]))
  · exact inv_settle (by simp) (inv_winNone h (by simp_all [Win.isRecords]))

end Routstr.Session

namespace Routstr.Session

theorem inv_onUpstreamClose {cfg : Cfg} {s : St} (h : Inv cfg s) : Inv cfg (onUpstreamClose s) := by
  unfold onUpstreamClose
  split; · exact inv_err _ h
  dsimp only
  split
  · exact inv_closeWith _ (inv_of_view rfl h)
  · split
    · exact inv_of_view rfl h
    · exact inv_of_view rfl h

theorem inv_onTimeout {cfg : Cfg} {s : St} (h : Inv cfg s) : Inv cfg (onTimeout s) := by
  unfold onTimeout; split; exact inv_closeWith _ h; exact inv_err _ h

/-- A lifecycle move between phases before the head is written (or onto `body`). -/
theorem inv_phase {cfg : Cfg} {s : St} (p : Phase) (h : Inv cfg s) (h1 : s.phase ≠ .body) (h2 : s.phase ≠ .closed)
    (hp : p ≠ .closed) (t : Nat) :
    Inv cfg { s with phase := p, headAt := t } := by
  unfold Inv at h ⊢
  obtain ⟨hw, hq, hc, hr, hreq⟩ := h.pre h1 h2
  simp only [view] at hw hq hc hr hreq
  have hes : s.errSettled = false := by
    cases he : s.errSettled
    · rfl
    · exact absurd (h.errSet he) h2
  exact { h with
    cur := by intro q hq'; simp [view, hreq] at hq'
    qclean := by intro _ _ r hr'; simp [view, hq] at hr'
    setAll := by intro _ _ m h1 h2; simp [view, hr] at h2; omega
    setPrev := by intro q hq'; simp [view, hreq] at hq'
    refRow := fun _ => h.refRow h2
    errSet := by simp [view, hes]
    allow := by simp [view, hc, ctlAllowance]
    pre := by intro _ _; exact ⟨hw, hq, hc, hr, hreq⟩ }

theorem inv_tick {cfg : Cfg} {s : St} (dt : Nat) (h : Inv cfg s) : Inv cfg { s with now := s.now + dt } := by
  unfold Inv at h ⊢
  exact { h with
    cur := fun q hq => curOK_congr (h.cur q hq) rfl rfl rfl rfl
    allow := by
      have := h.allow; simp [view, ctlAllowance] at this ⊢
      have : (s.now - s.headAt) / 10 ≤ (s.now + dt - s.headAt) / 10 := Nat.div_le_div_right (by omega)
      omega }

/-- The invariant is preserved by every event (`step` with the code's rules). -/
theorem inv_step {cfg : Cfg} {s : St} (e : Ev) (h : Inv cfg s) : Inv cfg (step code cfg s e) := by
  unfold step
  split; · exact h
  rename_i hcl
  cases e with
  | prep =>
    simp only; split
    · rename_i hp; exact inv_phase .armed h (by rw [hp]; simp) hcl (by simp) s.headAt
    · exact inv_err _ h
  | clientHello =>
    simp only; split
    · rename_i hp; exact inv_phase .handshake h (by rw [hp]; simp) hcl (by simp) s.headAt
    · exact inv_err _ h
  | hsVerified =>
    simp only; split
    · rename_i hp; exact inv_phase .awaitHead h (by rw [hp]; simp) hcl (by simp) s.headAt
    · exact inv_err _ h
  | headWritten =>
    simp only; split
    · rename_i hp
      exact inv_of_view rfl (inv_phase .body h (by rw [hp]; simp) hcl (by simp) s.now)
    · exact inv_err _ h
  | settingsSeen ok => exact inv_pump (inv_onSettingsSeen h)
  | request n bl sl im ok => exact inv_pump (inv_onRequest h)
  | ctl c => exact inv_pump (inv_onCtl h)
  | record inner truth => exact inv_pump (inv_onRecord h)
  | release n u => exact inv_pump (inv_onRelease h)
  | proveWin => exact inv_onProveWin h
  | proveC3s => exact inv_settle (by simp) h
  | proofFail => exact inv_err _ h
  | disclose n v => exact inv_pump (inv_onDisclose h)
  | discloseHead n v => exact inv_pump (inv_deferOr _ h)
  | discloseReset n v => exact inv_pump (inv_deferOr _ h)
  | accept n => exact inv_pump (inv_deferOr _ h)
  | upstreamClose => exact inv_onUpstreamClose h
  | tick dt => exact inv_tick dt h
  | timeout => exact inv_onTimeout h

theorem inv_run {cfg : Cfg} : ∀ (evs : List Ev) (s : St), Inv cfg s → Inv cfg (run code cfg s evs)
  | [], _, h => h
  | e :: es, s, h => inv_run es _ (inv_step e h)

/-- Every reachable state satisfies the invariant. -/
theorem inv_reachable (cfg : Cfg) (evs : List Ev) : Inv cfg (run code cfg init evs) :=
  inv_run evs init (inv_init cfg)

end Routstr.Session

namespace Routstr.Session

/-! Field-preservation facts used by the sequencing theorem. -/

theorem writeOne_requests {R : Rules} {s s' : St} (hw : writeOne R s = some s') : s'.requests = s.requests := by
  unfold writeOne at hw
  repeat' (first | (split at hw) | (cases hw; rfl) | cases hw)

theorem flush_requests {R : Rules} : ∀ (k : Nat) (s : St), (flush R k s).requests = s.requests
  | 0, _ => rfl
  | k + 1, s => by
    unfold flush; split
    · rfl
    · rename_i s' hw; rw [flush_requests k s', writeOne_requests hw]

theorem nextBatch_requests {cfg : Cfg} (s : St) : (nextBatch cfg s).requests = s.requests := by
  unfold nextBatch; dsimp only
  by_cases h1 : (!s.win.isNone) = true
  · simp [h1]
  by_cases h2 : s.req.any (!·.complete) = true
  · simp [h1, h2]
  by_cases h3 : s.queue.countP (fun x => !x.proven) = 0
  · simp [h1, h2, h3]
  · simp [h1, h2, h3]

theorem pump_requests {R : Rules} {cfg : Cfg} (s : St) : (pump R cfg s).requests = s.requests := by
  unfold pump; split
  · rfl
  · rw [nextBatch_requests, flush_requests]

theorem settle_requests {cfg : Cfg} {s : St} {on : SettleOn} : (settle cfg s on).requests = s.requests := by
  unfold settle; split
  · rfl
  · split
    · rfl
    · dsimp only; split
      · rfl
      · split; rfl; split <;> rfl

theorem onRecord_requests {R : Rules} {cfg : Cfg} {s : St} {i : Nat} {t : Frame} :
    (onRecord R cfg s i t).requests = s.requests := by
  unfold onRecord onCtlRecord onReqRecord outside enqueue
  repeat' (first | split | rfl | dsimp only)

theorem onDisc_requests {cfg : Cfg} {s : St} (d : Disc) : (onDisc cfg s d).requests = s.requests := by
  cases d <;> simp only [onDisc, onDiscloseHead, onDiscloseReset, onAccept] <;>
    repeat' (first | split | rfl | exact settle_requests)

theorem runDeferred_requests {R : Rules} {cfg : Cfg} {s : St} : (runDeferred R cfg s).requests = s.requests := by
  unfold runDeferred
  by_cases h1 : s.win.isRecords = true
  · rw [if_pos h1]
  rw [if_neg h1]
  cases hd : s.deferred with
  | none => rfl
  | some d =>
    dsimp only
    by_cases hc : (d.needsAll && s.phase == Phase.body && s.queue.any (!·.proven)) = true
    · rw [if_pos hc]
      by_cases h2 : (nextBatch cfg s).win.isRecords = true
      · rw [if_pos h2]; exact nextBatch_requests s
      · rw [if_neg h2, pump_requests, onDisc_requests]
    · rw [if_neg hc, pump_requests, onDisc_requests]

theorem onProveWin_requests {cfg : Cfg} {s : St} : (onProveWin code cfg s).requests = s.requests := by
  unfold onProveWin
  split
  · rfl
  · split; rfl; split; rfl
    split
    · exact runDeferred_requests
    · rw [pump_requests]
  · exact settle_requests
  · exact settle_requests

theorem deferOr_requests {cfg : Cfg} {s : St} (d : Disc) : (deferOr cfg s d).requests = s.requests := by
  unfold deferOr; split
  · split <;> rfl
  · exact onDisc_requests d

theorem onCtl_requests {s : St} {c : Ctl} : (onCtl s c).requests = s.requests := by
  unfold onCtl; split; rfl; split <;> rfl
theorem onSettingsSeen_requests {s : St} {ok : Bool} : (onSettingsSeen s ok).requests = s.requests := by
  unfold onSettingsSeen; split; rfl; split <;> rfl
theorem onRelease_requests {s : St} {n u : Nat} : (onRelease s n u).requests = s.requests := by
  unfold onRelease; split; rfl; split; rfl; split <;> rfl
theorem onDisclose_requests {s : St} {n : Nat} {v : Bool} : (onDisclose s n v).requests = s.requests := by
  unfold onDisclose; split; rfl; split; rfl; split; rfl; split; rfl; split <;> rfl
theorem onUpstreamClose_requests {s : St} : (onUpstreamClose s).requests = s.requests := by
  unfold onUpstreamClose; split; rfl; dsimp only; split; rfl; split <;> rfl
theorem onTimeout_requests {s : St} : (onTimeout s).requests = s.requests := by
  unfold onTimeout; split <;> rfl

/-- **(I4) Requests are sequential.** The number of accepted requests changes only by a `request` event
that names `n = requests + 1`, on an open connection (framing "2", after the head) with no request in
flight, and only when every earlier request has been settled. (§3.3, §12.4: "N accepts `request` k+1
only after k's settlement"; `on_request` in h2_session.rs.) -/
theorem requests_sequential {cfg : Cfg} {s : St} (e : Ev) (h : Inv cfg s)
    (hch : (step code cfg s e).requests ≠ s.requests) :
    (step code cfg s e).requests = s.requests + 1 ∧ s.req = none ∧ s.phase = .body ∧
      (∀ m, 1 ≤ m → m ≤ s.requests → m ∈ s.settled) ∧
      ∃ bl sl im ok, e = .request (s.requests + 1) bl sl im ok := by
  by_cases hcl : s.phase = .closed
  · simp [step, hcl] at hch
  simp only [step, hcl, if_false] at hch ⊢
  cases e with
  | request n bl sl im ok =>
    simp only [pump_requests] at hch ⊢
    unfold onRequest at hch ⊢
    split at hch; · exact absurd rfl hch
    rename_i hb; simp at hb
    split at hch; · exact absurd rfl hch
    rename_i hreq; simp at hreq
    split at hch; · exact absurd rfl hch
    rename_i htcp
    split at hch; · exact absurd rfl hch
    rename_i hn; simp at hn
    split at hch; · exact absurd rfl hch
    rename_i hss
    split at hch; · exact absurd rfl hch
    rename_i hmax
    split at hch
    · dsimp only at hch; split at hch <;> exact absurd rfl hch
    rename_i hterms
    have hs := h.setAll (by simp [view, hb]) (by simpa [view] using hreq)
    have hreq' : s.req.isSome = false := by simp [hreq]
    subst hn
    refine ⟨?_, hreq, hb, fun m h1 h2 => hs m h1 h2, bl, sl, im, ok, rfl⟩
    rw [if_neg (by simp [hb]), if_neg (by simp [hreq']), if_neg htcp, if_neg (by simp), if_neg hss,
      if_neg hmax, if_neg hterms]
  | prep | clientHello | hsVerified | headWritten =>
    simp only at hch; split at hch <;> exact absurd rfl hch
  | settingsSeen ok => simp [pump_requests, onSettingsSeen_requests] at hch
  | ctl c => simp [pump_requests, onCtl_requests] at hch
  | record i t => simp [pump_requests, onRecord_requests] at hch
  | release n u => simp [pump_requests, onRelease_requests] at hch
  | proveWin => simp [onProveWin_requests] at hch
  | proveC3s => simp [settle_requests] at hch
  | proofFail => simp [err] at hch
  | disclose n v => simp [pump_requests, onDisclose_requests] at hch
  | discloseHead n v => simp [pump_requests, deferOr_requests] at hch
  | discloseReset n v => simp [pump_requests, deferOr_requests] at hch
  | accept n => simp [pump_requests, deferOr_requests] at hch
  | upstreamClose => simp [onUpstreamClose_requests] at hch
  | tick dt => simp at hch
  | timeout => simp [onTimeout_requests] at hch

end Routstr.Session

namespace Routstr.Session

/-- A state is reachable when some sequence of events leads to it from `init` (code rules). -/
def Reachable (cfg : Cfg) (s : St) : Prop := ∃ evs, run code cfg init evs = s

theorem Reachable.inv {cfg : Cfg} {s : St} (h : Reachable cfg s) : Inv cfg s := by
  obtain ⟨evs, rfl⟩ := h; exact inv_reachable cfg evs

/-- **(I1) Nothing unproven or unreleased reaches the provider.** Every client record written to U
was covered by a verified π_WIN (so its plaintext is the frame S expected for its class: `winOK`), and a
request record's position is within the client's `release` bound for that request. (Claim 9; §5.1 rule
2, §5.3 "N never writes an unproven record nor beyond `upto`"; `flush` in h2_session.rs.)
Assumption: π_WIN is sound — modelled by the ideal check `batchOK` in `onProveWin`. -/
theorem written_proven_released {cfg : Cfg} {s : St} (hr : Reachable cfg s) :
    ∀ r ∈ s.wire, r.proven = true ∧ winOK r.key = true ∧
      (r.key.owner ≠ 0 → r.key.idx ≤ s.relMax r.key.owner) := by
  have h := hr.inv
  intro r hw
  exact ⟨h.wireProven r hw, h.provenOk r (wire_sub_hist (v := view s) hw) (h.wireProven r hw),
    h.wireRel r hw⟩

/-- **(I2) No record of a request is written before every record of it is proven** (§5.3: "the first
record goes out only after the last batch verified"). If any record of the request in flight has
reached U, the request is complete and every one of its records still held is proven, hence
(π_WIN soundness) is the frame S expects: no inference starts on a request that fails a proof. -/
theorem whole_request_proven_before_write {cfg : Cfg} {s : St} (hr : Reachable cfg s) {q : Req}
    (hq : s.req = some q) (hw : ∃ r ∈ s.wire, r.key.owner = q.n) :
    q.complete = true ∧ ∀ r ∈ s.queue, r.key.owner = q.n → r.proven = true ∧ winOK r.key = true := by
  have h := hr.inv
  have hc := h.cur q hq
  obtain ⟨r, hrw, hro⟩ := hw
  have hpos : 0 < q.written := by
    have : r.key.idx ∈ ((s.wire.reverse.map (·.key)).filter (·.owner == q.n)).map (·.idx) :=
      List.mem_map.2 ⟨r.key, List.mem_filter.2 ⟨List.mem_map.2 ⟨r, by simp [hrw], rfl⟩, by simp [hro]⟩, rfl⟩
    have e := hc.acctW; simp only [view] at e; rw [e, List.mem_range'] at this; omega
  obtain ⟨h1, h2⟩ := hc.i2 hpos
  refine ⟨h1, fun x hx ho => ⟨h2 x hx ho, h.provenOk x (queue_sub_hist (v := view s) hx) (h2 x hx ho)⟩⟩

theorem winOK_headers {k : Key} {st : Nat} {b : Bool} (h : winOK k = true) (ht : k.truth = .headers st b) :
    k.cls = .headers ∧ st = k.stream ∧ b = true := by
  unfold winOK at h; rw [ht] at h
  cases hc : k.cls with
  | headers => simp [hc] at h; exact ⟨rfl, h.1, h.2⟩
  | ctl c => cases c <;> simp [hc] at h
  | data l => simp [hc] at h

/-- **(I3) The credential reference is used only by accepted requests.** Every record written to U
whose plaintext is a HEADERS frame (the only frame that can name the stored `authorization` entry,
index 62) is the pinned public block on the stream `2n+1` of an accepted request `n`, and is that
request's first record. (§5.3, §5.3.1; claim 9.) -/
theorem headers_only_for_accepted {cfg : Cfg} {s : St} (hr : Reachable cfg s) :
    ∀ r ∈ s.wire, ∀ st b, r.key.truth = .headers st b →
      b = true ∧ 1 ≤ r.key.owner ∧ r.key.owner ≤ s.requests ∧ st = streamOf r.key.owner ∧
      r.key.cls = .headers ∧ r.key.idx = 1 := by
  have h := hr.inv
  intro r hw st b ht
  obtain ⟨⟩ := (written_proven_released hr r hw)
  rename_i _ hok
  obtain ⟨hcls, hst, hb⟩ := winOK_headers hok.1 ht
  have hk : r.key ∈ (view s).keys := List.mem_map.2 ⟨r, wire_sub_hist (v := view s) hw, rfl⟩
  obtain ⟨c1, c2, _⟩ := h.cls r.key hk
  have hne : r.key.owner ≠ 0 := by intro h0; have := c1.1 h0; rw [hcls] at this; simp at this
  obtain ⟨a, b', c, _, e⟩ := c2 hne
  exact ⟨hb, a, b', by rw [hst, c], hcls, e.1 hcls⟩

theorem filter_le_one {α : Type} {R : α → α → Prop} {P : α → Bool} :
    ∀ (l : List α), l.Pairwise R → (∀ a ∈ l, ∀ b ∈ l, R a b → P a = true → P b = true → False) →
      (l.filter P).length ≤ 1
  | [], _, _ => by simp
  | x :: xs, hp, hno => by
    rw [List.pairwise_cons] at hp
    by_cases hx : P x = true
    · rw [List.filter_cons, if_pos hx]
      have : xs.filter P = [] := by
        rw [List.filter_eq_nil_iff]; intro y hy hpy
        exact hno x (by simp) y (by simp [hy]) (hp.1 y hy) hx hpy
      simp [this]
    · rw [List.filter_cons, if_neg hx]
      have := filter_le_one xs hp.2 (fun a ha b hb => hno a (by simp [ha]) b (by simp [hb])); omega

theorem headers_key {cfg : Cfg} {s : St} (h : Inv cfg s) {r : Rec} (hw : r ∈ s.wire) (hc : r.key.cls = .headers) :
    r.key.owner ≠ 0 ∧ r.key.idx = 1 := by
  have hk : r.key ∈ (view s).keys := List.mem_map.2 ⟨r, wire_sub_hist (v := view s) hw, rfl⟩
  obtain ⟨c1, c2, _⟩ := h.cls r.key hk
  have hne : r.key.owner ≠ 0 := by intro h0; have := c1.1 h0; rw [hc] at this; simp at this
  exact ⟨hne, ((c2 hne).2.2.2.2).1 hc⟩

/-- **(I3, uniqueness)** At most one HEADERS record per request reaches U: a cancelled or finished
request cannot reuse its stream or lend its credential reference to a second header block (§5.3.1,
attacks `h2-k-rst-reuse`, `h2-k-rst-reuse-same`). -/
theorem one_headers_per_request {cfg : Cfg} {s : St} (hr : Reachable cfg s) (n : Nat) :
    (s.wire.filter (fun r => r.key.cls == .headers && r.key.owner == n)).length ≤ 1 := by
  have h := hr.inv
  have hs := h.sorted
  simp only [View.hist, view, List.pairwise_append] at hs
  have hrev := List.pairwise_reverse.1 hs.1
  apply filter_le_one s.wire hrev
  intro a ha b hb hab hpa hpb
  simp at hpa hpb
  obtain ⟨hna, hia⟩ := headers_key h ha hpa.1
  obtain ⟨_, hib⟩ := headers_key h hb hpb.1
  have := hab.2 (by rw [hpa.2, hpb.2]) (by rw [hpb.2]; rw [← hpa.2]; exact hna)
  omega

/-- **(I3, the refusal itself)** A record that is not a declared control frame, arriving when no
request is open (none in flight, or the one in flight already complete), is refused before it is
queued: the connection ends and nothing more reaches U (`a client record outside a request`,
§5.3.1 first bullet, §12.6). -/
theorem outside_request_refused {cfg : Cfg} {s : St} {inner : Nat} {truth : Frame}
    (hb : s.phase = .body) (hctl : s.nextCtl = none)
    (hopen : s.req = none ∨ ∃ q, s.req = some q ∧ q.complete = true) :
    let s' := step code cfg s (.record inner truth)
    s'.phase = .closed ∧ s'.queue = s.queue ∧ s'.wire = s.wire := by
  simp only [step, hb]
  simp only [ne_eq, reduceCtorEq, not_false_eq_true, if_false, pump]
  unfold onRecord
  simp only [hb, ne_eq, not_true_eq_false, if_false]
  split
  · simp [err]
  · simp only [hctl]
    unfold onReqRecord
    rcases hopen with hn | ⟨q, hq, hc⟩
    · simp [hn, outside, code, err]
    · simp [hq, hc, outside, code, err]

/-- **(I5) RST_STREAM cannot overtake the last record of its request.** A RST_STREAM written to U is
a real RST_STREAM on the stream of an accepted request, and the request's last DATA record (END_STREAM,
ending in the pinned suffix) was written before it. (§5.3.1 second bullet; attack `h2-k-rst-before-final`.) -/
theorem rst_after_last_data {cfg : Cfg} {s : St} (hr : Reachable cfg s) :
    ∀ r ∈ s.wire, r.key.cls = .ctl .rstStream →
      r.key.truth = .rst r.key.stream ∧
      (∃ n, 1 ≤ n ∧ n ≤ s.requests ∧ r.key.stream = streamOf n) ∧
      ∃ d ∈ s.wire, d.key.cls = .data true ∧ d.key.owner ≠ 0 ∧ d.key.stream = r.key.stream ∧ d.key.seq < r.key.seq := by
  have h := hr.inv
  intro r hw hc
  have hok := (written_proven_released hr r hw).2.1
  refine ⟨?_, ?_, ?_⟩
  · unfold winOK at hok; rw [hc] at hok
    cases ht : r.key.truth <;> simp [ht] at hok; simp [hok]
  · have hk : r.key ∈ (view s).keys := List.mem_map.2 ⟨r, wire_sub_hist (v := view s) hw, rfl⟩
    exact (h.cls r.key hk).2.2 hc
  · have hk : r.key ∈ (view s).keys := List.mem_map.2 ⟨r, wire_sub_hist (v := view s) hw, rfl⟩
    obtain ⟨d, hd, h1, h2, h3, h4⟩ := h.rst r.key hk hc
    obtain ⟨x, hx, rfl⟩ := mem_keys hd
    refine ⟨x, ?_, h1, h2, h3, h4⟩
    simp [View.hist, view] at hx
    rcases hx with hx | hx
    · exact hx
    · exfalso
      have hs := h.sorted
      simp only [View.hist, view, List.pairwise_append] at hs
      have := hs.2.2 r (by simp [hw]) x hx
      exact absurd this.1 (by omega)

/-- **(I5, acceptance)** A declared RST_STREAM record is accepted only once all the records of the
request in flight are in (`RST_STREAM without a complete request in flight`). -/
theorem rst_only_when_complete {cfg : Cfg} {s : St} {inner : Nat} {truth : Frame}
    (hb : s.phase = .body) (hctl : s.nextCtl = some .rstStream)
    (hinc : s.req = none ∨ ∃ q, s.req = some q ∧ q.complete = false) :
    (step code cfg s (.record inner truth)).phase = .closed := by
  simp only [step, hb]
  simp only [ne_eq, reduceCtorEq, not_false_eq_true, if_false, pump]
  unfold onRecord
  simp only [hb, ne_eq, not_true_eq_false, if_false]
  split
  · simp [err]
  · simp only [hctl]
    unfold onCtlRecord
    split
    · simp [err]
    · rcases hinc with hn | ⟨q, hq, hc⟩
      · simp [hn, code, err]
      · simp [hq, hc, code, err]

/-- **(I6) Control records are bounded.** Over the connection S accepts at most
`16 + ⌊(now − head_written)/10 s⌋` control records, holds at most 16 queued, and the π_WIN batches it
asks for with no request in flight (proofs without a reservation) are no more than the control records
accepted (§12.6, §12.9; `CTL_BURST`, `CTL_REFILL`, `MAX_QUEUED_CTL`). -/
theorem ctl_bounds {cfg : Cfg} {s : St} (hr : Reachable cfg s) :
    s.ctlRecords ≤ 16 + (s.now - s.headAt) / 10 ∧
    (s.queue.filter (·.key.cls.isCtl)).length ≤ 16 ∧
    s.noReqBatches ≤ s.ctlRecords := by
  have h := hr.inv
  refine ⟨h.allow, ?_, ?_⟩
  · have := h.qctl; simp only [view, List.countP_map] at this
    rw [← List.countP_eq_length_filter]; exact this
  · have hb := h.batches
    have hc := h.ctlCount
    simp only [View.keys, List.countP_map] at hc
    have hle : (view s).hist.countP provenCtl ≤ (view s).hist.countP (fun r => r.key.cls.isCtl) := by
      apply List.countP_mono_left; intro x _ hx; simp [provenCtl] at hx; simp [hx.1]
    simp only [view] at hb hc hle ⊢
    cases hi : s.inflightNoReq
    · simp [hi] at hb; rw [hc]; exact Nat.le_trans hb hle
    · simp [hi] at hb
      have hf := (h.inflight (by simpa [view] using hi)).2
      have hlt := firstUnprovenCtl_lt _ hf
      simp only [View.hist, List.countP_append] at hb hc ⊢
      have : s.wire.reverse.countP provenCtl ≤ s.wire.reverse.countP (fun r => r.key.cls.isCtl) := by
        apply List.countP_mono_left; intro x _ hx; simp [provenCtl] at hx; simp [hx.1]
      simp only [view] at hlt
      rw [hc]; simp only [Function.comp_def] at *; omega

/-- The spec's figure: a connection of 3600 s carries at most 376 control records, hence at most
376 π_WIN proofs with no request (and no reservation) behind them (§12.6). -/
theorem ctl_bound_3600 {cfg : Cfg} {s : St} (hr : Reachable cfg s) (ht : s.now - s.headAt ≤ 3600) :
    s.noReqBatches ≤ 376 ∧ s.ctlRecords ≤ 376 := by
  obtain ⟨h1, _, h3⟩ := ctl_bounds hr
  have : (s.now - s.headAt) / 10 ≤ 360 := by omega
  omega

/-- **(I4/I8) Sequencing and ending.** At most `h2.max_requests` requests; at most 8 refusals in a
row on an open connection; an open connection with no request in flight (READY) has every accepted
request settled; a settled error head or refusal has closed the connection. -/
theorem lifecycle_bounds {cfg : Cfg} {s : St} (hr : Reachable cfg s) :
    s.requests ≤ cfg.maxRequests ∧
    (s.phase ≠ .closed → s.refusedRow ≤ 8) ∧
    (s.phase ≠ .closed → s.req = none → ∀ m, 1 ≤ m → m ≤ s.requests → m ∈ s.settled) ∧
    (s.errSettled = true → s.phase = .closed) ∧
    (∀ q, s.req = some q → q.n = s.requests ∧ ∀ m, 1 ≤ m → m < q.n → m ∈ s.settled) := by
  have h := hr.inv
  refine ⟨h.maxreq, h.refRow, h.setAll, h.errSet, fun q hq => ?_⟩
  have hc := h.cur q hq
  have e := hc.n_eq; simp only [view] at e
  exact ⟨e, fun m h1 h2 => h.setPrev q hq m h1 (by simp only [view]; omega)⟩

/-- **(Lifecycle, §3)** Before the head is written nothing of the client's reaches U and no request
exists; `head_written` is the only way into the phase where records and requests are taken. -/
theorem nothing_before_head {cfg : Cfg} {s : St} (hr : Reachable cfg s) (h1 : s.phase ≠ .body)
    (h2 : s.phase ≠ .closed) : s.wire = [] ∧ s.queue = [] ∧ s.requests = 0 ∧ s.req = none := by
  have := hr.inv.pre h1 h2
  exact ⟨this.1, this.2.1, this.2.2.2.1, this.2.2.2.2⟩

end Routstr.Session

namespace Routstr.Session

def honestOuts : List Out :=
  [.headWritten, .zkParams 1, .write 0,
   .requestOk 1 3, .zkParams 3, .write 1, .write 2, .write 3, .bodyReleased 1, .zkParams 0, .settled 1 true,
   .requestOk 2 5, .zkParams 3, .write 4, .write 5, .write 6, .bodyReleased 2, .zkParams 0, .settled 2 true]

/-- Non-vacuity: the honest run (head, SETTINGS ACK, `settings_seen`, two requests of HEADERS + 2 DATA,
proofs, release, `body_released`, disclosure, settlement) produces exactly the expected outputs and
stays open and READY. -/
theorem honest_run :
    (run code cfg0 init honest).outs.reverse = honestOuts ∧
    (run code cfg0 init honest).phase = .body ∧
    (run code cfg0 init honest).req = none ∧
    (run code cfg0 init honest).requests = 2 ∧
    (run code cfg0 init honest).settled = [2, 1] ∧
    (run code cfg0 init honest).wire.length = 7 := by decide

theorem honest_reachable : Reachable cfg0 (run code cfg0 init honest) := ⟨honest, rfl⟩

/-- A refusal that overtakes the π_WIN of the request's records: the client released all three
records, then disclosed the provider's refusal while their proof was still in flight (it is
deferred). When the proof's result arrives, the refusal goes first: none of the request's records is
written (the wire holds only the opening's SETTINGS ACK), no `body_released`, nothing left deferred.
Before 2026-12-08 `proof_done` pumped first and wrote all three records and `body_released` ahead of
the refusal. -/
def deferredRefusal : List Ev :=
  opening ++ [.request 1 300 20 false true, hdr 1, dat 1 200 false, dat 1 100 true, .release 1 3,
    .discloseReset 1 true, .proveWin]

theorem deferred_refusal_goes_first :
    (run code cfg0 init deferredRefusal).wire.length = 1 ∧
    Out.bodyReleased 1 ∉ (run code cfg0 init deferredRefusal).outs ∧
    (run code cfg0 init deferredRefusal).deferred.isNone = true := by decide

/-- Regression for 6a07038 (`prove_rest_first`): a `disclose_head` is deferred behind the π_WIN of a PING ACK,
and the client queues a second PING ACK meanwhile. When the first proof returns, S starts the second
PING ACK's π_WIN and keeps the disclosure waiting (the connection stays open); only when that proof
returns is the disclosure handled. Before 6a07038 (and in this model until then) it ended the connection
with "disclose_head while client records are unproven". -/
def deferredBehindCtl : List Ev :=
  opening ++ [.request 1 300 20 false true, hdr 1, dat 1 200 false, dat 1 100 true, .release 1 3, .proveWin,
    .ctl .pingAck, .record 18 .pingAck, .discloseHead 1 true,
    .ctl .pingAck, .record 18 .pingAck, .proveWin]

theorem deferred_waits_for_ctl_proof :
    (run code cfg0 init deferredBehindCtl).phase = .body ∧
    (run code cfg0 init deferredBehindCtl).deferred.isSome = true ∧
    (run code cfg0 init deferredBehindCtl).win.isRecords = true ∧
    (run code cfg0 init (deferredBehindCtl ++ [.proveWin])).phase = .body ∧
    (run code cfg0 init (deferredBehindCtl ++ [.proveWin])).deferred.isNone = true ∧
    (run code cfg0 init (deferredBehindCtl ++ [.proveWin])).win = .errorHead := by decide

/-! ## Necessity: drop one rule and the corresponding property fails on a concrete trace -/

/-- `h2-k-rst-reuse`: after request 1 settled, the client sends a HEADERS record for stream 5 with no
`request`. -/
def attackReuse : List Ev := opening ++ oneRequest 1 ++ [hdr 2, .proveWin]

theorem attackReuse_refused :
    (run code cfg0 init attackReuse).phase = .closed ∧ (run code cfg0 init attackReuse).wire.length = 4 := by
  decide

/-- Without the "record outside a request" check, the HEADERS of an unaccepted stream reaches U. -/
theorem attackReuse_without_check :
    let s := run { code with outsideRequest := false } cfg0 init attackReuse
    s.phase = .body ∧ s.requests = 1 ∧
    ∃ r ∈ s.wire, r.key.truth = .headers (streamOf 2) true ∧ ¬ (1 ≤ r.key.owner ∧ r.key.owner ≤ s.requests) := by
  refine ⟨by decide, by decide, ?_⟩
  exact ⟨(run { code with outsideRequest := false } cfg0 init attackReuse).wire.head!, by decide, by decide, by decide⟩

/-- `h2-k-rst-before-final`: RST_STREAM declared and sent between HEADERS and the body, release of the
HEADERS only. -/
def attackRstEarly : List Ev :=
  opening ++ [.request 1 300 20 false true, hdr 1, .ctl .rstStream, .record 14 (.rst 3),
              dat 1 200 false, dat 1 100 true, .release 1 1, .proveWin]

theorem attackRstEarly_refused : (run code cfg0 init attackRstEarly).phase = .closed ∧
    (run code cfg0 init attackRstEarly).wire.length = 1 := by decide

/-- Without the completeness check on RST_STREAM, the reset reaches U before the request's last DATA
record: the provider sees a cancelled stream whose body it never got (and the credential reference is
free for the next stream). -/
theorem attackRstEarly_without_check :
    let s := run { code with rstAfterComplete := false } cfg0 init attackRstEarly
    (∃ r ∈ s.wire, r.key.cls = .ctl .rstStream) ∧ ¬ ∃ d ∈ s.wire, d.key.cls = .data true := by
  refine ⟨⟨(run { code with rstAfterComplete := false } cfg0 init attackRstEarly).wire.head!, by decide, by decide⟩,
    by decide⟩

/-- A body proven in two batches (one record per π_WIN): without the whole-request rule the HEADERS
goes out while the DATA records are still unproven. -/
def cfg1 : Cfg := { cfg0 with batchMax := 1 }
def partialRun : List Ev := opening ++ [.request 1 300 20 false true, hdr 1, dat 1 200 false, dat 1 100 true,
  .release 1 3, .proveWin]

theorem partial_held : (run code cfg1 init partialRun).wire.length = 1 ∧
    (run code cfg1 init partialRun).phase = .body := by decide

theorem partial_without_rule :
    let s := run { code with wholeRequest := false } cfg1 init partialRun
    (∃ r ∈ s.wire, r.key.owner = 1) ∧ ∃ r ∈ s.queue, r.key.owner = 1 ∧ r.proven = false := by
  refine ⟨⟨(run { code with wholeRequest := false } cfg1 init partialRun).wire.head!, by decide, by decide⟩,
    ⟨(run { code with wholeRequest := false } cfg1 init partialRun).queue.head!, by decide, by decide, by decide⟩⟩

/-- 17 PING ACKs (plus the first SETTINGS ACK) at time 0: the code ends the connection at the 17th
control record; without the allowance S accepts 18 and verifies a proof for each. -/
def pingFlood : List Ev := opening ++ (List.replicate 17 [.ctl .pingAck, .record 18 .pingAck, .proveWin]).flatten

set_option maxRecDepth 20000 in
theorem pingFlood_refused : (run code cfg0 init pingFlood).phase = .closed ∧
    (run code cfg0 init pingFlood).ctlRecords = 16 := by decide

set_option maxRecDepth 20000 in
theorem pingFlood_without_allowance :
    let s := run { code with ctlAllowance := false } cfg0 init pingFlood
    s.phase = .body ∧ s.ctlRecords = 18 ∧ s.noReqBatches = 18 ∧ ¬ s.ctlRecords ≤ 16 + (s.now - s.headAt) / 10 := by
  decide

/-- `h2-k-ctl-headers`: a declared PING ACK whose record carries a HEADERS frame. Its π_WIN cannot
verify (soundness), the connection ends, nothing is written. -/
def attackCtlHeaders : List Ev := opening ++ [.ctl .pingAck, .record 18 (.headers 3 true), .proveWin]

theorem attackCtlHeaders_refused : (run code cfg0 init attackCtlHeaders).phase = .closed ∧
    (run code cfg0 init attackCtlHeaders).wire.length = 1 := by decide

/-- The check `h2-k-ctl-headers` relies on is the π_WIN of the control record (its frame header and last
byte, `winOK`). A π_WIN that verified a false statement (soundness removed, `onProveWin` without
`batchOK`) lets the HEADERS frame in a PING ACK's record reach U, with no accepted request behind it. -/
def stepNoWinCheck (cfg : Cfg) (s : St) (e : Ev) : St :=
  match e with
  | .proveWin =>
    if s.phase = .closed then s
    else match s.win with
      | .records c => pump code cfg { s with queue := markProven c s.queue, win := .none, inflightNoReq := false }
      | _ => step code cfg s e
  | _ => step code cfg s e

def runNoWinCheck (cfg : Cfg) (s : St) : List Ev → St
  | [] => s
  | e :: es => runNoWinCheck cfg (stepNoWinCheck cfg s e) es

theorem attackCtlHeaders_without_check :
    let s := runNoWinCheck cfg0 init attackCtlHeaders
    s.phase = .body ∧ ∃ r ∈ s.wire, r.key.truth = .headers 3 true ∧ r.key.owner = 0 := by
  refine ⟨by decide, ⟨(runNoWinCheck cfg0 init attackCtlHeaders).wire.head!, by decide, by decide, by decide⟩⟩

end Routstr.Session

namespace Routstr.Session.H11

inductive Ph | opened | armed | handshake | awaitHead | body | closed
  deriving Repr, DecidableEq, Inhabited

/-- A body record: its content length as S counts it (`payload − 17`) and whether its plaintext really
is the pinned suffix alone followed by `0x17` (what the one-window π_WIN checks). -/
structure Rec11 where
  content : Nat
  suffixOnly : Bool
  deriving Repr, DecidableEq, Inhabited

/-- What U receives: the head N writes (with the credential), relayed body records, the final record. -/
inductive W | head | body (content : Nat) | final (content : Nat) (suffixOnly : Bool)
  deriving Repr, DecidableEq, Inhabited

def W.content : W → Nat | .head => 0 | .body c => c | .final c _ => c
def W.isHead : W → Bool | .head => true | _ => false
def W.isFinal : W → Bool | .final _ _ => true | _ => false

@[simp] theorem W.isHead_head : W.head.isHead = true := rfl
@[simp] theorem W.isHead_body (c : Nat) : (W.body c).isHead = false := rfl
@[simp] theorem W.isHead_final (c : Nat) (b : Bool) : (W.final c b).isHead = false := rfl
@[simp] theorem W.isFinal_head : W.head.isFinal = false := rfl
@[simp] theorem W.isFinal_body (c : Nat) : (W.body c).isFinal = false := rfl
@[simp] theorem W.isFinal_final (c : Nat) (b : Bool) : (W.final c b).isFinal = true := rfl
@[simp] theorem W.content_head : W.head.content = 0 := rfl
@[simp] theorem W.content_body (c : Nat) : (W.body c).content = c := rfl
@[simp] theorem W.content_final (c : Nat) (b : Bool) : (W.final c b).content = c := rfl

structure Rules11 where
  lenCheck : Bool := true
  deriving Repr

def code11 : Rules11 := {}

structure St11 where
  phase : Ph := .opened
  req1 : Bool := false
  accepted : Nat := 0
  bodyLen : Nat := 0
  suffixLen : Nat := 0
  bodyBytes : Nat := 0
  bodyRecords : Nat := 0
  early : List Rec11 := []
  held : Option Rec11 := none
  winRequested : Bool := false
  released : Bool := false
  wire : List W := []
  outs : List Out := []
  deriving Repr, Inhabited

inductive Ev11
  | request (n bodyLen suffixLen : Nat) (termsOk : Bool)
  | prep | clientHello | hsVerified | headWritten
  | record (content : Nat) (suffixOnly : Bool)
  | proveWin | proofFail | upstreamClose | settle
  deriving Repr, Inhabited

def err (s : St11) (w : String) : St11 := { s with phase := .closed, outs := .error w :: s.outs }

/-- `request_11` (main.rs) and the loop that admits it before the ClientHello. -/
def onRequest (maxBody : Nat) (s : St11) (n bl sl : Nat) (ok : Bool) : St11 :=
  if !(s.phase == .opened || s.phase == .armed) then err s "framing 1.1: a request after the ClientHello"
  else if s.req1 then err s "framing 1.1 carries exactly one request"
  else if n ≠ 1 then err s "request number, expected 1"
  else if !ok || decide (bl ≤ sl) || decide (bl > maxBody) then { s with outs := .requestRefused n :: s.outs }
  else { s with req1 := true, accepted := s.accepted + 1, bodyLen := bl, suffixLen := sl,
                outs := .requestOk 1 0 :: s.outs }

/-- `relay_body` (main.rs) for one record. -/
def relay (R : Rules11) (s : St11) (r : Rec11) : St11 :=
  if s.phase ≠ .body then s
  else if r.content = 0 then err s "unexpected body record"
  else if R.lenCheck && decide (s.bodyBytes + r.content > s.bodyLen) then err s "client body exceeds declared length"
  else
    let s := { s with bodyBytes := s.bodyBytes + r.content, bodyRecords := s.bodyRecords + 1 }
    if s.bodyRecords > maxRecords s.bodyLen then err s "the request body arrives in too many records"
    else if s.bodyBytes = s.bodyLen then
      if r.content ≠ s.suffixLen then err s "the final body record must be the pinned suffix alone"
      else { s with held := some r }
    else { s with wire := .body r.content :: s.wire }

def relayAll (R : Rules11) : List Rec11 → St11 → St11
  | [], s => s
  | r :: rs, s => relayAll R rs (relay R s r)

/-- `final_record_params`: once the final record is held, ask for its π_WIN (one window). -/
def finalParams (s : St11) : St11 :=
  if s.phase = .body && s.held.isSome && !s.winRequested then
    { s with winRequested := true, outs := .zkParams 1 :: s.outs }
  else s

def step11 (R : Rules11) (maxBody : Nat) (s : St11) (e : Ev11) : St11 :=
  if s.phase = .closed then s else
  finalParams <| match e with
  | .request n bl sl ok => onRequest maxBody s n bl sl ok
  | .prep => if s.phase = .opened then { s with phase := .armed } else err s "prep out of order"
  | .clientHello =>
      if s.phase = .armed && s.req1 then { s with phase := .handshake }
      else err s "framing 1.1: a record before request_ok"
  | .hsVerified => if s.phase = .handshake then { s with phase := .awaitHead } else err s "out of order"
  | .headWritten =>
      if s.phase = .awaitHead then
        relayAll R s.early { s with phase := .body, wire := [.head], early := [], outs := .headWritten :: s.outs }
      else err s "head out of order"
  | .record c so =>
      if s.phase = .awaitHead then { s with early := s.early ++ [⟨c, so⟩] }
      else if s.phase = .body then relay R s ⟨c, so⟩
      else err s "unexpected client record"
  | .proveWin =>
      if s.released then err s "π_WIN verified with nothing waiting for it"
      else match s.held with
        | none => err s "π_WIN verified but no held body record"
        | some r =>
          if !s.winRequested then err s "no π_WIN parameters"
          else if !r.suffixOnly then err s "π_WIN does not verify (a false statement)"
          else { s with wire := .final r.content true :: s.wire, held := none, released := true,
                        outs := .bodyReleased 1 :: s.outs }
  | .proofFail => err s "proof failed"
  | .upstreamClose => { s with phase := .closed, outs := .closed "upstream" :: s.outs }
  | .settle => if s.released then { s with phase := .closed, outs := .closed "done" :: s.outs }
               else err s "settlement before release"

def run11 (R : Rules11) (maxBody : Nat) (s : St11) : List Ev11 → St11
  | [] => s
  | e :: es => run11 R maxBody (step11 R maxBody s e) es

def heldContent (s : St11) : Nat := match s.held with | none => 0 | some r => r.content
def heldCount (s : St11) : Nat := match s.held with | none => 0 | some _ => 1

structure Inv11 (s : St11) : Prop where
  acc : s.accepted ≤ 1
  accReq : s.accepted = 1 ↔ s.req1 = true
  headLast : s.wire = [] ∨ ∃ bs, s.wire = bs ++ [W.head] ∧ ∀ x ∈ bs, x.isHead = false
  pre : s.phase ≠ .body → s.phase ≠ .closed → s.wire = [] ∧ s.bodyBytes = 0 ∧ s.bodyRecords = 0 ∧ s.held = none
  earlyOnly : s.phase ≠ .awaitHead → s.phase ≠ .closed → s.early = []
  bodyReq : s.phase ≠ .opened → s.phase ≠ .armed → s.phase ≠ .closed → s.req1 = true
  bodyWire : s.phase = .body → s.wire ≠ []
  bytes : (s.phase ≠ .closed → (s.wire.map W.content).sum + heldContent s = s.bodyBytes ∧ s.bodyBytes ≤ s.bodyLen) ∧
          (s.wire.map W.content).sum + heldContent s ≤ s.bodyLen
  recs : (s.phase ≠ .closed → s.wire.countP (fun w => !w.isHead) + heldCount s = s.bodyRecords ∧
            s.bodyRecords ≤ maxRecords s.bodyLen) ∧
         s.wire.countP (fun w => !w.isHead) + heldCount s ≤ maxRecords s.bodyLen
  finalTop : ∀ w rest, s.wire = w :: rest → ∀ x ∈ rest, x.isFinal = false
  finalOk : ∀ c so, W.final c so ∈ s.wire → so = true ∧ c = s.suffixLen
  finalDone : (∃ x ∈ s.wire, x.isFinal = true) →
    (s.phase ≠ .closed → s.bodyBytes = s.bodyLen) ∧ s.held = none ∧ s.released = true
  heldOk : ∀ r, s.held = some r → r.content = s.suffixLen ∧ (s.phase ≠ .closed → s.bodyBytes = s.bodyLen) ∧
    s.released = false
  relOk : s.released = true → ∃ x ∈ s.wire, x.isFinal = true


theorem inv11_err_counts {s : St11} (w : String) (a b : Nat) (h : Inv11 s) :
    Inv11 (err { s with bodyBytes := a, bodyRecords := b } w) :=
  { h with pre := by simp [err], earlyOnly := by simp [err], bodyReq := by simp [err], bodyWire := by simp [err]
           bytes := ⟨by simp [err], h.bytes.2⟩, recs := ⟨by simp [err], h.recs.2⟩
           finalDone := fun hx => ⟨by simp [err], (h.finalDone hx).2⟩
           heldOk := fun r hr => ⟨(h.heldOk r hr).1, by simp [err], (h.heldOk r hr).2.2⟩ }

theorem inv11_err {s : St11} (w : String) (h : Inv11 s) : Inv11 (err s w) :=
  inv11_err_counts w s.bodyBytes s.bodyRecords h

theorem inv11_init : Inv11 ({} : St11) where
  acc := by simp
  accReq := by simp
  headLast := by simp
  pre := by simp
  earlyOnly := by simp
  bodyReq := by simp
  bodyWire := by simp
  bytes := by simp [heldContent]
  recs := by simp [heldCount, maxRecords]
  finalTop := by simp
  finalOk := by simp
  finalDone := by simp
  heldOk := by simp
  relOk := by simp

theorem no_final_of_held {s : St11} (h : Inv11 s) {r : Rec11} (hr : s.held = some r) :
    ¬ ∃ x ∈ s.wire, x.isFinal = true := by
  intro hx; have := (h.finalDone hx).2.1; rw [hr] at this; cases this

theorem inv11_relay {s : St11} (r : Rec11) (h : Inv11 s) : Inv11 (relay code11 s r) := by
  unfold relay
  split; · exact h
  rename_i hb; simp at hb
  have hcl : s.phase ≠ .closed := by simp [hb]
  split; · exact inv11_err _ h
  rename_i hc0
  split; · exact inv11_err _ h
  rename_i hlen; simp [code11] at hlen
  dsimp only
  split; · exact inv11_err_counts _ _ _ h
  rename_i hmax; simp at hmax
  have hby := h.bytes.1 hcl; have hrc := h.recs.1 hcl
  have hnofin : ¬ ∃ x ∈ s.wire, x.isFinal = true := by
    intro hx; have := (h.finalDone hx).1 hcl; omega
  have hheld : s.held = none := by
    cases hh : s.held with
    | none => rfl
    | some r' => have := (h.heldOk r' hh).2.1 hcl; omega
  have hrel : s.released = false := by
    cases hr : s.released
    · rfl
    · exact absurd (h.relOk hr) hnofin
  simp only [heldContent, heldCount, hheld] at hby hrc
  split
  · split; · exact inv11_err_counts _ _ _ h
    rename_i heq hsuf; simp at hsuf heq
    exact { h with
      pre := by simp [hb]
      earlyOnly := by simp [hb]; exact h.earlyOnly (by simp [hb]) (by simp [hb])
      bodyReq := by intro _ _ _; exact h.bodyReq (by simp [hb]) (by simp [hb]) (by simp [hb])
      bodyWire := fun _ => h.bodyWire hb
      bytes := by simp [heldContent]; omega
      recs := by simp [heldCount]; omega
      finalDone := fun hx => absurd hx hnofin
      heldOk := by intro r' hr'; simp at hr'; subst hr'; simp; exact ⟨hsuf, by omega, hrel⟩
      relOk := by intro hr; rw [hrel] at hr; cases hr }
  · have hw := h.bodyWire hb
    exact { h with
      headLast := by
        rcases h.headLast with h1 | ⟨bs, h1, h2⟩
        · exact absurd h1 hw
        · right; refine ⟨W.body r.content :: bs, by simp [h1], ?_⟩
          intro x hx; simp at hx; rcases hx with rfl | hx; rfl; exact h2 x hx
      pre := by simp [hb]
      earlyOnly := by simp [hb]; exact h.earlyOnly (by simp [hb]) (by simp [hb])
      bodyReq := by intro _ _ _; exact h.bodyReq (by simp [hb]) (by simp [hb]) (by simp [hb])
      bodyWire := by simp
      bytes := by simp [heldContent, hheld, W.content]; omega
      recs := by simp [heldCount, hheld, List.countP_cons]; omega
      finalTop := by
        intro w rest he x hx; simp at he; obtain ⟨_, rfl⟩ := he
        cases hf : x.isFinal
        · rfl
        · exact absurd ⟨x, hx, hf⟩ hnofin
      finalOk := by intro c so hm; simp at hm; exact h.finalOk c so hm
      finalDone := by
        intro ⟨x, hx, hf⟩; simp at hx
        rcases hx with rfl | hx
        · simp [W.isFinal] at hf
        · exact absurd ⟨x, hx, hf⟩ hnofin
      heldOk := by intro r' hr'; rw [hheld] at hr'; cases hr'
      relOk := by intro hr; rw [hrel] at hr; cases hr }

theorem inv11_relayAll : ∀ (l : List Rec11) (s : St11), Inv11 s → Inv11 (relayAll code11 l s)
  | [], _, h => h
  | r :: rs, s, h => inv11_relayAll rs _ (inv11_relay r h)

theorem inv11_finalParams {s : St11} (h : Inv11 s) : Inv11 (finalParams s) := by
  unfold finalParams; split
  · exact { h with }
  · exact h

theorem inv11_pre_phase {s : St11} (h : Inv11 s) (p : Ph) (h1 : s.phase ≠ .body) (h2 : s.phase ≠ .closed)
    (hp1 : p ≠ .body) (hp2 : p ≠ .closed) (hearly : p ≠ .awaitHead → s.early = [])
    (hreq : p ≠ .opened → p ≠ .armed → s.req1 = true) : Inv11 { s with phase := p } :=
  { h with
    pre := fun _ _ => h.pre h1 h2
    earlyOnly := fun h3 _ => hearly h3
    bodyReq := fun a b _ => hreq a b
    bodyWire := fun hb => absurd hb hp1
    bytes := ⟨fun _ => h.bytes.1 h2, h.bytes.2⟩
    recs := ⟨fun _ => h.recs.1 h2, h.recs.2⟩
    finalDone := fun hx => ⟨fun _ => (h.finalDone hx).1 h2, (h.finalDone hx).2⟩
    heldOk := fun r hr => ⟨(h.heldOk r hr).1, fun _ => (h.heldOk r hr).2.1 h2, (h.heldOk r hr).2.2⟩ }

theorem inv11_step {maxBody : Nat} {s : St11} (e : Ev11) (h : Inv11 s) : Inv11 (step11 code11 maxBody s e) := by
  unfold step11
  split; · exact h
  rename_i hcl
  apply inv11_finalParams
  have hrel0 : s.phase ≠ .body → s.released = false := by
    intro hb
    cases hr : s.released
    · rfl
    · obtain ⟨x, hx, _⟩ := h.relOk hr; rw [(h.pre hb hcl).1] at hx; cases hx
  cases e with
  | request n bl sl ok =>
    simp only; unfold onRequest
    split; · exact inv11_err _ h
    rename_i hph; simp at hph
    have hb : s.phase ≠ .body := by
      by_cases h1 : s.phase = .opened
      · simp [h1]
      · simp [hph h1]
    obtain ⟨hw, hby, hrc, hheld⟩ := h.pre hb hcl
    split; · exact inv11_err _ h
    rename_i hr1; simp at hr1
    split; · exact inv11_err _ h
    split
    · exact { h with }
    · have hacc : s.accepted = 0 := by
        have := h.acc; have := h.accReq
        cases hacc : s.accepted with
        | zero => rfl
        | succ k => exfalso; have : s.accepted = 1 := by omega
                    exact absurd (h.accReq.1 this) (by simp [hr1])
      exact { h with
        acc := by simp; omega
        accReq := by simp; omega
        pre := by intro _ _; exact ⟨hw, hby, hrc, hheld⟩
        bodyReq := by intro _ _ _; rfl
        bytes := by simp [heldContent, hheld, hw, hby]
        recs := by simp [heldCount, hheld, hw, hrc, maxRecords]
        finalDone := by simp [hw]
        finalOk := by simp [hw]
        heldOk := by simp [hheld]
        relOk := by intro hr; rw [hrel0 hb] at hr; cases hr }
  | prep =>
    simp only; split
    · rename_i hp
      exact inv11_pre_phase h .armed (by simp [hp]) hcl (by simp) (by simp)
        (fun _ => h.earlyOnly (by simp [hp]) hcl) (by simp)
    · exact inv11_err _ h
  | clientHello =>
    simp only; split
    · rename_i hp; simp at hp
      exact inv11_pre_phase h .handshake (by simp [hp]) hcl (by simp) (by simp)
        (fun _ => h.earlyOnly (by simp [hp]) hcl) (fun _ _ => hp.2)
    · exact inv11_err _ h
  | hsVerified =>
    simp only; split
    · rename_i hp
      exact inv11_pre_phase h .awaitHead (by simp [hp]) hcl (by simp) (by simp)
        (fun h3 => absurd rfl h3) (fun _ _ => h.bodyReq (by simp [hp]) (by simp [hp]) (by simp [hp]))
    · exact inv11_err _ h
  | headWritten =>
    simp only; split
    · rename_i hp
      obtain ⟨hw, hby, hrc, hheld⟩ := h.pre (by simp [hp]) hcl
      apply inv11_relayAll
      exact { h with
        headLast := Or.inr ⟨[], by simp, by simp⟩
        pre := by simp
        earlyOnly := by simp
        bodyReq := by intro _ _ _; exact h.bodyReq (by simp [hp]) (by simp [hp]) (by simp [hp])
        bodyWire := by simp
        bytes := by simp [heldContent, hheld, hby, W.content]
        recs := by simp [heldCount, hheld, hrc, W.isHead, maxRecords]
        finalTop := by intro w rest he; simp at he; obtain ⟨_, rfl⟩ := he; simp
        finalOk := by simp
        finalDone := by simp [W.isFinal]
        heldOk := by simp [hheld]
        relOk := by intro hr; rw [hrel0 (by simp [hp])] at hr; cases hr }
    · exact inv11_err _ h
  | record c so =>
    simp only; split
    · rename_i hp
      exact { h with earlyOnly := by simp [hp], pre := h.pre, bodyReq := h.bodyReq, bodyWire := h.bodyWire }
    · split
      · exact inv11_relay _ h
      · exact inv11_err _ h
  | proveWin =>
    simp only
    split; · exact inv11_err _ h
    rename_i hrel; simp at hrel
    split
    · exact inv11_err _ h
    · rename_i r hheld
      split; · exact inv11_err _ h
      split; · exact inv11_err _ h
      rename_i hso; simp at hso
      have hb : s.phase = .body := by
        by_cases hne : s.phase = .body
        · exact hne
        · have := (h.pre hne hcl).2.2.2; rw [hheld] at this; cases this
      obtain ⟨hc, hbb, _⟩ := h.heldOk r hheld
      have hbb := hbb hcl
      have hnofin := no_final_of_held h hheld
      have hby := h.bytes.1 hcl; have hrc := h.recs.1 hcl
      simp only [heldContent, heldCount, hheld] at hby hrc
      have hw := h.bodyWire hb
      exact { h with
        headLast := by
          rcases h.headLast with h1 | ⟨bs, h1, h2⟩
          · exact absurd h1 hw
          · right; refine ⟨W.final r.content true :: bs, by simp [h1], ?_⟩
            intro x hx; simp at hx; rcases hx with rfl | hx; rfl; exact h2 x hx
        pre := by simp [hb]
        earlyOnly := by simp [hb]; exact h.earlyOnly (by simp [hb]) (by simp [hb])
        bodyReq := by intro _ _ _; exact h.bodyReq (by simp [hb]) (by simp [hb]) (by simp [hb])
        bodyWire := by simp
        bytes := by simp [heldContent, W.content]; omega
        recs := by simp [heldCount, List.countP_cons]; omega
        finalTop := by
          intro w rest he x hx; simp at he; obtain ⟨_, rfl⟩ := he
          cases hf : x.isFinal
          · rfl
          · exact absurd ⟨x, hx, hf⟩ hnofin
        finalOk := by
          intro c so hm; simp at hm
          rcases hm with ⟨rfl, rfl⟩ | hm
          · exact ⟨rfl, hc⟩
          · exact h.finalOk c so hm
        finalDone := by intro _; exact ⟨fun _ => hbb, rfl, rfl⟩
        heldOk := by simp
        relOk := by intro _; exact ⟨W.final r.content true, by simp, rfl⟩ }
  | proofFail => exact inv11_err _ h
  | upstreamClose => exact inv11_err "upstream" h |> fun h' => { h' with }
  | settle =>
    simp only; split
    · exact inv11_err "done" h |> fun h' => { h' with }
    · exact inv11_err _ h

theorem inv11_run {maxBody : Nat} : ∀ (evs : List Ev11) (s : St11), Inv11 s → Inv11 (run11 code11 maxBody s evs)
  | [], _, h => h
  | e :: es, s, h => inv11_run es _ (inv11_step e h)

/-- **(I7) Framing "1.1".** In every reachable state: at most one request was accepted; the body
arrives in at most `3 + body_len/4096` records; the content written to U never exceeds `body_len`;
U receives the head first; a final record reaches U only after its one-window π_WIN verified (so it
is the pinned suffix alone, of the suffix's length), and nothing is written after it. (§6, §12.7,
§5.3.1 "Framing 1.1"; `request_11`, `relay_body`, `final_record_params` in main.rs.) -/
theorem framing11_safe (maxBody : Nat) (evs : List Ev11) :
    let s := run11 code11 maxBody {} evs
    s.accepted ≤ 1 ∧
    s.wire.countP (fun w => !w.isHead) ≤ maxRecords s.bodyLen ∧
    (s.wire.map W.content).sum ≤ s.bodyLen ∧
    (s.wire = [] ∨ ∃ bs, s.wire = bs ++ [W.head] ∧ ∀ x ∈ bs, x.isHead = false) ∧
    (∀ c so, W.final c so ∈ s.wire → so = true ∧ c = s.suffixLen) ∧
    (∀ w rest, s.wire = w :: rest → ∀ x ∈ rest, x.isFinal = false) := by
  have h := inv11_run (maxBody := maxBody) evs {} inv11_init
  refine ⟨h.acc, by have := h.recs.2; omega, ?_, h.headLast, h.finalOk, h.finalTop⟩
  have := h.bytes.2; omega

/-! Non-vacuity and necessity for framing "1.1". -/

def honest11 : List Ev11 :=
  [.request 1 300 20 true, .prep, .clientHello, .hsVerified, .record 200 false, .headWritten,
   .record 80 false, .record 20 true, .proveWin, .settle]

theorem honest11_run :
    (run11 code11 8388608 {} honest11).wire = [.final 20 true, .body 80, .body 200, .head] ∧
    (run11 code11 8388608 {} honest11).outs.reverse =
      [.requestOk 1 0, .headWritten, .zkParams 1, .bodyReleased 1, .closed "done"] := by decide

/-- `h11-k-extra-record`: one more record after the proven final one. Refused by the code. -/
def extra11 : List Ev11 :=
  [.request 1 8192 20 true, .prep, .clientHello, .hsVerified, .headWritten,
   .record 8000 false, .record 172 false, .record 20 true, .proveWin, .record 30 false]

theorem extra11_refused : (run11 code11 8388608 {} extra11).phase = .closed ∧
    (run11 code11 8388608 {} extra11).wire.length = 4 := by decide

/-- Without the declared-length check the extra record reaches U after the final record (a second
request smuggled past `Content-Length`). -/
theorem extra11_without_check :
    let s := run11 { lenCheck := false } 8388608 {} extra11
    s.wire.head? = some (.body 30) ∧ W.final 20 true ∈ s.wire.tail := by decide

/-- A second `request` on a framing-"1.1" connection is a protocol error. -/
theorem second_request11 :
    (run11 code11 8388608 {} [.request 1 300 20 true, .request 1 300 20 true]).phase = .closed ∧
    (run11 code11 8388608 {} [.request 1 300 20 false, .request 1 300 20 true]).accepted = 1 := by decide

end Routstr.Session.H11

namespace Routstr.Session

theorem writeOne_req_none {R : Rules} {s s' : St} (hn : s.req = none) (hw : writeOne R s = some s') :
    s'.req = none := by
  unfold writeOne at hw
  split at hw
  · cases hw
  · split at hw
    · cases hw
    split at hw
    · cases hw; exact hn
    · split at hw
      · cases hw
      · rename_i heq; rw [hn] at heq; cases heq

theorem flush_req_none {R : Rules} : ∀ (k : Nat) (s : St), s.req = none →
    (flush R k s).req = none ∧ (flush R k s).phase = s.phase
  | 0, _, h => ⟨h, rfl⟩
  | k + 1, s, h => by
    unfold flush; split
    · exact ⟨h, rfl⟩
    · rename_i s' hw
      have := flush_req_none (R := R) k s' (writeOne_req_none h hw)
      exact ⟨this.1, by rw [this.2, writeOne_phase hw]⟩

theorem nextBatch_req_phase {cfg : Cfg} (s : St) :
    (nextBatch cfg s).req = s.req ∧ (nextBatch cfg s).phase = s.phase := by
  unfold nextBatch; dsimp only
  by_cases h1 : (!s.win.isNone) = true
  · simp [h1]
  by_cases h2 : s.req.any (!·.complete) = true
  · simp [h1, h2]
  by_cases h3 : s.queue.countP (fun x => !x.proven) = 0
  · simp [h1, h2, h3]
  · simp [h1, h2, h3]

theorem pump_req_none {R : Rules} {cfg : Cfg} {s : St} (hn : s.req = none) :
    (pump R cfg s).req = none ∧ (pump R cfg s).phase = s.phase := by
  unfold pump; split
  · exact ⟨hn, rfl⟩
  · have := flush_req_none (R := R) s.queue.length s hn
    rw [(nextBatch_req_phase _).1, (nextBatch_req_phase _).2]; exact this

theorem writeOne_refusedRow {R : Rules} {s s' : St} (hw : writeOne R s = some s') : s'.refusedRow = s.refusedRow := by
  unfold writeOne at hw
  repeat' (first | (split at hw) | (cases hw; rfl) | cases hw)

theorem flush_refusedRow {R : Rules} : ∀ (k : Nat) (s : St), (flush R k s).refusedRow = s.refusedRow
  | 0, _ => rfl
  | k + 1, s => by
    unfold flush; split
    · rfl
    · rename_i s' hw; rw [flush_refusedRow k s', writeOne_refusedRow hw]

theorem nextBatch_refusedRow {cfg : Cfg} (s : St) : (nextBatch cfg s).refusedRow = s.refusedRow := by
  unfold nextBatch; dsimp only
  by_cases h1 : (!s.win.isNone) = true
  · simp [h1]
  by_cases h2 : s.req.any (!·.complete) = true
  · simp [h1, h2]
  by_cases h3 : s.queue.countP (fun x => !x.proven) = 0
  · simp [h1, h2, h3]
  · simp [h1, h2, h3]

theorem pump_refusedRow {R : Rules} {cfg : Cfg} (s : St) : (pump R cfg s).refusedRow = s.refusedRow := by
  unfold pump; split
  · rfl
  · rw [nextBatch_refusedRow, flush_refusedRow]

/-- **(I4) A refused request leaves the connection READY and does not use up its number**; the ninth
refusal in a row ends the connection (§3.3, §12.4, §12.9; `MAX_REFUSED_IN_A_ROW` in confidential_ws.py). -/
theorem refused_request {cfg : Cfg} {s : St} {bl sl : Nat} {im : Bool}
    (hb : s.phase = .body) (hreq : s.req = none) (htcp : s.tcpClosed = false) (hss : s.settingsSeen = true)
    (hmax : s.requests + 1 ≤ cfg.maxRequests) :
    let s' := step code cfg s (.request (s.requests + 1) bl sl im false)
    s'.req = none ∧ s'.requests = s.requests ∧ s'.refusedRow = s.refusedRow + 1 ∧
      (s'.phase = .body ↔ s.refusedRow < 8) := by
  have hreq' : s.req.isSome = false := by simp [hreq]
  have hon : onRequest cfg s (s.requests + 1) bl sl im false =
      (let s1 := { s with refusedRow := s.refusedRow + 1, outs := .requestRefused (s.requests + 1) :: s.outs }
       if s1.refusedRow > 8 then err s1 "more than 8 refused requests in a row" else s1) := by
    unfold onRequest
    rw [if_neg (by simp [hb]), if_neg (by simp [hreq']), if_neg (by simp [htcp]), if_neg (by simp),
      if_neg (by simp [hss]), if_neg (by omega), if_pos (by simp)]
  simp only [step, hb]
  simp only [reduceCtorEq, if_false]
  rw [hon]
  dsimp only
  by_cases h8 : s.refusedRow + 1 > 8
  · rw [if_pos h8]; simp [pump, err]; exact ⟨hreq, by omega⟩
  · rw [if_neg h8]
    have := pump_req_none (R := code) (cfg := cfg)
      (s := { s with refusedRow := s.refusedRow + 1, outs := .requestRefused (s.requests + 1) :: s.outs }) hreq
    refine ⟨this.1, by rw [pump_requests], ?_, ?_⟩
    · rw [pump_refusedRow]
    · rw [this.2, hb]; simp; omega

end Routstr.Session

