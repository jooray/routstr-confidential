---------------------------- MODULE H2Records ----------------------------
(***************************************************************************)
(* The sidecar's framing-"2" record path after head_written (protocol v3,  *)
(* PROTOCOL-V3.md §5.1-§5.4, §12.6-§12.8), as crypto/relay/src/            *)
(* h2_session.rs implements it:                                            *)
(*                                                                         *)
(*   request acceptance (on_request), client records and control records   *)
(*   (client_bytes, on_ctl), the FIFO queue, π_WIN batches (next_batch,    *)
(*   proof_done), release (on_release), the write loop (flush), the        *)
(*   disclosures (on_disclose, on_disclose_head, on_disclose_reset,        *)
(*   on_accept), their deferral behind a records π_WIN (main.rs            *)
(*   handle_control / run_deferred), the provider's close                  *)
(*   (tcp_closed) and settle.                                              *)
(*                                                                         *)
(* One session task handles one message at a time, and `pump` (flush, then *)
(* next_batch) runs to completion inside the handler. The model keeps that *)
(* atomicity with `pc`: while pc = "flush" only the pump's steps run. The  *)
(* provider does not wait for it: with InFlight, what it sends, and its    *)
(* close, may come while the pump writes, and wait in `inq` until the      *)
(* session task reads them (evt_rx).                                       *)
(*                                                                         *)
(* Abstractions. Bytes and crypto are gone: a record is its kind, its      *)
(* request and whether a π_WIN verified it. A disclosure carries the       *)
(* server record it names; π_WIN/π_C3S soundness is assumed, so a client   *)
(* can only disclose what the provider sent. Time is not modelled (the     *)
(* GOAWAY window rules are functions in ../Routstr/Money.lean): a GOAWAY   *)
(* here refuses exactly the streams above its last-stream-id, whenever it  *)
(* arrived, so the model accepts more GOAWAYs than the sidecar.            *)
(*                                                                         *)
(* Two client models: Honest = FALSE, any message in any order (safety);   *)
(* Honest = TRUE, a client that follows the protocol, for the invariant    *)
(* that the sidecar never ends an honest client's connection with error.   *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    MaxReq,         \* h2.max_requests (scaled)
    MaxData,        \* DATA records a request body may take
    MaxCtl,         \* control records over the connection's life (CTL_BURST, no refill)
    MaxSrv,         \* server application records the provider may send
    Honest,         \* TRUE: protocol-following client
    HonestWaitsBeforeHead,   \* the honest client waits for its records' proofs before disclose_head
    HonestWaitsBeforeAccept, \* ... and before accept (the SDK and the web client now do both)
    SloppyProvider, \* TRUE: provider may RST_STREAM an idle stream (RFC 9113 §6.4 forbids it),
                    \* or call a stream refused that it has answered
    InFlight,       \* TRUE: the provider's records and close may come while the pump writes
    WriteFixed,     \* TRUE: the 2026-12-24 sidecar (after a failed write it reads on until the
                    \* provider's close; before, it ended the session with `error`)
    SidecarFixed    \* TRUE: the 2026-12-18 sidecar (a deferred accept/disclose_head proves the
                    \* records queued behind it first; a RST_STREAM refuses only from S_k on)

NoReq == [active |-> FALSE, n |-> 0, kind |-> "chat", ndata |-> 0, recs |-> 0,
          complete |-> FALSE, upto |-> 0, written |-> 0, released |-> FALSE,
          usage |-> "none", sk |-> 0, okRec |-> 0, ctlWritten |-> FALSE]
\* sk = 0 means "not set"; server records are numbered from 1, and sk is
\* the number of server records received before the first write, plus 1
\* (so sk is the index of the first server record of the interval).

VARIABLES
    phase,          \* "open" | "closed"
    why,            \* why the connection ended
    pc,             \* "idle" | "flush": pump in progress
    settingsSeen,
    requests,       \* number of the last accepted request
    req,            \* the request in flight (NoReq when none)
    queue,          \* Seq of [k: "hdr"|"data"|"ack"|"risky"|"rst", n, idx, proven]
    win,            \* "none" | "rec" | "err" | "ref": π_WIN in flight
    winN,           \* records the records batch covers (0 when none runs)
    c3s,            \* a π_C3S in flight
    deferred,       \* "none" | "head" | "reset" | "accept"
    deferredRec,    \* the server record the deferred disclosure names
    ctlCount,       \* control records accepted
    srv,            \* Seq of [k: "resp"|"err"|"rst"|"goaway"|"ping", n] from the provider
    inq,            \* sent by the provider, not yet read by the session task
    netClosed,      \* the provider has closed (tcpClosed: the session task has read that)
    writeDead,      \* a write to the provider failed: nothing more is written
    tcpClosed,
    closedEarly,
    closedEarlyClient,
    owedPing,       \* provider PINGs not yet answered (honest client bookkeeping)
    wire,           \* ghost: Seq of [k, n] written to the provider
    settled         \* ghost: Seq of [n, how]

vars == <<phase, why, pc, settingsSeen, requests, req, queue, win, winN, c3s,
          deferred, deferredRec, ctlCount, srv, tcpClosed, closedEarly,
          closedEarlyClient, owedPing, wire, settled, inq, netClosed, writeDead>>
net == <<inq, netClosed, writeDead>>

-----------------------------------------------------------------------------
Range(s) == {s[i] : i \in DOMAIN s}
ReqKinds == {"hdr", "data"}
CtlKinds == {"ack", "risky", "rst"}

UnprovenCount == Cardinality({i \in DOMAIN queue : ~queue[i].proven})
AllProven == \A i \in DOMAIN queue : queue[i].proven
\* request_proven: the request is complete and every queued record of it is proven.
RequestProven == req.active /\ req.complete /\
                 \A i \in DOMAIN queue : queue[i].k \in ReqKinds => queue[i].proven

OnWire(k, n) == \E i \in DOMAIN wire : wire[i].k = k /\ wire[i].n = n
WiredRecs(n) == Cardinality({i \in DOMAIN wire : wire[i].k \in ReqKinds /\ wire[i].n = n})
HdrOnWire(n) == OnWire("hdr", n)
\* All the provider has sent, read by the session task or not.
All == srv \o inq
Answered(n) == \E i \in DOMAIN All : All[i].n = n /\ All[i].k \in {"resp", "err"}
\* Highest stream whose HEADERS reached the provider (its GOAWAY last-stream-id).
LastStream == IF \E n \in 1..MaxReq : HdrOnWire(n)
              THEN CHOOSE n \in 1..MaxReq : HdrOnWire(n) /\ \A m \in 1..MaxReq : HdrOnWire(m) => m <= n
              ELSE 0

\* The client's message is refused: the session ends with `error`.
Fail(reason) ==
    /\ phase' = "closed" /\ why' = reason /\ pc' = "idle"
    /\ UNCHANGED <<settingsSeen, requests, req, queue, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                   closedEarlyClient, owedPing, wire, settled, net>>

Ready == phase = "open" /\ pc = "idle"

-----------------------------------------------------------------------------
(* Settlement (settle): the request leaves, the connection stays open only  *)
(* after a usage/flat settlement with nothing else ending it.              *)
SettleNow(how) ==
    /\ settled' = Append(settled, [n |-> req.n, how |-> how])
    /\ req' = NoReq
    /\ IF how \in {"err", "ref"} THEN phase' = "closed" /\ why' = "error_settled"
       ELSE IF tcpClosed THEN phase' = "closed" /\ why' = "upstream_closed"
       ELSE IF requests >= MaxReq THEN phase' = "closed" /\ why' = "max_requests"
       ELSE UNCHANGED <<phase, why>>

-----------------------------------------------------------------------------
(* Client messages                                                         *)

SettingsSeenMsg ==
    /\ Ready /\ ~settingsSeen
    /\ settingsSeen' = TRUE /\ pc' = "flush"
    /\ UNCHANGED <<phase, why, requests, req, queue, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                   closedEarlyClient, owedPing, wire, settled, net>>

HonestMayRequest == ~req.active /\ settingsSeen /\ ~tcpClosed /\ requests < MaxReq

RequestMsg(kind, d) ==
    /\ Ready
    /\ Honest => HonestMayRequest
    /\ IF req.active \/ tcpClosed \/ ~settingsSeen \/ requests >= MaxReq
       THEN Fail("request_out_of_order")
       ELSE /\ requests' = requests + 1
            /\ req' = [NoReq EXCEPT !.active = TRUE, !.n = requests + 1, !.kind = kind,
                                    !.ndata = d, !.okRec = Len(srv)]
            /\ pc' = "flush"
            /\ UNCHANGED <<phase, why, settingsSeen, queue, win, winN, c3s, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, net>>

\* The next record of the request (HEADERS first, then DATA).
RecordMsg ==
    /\ Ready
    \* (The SDK drains the whole body before it discloses an answer.)
    /\ Honest => req.active /\ ~req.complete /\ req.usage = "none" /\ deferred = "none"
    /\ IF ~req.active \/ req.complete
       THEN Fail("record_outside_request")
       ELSE /\ queue' = Append(queue, [k |-> IF req.recs = 0 THEN "hdr" ELSE "data",
                                       n |-> req.n, idx |-> req.recs + 1, proven |-> FALSE])
            /\ req' = [req EXCEPT !.recs = @ + 1, !.complete = (req.recs + 1 = 1 + req.ndata)]
            /\ pc' = "flush"
            /\ UNCHANGED <<phase, why, settingsSeen, requests, win, winN, c3s, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, net>>

\* A control record (ctl + its record). "ack" = an exempt one (the first
\* SETTINGS ACK, or a PING ACK owed to the provider); "risky" = any other
\* SETTINGS/PING ACK; "rst" = RST_STREAM of the request.
\* An honest client sends only owed PING ACKs.
CtlMsg(c) ==
    /\ Ready
    /\ Honest => c = "ack" /\ owedPing > 0
    /\ IF ctlCount >= MaxCtl \/ (c = "rst" /\ ~(req.active /\ req.complete))
       THEN Fail("control_refused")
       ELSE /\ queue' = Append(queue, [k |-> c, n |-> IF c = "rst" THEN req.n ELSE 0,
                                       idx |-> 0, proven |-> FALSE])
            /\ ctlCount' = ctlCount + 1
            /\ owedPing' = IF c = "ack" /\ owedPing > 0 THEN owedPing - 1 ELSE owedPing
            /\ pc' = "flush"
            /\ UNCHANGED <<phase, why, settingsSeen, requests, req, win, winN, c3s, deferred,
                           deferredRec, srv, tcpClosed, closedEarly, closedEarlyClient,
                           wire, settled, net>>

ReleaseMsg(u) ==
    /\ Ready /\ req.active
    /\ Honest => u = req.recs
    /\ u > req.upto /\ u <= 1 + req.ndata
    /\ req' = [req EXCEPT !.upto = u]
    /\ pc' = "flush"
    /\ UNCHANGED <<phase, why, settingsSeen, requests, queue, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                   closedEarlyClient, owedPing, wire, settled, net>>

\* disclose (chat usage, π_C3S): needs body_released and a response of the
\* request's stream inside its interval. Not deferred.
DiscloseMsg(i) ==
    /\ Ready /\ req.active /\ i \in DOMAIN srv
    /\ (srv[i].k = "resp" /\ srv[i].n = req.n)
    /\ Honest => req.released /\ req.usage = "none" /\ req.kind = "chat" /\ i >= req.sk
    /\ IF ~req.released \/ req.usage # "none" \/ req.kind # "chat" \/ i < req.sk
       THEN Fail("disclose_refused")
       ELSE /\ req' = [req EXCEPT !.usage = "usage"]
            /\ c3s' = TRUE
            /\ pc' = "flush"
            /\ UNCHANGED <<phase, why, settingsSeen, requests, queue, win, winN, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, net>>

\* --- the three disclosures that wait for a records π_WIN -----------------

HeadOK(i) == /\ win = "none" /\ AllProven
             /\ ~(closedEarly /\ closedEarlyClient)
             /\ req.active /\ req.sk # 0 /\ req.usage = "none"
             /\ i >= req.sk /\ (srv[i].k = "err" /\ srv[i].n = req.n)
DoHead ==
    /\ req' = [req EXCEPT !.usage = "err"]
    /\ win' = "err"

\* The refusal walk covers server records start..i with start <= S_k (any
\* start <= i when S_k is unset); it fails if a response or error head of
\* the request's stream lies in it. The client picks the latest start.
WalkClean(i) == \A j \in (IF req.sk # 0 /\ req.sk <= i THEN req.sk ELSE i)..i :
                    ~(srv[j].n = req.n /\ srv[j].k \in {"resp", "err"})
\* A RST_STREAM counts only from S_k on (SidecarFixed). The mark of a control
\* record written inside the request (ctl_written) stops a GOAWAY only.
Refuses(i) ==
    /\ \/ /\ srv[i].k = "rst" /\ srv[i].n = req.n /\ req.sk # 0 /\ i > req.okRec
          /\ (SidecarFixed => i >= req.sk)
       \/ srv[i].k = "goaway" /\ srv[i].n < req.n /\ ~req.ctlWritten
    /\ WalkClean(i)
ResetOK(i) == win = "none" /\ req.active /\ req.usage = "none" /\ Refuses(i)
DoReset ==
    /\ req' = [req EXCEPT !.usage = "ref",
                          !.sk = IF req.sk = 0 THEN Len(srv) + 1 ELSE req.sk]
    /\ win' = "ref"

AcceptOK == /\ win = "none" /\ AllProven /\ req.active /\ req.kind = "img"
            /\ req.released /\ req.usage = "none"

\* What an honest client discloses: what it saw, when it saw it.
\* The SDK (connection.ts settleErrorHead) drains its body and waits until
\* every record it sent is proven before it sends disclose_head
\* (HonestWaits); without that wait the sidecar refuses (S2).
HonestWaits == HonestWaitsBeforeHead => (win = "none" /\ AllProven /\ req.complete)
HonestHead(i)  == HonestWaits /\ i \in DOMAIN srv /\ req.active /\ (srv[i].k = "err" /\ srv[i].n = req.n)
                  /\ req.sk # 0 /\ i >= req.sk /\ req.usage = "none"
HonestReset(i) == i \in DOMAIN srv /\ req.active /\ req.usage = "none" /\ Refuses(i)
HonestAccept   == (HonestWaitsBeforeAccept => (win = "none" /\ AllProven)) /\ req.active /\ req.kind = "img" /\ req.released /\ req.usage = "none"
                  /\ \E i \in DOMAIN srv : (srv[i].k = "resp" /\ srv[i].n = req.n) /\ i >= req.sk

DeferIt(m, i) ==
    IF deferred # "none" THEN Fail("second_deferred_disclosure")
    ELSE /\ deferred' = m /\ deferredRec' = i /\ pc' = "flush"
         /\ UNCHANGED <<phase, why, settingsSeen, requests, req, queue, win, winN, c3s,
                        ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient,
                        owedPing, wire, settled, net>>

KeepOnDisclose == UNCHANGED <<phase, why, settingsSeen, requests, queue, winN, c3s,
                              ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient,
                              owedPing, wire, settled, net>>

DiscloseHeadMsg(i) ==
    /\ Ready /\ i \in DOMAIN srv
    /\ Honest => HonestHead(i) /\ deferred = "none"
    /\ IF win = "rec" THEN DeferIt("head", i)
       ELSE IF HeadOK(i) THEN DoHead /\ pc' = "flush" /\ KeepOnDisclose
                              /\ UNCHANGED <<deferred, deferredRec>>
       ELSE Fail("disclose_head_refused")

DiscloseResetMsg(i) ==
    /\ Ready /\ i \in DOMAIN srv
    /\ Honest => HonestReset(i) /\ deferred = "none"
    /\ IF win = "rec" THEN DeferIt("reset", i)
       ELSE IF ResetOK(i) THEN DoReset /\ pc' = "flush" /\ KeepOnDisclose
                               /\ UNCHANGED <<deferred, deferredRec>>
       ELSE Fail("disclose_reset_refused")

AcceptMsg ==
    /\ Ready
    /\ Honest => HonestAccept /\ deferred = "none"
    /\ IF win = "rec" THEN DeferIt("accept", 0)
       ELSE IF AcceptOK
            THEN /\ SettleNow("flat") /\ pc' = "flush"
                 /\ UNCHANGED <<settingsSeen, requests, queue, win, winN, c3s, deferred,
                                deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                                closedEarlyClient, owedPing, wire, net>>
            ELSE Fail("accept_refused")

-----------------------------------------------------------------------------
(* Proof results (the client is the prover; it may also fail a proof).     *)

MarkProven(q, c) ==
    [i \in DOMAIN q |->
        IF ~q[i].proven /\ Cardinality({j \in 1..i : ~q[j].proven}) <= c
        THEN [q[i] EXCEPT !.proven = TRUE] ELSE q[i]]

\* A records π_WIN verified. With a deferred disclosure, it is handled now,
\* in the same step, and then the pump runs (run_deferred).
ProveRecords ==
    /\ Ready /\ win = "rec"
    /\ LET q2 == MarkProven(queue, winN) IN
       IF deferred = "none"
       THEN /\ queue' = q2 /\ win' = "none" /\ winN' = 0 /\ pc' = "flush"
            /\ UNCHANGED <<phase, why, settingsSeen, requests, req, c3s, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, net>>
       ELSE IF SidecarFixed /\ deferred \in {"head", "accept"}
               /\ ~(\A j \in DOMAIN q2 : q2[j].proven) /\ ~(req.active /\ ~req.complete)
       \* prove_rest_first: the records queued behind the disclosure get a
       \* π_WIN of their own; the disclosure keeps waiting, nothing is written.
       THEN /\ queue' = q2 /\ win' = "rec"
            /\ winN' \in 1..Cardinality({j \in DOMAIN q2 : ~q2[j].proven})
            /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, req, c3s, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, net>>
       ELSE /\ deferred' = "none" /\ winN' = 0
            /\ UNCHANGED <<c3s, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, net, settingsSeen, requests>>
            /\ LET i == deferredRec
                   allp == \A j \in DOMAIN q2 : q2[j].proven
                   headOK == /\ allp /\ ~(closedEarly /\ closedEarlyClient)
                             /\ req.active /\ req.sk # 0 /\ req.usage = "none"
                             /\ i >= req.sk /\ (srv[i].k = "err" /\ srv[i].n = req.n)
                   resetOK == req.active /\ req.usage = "none" /\ Refuses(i)
                   acceptOK == /\ allp /\ req.active /\ req.kind = "img"
                               /\ req.released /\ req.usage = "none"
               IN CASE deferred = "head" ->
                        IF headOK
                        THEN /\ queue' = q2 /\ req' = [req EXCEPT !.usage = "err"]
                             /\ win' = "err" /\ pc' = "flush" /\ deferredRec' = 0
                             /\ UNCHANGED <<phase, why, settled>>
                        ELSE /\ phase' = "closed" /\ why' = "deferred_head_refused"
                             /\ pc' = "idle" /\ queue' = q2 /\ win' = "none"
                             /\ UNCHANGED <<req, deferredRec, settled>>
                    [] deferred = "reset" ->
                        IF resetOK
                        THEN /\ queue' = q2 /\ win' = "ref" /\ pc' = "flush" /\ deferredRec' = 0
                             /\ req' = [req EXCEPT !.usage = "ref",
                                                   !.sk = IF req.sk = 0 THEN Len(srv) + 1 ELSE req.sk]
                             /\ UNCHANGED <<phase, why, settled>>
                        ELSE /\ phase' = "closed" /\ why' = "deferred_reset_refused"
                             /\ pc' = "idle" /\ queue' = q2 /\ win' = "none"
                             /\ UNCHANGED <<req, deferredRec, settled>>
                    [] OTHER ->
                        IF acceptOK
                        THEN /\ queue' = q2 /\ win' = "none" /\ pc' = "flush" /\ deferredRec' = 0
                             /\ SettleNow("flat")
                        ELSE /\ phase' = "closed" /\ why' = "deferred_accept_refused"
                             /\ pc' = "idle" /\ queue' = q2 /\ win' = "none"
                             /\ UNCHANGED <<req, deferredRec, settled>>

ProveWinAnswer ==
    /\ Ready /\ win \in {"err", "ref"}
    /\ win' = "none"
    /\ SettleNow(win)
    /\ UNCHANGED <<pc, settingsSeen, requests, queue, winN, c3s, deferred, deferredRec,
                   ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient, owedPing,
                   wire, net>>

ProveC3s ==
    /\ Ready /\ c3s
    /\ c3s' = FALSE
    /\ SettleNow("usage")
    /\ UNCHANGED <<pc, settingsSeen, requests, queue, win, winN, deferred, deferredRec,
                   ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient, owedPing,
                   wire, net>>

ProofFail ==
    /\ Ready /\ ~Honest /\ (win # "none" \/ c3s)
    /\ Fail("proof_failed")

-----------------------------------------------------------------------------
(* The pump: flush (write proven records in order) then next_batch.         *)

Front == Head(queue)
FrontWritable ==
    /\ queue # << >> /\ Front.proven /\ ~tcpClosed /\ ~writeDead
    /\ Front.k \in ReqKinds =>
          /\ RequestProven
          /\ Front.idx <= req.upto
          /\ req.usage = "none"

\* What a write marks before it is tried: S_k, and the control record written
\* inside a request that is not yet written in full.
Marked == IF Front.k \in ReqKinds
          THEN [req EXCEPT !.sk = IF req.sk = 0 THEN Len(srv) + 1 ELSE @]
          ELSE IF req.active /\ ~req.released /\ Front.k # "ack"
          THEN [req EXCEPT !.ctlWritten = TRUE] ELSE req

WriteFront ==
    /\ phase = "open" /\ pc = "flush" /\ FrontWritable
    /\ queue' = Tail(queue)
    /\ wire' = Append(wire, [k |-> Front.k, n |-> Front.n])
    /\ req' = IF Front.k \in ReqKinds
              THEN [Marked EXCEPT !.written = @ + 1,
                                  !.released = req.complete /\ req.written + 1 = req.recs]
              ELSE Marked
    /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient,
                   owedPing, settled, net>>

\* A write to a provider that has closed may fail (a reset). The record counts
\* as not written and nothing more is written; the session goes on, reads what
\* the provider sent, and then its close (write_record, write_dead).
WriteFails ==
    /\ phase = "open" /\ pc = "flush" /\ FrontWritable /\ netClosed
    /\ IF WriteFixed
       THEN /\ writeDead' = TRUE /\ queue' = Tail(queue) /\ req' = Marked
            /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, win, winN, c3s, deferred,
                           deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                           closedEarlyClient, owedPing, wire, settled, inq, netClosed>>
       ELSE Fail("upstream_write_failed")

\* Nothing more to write: the next π_WIN batch starts (next_batch), as many of
\* the unproven records, in order, as fit one proof.
PumpDone ==
    /\ phase = "open" /\ pc = "flush" /\ ~FrontWritable
    /\ IF win = "none" /\ ~(req.active /\ ~req.complete) /\ UnprovenCount > 0
       THEN win' = "rec" /\ winN' \in 1..UnprovenCount
       ELSE UNCHANGED <<win, winN>>
    /\ pc' = "idle"
    /\ UNCHANGED <<phase, why, settingsSeen, requests, req, queue, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient,
                   owedPing, wire, settled, net>>

-----------------------------------------------------------------------------
(* The provider                                                            *)

\* Without InFlight the session task reads a record in the step that sends it.
SrvSend(rec) ==
    /\ phase = "open" /\ ~netClosed /\ ~tcpClosed /\ Len(All) < MaxSrv
    /\ IF InFlight
       THEN inq' = Append(inq, rec) /\ UNCHANGED <<srv, owedPing>>
       ELSE /\ pc = "idle" /\ srv' = Append(srv, rec) /\ UNCHANGED inq
            /\ owedPing' = IF rec.k = "ping" THEN owedPing + 1 ELSE owedPing
    /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, req, queue, win, winN, c3s,
                   deferred, deferredRec, ctlCount, tcpClosed, closedEarly,
                   closedEarlyClient, wire, settled, netClosed, writeDead>>

NetRecv ==
    /\ Ready /\ inq # << >>
    /\ srv' = Append(srv, Head(inq)) /\ inq' = Tail(inq)
    /\ owedPing' = IF Head(inq).k = "ping" THEN owedPing + 1 ELSE owedPing
    /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, req, queue, win, winN, c3s,
                   deferred, deferredRec, ctlCount, tcpClosed, closedEarly,
                   closedEarlyClient, wire, settled, netClosed, writeDead>>

NetClose ==
    /\ InFlight /\ phase = "open" /\ ~netClosed
    /\ netClosed' = TRUE
    /\ UNCHANGED <<phase, why, pc, settingsSeen, requests, req, queue, win, winN, c3s,
                   deferred, deferredRec, ctlCount, srv, tcpClosed, closedEarly,
                   closedEarlyClient, owedPing, wire, settled, inq, writeDead>>

\* A full response once it has the whole request; an error head from the
\* HEADERS alone; a reset of a stream it saw (or any, when sloppy); a GOAWAY
\* naming the last stream it saw; a PING. Never answers a stream above a
\* GOAWAY's last-stream-id, nor one it reset. ("rst" is the refusing form,
\* REFUSED_STREAM; a sloppy provider may send it for a stream it answered.)
GoneAway(n) == \E i \in DOMAIN All : All[i].k = "goaway" /\ All[i].n < n
\* A reset of a stream the provider had opened ends it; a sloppy provider's
\* reset of an idle stream (before its HEADERS) does not stop it from
\* answering the HEADERS that come later.
ResetBy(n) == \E i \in DOMAIN All : All[i].k = "rst" /\ All[i].n = n /\ All[i].open
Provider ==
    \/ \E n \in 1..MaxReq :
          /\ ~GoneAway(n) /\ ~ResetBy(n) /\ ~Answered(n)
          /\ \/ HdrOnWire(n) /\ WiredRecs(n) = 1 + (IF req.n = n THEN req.ndata ELSE 0)
                /\ req.n = n /\ SrvSend([k |-> "resp", n |-> n, open |-> TRUE])
             \/ HdrOnWire(n) /\ SrvSend([k |-> "err", n |-> n, open |-> TRUE])
             \/ HdrOnWire(n) /\ SrvSend([k |-> "rst", n |-> n, open |-> TRUE])
             \/ SloppyProvider /\ ~HdrOnWire(n) /\ req.active /\ req.n = n
                /\ SrvSend([k |-> "rst", n |-> n, open |-> FALSE])
    \/ \E n \in 1..MaxReq : SloppyProvider /\ Answered(n) /\ ~ResetBy(n)
                             /\ SrvSend([k |-> "rst", n |-> n, open |-> TRUE])
    \/ SrvSend([k |-> "goaway", n |-> LastStream, open |-> TRUE])
    \* H10: the provider's PINGs stay within the control-record allowance.
    \/ Cardinality({i \in DOMAIN All : All[i].k = "ping"}) < MaxCtl
       /\ SrvSend([k |-> "ping", n |-> 0, open |-> TRUE])

\* The provider's close is read, after all it sent (tcp_closed).
TcpClose ==
    /\ Ready /\ ~tcpClosed
    /\ (InFlight => netClosed /\ inq = << >>)
    /\ tcpClosed' = TRUE
    /\ IF ~req.active
       THEN phase' = "closed" /\ why' = "upstream_closed"
            /\ UNCHANGED <<closedEarly, closedEarlyClient>>
       ELSE IF ~req.released
       THEN closedEarly' = TRUE /\ closedEarlyClient' = req.ctlWritten
            /\ UNCHANGED <<phase, why>>
       ELSE UNCHANGED <<phase, why, closedEarly, closedEarlyClient>>
    /\ UNCHANGED <<pc, settingsSeen, requests, req, queue, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, owedPing, wire, settled, net>>

\* A deadline: the 60 s REFUSAL_GRACE after an early close, or a request's
\* 600 s limit. An honest client does not let its own limits pass.
Timeout ==
    /\ Ready /\ req.active
    /\ (Honest => closedEarly /\ win = "none" /\ ~c3s)
    /\ phase' = "closed" /\ why' = IF closedEarly THEN "closed_early" ELSE "time_limit"
    /\ UNCHANGED <<pc, settingsSeen, requests, req, queue, win, winN, c3s, deferred,
                   deferredRec, ctlCount, srv, tcpClosed, closedEarly, closedEarlyClient,
                   owedPing, wire, settled, net>>

-----------------------------------------------------------------------------
Init ==
    /\ phase = "open" /\ why = "none" /\ pc = "idle"
    /\ settingsSeen = FALSE /\ requests = 0 /\ req = NoReq
    /\ queue = << >> /\ win = "none" /\ winN = 0 /\ c3s = FALSE
    /\ deferred = "none" /\ deferredRec = 0 /\ ctlCount = 0
    /\ srv = << >> /\ tcpClosed = FALSE /\ closedEarly = FALSE
    /\ closedEarlyClient = FALSE /\ owedPing = 0
    /\ wire = << >> /\ settled = << >>
    /\ inq = << >> /\ netClosed = FALSE /\ writeDead = FALSE

Next ==
    \/ SettingsSeenMsg
    \/ \E kind \in {"chat", "img"}, d \in 1..MaxData : RequestMsg(kind, d)
    \/ RecordMsg
    \/ \E c \in CtlKinds : CtlMsg(c)
    \/ \E u \in 1..(1 + MaxData) : ReleaseMsg(u)
    \/ \E i \in 1..MaxSrv : DiscloseMsg(i) \/ DiscloseHeadMsg(i) \/ DiscloseResetMsg(i)
    \/ AcceptMsg
    \/ ProveRecords \/ ProveWinAnswer \/ ProveC3s \/ ProofFail
    \/ WriteFront \/ WriteFails \/ PumpDone
    \/ Provider \/ NetRecv \/ NetClose \/ TcpClose \/ Timeout

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties                                                              *)

TypeOK ==
    /\ phase \in {"open", "closed"}
    /\ pc \in {"idle", "flush"}
    /\ win \in {"none", "rec", "err", "ref"}
    /\ deferred \in {"none", "head", "reset", "accept"}
    /\ requests \in 0..MaxReq
    /\ ctlCount \in 0..MaxCtl

\* P§5.3: no record of a request reaches the provider before every record of
\* it is proven; nothing beyond `release`.
WholeRequestBeforeWrite ==
    req.active /\ req.written > 0 =>
        /\ req.complete
        /\ \A i \in DOMAIN queue : queue[i].k \in ReqKinds => queue[i].proven
        /\ req.written <= req.upto

\* P§5.3.1: a record exists for N only inside an accepted request; one
\* HEADERS per request.
RecordsInsideRequests ==
    \A i \in DOMAIN wire :
        wire[i].k \in ReqKinds => wire[i].n \in 1..requests

OneHeadersPerRequest ==
    \A i, j \in DOMAIN wire :
        wire[i].k = "hdr" /\ wire[j].k = "hdr" /\ wire[i].n = wire[j].n => i = j

\* RST_STREAM never overtakes the request's last record.
RstAfterBody ==
    \A i \in DOMAIN wire :
        wire[i].k = "rst" =>
            \A j \in DOMAIN wire : (wire[j].k \in ReqKinds /\ wire[j].n = wire[i].n) => j < i

\* H:871-878: once a request is answered by a disclosure (or refused), none
\* of its records is written.
NoWriteAfterDisclosureAct ==
    [][req.active /\ req.usage # "none" =>
        \A i \in (DOMAIN wire') \ (DOMAIN wire) :
            ~(wire'[i].k \in ReqKinds /\ wire'[i].n = req.n)]_vars

\* Nothing is written after a write that failed.
NoWriteAfterFailedWrite == [][writeDead => wire' = wire]_vars

\* body_released only for a request whose every record reached the provider.
ReleasedOnlyWhenWhole ==
    req.active /\ req.released => WiredRecs(req.n) = 1 + req.ndata

\* An error head or refusal ends the connection; nothing settles after it.
AnswerClosesConnection ==
    \A i \in DOMAIN settled : settled[i].how \in {"err", "ref"} => (phase = "closed" /\ i = Len(settled))

\* After an early provider close, a request settles only with a proven
\* answer (P§5.4.2), never by usage or acceptance.
EarlyCloseSettlesOnlyByProof ==
    closedEarly /\ Len(settled) > 0 =>
        LET last == settled[Len(settled)] IN
        last.n = requests => last.how \in {"err", "ref"}

\* S1: a request settled as a refusal was not answered by the provider.
RefusalMeansNoAnswer ==
    \A i \in DOMAIN settled :
        settled[i].how = "ref" =>
            ~Answered(settled[i].n)

\* The sidecar never ends an honest client's connection with an error of the
\* client's (S2: deferred disclosure behind a control record).
ClientErrors == {"request_out_of_order", "record_outside_request", "control_refused",
                 "disclose_refused", "second_deferred_disclosure", "disclose_head_refused",
                 "disclose_reset_refused", "accept_refused", "proof_failed",
                 "deferred_head_refused", "deferred_reset_refused", "deferred_accept_refused"}
HonestNeverErrors == Honest => why \notin ClientErrors

\* A session does not end with its request unsettled while an answer the client
\* could prove (an error head, a GOAWAY that refuses it) waits to be read.
NoLostAnswer ==
    Honest /\ phase = "closed" /\ req.active =>
        \A i \in DOMAIN inq :
            /\ ~(inq[i].k = "err" /\ inq[i].n = requests)
            /\ ~(inq[i].k = "goaway" /\ inq[i].n < requests)

\* Settlements are sequential and name requests in order.
SettlementsInOrder ==
    \A i \in DOMAIN settled : settled[i].n = i
=============================================================================
