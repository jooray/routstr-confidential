---------------------------- MODULE NodeMoney ----------------------------
(***************************************************************************)
(* The node's money for one confidential connection of framing "2"        *)
(* (PROTOCOL-V3.md §3, §8, §12.10; routstr-core/routstr/confidential_ws.py *)
(* and confidential.py, the ledger in routstr/auth.py):                    *)
(*                                                                         *)
(*   the key's ledger (balance, reserved_balance, one reservation row per *)
(*   hold), the connection deposit (reserve_deposit, _h2_finish_deposit,   *)
(*   _h2_deposit_verdict), each request's reservation (_h2_reserve),       *)
(*   the sidecar's answers (request_ok / request_refused / body_released / *)
(*   attestation / usage), the settlement as its own task (_settle, with   *)
(*   the pump's check after it, ws:1441), the end of the connection        *)
(*   (_h2_end_deposit, then _finalize_unsettled), database write failures, *)
(*   eviction, and the stale-reservation sweeper.                          *)
(*                                                                         *)
(* The sidecar, provider and client are the environment: any of their      *)
(* messages may arrive whenever the node would accept it. Amounts are      *)
(* small integers.                                                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    B0,         \* the key's balance
    D,          \* connection deposit
    F,          \* session fee
    A,          \* abandon fee (>= F)
    U,          \* the most a usage may cost before the fee
    MaxReq,     \* requests per connection (scaled h2.max_requests)
    MaxRefused, \* refusals in a row before the node ends it (8, scaled)
    MaxDbFail,  \* database write failures allowed in one behaviour
    RacyPump,   \* TRUE: a request may be reserved before the pump's check runs
    SlowDb,     \* TRUE: a settlement's write may outlast SETTLE_GRACE_S (60 s)
    NodeFixed   \* TRUE: the node with the fixes of findings 2 and 3

ASSUME A >= F
R == U + (IF F > A THEN F ELSE A)        \* a request's reservation
Rows == 0..MaxReq                        \* 0 = the deposit, k = request k's row
\* (a request the sidecar refused does not use up its number: the next one
\*  reuses the row id, so rows are per request number)

Kinds == {"usage", "fee4xx", "abandon4xx", "err5xx", "refusal"}

VARIABLES
    conn,        \* "ready" | "ending" | "ended"
    ended,       \* why: "none" | "client_left" | "idle" | "evicted" | "upstream" | "sidecar" | "node_error"
    fault,       \* the sidecar/provider failed: deposit row 3-5
    nodeFailed,  \* h2_node_failed
    refused,     \* refusals in a row
    refused5xx,  \* the node refused with a 5xx of its own
    settledN,    \* h2_settled
    n,           \* h2_n: number of the request in flight / last accepted
    billing,     \* "none" | "reserved" | "accepted"
    engaged,
    bodyRel,
    attested,
    finalized,
    feeDue,      \* the request in flight owes the session fee
    depForReq,   \* the deposit was charged for the request in flight
    settling,    \* "none" | "running" | "deposit" | "done": the settlement task
    kind,        \* the settlement's kind
    pumpCheck,   \* the sidecar pump still has to run its check after _settle
    graceOver,   \* the end stopped waiting for the settlement (SETTLE_GRACE_S)
    status,      \* row -> "none" | "active" | "charged" | "released"
    amt,         \* row -> reserved amount
    paid,        \* row -> charged amount
    balance,
    reserved,
    stuck,       \* a write failed: left to the sweeper
    dbFails,
    deposit,     \* "held" | "released" | "charged" | "stuck"
    depReason,
    spurious,    \* ghost: node_error(500) without a failed settlement (S7)
    fees         \* ghost: settlements that charged the session fee

vars == <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n, billing,
          engaged, bodyRel, attested, finalized, feeDue, depForReq, settling, kind,
          pumpCheck, graceOver, status, amt, paid, balance, reserved, stuck, dbFails,
          deposit, depReason, spurious, fees>>

reqVars == <<billing, engaged, bodyRel, attested, finalized, feeDue, depForReq>>

-----------------------------------------------------------------------------
(* Ledger primitives. A write may fail (until MaxDbFail): the row stays     *)
(* active and is left to the sweeper.                                      *)

Reserve(r, x) ==
    /\ status' = [status EXCEPT ![r] = "active"]
    /\ amt' = [amt EXCEPT ![r] = x]
    /\ paid' = [paid EXCEPT ![r] = 0]
    /\ reserved' = reserved + x
    /\ UNCHANGED balance

\* Charge c <= amt or release (c = 0, released): exactly once per row.
Close(r, c, chargeIt) ==
    /\ status[r] = "active"
    /\ status' = [status EXCEPT ![r] = IF chargeIt THEN "charged" ELSE "released"]
    /\ paid' = [paid EXCEPT ![r] = IF chargeIt THEN c ELSE 0]
    /\ reserved' = reserved - amt[r]
    /\ balance' = IF chargeIt THEN balance - c ELSE balance
    /\ UNCHANGED amt

Ready == conn = "ready"
Quiet == settling = "none" /\ ~pumpCheck

-----------------------------------------------------------------------------
Init ==
    /\ conn = "ready" /\ ended = "none" /\ fault = FALSE /\ nodeFailed = FALSE
    /\ refused = 0 /\ refused5xx = FALSE /\ settledN = 0 /\ n = 0
    /\ billing = "none" /\ engaged = FALSE /\ bodyRel = FALSE /\ attested = FALSE
    /\ finalized = FALSE /\ feeDue = FALSE /\ depForReq = FALSE
    /\ settling = "none" /\ kind = "usage" /\ pumpCheck = FALSE /\ graceOver = FALSE
    \* setup: the deposit is reserved before the sidecar is dialled
    /\ status = [r \in Rows |-> IF r = 0 THEN "active" ELSE "none"]
    /\ amt = [r \in Rows |-> IF r = 0 THEN D ELSE 0]
    /\ paid = [r \in Rows |-> 0]
    /\ balance = B0 /\ reserved = D
    /\ stuck = {} /\ dbFails = 0
    /\ deposit = "held" /\ depReason = "none"
    /\ spurious = FALSE /\ fees = 0

-----------------------------------------------------------------------------
(* A request (`request`, _h2_reserve). The node refuses (nothing held) when *)
(* the key cannot cover R, or with a 5xx of its own (a database error).    *)

NodeRefuse(is5xx) ==
    /\ refused' = refused + 1
    /\ refused5xx' = (refused5xx \/ is5xx)
    /\ IF refused + 1 > MaxRefused
       THEN conn' = "ending" /\ ended' = "node_error"
       ELSE UNCHANGED <<conn, ended>>

ClientRequest ==
    /\ Ready /\ billing = "none" /\ settling = "none" /\ n < MaxReq
    \* only a usage settlement leaves the connection open (error_settled)
    /\ (settledN = 0 \/ kind = "usage")
    \* The pump resumes one event-loop turn after the settlement task ends;
    \* the next request needs the client's round trip and a database write.
    \* RacyPump = TRUE drops that timing assumption (S7).
    /\ (~RacyPump => ~pumpCheck)
    /\ \/ /\ balance - reserved >= R
          /\ billing' = "reserved" /\ n' = n + 1
          /\ engaged' = FALSE /\ bodyRel' = FALSE /\ attested' = FALSE
          /\ finalized' = FALSE /\ depForReq' = FALSE
          /\ feeDue' = (settledN = 0)
          /\ Reserve(n + 1, R)
          /\ UNCHANGED <<conn, ended, refused, refused5xx>>
       \/ /\ balance - reserved < R
          /\ NodeRefuse(FALSE)
          /\ UNCHANGED <<n, reqVars, status, amt, paid, balance, reserved>>
       \/ /\ NodeRefuse(TRUE)
          /\ UNCHANGED <<n, reqVars, status, amt, paid, balance, reserved>>
    /\ UNCHANGED <<fault, nodeFailed, settledN, settling, kind, pumpCheck, graceOver,
                   stuck, dbFails, deposit, depReason, spurious, fees>>

\* The sidecar refused it: released in full, the number is not used up.
SidecarRefuse ==
    /\ Ready /\ billing = "reserved"
    /\ Close(n, 0, FALSE)
    /\ billing' = "none" /\ n' = n - 1
    /\ refused' = refused + 1
    /\ IF refused + 1 > MaxRefused
       THEN conn' = "ending" /\ ended' = "node_error"
       ELSE UNCHANGED <<conn, ended>>
    /\ UNCHANGED <<fault, nodeFailed, refused5xx, settledN, engaged, bodyRel, attested,
                   finalized, feeDue, depForReq, settling, kind, pumpCheck, graceOver,
                   stuck, dbFails, deposit, depReason, spurious, fees>>

SidecarOk ==
    /\ Ready /\ billing = "reserved"
    /\ billing' = "accepted" /\ engaged' = TRUE
    /\ refused' = 0 /\ refused5xx' = FALSE
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, settledN, n, bodyRel, attested,
                   finalized, feeDue, depForReq, settling, kind, pumpCheck, graceOver,
                   status, amt, paid, balance, reserved, stuck, dbFails, deposit,
                   depReason, spurious, fees>>

BodyReleased ==
    /\ Ready /\ billing = "accepted" /\ ~bodyRel
    /\ bodyRel' = TRUE
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n,
                   billing, engaged, attested, finalized, feeDue, depForReq, settling,
                   kind, pumpCheck, graceOver, status, amt, paid, balance, reserved,
                   stuck, dbFails, deposit, depReason, spurious, fees>>

\* The sidecar attests the request's interval, then hands over its usage.
\* A usage or flat settlement needs body_released at the sidecar; error
\* heads and refusals may come before it.
SidecarUsage(k) ==
    /\ Ready /\ billing = "accepted" /\ ~finalized /\ settling = "none"
    /\ k \in {"usage"} => bodyRel
    /\ attested' = TRUE /\ kind' = k /\ settling' = "running"
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n,
                   billing, engaged, bodyRel, finalized, feeDue, depForReq, pumpCheck,
                   graceOver, status, amt, paid, balance, reserved, stuck, dbFails,
                   deposit, depReason, spurious, fees>>

\* _settlement_kind: the cost of the settlement (every cost <= R).
FeeNow == IF feeDue THEN F ELSE 0
Cost(k, u) ==
    CASE k = "usage"      -> IF u + FeeNow > R THEN R ELSE u + FeeNow
      [] k = "fee4xx"     -> FeeNow
      [] k = "refusal"    -> FeeNow
      [] k = "abandon4xx" -> A
      [] k = "err5xx"     -> IF bodyRel THEN R ELSE A
CarriesFee(k) == feeDue /\ k \in {"usage", "fee4xx", "refusal"}

\* The settlement task: the charge (_apply_settlement_retrying) under the
\* lock; a failed write finalizes the request unsettled (rule 1/2).
SettleCharge ==
    \* (the task is not cancelled at the end; it checks `finalized` under the lock)
    /\ settling = "running" /\ ~finalized
    /\ \/ /\ \E u \in 0..U :
                /\ Close(n, Cost(kind, u), TRUE)
                /\ fees' = fees + (IF CarriesFee(kind) THEN 1 ELSE 0)
          /\ finalized' = TRUE /\ settling' = "deposit"
          /\ UNCHANGED <<nodeFailed, dbFails, stuck>>
       \/ /\ dbFails < MaxDbFail
          /\ dbFails' = dbFails + 1
          \* _finalize_unsettled(failed_settlement): after body_released the
          \* reservation is charged, before it released.
          /\ IF bodyRel THEN Close(n, R, TRUE) ELSE Close(n, 0, FALSE)
          /\ finalized' = TRUE /\ nodeFailed' = TRUE /\ settling' = "none"
          /\ UNCHANGED <<stuck, fees>>
    /\ UNCHANGED <<conn, ended, fault, refused, refused5xx, settledN, n, billing,
                   engaged, bodyRel, attested, feeDue, depForReq, kind, pumpCheck,
                   graceOver, deposit, depReason, spurious>>

\* Then the deposit, released by the connection's first settlement; then the
\* request is done (billing None, h2_settled + 1) and the receipt goes out.
SettleDeposit ==
    /\ settling = "deposit"
    /\ IF deposit = "held"
       THEN \/ /\ Close(0, 0, FALSE) /\ deposit' = "released" /\ depReason' = "request_settled"
               /\ UNCHANGED <<nodeFailed, stuck, dbFails>>
            \/ /\ dbFails < MaxDbFail /\ dbFails' = dbFails + 1
               /\ nodeFailed' = TRUE /\ stuck' = stuck \cup {0}
               /\ deposit' = "stuck" /\ depReason' = "write_failed"
               /\ UNCHANGED <<status, amt, paid, balance, reserved>>
       ELSE UNCHANGED <<status, amt, paid, balance, reserved, deposit, depReason,
                        nodeFailed, stuck, dbFails>>
    /\ settling' = "none"
    /\ billing' = "none" /\ settledN' = settledN + 1
    /\ pumpCheck' = TRUE
    /\ UNCHANGED <<conn, ended, fault, refused, refused5xx, n, engaged, bodyRel,
                   attested, finalized, feeDue, depForReq, kind, graceOver, spurious, fees>>

\* The sidecar pump, resumed after _settle: "billing is not None and no node
\* error" is read as a failed settlement (ws:1441-1444).
PumpCheck ==
    /\ pumpCheck /\ Ready
    /\ pumpCheck' = FALSE
    \* Fixed: it compares the identity of the request that was settled, so a
    \* later request (the only one `billing` can name here) is not misread.
    /\ IF ~NodeFixed /\ billing # "none"
       THEN /\ conn' = "ending" /\ ended' = "node_error" /\ nodeFailed' = TRUE
            /\ spurious' = TRUE
       ELSE UNCHANGED <<conn, ended, nodeFailed, spurious>>
    /\ UNCHANGED <<fault, refused, refused5xx, settledN, n, reqVars, settling, kind,
                   graceOver, status, amt, paid, balance, reserved, stuck, dbFails,
                   deposit, depReason, fees>>

\* After an error head or refusal the sidecar ends the connection
\* (error_settled): modelled by the environment's end actions below.

-----------------------------------------------------------------------------
(* The connection ends.                                                    *)

EndWith(why, isFault) ==
    /\ Ready
    /\ conn' = "ending" /\ ended' = why
    /\ fault' = (fault \/ isFault)
    /\ UNCHANGED <<nodeFailed, refused, refused5xx, settledN, n, reqVars, settling, kind,
                   pumpCheck, graceOver, status, amt, paid, balance, reserved, stuck,
                   dbFails, deposit, depReason, spurious, fees>>

ClientLeaves   == EndWith("client_left", FALSE)
IdleTimeout    == billing = "none" /\ settling = "none" /\ EndWith("idle", FALSE)
SidecarFails   == EndWith("sidecar", TRUE)
ProviderFails  == EndWith("upstream", TRUE)       \* provider unreachable / closed
\* Eviction (§8.4): an unused connection with nothing under way, or a used
\* idle one; never one whose request the sidecar accepted.
Evict == /\ billing = "none" /\ settling = "none" /\ ~pumpCheck
         /\ EndWith("evicted", FALSE)

\* The end waits SETTLE_GRACE_S for a settlement still writing, then judges.
GraceOver ==
    /\ SlowDb /\ conn = "ending" /\ settling # "none" /\ ~graceOver
    /\ graceOver' = TRUE
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n,
                   reqVars, settling, kind, pumpCheck, status, amt, paid, balance,
                   reserved, stuck, dbFails, deposit, depReason, spurious, fees>>

\* _h2_deposit_verdict (ws:2028-2051): TRUE = charge.
VerdictCharge ==
    IF settledN > 0 THEN FALSE
    ELSE IF fault THEN FALSE
    ELSE IF nodeFailed THEN FALSE
    ELSE IF refused5xx THEN FALSE
    ELSE IF billing # "none" /\ finalized THEN FALSE
    ELSE IF billing # "none" /\ bodyRel THEN FALSE
    ELSE TRUE
VerdictReason ==
    IF settledN > 0 THEN "request_settled"
    ELSE IF fault THEN "fault"
    ELSE IF nodeFailed \/ refused5xx \/ (billing # "none" /\ finalized) THEN "node_failure"
    ELSE IF billing # "none" /\ bodyRel THEN "request_received"
    ELSE IF ended = "evicted" THEN "evicted"
    ELSE IF billing # "none" THEN "request_abandoned"
    ELSE "unused"

EndDeposit ==
    /\ conn = "ending" /\ (settling = "none" \/ graceOver)
    \* Fixed: the verdict is read under the lock, which a settlement holds
    \* while it writes (_h2_finish_deposit, `decide`).
    /\ (NodeFixed => settling # "running")
    /\ IF deposit = "held"
       THEN \/ /\ IF VerdictCharge THEN Close(0, D, TRUE) ELSE Close(0, 0, FALSE)
               /\ deposit' = IF VerdictCharge THEN "charged" ELSE "released"
               /\ depReason' = VerdictReason
               /\ IF VerdictCharge /\ billing # "none"
                  THEN engaged' = FALSE /\ depForReq' = TRUE
                  ELSE UNCHANGED <<engaged, depForReq>>
               /\ UNCHANGED <<stuck, dbFails>>
            \/ /\ dbFails < MaxDbFail /\ dbFails' = dbFails + 1
               /\ deposit' = "stuck" /\ stuck' = stuck \cup {0}
               /\ UNCHANGED <<status, amt, paid, balance, reserved, depReason,
                              engaged, depForReq>>
       ELSE UNCHANGED <<status, amt, paid, balance, reserved, deposit, depReason,
                        engaged, depForReq, stuck, dbFails>>
    /\ conn' = "final"
    /\ UNCHANGED <<ended, fault, nodeFailed, refused, refused5xx, settledN, n, billing,
                   bodyRel, attested, finalized, feeDue, settling, kind, pumpCheck,
                   graceOver, spurious, fees>>

\* _finalize_unsettled (ws:1815-1856), first match; under the lock, so not
\* while the settlement task holds it.
EndRequest ==
    /\ conn = "final"
    /\ IF billing # "none" /\ ~finalized /\ status[n] = "active"
       THEN \/ /\ CASE bodyRel              -> Close(n, R, TRUE)
                    [] fault                -> Close(n, 0, FALSE)
                    [] engaged /\ A > 0     -> Close(n, A, TRUE)
                    [] OTHER                -> Close(n, 0, FALSE)
               /\ UNCHANGED <<stuck, dbFails>>
            \/ /\ dbFails < MaxDbFail /\ dbFails' = dbFails + 1
               /\ stuck' = stuck \cup {n}
               /\ UNCHANGED <<status, amt, paid, balance, reserved>>
       ELSE UNCHANGED <<status, amt, paid, balance, reserved, stuck, dbFails>>
    /\ finalized' = TRUE
    /\ conn' = "ended"
    /\ UNCHANGED <<ended, fault, nodeFailed, refused, refused5xx, settledN, n, billing,
                   engaged, bodyRel, attested, feeDue, depForReq, settling, kind,
                   pumpCheck, graceOver, deposit, depReason, spurious, fees>>

\* A settlement that outlived the grace may still finish after the end; the
\* settlement task stops once the connection has ended.
SettleAbandoned ==
    /\ conn = "ended" /\ settling = "running" /\ finalized
    /\ settling' = "none"
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n,
                   reqVars, kind, pumpCheck, graceOver, status, amt, paid, balance,
                   reserved, stuck, dbFails, deposit, depReason, spurious, fees>>

\* The sweeper releases rows whose owner is gone (stale lease or expiry).
Sweep(r) ==
    /\ conn = "ended" /\ r \in stuck /\ status[r] = "active"
    /\ Close(r, 0, FALSE)
    /\ stuck' = stuck \ {r}
    /\ UNCHANGED <<conn, ended, fault, nodeFailed, refused, refused5xx, settledN, n,
                   reqVars, settling, kind, pumpCheck, graceOver, dbFails, deposit,
                   depReason, spurious, fees>>

Next ==
    \/ ClientRequest \/ SidecarRefuse \/ SidecarOk \/ BodyReleased
    \/ \E k \in Kinds : SidecarUsage(k)
    \/ SettleCharge \/ SettleDeposit \/ PumpCheck
    \/ ClientLeaves \/ IdleTimeout \/ SidecarFails \/ ProviderFails \/ Evict
    \/ GraceOver \/ EndDeposit \/ EndRequest \/ SettleAbandoned
    \/ \E r \in Rows : Sweep(r)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties                                                              *)

SumActive == LET S[r \in Rows] == IF status[r] = "active" THEN amt[r] ELSE 0
                 Sum[k \in 0..(MaxReq + 1)] == IF k = 0 THEN 0 ELSE S[k - 1] + Sum[k - 1]
             IN Sum[MaxReq + 1]
SumPaid ==   LET Sum[k \in 0..(MaxReq + 1)] == IF k = 0 THEN 0 ELSE paid[k - 1] + Sum[k - 1]
             IN Sum[MaxReq + 1]

\* reserved_balance is the sum of the active reservations; the balance only
\* falls by what was charged; nothing goes below zero.
Conservation ==
    /\ reserved = SumActive
    /\ balance = B0 - SumPaid
    /\ 0 <= reserved /\ reserved <= balance

\* No charge above the row's reservation; the deposit costs exactly D.
CostBound == \A r \in Rows : paid[r] <= amt[r]
DepositExact == status[0] = "charged" => paid[0] = D

\* The session fee falls due once per connection.
SessionFeeOnce == fees <= 1

\* A deposit charged for a request the client abandoned pays for it: the
\* request's own reservation is not charged too.
NoDoubleCharge ==
    (deposit = "charged" /\ depReason = "request_abandoned") =>
        status[n] # "charged" \/ paid[n] = 0

\* The deposit is released by the connection's first settlement.
FirstSettleReleases ==
    settledN > 0 => deposit \in {"released", "stuck"}

\* Everything that ended, ends: no active row except one left to the sweeper.
EndedClean ==
    conn = "ended" /\ settling = "none" => \A r \in Rows : status[r] = "active" => r \in stuck

\* S7: the node never reports a failed settlement for one that succeeded.
NoSpuriousNodeError == ~spurious

\* Rows 3-5: a deposit is never charged when the sidecar or provider failed.
FaultNeverCharges == fault => deposit # "charged"

TypeOK ==
    /\ conn \in {"ready", "ending", "final", "ended"}
    /\ billing \in {"none", "reserved", "accepted"}
    /\ settling \in {"none", "running", "deposit"}
    /\ deposit \in {"held", "released", "charged", "stuck"}
=============================================================================
