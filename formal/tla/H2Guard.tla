----------------------------- MODULE H2Guard -----------------------------
(***************************************************************************)
(* Withdrawal of framing "2" (PROTOCOL-V3.md §2.1; crypto/relay/src/       *)
(* main.rs H2Guard, h2_session.rs closed_on_head): after F consecutive     *)
(* failed HTTP/2 opens the sidecar stops offering "2" for Retry seconds.   *)
(* The claim: only what no client can cause counts, so a client can never *)
(* withdraw "2" for everyone.                                              *)
(*                                                                         *)
(* One connection at a time is opened (the counter is process-wide and    *)
(* the opens interleave, but each counted event belongs to one            *)
(* connection), with a discrete clock. Per connection:                    *)
(*   tFirst  provider's first byte (answered_at)                          *)
(*   tHs     provider's handshake end (>= tFirst)                         *)
(*   tHead   the head written (the client decides when, by its Finished, *)
(*           its π_NK and release_head), or never                         *)
(*   the client may write a record after the head, or leave               *)
(* The provider's behaviour is chosen with a ghost cause:                 *)
(*   "fail"     it fails on its own (no answer to the hello, no h2 ALPN,  *)
(*              closes right after a prompt head)                         *)
(*   "react"    it closes in reaction to the client: a preface not sent  *)
(*              within its preface timeout (>= PrefaceMin after tHs, H11),*)
(*              or a record of the client it rejects                      *)
(*   "ok"       it answers                                                *)
(* Counted (H2Guard::failed): row 1 hello unanswered, row 2 no h2 ALPN,   *)
(* row 3 closed_on_head: no response, no client record written, head     *)
(* written < HeadPrompt after tFirst, close < OpenWindow after the head.  *)
(* No invariant depends on OpenWindow: it only narrows what is counted (a  *)
(* close long after the head is no failed open). Without it both           *)
(* invariants still hold.                                                  *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    F,           \* failures that withdraw "2" (5, scaled)
    Retry,       \* withdrawal length (600 s, scaled)
    HeadPrompt,  \* H2_HEAD_PROMPT (5 s)
    OpenWindow,  \* H2_OPEN_WINDOW (10 s)
    PrefaceMin,  \* H11: the provider waits at least this after its handshake for the preface
    T            \* clock bound

VARIABLES
    now, fails, until,        \* the guard: until = 0 means not withdrawn
    st,                       \* connection: "idle" | "hello" | "answered" | "head" | "done"
    tFirst, tHs, tHead,
    clientWrote, responded,
    counted,                  \* ghost: this connection was counted
    cause,                    \* ghost: why the provider closed ("none" | "fail" | "react")
    badCount                  \* ghost: counted although the client caused the close

vars == <<now, fails, until, st, tFirst, tHs, tHead, clientWrote, responded,
          counted, cause, badCount>>

Withdrawn == until > 0 /\ now < until

Fail ==   \* H2Guard::failed
    /\ fails' = fails + 1
    /\ until' = IF fails + 1 >= F /\ until = 0 THEN now + Retry ELSE until

Init ==
    /\ now = 0 /\ fails = 0 /\ until = 0
    /\ st = "idle" /\ tFirst = 0 /\ tHs = 0 /\ tHead = 0
    /\ clientWrote = FALSE /\ responded = FALSE
    /\ counted = FALSE /\ cause = "none" /\ badCount = 0

Tick ==
    /\ now < T /\ now' = now + 1
    \* withdrawn(): an expired withdrawal is cleared, and the count with it
    /\ IF until > 0 /\ now + 1 >= until THEN until' = 0 /\ fails' = 0
       ELSE UNCHANGED <<until, fails>>
    /\ UNCHANGED <<st, tFirst, tHs, tHead, clientWrote, responded, counted, cause, badCount>>

\* A framing-"2" setup, refused while withdrawn; the canonical hello goes out.
Open ==
    /\ st \in {"idle", "done"} /\ ~Withdrawn
    /\ st' = "hello" /\ clientWrote' = FALSE /\ responded' = FALSE
    /\ counted' = FALSE /\ cause' = "none"
    /\ UNCHANGED <<now, fails, until, tFirst, tHs, tHead, badCount>>

\* Row 1: the provider closes without a byte. Nothing of the client's but
\* the canonical hello has reached it (records after the hello are held
\* until its first byte), so this is the provider's.
CloseUnanswered ==
    /\ st = "hello"
    /\ Fail /\ st' = "done" /\ counted' = TRUE /\ cause' = "fail"
    /\ UNCHANGED <<now, tFirst, tHs, tHead, clientWrote, responded, badCount>>

FirstByte ==
    /\ st = "hello"
    \* its handshake ends now or a little later
    /\ st' = "answered" /\ tFirst' = now /\ \E d \in 0..2 : tHs' = now + d
    /\ UNCHANGED <<now, fails, until, tHead, clientWrote, responded, counted, cause, badCount>>

\* Row 2: a verified handshake without h2: the ALPN is in the provider's
\* ServerHello, which the client cannot choose (its hello is canonical).
NoH2 ==
    /\ st = "answered"
    /\ Fail /\ st' = "done" /\ counted' = TRUE /\ cause' = "fail"
    /\ UNCHANGED <<now, tFirst, tHs, tHead, clientWrote, responded, badCount>>

\* The client releases the head whenever it likes (its lever).
WriteHead ==
    /\ st = "answered" /\ now >= tHs
    /\ st' = "head" /\ tHead' = now
    /\ UNCHANGED <<now, fails, until, tFirst, tHs, clientWrote, responded, counted, cause, badCount>>

\* The provider closes before the head: its preface timeout (a reaction to
\* the client's delay, allowed only PrefaceMin after its handshake), or a
\* failure of its own. Nothing is counted: rule 3 needs the head written.
CloseBeforeHead ==
    /\ st = "answered"
    /\ st' = "done" /\ cause' = IF now >= tHs + PrefaceMin THEN "react" ELSE "fail"
    /\ UNCHANGED <<now, fails, until, tFirst, tHs, tHead, clientWrote, responded, counted, badCount>>

ClientRecord ==
    /\ st = "head" /\ ~clientWrote
    /\ clientWrote' = TRUE
    /\ UNCHANGED <<now, fails, until, st, tFirst, tHs, tHead, responded, counted, cause, badCount>>

Respond ==
    /\ st = "head" /\ ~responded
    /\ responded' = TRUE /\ fails' = 0      \* H2Guard::opened
    /\ UNCHANGED <<now, until, st, tFirst, tHs, tHead, clientWrote, counted, cause, badCount>>

\* The provider closes after the head. It reacts to the client when the
\* client wrote a record, or when the head came later than its preface
\* timeout allows; otherwise it fails on its own.
CloseAfterHead ==
    /\ st = "head"
    /\ LET react == clientWrote \/ tHead >= tHs + PrefaceMin
           count == /\ ~responded /\ ~clientWrote
                    /\ tHead - tFirst < HeadPrompt
                    /\ now - tHead < OpenWindow
       IN /\ cause' = IF react THEN "react" ELSE "fail"
          /\ IF count THEN Fail /\ counted' = TRUE ELSE UNCHANGED <<fails, until, counted>>
          /\ badCount' = IF count /\ react THEN badCount + 1 ELSE badCount
    /\ st' = "done"
    /\ UNCHANGED <<now, tFirst, tHs, tHead, clientWrote, responded>>

ClientLeaves ==
    /\ st \in {"hello", "answered", "head"}
    /\ st' = "done"
    /\ UNCHANGED <<now, fails, until, tFirst, tHs, tHead, clientWrote, responded, counted, cause, badCount>>

Next == Tick \/ Open \/ CloseUnanswered \/ FirstByte \/ NoH2 \/ WriteHead
        \/ CloseBeforeHead \/ ClientRecord \/ Respond \/ CloseAfterHead \/ ClientLeaves

Spec == Init /\ [][Next]_vars

\* No counted failure is the provider's reaction to the client.
OnlyProviderCounts == badCount = 0

\* A withdrawal ends after Retry.
WithdrawalBounded == until = 0 \/ until <= now + Retry
=============================================================================
