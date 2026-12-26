# TLA+ models of protocol v3

State-machine models of the sidecar, the node and the clients, checked with TLC.
They complement the Lean models in `../Routstr/`: Lean proves properties of the
transition functions, these explore every interleaving of the actors (client,
node tasks, sidecar, provider, database) within small bounds.

Run (Java 11+, `tla2tools.jar` from https://github.com/tlaplus/tlaplus/releases):

```sh
TLA="java -XX:+UseParallelGC -cp tla2tools.jar"
$TLA tlc2.TLC -workers 2 -metadir /tmp/tlc -config H2Records_honest.cfg H2Records.tla
```

TLC keeps its state queue on disk under `-metadir`; delete it afterwards. A
config that is meant to fail prints the interleaving that breaks the invariant.

## Modules

| Module | What it models |
|---|---|
| `H2Records.tla` | sidecar, framing "2" after `head_written`: requests, client and control records, the FIFO queue, π_WIN batches, `release`, the write loop and a write that fails, `disclose` / `disclose_head` / `disclose_reset` / `accept`, their deferral behind a records π_WIN, the provider's records and close (with `InFlight` also while the sidecar writes), settlement (`h2_session.rs`, `main.rs` `handle_control`/`run_deferred`/`write_record`) |
| `NodeMoney.tla` | node, one connection: the key's ledger (rows, `reserved_balance`), the deposit, each request's reservation, the sidecar's answers, the settlement task and the pump's check after it, the end (`_h2_end_deposit`, `_finalize_unsettled`), an orderly stop of the node, DB write failures, eviction, the sweeper (`confidential_ws.py`, `auth.py`) |
| `H2Guard.tla` | the withdrawal of framing "2" after consecutive failed opens, with a clock: which provider closes count, the client's levers (when it writes the head, its records, leaving) (`main.rs` `H2Guard`, `h2_session.rs` `closed_on_head`) |

## Results (2026-12-24, `NodeMoney` 2026-12-26)

"Exhaustive" means TLC emptied its queue: every reachable state within the
bounds of the config was checked. States are distinct states; a run that finds
its violation stops there. Times are from a heavily loaded laptop, `H2Records`
with one worker and the others with two; an idle machine is faster.

| Config | What it checks | Result | States | Time |
|---|---|---|---|---|
| `H2Records_honest` | client that waits for its proofs before `disclose_head` only, old sidecar | `HonestNeverErrors` violated (finding 1) | | 5.6 min |
| `H2Records_honest_nowait` | client that never waits, old sidecar | `HonestNeverErrors` violated (finding 1) | | 2.1 min |
| `H2Records_honest_allwait` | client that waits before `accept` too (as the SDK and the web client do), old sidecar | no error, exhaustive | 1,564,038 | 15.5 min |
| `H2Records_honest_fixed` | client of `_honest`, sidecar fixed | no error, exhaustive | 1,564,804 | 11.9 min |
| `H2Records_honest_nowait_fixed` | client of `_honest_nowait`, sidecar fixed | no error, exhaustive | 1,570,254 | 14.4 min |
| `H2Records_sloppy` | any client, provider that resets idle or answered streams, old sidecar | `RefusalMeansNoAnswer` violated (finding 4) | | 17 s |
| `H2Records_sloppy_fixed` | the same, sidecar fixed | no error, exhaustive | 188,427 | 1.6 min |
| `H2Records_sloppy_ctl_fixed` | the same, one request and a control record | no error, exhaustive | 976,753 | 6.7 min |
| `H2Records_writefail` | honest client, a write to a closed provider ends the session | `NoLostAnswer` violated (finding 7) | | 7 s |
| `H2Records_writefail_fixed` | client that never waits, sidecar fixed | no error, exhaustive | 547,374 | 3 min |
| `H2Records_inflight` | any client, conforming provider whose records and close come at any time | no error, exhaustive | 1,693,949 | 7.9 min |
| `H2Records_inflight_sloppy` | the same, provider that resets idle or answered streams | `RefusalMeansNoAnswer` violated (residual, below) | | 3.8 min |
| `NodeMoney` | node before findings 2 and 3, their timing assumptions kept | no error, exhaustive | 10,356 | 4 s |
| `NodeMoney_slowdb` | without the settlement's time limit | `DepositChargedAlone` violated (finding 2) | | 10 s |
| `NodeMoney_racy` | without the pump's timing | `NoSpuriousNodeError` violated (finding 3) | | 9 s |
| `NodeMoney_forgets` | node that forgets a failed settlement | `LostSettlementKeepsNothing` violated (finding 6) | | 8 s |
| `NodeMoney_fixed` | the node as it is, no timing assumption | no error, exhaustive | 25,801 | 5 s |
| `H2Guard` | withdrawal of framing "2" | no error, exhaustive | 19,506 | 7 s |
| `H2Guard_noH11` | the same, provider without H11 | `OnlyProviderCounts` violated (finding 5) | | 5 s |

These are bounded checks (one or two requests, a few records), not proofs for
every size. The bounds are in the config files. The provider that resets idle
streams is checked with two requests, and with a control record, but not with
both at once.

## Findings

1 to 5 are from 2026-12-18, 6 and 7 from 2026-12-24. All are fixed but 5, a
documented provider requirement. Constants switch the fixes, so the
counterexamples stay reproducible: `SidecarFixed` (1 and 4) and `WriteFixed` (7)
in `H2Records.tla`, `NodeFixed` (2 and 3) and `KeepsReason` (6) in
`NodeMoney.tla`.

1. **A deferred `accept` (or `disclose_head`) failed when a control record
   was queued after the records π_WIN it waits for** (`H2Records_honest`).
   `proof_done` does not pump while a disclosure is deferred, so the control
   record queued meanwhile was never proven, and the disclosure was refused
   with "client records are unproven": the connection ended with `error`. An
   image request whose provider sent a PING while the client accepted could
   end this way after the image had arrived, and the node charged the full
   reservation. *Fixed* in the sidecar (`prove_rest_first` in
   `h2_session.rs`: prove the rest first, the disclosure stays deferred) and,
   independently, in the clients (they wait for their own records' proofs
   before `accept`, as they already did before `disclose_head`). Either fix
   alone is enough: `_honest_allwait` (fixed client, old sidecar) and
   `_honest_fixed` (old client, fixed sidecar).
2. **Deposit and request both charged when a settlement outlived
   `SETTLE_GRACE_S`** (`NodeMoney`, `SlowDb = TRUE`). The node computed the
   deposit's verdict before it took the lock that a settlement holds while it
   writes, so it read a request being settled as abandoned. Needs a database
   write slower than 60 s. *Fixed* in the node: the verdict is decided under
   the lock (`_h2_finish_deposit(decide=…)`, routstr-core).
3. **The pump's check after a settlement could misread the next request** as a
   failed settlement (`NodeMoney`, `RacyPump = TRUE`). Not reachable in
   practice. *Fixed* in the node: the check compares the settled request's
   identity.
4. **`disclose_reset` with RST_STREAM did not require the refusing frame to
   be in the request's interval** (`H2Records_sloppy`). A reset that arrived
   after `request_ok` but before the first record was written settled the
   request as refused even if the provider then answered it. Needs a provider
   that resets an idle stream (RFC 9113 §6.4 forbids it) and still answers.
   *Fixed* in the sidecar: an RST_STREAM counts only in a record from `S_k`
   on (`PROTOCOL-V3.md` §5.4.1). See the residual below.
5. **H2Guard rests on provider requirement H11** (`H2Guard_noH11`): if the
   provider's preface timeout can be shorter than `H2_HEAD_PROMPT` after its
   handshake, a client that delays its head can make the provider's close
   count as a failed open. `provider-profile-check.py --h2` checks H11.
6. **A failed settlement was forgotten when its fallback write failed too**
   (`NodeMoney_forgets`). When the database was away for a settlement's retries
   and for the write that replaces it, and came back before the connection's
   end, the end judged the request as one the client had left: the abandon fee
   where nothing is due (§12.10), or the reservation for a usage without an
   attestation. *Fixed* in the node: the session remembers why the request was
   not settled (`h2_failed`), and the end finalizes it for that reason.
7. **A write to a provider that had already closed ended the session before
   its answer was read** (`H2Records_writefail`). An error head or a GOAWAY
   received while the sidecar was writing was lost with the session, and the
   client could not prove it in the 60 s that §5.4.2 gives it. *Fixed* in the sidecar:
   a failed write stops the writing only (`write_dead`); the session reads on
   until the provider's close.

### Residual: a reset in flight

The fix of finding 4 covers the resets the sidecar had received when it wrote
the request. A provider that resets the idle stream while the request is on its
way to it, and then answers the request, still gives the client a refusal it can
prove (`H2Records_inflight_sloppy`): the sidecar cannot tell this reset from one
sent after the request arrived. It needs a provider that breaks RFC 9113, and
costs the node that one answer: the client pays the session fee only.

## What the invariants say

- Money: `reserved_balance` is the sum of the open reservations and the balance
  falls only by what was charged (`Conservation`); no charge above its
  reservation; the session fee once; a charged deposit is the connection's only
  charge (`DepositChargedAlone`); no deposit charged after a fault of the sidecar
  or the provider (`FaultNeverCharges`), after a failed settlement or a 5xx
  refusal of the node's own with no request accepted since
  (`NodeFailureNeverCharges`, row 6), or on the node's own stop (`StoppingKeepsNothing`, row 14, which also covers a request
  whose settlement had not begun); a settlement that began is not undone by the
  end (`SettlementWins`).
- Records: no record of a request is written before all of them are proven and
  released, none after a disclosure or after a failed write; `body_released`
  only when the provider has the whole request; a refusal that settles means the
  provider did not answer; an honest client's connection never ends with an
  error of the client's, nor with an answer it could prove unread.

## What is not modelled here

- Time in `H2Records`: the GOAWAY marks (`stall_from`, `late_from`, `early_from`,
  the window `W`) are functions in Lean `Money.lean` §E-F. The model accepts a
  GOAWAY whenever it arrived.
- The limit of owed PING ACKs per request, partial releases and SETTINGS ACKs of
  the honest client, `max_bytes`, idle and lifetime closes, the setup phase.
- `OPEN_WINDOW` in `H2Guard` is modelled, but no invariant depends on it.
- A crash of the node. The outcome's `reason` for a request (only its cost).
- The victim of an eviction (Lean `Eviction.lean`); the 2PC and the proofs are
  assumed sound; the client pool (spares, fallback, retries) and framing "1.1".
- Liveness: that every connection ends, or that a waiting disclosure is handled.
