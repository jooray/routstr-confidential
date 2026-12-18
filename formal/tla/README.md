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

TLC keeps its state queue on disk under `-metadir`: the adversarial
`H2Records` run writes several GB. Point `-metadir` at a disk with room, and
delete it afterwards.

## Modules

| Module | What it models | Config | Result |
|---|---|---|---|
| `H2Records.tla` | sidecar, framing "2" after `head_written`: requests, client and control records, the FIFO queue, π_WIN batches, `release`, the write loop, `disclose` / `disclose_head` / `disclose_reset` / `accept`, their deferral behind a records π_WIN, the provider's records and close, settlement (`h2_session.rs`, `main.rs` `handle_control`/`run_deferred`) | `_honest` (SDK-faithful client), `_honest_allwait`, `_honest_nowait`, `_adv` (any client), `_sloppy` (provider that resets idle streams); `_fixed` = the sidecar with the fixes | see below |
| `NodeMoney.tla` | node, one connection: the key's ledger (rows, `reserved_balance`), the deposit, each request's reservation, the sidecar's answers, the settlement task and the pump's check after it, the end (`_h2_end_deposit`, `_finalize_unsettled`), DB write failures, eviction, the sweeper (`confidential_ws.py`, `auth.py`) | `NodeMoney.cfg`; `_slowdb` and `_racy` drop one timing assumption each; `_fixed` drops both, with the node's fixes | see below |
| `H2Guard.tla` | the withdrawal of framing "2" after consecutive failed opens, with a clock: which provider closes count, the client's levers (when it writes the head, its records, leaving) (`main.rs` `H2Guard`, `h2_session.rs` `closed_on_head`) | `H2Guard.cfg`, `H2Guard_noH11.cfg` | holds; fails without H11 |

## Results (2026-12-18)

"Exhaustive" means TLC emptied its queue: every reachable state within the
bounds of the config was checked.

| Config | Result | Distinct states |
|---|---|---|
| `H2Records_honest`, `_honest_nowait` | `HonestNeverErrors` violated (finding 1) | |
| `H2Records_honest_allwait` (clients fixed, old sidecar) | no error, exhaustive | 5.6 M |
| `H2Records_honest_fixed` (old client, sidecar fixed) | no error, exhaustive | 5,615,995 |
| `H2Records_honest_nowait_fixed` (a client that never waits, sidecar fixed) | no error, exhaustive | 5,710,231 |
| `H2Records_sloppy`, `_sloppy_small` | `RefusalMeansNoAnswer` violated (finding 4) | |
| `H2Records_sloppy_small_fixed` (any client, provider that resets idle streams) | no error, exhaustive | 4,105,219 |
| `H2Records_sloppy_fixed` (the same, one more provider record) | no violation, **not exhaustive** | stopped after more than 100 M |
| `H2Records_adv` (any client, conforming provider, old sidecar) | no violation, **not exhaustive** | stopped at about 46 M |
| `NodeMoney` | no error, exhaustive | 5,280 |
| `NodeMoney_slowdb` | `NoDoubleCharge` violated (finding 2) | |
| `NodeMoney_racy` | `NoSpuriousNodeError` violated (finding 3) | |
| `NodeMoney_fixed` (slow database and racy pump, node fixed) | no error, exhaustive | 10,686 |
| `H2Guard` | no error, exhaustive | |
| `H2Guard_noH11` | violated (finding 5) | |

These are bounded checks (two requests, a few records), not proofs for every
size.

## Findings

All from 2026-12-18. 1 to 4 are fixed; 5 is a documented provider requirement.
`SidecarFixed` in `H2Records.tla` switches the sidecar's fixes for 1 and 4,
`NodeFixed` in `NodeMoney.tla` the node's for 2 and 3, so the counterexamples
stay reproducible.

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
   the lock (`_h2_finish_deposit(decide=…)`, routstr-core). `NodeFixed`
   in the model switches it.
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
   on (`PROTOCOL-V3.md` §5.4.1).
5. **H2Guard rests on provider requirement H11** (`H2Guard_noH11`): if the
   provider's preface timeout can be shorter than `H2_HEAD_PROMPT` after its
   handshake, a client that delays its head can make the provider's close
   count as a failed open. `provider-profile-check.py --h2` checks H11.

## What is not modelled here

The GOAWAY timing marks (`ctl_written`, `stall_from`, `late_from`, the
window `W`) are in Lean `Money.lean` §E-F as functions, not here; the
eviction victim choice is in Lean `Eviction.lean`; the 2PC and the proofs are
assumed sound. The client pool (spares, fallback, retries) and framing "1.1"
are inventoried but not modelled.
