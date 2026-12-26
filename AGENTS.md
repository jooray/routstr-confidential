# AGENTS.md — orientation for agents working in routstr-confidential

**What this is.** A routstr node can serve an LLM request *without seeing the
prompt or the response* and *without giving the client its provider API key*.
The client (routstrd) is the TLS 1.3 client of the provider (Venice); the node
only relays TLS records and writes one record containing its API key. Zero-
knowledge proofs pin what each side may write, and billing uses the usage the
provider itself reported. No trusted hardware, no MPC over the payload.

Start with `PROTOCOL-V3.md` (normative; §3 the lifecycle, §12 the complete
wire format), `paper/paper.md` §4 (protocol) and §8 (how it plugs into
routstr), then this file's "Wiring" section.

## Layout

This directory is the repo **github.com/jooray/routstr-confidential**. The
three routstr repos are separate git checkouts inside it (git-ignored here).
Each has `origin` = Routstr upstream and `fork` = `jooray/<repo>`.

| Path | Git | What |
|---|---|---|
| `routstr-core/` | **`confidential-2pc`** on `fork` (v3: the open upstream PR #855, and what routstr.cypherpunk.today runs; the local checkout's branch is `confidential-v3`, pushed as `confidential-2pc`); `confidential-v2` (v2 archive); `confidential-upstream` (retired v1, unmaintained) | the node (Python/FastAPI) |
| `routstr-sdk/` | **`confidential-2pc`** on `fork` (v3: the open PR #112; local branch `confidential-v3`, pushed as `confidential-2pc`); `confidential-v2` (v2 archive); `confidential-upstream` (retired v1, unmaintained) | client SDK (TypeScript) |
| `routstrd/` | **`confidential-upstream`** on `fork` (v3: the open PR #155; local branch `confidential-v3`, pushed as `confidential-upstream`); `confidential-v2` (v2 archive) | client daemon (TypeScript/Bun) |
| `crypto/` | this repo, branch **`main`** (v3, the default branch; `v2` is the v2 archive, the same as the old `twopc-v2`, which stays as it was; `v1-poc` is v1) | the protocol implementation: `cu-crypto` (TLS 1.3 key schedule, GCM, RFC 8448/NIST vectors), `twopc` (the two-party key schedule `split-public-3` + `cu-2pc` binary; the local branch `split-public-2` is the first form of its predecessor), `zkbench` (mpz2 VOLE-ZK statements π_NK, π_WIN, π_C3S; `cu-prover` binary), `relay/` (**cu-sidecar**, the node's Rust side), `client/` (reference TS client `driver.ts`), `tools/` (gates, the provider profile check, `shape-proxy.py`), `runs/` (evidence) |
| `paper/` | — | the paper (`paper.md` → `build.sh` → `paper.pdf`) |
| `formal/` | this repo | Lean 4 formalization of protocol v3 (Lean core only; `lake build`; modules and assumptions in `formal/README.md`, its place among the claims in `docs/SECURITY-CLAIMS.md` "Formal model"); `formal/tla/`: TLA+ models of the sidecar's records, the node's money and `H2Guard`, checked with TLC (results and findings in its README) |
| `docs/` | — | engineering docs and research (below) |
| `PROTOCOL-V3.md` | — | the v3 specification; `PROTOCOL-V3-DRAFT.md` has the reasoning |

The upstream PRs carry protocol v3 (published 2026-11-12): core
[#855](https://github.com/Routstr/routstr-core/pull/855), SDK
[#112](https://github.com/Routstr/routstr-sdk/pull/112), routstrd
[#155](https://github.com/Routstr/routstrd/pull/155), from the fork branches
above. routstrd's CI (`validate`) stays
red until an SDK with the transport is on npm: it installs the published SDK.
With upstream's SDK pin merged, the only errors are the two confidential
exports; any other `error TS` there is a real problem (see "Keeping the PR
branches current", step 5).
The v2 code is archived on `confidential-v2` in the three forks. The v1 PRs (core #824, SDK
#90, routstrd #137) are closed; their branches
(`confidential-upstream` in core and SDK) are frozen with an "unmaintained"
README note. Do not rebase or update them.

## Docs map

| File | Read it for |
|---|---|
| `docs/ONE-PAGER.md` / `.pdf` | the user-facing summary (three common objections) |
| `docs/APPROACH.md` | engineering overview: properties, components, negotiation, pre-warm |
| `docs/ADVERSARIAL-QA.md` | model binding, provider transferability (OpenRouter, Groq…), what the node learns, cost bounds (starts with a current-state box) |
| `docs/REVIEW-2026-10-09.md` | every bug found and fixed (numbered findings), measurements, the plug-in refactor (§8) |
| `PROTOCOL-V3.md` | **the protocol**: lifecycle, both framings, `split-public-3` (§4, §4.1, its messages in §12.2), π_WIN, money, §12 wire format, §5.6 what framing "2" needs from a provider |
| `docs/V2-V3-ONE-PAGER.md` / `.pdf` | v2 vs v3 for operators and users (what changes, what to do) |
| `docs/SETUP.md` | how to try it and how to run a node (operator settings: `http`, `h2`, deposit, idle time) |
| `docs/TWOPC-DESIGN.md` | the two-party handshake, epochs, the 2PC security model |
| `docs/CHAT-SUFFIX.md` | the offer-driven chat suffix: the `chat` block, byte-exact rendering, the client policy, the caller-conflict rule |
| `docs/SECURITY-CLAIMS.md` | for an outside reviewer: each security claim, whether proven, argued or assumed, the test that exercises it, the order of review |
| `docs/TWOPC-NODE-GARBLING.md` | the node-only authenticated garbling: construction, security argument, the download cuts (64-bit salted rows, three-halves; why h1/h2/hk stay SHA-256) |
| `docs/V1-V2-ONE-PAGER.md` / `.pdf` | v1 vs v2 trade-offs (data, speed, security); historical, v1 is retired |
| `docs/original/*` | **local only, not published** (git-ignored). The rows below describe what is in it |
| `docs/original/SPEC-confidential-upstream.md` | the original protocol spec (frames, epochs, proofs); the code has since moved on (see REVIEW) |
| `docs/original/PLAN-…`, `WIRE-UP-…` | original implementation plan and routstr wiring spec |
| `docs/original/VENICE-TESTS.md` | original provider behaviour tests; superseded by `crypto/tools/provider-profile-check.py` |
| `docs/original/BENCHMARK-*.md`, `PROGRESS.md` | prototype benchmarks (incl. MPC-TLS comparison numbers) |
| `docs/original/REPORT-*.md`, `REPLY-to-red.md`, `FAQ.md` | background research: TLSN/proverd "verified mode", Peer/zkp2p, Reclaim |
| `crypto/PROGRESS-CONFIDENTIAL.md` | integration log, reproduction commands, adversarial results |

## Wiring

```
app ──OpenAI API──► routstrd ──routeRequests(confidential)──► SDK RoutstrClient
                                                                │ _makeRequest: transport branch
                                                                ▼
             client/confidential/transport.ts → pool.ts → connection.ts (both framings)
                                   │           (TLS fork + cu-2pc + cu-prover)
                                   │ WebSocket /v1/confidential/ws?v=3 (+ /zk: 2PC, proof channel)
                                   ▼
            routstr-core confidential_ws.py ──WebSocket──► cu-sidecar (Rust, loopback)
            (deposit and per-request billing via the        │ TCP :443 relay, writes the
             node's normal reservation/settlement path)     ▼ connection head with the credential
                                                         provider (Venice: api.venice.ai)
```

The three legs: the app speaks HTTP/1.1 to routstrd; routstrd speaks
WebSocket to the node; inside it runs one TLS 1.3 connection from the client
to the provider, whose **framing** is `"2"` (HTTP/2, many sequential requests)
or `"1.1"` (one request). An application never sees the framing.

**One connection (protocol v3, the only protocol; `PROTOCOL-V3.md` §3, §12).**
1. *Offer.* The sidecar's offer file says which framings it serves (`http`,
   in the operator's order; `"2"` needs the `h2` block). The node signs an
   offer with `v: 3`, `http`, `h2`, `twopc: "split-public-3"`,
   `connection_deposit_msat`, `idle_timeout_s` and the v2 fields (host, head
   template, `chat`, `images`, price list, fees). The client verifies it and
   takes the first framing it supports and has not marked bad for the node.
2. *Setup.* `setup {v:3, http, nonce_c, armed, auth, offer_sig}`: no request
   terms. The node checks the credential and **reserves the connection
   deposit**, only then dials the sidecar and forwards the setup without the
   credential. `ready` names the connection (`sid`).
3. *Preprocessing and key share.* The node garbles the key schedule
   (`split-public-3`: 16.5 MB down, 1.1 MB up) and streams it to the client
   (`cu-2pc`); both run the joint P-256 key share. An **armed** connection
   stops here, bound to the credential only; the sidecar has no provider
   connection yet.
4. *Request, framing "1.1".* `request` 1 comes **before** the ClientHello
   (the HTTP/1.1 head names the path and the length): the node reserves it,
   the sidecar answers `request_ok` with the canonical suffix.
5. *Handshake.* The client sends the **canonical ClientHello** (every byte
   fixed by the offer's host, the framing's ALPN and the joint share; only
   the random and the session id are free: `tls_v2::canonical_client_hello`).
   The sidecar dials the provider only now. The key schedule runs jointly:
   the client gets the handshake secrets, `s_ap_0` and `c_ap_1`, the node
   only `K_0, IV_0`. The sidecar verifies the certificate chain, hostname,
   CertificateVerify, both Finished, and for framing "2" that `h2` was
   selected.
6. *Connection head.* The sidecar builds the head record under `K_0`:
   framing "2", the HTTP/2 preface, SETTINGS, WINDOW_UPDATE and a probe GET
   whose header block stores the credential in the provider's HPACK table
   (index 62), reset at once; framing "1.1", request 1's head with the
   credential. π_NK proves to the client that the record matches the
   template (it does not bind other records the node could write in epoch
   0; paper residual risk 1). On `release_head` the sidecar writes it and a
   KeyUpdate in one write (`head_written`).
7. *Request, framing "2".* `request` k (after `settings_seen`): the node
   validates the credential (it may differ from the setup's), freezes the
   named offer's rates and **reserves** a full-context prompt plus
   `max_tokens` (images: `msat_per_image × count`). A refused request
   (`request_refused`) leaves the connection usable and does not use up `n`.
8. *Records.* Framing "2": one HTTP/2 frame per TLS record; HEADERS names
   the credential by index only, DATA carries the body, the canonical suffix
   ends the last one. **The sidecar writes no client record before a π_WIN
   that covers it has verified** (frame headers, the last byte, the whole
   HEADERS record, the suffix), none of a request before all of its records
   are proven (a long body takes several disjoint batches), and none beyond
   the client's `release`. Control records: SETTINGS ACK, PING ACK,
   RST_STREAM only (no WINDOW_UPDATE). A record outside an accepted `request`
   is refused before it is queued (§5.3.1: a cancelled request cannot lend
   its credential reference).
   Framing "1.1": body records are relayed, the suffix alone in the final
   record is held until a one-window π_WIN verifies. Then `body_released`.
9. *Response and end of a request.* The client decrypts and verifies the
   response. Chat 2xx: `disclose` the usage event, π_C3S. Images 2xx:
   `accept`. Status ≥ 400: `disclose_head` (framing "2": π_WIN under
   `s_ap_0`; "1.1": π_C3S head mode). Framing "2", a stream the provider
   refused unprocessed (RST_STREAM(REFUSED_STREAM), or GOAWAY NO_ERROR below
   it): `disclose_reset`, π_WIN under `s_ap_0` from no later than `S_k` to
   the refusing frame, settled like a 429 (§5.4.1). The sidecar signs an attestation per
   request (sid, n, stream, the request's interval of server records, record
   counts and hashes, both transcript hashes, `c_commit`); the node re-signs
   it, settles, and returns a signed receipt bound to sid, n and the
   attestation. The proofs compare inside the circuit (the node learns one
   bit), and the client checks every proof parameter against its own records
   (`params.ts`; π_WIN's `checkPiWinParams` is in the reference client's `h2.ts`). The usage-tail grammar skips late
   frames of the probe stream 1; an error head is disclosed from byte 0 of
   its record, after only stream-0, own-stream WINDOW_UPDATE and probe-stream
   frames (`errorHeadPrefixProblem` in both clients).
10. *Money.* Usage at the frozen rates (or the flat image price); the session
    fee once per connection, at its first settlement; 429/503 and 401/402/403
    cost the session fee if still due, any other 4xx the abandon fee. The
    **deposit is released by the connection's first settlement**; a
    connection that ends without one is charged the deposit unless the end
    was the node's, the sidecar's or the provider's (§12.10 has every row).
    After `body_released` with no disclosure the reservation is charged, and
    the clients do not retry on another node.
11. *End.* Framing "2" is READY again after a settled 2xx, until
    `h2.max_requests`, `h2.max_lifetime_s`, 1 GiB received, or the idle limit
    (`idle_timeout_s` on the node, `h2.idle_secs` on the sidecar behind it);
    an error head ends the connection (`error_settled`). Framing "1.1" ends
    with `done`. `closed` carries the signed deposit outcome.

**Withdrawal of framing "2"** (§2.1, `H2Guard` in `main.rs`). After 5
consecutive HTTP/2 connections that failed to open, the sidecar drops `"2"`
from `GET /offer` and refuses setups for it (`h2_withdrawn`) for 10 minutes.
The withdrawal is for every client, so only what **no client can cause**
counts: the provider closing without a byte after the canonical ClientHello;
a verified handshake that did not select `h2`; the provider closing within
10 s of the connection head with no client record written and the head
written within 5 s of the provider's first byte. The table in `H2Guard`'s doc comment lists
every lever a client has and why it does not count. A client falls back to
"1.1" on the same node by itself (§2.3).

**Image requests** (`kind: "images"`, `docs/CONFIDENTIAL-IMAGES.md`, §0 has
the binding decisions). The same connection and proofs, with these
differences: the offer has `capabilities: ["chat","images"]` and an `images`
block (built by the node from the sidecar offer's `endpoints.images` and
per-image price books; Venice native `/api/v1/image/generate`; `h2.kinds`
says whether framing "2" serves them); the `request` names `variant` and
`count` (1-4) instead of `max_tokens`; the node renders the suffix (model,
count, fixed pins, variant pins) and forwards it to the sidecar, which
checks it byte-exactly; the count key must be the one the route reads
(`variants` for `/image/generate`, `n` for `/images/generations`; sidecar
and clients refuse another); on a 2xx the client sends `accept` after the
response ended and the node charges `msat_per_image × count` plus the
session fee if still due (`settle_flat`); an error head works as for chat.
Live checks: `provider-profile-check.py --images` (I1-I10), `driver.ts
--image`, the image cases of `v3-check.sh`.

**Protocols v1 and v2 are retired.** v1 (the client ran the TLS handshake
alone with X25519; proofs π_C1, π_N, π_C2, π_C3) lives on the `v1-poc`
branch here and the `confidential-upstream` branches of routstr-core and
routstr-sdk. v2 (one session = one request over HTTP/1.1, π_C2S, a
full-context reservation at the setup, 22 MB of 2PC) lives on `v2`
here (the old `twopc-v2`) and `confidential-v2` in routstr-core, routstr-sdk
and routstrd; the earlier
dual-execution 2PC is the tag `v2-symmetric`. There is no fallback: a v3 node
answers a v2 socket with `error 426 upgrade_required` (`min_v: 3`), the
sidecar refuses a `setup` without `"v":3` and an offer file naming another
`v`, a v3 client reports `node_protocol_outdated` for an offer with `v < 3`
or with `twopc` `split-public-2` or `split-public-1`,
and the 2PC channel starts with the tag `routstr-2pc/split-public-3`
(`twopc_version_mismatch`; a `split-public-2` or `split-public-1` peer is refused the same way). `docs/V2-V3-ONE-PAGER.md` says what changes for
operators and users.

**Where the code is.**

| Concern | File |
|---|---|
| sidecar: setup, limits, framing "1.1" (`request_11`, `final_record_params`, `disclose_11`), the offer and its validation, `H2Guard` (withdrawal of "2"), error-head disclosure | `crypto/relay/src/main.rs` (`handle_setup`, `handle_control`, `check_hello`, `validate_error_head`; + `tls.rs` handshake verification) |
| sidecar: framing "2" (requests, record hold, π_WIN windows, `release`, `settings_seen`, intervals, disclosures) | `crypto/relay/src/h2_session.rs`, `h2.rs` (connection head, request block, frame rules), `hpack.rs` |
| the canonical ClientHello, the ServerHello checks, the early transcript hashes | `crypto/relay/src/tls_v2.rs` (`canonical_client_hello`, `check_client_hello`) |
| two-party key schedule (`split-public-3`), `cu-2pc` | `crypto/twopc` (`gc.rs`: `HashG`, `RowHash`; `lib.rs`: ρ, δ, `in_com`; `BENCH.md` has the measurements; vectors in `crypto/conformance/twopc-hash-vectors.json`); `docs/TWOPC-NODE-GARBLING.md` |
| chat suffix (offer `chat` block: render + policy) | sidecar `ChatSuffix` in `main.rs`; SDK and web `suffix.ts` (`validateChatSuffix`, `canonicalSuffix`); reference client `offer.ts` (`chatBlockProblem`); shared vectors `chat-suffix-vectors.json` (SDK `tests/unit/fixtures`, web `test/fixtures`) |
| ZK statements / circuits (`pi_nk`, `pi_win`, `pi_c3s`; one-bit equality `eq_bytes`), the proof channel | `crypto/zkbench/src/statements.rs`, `gadgets.rs`, `channel.rs`, `bin/cu-prover.rs` (`--channel`, `--job-stdin`); tests in `zkbench/tests` |
| reference client | `crypto/client/src/driver.ts` (connection, offer checks, flags), `driver-h2.ts` + `h2.ts` (framing "2"), `driver-h11.ts` + `http1.ts` (framing "1.1"), `ctx.ts`, `offer.ts` (suffix, images block, receipt bound), `params.ts` (proof parameter checks; `checkPiWinParams` in `h2.ts`); offline checks `src/{h2-selfcheck,h2-conn-test,fork-selfcheck}.ts`, `test/{tls-fork-records-check,offer-check}.ts` |
| node offer (v3 fields, `pin_offer`, `check_request_offer`), model→provider candidate, billing glue (deposit, session fee once per connection; images: `images_offer_block`, `reserve_image`, `settle_flat`) | `routstr-core/routstr/confidential.py` |
| node relay + interception (one path for both framings: setup and deposit, each `request` reserved and settled, the deposit outcome) | `routstr-core/routstr/confidential_ws.py` (`_run_h2_session`) |
| node hooks | `core/main.py` (routes), `core/settings.py` (`CONFIDENTIAL_SIDECAR_URL`, `CONFIDENTIAL_SIDECAR_TOKEN`, `CONFIDENTIAL_CONNECTION_DEPOSIT_MSAT`, `CONFIDENTIAL_IDLE_TIMEOUT_S`, `CONFIDENTIAL_PRICE_BASIS`), `payment/models.py` (`confidential_upstream` field) |
| SDK transport + connections | `routstr-sdk/client/confidential/{transport,pool,connection,h2,wire,twopc,zkchan,prover,offer,suffix,receipt,hosts}.ts` (`pool.ts` keeps open and pre-warmed connections, `connection.ts` is one connection of either framing, `wire.ts` the messages, `twopc.ts`/`zkchan.ts` the 2PC and proof channel), vendored TLS fork in `tls-fork/` (MIT, see `FORK-NOTES.md`) |
| SDK hooks | `client/RoutstrClient.ts` (`confidential` param, transport branch, `finalize` awaits settlement, `setConfidentialTransport` registry on `globalThis`), `client/resolveRequestContext.ts` (`requireConfidential` filter), `core/types.ts`, `bun.ts`/`node.ts` (register the transport) |
| routstrd hooks | `src/utils/config.ts` (`confidentialUpstream`, with `http2`), `src/daemon/index.ts`, `src/daemon/http/index.ts` (opt-in header → `routeRequests`) |

## Running it locally (real Venice, nothing announced)

**Sidecar and reference client only** (no node, no money; the sidecar signs
stub receipts). This is what `v3-check.sh` and `bench.sh` use.

```bash
P=$(pwd)   # project root
cd $P/crypto && cargo build --release -p cu-sidecar -p zkbench -p twopc
./zkbench/target/release/cu-sidecar --listen 127.0.0.1:7444 --upstream api.venice.ai:443 \
  --key-env VENICE_API_KEY --offer relay/offer.venice.json &
#   offer.venice.json: "http": ["2","1.1"] + the h2 block; offer.venice.http11.json: ["1.1"] only
#   (limits: --max-sessions 32, --max-body 8388608; 15 s setup, 180 s 2PC, 600 s to head_written,
#    600 s per request phase; run files kept --runs-keep-hours 24, 0 = removed at the end)
cd $P/crypto/client && export CU_PROVER=../zkbench/target/release/cu-prover CU_2PC=../zkbench/target/release/cu-2pc
node --experimental-strip-types src/driver.ts --sidecar http://127.0.0.1:7444 --trusted-host api.venice.ai \
  --model mistral-small-3-2-24b-instruct --max-tokens 40 --http 2 --requests 3     # or --http 1.1 | auto
#   more: --arm (armed, then "go" on stdin), --image --image-model z-image-turbo, --body-bytes N,
#   --refuse-first, --adv MODE (the attacks of v3-check.sh), --legacy-v2-socket
#   --trusted-host (repeatable; or CU_TRUSTED_HOSTS, comma-separated) is required: the driver has no
#   built-in provider host and exits 2 without one. The gate and bench scripts set CU_TRUSTED_HOSTS to
#   the host of CU_UPSTREAM unless it is set.
```

**With a node** (money: deposit, reservations, receipts). The node agent's
gate `crypto/tools/v3-node-check.sh` starts all of this on scratch state by
itself; by hand:

```bash
# mint (fake wallet)
cd /tmp/cu-mint && MINT_BACKEND_BOLT11_SAT=FakeWallet MINT_PRIVATE_KEY=TEST_PRIVATE_KEY \
  MINT_LISTEN_HOST=127.0.0.1 MINT_LISTEN_PORT=3338 MINT_DATABASE=/tmp/cu-mint/data/mint \
  MINT_INPUT_FEE_PPK=0 /tmp/cu-mint-venv/bin/mint &
# sidecar: as above, plus --node-settles (it hands the verified usage to the node)
#   (on loopback no token is needed; off loopback it requires CU_SIDECAR_TOKEN, and the
#    node sends the same value as CONFIDENTIAL_SIDECAR_TOKEN)
# node (routstr-core on confidential-2pc, v3): RELAYS points nowhere so nothing is published to
# Nostr. Unset OPENAI_API_KEY, ANTHROPIC_API_KEY and the like first: each one seeds its provider.
cd $P/routstr-core && DATABASE_URL=sqlite+aiosqlite:////tmp/node.db NSEC=<test nsec> \
  CONFIDENTIAL_SIDECAR_URL=http://127.0.0.1:7444 CASHU_MINTS=http://127.0.0.1:3338 \
  UPSTREAM_BASE_URL=https://api.venice.ai/api/v1 UPSTREAM_API_KEY=$VENICE_API_KEY \
  HTTP_URL=http://127.0.0.1:8010 RELAYS='["ws://127.0.0.1:9"]' ENABLE_ANALYTICS_SHARING=false \
  .venv/bin/uvicorn routstr.core.main:app --host 127.0.0.1 --port 8010 --ws-ping-timeout 300 &
#   v3 settings: CONFIDENTIAL_CONNECTION_DEPOSIT_MSAT (default max(abandon fee, session fee, 1000)),
#   CONFIDENTIAL_IDLE_TIMEOUT_S (default 120, at most the sidecar's h2.idle_secs - 10)
# UPSTREAM_BASE_URL seeds a `custom` provider, whose offer has 0 models (its public ids differ
# from the provider's). No env selects `venice`: stop the node after its first start, run this,
# and start it again; the offer's price_list then has the models.
sqlite3 /tmp/node.db "delete from upstream_providers where base_url not like '%venice%'; update upstream_providers set provider_type='venice';"
# credit without a mint (the key is <hex>, the credential sk-<hex>)
sqlite3 /tmp/node.db "insert into api_keys(hashed_key,balance,total_spent,total_requests,reserved_balance) values('<hex>',200000000,0,0,0);"
# reference client (credential: sk- key from /v1/balance/create, or a Cashu token);
# take a model from `curl -s 'http://127.0.0.1:8010/v1/confidential/offer?v=3'` (price_list)
cd $P/crypto/client && node --experimental-strip-types src/driver.ts --node http://127.0.0.1:8010 \
  --trusted-host api.venice.ai --model <model from price_list> --max-tokens 40 --http auto --requests 2 --auth <sk-…|cashu…>
```

For routstrd, use a scratch `ROUTSTRD_DIR` and add a `confidentialUpstream`
block (`routstrd/docs/confidential-upstream.md`). Run it with Bun and send
`x-routstr-verify: confidential`.

**Checks.**
- `crypto/tools/v3-check.sh` (**the sidecar + reference client gate**; real
  provider, no node; `CU_V3_PORT` picks the sidecar port): the offline
  self-checks, then 60 cases (58 without the two paid images), both framings: honest (one, several, error
  head, 200 kB body, decoy model, armed, refused-then-good, image), a v2
  socket, every attack (hidden HEADERS, TLS padding, suffix/model/cap swap,
  path, usage replay, image suffix, early record, no proof, own key share,
  2PC version tag (`h2-j-twopc-tag`; `h2-j-twopc-tag-old` for a `split-public-2` peer), forged refusals `h2-r-refusal-*`, a 9 MiB client message
  `h2-l-big-frame`: `error` 413 `frame_too_large` without `fault`; control records past the connection's allowance `h2-m-ctl-flood`; a 2PC client silent after its tag and salt gets no table byte `h2-n-silent-2pc`; a record the provider must reject, the rest held, `h2-t-bad-tag`, `h2-t-bad-tag-2`, `h11-t-bad-record`: the sidecar settles nothing and ends it as an early close with no answer), and the forced failure of "2" (fallback, withdrawal,
  return). `v3_eval.py` judges each case from the driver's output and the
  sidecar's own run files; exit ≠ 0 on any deviation. Two paid images
  (`CU_NO_IMAGES=1` skips them).
- `crypto/tools/v3-node-check.sh` + `v3_node_eval.py` (**the node gate, owned
  by the node work in routstr-core `confidential-2pc`**): starts a sidecar and
  a node on scratch state and checks every case's money outcome (deposit,
  reservation, fees) in the node's database. Includes the cancel-and-reuse
  attacks (`h2-k-rst-reuse`, `-rst-reuse-same`, `-rst-before-final`,
  `-rst-after-release`, `-ctl-headers`, `h11-k-extra-record`,
  `h11-k-pipelined`; driver `--adv rst-*|ctl-headers|extra-record`) and
  `h2-l-big-frame` (the oversized client message: deposit charged, `unused`),
  `h2-m-ctl-flood` (control records past the connection's allowance: `unused`)
  and `h2-m-hold-body` (the HEADERS released, the proven body held back: an
  abandoned request whatever the provider does; driver `--adv ctl-flood|hold-body`),
  `h2-n-silent-2pc` (`--adv silent-2pc`: no table byte, deposit `unused`),
  the early closes the client causes `h2-t-bad-tag`, `h2-t-bad-tag-2`,
  `h11-t-bad-record` (`--adv bad-tag|bad-record`: a record with a wrong GCM
  tag, or of random bytes, the rest held; the provider's alert and close are
  no answer: deposit charged `request_abandoned`, or the abandon fee kept),
  and the eviction cases `h2-n-evict-lone` (a lone spare goes only once no address
  holds more) and `h2-n-evict-own` (a hoarder's setup closes its own oldest),
  on a node restarted with 3 slots (`CU_TEST_MAX_SESSIONS`) that trusts
  loopback as its proxy (driver `--client-ip`).
- `crypto/tools/v3-routstrd-check.sh`: sidecar, node, stub mint and a
  scratch routstrd; curl through the local API (sequential, burst, forced
  "1.1"). Needs the SDK and routstrd checkouts built.
- `crypto/tools/provider-profile-check.py` (`--offer FILE --key-env VAR
  --model ID` for another provider): the provider assumptions A1–A14, live
  (A9 = the client's TLS offer, P-256 only; A11 = a KeyUpdate between head
  and body; A12 = the LF-only SSE framing the usage proof parses; A13 = a
  vision model bills an image as prompt tokens; A14 = a cap alias such as
  `max_output_tokens` in the private part does not lift the pinned cap);
  `--images` I1–I10 (three paid images, up to four more for I10: the other
  count key, an explicit size, the other format key in the private part); **`--h2` H1–H8, H10–H12** (§5.6: what framing "2" needs; H12 = an idle connection that answers no PING
  stays open for `h2.idle_secs` - 10; H10 = the
  provider's PING and SETTINGS stay within the sidecar's control-record allowance, 16 and one per 10 s,
  counted on the idle connection; H11 = the provider waits at least 5 s after its handshake for the HTTP/2
  preface, the sidecar's `H2_HEAD_PROMPT`: the tool writes the head 6 s late; idles one
  connection for `--h2-idle`, default the offer's `h2.idle_secs`, sends one
  body of `--h2-body-bytes`, default 8 MiB, one paid image; ends with
  `offer "2": yes | no, because …`). `--self-test` proves the negative
  controls of A and H offline. Needs OpenSSL ≥ 1.1.1 (`CU_OPENSSL`).
- `crypto/client/bench.sh [runs]` (bytes each way and time to first token:
  cold, armed, open connection, per framing) and `crypto/tools/shape-proxy.py`
  (a rate-limiting TCP proxy to put in front of the sidecar or node for
  shaped-link numbers: `--up-mbit 2 --down-mbit 50 --delay-ms 40`).
- `crypto/tools/adversarial-images.sh`, `stall-repro.sh` (repeated
  connections, fails below a success rate): ported to the v3 driver.
- `crypto/tools/regression-modality.py`: image/data-URI rejection per model (only relevant if you restrict models with the sidecar offer's `model_allowlist`; the shipped offer leaves it empty, since the node reserves a full-context prompt). Vision models are served and FAIL it by design: chat with image input works (`driver.ts --attach`, the PWA's Image button).
- `formal/`: `cd formal && lake build` (every theorem; no `sorry`, no axiom beyond Lean's three) and
  `lake env lean test/MoneyVectors.lean`, `test/DisclosureVectors.lean` (the models against the shared
  vectors). After a change to a rule the models cover (record windows, the sidecar's session rules, the
  disclosures, the money tables, the GOAWAY window, eviction), update the model and keep it building.
- `crypto/tools/ci-offline.sh` (what `.github/workflows/ci.yml` runs on every push and pull request; no
  provider, no secrets): the Rust unit tests, `provider-profile-check.py --self-test`, the reference client's
  offline checks, the client root store against `gen-client-roots.py`, every copy of a vector of
  `crypto/conformance/` byte-identical, a secret scan. `CU_CI_SKIP_CARGO=1` skips the Rust tests.
- Unit tests:
  - `crypto`: `cargo test --release -p cu-sidecar` (140, 1 ignored), `-p zkbench`, `-p twopc` (60 unit tests, 4 of the `cu-2pc` binary)
  - `routstr-core`: `.venv/bin/python -m pytest tests/unit -q`
  - `routstr-sdk`: `npx vitest run`, `npx tsc --noEmit`, `bun test tests/bun` (vitest
    reports those two files as failed: it cannot load `bun:test`)
  - `routstrd`: `bun test`
- Under a sandbox, some routstrd tests fail the same way on `origin/main`
  (subprocess and network tests).
- After merging upstream (see "Keeping the PR branches current" below), run all
  the unit tests and a live connection (the
  reference driver and the SDK's `fetchConfidential`). Upstream changes can break
  this code without a conflict: `_get_pricing_rates` gained a return value,
  `usable_price_entry` read the resulting error as "unpriced", and the offer had
  no models.

## Keeping the PR branches current

The three PR branches are kept current by **merging** `origin/main` into the
local `confidential-v3` branch and pushing it **fast-forward** to the fork
branch named in "Layout" (core and SDK: `confidential-2pc`; routstrd:
`confidential-upstream`). Never rebase them and never force-push: the PRs
carry review comments pinned to their commits, and a maintainer has pushed his
own commits to the routstrd branch.

1. Order: core, then SDK, then routstrd (routstrd bundles the SDK).
2. In each checkout: `git fetch origin fork`, check that local `confidential-v3`
   equals the fork branch (`git rev-list --left-right --count
   confidential-v3...fork/<branch>` is `0 0`; if the fork is ahead, someone else
   pushed: merge it first, never drop it), tag
   `backup/confidential-v3-pre-merge-<date>`, then `git merge --no-ff origin/main`.
3. Read every upstream commit that touches a file our branch changed, and reason
   about the combined behaviour, money paths first (reservation, settlement,
   refunds, rounding). A clean merge proves nothing (see the note above).
4. Gates: core `ruff check .`, `mypy .`, `pytest` (the whole suite, as CI runs
   it); SDK `npx tsc --noEmit`, `npx vitest run`, `bun test tests/bun`,
   `npm run build`; routstrd `bun run lint`, `bun test`, `bun run build` and a
   `start`/`daemon` run of the bundle. Compare failures to a run on
   `origin/main`. Then the node gate and a live connection.
5. routstrd: take upstream's `@routstr/sdk` pin and let `bun install` write
   `bun.lock` (never hand-edit it). Its CI installs the **published** SDK, so
   `validate` fails as long as the pin lacks an export our branch uses: with
   upstream's pin current, the only errors left are the confidential exports
   (`closeConfidentialConnections`, `drainConfidentialConnections`) that need an
   SDK release containing #112. Reproduce CI with `bun install
   --frozen-lockfile && bun run lint` in a scratch worktree (not here: it
   replaces the `node_modules/@routstr/sdk` symlink).
6. `git push fork confidential-v3:<branch>` (fast-forward only). Rebuilding the
   production node is a separate step (`routstr.md` in server-documentation).

## Protocol v3: state (2026-11-12)

| Part | State |
|---|---|
| `crypto/zkbench`, `crypto/twopc` | done: `pi_nk`, `pi_win`, `pi_c3s`; `split-public-3` with the version tag (its predecessor `split-public-2`, 2026-11-22: new garbling hash and row hash, N's input a mask fixed before the seed, input-label commitments; 2026-11-22/23, in place under the tag of `split-public-2`: N's key share carries a Schnorr proof of knowledge of its scalar; 2026-11-23: that final format renamed `split-public-3`, no other byte changed, `ks_prove`/`ks_verify` in `lib.rs`; 55 unit tests; `v3-check.sh` 53 cases without images); it replaced `split-public-1` on 2026-11-22 |
| `crypto/relay` (sidecar) | done; 138 unit tests; `v3-check.sh` clean in one run (51 cases without images, 2026-11-13). Canonical ClientHello; a failed HTTP/2 open counts only what no client can cause; a provider refusal of a stream is proven (`disclose_reset`) |
| `crypto/client` (reference driver) | done for both framings; run live against the sidecar by `v3-check.sh` and against a node by the node gate |
| `provider-profile-check.py` | A1–A13, `--images` I1–I9 and `--h2` H1–H8 pass against Venice (2026-11-12; H5 with 300 s idle, H6 with 8 MiB) |
| measurements | loopback and shaped links (2/50, 2/10 Mbit/s, 40 ms one way) with `bench.sh` + `shape-proxy.py`: `crypto/PROGRESS-CONFIDENTIAL.md` |
| `routstr-core` (node), `routstr-sdk`, `routstrd` | published on the forks (`confidential-2pc` in routstr-core and routstr-sdk, `confidential-upstream` in routstrd; PRs #855, #112, #155); their state and commands: `routstr-core/docs/confidential-upstream.md`, `routstrd/docs/confidential-upstream.md` |
| browser library, PWA | v3 with `split-public-3`: library `main`, pinned by the PWA at `d21ecea` (wasm built by CI); PWA 0.2.28 deployed |
| deployment | routstr.cypherpunk.today runs v3 since 2026-11-12 11:43 UTC; since 2026-12-26 10:14 CET node 0.5.1+gb26fcf5 (the points of the PR review: a sidecar failure costs nothing, reason `sidecar_failure`, unless the client had stopped reading; a cheap image costs at most its signed price; the setting `confidential_max_pending_per_ip`; since 2026-12-24 also: long prompts cost more for plain requests too: an override row's price steps up by the provider's factor; `CONFIDENTIAL_PRICE_BASIS=list`: confidential requests at no less than the provider's list price; PR branches core 8f6a2d7, SDK 1701777, routstrd e077aa6) and, since 2026-12-24 18:13 CET, sidecar `v3-d02096e` (current dependencies: CA keys with public private keys refused, no crash by nested JSON; signed rates of long prompts, `node_stopping`, `upstream_lost`; the offer names `tiers` for 32 models) (`split-public-3`; `h2.idle_secs` 300, offer `idle_timeout_s` 290), offer `http: ["2","1.1"]`, deposit 2000 msat |

Notes that outlive the port: the client needs `cu-2pc` next to `cu-prover`
(or `CU_2PC`). The sidecar dials the provider only when the ClientHello
arrives, so armed connections hold no provider connection. The node's uvicorn
needs `--ws-ping-timeout 300` (`docs/SETUP.md`). routstr-core persists most
settings in its DB, but `confidential_sidecar_url` is env-only (the routes
are mounted at startup), and the node must run as a single worker (offers,
connections and `/zk` admission are per process); it refuses to start in
confidential mode when it detects more than one.

## Browser client (separate repos)

`~/projects/routstr-confidential-web` (github jooray/routstr-confidential-web): the browser library
(`crates/client-wasm` = the client side of `twopc` + proof channel compiled to wasm, vendored copies of
`cu-crypto`/`twopc`/`zkbench` plus a wasm patch in `patches/`; TS package at the root).
`~/projects/routstr-confidential-pwa` (github jooray/routstr-confidential-pwa): the demo PWA, deployed by
GitHub Actions to https://jooray.github.io/routstr-confidential-pwa/ (pins the library by commit:
`node scripts/pin-lib.mjs <sha>`). Changes to `crypto/twopc`, `zkbench` or `cu-crypto` here must be re-vendored there
(`patches/README.md`); the library's `scripts/vendor-check.mjs` (a CI step) fails when its vendored crates are
not this repository's at `crates/vendor/UPSTREAM` plus its patch.
Both speak protocol v3 (`main`; v2 is archived on their `v2` branches). The PWA pins library `main` at
`d21ecea` with the wasm built by CI; PWA 0.2.28 is deployed, with a testing guide at `/testing/`.

## Gotchas

- **Never log or commit `VENICE_API_KEY`**, node nsecs or Cashu tokens. Scan
  diffs before committing.
- **The sidecar trusts its peer to be the node.** It does not check client
  credentials (the node does, before dialing it), so whoever reaches it spends
  the provider key. Off loopback it requires the node's token
  (`CU_SIDECAR_TOKEN` / `--token-env` on the sidecar, `CONFIDENTIAL_SIDECAR_TOKEN`
  on the node, env-only); never publish its port.
- **Never let a test node announce itself.** Set `RELAYS` to an unreachable
  relay, and stop test nodes when done (a forgotten node without `RELAYS`
  keeps re-announcing). The listing code now skips loopback/private URLs (merged
  upstream, PR #823).
- **Client and node trust the same roots** (the client a subset). The TLS
  fork's `utils/mozilla-root-cas.js` (SDK, `crypto/client/vendor/tls`, web
  library) is generated from the sidecar's pinned `webpki-roots` by
  `crypto/tools/gen-client-roots.py`, which drops the anchors with name
  constraints (the fork cannot enforce them) and writes `distrusted-spkis.js`
  beside it (the CA keys `rustls-webpki` refuses, TLS-24); re-run it on all
  three copies after a `webpki-roots` or `rustls-webpki` bump. Such a bump is
  the client's fix as much as the node's: a CA whose private key is public lets
  the node itself pose as the provider.
- **The reference driver against a remote node** needs `--node-pubkey` (or
  `CU_NODE_PUBKEY`, which the `tools/*.sh` scripts pass through) and an
  https/onion URL; loopback nodes need neither. `--no-verify-offer` needs
  `ROUTSTR_CONFIDENTIAL_INSECURE_TESTING=1`.
- **Rebuild after SDK changes.** routstrd uses the SDK via a
  `node_modules/@routstr/sdk` symlink to `../routstr-sdk`, which loads
  `dist/`, so rebuild it (`npm run build`), then routstrd's own `dist/`
  (`bun run build`), which bundles the SDK.
- **Test a routstrd bundle with `start` or `daemon`, not `--version`.** The CLI
  imports the daemon lazily, so a load-time failure shows only there. The
  `reflect-metadata` import at the top of both entry points must stay first:
  `@peculiar/x509` needs it before tsyringe loads, and in `dist/` its own import
  of it runs too late.
- **Each SDK entrypoint is its own bundle.** The confidential transport is
  registered on a `globalThis` symbol by the Bun/Node entrypoints; the
  browser-safe bundle never imports it.
- **routstrd needs Nostr discovery to fetch a node's models.** It only fetches
  models for discovered nodes, so a private, unannounced node must be in its
  provider list. This is a pre-existing limitation, not confidential-specific.
- **`crypto/` builds into `zkbench/target`** (see `crypto/.cargo/config.toml`).
- **The client's TLS stack is part of the 2PC soundness argument.** The node holds `s_hs`, so whatever
  the fork accepts after the provider's signature (between CertificateVerify and Finished, or as another
  encoding of the signature) is the node's choice of `th_SF`. Keep the TLS-17 to TLS-21 rules (TLS-20: an RSA signature has the length of the modulus; TLS-21: a protected record has the outer type 23) in all three copies
  of the fork (`FORK-NOTES.md`; `docs/TWOPC-NODE-GARBLING.md` §4) and their negative tests
  (`crypto/client/test/tls-fork-records-check.ts`, the `confidential-tls` tests of the SDK and the web
  library).
- **A client can never withdraw framing "2".** If you touch `H2Guard`, the
  ClientHello check or what the sidecar writes before the provider's first
  response, keep the rule: a failed open is only what no client can cause
  (the table in `H2Guard`'s doc comment). The three client stacks must keep
  writing the canonical ClientHello (`tls_v2.rs` has their bytes as a test
  vector); a fork change that adds or reorders an extension breaks every
  connection.
- **Check a provider before offering "2".** `provider-profile-check.py --h2`
  must end in `offer "2": yes` for the offer file you deploy, with the idle
  time you put in `h2.idle_secs`. Never rely on a Venice-specific behaviour:
  everything provider-specific lives in the offer file.
- **Node limits added by the v3 review (2026-11-12).** `CONFIDENTIAL_MAX_ACTIVE_PER_IP`
  (16 connections per address in all; a full node or address closes its
  longest-idle *used* connection, `closed` reason `evicted`, before it
  refuses a setup); 8 refused requests in a row end a connection; a request
  may name an offer only while it is served or 10 min after (old prices end);
  a security-relevant offer change retires live connections for further
  requests; `closed upstream_closed` carries `after_client_frames` when the
  client had control frames written on a connection without a request (then
  not row 5). **Limits added 2026-11-23:** a framing-"2" connection carries
  at most 16 control records and one more per 10 s since `head_written`
  (`CTL_BURST`, `CTL_REFILL` in `h2_session.rs`; each is a π_WIN with no
  request behind it); `upstream_closed_early` carries `client_caused` when
  the client held a request back or had a control frame written inside it
  before the provider closed (the node then settles an abandoned request,
  never row 8); the clients refuse a receipt whose cost is above
  `request_ok.reserved_msats` and bound a usage charge by the node's exact
  formula. **Added 2026-11-23 (second round), changed in the fourth:**
  under slot pressure a setup closes, after the idle used ones, one *unused*
  connection past `CONFIDENTIAL_EVICT_UNUSED_AFTER_S` (60 s; 0 never; in the
  signed offer as `evict_unused_after_s`, a connection keeps its offer's
  value) with nothing under way, of the address holding the most, or the
  asking address's own oldest when it holds as many as any (a setup never
  closes a connection of an address holding fewer than its own), and
  **always charges its deposit** (`closed` `evicted`, `unused: true`,
  deposit `evicted` with `evicted: {unused_at_address}`; row 13; the
  threshold `CONFIDENTIAL_EVICT_CHARGE_FROM` and `evicted_released` are
  gone, a stored value of the setting is ignored); setups claim slots under
  a lock, so a refused setup closes nothing, and close nothing while the
  node's last sidecar fetch failed; only under pressure, never on a timer
  (`PROTOCOL-V3.md` §8.4, risk 13); the SDK and browser pools then arm no
  spare for that node for 10 min. A framing-"1.1" request 1 that has no
  ClientHello 15 s after its acceptance does not hold the slot (evicting it
  releases the request). `CU_TEST_MAX_SESSIONS` lowers the node's 32 slots
  for the node gate only (`h2-n-evict-lone`, `h2-n-evict-own` run the node
  with 3 and trust loopback as the proxy, so the driver's `--client-ip`
  names each client's address). A request the
  node finalized without a receipt is stated on the last frame, signed
  (`request_outcome`, §12.10); the three clients check it. **Added
  2026-11-23 (third round):** a control record written while a request is
  in flight marks it at any position, before its first record too (the
  connection's first SETTINGS ACK excepted: every client sends it with its
  first request), and a GOAWAY does not refuse a marked request; an unused
  connection is not evicted in the 15 s after `head_written`; every number
  in a usage event is below 2^53 (sidecar, three clients, `cu_h2.py`: five
  copies of the rule, one vector file). **Fourth round (2026-11-23):** the
  node garbles only after the client's salt and first OT messages, and
  sends tables only as the client's MAC-COT upload progresses (no time
  fallback; `h2-n-silent-2pc` in both gates, `--adv silent-2pc`); a PING
  ACK owed to the provider (a server record since the previous one, at most
  2 per request) does not mark a request, and the clients hold a later
  SETTINGS ACK until `body_released`; the three clients hold a
  `request_outcome` to the node's ceiling per reason
  (`crypto/conformance/request-outcome-vectors.json`, copied to the SDK and
  library fixtures), to the frame and the deposit outcome beside it, and all
  three report a control socket that ended without the node's last frame
  while the node held money (also after a socket error or a malformed
  frame); a failed settlement before `body_released` releases the request.
  What the eviction rules do not give is in §8.4 (the address is not a
  party: behind a NAT, VPN or Tor exit another party's spares count toward
  it, so an honest spare there can be charged first, one deposit; the
  signed count is the node's word; a framing-"2" request accepted and never
  written shields its connection for 600 s). **Added 2026-11-24:** an early
  provider close settles a request only with a proven answer
  (`PROTOCOL-V3.md` §5.4.2): the client can make a provider close at will (a
  record with a wrong GCM tag, which π_WIN does not cover; in "1.1" an
  unproven body record), so `upstream_closed_early` settles nothing by its
  `response_bytes`, and the node's `provider_refused` path (row 8) is gone.
  After it the sidecar waits 60 s for `disclose_reset` or `disclose_head`
  (framing "1.1": it attests at once and takes `disclose_head` only), none
  after a `client_caused` close; without one the request is abandoned (the
  abandon fee, or the deposit on the connection's first request). A 5xx
  error head settled before `body_released` costs the abandon fee. A control
  record written outside a request marks the next request accepted or first
  written within the GOAWAY window. An honest client whose provider closes
  early with nothing provable pays the abandon fee or the deposit (risk 16).
  Clients: optional body padding (`confidential.padBucket`,
  `--pad-bucket`, off by default); routstrd `x-routstr-reuse-scope` narrows the
  reuse scope. **Also 2026-11-24, no wire change:** the node garbles only
  once its OT layer answered the client's first complete OT message (N's
  first byte on the KOS channel), at most a few garblings per process
  (`garble_slots`); both multiplexers refuse an empty frame; a disclosure
  (`disclose_head`, `disclose_reset`, `accept`) that overtakes the result
  of a records π_WIN is deferred, not fatal (`Session::deferred`); the
  first SETTINGS ACK and an owed PING ACK do not set `after_client_frames`;
  a usage event that repeats a key is refused (`parse_event`,
  `parseUsageEvent`, `parse_usage_event`; the `raw` usage vectors);
  framing "1.1" takes at most `3 + body_len/4096` body records; the
  clients refuse a protected record of outer type other than 23 (TLS-21)
  and bound a pre-release 5xx receipt and `settled_without_receipt` before
  release by the abandon fee; a deposit the database refused to charge no
  longer pays for the request it ends. **2026-12-08 (wire change, from the second
  opinion on `formal/`):** `head_written` carries `since_answer_ms` and the
  node (and the clients' pools) count the first idle time from the
  provider's first byte; `request_refused` carries `node_fault` and the
  clients judge row 6 by it alone; a provider close while a `request`
  waits for or is in its reservation is not row 5; the sidecar handles a
  disclosure that overtook a records π_WIN before writing anything more
  (`proof_done` returns when `st.deferred` is set); an evicted request
  with no deposit held keeps the abandon fee (reason `evicted`); a
  database error under a request is the node's (row 6); provider
  requirement H12.
- **mpz2 is pinned to the fork `github.com/jooray/mpz2`**, branch `routstr-ct-selects` (the rev is in
  `crypto/twopc/Cargo.toml`, `crypto/zkbench/Cargo.toml` and the library's `crates/client-wasm/Cargo.toml`):
  upstream `eaca5f9` plus branch-free selects on secret bits, with the same values and bytes
  (`docs/SECURITY-CLAIMS.md`, "Side channels"). Keep exactly one mpz2 source in each `Cargo.lock`. To move
  to a newer upstream, rebase the branch onto it, run mpz2's tests and both gates, and repoint all three
  `Cargo.toml` files (the library re-vendors). A git `insteadOf` that rewrites the fork's https URL to ssh
  makes cargo's built-in git fail to authenticate; `CARGO_NET_GIT_FETCH_WITH_CLI=true` works around it.
  The only Rust lockfile here is the workspace's, `crypto/Cargo.lock`.
- **Ports.** `v3-check.sh` defaults to 7462 and the node gate to 7461/8431;
  pick others (`CU_V3_PORT`) when several agents work at once, and stop every
  process you start.
- **Open items.**
  - `split-public-3` costs 16.47 MB node→client and 1.13 MB client→node per
    **connection** (82 kB and 16 B more than `split-public-1`, 64 B of it
    the key-share proof, no added round trip), plus about 1.5 MB each way for the proof channel's
    correlations; a cold request takes about 12 s on a 2/50 Mbit/s link
    (the uplink is the limit) against about 1.4 s on an armed connection
    and under 1 s on an open one. A cheating node can learn at most
    log2 8 = 3 bits per connection about fresh, single-use values (argued,
    idealized abort model; the ECtF argument for a malicious party is ours,
    mpz2 documents the conversion as semi-honest). `split-public-1`
    let a prepared node pass stage A1 with a wrong sum
    with probability about 2^-23 per connection (the handshake then failed);
    since `split-public-2` that is fixed. The garbler-only construction, π_WIN and the
    frame rules have no published proof and need external review
    (`PROTOCOL-V3.md` §4, §10; `docs/SECURITY-CLAIMS.md`).
  - `split-public-3` (2026-11-23) is the final `split-public-2` under a
    new tag and offer value. `split-public-2` was rolled out on 2026-11-22
    and changed in place a day later (the node's key-share message gained
    a proof of knowledge of its scalar, `P_N ‖ e ‖ s`, 129 bytes instead
    of 65, under the unchanged tag), so two builds with one tag failed at
    the key share with a message-length error. The rule since: a change to
    `crypto/twopc` that alters wire bytes gets a new tag and offer value
    and a joint rollout (old and new peers refuse each other at the tag;
    clients report an offer with an older name as
    `node_protocol_outdated`). The browser library must vendor
    `crypto/twopc` and `crypto/conformance/twopc-hash-vectors.json` from
    the same commit (`npm run check:vendor` there).
  - The sidecar's guard does not see a provider that fails only once a
    request's records arrive (the body is the client's); the profile check
    and the client's fallback cover that.
  - Pre-warming (SDK `client/confidential/pool.ts`, the `prewarm` option; routstrd
    `confidentialUpstream.prewarm`): an armed connection is bound to the
    credential only, with one pre-warmed proof channel
    (`/zk?proof=zkchan`, `cu-prover --channel`, `zkbench/src/channel.rs`)
    holding the correlations for π_NK and the first π_WIN and π_C3S;
    per-proof `/zk?proof=pi_*` is the fallback. On a kept framing-"2"
    connection every client tops the channel up while idle (channel version 2,
    `topup` / `TopupGrant`, PROTOCOL-V3.md §9.2: one 900 000-correlation step,
    ~610 kB, while the chain holds less than a step; a request that starts
    meanwhile waits for it); measure with `crypto/tools/v3-topup-bench.sh`
    (`CU_NO_TOPUP=1` for the old behaviour). An old client (channel version 1)
    falls back to one socket per proof.
  - The browser library and the PWA are on v3 (`main`; PWA 0.2.28 deployed,
    pinning library `d21ecea`, whose `wasm/pkg` is the CI build).
  - v3 is published (2026-11-12) and in the upstream PRs (core #855, SDK #112,
    routstrd #155); routstr.cypherpunk.today runs it. The SDK release and
    routstrd's `@routstr/sdk` bump are the maintainers' step.
  - The sidecar and prover are not yet in any upstream repo.
