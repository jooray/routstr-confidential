# routstr-confidential protocol v3

2026-11-11. Normative specification. It replaces protocol v2. `PROTOCOL-V3-DRAFT.md` has the reasoning. §12
is the complete wire format; the list at the end names what changed from the 2026-11-11 draft.

Words: C = client, N = node (the routstr node and its sidecar; "node" and "sidecar" where the difference
matters), U = the upstream provider. "Record" = TLS 1.3 record. "Frame" = HTTP/2 frame. MUST/SHOULD/MAY as in
RFC 2119.

## 1. What changes from v2, in one page

| | v2 | v3 |
|---|---|---|
| Unit | a session = one request | a **connection** that carries **requests** `(sid, n)` |
| HTTP to the provider | HTTP/1.1 | **framing** `"2"` (HTTP/2, many sequential requests) or `"1.1"` (one request), chosen per connection from the offer |
| Two-party key schedule | 31 garbled SHA-256 compressions, 22.1 MB down | split key schedule, public inner states: 22 compressions, 16.5 MB down |
| Proof that C's records are what they must be | π_C2S (one record) | **π_WIN** (any number of windows, any number of records) |
| Held at the setup | a full-context reservation | a **connection deposit** |
| Reservation | per session, at the setup | per request, at the `request` |
| Pre-warm object | a session bound to model, `max_tokens`, body length | a connection bound to the credential only |
| Version | `v = 2` | `v = 3`; a v3 node refuses v2, a v3 client refuses a v2-only node, both with an explicit upgrade error (§11) |

What does **not** change: the trust model and the confidentiality guarantees of the paper's §2 (P1, the key
stays from C; P2, prompt and response stay from N; the binding of model, caps and usage), under the extra
assumptions and with the residual risks of §4 and §10; the roles (C is the TLS
client of U, N relays records and writes the credential in epoch 0); ECtF and the joint P-256 share; the
node-only authenticated garbling construction; π_NK and π_C3S; the chat suffix and its offer block
(`docs/CHAT-SUFFIX.md`); image rules (`docs/CONFIDENTIAL-IMAGES.md`); the attestation and receipt signatures;
the usage-based settlement and the abort rules, read per request.

What **does** change for privacy beyond confidentiality (§9.1, §10): requests on one framing-`"2"`
connection are linkable for the provider, its CDN and network observers; the connection's traffic secrets
protect up to `h2.max_requests` requests; receipts and attestations of one connection are linkable to each
other; and the body length is exact unless the client pads (§9.3). A user who does not want connection
linkage turns reuse or HTTP/2 off (§9.1).

The three legs, to avoid confusion about "HTTP versions":

```
app ──HTTP/1.1, OpenAI API──► routstrd ──WebSocket──► node ──► sidecar ──TCP──► provider
                                 └────────── TLS 1.3, framing "2" or "1.1" ─────────────┘
```

The local API of routstrd does not change. The framing is a property of the inner TLS connection to the
provider only. An application never sees it.

## 2. Offer and negotiation

### 2.1 Sidecar offer file (the operator's switch)

The operator states what their upstream supports. Nothing is probed or assumed.

```json
"http": ["2", "1.1"],
"h2": {"probe_path": "/api/v1/models", "max_requests": 100, "max_lifetime_s": 3600}
```

- `http`: the framings this sidecar serves for this upstream, **in the operator's order of preference**.
  At least one. `"2"` requires the `h2` block. Default when absent: `["1.1"]`.
- `h2.probe_path`: a cheap authenticated GET path of the provider (§5.2). `max_requests` 1..1000 (default
  100). `max_lifetime_s` 60..86400 (default 3600). `idle_secs` 20..3600 (default 300): the sidecar's own
  idle limit and the ceiling of the node's `idle_timeout_s`; an operator sets it no longer than the idle
  time `provider-profile-check.py --h2` passed H5 with (the shipped Venice file: 300). `kinds`: §12.1.
- The sidecar stops offering `"2"` after 5 consecutive HTTP/2 connections failed to open, logs it, and
  offers it again after 10 minutes. The withdrawal is for every client, so a failed open is only what no
  client can cause. It is one of: the provider closed without sending a byte in answer to the ClientHello
  (which is canonical, §12.5, so its bytes are the offer's up to three opaque values; N relays no other
  client record before the provider's first byte, and after it at most one ChangeCipherSpec, exactly
  `14 03 03 00 01 01`, and one application-data record with the header `17 03 03 00 35`, the Finished
  without padding); a verified handshake did not select `h2`; the provider closed within 10 s of the
  connection head, with no response to a request yet, no client record written to it since the head, and
  the head written within 5 s of the provider's first byte (a client that delays its Finished, π_NK or
  `release_head`, or whose own record made the provider close, is not counted). The 5 s run from the
  provider's first byte, not the dial: everything a client can do to delay the head comes after that byte,
  and no provider timer that waits for the HTTP/2 preface starts before it. So a client can time a counted
  close only against a provider that ends a connection whose preface comes less than 5 s after its own
  flight; an operator offers `"2"` only for a provider that waits longer (such a provider would also fail
  honest clients on slow links). (N cannot see a GOAWAY: it is encrypted. It sees the close that follows.) A response to the
  connection's first request resets the count. A provider that fails only once a request's records
  arrive is not detected here (the body is the client's): the profile check and the client's fallback
  (§2.3) cover it. While withdrawn, a `setup` for `"2"` is refused with `code: "h2_withdrawn"` and
  `GET /offer` lists `"2"` no longer.
- `crypto/tools/provider-profile-check.py --h2` checks what framing `"2"` needs from a provider (§5.6) and
  is what an operator runs before adding `"2"`.

### 2.2 Node offer (signed)

`GET /v1/confidential/offer` returns the signed offer. An offer is served while it equals the offer the node
would sign now (fetched or not); a request may name an older one for 10 minutes after it stopped being the
current one, and a framing withdrawn meanwhile does not end a live connection (§3.3). The offer has:

- `v: 3` (exactly; no list).
- `http`, `h2`: copied from the sidecar.
- `twopc: "split-public-3"`: the key-schedule protocol (§4).
- `connection_deposit_msat`, `idle_timeout_s`, `evict_unused_after_s` (§8).
- everything v2's offer has: `upstream_host`, `head_template` (framing `"1.1"`), `chat`, `images`,
  `price_list`, `session_fee_msat`, `abandon_fee_msat`, `max_tokens_cap`, …
- `upstream_models` (optional): public id → the provider's own id, for the chat models of `price_list`
  whose two ids differ (§12.1). The request, `price_list`, `/v1/models` and the receipt's `model` name the
  public id; the chat suffix pins the provider's id. **Only a provider prefix may differ:** each provider id
  ends with `"/"` + its public id. C refuses an offer that maps a public id to anything else, and N leaves
  such a model out of its offer (else a node could pin a cheaper model under the id C pays for).
- `context_lengths` (optional): public id → the prompt limit in tokens each chat reservation for it is
  sized by (§12.1, §12.10). C bounds a request's `reserved_msats` only with this number.

### 2.3 Client choice

1. C verifies the offer as in v2, plus: `v == 3`, `twopc` is one it implements, `http` is a non-empty list
   of known values, the `h2` block is in range and `probe_path` is a trusted API base plus `/models`,
   `connection_deposit_msat` is at most the client's configured maximum.
2. C takes the first entry of `http` that it supports and has not marked bad for this node.
3. **Fallback.** If a connection with framing `"2"` fails before the body of its first request was released
   (handshake, ALPN, connection head, the provider closing), C marks `("2", node)` bad for 10 minutes and
   serves the request on `"1.1"` on the same node, when the offer lists it. After a body was released the
   v2 rule holds: no retry elsewhere.
   A connection lost before C sent its ClientHello, without a word from the node (C's own network, a
   timeout, a 2PC or proof channel that broke), is not such a failure: N dials the provider only for the
   ClientHello, so nothing was learned about its HTTP/2. C marks nothing bad and MAY open one more
   connection of the same framing. A refusal by N (a status, a `code`, a `fault`) falls back as above.
4. A client MAY be configured to use only one framing (`confidential.http: "2" | "1.1" | "auto"`, default
   `auto`).

## 3. Connection lifecycle

One state machine for both framings. Messages are JSON text frames on `/v1/confidential/ws?session_id=<uuid>&v=3`;
TLS records are binary frames; proofs run on `/v1/confidential/zk` (the pre-warmed proof channel, or one
socket per proof).

```
          setup                2PC preprocessing, key share
 C ──────────────► N   OPENED ─────────────────────────────► ARMED
                                                               │ ClientHello (framing "1.1": after request 1)
                                                               ▼
                         HANDSHAKE ── joint key schedule, N verifies the handshake ──► π_NK, release_head
                                                                                              │ head_written
                                                                                              ▼
            ┌──────────────────────────────────────────────────────────────────────────── READY
            │ request n            records, π_WIN, release        response      disclose / accept / disclose_head / disclose_reset
            └─► REQUEST(n) ───────────────────────────────► RELEASED ─────────► settlement, receipt ──► READY | CLOSED
```

| State | Framing `"2"` | Framing `"1.1"` |
|---|---|---|
| ARMED | waits for the ClientHello | waits for `request` 1, then the ClientHello |
| connection head (epoch 0, written by N) | preface, SETTINGS, WINDOW_UPDATE, the probe request with the credential, RST_STREAM (§5.2) | the request head of request 1 with the credential (§6.1) |
| READY after `head_written` | accepts `request` *k* | request 1 is already open; its records follow |
| after a settled 2xx | READY | CLOSED |
| requests per connection | up to `h2.max_requests`, sequential | exactly 1 |

Why the order differs in one place: an HTTP/1.1 head names the path and `Content-Length`, so it belongs to
a request, and N must know the request before it commits to the head. The HTTP/2 connection head names no
request.

### 3.1 `setup`

`C → N  {"type":"setup","v":3,"http":"2"|"1.1","nonce_c":<64 hex>,"armed":<bool>,"auth":<credential>,"offer_sig":<sig>}`

- No request terms (`kind`, `model`, `max_tokens`, `variant`, `count`, `len`, `suffix`) and no fee fields:
  a setup that names one is refused.
- The node, before it dials the sidecar: `http` is offered; `offer_sig` names an offer it signed and
  remembers; the credential is valid; the **deposit is reserved** (§8). Not enough balance: `error` 402,
  nothing garbled. The node records which offer the connection was opened on.
- `N → C  {"type":"ready","v":3,"http","sid","nonce_n","pubkey","zk_token","sig_scheme","armed","head_len"?,"h2"?,"deposit_msat"}`.
  `sid` names the connection.
- Then the 2PC preprocessing (§4) and the joint key share. `armed: true` stops here; the sidecar has no
  provider connection. An armed connection lives at most 10 minutes.

### 3.2 Handshake and connection head

As v2 (ClientHello with exactly the joint share, one suite, no PSK; N verifies the certificate chain, the
hostname, CertificateVerify and both Finished messages), with:

- The ClientHello is the canonical one of §12.5; N relays no other.
- ALPN: framing `"2"` exactly `h2`, and N requires EncryptedExtensions to select it; framing `"1.1"` exactly
  `http/1.1`.
- C gets `c_hs`, `s_hs`, `s_ap_0`, `c_ap_1`; N gets `K_0`, `IV_0`. Anchors `h1 = SHA256(c_ap_1)`,
  `h2 = SHA256(s_ap_0)`, `hk` as v2.
- `c_commit`, π_NK over the connection head template of the framing, `release_head`; N writes the head
  record and a KeyUpdate in one write; `head_written`.
- C sends no record between its Finished and `head_written`.

### 3.3 `request`

`C → N  {"type":"request","n":k,"kind":"chat"|"images","model", "max_tokens" | "variant","count", "body_len","auth","offer_sig","session_fee_msat","abandon_fee_msat"}`

- `n` = the number of the last accepted request + 1, first 1 (a refused request does not use up its
  number). One request at a time.
- The node does what a v2 setup did: the model is served confidentially and priced by the named offer, the
  fees are echoed, the credential is validated (it may differ from the setup's), and the request is
  **reserved**: chat, a full-context prompt plus `max_tokens`; images, `msat_per_image × count`. The named
  offer's connection-level fields (§12.1) MUST equal those of the offer the connection was opened on, else
  the request is refused with `offer_changed` (C opens a new connection, or names the old offer).
- `N → C  {"type":"request_ok","sid","n","suffix", "stream"? (framing "2"), "head_len"? (framing "1.1"),
  "reserved_msats"?}`. `reserved_msats` (N adds it when relaying; a sidecar alone has none) is what N
  reserved for the request, the number its receipt names: C holds it as the bound of a charge of the
  reservation (§8.3) and refuses a receipt naming another `reserved_msats`.
- **A refused request leaves the connection READY** (`{"type":"request_refused","n","status","reason"}`)
  when C has sent no record for it. C MUST wait for `request_ok` before sending records. (The prototype
  ended the connection; a 402 then cost a handshake.) In framing `"1.1"` a refused request 1 may be
  followed by another `request` 1 while the connection is still ARMED.
- **Which offers are served.** An offer is served while it equals the offer the node would sign now. A
  quiet node does not need a fetch to know that: when the offer a `setup` or `request` names was not served
  in the last 60 s, the node first builds its current offer (the path of `GET /v1/confidential/offer`, with
  its caches) and then judges the named one against it. The node remembers a signed offer for 10 minutes
  after it was last the current one **or while a connection opened on it is alive** (for the comparison of
  connection-level fields). Rates are frozen per request from the offer the request names, and a request
  may name an offer only **while it is the current one or for 10 minutes after it stopped being so** (else
  `offer_expired`): old prices never outlive a price change by more than that, whatever the connection's
  lifetime, and an unchanged offer never expires on a node nobody fetched it from. C refetches the offer on
  `offer_expired` (and SHOULD every 10 minutes) and names the newest; a price-only change keeps the
  connection.
- **Security-relevant changes retire live connections.** Once the node's current offer (built as above,
  so no fetch is needed) has a `v`, `twopc`, `upstream_host`, `head_template`, `chat`, `h2` or `images`
  block (prices aside) that differs from the offer a connection was opened on, that connection takes no
  further request (`offer_changed`, whichever offer the request names): a changed suffix or head is in force
  for every request from then on. A changed `connection_deposit_msat`, `idle_timeout_s` or
  `evict_unused_after_s` applies to new connections only. Framing `"2"` withdrawn (§2.1) does not end live connections: for a connection that is
  already open the node does not test whether the named or the current offer still lists its framing (a
  request on a live `"2"` connection that names the new offer, without `"2"` in `http` and without the `h2`
  block, is accepted); a new `setup` for the withdrawn framing is refused. Rotating the provider credential means restarting the sidecar,
  which ends every live connection (`fault`, deposits released, §12.10 row 4).

### 3.4 Records, proof, release

C sends the request's records (§5.3, §6.2). N holds them as the framing says, sends `zk_params` for
π_WIN (§7.1), C proves, N writes the records to U and sends `{"type":"body_released","n"}`. From here the
reservation is at stake.

### 3.5 End of a request

| Outcome | C sends | Proof | Node |
|---|---|---|---|
| chat, 2xx | `disclose` (the usage event to the end of the response) | π_C3S | charges the usage at the frozen rates |
| images, 2xx | `accept` | none | charges `msat_per_image × count` |
| status ≥ 400 | `disclose_head` | framing `"2"`: π_WIN under `s_ap_0`; `"1.1"`: π_C3S head mode, as v2 | v2's error rules by status |
| framing `"2"`, the provider refused the stream unprocessed (`RST_STREAM(REFUSED_STREAM)`, or GOAWAY below it) | `disclose_reset` (before or after `body_released`) | π_WIN under `s_ap_0` | as a 429: the session fee if still due; C may run the request again elsewhere |

N answers with the attestation (per request), then the receipt (signed by the node, bound to `sid`, `n` and
the attestation). Framing `"1.1"`: the attestation is sent when the provider closes the connection, before
C's disclosure (its anchor is the end of the connection). Abort rules: §12.10.

### 3.6 End of a connection

`{"type":"closed","reason":"idle"|"max_requests"|"max_lifetime"|"max_bytes"|"upstream_closed"|"error_settled"|"done"|"evicted"|"ended","deposit":{…}}`
(§12.9 says when each applies). `done` is the normal end of a `"1.1"` connection. The `deposit` object is §8's outcome. Any protocol
violation or failed proof: `{"type":"error","status","reason"}` and the socket closes.

## 4. Two-party key schedule: `split-public-3`

Base: v2's node-only authenticated garbling (`docs/TWOPC-NODE-GARBLING.md`): N garbles with three-halves
tables, its wire masks are authenticated to C by IT-MACs over Ferret COTs, C checks every AND gate with a
64-bit row before it uses an output. ECtF is unchanged. `split-public-3` is the variant this document
specifies and the only one a v3 node or client runs. Against `split-public-1` (the variant of v3 from
2026-11-12) it has the same circuit and stages, a new garbling hash and check-row hash, N's circuit input
fixed before the challenge, commitments to the other input labels, and N's proof of knowledge of its
key-share scalar (§4.1).

History: `split-public-2`. It replaced `split-public-1` on 2026-11-22 with everything named above except
the proof of knowledge. That proof was added on 2026-11-22/23 under the unchanged tag and offer value, so
for a day two builds that both called themselves `split-public-2` did not interoperate (they failed at the
key share with a message-length error, after the preprocessing). `split-public-3` (2026-11-23) is
byte-identical to the final `split-public-2` except for the tag and the offer value. The new name exists
so that every older peer is refused at the tag, before any preprocessing.

Change: `HMAC(k, m) = f(OS_k, pad(f(IS_k, m)))`, `f` the SHA-256 compression function. Every inner digest
moved out of the circuit has a public message (a fixed HKDF label and a transcript hash); the extraction
`HS = HMAC(salt, Z)`, whose message is the secret `Z`, stays whole in the circuit. The circuit computes only the pad states `IS_k`, `OS_k` of the four
secret keys (HS, the derived secret, MS, `c_ap_0`), the outer compressions, and the three anchors.
`IS_k` is a **public output** of its stage; both parties compute the inner digest `f(IS_k, m)` in the
clear; N sends the labels of the digest's input wires; C pins them by pointer checks against opened,
authenticated masks (as v2 pins the transcript hash). `OS_k` never leaves the circuit.

One circuit, five stages, a consistency check per stage before C uses any output of that stage:

| Stage | Garbled | Opened |
|---|---|---|
| A1 | `Z = x_C + x_N mod p`; `HS = HMAC(salt, Z)`; `IS_HS`, `OS_HS` | `IS_HS` (public) |
| A2 | `c_hs`, `s_hs`, `dHS` from `OS_HS`; `IS_dHS`, `OS_dHS` | `c_hs`, `s_hs` (public), `IS_dHS` (public) |
| A3 | `MS` from `OS_dHS`; `IS_MS`, `OS_MS` | `IS_MS` (public) |
| B1 | `c_ap_0`, `s_ap_0` from `OS_MS`; `IS_c0`, `OS_c0` | `s_ap_0` (C), `IS_c0` (public) |
| B2 | `K_0`, `IV_0`, `c_ap_1` from `OS_c0`; `h1`, `h2`, `hk` | `c_ap_1` (C), `K_0 ‖ IV_0` (N), anchors (public) |

- 22 garbled compressions, 479 022 AND gates. Measured: 16.47 MB node → client, 1.13 MB client → node
  (16 467 057 and 1 134 246 bytes with OT traffic and multiplexer headers; payload of the protocol
  messages 15 989 810 and 690 bytes).
- **Label-check pairs** (new, mandatory): for every output wire C reports to N, N sends in preprocessing
  the salted hashes of both candidate labels. C checks its label against the pair before it reveals
  anything and aborts on a mismatch. The pairs **augment** the report hash (C still sends one hash over
  its reported labels, so it cannot report a bit it has no label for); what they remove is v2's weakness
  that the bare hash was a value N could test offline against candidate labels.
- The variant with zero-knowledge proofs of the inner digests (`Proven` in the prototype) is not part of
  v3 and is removed from the code.
- **Version tag.** The first message of the 2PC channel in each direction is the ASCII tag
  `routstr-2pc/split-public-3\n` (27 bytes). A peer that reads another tag, including
  `routstr-2pc/split-public-2\n` and `routstr-2pc/split-public-1\n`, ends with `twopc_version_mismatch`;
  the offer names the variant as `twopc: "split-public-3"`, and a client refuses an offer whose `twopc` it
  does not implement (§2.3): one that names `split-public-2` or `split-public-1` as outdated
  (`node_protocol_outdated`, as an offer with `v` below 3), any other as unsupported.

Security statement (informal; no proof, external review outstanding, as for v2):

- A cheating node learns at most log2 8 = 3 bits per **connection** of additional selective-failure leakage
  about fresh, single-use values, **in the idealized abort model** (eight observable outcomes after
  preprocessing: the ECtF abort, an abort in each of the five stages, the server Finished failing,
  success), conditional on the ECtF argument (a malicious N is limited to input substitution and cannot
  select the ECtF abort; `docs/TWOPC-DESIGN.md`, ECtF) and on the garbling argument. In preprocessing N
  also observes whether its KOS consistency checks, the product check and the openings pass: predicates on
  C's fresh OT keys, not on a key-schedule value. It is not a bound on all N learns: N
  also gets its intended outputs (`IS_k`, `c_hs`, `s_hs`, the anchors, `K_0 ‖ IV_0`). A full proof must
  enumerate every distinguishable result of malicious ECtF, OT, preprocessing, report checks, TLS
  verification, timeouts and errors; that is not done.
- Assumptions beyond "HMAC-SHA256 is a PRF", for both parties, because both see `IS_k`: (1) `f` keyed by
  its chaining input is a PRF; (2) `OS_k` is pseudorandom given `IS_k` (the two assumptions of Bellare's
  HMAC proof, CRYPTO 2006, used directly; his theorem is for one key with hidden pad states and does not
  by itself prove this chain of keys with public `IS_k`, several outputs per key for different parties
  and public anchors: that hybrid argument is not written); (3) **the inner digests of one key are
  pairwise distinct**: under one `OS_k` the circuit derives several outputs, and two equal inner digests
  give equal outputs (`d_c0 = d_s0` would make `c_ap_0 = s_ap_0`, which C holds, and give C `K_0`; a
  `"derived"` digest equal to `d_c` or `d_s` would expose the derived secret and MS; `d_upd = d_key` would
  make `c_ap_1 = K_0`). The messages of
  one key always differ in their fixed HKDF labels at fixed positions of the block, and `IS_k` is known,
  so an equal pair is a collision of the SHA-256 compression function under a known, unchosen chaining
  value (generic cost about 2^128). In v2 the secret inner key covered this; here it is an explicit
  assumption (`docs/TWOPC-DESIGN.md`, "Assumptions"); (4) the anchors `h1`, `h2`, `hk` are public hashes
  of secrets that are also used as HKDF and AES-GCM keys; that this does not weaken those keys holds with
  SHA-256 as a random oracle and is assumed.
- Soundness against a cheating node: a wrong evaluation passes the five per-stage checks with
  probability ≤ 2^-60.6 per connection whose server share N did not choose. The argument needs that N
  fixes everything that determines C's pointer bits before C's challenge seed (§4.1), that C's share is
  hidden from N (DDH in P-256: the share is a function of N's view and of C's Diffie-Hellman point, so it
  is hidden only computationally, whatever N feeds into the conversion; the reduction is not written
  out. A sketch of it needs that N knows the discrete logarithm of its key share: N proves it in the key
  share (§4.1), and the sketch extracts it by rewinding, with SHA-256 in the proof's challenge and
  HKDF-Extract as random oracles), that C accepts at most two
  server flights per signature of U (§9.4; N holds `s_hs` and chooses `th_SF` among the flights C
  accepts) and, for `th_SH`, which N relays before stage A2, that `f` keyed by its chaining input behaves
  as a random function. Argued, no proof, no review (`docs/TWOPC-NODE-GARBLING.md` §4). In `split-public-1` N sent its input labels after the
  challenge, and a prepared N passed stage A1 with a wrong sum with probability about 2^-23 per connection
  (the handshake then failed; no use against a traffic secret is known).
- Garbling privacy against a cheating client: proven by Rosulek and Roy's Theorem 3 (CRYPTO 2021) with the
  hash family their paper recommends (§4.1), for inputs fixed before garbling, with AES under the revealed
  key modelled as an ideal permutation; the staged use here (tables in preprocessing,
  inputs later, stage inputs that depend on earlier outputs) is assumed (`docs/SECURITY-CLAIMS.md`,
  claim 6).
- Round trips compared with v2, measured: +2 in the handshake call (A1, A2, A3: each stage's public output
  must reach N before it sends the next stage's digest labels) and +0.5 in the application call (N sends
  the B1 labels without waiting for C; B2 needs C's B1 report).
- Where the stages run: A1, A2 and A3 run in one call that starts when the ServerHello arrives. After A2
  both parties hold `c_hs` and `s_hs`; A3 follows at once, while C decrypts and verifies the server flight,
  so A3 is done before C sends its Finished. B1 and B2 run after the server Finished (they need `th_SF`);
  N has `K_0` only after it verified the handshake inputs it fed in.

### 4.1 What `split-public-3` specifies

Parties: C = evaluator, OLE sender, MAC key Δ_B; N = garbler, OLE receiver, garbling offset Δ_A. Conventions:
a 128-bit value is a `u128` whose 16 bytes are little-endian (`hi` = bits 64..127, `lo` = bits 0..63; bit 0 of
a label is its pointer bit). GF(2^64) = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1); a `u64` is the polynomial whose
coefficient of x^i is bit i, `xtime(a) = (a << 1) ⊕ (0x1b & −(a >> 63))`, and `a·b` is the reduced product.
`AES_k(v)` is AES-128 under the 16-byte key k on the 16 bytes of v. Field elements are integers mod the
P-256 prime p, on the wire as 32 bytes little-endian.

**The garbling hash.** `hparams` = 32 bytes: the AES-128 key `k_g` (bytes 0..16, as given to the cipher),
`u1` (bytes 16..24) and `u2` (bytes 24..32), both u64 little-endian. With `U_{a,b}(τ) = (a·τ) ‖ (b·τ)` (high
half, low half), `σ(Y) = xtime(hi(Y)) ‖ xtime(lo(Y))` and `Y = X ⊕ U_{u1,u2}(τ)`:

`H_g(X, τ) = AES_{k_g}(Y) ⊕ σ(Y)`.

The three-halves gate takes `lo(H_g)` as the 64-bit half and bit 127 as the control bit. Gate tweaks:
`τ = 3·gid + slot`, gid the 0-based index of the AND gate in the whole circuit (not per stage), slot 0 for
input A, 1 for B, 2 for A ⊕ B; all below 2^63. N draws `hparams` per session from a generator seeded by the
OS, before garbling, independently of every label. C applies no check to `hparams`: it protects only N.

**The check-row hash.** After the seed both parties compute
`rparams = SHA256("routstr-twopc-ag chi" ‖ seed ‖ "row-params" ‖ hparams)` (ASCII labels, the 32 seed
bytes, the 32 bytes of `hparams`) and read the 32-byte digest with the layout of `hparams`: `k_r`, `u_r1`,
`u_r2`. For the row wire at position idx of stage s (0..4), with `τ = s·2^32 | idx`:

`row(X; s, idx) = lo(AES_{k_r}(H_g(X, 2^63 | τ) ⊕ U_{u_r1,u_r2}(τ)))`.

Rows and `Y_N` are formed with `row` where the consistency check of `docs/TWOPC-NODE-GARBLING.md` §4 uses a
row hash; their sizes are unchanged (8 bytes per row wire and per stage).

**N's circuit input.** Before garbling N draws ρ uniform in [0, p): 32 random bytes read as a little-endian
integer, redrawn while ≥ p. ρ is N's input to the circuit, bit j on the j-th wire of N's input (LSB first).
N sends the 256 labels of ρ (`gl`, 4 096 bytes) before it reads the seed. In the handshake, as soon as its
ECtF returned the share `x_N`, N sends `δ = (x_N − ρ) mod p` (32 bytes) and wipes ρ. C refuses a δ ≥ p
(an error, the session ends), computes `x_C' = (x_C + δ) mod p` and uses `x_C'` as its circuit input: for
the bits `d = x_C' ⊕ b` it sends and for the pointer checks of its input labels. The circuit computes
`x_C' + ρ = x_C + x_N mod p`.

**Input-label commitments.** C's first message on its channel is `in_salt`, 16 random bytes. For each wire w
whose mask N opens to C as an input mask (C's 256 input wires, then the 2 304 digest wires, in that order;
w is the wire's feed id, 0..2815) and each pointer bit p, with `P_{w,p}` the label of w with pointer bit p:

`com(w, p, L) = SHA256("routstr-twopc-ag input label" ‖ in_salt ‖ w as 4 bytes big-endian ‖ p as 1 byte ‖ L)[0..16]`.

N sends `in_com` = `com(w, 0, P_{w,0}) ‖ com(w, 1, P_{w,1})` for every such wire (2 560 × 32 = 81 920
bytes) after `gl` and before it reads the seed. For every label L C receives on such a wire (its own input
after the corrections, the digest labels of each stage) it checks `com(w, lsb(L), L)` against the entry
for `lsb(L)` of w's pair in `in_com` (the pair's position in the order above, not w) besides the pointer bit. A mismatch is a failed input check of the stage: C evaluates
the stage and sends the stage's single abort byte. N's own input wires have no commitment and no pointer
check (their masks are not opened).

**The key share.** C draws `a_C`, a 32-byte nonce, and sends
`com = SHA256("routstr-twopc-v2 key-share commit" ‖ P_C ‖ nonce)`, `P_C = a_C·G`. N draws `a_N` and
answers with `P_N = a_N·G` and a proof that it knows `a_N` (Schnorr, non-interactive), in one message of
129 bytes, `P_N ‖ e ‖ s`:

- `k` uniform in [1, n−1], fresh, used for this proof only; `R = k·G`;
- `e = SHA256("routstr-twopc-split key-share proof" ‖ rparams ‖ com ‖ P_N ‖ R)`: the 35 ASCII bytes of
  the tag, the 32 bytes of the row parameters above, the 32 bytes of C's commitment, then the two points
  (229 bytes in all);
- `s = (k + ē·a_N) mod n`, where n is the order of P-256 and ē is `e` read as a big-endian integer and
  reduced mod n; `s` is sent as 32 bytes big-endian.

Points here are 65 bytes, `04 ‖ X ‖ Y`, coordinates big-endian (uncompressed SEC1). C accepts `P_N` only
in this form, with both coordinates below p and on the curve (the identity has no such encoding). It
refuses `s ≥ n`, computes `R' = s·G − ē·P_N`, refuses the identity, and accepts iff the hash of the same
229 bytes with `R'` in place of R equals `e`, byte for byte. Only then does it send the opening
`P_C ‖ nonce` (97 bytes). On any refusal C ends the session and sends nothing: N never receives `P_C`.
The check reads only `com`, `rparams` and N's own message, so its outcome tells N nothing about C. N
checks that the opening matches `com` and that `P_C` is a valid point. The joint share is `P_C + P_N`;
both refuse the identity. `com` is fresh for every key share and `rparams` is fixed by C's seed and N's
`hparams`, so a proof made for another key share or another preprocessing does not verify. N's
operations on `a_N` and `k` must be constant-time, and `k` must never be used twice. C gives no proof for
`a_C`: its commitment fixes `P_C` before it sees `P_N`, and a C that does not know `a_C` cannot compute
its input to ECtF and harms only itself.

**Order.** C sends the seed only after `hparams`, both table parts, the d bits, `gl` and `in_com` arrived
completely. §12.2 lists every message with its size.

**Conformance vectors.** `crypto/conformance/twopc-hash-vectors.json`: `xtime`, GF(2^64) products, σ,
`H_g`, the row parameters, `row`, one whole three-halves gate, input-label commitments, the masked input
(ρ, δ and its wire bytes, `x_C'`) and one key share (`key_share`: C's commitment, N's message with a proof
made from a given `k`, the 229 bytes hashed for its challenge, C's opening, the joint share). The `twopc` tests assert them (`hash_vectors_match_conformance_file`);
another implementation of C must reproduce them.

## 5. Framing `"2"` (HTTP/2)

### 5.1 Rules for everything C writes after the handshake

1. One frame per record. Inner plaintext = 9-byte frame header ‖ payload ‖ `0x17`, no TLS padding.
2. N writes a record to U only after a π_WIN that covers it has verified.
3. For each record π_WIN shows bytes `[0, 9)` equal the frame header N expects and the **last byte is
   `0x17`**; the header's length field equals `inner_len − 10`. (Without the last-byte check, TLS padding
   would move the frame boundary and hide a HEADERS frame in a later payload.)
4. Allowed frames: SETTINGS ACK, PING ACK, RST_STREAM on the current request's stream (announced by a `ctl`
   message each); no WINDOW_UPDATE (the head opens both windows to 2^31-1 and a connection is retired after
   1 GiB, so C never needs one, and its increment would be a client-chosen payload: zero is a connection
   error and any positive increment on stream 0 overflows the window); for a request, one HEADERS (END_HEADERS; the whole record
   is proven equal to the public block) and DATA frames (END_STREAM only on the last, whose tail is proven
   equal to the suffix). Anything else ends the connection.
5. C never sends a KeyUpdate, a header block that adds a dynamic-table entry, a table size update, or a
   second stream while one is open.

### 5.2 Connection head (epoch 0, one record, then KeyUpdate)

```
"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS:       HEADER_TABLE_SIZE = 0, ENABLE_PUSH = 0, INITIAL_WINDOW_SIZE = 2^31-1
WINDOW_UPDATE:  stream 0, 2^31-1-65535
HEADERS stream 1 (END_STREAM|END_HEADERS), no Huffman:
    82  87  01 <len> <host>  04 <len> <probe_path>  57 <len> "Bearer " <KEY>
RST_STREAM stream 1 (CANCEL)
```

`0x57` is "literal with incremental indexing, name = static 23 (authorization)": after this block the
provider's request table holds one entry, `authorization: Bearer <KEY>`, at index 62. Fixed length; the key
is at fixed offsets; π_NK covers the template. C rebuilds the template from the offer and compares every
byte.

### 5.3 A request

Stream `2k + 1`. HEADERS block, public, built by both from the offer:

```
83  87  01 <len> <host>  04 <len> <path>  0f 10 10 "application/json"  be
```

`be` = indexed field 62, the credential. `<path>` is the chat or images path of the offer. DATA frames
carry the JSON body; the canonical suffix is the tail of the last one. π_WIN: the HEADERS record in full;
each DATA record's header and last byte; the last record's tail = suffix ‖ `0x17`. C follows U's flow
control with `release {n, upto}`; N never writes an unproven record nor beyond `upto`. **No record of a
request is written before every record of the request is proven**: a body whose windows exceed one π_WIN
(§7.1 limits) is proven in several consecutive, disjoint batches while N buffers, and the first record goes
out only after the last batch verified. So every body the record rules allow (up to `3 + body_len/4096`
records, 8 MiB) is provable, and no inference starts on a request that fails a proof.

### 5.3.1 A cancelled request cannot lend its credential reference

The attack: C force-stops request k (RST_STREAM) and starts another HTTP request that names the stored
`authorization` entry (index 62), so that the provider serves it and N bills nothing for it. It fails, in
every form, because a request record exists for N only inside an accepted `request` and every record is
classified and proven before it is written:

- *A HEADERS record with no `request`* (for the next stream, or the same stream again, after RST_STREAM):
  once request k is complete, any record that is not a declared control frame is refused before it is
  queued (`a client record outside a request`): it never reaches the provider, and the connection ends.
  Request k, released and not settled, is charged its full reservation.
- *RST_STREAM before the last DATA record is released*: RST_STREAM is accepted only once all of the
  request's records are in, and it is queued behind them, so it cannot overtake the unreleased last record;
  the provider holds a body without END_STREAM (no inference, provider item 1) and the next `request` is
  refused while k is in flight. k ends before `body_released`: released less the abandon fee (the deposit,
  on a connection with no settlement yet).
- *RST_STREAM after `body_released`, no disclosure*: k can only end by its own disclosure (a usage event
  the provider produced, i.e. the work done) or an error head of the provider's; otherwise it is charged its
  full reservation, the bound C accepted. A cancelled request is never cheaper than its bound, and no next
  `request` is accepted while it is in flight.
- *A control record carrying a HEADERS frame*: a control record's frame header (and its last byte) are
  proven against the declared kind, its length is fixed (PING ACK 8, RST_STREAM 4, SETTINGS ACK 0), and
  WINDOW_UPDATE is not allowed at all, so its payload cannot hold a frame: the proof fails, nothing is
  written.
- *Framing "1.1"*: the head pins `Content-Length` and `Connection: close`; content bytes beyond `body_len`
  are refused (`client body exceeds declared length`), so a record after the final one cannot carry a
  second request; a second request inside the body is body bytes (one JSON body, refused by the provider
  as malformed); TLS padding can only make the delivered body shorter than `Content-Length`, which stalls
  C's own request and gives the provider nothing more. The body records before the final one are not
  proven, so they may also hold a KeyUpdate or an alert of C instead of content; S counts every body record
  as `inner_len − 1` content bytes against `body_len` (§12.7), so such a record uses up part of the
  declared length and delivers less: the body arrives short and stalls, as with padding. This counting
  rule, not the proof of the final record, is what keeps bytes beyond `body_len` from the provider (after
  a KeyUpdate of C the provider decrypts the final record under a key the proof did not use).
- *A new connection*: the HPACK table belongs to one HTTP/2 connection (RFC 7541 §2.3.2); on a new TCP/TLS
  connection index 62 is out of range, and C never holds `K_0` to write a credential of its own.

**Can request k still be generating while k+1 runs, and can k+1's disclosure absorb k's?** Requests are
sequential: N accepts `request` k+1 only after k's settlement, and only a usage settlement leaves the
connection open (an error head closes it; anything else charges k and ends it). The usage event comes at
the end of k's stream, so when k+1 runs, k's generation is over. Frames of stream k that a misbehaving
provider still sent later would lie in k+1's interval, and the tail grammar (§5.4) refuses a frame on any
stream but 0, the probe stream 1 and the request's own: k+1's disclosure would fail and k+1 be charged in
full. A usage event of stream k is not
the usage event of k+1 (the stream id is in the frame headers N parses). So k's usage can neither be hidden
in nor counted as k+1's. One provider misbehaviour is not covered by these rules: a DATA frame on stream k
after its END_STREAM (forbidden by RFC 9113 §5.1, a closed stream) that repeats k's usage line, in k+1's
interval, could be disclosed from its line feed (§5.4: a disclosure that starts at a line feed does not
name the frame that holds it) as k+1's usage. A provider that keeps RFC 9113's stream states never sends
it (§5.6, H8). The node gate runs
every case above with exact money (`h2-k-*`, `h11-k-extra-record`, `h11-k-pipelined`).

### 5.4 Usage disclosure, error head

- `disclose`: `R` runs to the last server byte N has received, within the request's interval (server
  records with index ≥ `S_k`, the count when N wrote the request's first record). `R` starts either with
  the 9-byte header of a DATA frame on the request's stream, or with the line feed before `data: ` inside
  such a frame. N parses text and frames alternately; the DATA payload bytes on the request's stream from
  `R`'s start to END_STREAM must be exactly `data: <usage JSON>\n\ndata: [DONE]\n\n`, and the stream must
  end inside `R`. π_C3S, unchanged circuit. The provider splits event text into DATA frames anywhere, so a
  frame may start inside an event, even right before a `data: ` inside a JSON string; a disclosure that
  starts at such a frame passes the frame grammar with a tail of the previous event's JSON, and it is the
  usage-event parser that refuses it (a proper tail of a JSON object that starts inside a string is not a
  JSON object). The disclosed event is therefore always a whole event, and the last one.
- **The usage event** (both framings; framing `"1.1"`: the last event before `data: [DONE]` in `R`). It
  carries `usage.prompt_tokens` and `usage.completion_tokens` (non-negative integers), and `choices` is
  either `[]` or **one choice with no content**: an object whose members are only
  - `index`: a non-negative integer;
  - `finish_reason`: `null` or one of `stop`, `length`, `tool_calls`, `content_filter`, `function_call`;
  - `native_finish_reason`: `null` or an identifier, `[A-Za-z_]{1,32}`;
  - `logprobs`: `null`;
  - `delta`: an object whose members are only `role` (`null` or `"assistant"`), `content`, `reasoning`,
    `reasoning_content`, `refusal` (each `null` or `""`) and `tool_calls` (`null` or `[]`).

  Anything else refuses the event: a non-empty content, reasoning or refusal string, a tool call, `audio`,
  `logprobs` with tokens, a field not on this list (at any level of the choice), a second choice.

  The top level of the event is an allow-list too. Its members are only `choices`; `usage`; the labels
  `id`, `object`, `model`, `provider`, `service_tier`, `system_fingerprint` (each `null` or a string of at
  most 128 characters from `[A-Za-z0-9 ._:/@+-]`, the empty string included); `created` (a non-negative
  integer); and `cost` (`null`, a number or a numeric object, as `usage`: Venice sends `{"usd","diem"}`). `usage` holds only numbers, booleans, `null` and nested objects of these (every number in `usage` and `cost` has a magnitude below 2^53, so that the node and every client read it alike): keys `[A-Za-z0-9_]{1,64}`,
  at most 3 levels of object counting `usage` itself, no strings, no arrays. No object of the event may
  repeat a key: a parser keeps one of the values, but the text is what N receives, so a shadowed member
  (say a first `choices` with content and a last `choices: []`) would reach N unchecked. C refuses such an
  event before it discloses it and S refuses it too (the `raw` vectors). A provider field outside the
  list (`citations`, search results, moderation or debug data) could carry prompt- or
  output-derived data to N, so an event with one is not disclosed and the request is charged as a missing
  disclosure. Measured shapes (2026-11-12): Venice, Numes, xKiro, NVIDIA send `choices: []`;
  OpenRouter `[{"index":0,"delta":{"content":"","role":"assistant"},"finish_reason":"length",
  "native_finish_reason":"length"}]`; Cloudflare `[{"index":0,"delta":{},"finish_reason":"stop"}]`.
  Conformance vectors: `crypto/relay/usage-event-vectors.json` (the sidecar, the reference driver, the SDK
  and the browser library run the same file).

  *Why this discloses no response text.* Every string a choice may carry is either empty, the fixed
  `"assistant"`, one of five fixed finish reasons, or an identifier of at most 32 letters and underscores
  set by the provider's front end (`native_finish_reason`, e.g. `length`, `STOP`, `end_turn`); none is
  model output. What N learns beyond the `choices: []` case is the finish reason: whether the output hit
  the cap (already implied by `completion_tokens` against the pinned `max_tokens`), stopped, was filtered or
  ended in a tool call, under 3 bits per request. Model output can only reach these fields through a
  provider bug that puts it into `native_finish_reason`, and then at most 32 letters; text with a space,
  digit or punctuation is refused. The allow-list is closed: a field a provider adds later refuses the
  event until it is reviewed and added here.

  *Usage on every chunk* (Cloudflare). The disclosed event is still only the last one before
  `data: [DONE]`: in framing `"2"` the disclosed text is exactly one event and `[DONE]` (a disclosure that
  starts at an earlier event is refused), in framing `"1.1"` the sidecar judges the last event and the
  clients start `R` at its line, and `R` holds nothing before that line (it is disclosed in plaintext). When
  a chunk boundary splits the event's `data: `, no such `R` exists: the client discloses nothing, and the
  request is charged as one released without a disclosure (`crypto/conformance/usage-window-vectors.json`). An earlier chunk (content with a partial usage) can neither be disclosed in
  place of the last nor make the disclosure start earlier, and a last chunk that carries content next to
  its usage is refused. The usage of the last event is the provider's total; the earlier partial counts are
  never read.

  *Not supported:* a provider that merges the usage into the last content chunk (Google AI Studio's
  OpenAI-compatible endpoint: `delta.content` with text, `delta.extra_content`): disclosing that event would
  disclose output, so it is refused and such a provider cannot be offered.
- **The probe stream.** The provider may still answer the probe (stream 1, reset by N in the connection
  head), late. Complete frames of stream 1 of the kinds a GET response consists of (HEADERS, CONTINUATION,
  DATA, RST_STREAM, WINDOW_UPDATE) are **skipped** by the tail grammar: their payloads are no part of the
  request's event stream, and the usage, END_STREAM and stream rules are unchanged. A frame on any stream
  other than 0, 1 and the request's is refused. So billing does not depend on when the probe's answer
  arrives (before or after `S_k`).
- `disclose_head`: `R` runs from **byte 0 of a server record** in the interval to the end of one complete
  HEADERS frame of the request's stream; the frames before it in that record are disclosed with it and may
  only be SETTINGS, PING, GOAWAY on stream 0, WINDOW_UPDATE on stream 0 or the request's stream, and frames
  of the probe stream. π_WIN under `s_ap_0` over those bytes; the block decoded with an empty dynamic
  table, `:status` 400..599. The connection closes after an error head is settled. Why this widens nothing
  N can be made to accept: the claim is still anchored at a record's byte 0, as before, and walking the
  disclosed frames from there lands on the HEADERS frame exactly where the provider's framing puts it; a
  fabricated head still needs a frame header (with its zero bytes) at byte 0 of a record, which JSON text
  never has (risk 5). The prefix frames carry nothing of C's: the request's stream has nothing before its
  response head. What remains a provider requirement (§5.6, H9): a response head lies in a record that
  starts at a frame boundary. An error head also settles a request whose provider answered it before the
  body was written in full and then closed (§5.4.2), unless S marked that close `client_caused`.
- `disclose_reset` (§5.4.1): the provider refused the request's stream without processing it. `R` runs
  from **byte 0 of server record `i`**, `i` no later than `S_k`, to the end of the refusing frame:
  `RST_STREAM` on the request's stream with `REFUSED_STREAM` (7), or GOAWAY (stream 0) with `NO_ERROR` and
  a last-stream-id below the request's stream. Every frame before it in `R` may only be SETTINGS, PING,
  WINDOW_UPDATE on stream 0 or the request's stream, a frame of the probe stream, or a GOAWAY that does not
  refuse the stream (last-stream-id at least the stream). π_WIN under `s_ap_0`, as for an error head. N
  settles it like a 429 (§12.10) and the connection closes.
- Images: the response is one JSON body in DATA frames; C sends `accept` after END_STREAM on the request's
  stream (never by a length). N's connection head opens the windows to 2^31-1, so C sends no flow-control
  frame for a response; the connection is retired after 1 GiB received (`closed`, `max_bytes`).

### 5.4.1 A refused stream (`disclose_reset`)

RFC 9113 §8.7: a stream reset with `REFUSED_STREAM`, or one above the last-stream-id of a GOAWAY, was not
processed, and a client may retry it. The provider did no work, so N's provider bills nothing for it. N
cannot see either frame (they are under `s_ap_0`), so without a proof §12.10 would charge such a request
like any other: after `body_released`, the whole reservation. C therefore proves the refusal:

- **What R covers.** From byte 0 of server record `i` to the end of the refusing frame, walked frame by
  frame, with `i ≤ S_k` (C uses the number of server records it had received when it sent the `request`,
  which is no later than `S_k`: N counts a record before it relays it, and writes nothing of the request
  before the request is accepted). So every frame the provider sent on the connection from the moment
  the request's first record was written up to the refusal is in R. The walk admits nothing on the
  request's stream but WINDOW_UPDATE and the refusal itself: no response HEADERS, no DATA, no trailers.
  A provider that answered the request, even with one byte, has a frame on the stream before any later
  reset, and that frame stops the walk. The `RST_STREAM` form counts only when the record holding its
  last byte is `S_k` or later: a reset that arrived earlier, even after `request_ok`, is the reset of a
  stream the provider had not seen (RFC 9113 §5.1), which it may still answer once the request comes, so
  it refuses nothing (`error`; the request is then settled by its answer or abandoned). What remains: a
  provider that breaks RFC 9113 and resets the idle stream while the request's first record is on its way
  is indistinguishable from one that refused it. Should it then answer after all, C pays that answer as a
  refusal; N cannot tell the two apart.
- **Before any record of the request was written** (`S_k` unset: C saw the refusal before it released
  anything, or the proofs of its records were still running), only the GOAWAY form counts (a provider
  cannot reset a stream it never saw), `i` is any record N still holds, and N fixes the request's
  interval, empty, at the disclosure. None of the request's records is written after a disclosed refusal.
  And the GOAWAY counts only if **N received it within the GOAWAY window**: less than
  `W = min(30 s, h2.idle_secs / 4)` after N sent `request_ok`, and less than `h2.idle_secs` after N's last
  write to the provider of the head or of a request record (control records do not count, as below). The times are N's own observations, the record
  holding the GOAWAY's last byte is the one judged, and a later GOAWAY is refused (`error`; the request
  then ends as §12.10 row 9 says). Why: a provider ends an idle connection no sooner than
  `h2.idle_secs` after its last activity (H5; the node's `idle_timeout_s` is at most that), so a GOAWAY
  inside the window is the provider's own decision (a shutdown, a restart), never an idle close that C
  provoked by holding an accepted request unwritten. W is far above what an honest client needs between
  `request_ok` and its first release (its records' π_WIN, under a second to a few seconds); 30 s bounds
  it when the idle time is long, and a quarter of `idle_secs` keeps it clear of short ones (5 s at the
  smallest, 20 s). W follows from the signed offer's `h2.idle_secs`; it is not a field of its own. The
  window judges every GOAWAY that reached N **before the request's first record was written**, also when
  C released records after it (while the provider had not yet closed the TCP connection, `S_k` is then
  set and lies after the GOAWAY): the provider decided to close before it saw the stream. A GOAWAY that
  arrived after a record of the request was written is not judged by the window: the provider then
  refused a stream it had seen.
  A GOAWAY that arrived after a record of the request was written is also refused when that first record
  was written `h2.idle_secs − 5 s` or more after N's last write of the connection head or of a request
  record (control records do not count: C can have them written at will, and a provider need not count them
  as activity): C may have held the request unwritten until the provider's idle close was in flight. The
  5 s margin covers the path delay: a first record written just before `h2.idle_secs` can cross the
  provider's idle GOAWAY on the way. An honest client never writes that late: N closes a connection idle
  for `idle_timeout_s`, at most `h2.idle_secs − 10 s`.
- **A GOAWAY that raced the request** (since 2026-11-27). A GOAWAY whose record reached N **before** N
  sent `request_ok` refuses the request too, when all of these hold: it carries `NO_ERROR` and a
  last-stream-id below the request's stream (as any refusing GOAWAY); the request is not marked (no
  control record of C marks it, by the rules below, including one written between requests less than
  `W` before `request_ok`); it reached N less than `h2.idle_secs` after N's last write of the head or of
  a request record (control records do not count), so it is no idle close; and it reached N at most `W`
  before N sent `request_ok` (N's own clock, the record holding the GOAWAY's last byte is the one
  judged). Nothing of the request was written before it, so it is judged as a GOAWAY before the first
  write, also when C released records after it. Why: C sends `request` when it has seen no GOAWAY, and
  the provider's shutdown GOAWAY can cross it on the way, within one round trip of `request_ok`; `W`
  bounds how old such a GOAWAY may be, and the idle cutoff keeps the provider's idle close out (it
  comes no sooner than `h2.idle_secs` after N's last write, H5), so C cannot keep a GOAWAY to end a later
  request cheaply. S keeps the arrival times of the latest server records for this (at most 256, none
  older than 30 s; a GOAWAY further back is judged as received before the request and refuses nothing).
  A `RST_STREAM` received before `request_ok` refuses nothing: no stream of the request existed. C chooses
  `i` as for any GOAWAY before the request's first write: a record N still holds, no later than the
  record of the GOAWAY (the clients keep that record when the GOAWAY arrives while the request is being
  opened). A client that saw the GOAWAY before it chose the connection does not send the request on it
  (the connection is no longer usable). Until 2026-11-27 every refusing frame received before
  `request_ok` was refused, so an honest client whose request raced a provider's shutdown paid the
  abandon fee, or the deposit on the connection's first request. Tests (S):
  `a_goaway_that_raced_request_ok_refuses_the_request`,
  `a_refusal_received_before_request_ok_counts_only_as_a_raced_goaway`,
  `a_two_goaway_shutdown_around_request_ok_refuses_the_request` (RFC 9113 §6.8: GOAWAY(2^31-1) first,
  the last processed stream after it), `the_raced_goaway_run_ends_at_the_window_and_the_idle_cutoff`.
- **The refusing frame.** `RST_STREAM` must be on the request's stream (the probe stream 1, another
  request's stream, or stream 0 do not count) with payload length 4 and code 7; any other code (`CANCEL`,
  `NO_ERROR`, `INTERNAL_ERROR`, …) is no statement that nothing was processed. GOAWAY must carry
  `NO_ERROR`: a GOAWAY with an error code is a connection error, which C's own frames may have caused
  (an unsolicited SETTINGS ACK, say), and a client must not be able to provoke a cheap end. A GOAWAY that
  names the request's stream or a later one as processed does not count either.
  A GOAWAY also does not refuse a request that was written in part when the record holding it arrived `W`
  or longer after N's last write of a record of that request (N judges every server record's arrival; the
  first such record and all later ones are marked): C had its HEADERS written and held the proven body
  back until the provider gave up. An honest client releases every proven record at once, or as fast as
  the provider's flow-control window opens.
- **Why C cannot forge one.** C holds `s_ap_0`, so it could encrypt a refusal of its own; but π_WIN is
  over the ciphertext N received from U on its own TCP connection (N takes every `ct` from its relay
  buffer), so the claim is about bytes U sent, as for every disclosure (§2 of the paper: C could forge
  server records for anyone but N). C chooses only the record `i` and how far R runs. Starting at a
  record after `S_k` is refused (the walk would skip part of the interval); starting earlier only adds
  frames to the walk. A fabricated frame inside a record needs the frame header's zero bytes at a place
  the provider's own framing puts a frame boundary (risk 5), and the walk from byte 0 of a record lands
  only on the provider's frame boundaries. Pointing at a refusal of the probe stream or another stream,
  at a reset after a response head, or at a reset with another code is refused by the frame rules (the
  gates run these as attacks: `h2-r-refusal-*`); presenting R that is not U's plaintext fails π_WIN.
- **The idle stall is closed.** A C that holds an accepted request unwritten until the provider's idle
  timer sends GOAWAY (at least `h2.idle_secs` later, H5) gets nothing from it: that GOAWAY arrives after
  the window, its disclosure is refused, and the request costs what an abandoned one costs (the abandon
  fee, or the deposit on a connection with no settlement). The unit test
  `a_goaway_after_the_window_does_not_refuse_an_unwritten_request` runs both edges of the window.
- **The stall after the HEADERS is closed the same way.** A C that has its HEADERS written (so the interval
  is open and the provider's next frame counts as response bytes), holds the proven body back, and waits
  for the provider's timeout or provokes a connection error with a control frame gets neither a refusal
  (the rule above; a GOAWAY with an error code never counts) nor an error head: S marks the provider's
  close `client_caused` (§12.9), takes no error head after it, and the request costs what an abandoned
  one costs (§5.4.2). Tests:
  `a_close_after_the_client_held_the_body_back_is_not_the_providers_answer` (S), the node gate's
  `h2-m-hold-body`.
- **A control record inside a request.** S marks a request once a control record of C (SETTINGS ACK, PING
  ACK, RST_STREAM) is written while the request is in flight and not yet written in full. That includes a
  control record written before the request's first record: the queue is written in order, so a control
  record ahead of the HEADERS goes out in the same pass and the provider's reaction falls into the
  request's interval. For a marked request the provider's early close is `client_caused` and a GOAWAY does
  not refuse it (`error`), whatever its error code. Two kinds of control record do not mark a request.
  The connection's first SETTINGS ACK never marks: every provider sends SETTINGS at the start of the
  connection and expects exactly this answer, whenever it comes. A PING ACK does not mark when at least
  one server record arrived since the previous PING ACK of the connection, up to 2 per request: these are
  the answers an honest client owes to keep-alive PINGs during a long upload (RFC 9113 §6.7). S cannot
  read the provider's records, so a cheating client can send up to 2 PING ACKs per request that the
  provider never asked for, each after some server record. That is harmless: a provider ignores a PING
  ACK it did not ask for (RFC 9113 defines no error for it; nghttp2 and Go's server ignore it), so it
  cannot cause a close or a GOAWAY. A later SETTINGS ACK still marks: S cannot see whether the provider
  sent another SETTINGS, and an unsolicited SETTINGS ACK is a connection error (PROTOCOL_ERROR) for
  common servers. RST_STREAM is accepted only after the request is complete, so it is written after all of
  the request's records and never falls under this rule. Test:
  `owed_ping_acks_are_bounded_and_need_a_server_record_each` (S). A control record of the same kinds
  written while no request is in flight, or after the request in flight was written in full, marks the
  next request that N accepts, or whose first record N writes, less than `W` after it: the provider's
  reaction arrives one round trip later, which may be after that request's first record when C is close to
  N and the provider far away (a PING ACK after a server record does not count here either). Test:
  `a_control_record_between_requests_marks_the_next_one_within_the_window` (S). None of this decides
  money by itself any more: an early close settles a request only with a disclosed answer (§5.4.2), and a
  connection error the client provoked (GOAWAY with an error code, a close with only a TLS alert) has none.
  What remains: a provider whose own body timeout is shorter than `W` (framing `"1.1"`: 30 s) answers a
  held body before S calls the wait a stall; if that answer is an error head (a 408), it settles the
  request by its status (any other 4xx: the abandon fee), which releases the deposit. That is the price
  of a request the provider rejected, the same as a complete body the provider refuses.
- **The provider closes right after its GOAWAY** (the usual case). N then keeps the request open for
  60 s for its disclosure (nothing more of it is written); without it the request ends as an abandoned one
  (§5.4.2, §12.10 row 9).
- **What it costs C.** The session fee if still due, never more (§12.10); the connection closes, and C
  runs the request again, on a new connection (clients class it as not processed: SDK
  `StreamNotProcessedError`, retried; the browser library the same).
- **What remains a provider requirement** (§5.6, H9): the records from `i` to the refusal start at frame
  boundaries and hold no KeyUpdate; a refusal behind more than 8 records or 16 KiB from `i` cannot be
  disclosed (then §12.10 applies as before: the request is charged by what N saw).

### 5.4.2 The provider closes before the request is written in full

S cannot read what the provider sends (it is under `s_ap_0`), so "the provider sent bytes and closed" says
nothing about who caused the close. C can cause it at will: π_WIN proves the CTR ciphertext of C's records,
not their GCM tag (`zkbench::statements`: the provider checks the tag), and in framing `"1.1"` the body
records before the final one are relayed unproven. A record with a wrong tag, or one of random bytes, makes
a TLS 1.3 provider send a fatal alert (`bad_record_mac`, one record of about 24 bytes under `s_ap_0`, which
S counts as response bytes) and close, or close without one. An unsolicited SETTINGS ACK can make it send
GOAWAY(PROTOCOL_ERROR) and close. Until 2026-11-24 the node took such a close with response bytes and
without `client_caused` for the provider's refusal (§12.10 row 8: the deposit released, the session fee
kept), so a client could end any request, and its connection, for the session fee (0 by default, and 0 for
every request after the first).

The rule: **an early close settles a request only with a proven answer.** After `upstream_closed_early`
S waits 60 s (`REFUSAL_GRACE`) for one disclosure and takes nothing else:

- framing `"2"`: `disclose_reset` (§5.4.1), or `disclose_head` (π_WIN under `s_ap_0` over the error head
  the provider sent on the request's stream before it closed, §5.4), the latter not after a close S
  marked `client_caused` (§12.9). An error head disclosed before the close goes on to its settlement.
- framing `"1.1"`: when the provider sent response bytes and S did not mark the close `client_caused`, S
  sends the attestation at once and takes `disclose_head` (π_C3S head mode, as after a complete request,
  §12.8); `disclose` and `accept` are refused, and what C still sends of the body goes nowhere. With no
  response byte, or a marked close, the connection ends at once.

A disclosed answer is settled as any disclosure (§12.10: an error head by its status, a refusal like a
429), which is a settlement and releases the deposit. Without one the request is an abandoned one (§12.10
row 9: the abandon fee, or on a connection with no settlement the deposit, the reservation released in
full), whatever `response_bytes` and `client_caused` say. The node no longer reads either.

*What an honest client pays.* When the provider answers a request before its body is complete and closes,
an honest client discloses the error head and pays what that status costs (429/503/401/402/403: the
session fee if still due; any other status: the abandon fee, a 5xx too, since the provider never had the
complete request). When the provider closes early with nothing an honest client can prove (only a TLS
alert, a GOAWAY with an error code, an error head that does not start a record at a frame boundary, H9),
the honest client pays the abandon fee, or the deposit on the connection's first request. That is the
trade: N cannot tell such a close from one the client caused, the client is the party that could have
caused it, and the amount is bounded by the deposit (or the abandon fee) of one connection.

*Why a client cannot make a provable answer out of its own fault.* A refusal needs `REFUSED_STREAM` on its
stream or a GOAWAY with `NO_ERROR` below it (§5.4.1): a compliant provider answers a bad record or a
protocol error with an alert or a GOAWAY with an error code, neither of which is disclosable, and a GOAWAY
after a control record of the client is refused anyway. An error head is the provider's HTTP answer to the
pinned request head (its framing decides where a frame starts, risk 5); a client can provoke one only by
what the provider rejects in the body, which costs what the same rejection costs after a complete body.
Tests: `an_error_head_settles_a_request_after_the_providers_early_close` (S), the gates' `h2-t-bad-tag`,
`h2-t-bad-tag-2`, `h11-t-bad-record`.

### 5.5 Why the credential cannot be read back

An HPACK entry is a (name, value) pair: the indexed form emits the pair, the name-reference form reuses
only the name. No encoding reuses a stored value under another name. Tables are per direction: a response
cannot point into the request table. HPACK matches whole fields, so there is no partial-match oracle. Push
is disabled in the head. C's header blocks are pinned in full, so C cannot pick a reflecting method or
path. What remains is the provider's application copying the request header into a response, the same
condition as on HTTP/1.1 (provider profile item 8).

### 5.6 What framing `"2"` needs from a provider

Checked by `provider-profile-check.py --h2`; an operator offers `"2"` only when all hold:

| # | Requirement |
|---|---|
| H1 | TLS 1.3 with ALPN `h2` on the API host |
| H2 | accepts a TLS KeyUpdate right after the first flight of an HTTP/2 connection |
| H3 | keeps the request dynamic table at the default size: its SETTINGS never set `HEADER_TABLE_SIZE` below 4096 |
| H4 | honours `HEADER_TABLE_SIZE = 0` for response headers |
| H5 | a request naming `authorization` by index only is authenticated, also after `idle_timeout_s` of idle; the provider ends an idle connection no sooner than `h2.idle_secs` after its last activity (the GOAWAY window of §5.4.1 rests on this bound); and it keeps a connection open for `h2.idle_secs − 10` (the node's longest idle time) with no request and its SETTINGS not yet acknowledged, as a client's spare is (the clients acknowledge them with their first request; a provider that closes such a connection, RFC 9113 §6.5.3, would end honest spares, and the close would look like its own, §12.10 row 5) |
| H6 | request bodies up to the node's body limit pass flow control |
| H7 | no response path reflects the `authorization` value (same list as item 8) |
| H8 | the streamed usage event and `[DONE]` end the stream as §5.4 parses them; a raw line feed followed by `data: ` occurs in a response only at the start of an event of the request's stream (event text is JSON, whose strings escape line feeds), and no frame is sent on a stream after its END_STREAM (RFC 9113 §5.1): a disclosure that starts at a line feed (§5.4) does not name its frame, so it rests on these two |
| H9 | an error response's HEADERS frame lies in a record that starts at a frame boundary (the frames before it in the record being of the kinds §5.4 allows); for a refusal of a request's stream (§5.4.1), record `i` starts at a frame boundary (the later records are read on from their byte 0 as one byte stream, so frames may span them; they need only be unpadded and hold no KeyUpdate). This is what keeps a disclosure from starting inside the provider's own binary bytes (a header block, a PING or GOAWAY payload): the zero bytes of a frame header (§5.4, risk 5) exclude a start inside JSON text only |
| H10 | the provider's SETTINGS and PING frames, each of which needs a control record of C (SETTINGS ACK, PING ACK), stay within S's control-record allowance (§12.6) over the connection's life |
| H11 | the provider waits at least 5 s after its handshake for the HTTP/2 preface: S counts a close after the connection head towards the withdrawal of `"2"` only when the head was written within `H2_HEAD_PROMPT` (5 s) of the provider's first byte (§2.1), so a provider with a shorter timer fails honest clients on a slow link and lets a slow client's connections count. The tool writes the head 6 s after the handshake and needs the connection to stay open and answer a request by index |
| H12 | the provider does not end an idle connection sooner because its PINGs go unanswered: a connection that acknowledged its SETTINGS but answers no PING stays open for `h2.idle_secs − 10` and then answers a request by index. S cannot read the provider's records, so a withheld PING ACK (or one with a wrong payload) looks like an idle connection; a keep-alive provider that closed on it would let C end an unused connection as the provider's own close (§12.10 row 5, released). A provider that sends no PING passes |

**H10 in detail.** S lets a connection carry 16 control records, and one more per 10 s since `head_written`,
with at most 16 queued at once (§12.6, `CTL_BURST`, `CTL_REFILL`, `MAX_QUEUED_CTL` in
`crypto/relay/src/h2_session.rs`; the profile tool keeps a copy). A provider that sends PING or SETTINGS
more often than every 10 s for long enough uses the allowance up, and S then ends honest clients'
connections. The tool counts the provider's SETTINGS and PING frames without ACK on the connection it idles
for H5 (its whole life, the provider's first SETTINGS included) and fails H10 when any of these holds:

1. the k-th such frame arrives at an age t after the head with k above 16 + ⌊t / 10 s⌋;
2. more than 16 arrive within 5 s (more control records than may wait unproven);
3. the count so far plus the idle rate times the rest of `h2.max_lifetime_s` exceeds
   16 + ⌊`h2.max_lifetime_s` / 10 s⌋ − 8 (8 records left for C's own RST_STREAM frames).

The rate is measured over the idle time (`--h2-idle`, default `h2.idle_secs`), so H10 is only as good as
that window: a provider whose PING rate rises later is not seen. Venice (2026-11-23): one SETTINGS, at the
start, and no PING in 300 s of idle; H10 passes.

**Server records the disclosures need as TLS 1.3 sends them** (both framings; not checked by the profile
tool, which sees no records, but every disclosure of the gates exercises them). A provider MUST NOT pad a
server record (RFC 8446 §5.4) that a disclosure may cover: the records of a usage event's tail, of an error
head and of a refusal. π_C3S and π_WIN take the record's last plaintext byte as its content type and count
no padding, so a padded covered record makes that answer undisclosable. A provider MUST NOT send more than
16 KeyUpdates on one connection (the proofs' `key_updates` bound), and, in framing `"2"`, no KeyUpdate
between the last record of a response and the next request (a framing-`"2"` usage disclosure ends at the
last server record, §5.4; framing `"1.1"` names trailing KeyUpdates, `trailing`). Every protected record
has the outer type 23 (RFC 8446 §5.2); C refuses another (TLS-21, `FORK-NOTES.md`), because S counts
records of outer type 23 only. Padding outside the covered records, and KeyUpdates elsewhere, are harmless.
The consequence of a violation is H9's: an undisclosable answer, charged in full after `body_released`.

H9 is not checked by the profile tool (it sees no record boundaries); the clients check it on every error
head and the gates exercise it. A provider that splits a frame across records right before an error head
makes that error undisclosable, and after `body_released` an undisclosed request is charged in full: the
money consequence of H9 failing.

N MUST end the connection if U's SETTINGS set `HEADER_TABLE_SIZE` below 4096, the default (H3 at run
time; C reports the value in `settings_seen`, §12.6, and a lying C only harms itself: its next request is
unauthenticated or refused). Below the credential entry's size the provider no longer holds the entry; and
any smaller table than the default makes the provider's decoder expect a dynamic table size update at the
start of the first header block after C acknowledged the SETTINGS (RFC 7541 §4.2), which the pinned
request block cannot carry: nghttp2 (Node's http2 server) answers it with GOAWAY `COMPRESSION_ERROR` for
1024 and for 4095 alike, and serves the same request at 4096 and above. Because the value is C's claim, this end does not count towards the
withdrawal of §2.1 and the deposit is charged like any unused connection. H5 is checked for the idle time
the node offers: `idle_timeout_s` MUST NOT exceed `h2.idle_secs` (the node keeps it 10 s below, at least 10, which
needs `h2.idle_secs` ≥ 20; a node does not offer `"2"` from a sidecar offer with less, so a
request it accepts at the end of its idle time reaches the sidecar before the sidecar's own limit), and the operator sets `h2.idle_secs` no
higher than the idle time the profile check ran with.

## 6. Framing `"1.1"` (HTTP/1.1)

v2's flow inside the v3 lifecycle.

### 6.1 Connection head

The head record is the offer's `head_template` for the request's kind (chat or images path),
`Content-Length: <body_len>`, `Connection: close`, with the credential. So `request` 1 MUST precede the
ClientHello. π_NK as v2.

### 6.2 Records

The body under `c_ap_1`; the canonical suffix is its own final record. N forwards body records as they
arrive and holds the final record until π_WIN (one window: the whole record = suffix ‖ `0x17`) verifies.
A body comes in at most `3 + body_len / 4096` body records (framing `"2"` counts its HEADERS record within
the same bound, §12.6): every client
writes full records (16 380 bytes of content) and one for the suffix; N refuses a body in more.
π_C2S no longer exists.

### 6.3 End

Usage disclosure, `accept` and the error head exactly as v2 (π_C3S; the provider closes the connection).
Then `closed` with reason `done`.

## 7. Proof statements

| Statement | Prover, witness | Shows | Used |
|---|---|---|---|
| π_NK | N, `K_0 ‖ IV_0` and the key | the head record's content equals the public template outside the key positions (anchor `hk`) | once per connection |
| π_WIN | C, a traffic secret | several plaintext windows of several records equal public bytes (anchor `h1` or `h2`) | per request; control records; `"2"` error heads |
| π_C3S | C, `s_ap_0` | the disclosed tail (or, `"1.1"`, the response head) is the plaintext of the last server records | per request |

### 7.1 π_WIN

Public: `anchor = SHA256(secret)`, `key_updates`, windows `{seq, off, ct, sel_start, expected}`. For each
window, the plaintext of record `seq` (AES-GCM CTR stream under the key and IV derived from the secret
after `key_updates` updates) at `[off + sel_start, off + sel_start + |expected|)` equals `expected`; `ct`
is the record's ciphertext `[off, off + |ct|)`, `off` a multiple of 16. All windows are compared in one
equality; the verifier learns one bit. N takes every `ct` from its own relay buffer. Limits: 2 200 windows,
64 KiB of ciphertext per proof. C checks before proving that every window lies in a range that is public
for that record (§5.1) and that every record of the batch is named.

**The server's key epoch is C's claim.** A KeyUpdate of the provider is encrypted, so N cannot see where a
server key epoch starts. In a disclosure of server records (π_C3S, and π_WIN under `s_ap_0` for an error
head or a refusal) C names `key_updates` (at most 16) and `epoch_start` (the index of the epoch's first
record; both 0 or both above 0), the circuit derives the key and IV from the anchored secret after that many
updates, and the sequence numbers count from `epoch_start`. N checks only the bounds (the epoch's first
record, after the handshake flight, must be one it received; a larger value is refused, never wrapped) and
that every covered record lies in the claimed epoch. A wrong claim cannot help C: the circuit then decrypts N's own ciphertext
under a key or nonce the provider did not use, which gives pseudorandom bytes, and those must equal the
public bytes C disclosed. C knows the secret and can compute that plaintext for each claim, but the number
of claims is bounded (17 counts; one start per server record N received after the handshake flight, so
`1 + 16·r` claims for r such records: finite, though it grows with the connection's life) and each must
parse as the strict grammar of
a usage tail, an error head or a refusing frame (many fixed bytes, §5.4); a pseudorandom string that does
is negligible. The anchors bind the secret, so C cannot pick another one.

Cost: 7 SHA-256 compressions plus one AES block per distinct 16-byte block touched (about 160 k
correlations + 6.4 k per block).

## 8. Money

### 8.1 Connection deposit

- `connection_deposit_msat` (signed offer; node setting `CONFIDENTIAL_CONNECTION_DEPOSIT_MSAT`, default
  max(abandon fee, session fee, 1000 msat); 0 = no deposit) is reserved at the `setup` through the node's
  ordinary reservation path, for both framings.
- It is **released when the first request of the connection reaches a settlement** (usage, `accept`, an
  error head, or a disclosed refusal: any request the provider answered).
- A connection that ends with no settled request: the deposit is **charged**, except when the end was the
  node's, the sidecar's or the provider's failure and not something C can cause: the provider unreachable,
  `h2` not selected, framing `"2"` withdrawn, a sidecar or node failure, the provider closing an open idle
  connection (not when the close may be C's doing, `after_client_frames`, §12.9: control frames of C that a
  provider did not ask for; a close less than 10 s after S wrote any record of C, since a record the
  provider rejects, such as one with a wrong GCM tag, which π_WIN does not cover, is answered within a
  round trip). Then it is released. A provider that closed an idle connection because C had not yet
  acknowledged its SETTINGS (the clients send that ACK with their first request) is not offered framing
  `"2"` (§5.6, H5). A provider that closes **during the handshake** is charged: a client
  can cause that (a bad Finished). A connection a newer setup closed under slot pressure while it was
  unused (§8.4) is charged. §12.10 has every row.
- The outcome is reported in `closed.deposit = {"msat", "outcome": "released"|"charged", "reason"}` and,
  when it is released by a settlement, in that request's receipt (`deposit_released_msat`).
- An idle connection after its first settlement holds no reservation.

### 8.2 Idle

The node closes a connection with no request in flight `idle_timeout_s` after the last settlement, or,
before the first one, after the provider's first byte (`closed`, reason `idle`). The provider's idle or
preface timer may run from its handshake, not from the connection head, and the head goes out when C sends
`release_head`, up to 600 s later: counted from `head_written`, a client that held `release_head` back
would make the provider's idle close come first and end an unused connection as row 5 of §12.10 (released).
S therefore tells N how long after the provider's first byte it wrote the head (`head_written`
`since_answer_ms`, §12.5), and N counts the first idle time from `head_written` less that. A refused
request is no activity. The client's pool uses a shorter idle time than the node's, counted the same way.

### 8.3 Fees

- `session_fee_msat` pays for the two-party handshake and falls due **once per connection**, at the first
  settlement of a request the provider received, by v2's rules for the outcome (added to a 2xx; the whole
  charge for 429/503 and 401/402/403). Once a request was settled, no later request keeps or adds it:
  where v2 says "less the session fee", read "less the session fee if it is still due on this connection".
- A request's reservation = the usage bound (a full-context prompt plus `max_tokens`, or the image price)
  + max(session fee if still due, abandon fee). N announces it in `request_ok.reserved_msats` before C
  sends a record of the request; an error head with a 5xx other than 503 may charge it, and C bounds that
  charge by the announced number, not by the receipt's (§12.4).
- `abandon_fee_msat` per request (kept when an accepted request is dropped before `body_released`), except
  on a connection with no settlement yet: there the deposit is charged instead and the abandon fee is not
  kept on top. So it applies to dropped requests on a connection whose deposit was already released.
- Everything else per request, as v2 per session.

### 8.4 Limits

A connection takes one of the node's session slots for its life and counts against its address's
unused-connection limit (`CONFIDENTIAL_MAX_UNUSED_PER_IP`, 12) until its first `body_released`, and against
its address's total (`CONFIDENTIAL_MAX_ACTIVE_PER_IP`, 16) for its life. At most 8 requests in a row may be
refused on one connection; the ninth refusal ends it (`error` 429).

**Slot pressure.** Setups claim slots one at a time. A setup that finds a limit full closes at most one
connection, one that frees every full limit, and is refused (503 node, 429 address) closing nothing when
there is none:

1. Its address's unused limit full: the oldest *evictable unused* connection of that address.
2. Else its address's total full: the longest-idle **used** connection of that address (one that settled a
   request and has none in flight, so it holds no deposit), else its oldest evictable unused one.
3. Else the node full: the longest-idle used connection of any address. Else an evictable unused
   connection: the addresses are ranked by how many evictable unused connections each holds; the victim is
   the oldest connection of the address that holds the most (between addresses that hold as many, the one
   whose oldest connection is older). When the asking address holds at least as many as any other address,
   the victim is the asking address's own oldest one.

So a setup never closes an **unused** connection of an address that holds fewer evictable unused
connections than the asking address itself (rule 3 may close a used idle connection of any address: that
is free for its client). When the node is full (rule 3), a lone unused connection (its address holds one)
is closed only when no address holds more than one; under rules 1 and 2 the asking address closes its own,
which may be its lone one. Within an address, and between addresses that hold as many, the oldest goes
first, except that an asking address holding as many as any closes its own oldest.

An unused connection (no settled request: armed, or open and idle) is *evictable* when its setup is at least
the minimum age old and nothing of it is under way: no `request` queued or being reserved; no request in
flight (from its acceptance to its settlement), except a framing-`"1.1"` request 1 that still has no
ClientHello 15 s after its `request_ok` (in that framing request 1 comes before the 2PC and the ClientHello,
so an accepted request alone does not hold the slot; the 2PC rule below still protects a 2PC under way); not
its handshake (the ClientHello relayed and `head_written` not reached, for at most 60 s after the
ClientHello), and not the 15 s after `head_written` (in framing `"2"` C sends its first `request` only after
it read the provider's SETTINGS); its 2PC and proof channel quiet for 15 s, or the connection older than the
2PC limit of 180 s. The minimum age is `CONFIDENTIAL_EVICT_UNUSED_AFTER_S` (default 60 s), published in the
signed offer as `evict_unused_after_s`; a connection keeps the value of the offer it was opened on, and 0
never closes an unused connection. Eviction happens only when a setup needs the slot, never on a timer.

An evicted unused connection's last frame is `closed` with reason `evicted` and `"unused": true`. Its
deposit is **charged** (§12.10 row 13, `evicted`; rows 1 to 8 come first, so a connection that row 6 already
marks, a 5xx refusal of the node's own, is released); the signed deposit outcome carries the number of
evictable unused connections its address held (`evicted: {unused_at_address}`). A request of it that was
accepted and not yet written in full is released in full (`request_outcome` reason `evicted`).

The node never makes a setup close a connection when its own dial would likely fail: while the node's last
attempt to reach the sidecar failed, a setup that would need a victim is refused (503) and closes nothing.
The setup picks its victim and takes the slot without waiting on anything but the slot lock, then waits up to
5 s for the victim to end its sidecar session and dials. What can still fail after the eviction is the dial
itself (the sidecar went down since the node last reached it, or it has not freed the victim's session yet);
the victim then stays closed and charged.

Why these rules. Used idle connections go first because closing them is free for their clients. The
deposit pays for the handshake the node did for a connection that carried no request, and an eviction is
such an end, so it is charged like any other: a rule that refunded an evicted unused connection would let a
party with several addresses evict its own connections and have the node redo the 2PC for free. The address
holding the most goes first, and the asking address never closes a connection of an address that holds
fewer than itself, so a hoarder's setups close its own connections. Serial claiming means a setup that will
be refused evicts nobody, so concurrent setups from one address cannot close several connections for
nothing. The minimum age (60 s) is five times an honest cold setup and first request on a 2/50 Mbit/s link
(about 12 s, `crypto/PROGRESS-CONFIDENTIAL.md`). The handshake and 2PC protections are bounded (60 s,
180 s), so moving bytes cannot keep an unused connection out of reach for long; a request in flight
protects its connection until its settlement (it holds a full reservation, and abandoning it costs the
deposit, §12.10 row 9), except the framing-`"1.1"` request 1 above. The node does no handshake work for a
client that does not do its own: N starts garbling only after C's salt and a complete first OT message (its
base-OT setup, which N's OT layer has answered), runs a bounded number of garblings at once per process, and
sends no table byte before C uploaded 64 KiB of its MAC-COT traffic (§12.2).

**What it costs.** With D the connection deposit (default max(abandon fee, session fee, 1000 msat)):

- *Holding a slot.* Every connection reserves D at its setup. A connection that ends with no settled
  request is charged D, however it ends: unused, idle, `setup_timeout` (600 s without `head_written`, which
  bounds an armed connection's life), or evicted. Holding k slots unused for up to 600 s therefore costs k·D.
  A party that uses each connection for one request pays the session fee and that request's usage instead,
  and its connection then counts as used: it is closed before any unused connection, at no cost to anyone.
- *Ending a request early.* A request the client ends before its body is written in full costs the abandon
  fee, or D on a connection with no settlement, however it ends: the client leaves, a proof fails, or a
  record the provider must reject (a wrong GCM tag, random bytes, an unsolicited SETTINGS ACK) makes the
  provider close. A provider's close counts as its answer only when C discloses that answer (§5.4.2), so
  holding a slot behind an accepted request and then provoking a close still costs D.
- *A request the provider answers.* Any answer C discloses settles the request at that answer's price and
  releases D, also one C provoked (a body the provider rejects with a 400: the abandon fee). The deposit
  prices connections that carry no request, not the handshake of one that does: with the default fees (0)
  a connection used for one request, answered or rejected, pays no more than that request. An operator who
  wants the two-party handshake paid by every connection sets `session_fee_msat` (and the abandon fee,
  never below it).
  An armed connection also costs its client the 2PC: about 1.1 MB up and 16.4 MB down, plus about 1.5 MB
  each way for the proof channel.
- *Evicting its own connections.* A party's setup that closes its own connection pays D for it. The node
  repeats the 2PC only for a client that runs it: a client that opens the 2PC channel and then stays silent
  gets no garbling and no table byte, and its connection ends charged.
- *Griefing an honest spare.* Among addresses that hold as many, the oldest connection goes first, and an
  address holding more goes before one holding fewer. To make an honest client's lone spare pay, a party must
  hold the rest of the node's slots with connections that are younger than the spare, at most one evictable
  unused connection per address (else its own go first), from addresses that are not the asking one; each of
  those connections ends charged D (or costs a request each, and then no longer blocks: a used connection is
  closed first). Its own connections that are older than the spare are closed, and charged, before the
  spare. So the party pays at least one deposit, usually many, per honest deposit it makes the node charge.
- *What an honest pre-warming client can lose.* One D per evicted spare, and only when the node or its
  address is full, the spare is older than the minimum age and quiet, and either its address holds at least
  as many evictable unused connections as any other address, or no address holds more than one and the spare
  is the oldest of them. A client that asks for a new slot while its own address holds the most evictable
  unused connections closes its own oldest spare and pays D for it. The SDK, routstrd and the browser
  library keep at most a few armed spares (SDK and routstrd `prewarm.maxTotal`, default 4, one per pool key;
  the browser library one per key) and stop pre-warming for a node for 10 minutes after an eviction
  (`NODE_FULL_MS`).

What the rules do not give. (a) The count is per address, and an address is not a party. Behind a shared
address (one NAT, one VPN or Tor exit) other parties' unused connections count toward the same address. An
address shared by several pre-warming clients is the first one a full node closes connections of, and its
oldest connection, which may be an honest client's spare, is charged first: one deposit D per spare. A
party that shares the address can make that more likely by holding unused connections there, at one
deposit per connection it holds. A count per credential would not help: credentials are free to make, so a
hoarder would use one per connection. (b) `unused_at_address` is N's statement; C checks that the outcome
is signed, carries the count, comes no earlier than the signed `evict_unused_after_s` after C's `setup`,
and never with a request N had accepted (except a framing-`"1.1"` request 1 before C's ClientHello); C
cannot check the count itself. (c) A framing-`"2"` request that is accepted and never written shields its
connection for the request's time limit (600 s) at the price of the deposit, so a slot can still be held
that long for one deposit; the minimum age bounds only connections without such a request.

**What the limits do not give.** The limits are per address, not per credential. A per-credential limit
would not change the price (a balance splits into as many credentials as needed). The operator's levers
are the deposit, the minimum age, the sidecar's `--max-sessions` together with the node's limit, and the
per-address limits (residual risk 13).

### 8.5 Recurring cost

A request on an open connection moves about 86 kB up and 13 kB down on its own path, plus on average about
0.4 MB down (one 610 kB proof-channel top-up per 1.6 typical requests, §9.2, off the request path; without
top-ups the same correlations cost about 1.0 MB, extended online in smaller Ferret iterations) and costs the
node two proof verifications. At commodity prices that is well under a
millisatoshi of traffic and CPU per request; usage at the frozen rates (plus `rate_surcharge_pct`, if the
operator sets one) covers it except for the very smallest requests, and every request first needs a
reservation of a full-context prompt plus `max_tokens`, so requests cannot be sent unfunded. Refused requests
hold nothing and are bounded by §8.4. No per-request fee is defined; an operator who wants one sets
`rate_surcharge_pct`.

## 9. Client behaviour

### 9.1 Pool (framing `"2"`)

- Key: (node, credential, `reuseScope`). Requests on one connection are linkable for the provider and its
  CDN or gateway (same TCP connection, same TLS session, in order), for a passive observer of the node's
  link to the provider (one long-lived flow), and for a global observer who correlates the client–node and
  node–provider timing and sizes. Under v2 the shared node key gave account-level linkage only. This is a
  deliberate trade (accepted for v3) as long as the user can turn it off: `reuseScope` separates what must
  not be linked; a scope never shares a connection with another; `reuse: none` gives every request its
  own connection; framing `"1.1"` (`confidential.http: "1.1"`, routstrd `confidentialUpstream.http:
  "1.1"`) turns HTTP/2 off.
- A request takes an idle connection of its key, else opens one (up to `maxConnections` per key,
  `maxTotal`). Parallel requests use separate connections.
- routstrd derives `reuseScope` from its local client (the local API key), default on
  (`confidentialUpstream.http2.reuse: "per-client" | "shared" | "none"`). So by default **every request made
  with one local API key is connection-linkable**, across conversations and applications sharing the key.
  A request header `x-routstr-reuse-scope` narrows it (one conversation, one task); it never widens it.
- One-off Cashu bearers: framing `"1.1"` (a connection per token), or `"2"` with `reuse: none`.

### 9.2 Pre-warm

One mechanism: an **armed connection** (deposit held, 2PC preprocessing and key share done, no provider
connection), bound to the credential only.

- Framing `"1.1"`: as v2's armed sessions, minus the model, `max_tokens` and body-length binding and minus
  the full-context reservation.
- Framing `"2"`: the client MAY keep one armed connection per pool key whose requests overlapped
  recently, while every open connection is busy, so that the next burst does not wait for a 2PC. A client
  that sends one request at a time should arm none: its open connection serves the next request, and each
  spare that is never used costs the deposit. (The browser library may also arm one while the key has no
  open connection.)
- A full node may close an armed connection older than its minimum age for a newer setup (§8.4; `closed`
  `evicted`, `"unused": true`; its deposit charged). The client then arms no connection for that node for
  10 minutes (SDK and browser library: `NODE_FULL_MS`), so it does not re-arm into a full node.
- The pre-warmed proof channel holds correlations for π_NK and the first π_WIN and π_C3S; on a kept
  connection it is **topped up while idle** (below), so later requests prove from preprocessed
  correlations instead of extending online.

**Top-up (framing `"2"`).** Chain cp (C proves π_WIN and π_C3S, N holds Δ) is a Ferret RCOT chain; a proof
that needs more correlations than it holds extends it online, inside the proof, on the request path (about
0.5–1.5 MB from N per request from the third request on, measured before the top-up existed). Instead:

- **When.** C asks after `head_written` and after each settlement whose connection stays READY, never
  while a request of its own is open (C sends no `request` until its top-up is answered and run; a request
  that arrives meanwhile waits for it, see below). Framing `"1.1"` has one request per connection and never
  asks.
- **What.** One message on the proof channel's control stream, C → N `topup`; N answers `TopupGrant
  {target}`. `target = 0`: nothing (no traffic). Else `target = available + step`, and both parties run one
  Ferret extension of chain cp to `target`, in lockstep, exactly as the preprocessing does (same messages,
  same consistency check; no base OT). `step` is the smaller of the two parties' `topup` in the channel's
  hello (default 900 000: one typical request, π_WIN over the HEADERS, DATA and suffix records and π_C3S
  over the usage tail, about 560 000 measured, with a margin; it is below the 967 135 net correlations of
  one Ferret iteration at n = 1 024 000, so a top-up is exactly one such iteration: about 580 kB N → C and
  30 kB C → N). `step = 0` turns top-ups off.
- **Granted only when** chain cp holds fewer than `step` correlations, N holds no parameters of a proof that
  has not run yet (a request's π_WIN or π_C3S is due: a top-up never delays a proof N asked for), and the
  channel's top-ups so far moved less than 256 MiB. C refuses (and the channel is then closed) any grant
  other than 0 or exactly `available + step`, so N cannot make C hold more than agreed.
- **Bounds.** A top-up leaves at least `step` correlations, and the next one is granted only after proofs
  consumed them, so an idle connection never grows (C does not even ask while the chain holds a step);
  top-ups are bounded by the proofs, which are bounded by the requests (`h2.max_requests`: the batches of a
  request's records and one disclosure each) and by the connection's control records (at most 16, and one
  more per 10 s since `head_written`, §12.6: each is proven by a π_WIN with no request behind it), and in
  bytes by the 256 MiB budget; memory by `2 · step` correlations per chain (about 30 MB of keys at N). Chain cp's
  lifetime cap on the channel's multiplexer is 512 MiB (at 32 MiB a kept connection ran out after about 33
  requests).
- **A request during a top-up waits; it does not cancel.** The extension is a lockstep exchange whose
  partial state cannot be dropped on one side only, so cancelling would need an abort protocol that poisons
  the channel. Waiting costs at most the remainder of one iteration (about 170 ms on loopback, 0.1 s of
  transfer at 50 Mbit/s), which is what the request would otherwise spend extending online; in the usual
  case the top-up is done long before the request's first proof, which follows the `request` round trip,
  the records and `zk_params`.
- **Failure.** A top-up that fails or times out closes the proof channel, as a failed proof does; the
  connection's next proof cannot run and the connection ends (deposit and request outcomes as for a client
  that does not prove). Old clients (channel version 1) do not open the channel against a version-2 node
  and prove one proof per socket.
- **Measured** (loopback through a node, real provider, five requests on one connection with 3 s idle
  between them): requests 3–5 downloaded 0.98–1.45 MB on the request path before, 13–15 kB after (the
  request itself); the top-ups moved 610 kB each, three for the five requests, off the request path.

### 9.3 Body size

The body length (`body_len`, the record sizes, the ciphertext) is exact unless C pads. A client MAY pad with
JSON whitespace between the private part and the canonical suffix to a bucket (SDK `confidential.padBucket`,
reference driver `--pad-bucket`: a multiple of N bytes or the next power of two, at most 8 MiB). **Off by
default**: the node learns the prompt's token count at settlement anyway, so padding hides the size only
from observers of the connections (and from the provider), and it costs upload, the scarce direction on the
links measured. A client that cares about passive observers turns it on.

### 9.4 Checks C makes

Everything v2 checks (`params.ts`), with: π_WIN parameters (§7.1); the receipt's and attestation's `n`,
`stream`, `s_k`; the connection head template per framing; U's certificate chain, hostname and handshake
by its own TLS stack. That stack MUST accept only what U's signature fixes, because N holds `s_hs` and
could otherwise choose `th_SF` (§4): the server flight is EncryptedExtensions, Certificate,
CertificateVerify, Finished and no other message; CertificateVerify ends with its signature; an ECDSA
signature is the DER encoding of `(r, s)`; handshake lengths are read as 24 bits; the record of the
Finished ends with it. The same at the first key change (RFC 8446 §5.1): the first handshake message is
the ServerHello and its record ends with it, so `th_SH` covers the ClientHello and the ServerHello and
nothing else, and no message of the flight is read in plaintext. The stack also refuses what RFC 8446
forbids and a provider never sends: a ChangeCipherSpec inside a protected record, an empty handshake
record, an RSASSA-PKCS1-v1_5 signature in CertificateVerify. Framing `"2"`, the provider's frames as RFC 9113 has them: a frame above 16 KiB
(the head never raises `SETTINGS_MAX_FRAME_SIZE`) ends the connection; a change of
`SETTINGS_INITIAL_WINDOW_SIZE` applies to the open request's stream too; no record of a stream above a
GOAWAY's last-stream-id is released. A refusal of the request's stream (`RST_STREAM(REFUSED_STREAM)`, or
GOAWAY with `NO_ERROR` below it) before any response on it is disclosed (`disclose_reset`, §5.4.1) and the
request runs again on a new connection; one that cannot be disclosed (a GOAWAY with an error code, a walk
that meets another frame) fails the request as before. Every receipt that names `reserved_msats` must name
the `request_ok.reserved_msats` of its request (§12.4).

## 10. Residual risks that are new or changed

| # | Risk | Status |
|---|---|---|
| 1 | Requests on one HTTP/2 connection are linkable for the provider | by design; `reuseScope`, §9.1 |
| 2 | π_WIN, the frame rules and the interval rule of §5.4 are new | no external review |
| 3 | `split-public-3`: staged check, label-check pairs, both parties see `IS_k`, N's input fixed and the other input labels committed before the challenge | no published proof, no external review; assumptions in §4. Open: the staged use of the garbled circuit (not covered by the garbling theorem), the random-oracle step of the ECtF argument, the soundness argument of §4.1 |
| 4 | A provider that changes HTTP/2 behaviour (table size, KeyUpdate) breaks framing `"2"` | detected, §2.1 auto-disable, §2.3 fallback |
| 5 | A fabricated error head would need a binary frame header at byte 0 of a server record in the interval (with only stream-0, own-stream WINDOW_UPDATE and probe-stream frames before the head, §5.4) | smaller than v2's equivalent |
| 6 | 3 bits per connection instead of 2.8 per request (idealized abort model, §4) | fewer connections than requests; with one request per connection it is slightly more |
| 7 | A malicious N can write more epoch-0 records than the proven head (π_NK binds the head's content only): HEADERS frames that change the provider's request table, so that index 62 no longer names the proven credential entry, or that change the connection's state | C's own header blocks stay proven; it cannot reveal the prompt or the key, but it can change how C's requests authenticate or make them fail. Inherited from risk 1 of v2, with a new effect |
| 8 | Receipts and attestations of one connection repeat `sid`, the transcript hashes, `c_commit`, the certificate-chain hash and the request numbers and intervals | anyone shown several of them can link them and see their order and gaps: they are **private documents** of the client. Showing them to third parties unlinkably would need a new signed presentation format; redacting fields of the signed ones breaks their signatures |
| 9 | Compromise scope: one `c_ap_1`/`s_ap_0` pair protects up to `h2.max_requests` requests (C may not KeyUpdate under π_WIN's rules). A live compromise of C exposes the connection's current and later traffic; a later forensic compromise of retained secrets exposes the whole recorded connection, not one request | best effort only: clients clear the traffic secrets they hold (zero the arrays, drop the references) when a connection closes and keep them out of logs. That is not cryptographic erasure: the clients are JavaScript, and copies the runtime made (garbage-collected buffers, heap snapshots, swap, core dumps) may remain. The levers are the connection's scope: operators keep `h2.max_requests` and `h2.max_lifetime_s` in proportion, and a user who needs one request per secret pair uses `reuse: none` or framing `"1.1"`. A per-request ratchet needs a new anchor protocol |
| 10 | The credential lives in the provider's HPACK decoder state for the connection's life (provider, CDN or gateway memory, crash dumps) | v3 does not reduce provider-side exposure; requests by index still decode to the full field at the provider |
| 11 | `upstream_models` may map a public id to another provider prefix for the same name (`someorg/claude-opus-4.5` for `claude-opus-4.5`): the rule of §12.1 binds the name, not the publisher | matters only on a provider where anyone can publish models under their own namespace; closing it needs a per-host list of trusted prefixes, or showing the pinned id to the user. the node offers of the provider runs of 2026-11-12 (Numes, OpenRouter, xKiro; 970 mappings) and Cloudflare's `@cf/meta/<id>` all have the form `<prefix>/<public id>` |
| 12 | A refusal (`disclose_reset`) rests on the provider's frame boundaries like an error head (risk 5). (The idle stall, ending an accepted, unwritten request cheaply by waiting for the provider's idle GOAWAY, is closed by the GOAWAY window, §5.4.1; the stall after the HEADERS by the same window, except at a provider whose body timeout is shorter than it, where a disclosed timeout head (a 408) settles the request for the abandon fee and releases the deposit.) | as risk 5 |
| 13 | Session slots are priced, not fully protected: under slot pressure a newer setup closes an unused connection past the minimum age (`evict_unused_after_s`, 60 s), of the address holding the most (the asking address's own when it holds as many as any), and its deposit is always charged (§8.4). Holding a slot unused costs one deposit D in any case (an unused connection ends charged); an honest pre-warmed spare older than the minimum age can be closed on a full node and pay D. Limits (§8.4): behind a shared address (NAT, VPN, Tor exit) another party's unused connections count toward the same address, so an honest spare there can be the oldest of the largest holder and be charged first (one D per spare); the count in the signed outcome is the node's statement, which C cannot check; a framing-`"2"` request accepted and never written shields its connection for 600 s at the price of one deposit | the operator's deposit, minimum age and limits; no per-credential fairness |
| 14 | A charge with no settlement is now stated, signed (`request_outcome` on the last frame, §12.10), but only to a client that is still connected when the node finalizes it; a client that left first receives nothing, and the charge is the same. The node's statement is its word: what C checks is that the cost is at most `request_ok.reserved_msats` (at most the published fee for a request never written in full), not that the node's reason is true. A client that ends a connection because N deviated before the first settlement (π_NK, its parameters, the attestation) pays the deposit like any client that leaves (rows 9, 12): N holds the balance in any case | C sees the charge in its balance either way; the signed outcome is evidence C keeps |
| 15 | A provider's fatal alert after its Finished (a handshake it accepted and then rejects) reaches C under `s_ap_0`; N cannot read it, and C's stack ends the connection without failing the steps already under way, so `release_head` can still be sent and N writes the head to a connection the provider is closing | no secret is exposed (the head goes only to the authenticated provider, under `K_0`); the connection then ends as any provider close does (§12.10 rows 5, 9) |
| 16 | An early provider close settles a request only with a disclosed answer (§5.4.2): an honest client whose provider closes before the body is complete with nothing provable (only a TLS alert, a GOAWAY with an error code, an error head that does not start a record at a frame boundary) pays the abandon fee, or the deposit on the connection's first request, because N cannot tell that close from one the client caused with a record the provider rejects | bounded by one deposit (or abandon fee) per such close; the operator's deposit and abandon fee |

v2's residual risks carry over unchanged (π_NK does not bind other epoch-0 records; provider reflection;
ECtF semi-honest in mpz2's documentation, with our argument for malicious parties in
`docs/TWOPC-DESIGN.md`; no proof of the garbler-only construction).

**Further epoch-0 records: the framings differ.** π_NK binds the content of the head record only, in both
framings, so a malicious N can write more records under `K_0` before its KeyUpdate. What such records can do
is narrower in framing `"2"`. There every request of C is its own HEADERS frame, proven whole by π_WIN, and
DATA frames on its own stream, and it names the credential by one entry of the provider's table (index 62):
N's records can add frames on other streams or change the table (risk 7), but they cannot become bytes of
C's request. In framing `"1.1"` the byte stream has no frames: whatever N writes after the proven head is
read by the provider as part of the request that head opened (the start of the body whose length it fixed),
so N's records and C's body share one message. With as many bytes as the head's Content-Length names, N's
records are the whole body: the provider then answers a request of N's choosing (its model, its prompt, its
cap), C's own body is never read, the response goes to C under `s_ap_0`, and C is billed for the usage the
provider reports for it at the pinned model's rates, at most the reservation. In framing `"2"` a HEADERS
frame of N with incremental indexing moves the proven credential entry to index 63 and puts N's field at
62, which every request of C then names; a HEADERS frame on C's next stream id opens that stream with N's
request. Neither form reveals the prompt or the key (C's records stay under `c_ap_1`, which N does not
hold), and N cannot read the response. What C proves is the bytes of its own records, not what the
provider made of the connection. `c_commit` and the attestation's `sha256_sent` are N's own statements
about what it wrote: they are evidence C keeps (signed by S and N), not a check that binds N. The loss is
bounded as for a node that takes a request and settles nothing: the reservation, and a wrong or failed
answer.

### 10.1 Decided (2026-11-13): a stream the provider did not process (`REFUSED_STREAM`, GOAWAY)

A provider may answer a request's stream with `RST_STREAM(REFUSED_STREAM)` (code 7), or send a GOAWAY
whose last-stream-id is below the stream. RFC 9113 §8.7 guarantees that such a stream was not processed:
nothing ran and nothing is billed upstream. N cannot see either frame (they are under `s_ap_0`), so
without a proof §12.10 charges by what N sees: before `body_released` the abandon fee or the deposit,
**after `body_released` with no settlement the whole reservation**. Four options were weighed:

1. **Keep the rule.** A provider that refuses streams under load (concurrency limits, overload shedding)
   costs C a full reservation per refusal, and again when C retries.
2. **Disclose the refusal, as an error head.** One π_WIN under `s_ap_0` over the provider's own frames;
   settled like a 429.
3. **Bound the charge by what N sees** (only the abandon fee when every server record of the interval is
   as small as a control frame). Record sizes are the provider's choice (frames coalesce), and a C that
   withholds a real response's disclosure must not be able to make it look refused.
4. **Retry on the same connection without a new reservation.** Needs N to trust C's claim that the
   stream was refused, so it reduces to option 2 with a different settlement.

**Decision: option 2**, as `disclose_reset` (§5.4.1, §12.8). The proof walks every frame from no later
than the start of the request's interval to the refusing frame, so a refusal after any response on the
stream cannot be disclosed; the reset must name the request's stream and code 7, the GOAWAY `NO_ERROR`
and a last-stream-id below the stream. The request costs the session fee if still due and nothing else;
it is the connection's settlement (the deposit comes back with its receipt) and the connection closes. A
GOAWAY before `body_released` is the same proof: the provider ended the connection before it had the
request, which is a provider-caused end, so it no longer falls in §12.10 row 9 once disclosed (also
after the provider closed: N waits 60 s for the disclosure). C runs the request again on a new
connection. An `RST_STREAM` with any other code, a GOAWAY with an error code, and a reset after a
response head stay as they were: the provider may have processed the request, or C may have caused the
end. A GOAWAY that arrived before any record of the request was written (also when records were written
after it) counts only within the GOAWAY window after `request_ok`, or as one that raced the request (at
most `W` before `request_ok` and before the idle cutoff, §5.4.1), so a client cannot wait for the provider's idle close to end a request cheaply.
Residual: risk 12.

## 11. Versions and upgrade

- A v3 node offers `v: 3` only. A socket with `v=2` (or none): the node accepts it, sends
  `{"type":"error","status":426,"reason":"upgrade_required","min_v":3,"detail":"this node speaks routstr-confidential v3; update your client"}`
  and closes. v2 clients already refuse an offer without `v = 2` (`offer_unsupported_version`).
- A v3 client that reads an offer with `v < 3`: it does not use the node for confidential requests and
  reports `node_protocol_outdated` (routstrd: logged once per node per day, and in the error body when no
  other node can serve the request). It requests offers as `/v1/confidential/offer?v=3`, so an old node's
  access log shows that v3 clients are asking.
- The node's Nostr listing carries the confidential version (`confidential: 3`), so clients can filter
  before fetching offers.
- There is no v2 fallback in clients or nodes. The v2 code is archived on the branches `v2` (this repo)
  and `confidential-v2` (routstr-core, routstr-sdk, routstrd).
- The key-schedule variant is a separate switch inside v3: `v` stays 3. A client refuses an offer whose
  `twopc` is not `"split-public-3"` (§2.3; `split-public-2` and `split-public-1` as `node_protocol_outdated`),
  and on the 2PC channel a peer of either earlier variant is refused at its tag with
  `twopc_version_mismatch`. A wire change of the key schedule gets a new tag and offer value, never the
  old ones. Node, sidecar and client releases change together.

## 12. Wire format

The complete message reference. **S** marks what the sidecar speaks on its own sockets (`/offer`, `/session`,
`/zk`); **N** what a client of a node sees (`/v1/confidential/offer`, `/v1/confidential/ws`,
`/v1/confidential/zk`). A node relays every frame not listed under "node" unchanged, in both directions.
Control messages are JSON text frames; TLS records are binary frames. Byte strings in JSON are lower-case
hex, except inside `params`, where they are arrays of numbers. `http` is always the string `"2"` or `"1.1"`.

### 12.1 Offer

**Sidecar offer file** (operator): the v2 fields (`upstream_host`, `head_template`, `key_alphabet`, `chat`,
`max_tokens_cap`, `model_allowlist`, `endpoints.images`) plus

```json
"http": ["2", "1.1"],
"h2": {"probe_path": "/api/v1/models", "max_requests": 100, "max_lifetime_s": 3600, "idle_secs": 300, "kinds": ["chat", "images"]}
```

| Field | Range, default | Meaning |
|---|---|---|
| `http` | non-empty, distinct, each `"2"` or `"1.1"`; default `["1.1"]` | framings served, in the operator's order of preference. `"2"` requires `h2` |
| `h2.probe_path` | canonical path under 127 bytes | the GET of the connection head (§5.2) |
| `h2.max_requests` | 1..1000, 100 | requests per connection |
| `h2.max_lifetime_s` | 60..86400, 3600 | a connection is closed at the first settlement after this long since `head_written` |
| `h2.idle_secs` | 20..3600, 300 | the sidecar's own idle limit; the ceiling of the node's `idle_timeout_s` |
| `h2.kinds` | `["chat"]` (default, not serialized) or `["chat","images"]` (needs `endpoints.images`) | request kinds on a framing-`"2"` connection |

Also required for `"2"`: host under 127 bytes, key at most 119 bytes. Framing `"1.1"` serves chat always and
images when `endpoints.images` exists.

**S** `GET /offer`: the file's content with `v: 3`, `twopc: "split-public-3"`, `notary_pubkey`,
`node_settles`, and `http` as currently served: `"2"` is left out while it is withdrawn (§2.1; the `h2`
block stays). An offer file that names `v` other than 3 is refused at startup.

**N** `GET /v1/confidential/offer[?v=3]` (the query is ignored by the node; clients send it): the signed
offer. Fields: `v: 3`; `http`, `h2` (the sidecar's; `kinds` lists `images` only when the offer has an
`images` block; `h2` only when `http` lists `"2"`); `twopc`; `connection_deposit_msat` (integer ≥ 0);
`idle_timeout_s` (integer ≥ 10, at most `h2.idle_secs` when `"2"` is offered, by the current node at most
`h2.idle_secs` − 10; node setting
`CONFIDENTIAL_IDLE_TIMEOUT_S`, default 120; the deposit's default is max(abandon fee, session fee,
1000 msat), 0 settable, a value above 0 at least the node's minimum request); `evict_unused_after_s`
(integer ≥ 0, node setting `CONFIDENTIAL_EVICT_UNUSED_AFTER_S`, default 60: how old an unused connection
must be before a newer setup may close it under slot pressure, its deposit then charged; 0: never, §8.4;
absent from an older node's offer, and a client then does not judge an eviction's timing); and everything
the v2 offer had, unchanged in meaning:

| Field | Meaning |
|---|---|
| `upstream_host` | the provider's host (the ClientHello's `server_name`, §12.5) |
| `ws` | the node's session socket URL (`wss://…/v1/confidential/ws`) |
| `notary_pubkey`, `notary_pubkey_curve` | the node's signing key (x-only, hex) and `"secp256k1-schnorr"`: the key of `sig`, attestations, receipts and deposit outcomes |
| `max_tokens_cap` | the largest `max_tokens` a chat request may pin |
| `key_length`, `key_alphabet` | the provider credential's length and alphabet (what π_NK's key positions may hold) |
| `head_template` | framing `"1.1"`: the request head of a chat request, `{LEN}` for the body length |
| `suffix_keys` | the JSON keys the chat suffix pins (the keys of the `chat` block, which the sidecar checks against each other at startup) |
| `chat` | the chat suffix block (docs/CHAT-SUFFIX.md), when the sidecar's offer has one |
| `price_list` | the chat models served confidentially, by public id, with their rates `{"in","cached_in","cache_write","out"[,"tiers"]}` (msat per 1000 tokens; `tiers` below) |
| `mints` | the Cashu mints the node accepts |
| `session_fee_msat`, `abandon_fee_msat`, `rate_surcharge_pct` | each only when above 0 (§8.3) |
| `reserve_margin_tokens` | completion tokens reserved beyond `max_tokens` (§12.10), only when above 0 (node setting `CONFIDENTIAL_RESERVE_MARGIN_TOKENS`, default 16) |
| `upstream_models`, `context_lengths` | below |
| `capabilities`, `images` | `["chat","images"]` and the images block, only when images are offered (docs/CONFIDENTIAL-IMAGES.md) |
| `sig_payload` | the canonical JSON of every field above (keys sorted, no whitespace): the text the node signed |
| `sig` | the node's BIP-340 signature over SHA-256 of `sig_payload` |

A node without a signing key serves the offer without `sig_payload` and `sig`; clients refuse it (the reference driver accepts it only with `--no-verify-offer` and `ROUTSTR_CONFIDENTIAL_INSECURE_TESTING=1`).

Client checks before a `setup` (§2.3): `v == 3`; `twopc == "split-public-3"`; `http` non-empty, known
values, the chosen framing listed; for `"2"` the `h2` block in range and `probe_path` a trusted API base
plus `/models`; `connection_deposit_msat` at most the client's maximum (reference driver: 100 000 msat);
the v2 checks (signature, host, chat block, head template, images block). An offer with `v < 3`, or with
`twopc` `"split-public-2"` or `"split-public-1"`: `node_protocol_outdated`.

**N** The node's Nostr listing (kind 38421) carries the tag `["confidential","3"]` while a sidecar is
configured (§11), and each confidential model in `GET /v1/models` has
`confidential_upstream: {"v":3,"offer_url"[,"session_fee_msat","abandon_fee_msat","rate_surcharge_pct"][,"kind":"images"]}`.

**`upstream_models`** (N, optional): `{"<public id>": "<provider id>", …}` for the models of `price_list`
whose public id is not the provider's own (routstr lists models without their `org/` prefix:
`kimi-k3.1-pro` for Numes' `moonshotai/kimi-k3.1-pro`). Absent when every id is the provider's own (Venice),
so such an offer is unchanged. Each key is a key of `price_list`; each value is the id the node's plain
path sends that provider, printable ASCII without `"` or `\`, at most 256 bytes, never equal to its key,
and it **MUST end with `"/"` + its key**: only the provider's prefix may differ (`moonshotai/kimi-k3.1-pro`
for `kimi-k3.1-pro`, `@cf/meta/llama-3.2-1b-instruct` for `meta/llama-3.2-1b-instruct`). C MUST refuse an
offer with any other value; N MUST NOT sign one, and leaves a model whose provider id breaks the rule out
of `price_list` (and logs it). Without the rule a node could sign `claude-opus-4.5` at Opus rates mapped to
`qwen/qwen3.8-27b`: C would be charged Opus rates, the suffix would make the provider run Qwen, and the
receipt (`upstream_model`) would verify. The rule leaves another prefix for the same name open (§10,
risk 11).
**`context_lengths`** (N, optional): `{"<public id>": <tokens>, …}`, for the chat models of `price_list`
whose context length the node knows: the prompt limit (a positive integer) that a chat request for that
model on this offer reserves for (§12.10). It is the row of the provider behind the sidecar
(`upstream_host`) when the offer was signed, which need not be the row `GET /v1/models` lists for the id
(a node with several upstreams for one id lists its best-ranked one, which may have another context
length). Absent for a model without a known context length, and absent altogether when no model has one.
N MUST size every chat reservation on this offer by the signed number while it names one. C MUST use only
this number when it computes a ceiling for `request_ok.reserved_msats` (§12.10); without an entry for the
model, C sets no ceiling (N then reserves the model's maximum cost, which C cannot recompute). C refuses
an offer whose field is not an object of positive integers keyed by models of `price_list`, as for
`upstream_models` (N signs it, so a malformed one is N's fault); an older client that does not know the
field ignores it.

The chat suffix of a request for model `m` pins `upstream_models[m]` when present, else `m`
(docs/CHAT-SUFFIX.md); the client renders it from the offer its request names and compares it with
`request_ok.suffix`. The sidecar's `model_allowlist` names provider ids (what the sidecar sees). Image
models are keyed by the provider's id in `images.price_list` already and are not listed.

**`tiers`** (N, optional, in an entry of `price_list`): the rates of long prompts, for a provider that bills a
whole request at higher rates once its prompt passes a threshold.
`[{"above":<tokens>,"in","cached_in","cache_write","out"}, …]`, 1 to 4 entries, `above` a strictly increasing
integer, each entry with all four rates (finite, not negative, the surcharge included like the entry's own).
**The rates of a request** with `prompt_tokens` = `p` (the provider's count, cached reads and cache writes
included) are those of the last tier with `above` < `p`, for all its tokens, output included; with no such
tier they are the entry's own. `p` = `above` is still the lower rate. An entry has `tiers` only when
`context_lengths` names the model, and every `above` is below that number (a tier no prompt can reach is left
out, and so is one whose rates equal those before it). `above` MUST be at least 32 000: an ordinary conversation is billed at the entry's own rates, the ones a
client shows first. N leaves a model whose tiers break a rule out of `price_list` (and logs it); C MUST refuse
an offer that breaks one, and SHOULD show the user the threshold and the higher rates. The reservation covers
the dearest reachable tier (§12.10). A client that does not know `tiers` computes a lower ceiling and refuses
the reservation before it sends any record of the request.

**Connection-level fields** of an offer: `v`, `twopc`, `upstream_host`, `head_template`, `chat`, `h2`,
`connection_deposit_msat`, `idle_timeout_s`, `evict_unused_after_s`, and the `images` block without its
`price_list`. A `request`
that names an offer in which one of these differs from the offer of the `setup` is refused with
`offer_changed` (12.4). A withdrawn framing ends no live connection (§3.3): whether the named offer's `http`
still lists the connection's framing is not tested, and an `h2` block that is absent because `"2"` is
withdrawn is not a difference (one that is present and differs is).

### 12.2 Sockets

| Socket | S | N |
|---|---|---|
| session | `/session` | `/v1/confidential/ws?session_id=<uuid>&v=3` |
| 2PC | `/zk?proof=twopc&sid=<sid>` | `/v1/confidential/zk?proof=twopc&sid=<sid>&zk_token=<token>` |
| proof channel | `/zk?proof=zkchan&sid=<sid>` | same path, `proof=zkchan` |
| one proof | `/zk?proof=pi_nk`, `pi_win`, `pi_c3s` | same |

**N** A session socket whose `v` is not `3` (absent, `2`, anything else), or whose first frame is a `setup`
without `"v":3`: the node accepts the socket, sends
`{"type":"error","status":426,"reason":"upgrade_required","min_v":3,"detail":"this node speaks routstr-confidential v3; update your client"}`
and closes. **S** refuses a `setup` without `"v":3` with an `error` whose `code` is `upgrade_required`.

The 2PC channel begins with the version tag of §4 in each direction. The client's `cu-2pc` exits with
status 3 and code `twopc_version_mismatch` on another tag; the sidecar ends the connection with an `error`
whose `code` is `twopc_version_mismatch`.

**2PC channel messages** (`split-public-3`). After the tag the channel is a multiplexer: each chunk has a
5-byte header (1 byte channel, 4 bytes big-endian length) and at least one byte of payload: an empty chunk
ends the channel (no implementation writes one; the proof channel's multiplexer, §9.2, has the same rule). The protocol channels `n2c`, `c2n` and the
tables channel carry messages framed with a 4-byte big-endian length each; the OT channels (KOS, Ferret,
the OLEs of ECtF) carry mpz2's own messages beside them. Chunk boundaries depend on timing, so transport
byte counts vary by a few bytes; the sizes below are payload. Integers little-endian, bit vectors packed
LSB first.

| # | Direction, channel | Message | Bytes | Condition |
|---|---|---|---|---|
| P0 | both | version tag `routstr-2pc/split-public-3\n` | 27 | first bytes |
| P1 | C→N, `c2n` | `in_salt` | 16 | C's first message on `c2n`, sent before anything else (its OT messages follow at once, without waiting for N); N starts garbling only once it has this salt and a complete first OT message of C (C's base-OT setup on the KOS channel: N's first byte there is its answer to it), and uses the salt in P6; at most a few garblings run at once in one N process (one per core, 2 to 8) |
| P2 | N→C, tables | `hparams` | 32 | the first message on the tables channel, right before tables part 1 and behind the same wait (P3) |
| P3 | N→C, tables | tables part 1 (stages A1 to A3), part 2 (B1, B2) | 24 B + 5 bits per AND gate | part 1 once N received 64 KiB of C's MAC-COT bytes, part 2 once it received 500 000; each also once the MAC COTs are complete; there is no time limit, so a client that uploads nothing gets no table byte (scheduling only: C sends P7 after everything of P2 to P6 arrived, whatever the order) |
| P4 | N→C, `n2c` | d bits (masks of the base wires, AND products) | ⌈`mac_fixed`/8⌉ | after the MAC COTs |
| P5 | N→C, `n2c` | `gl`: the 256 labels of ρ | 4 096 | before the seed |
| P6 | N→C, `n2c` | `in_com`: 2 560 pairs of 16-byte commitments | 81 920 | before the seed; needs P1 |
| P7 | C→N, `c2n` | `seed` | 32 | only after P2 to P6 arrived completely |
| P8 | N→C, `n2c` | 13 messages, each with its own length prefix, in this order: the product check; the openings and their MAC hash; for each of the five stages its rows, then its `Y_N`; the label-check pairs | 32; ⌈n_open/8⌉ + 32; per stage 8 per row wire, then 8; 32 per reported output wire | after P7 |
| K | C→N, N→C, C→N | key share: C's commitment `com`; `P_N ‖ e ‖ s` (N's point and its proof of knowledge, §4.1); C's opening `P_C ‖ nonce` | 32; 129; 97 | C opens only after the proof verified. Each message has exactly this length; there is no abort byte in K (a peer that refuses ends the channel) |
| H1 | both | ECtF (OLE channel) | | at `handshake` |
| H2 | N→C, `n2c` | `δ = (x_N − ρ) mod p` | 32 | as soon as N's ECtF returned |
| H3 | C→N, `c2n` | `d = bits(x_C') ⊕ b` | 32 | after H2 and C's ECtF; C refuses δ ≥ p |
| H4 | N→C, `n2c` | corrections for C's input | 4 096 | after H3 |
| S | C→N, then N→C | per stage: C's report (`1 ‖ pointer bits ‖ h`, with `h` the label hash below, or the abort byte `0`); N's labels of the next stage's digests (16 bytes per bit) or `0` | report 65 to 157; labels 12 288, 4 096, 8 192, 12 288 | one round trip per stage; N sends the B1 labels without waiting. In B2, C also sends `0` in place of the report when `SHA256(c_ap_1) ≠ h1` or `SHA256(s_ap_0) ≠ h2`. N answers nothing to the B2 report: when its own check `SHA256(K_0 ‖ IV_0) = hk` fails it ends the channel |

**Channels, limits and derived values of the 2PC channel.** An independent peer needs these as well:

- *Channel numbers* (the first header byte): 0 the COTs under Δ_A (N sends; C's input), 1 the MAC COTs
  under Δ_B (C sends), 2 the share conversion (ECtF's OLEs), 3 `n2c`, 4 `c2n`, 5 the tables. A chunk
  carries at most 1 MiB; a chunk for another channel number or a longer one ends the connection.
- *Lifetime caps on received bytes per channel* (0 to 5): N accepts 1, 16, 4, 0, 1, 0 MiB; C accepts 1, 4,
  1, 16, 0, 32 MiB. A message on `n2c`, `c2n` or the tables channel is at most 64 MiB; N accepts at most
  64 KiB per message on `c2n`.
- *Challenges.* `chi(what) = SHA256("routstr-twopc-ag chi" ‖ seed ‖ what)[0..16]` read as a 128-bit block;
  if it is zero the hash is recomputed with a 4-byte big-endian counter 1, 2, … appended until it is not.
  `what` is the ASCII string `dvzk` for the product check, `check0` to `check4` for the five stage checks
  and `check-salt` for the label-pair salt (the same derivation, zero rule included; the 16 bytes of the
  block are the salt). The weight of the k-th AND
  gate of a check is χ^(k+1), k from 0.
- *Openings hash* (P8): `SHA256("routstr-twopc-ag open" ‖ M_1 ‖ M_2 ‖ …)`, `M_i` the 16-byte MAC of the i-th
  opened mask (C's key for the wire, XOR Δ_B when the opened bit is 1), in the order of the opened bit
  vector: the opened input wires in increasing wire order, then the opened output groups in circuit order,
  each in increasing wire order.
- *Label hash of a stage report* (S): `h = SHA256("routstr-twopc-split output labels" ‖ s ‖ labels)`, `s`
  the stage index 0 to 4 as one byte, `labels` the 16-byte labels C holds for the reported wires in report
  order.
- *Label-check pair half* (P8): `SHA256("routstr-twopc-split label check" ‖ pair_salt ‖ o ‖ p ‖ label)[0..16]`,
  `o` the output wire's index as 4 bytes big-endian, `p` the pointer bit as one byte.

The conformance file `crypto/conformance/twopc-hash-vectors.json` is produced by the implementation it
tests; it pins the garbling hash, one gate, the input commitments, the key-share proof, `chi`, the
label-check pair half, the label hash of a stage report and the openings hash. It has no vector for the
counter rule of `chi` (no known seed gives a zero block) and none for a whole message (P4's d bits, P5's
`gl`, H4's correction labels, a whole stage report), and no independent generator. A second
implementation is checked against the running one, not against the file alone.

Against `split-public-1`: P1, P2, P6 and H2 are new, P5 moved from the handshake (where it carried the labels
of `x_N`) to before the seed, P7 waits for P2 to P6, and N's message of K carries the proof. Payload
+82 048 bytes N→C, +16 bytes C→N, no added
round trip (measured: the time from ECtF to the end of stage A3 is unchanged, `crypto/twopc/BENCH.md`).

**Against `split-public-2`.** The bytes are those of `split-public-2` as it ended (with the proof in K);
only P0 and the offer value differ. `split-public-2` as first deployed on 2026-11-22 had `P_N` alone in K
(65 bytes) under the same tag; that is why the name was retired (§4). `pi_win` and `pi_c3s` run once per `zk_params` on the channel
(`cu-prover --channel`; the earlier `--multi` is the only mode) or on a socket of their own; `pi_nk` once
per connection.

**Proof channel** (`zkbench::channel`, version 2). One socket per connection; its bytes are mux frames
`[u8 stream][u32 BE length][payload]`, streams 0 = control, 1 = chain nk (N proves π_NK), 2 = chain cp (C
proves π_WIN, π_C3S); lifetime inbound caps 1 MiB, 32 MiB and 512 MiB. Control messages (bincode, in
order):

| Direction | Message | When |
|---|---|---|
| both | `Hello {version: 2, nk, cp, topup}` | first; each chain's preallocation and the top-up step are the smaller of the two; another version ends the channel (the client proves per socket) |
| C → N | `ProofReq {proof: "pi_nk" \| "pi_win" \| "pi_c3s"}` | then the proof on its chain, against N's own `zk_params` |
| C → N | `ProofReq {proof: "topup"}` | framing `"2"`, idle (§9.2); C sends it only while chain cp holds fewer than `step` |
| N → C | `TopupGrant {target: u64}` | the answer: 0, or `available + step`, then one Ferret extension of chain cp to `target` |

The client process (`cu-prover --channel`, the browser library's wasm driver) takes `{"cmd":"topup","id"}`
and answers `{"ev":"done","proof":"topup","ok","granted","before","after","bytes","ms","avail":[nk,cp]}`;
it runs its commands in order, so a proof sent after a top-up waits for it.

### 12.3 `setup`, `ready`

**N** `C → N  {"type":"setup","v":3,"http":"2"|"1.1","nonce_c":<64 hex>,"armed":<bool>,"auth":<sk- key or Cashu token>,"offer_sig":<sig of the verified offer>}`

- Refused (400) when it names `kind`, `model`, `max_tokens`, `variant`, `count`, `len`, `body_len`,
  `suffix`, `session_fee_msat` or `abandon_fee_msat`.
- Node checks, in order, before it dials the sidecar: the shape; `http` is in its current offer (400);
  `offer_sig` names an offer it signed and remembers (409 `offer_expired`); the credential is valid with an
  available balance of at least `max(1 msat, the node's minimum request, that offer's session fee, its
  abandon fee)` (401/402, the node's usual error body; a Cashu token is redeemed here); the deposit of that
  offer is reserved (402 with `detail.error.type = "connection_deposit_unfunded"` and
  `connection_deposit_msat`). A refusal is `{"type":"error","status","reason","detail"}` and the socket
  closes.
- **S** sees `{"type":"setup","v":3,"http","nonce_c","armed","escrow":"conn-<id>"}`: no credential, no
  offer signature. `escrow` makes the sid unique. A direct client of a sidecar may send `escrow` or
  `escrow_e` itself.

**S** `N → C  {"type":"ready","v":3,"http","sid","nonce_n","pubkey","armed"}` plus, framing `"2"`,
`"head_len"` (the connection head's length) and `"h2"` (the block). `sid = SHA256(nonce_c ‖ nonce_n ‖
SHA256(escrow))` names the connection. **N** adds `zk_token`, `sig_scheme`, replaces `pubkey` by the
node's, and adds `deposit_msat` (what the setup reserved; the client requires it to equal the offer's
`connection_deposit_msat`).

Then `/zk?proof=twopc` (preprocessing, key share) and `/zk?proof=zkchan`. `armed` changes nothing in what
the sidecar does: in both framings it dials the provider only when the ClientHello arrives. An armed
connection that sent no ClientHello within 600 s of its socket's accept is ended.

### 12.4 `request`, `request_ok`, `request_refused`

**N** `C → N  {"type":"request","n":k,"kind":"chat","model","max_tokens","body_len","auth","offer_sig","session_fee_msat","abandon_fee_msat"}`
or `{"type":"request","n":k,"kind":"images","model","variant","count","body_len","auth","offer_sig","session_fee_msat","abandon_fee_msat"}`.

- `n` is the number of the last **accepted** request (`request_ok`) plus 1; the first is 1. A refused
  request does not use up its number. One request at a time.
- `kind` absent = `chat`. `max_tokens` 1..`max_tokens_cap`. `count` 1..the offer's and the variant's
  `max_count`. `body_len` = the JSON body's length, suffix included, more than the suffix, at most 8 MiB.
- `auth`, `offer_sig` are per request (another credential, a newer offer). The fee fields echo that offer's
  fees (409 `session_fee_not_accepted`).
- **When.** Framing `"2"`: after `head_written` and a `settings_seen` (12.6). Framing `"1.1"`: after
  `ready`, **before the ClientHello**; exactly one request is accepted on the connection.
- The node validates, reserves (chat: a full-context prompt plus `max_tokens`; images:
  `msat_per_image × count`; each plus `max(session fee still due, abandon fee)`), and forwards
  **S** `{"type":"request","n","kind","model","max_tokens","body_len"}` (chat: `model` is the id the
  suffix pins, the offer's `upstream_models[model]` when listed; the client named the public id) or
  `{"type":"request","n","kind":"images","model","count","body_len","suffix":<the node's rendering>}`.
  A chat request may carry `suffix`; it must equal the canonical one.
- **S** `N → C  {"type":"request_ok","sid","n","suffix":<the canonical suffix>}` plus `"stream": 2k+1`
  (framing `"2"`) or `"head_len"` (framing `"1.1"`: the length of the request head N will write).
  Optional `"reserved_msats"`: a non-negative integer, what the node reserved for the request (N adds it
  when relaying, both framings, chat and images; the sidecar never sends it). It is the bound of a charge
  of the reservation (a 5xx error head, §12.10), and C refuses a receipt whose `reserved_msats` differs
  from it. A 5xx receipt after a `request_ok` without it may charge at most the session fee if still due.
- **C MUST NOT send a record of the request (framing `"1.1"`: the ClientHello) before `request_ok`.**

`N → C  {"type":"request_refused","n","status","reason","node_fault"[,"detail"]}`: the request is not
accepted, nothing is held for it, and the connection stays as it was (READY, or ARMED in framing `"1.1"`).
The next `request` carries the same `n`. `node_fault` (a boolean, N only; a sidecar's refusal has none):
`true` when the refusal marks the connection for §12.10 row 6, a 5xx of the node's own reservation path
(its database, the sidecar offer it could not fetch, its pricing mode); `false` for every refusal about
what the request named. C holds the deposit's outcome to it (row 6): it cannot tell the two apart by
itself.

| From | `status` | `reason` |
|---|---|---|
| node | 400 | a malformed `request`; a model the node does not serve confidentially; a kind the connection does not serve |
| node | 401 / 402 | the credential, or its balance against the reservation (the node's usual error body in `detail`) |
| node | 409 | `offer_expired`, `offer_changed`, `session_fee_not_accepted` |
| node | 5xx | the node could not reserve (its own failure; counts for the deposit, 12.10) |
| sidecar | 400 | terms the sidecar does not serve: `model_allowlist`, `max_tokens` above the cap, `body_len` out of range, an image suffix outside the offer |

The node releases the reservation in full when the sidecar refuses. **Not** a refusal but a protocol error
that ends the connection (`error`): a wrong `n`, a `request` while one is in flight, a `request` before
`head_written` or without `settings_seen` (framing `"2"`), a second accepted request (framing `"1.1"`), a
record sent before `request_ok`.

### 12.5 Handshake and connection head (both framings)

1. C sends the ClientHello (binary): one record (`16 03 03 <len>`), one message, **canonical**: N compares
   every byte except the random and the session id and refuses anything else before it dials.
   `01 <len:3> 0303 <random:32> 20 <session id:32> 0002 1301 0100 <len:2>` and exactly these extensions in
   this order: `ff01 0001 00` (renegotiation_info), `0000` server_name = the offer's `upstream_host`,
   `000a 0004 0002 0017` (secp256r1), `0023 0000` (session_ticket, empty), `002b 0003 02 0304`,
   `000d 000e 000c 0403 0503 0804 0401 0501 0601`, `0033 0047 0045 0017 0041 <the joint P-256 share:65>`,
   `0010` ALPN with one protocol: `h2` (framing `"2"`) or `http/1.1` (framing `"1.1"`). No PSK, no
   `psk_key_exchange_modes`, nothing else. (This is what the reference client, the SDK and the browser
   library write; the reason is §2.1.) Framing `"1.1"`: only after `request_ok`. N dials the provider now.
2. The joint key schedule runs on the 2PC channel; C relays ChangeCipherSpec and its Finished. N holds
   every client record after the ClientHello until the provider's first byte has arrived (§2.1), then
   relays at most one ChangeCipherSpec (exactly `14 03 03 00 01 01`) and one application-data record.
3. `N → C  {"type":"hs_verified"}`: N verified chain, hostname, CertificateVerify and both Finished;
   framing `"2"`: EncryptedExtensions selected `h2`, else `error` with `code: "h2_not_selected"`.
4. `N → C  {"type":"c_commit","params":{"PiNK":…},"c_commit","h1","h2","hk"}`. `params.template` is the head
   with zero bytes at the key positions: framing `"2"` the connection head of §5.2, bytes
   `PREFACE ‖ 000012 04 00 00000000 ‖ 0001 00000000 ‖ 0002 00000000 ‖ 0004 7fffffff ‖ 000004 08 00 00000000 ‖
   7fff0000 ‖ 0000LL 01 05 00000001 ‖ 82 87 01 <len> <host> 04 <len> <probe_path> 57 <7+keylen> "Bearer " <key>
   ‖ 000004 03 00 00000001 ‖ 00000008`; framing `"1.1"` the offer's `head_template` of the request's kind
   (`images.head_template` for images) with `{LEN}` = `body_len`. C rebuilds it and compares every byte,
   `head_len` and `key_offsets`.
5. π_NK (`pi_nk`); `C → N  {"type":"release_head"}`; N writes the head record (epoch 0, seq 0) and a
   KeyUpdate (seq 1) in one write; `N → C  {"type":"head_written","since_answer_ms"}`. `since_answer_ms`:
   how long after the provider's first byte (its answer to the ClientHello) S wrote the head, an integer
   in 0..600000. N and C count the connection's first idle time from `head_written` less this (§8.2); N
   without it (an older sidecar) counts from when the connection took its slot, C from its `setup`.

A binary frame between C's Finished and `head_written` is refused in framing `"2"`; in framing `"1.1"` body
records sent early are held and relayed after the head (as v2).

### 12.6 Framing `"2"`: records, control frames, π_WIN, release

Every binary message after `head_written` is TLS records under `c_ap_1` (sequence numbers from 0), one
HTTP/2 frame per record (§5.1), a DATA payload at most 16 375 bytes.

- `C → N  {"type":"settings_seen","header_table_size":<integer or null>}`: the value of
  `SETTINGS_HEADER_TABLE_SIZE` in the provider's SETTINGS frames so far (the last one; `null` when the
  provider never sent the parameter, i.e. the default 4096). Required before the first `request`; sent again
  whenever a later SETTINGS frame carries the parameter. A value below 4096 (the default; §5.6, H3): `error`
  with `code: "h2_table_size"`, and C falls back to framing `"1.1"` (§2.3).
- `C → N  {"type":"ctl","frame":"settings_ack"|"ping_ack"|"rst_stream"}`: the next record is that control
  frame (inner lengths 10, 18, 14). `rst_stream` on the current request's stream, once its records are all
  received. At most 16 queued control records (not yet written: proven ones held behind an unreleased
  record of the request count too), and over the connection's life at most 16 control records
  plus one more per 10 s since `head_written` (S counts every control record it accepts; the next one ends
  the connection with an `error`, no `fault`). The second limit bounds the proofs a client can have N verify
  without a request or a reservation: at most 376 in a connection of 3600 s. An honest client sends one
  SETTINGS ACK per SETTINGS of the provider, one PING ACK per PING and at most one RST_STREAM per request; a
  provider that pings more often than every 10 s for longer than the 16 last is not served on framing `"2"`
  (§5.6). (`window_update` is refused: §5.1 rule 4.)
- Any other record belongs to the open request: first the HEADERS record (flags `04`, stream `2k+1`, block
  `83 87 01 <len> <host> 04 <len> <path> 0f 10 10 "application/json" be`, `<path>` the route of
  `head_template` or `images.head_template`), then DATA records (flags `00`, the last `01`) until the
  payloads sum to `body_len`. Refused: an empty DATA frame, a last DATA frame shorter than the suffix, more
  than `3 + body_len/4096` records, a record with no request open.
- `N → C  {"type":"zk_params","proof":"pi_win","purpose":"records","first_seq":s,"count":c,"params":{"PiWin":…}}`:
  the next unproven queued records, sequence numbers `s … s+c-1`, as many as one π_WIN holds (§7.1
  limits). Sent when the request is complete (control records sent meanwhile join it) or, with no request
  open, for the control records queued so far (one batch may hold several); one at a time, and the next batch after the previous one verified. A long body
  takes several batches; none of its records is written before the last one verified.
- `C → N  {"type":"release","n":k,"upto":u}`: the first `u` records of request `k` may be written once
  proven; `u` only grows. C follows the provider's flow control (stream credit = the provider's
  `INITIAL_WINDOW_SIZE` + WINDOW_UPDATEs on the stream; connection credit = 65 535 + WINDOW_UPDATEs on
  stream 0 − DATA bytes of earlier requests).
- `N → C  {"type":"body_released","n":k}` when the last record of the request is written.

`PiWin = {"anchor":[32],"key_updates":0,"windows":[{"seq","off","ct":[…],"sel_start","expected":[…]}]}` (`off`,
`sel_start`, `key_updates` omitted when 0). Windows per record:

| Record | Windows |
|---|---|
| control, HEADERS | the whole record when header ‖ `17` is all of it (SETTINGS ACK; HEADERS: frame ‖ `17`); else `[0,9)` = the frame header and the last byte = `17` |
| DATA, not last | `[0,9)` = `len 00 00 stream`, `len = inner_len − 10`; last byte = `17` |
| DATA, last | `[0,9)` with flags `01`; the last `|suffix|+1` bytes = suffix ‖ `17` |
| framing `"1.1"`, the final record | the whole record = suffix ‖ `17` |

C's check (`checkPiWinParams`): `anchor` is its `h1`; every window names one of the `count` records, `ct` is
its own ciphertext at a block-aligned offset, the compared bytes equal its plaintext and lie in a range that
is public for that record; every record of the batch is named.

### 12.7 Framing `"1.1"`: records, π_WIN

After `head_written` C sends the body as records under `c_ap_1`: content bytes summing to `body_len`, the
canonical suffix alone in the final record. N writes each record but the final one to the provider as it
arrives. When the final record is there (content = `|suffix|` bytes exactly; anything else is an `error`):

`N → C  {"type":"zk_params","proof":"pi_win","purpose":"records","first_seq":<its sequence number>,"count":1,"params":{"PiWin":…}}`
(one window, the whole record). C checks and proves with `c_ap_1`; N writes the record;
`N → C  {"type":"body_released","n":1}`. There is no `body_suffix`, `ctl`, `release` or `settings_seen` in
framing `"1.1"`.

### 12.8 End of a request

**Framing `"2"`.** `server_records` = the server records of outer type 23 the client has received since the
connection began (handshake flight included).

- Chat 2xx: `C → N  {"type":"disclose","n","r":<hex>,"tail_lens":[…],"skip":0,"server_records":m[,"key_updates","epoch_start"]}`.
  `tail_lens`: inner lengths of the last records, last first; they must be N's last records, all with index
  ≥ `S_k`. `r` starts with the 9-byte header of a DATA frame on the request's stream or with the line feed
  before `data: `; text runs to the next `00`, which starts a frame header; accepted frames: DATA on the
  stream, one trailers HEADERS (flags `05`), SETTINGS / PING / GOAWAY on stream 0, WINDOW_UPDATE on stream 0
  or the stream; the stream must end inside `r`; the DATA payloads together are exactly
  `data: <usage JSON>\n\ndata: [DONE]\n\n`. N holds more records than `m`:
  `N → C  {"type":"disclose_retry","n","server_records"}` and C rebuilds. Then `attestation`, then
  `{"type":"zk_params","proof":"pi_c3s","n","params":{"PiC3S":…}}`, C proves with `s_ap_0`.
- Images 2xx: `C → N  {"type":"accept","n","server_records":m}` after END_STREAM
  (`{"type":"accept_retry","n","server_records"}` when N holds more); `attestation`; settlement.
- Status ≥ 400: `C → N  {"type":"disclose_head","n","record":i,"r":<hex>[,"key_updates","epoch_start"]}`: `r`
  is the plaintext from byte 0 of server record `i ≥ S_k` to the end of one HEADERS frame of the stream with
  END_HEADERS; before it only the frames §5.4 allows; at most 16 KiB and 8 records, the block decodable with
  an empty dynamic table, `:status` first, 400..599. Allowed once the request's first
  record was written and no client record is unproven, also after the provider closed before
  `body_released` (N waits 60 s for it, §5.4.2), but not after a close S marked `client_caused`. `attestation`, then
  `{"type":"zk_params","proof":"pi_win","purpose":"error_head","n","record","params"}` (`anchor = h2`; per
  record the frame's bytes from offset 0 and the last byte = `17`). C discloses an error head also when
  the provider reset the stream after it (RFC 9113 §8.1: a server that answers before the request is
  complete resets it with `NO_ERROR`, often in the same record): the reset does not undo the status. C
  stops waiting for the error body at the reset.
- A refused stream (§5.4.1): `C → N  {"type":"disclose_reset","n","record":i,"r":<hex>[,"key_updates","epoch_start"]}`:
  `r` is the plaintext from byte 0 of server record `i` to the end of the refusing frame, at most 16 KiB
  and 8 records. N checks, in order: a request `n` in flight with no disclosure yet; no π_WIN of client
  records running (unproven records of the request may wait: none of them is written any more); `r` walks
  as §5.4 says, ending exactly with `RST_STREAM(REFUSED_STREAM)` on the request's stream (only once a
  record of the request was written, and only in server record `S_k` or later) or GOAWAY(`NO_ERROR`, last-stream-id < stream); `i ≤ S_k` when `S_k`
  is set, else any record N holds; a GOAWAY whose last record arrived before the request's first record was
  written (always so when `S_k` is unset) arrived within the GOAWAY window
  (§5.4.1: less than `min(30 s, h2.idle_secs / 4)` after `request_ok`, and under `h2.idle_secs` after N's last write
  of the head or of a request record; control records do not count) (then `S_k` := the server records received so far, the interval stays empty), and a GOAWAY
  after the first write is refused when that write came `h2.idle_secs − 5 s` or more after N's last write of the head
  or of a request record (§5.4.1); the record that ends the refusing frame arrived after `request_ok`,
  except a GOAWAY that raced the request (§5.4.1: at most `W` before `request_ok`, under `h2.idle_secs`
  after N's last write of the head or of a request record, the request not marked; a `RST_STREAM`
  received before `request_ok` refuses nothing); `i` is held, received and in the
  named key epoch. Then `attestation` (as for any request; with
  no record written, `server_records` and `client_records` are 0), then
  `{"type":"zk_params","proof":"pi_win","purpose":"refusal","n","record","params"}` (`anchor = h2`; per
  covered record its bytes from offset 0 and its last byte = `17`, as for an error head). C checks the
  windows like an error head's and proves with `s_ap_0`. Allowed before or after `body_released`; when the
  provider closed the connection before `body_released`, N waits 60 s for it or an error head (and takes
  nothing else) after `upstream_closed_early`. The settlement `usage` is `{"refused":"rst_stream","error_code":7,"choices":[]}`
  or `{"refused":"goaway","error_code":0,"last_stream_id":L,"choices":[]}`; the connection then closes
  (`closed`, `error_settled`).
- A `disclose_head`, `disclose_reset` or `accept` that arrives while a π_WIN of client records is still
  running (C may learn the proof's verdict first) waits for that proof's result, and S handles it before
  anything else: no record of the batch that proof covered, no next batch and no `body_released` goes out
  ahead of it, unless C itself sends another `release` meanwhile: S acts on that at once. A refusal or an error head of a request written in part thus stops its remaining records,
  as when it arrives with no proof running (one waiting disclosure at a time; a second one is refused).
  An `accept` or `disclose_head` needs every client record proven: when that proof's result leaves
  records queued unproven (a control record C sent meanwhile, such as a PING ACK the provider asked
  for), S starts their π_WIN first and keeps the disclosure waiting; it writes them only after it.
  C waits for its own records' proofs before it sends `accept`, as before `disclose_head`.

**Framing `"1.1"`.** The provider closes the connection after its response. N then sends the `attestation`
on its own. After it:

- Chat 2xx: `C → N  {"type":"disclose","n":1,"r","tail_lens","skip":0[,"trailing","key_updates","epoch_start"]}`
  (v2's usage disclosure: `r` from the line feed before the usage event's `data: ` to the end of the chunked
  response) → `{"type":"zk_params","proof":"pi_c3s","n":1,"params"}`.
- Images 2xx: `C → N  {"type":"accept","n":1}`.
- Status ≥ 400: `C → N  {"type":"disclose_head","n":1,"r","tail_lens","skip"[,"trailing","key_updates","epoch_start"]}`:
  `r` is the response head (`HTTP/1.1 <status> …\r\n\r\n`) starting the first covered record, `skip` the
  body bytes after it → `{"type":"zk_params","proof":"pi_c3s","purpose":"error_head","n":1,"params"}`.
  A `disclose` whose `r` is a response head is refused.
- The provider closed before the final body record was written (§5.4.2): `upstream_closed_early`; with
  response bytes and without `client_caused`, N sends the `attestation` at once (`client_records`: the body
  records relayed before the close, at most the ones C wrote) and takes only `disclose_head`, for 60 s.

**Attestation** (S): `{"type":"attestation","n","a":{…},"sig":<ed25519 over the serialized a>}`.

| Framing | `a` |
|---|---|
| `"2"` | `sid`, `http:"2"`, `n`, `stream`, `s_k`, `server_records`, `sha256_recv` (the type-23 server records of the request's interval, header ‖ payload), `client_records`, `sha256_sent` (the request's HEADERS and DATA records), `cert_chain_hash`, `th_sh`, `th_sf`, `c_commit`, `time` |
| `"1.1"` | `sid`, `http:"1.1"`, `n:1`, `server_records` (all records), `sha256_recv` (every byte received), `client_records` (body records), `sha256_sent` (every byte written), `cert_chain_hash`, `th_sh`, `th_sf`, `c_commit`, `time` |

**N** re-signs it and sends
`{"type":"attestation","n","a":{…},"a_json","sig","sig_scheme":"schnorr-secp256k1","sidecar_sig"}`: `a` is the
sidecar's object unchanged; `a_json` is its canonical JSON (keys sorted, no whitespace, UTF-8), the text the
node signed; `sig` is the node's BIP-340 signature over SHA-256 of `a_json`; `sidecar_sig` is the sidecar's
signature (the `sig` of the S frame). The node signs only an attestation whose `a.sid` is the connection's
and whose `n` is the request in flight; any other is dropped. A receipt's `attestation_hash` is SHA-256 of
`a_json`.

**Settlement.** S with `--node-settles`:
`{"type":"usage","sid","http","n","model":<pinned>,"usage":<the usage event | {"error_status","choices":[]} | {"refused","error_code"[,"last_stream_id"],"choices":[]} | {"flat":true,"kind":"images","count"}>[,"reported_model"]}`;
without it a stub `{"type":"receipt","n","receipt":{"sid","http","n",…},"receipt_json","sig"}`.
**N** consumes `usage` (it is not relayed) and sends
`{"type":"receipt","receipt":{…},"receipt_json","sig","sig_scheme":"schnorr-secp256k1"}`. `receipt_json` is the
receipt's canonical JSON, the text the node signed (`sig`: BIP-340 over its SHA-256). The receipt:

| Field | Present | Meaning |
|---|---|---|
| `v` | always | `1`, the receipt format |
| `sid`, `http`, `n` | always | the connection, its framing, the request |
| `model` | always | the model the request named (the public id; for images the offer's id) |
| `upstream_model` | chat, when it differs from `model` | the provider's id the suffix pinned (`upstream_models`) |
| `usage` | always | the `usage` of the S frame: the provider's usage event, `{"error_status","choices":[]}`, a refusal `{"refused":"rst_stream"\|"goaway","error_code"[,"last_stream_id"],"choices":[]}`, or `{"flat":true,"kind":"images","count"}` |
| `cost_msats` | always | what the request was charged |
| `reserved_msats` | always | what was reserved for it; C refuses a receipt whose value differs from `request_ok.reserved_msats` (when that named one) |
| `balance_msats` | always | the credential's balance after the charge (`null` if the key is gone) |
| `rates` | chat | the frozen rates the request was billed at `{"in","cached_in","cache_write","out"}`, msat per 1000 tokens; with `"above"` when they are those of a tier (§12.1). The entry's own for a settlement without token counts (an error head, a refusal, a usage event that lacks them) |
| `kind:"images"`, `variant`, `count`, `msat_per_image` | images | the frozen variant and price (no `rates`) |
| `session_fee_msat` | when this request owed it | the offer's session fee; absent (0) after the connection's first settlement, and when the offer has none |
| `abandon_fee_msat` | when the offer has one | the offer's abandon fee (never below the session fee) |
| `rate_surcharge_pct` | when the offer has one | the offer's surcharge |
| `deposit_released_msat` | on the connection's first settled request, when a deposit was held | the deposit this settlement released |
| `notary_pubkey` | always | the node's key (x-only, hex) |
| `attestation_hash` | always | SHA-256 of the request's `a_json`, hex |
| `time` | always | Unix seconds |

A `usage` with no attestation before it, or a settlement the node cannot write, gives no receipt: the node
ends the connection with `error` (`fault: "node"`, 12.9).

After a settled 2xx a framing-`"2"` connection is READY again. Otherwise the connection ends (12.9).

### 12.9 `closed`, `error`, limits

`N → C  {"type":"closed","reason"}`: an orderly end with no request in flight.

| `reason` | When |
|---|---|
| `done` | framing `"1.1"`: its request was settled (2xx) |
| `error_settled` | an error head (both framings) or a refusal (`disclose_reset`, framing `"2"`) was settled |
| `idle` | no request in flight for the idle limit (the node's `idle_timeout_s`; the sidecar's `h2.idle_secs` behind it) |
| `max_requests`, `max_lifetime`, `max_bytes` | framing `"2"`: at the settlement that reached `h2.max_requests`, `h2.max_lifetime_s`, or 1 GiB received |
| `upstream_closed` | the provider closed an open connection with no request in flight; `"after_client_frames": true` on a connection that carried no request when the close may be C's doing (not row 5 of 12.10): C had control frames written that the provider did not ask for (the connection's first SETTINGS ACK and a PING ACK that follows a server record, which may answer the provider's PING, are not such frames: a provider asks for the one and ignores the other unasked); or the close came less than 10 s after S wrote any record of C, these two included (π_WIN proves a record's ciphertext, not its GCM tag, so any record of C can be one the provider rejects and closes on at once) |
| `evicted` | node only: a newer setup took the slot of this connection (§8.4): an idle, used one (no deposit held), or, with `"unused": true`, one with no settled request past the minimum age (its deposit charged, `evicted`; §12.10 row 13) |
| `ended` | node only: neither side had a last word (the sidecar's socket ended or was closed by the node without a `closed` or `error`); sent with or without a deposit outcome |

`S → N → C  {"type":"upstream_lost","n"}` (framing `"2"`): a notice, not an end. The provider closed its TCP
connection after request `n` was released in full and before C disclosed anything of its answer. S cannot read
the records, so it cannot say whether the answer is complete, only that no more will come. C reads the records
it already has and discloses the answer if they complete it; otherwise it stops waiting and leaves. It changes
no charge (§12.10). A client that does not know it ignores it and waits out its own time limit. (In framing
`"1.1"` the attestation goes out at that moment and ends the wait.)

`N → C  {"type":"error","reason"[,"status"][,"code"][,"fault"]}` and the socket closes: every protocol
violation and failed proof. `fault` is `"upstream"` (the provider could not be reached or did not behave as
the framing needs) or `"node"` (the sidecar failed). `code`, when present: `upgrade_required`,
`twopc_version_mismatch`, `upstream_unreachable`, `h2_not_selected`, `h2_withdrawn`, `h2_table_size`,
`frame_too_large`.

**An oversized client message is the client's doing.** The sidecar reads WebSocket messages up to 17 MiB,
above anything a node forwards (a client message reaches the node only up to its server's WebSocket limit, uvicorn's `--ws-max-size`, 16 MiB by default), and enforces its own bound: a client message larger than the
connection may buffer (`client_buffer_cap(max_body)`: the body limit, 1/256 of it, and four TLS records)
gets `{"type":"error","status":413,"code":"frame_too_large"}` **without `fault`**, before or after the
handshake, and the connection ends as after any client protocol error (§12.10: row 12, or row 9 with a
request accepted and not released).
`{"type":"upstream_closed_early","n","response_bytes"[,"client_caused":true]}` precedes the `error` when the
provider closed before the request was fully written (N relays it). It settles nothing: the request is
settled only by an answer C discloses within 60 s (§5.4.2), else it is an abandoned one (§12.10 row 9).
S adds `client_caused` when the close may be the client's doing; S then takes no error head for it.
Framing `"2"`: a control record of the client other than the connection's first SETTINGS ACK and an owed
PING ACK (at most 2 per request, each after a server record, §5.4.1) was written
while the request was in flight and not yet written in full (before its first record too, §5.4.1), or less than
`W` before N accepted the request or wrote its first record, while no request was in flight or the one in
flight was written in full, or S had
written no record of the request for the GOAWAY window `W` (§5.4.1) or longer when a server
record or the close arrived, while the request was written in part (the client holds back records S has
proven; an honest client releases them as the provider's flow-control window allows, within
milliseconds). Framing `"1.1"`: S had written neither the head nor a body record for 30 s or longer when
the provider closed (a provider that refuses a request from its head answers while the client still
sends). N then keeps the request for 60 s for its disclosure (§12.8: framing `"2"` `disclose_reset` or
`disclose_head`, framing `"1.1"` `disclose_head` after the attestation; no error head after a
`client_caused` close, and in framing `"1.1"` no wait after one or after a close with no response byte);
without one the `error` follows.

**N** sends its own `error` frames as `{"type":"error","status","reason","detail"[,"fault":"node"]}`: a
refused setup (12.3; the socket then closes), a protocol error in a `request` (12.4), a time limit (408),
and its own failures, which carry `fault: "node"`: the sidecar's socket ending without a last frame (502),
a `usage` without an attestation (502), a settlement that could not be written (500; `detail.error` is
`{"type":"settlement_failed","outcome"}`; the request is charged its reservation, with no receipt, and the
connection ends). The sidecar's `closed` or `error` is held back until the node
has finalized what the connection still holds, and is then sent as the connection's last frame.

**N** adds to the connection's last frame (`closed` or `error`) the signed deposit outcome when a deposit
was reserved and not released by a settlement (12.10). That includes the `error` of a setup the node
refused after it reserved the deposit (no session slot, the sidecar unreachable: row 2); a setup refused
earlier (row 1) reserved nothing and carries none. When neither side had a last word, the node sends
`{"type":"closed","reason":"ended"}`, with the deposit outcome when there is one and without it otherwise
(a client that already left receives nothing; the outcome is decided and recorded all the same).

**N** also adds to the connection's last frame the signed outcome of a request it finalized without a
receipt (`request_outcome`, §12.10): a request accepted by N (reserved; `request_ok` normally followed) whose
connection ended before a settlement, or whose settlement could not be written or given a receipt. A
request the sidecar or N refused (`request_refused`) has none; neither has a request that got its receipt.

| Limit | Value |
|---|---|
| setup frame after the socket opens | 15 s (S), 10 s (N) |
| provider connect; each write to the provider | 10 s; 30 s (S) |
| a proof (`/zk`): waiting for the connection's proof lock, then running | 30 s each (S) |
| provider bytes before the handshake is verified | 256 KiB or 64 records (S); past it the connection ends with `fault: "upstream"` |
| CertificateVerify signature schemes (S) | ECDSA P-256/SHA-256, P-384/SHA-384, P-521/SHA-512; RSA-PSS (rsaEncryption keys) with SHA-256/384/512; Ed25519. RSASSA-PKCS1-v1_5 is refused (RFC 8446 §4.4.3). The canonical ClientHello offers `0403`, `0503`, `0804` for CertificateVerify |
| 2PC preprocessing and key share | 180 s |
| socket accept to `head_written` (armed time included) | 600 s |
| `request_ok` to `body_released`; `body_released` to settlement | 600 s each |
| idle | `idle_timeout_s` (N), `h2.idle_secs` (S) |
| body | 8 MiB (`--max-body`) |
| response | chat 64 MiB; images `images.max_response_bytes`; a framing-`"2"` connection 1 GiB + two responses |
| π_WIN | 2 200 windows, 64 KiB ciphertext |
| π_C3S | `r` ≤ 16 KiB; the limits of `zkbench::statements` |
| control message | 256 KiB |
| client WebSocket message (S) | read up to 17 MiB; above `client_buffer_cap(max_body)`: `error` 413 `frame_too_large`, no `fault` |
| sessions | 32 per process (S and N); per address: `CONFIDENTIAL_MAX_UNUSED_PER_IP` (12) unused, counted until the first `body_released`, and `CONFIDENTIAL_MAX_ACTIVE_PER_IP` (16) in all; a full node or address closes at most one connection first: its longest-idle used one, else an evictable unused one (§8.4) |
| pending connections (N) | a socket whose setup is not reserved yet is pending and takes no session slot: 1024 per process, `CONFIDENTIAL_MAX_PENDING_PER_IP` (default 4) per address; a full pool or address share evicts the oldest connection still waiting for its setup frame, else 429 (address) or 503 (pool) |
| client address (N) | the peer, or, when the peer is listed in `CONFIDENTIAL_TRUSTED_PROXIES` (`self` adds the host's own addresses), the header `CONFIDENTIAL_CLIENT_IP_HEADER` (default `x-forwarded-for`, its rightmost entry over all lines; another header: its last line). IPv6 addresses count by their /64 |
| wallet lock (N) | a setup or request waits at most 10 s for the wallet lock before a first-use Cashu token is redeemed; past it 503 with `detail.error = {"type":"wallet_busy","retry_after_s":1}` (a setup: `error`; a request: `request_refused`, which does not mark the connection for §12.10 row 6) |
| completion margin (N) | `CONFIDENTIAL_RESERVE_MARGIN_TOKENS` (default 16) tokens beyond `max_tokens` in every chat reservation (§12.10) |
| refused requests | 8 in a row per connection; the ninth ends it (`error` 429). Enforced by N (a sidecar run without a node has no such limit) |
| control records (S, framing `"2"`) | 16 queued at once; over the connection 16 and one more per 10 s since `head_written` (§12.6); a provider must stay within it (§5.6, H10) |
| `/zk` sockets per connection | 6 |

### 12.10 Money (N)

**Per request** (v2's rules, "session" read as "request"):

| The request ends… | Its reservation |
|---|---|
| refused (`request_refused`) | never made, or released in full |
| accepted, the connection ends before `body_released` (a failed π_WIN, the client leaves, the time limit, an eviction) | released; the abandon fee is kept, except when the deposit is charged for it (below). An evicted request states `evicted`: released in full when the deposit was charged for it, else (no deposit held, `connection_deposit_msat` 0) the abandon fee, so that a client closing its own connection with a newer setup never pays less than by leaving it |
| accepted, the connection ends before `body_released` with the sidecar's `fault` (`"upstream"`, `"node"`) or with its socket lost | released in full: not the client's doing |
| before `body_released`, the provider closed (`upstream_closed_early`) and no answer was disclosed within 60 s (§5.4.2), whatever `response_bytes` and `client_caused` say | as an accepted request the client left: released; the abandon fee is kept, or the deposit is charged for it |
| N itself stops in an orderly way (a restart, an update) before the request's settlement began, before or after `body_released` | released in full (`node_stopping`): the client cannot cause it, and N bears what the provider bills. A crash of N is not this row |
| after `body_released`, before the request's settlement began, S failed: its `fault` is `"node"`, or its socket ended without a last frame while C was still connected | released in full (`sidecar_failure`): N's side bears what the provider bills. Not when C may have caused it: C held up the frames N relays for 5 s or more in all during the request, or N itself ended S's socket (a keepalive that ran out behind such frames); such a request is the next row |
| after `body_released` with no settlement, for any other reason | charged in full |
| settled 2xx | usage at the frozen rates (chat; the tier its `prompt_tokens` select, §12.1) or `msat_per_image × count` (images), plus the session fee if still due |
| settled chat 2xx whose usage event lacks `prompt_tokens` or `completion_tokens` as non-negative integers | charged its reservation |
| settled with a settlement of the wrong kind for the request (a flat image settlement of a chat request or for another model; token usage on an image request) | charged its reservation |
| the settlement could not be written (the node's billing write failed) | after `body_released`: charged its reservation; before it (a disclosed error head or refusal): released in full. No receipt; the connection ends with the node's `error` (500, `settlement_failed`, `fault: "node"`, §12.9) and the deposit row 6 |
| settled refusal (`disclose_reset`, framing `"2"`; before or after `body_released`) | the session fee if still due, the rest released; never more |
| settled error head | 429/503 and 401/402/403: the session fee if still due; any other 4xx: the abandon fee; other 5xx: the reservation, at most the `reserved_msats` announced in `request_ok` (none announced: the session fee if still due), but the abandon fee when it is settled before `body_released` (the provider never had the complete request); images: never more than `msat_per_image × count` + max(session fee if still due, abandon fee) |

The session fee is "still due" until the connection's first settlement.

**Size of a chat reservation.** With `L` the named offer's `context_lengths[model]`, the frozen rates of
its `price_list` entry (`in`, `cache_write`, `out`, msat per 1000 tokens), `max_tokens` the pinned cap and
`margin` the offer's `reserve_margin_tokens`:
`max(min_request_msat, ⌈(L · max(in, cache_write) + (max_tokens + margin) · out) / 1000⌉)` + max(session
fee if still due, abandon fee). `L` is the signed number, frozen with the rates: a later change of the
node's catalogue does not move a reservation on that offer. When the entry has `tiers` (§12.1), the
`⌈…⌉` term is the largest over the entry's own rates and each tier's, with `L` replaced by the longest prompt
those rates cover: the first tier's `above` for the entry's own, the next tier's `above` for a tier, `L` for
the last. Without an entry the node uses its catalogue's
context length, or, with none, the model's maximum cost. A client that bounds `reserved_msats` (refusing
before any record of the request is sent) computes the bound from the signed `L` only, never from
`/v1/models`, and only where the offer has an entry for the model. It allows for `min_request_msat` (not
in the offer) by never bounding below the connection deposit plus that fee: a deposit above 0 is at least
the node's minimum request (§12.1). With a deposit of 0 it sets no ceiling.

**Connection deposit.** Reserved at the `setup` from its credential (`ready.deposit_msat`), released by the
connection's first settlement (`deposit_released_msat` in that receipt). A connection that ends with no
settled request, first matching row:

| # | How the connection ended | Deposit | `reason` |
|---|---|---|---|
| 1 | the setup was refused before the sidecar was dialed | never reserved | (the `error`) |
| 2 | no session slot, the sidecar unreachable, or it refused the setup | released | `not_started` |
| 3 | the sidecar reported `fault: "upstream"` (the provider unreachable, `h2` not selected, framing `"2"` withdrawn, the provider closed without a byte in answer to the ClientHello in either framing) | released | `provider_unreachable` |
| 4 | the sidecar reported `fault: "node"`, or its socket ended without `error` or `closed` | released | `sidecar_failure` |
| 5 | the provider closed the open, idle connection before any request (`closed`, `upstream_closed`, without `after_client_frames`: no control frame of C the provider did not ask for and no record of C written in the 10 s before the close, §12.9), while no `request` of C waited for or was in its reservation (N keeps no idle deadline then, and a credential C chose can make the reservation slow) | released | `provider_closed` |
| 6 | the node refused a request of this connection with a 5xx of its own reservation path (below) **and accepted none after it**, or a settlement's billing write failed | released | `node_failure` |
| 7 | a request was written in full (`body_released`) and never settled | released (the reservation is charged) | `request_received` |
| 8 | not used since 2026-11-24 (§5.4.2): a node before it released the deposit when the provider closed before a request's body was complete with response bytes and no `client_caused`; a provider's answer before the body was complete now settles only when disclosed (a settlement, none of these rows) | released (the request kept the session fee) | `provider_refused` |
| 9 | a request was accepted and the connection ended before its `body_released` for any other reason, an early provider close with no disclosed answer included (whatever its response bytes) | **charged**; the reservation is released in full (only once the deposit's charge is in the database: a deposit that could not be charged leaves the request its own outcome, the abandon fee) | `request_abandoned` |
| 10 | no request in flight for `idle_timeout_s` | **charged** | `idle` |
| 11 | `head_written` not reached within 600 s | **charged** | `setup_timeout` |
| 12 | anything else: the client left, a failed handshake or π_NK, a protocol error, the provider closing during the handshake or after the client's control frames (`after_client_frames`), only refused requests | **charged** | `unused` |
| 13 | a newer setup closed the connection under slot pressure while it had no settled request (§8.4; `closed` `evicted`, `"unused": true`). Checked after rows 1 to 8 and before rows 9 to 12; a request in flight (not yet written in full) is released in full (with no deposit held it keeps the abandon fee, above) | **charged** | `evicted` |
| 14 | N itself stops in an orderly way. Checked after rows 1 and 2, before every other row | released | `node_stopping` |

**Row 14.** N ends its connections before it closes C's sockets: the last frame is an `error` with status 503
and `fault: "node"`, with the outcomes of what was held. A settlement that already began finishes first and
decides instead. After a crash of N nothing is charged either: the deposit and the request are released when
their lease lapses, with no signed outcome.

**C is gone, S still speaks.** Frames S sent before it saw N close its socket still count when C has left: a
`body_released` or a `usage` among them decides the request. The reasons `settlement_failed` and `unattested`
stand also when N can write the outcome only at the connection's end.

A node before 2026-11-23 released the deposit of an evicted connection whose address held fewer than its
threshold (`evicted_released`, with `evicted.charge_from`); current clients accept that outcome from such a
node, and the current node never sends it.

A refused request (4xx) by itself costs nothing; the connection stays, and the deposit follows how the
connection ends. Only a 5xx refusal of the node's own reservation path marks the connection for row 6: the
reservation write failed, the node could not fetch the sidecar's offer, or the node is set to fixed pricing.
A 5xx that what the request names can bring about does not: one about the credential (`wallet_busy`, a mint
that is unreachable or timed out, a busy swap, a redemption error, a credential the check could not read), a
model the node cannot reserve now (no usable context length or price; the node leaves a model without a
usable context length out of its offer), and any failure the node did not foresee, since the request's
content may have caused it;
a later request of the connection that the node accepts (`request_ok`) clears the mark, so a client cannot
make a connection free of deposit risk by provoking one refusal: a request accepted after it and then
abandoned is row 9. Rows 3 and 4 come before row 6: a fault the sidecar reports (`"upstream"`, `"node"`) or
its lost socket decides both the open request (released in full) and the deposit's reason, whatever node
refusal came earlier on the connection. A failure of the node's database under a request (a session it
could not open, a write that failed, also inside the credential check) is the node's own, whatever the
request named. C cannot tell every 5xx about the credential a request named (a Cashu token the node cannot
redeem now, the wallet lock its redemption waited for) from a failure of the node's own reservation path,
so N says which it is: `request_refused.node_fault` (§12.4). C reports a charged deposit in row 6's state
only after a refusal with `node_fault: true` and no `request_ok` after it (detection only: N's word, held
against N's own outcome).

**A provider refusal is a settlement.** A request whose stream the provider refused unprocessed
(`RST_STREAM(REFUSED_STREAM)`, or GOAWAY with `NO_ERROR` below it), disclosed by C (`disclose_reset`,
§5.4.1), is settled like a 429: the session fee if still due. Being a settlement, it releases the deposit
with its receipt (`deposit_released_msat`), so such a connection is in none of the rows above: in
particular a GOAWAY that ends the connection **before `body_released`** is a provider-caused end and no
longer costs the deposit (row 9) once C discloses it, also after the provider closed the TCP connection
(N waits 60 s). When it reached N before any record of the request was written, that GOAWAY must have
reached N within the GOAWAY window (§5.4.1), or, before `request_ok`, at most `W` before it and under
`h2.idle_secs` after N's last write of the head or of a request record (a GOAWAY that raced the request,
§5.4.1; since 2026-11-27); a later one (an idle close the client may have waited for) or an older one stays in row 9. A GOAWAY C cannot disclose (an error code, which C's own frames may have caused; frames
it cannot walk) stays in row 9.

```
{"type":"closed"|"error", …,
 "deposit":{"sid","msat","outcome":"released"|"charged","reason","cost_msats","balance_msats","time"},
 "deposit_json":<the signed bytes>,"deposit_sig":<hex>,"sig_scheme":"schnorr-secp256k1"}
```

| `deposit` field | Meaning |
|---|---|
| `sid` | the connection (`null` when the sidecar never sent `ready`: rows 2 and 3 before it) |
| `msat` | the deposit that was reserved (`ready.deposit_msat`) |
| `outcome` | `"released"` or `"charged"` |
| `reason` | the row's `reason` above |
| `cost_msats` | what the credential paid for it: `msat` when charged, `0` when released (C reports any other value) |
| `balance_msats` | the credential's balance afterwards (`null` if the key is gone) |
| `time` | Unix seconds |
| `evicted` | row 13 only: `{"unused_at_address"}`, the evictable unused connections its address held (§8.4). C reports a charge without the object, one that comes earlier than the signed offer's `evict_unused_after_s` after C's `setup` (or any, when that value is 0), and one after N had accepted a request of the connection, except a framing-`"1.1"` request 1 before C's ClientHello |

`deposit_json` is the canonical JSON of `deposit` (keys sorted, no whitespace), `deposit_sig` the node's
BIP-340 signature over its SHA-256, as for a receipt. Before `ready` the client verifies it with the key of
the signed offer. An offer with `connection_deposit_msat: 0` reserves nothing and reports nothing.

**A request finalized without a receipt.** The connection's last frame carries, besides the deposit's
outcome:

```
{"type":"closed"|"error", …,
 "request_outcome":{"v":1,"sid","http","n","outcome":"charged"|"released","reason","cost_msats","reserved_msats","balance_msats","time"},
 "request_outcome_json":<the signed bytes>,"request_outcome_sig":<hex>,"sig_scheme":"schnorr-secp256k1"}
```

| `request_outcome` field | Meaning |
|---|---|
| `v` | `1`, the format |
| `sid`, `http`, `n` | the connection, its framing, the request |
| `outcome` | `"charged"` when `cost_msats` > 0, else `"released"` |
| `reason` | `request_received` (written in full, no settlement: the reservation), `settlement_failed` (the billing write failed: the reservation after `body_released`, released in full before it), `settled_without_receipt` (charged what its settlement says, but the deposit could not be released, so N sent no receipt; only after C disclosed the answer, before or after `body_released`, and never more than that disclosure costs by the per-request table above: before `body_released` only an error head or a refusal settles, at most the abandon fee; after it a 5xx error head may cost the reservation), `provider_refused` (a node before 2026-11-24 only: the provider sent bytes and closed first: the session fee if still due; clients still accept it from such a node), `provider_unreachable` (released in full), `sidecar_failure` (S failed under it: released in full, before or after `body_released`), `request_abandoned` (the abandon fee, or released in full when the deposit is charged for it), `evicted` (a connection closed for a newer setup, row 13: a framing-`"1.1"` request 1 without a ClientHello, else a race; released in full when the deposit is charged for it, else the abandon fee), `unattested` (a usage without an attestation: released), `node_stopping` (N stops in an orderly way: released in full), `not_started` (the sidecar never accepted it: released) |
| `cost_msats` | what the credential paid for the request; never above `reserved_msats` |
| `reserved_msats` | what was reserved for it (`request_ok.reserved_msats`) |
| `balance_msats` | the credential's balance afterwards (`null` if the key is gone) |
| `time` | Unix seconds |

`request_outcome_json` is its canonical JSON, `request_outcome_sig` N's BIP-340 signature over its SHA-256,
as for a receipt and the deposit outcome. It is additive: a client that does not know it ignores it. C
checks the signature with the node key of `ready`, `sid`, `http`, `n` (the request it had open), that
`reserved_msats` equals `request_ok.reserved_msats` and `cost_msats` is at most it, and the per-reason
ceiling below. It also checks the outcome against the frame that carries it: no charge beside a charged
deposit (the deposit is the price of the request it abandoned, row 9 and row 13), no abandon fee on an
`error` with `fault` `"node"` or `"upstream"`, and reason `evicted` exactly on a `closed` `evicted`. A
missing or invalid outcome where C had a request accepted (`request_ok`) and no receipt is reported like a
deposit outcome problem (detection only). The outcomes travel on the last frame only: when the control
socket ends without one and not by C's own close (also after a socket error or a malformed frame of the
node), while N holds a deposit no receipt released or a request it accepted and did not settle, the three
clients report that too (they cannot tell a node that hides a charge from a lost network path; the balance
shows which).

The ceiling per reason, as N computes it (`crypto/conformance/request-outcome-vectors.json` holds the table
and the cases all three clients run):

| `reason` | before `body_released` | after `body_released` |
|---|---|---|
| `request_received` | never | the reservation |
| `settlement_failed` | 0 | the reservation |
| `settled_without_receipt` (only after C's own disclosure or `accept`) | what C's disclosure implies, at most max(abandon fee, session fee if still due) | what C's disclosure implies |
| `unattested` | 0 | 0 |
| `node_stopping` | 0 | 0 |
| `provider_refused` | the session fee if still due | never |
| `sidecar_failure` | 0 | 0 |
| `provider_unreachable`, `not_started` | 0 | never |
| `request_abandoned`, `evicted` | max(abandon fee, session fee if still due) | never |

"What C's disclosure implies" is the per-request table above, applied to what C itself disclosed: a
refusal (`disclose_reset`) the session fee if still due; an error head 429/503/401/402/403 the session fee
if still due, any other 4xx the abandon fee, a 5xx the reservation announced in `request_ok` (none
announced: the session fee if still due), but the abandon fee before `body_released`, and for an image
request never more than `msat_per_image × count` + max(session fee if still due, abandon fee); a chat 2xx
(`disclose`) its usage at the frozen rates plus the session fee if still due; an image 2xx (`accept`)
`msat_per_image × count` plus the session fee if still due. N charges the settlement's own cost, which an
honest node computes by the same table, so the bound is what N's receipt would have been held to. A client
that does not track what it disclosed holds the outcome to the abandon fee before `body_released` and to the
reservation after it.

**Order at a connection's end.** The node first decides the deposit, then finalizes a request still in
flight, then sends the last frame; a client that is already gone changes none of it. A client that leaves
is never row 4: that row needs the sidecar's socket to end while the client's is still open.

## 13. Conformance: what "done" means

1. Gates, all against a real provider with a real key, nothing announced: sidecar + reference client
   (honest cases for both framings; the attacks: hidden request in a body record, TLS padding shift, wrong
   suffix, wrong path, usage replay across requests, a `Proven`/v2 or `split-public-2` 2PC peer, a v2
   socket); node (the money
   outcome of every case in the node's database, including every deposit outcome); SDK; routstrd (curl
   through the local API: sequential, burst, forced `"1.1"`, fallback from a failing `"2"`); browser
   library and PWA.
2. Measurements for both framings: bytes each way and time to first token, cold, armed and on an open
   connection, on loopback and on shaped links (2/50 and 2/10 Mbit/s).
3. Unit tests in every repository; the statement tests (`zkbench`), the 2PC tests (`twopc`).
4. Documents: this file with §12 complete; the paper and its PDF; `docs/TWOPC-DESIGN.md`,
   `docs/TWOPC-NODE-GARBLING.md`, `docs/APPROACH.md`, `docs/ONE-PAGER.md` (+ PDF), `docs/ADVERSARIAL-QA.md`,
   `docs/SETUP.md`, `docs/CONFIDENTIAL-IMAGES.md`, `AGENTS.md`; the routstr-core, SDK and routstrd docs.

## Changes from the 2026-11-11 draft

| Change | Where |
|---|---|
| §12 is the wire reference; the prototype notes are removed | §12 |
| `http` is the string `"2"` or `"1.1"` in every message (setup, ready, attestation, usage, receipt) | §12 |
| a refused request does not use up its number `n`; `offer_changed` is a `request_refused`, not an error | §3.3, §12.4 |
| framing `"1.1"`: `request_ok` carries `head_len` (`ready` has none); the attestation is sent when the provider closes, before the disclosure; the error head is `disclose_head` with π_C3S | §3.5, §12.7, §12.8 |
| `h2.idle_secs` and `h2.kinds` are part of the block; `max_lifetime_s` replaces the fixed 3600 s | §2.1, §12.1 |
| what counts as a failed HTTP/2 open (N cannot see GOAWAY); the `settings_seen` end does not count and charges the deposit | §2.1, §5.6 |
| `closed` reasons `max_bytes`, `ended`; error `code`s | §3.6, §12.9 |
| round trips: +2 in the handshake call, +0.5 in the application call; where A3 runs | §4 |
| the disclosure start, frames of other streams in a tail, the probe stream | §5.4 |
| default deposit max(abandon fee, session fee, 1000 msat); a provider closing during the handshake is charged | §8.1 |
| session fee due once per connection at the first settlement; reservation formula; deposit instead of abandon fee before the first settlement | §8.3 |
| the paper's §2, not §3 | §1 |
| the node's exact `receipt`, `attestation` and `deposit` fields; the node's own `error` frames and `fault: "node"`; the order at a connection's end | §12.8, §12.9, §12.10 |
| the deposit outcome is also on the `error` of a setup refused after the deposit was reserved (row 2) | §12.9 |
| a request in flight when the sidecar reports a `fault` (or its socket is lost) before `body_released` is released in full, no abandon fee | §12.10 |
| N relays `upstream_closed_early`; a framing-`"2"` `request` before `head_written` is refused by the node itself | §12.9, §12.4 |
| the Nostr listing's tag is `["confidential","3"]`; the `confidential_upstream` field of `/v1/models` | §12.1 |
| a long body is proven in several disjoint π_WIN batches, none of its records written before the last verified | §5.3, §12.6 |
| no client WINDOW_UPDATE | §5.1, §12.6 |
| late probe-stream frames are skipped by the tail grammar; an error head may follow stream-0, own-stream WINDOW_UPDATE and probe frames in its record; H9 | §5.4, §5.6, §12.8 |
| request-offer age (prices end 10 min after the offer stops being served); security-relevant offer changes retire live connections | §3.3 |
| `after_client_frames`; `evicted`; the per-address total and the eviction of idle used connections; 8 refused requests in a row; recurring cost | §8, §12.9, §12.10 |
| the `split-public-1` statement: the inner-digest message rule, assumption (3), the idealized 3-bit model, label-check pairs augment the report hash | §4 |
| `split-public-3` (2026-11-23): the final `split-public-2` under a new tag and offer value, so that an older peer is refused at the tag; clients refuse an offer naming `split-public-2` or `split-public-1` as outdated | §4, §11, §12.2 |
| `split-public-2`, changed in place on 2026-11-22/23: N sends a proof of knowledge of its key-share scalar with `P_N` (+64 bytes N→C, no round trip); builds from before and after did not interoperate under the same tag | §4, §4.1, §12.2 |
| `split-public-2` (2026-11-22) replaces `split-public-1`: garbling hash `H_g` with N's `hparams`, the check-row hash keyed from the seed, N's input a mask ρ with labels before the seed and δ in the handshake, input-label commitments under C's `in_salt`, the 2PC message list, conformance vectors; the eight outcomes are those after preprocessing; assumption (4) | §4, §4.1, §10, §11, §12.1, §12.2 |
| privacy: linkability and its off switches, body padding (off by default), residual risks 7-10 | §1, §9.1, §9.3, §10 |
| slot pressure: setups claim slots one at a time, each closes at most one connection and a refused one none; after the idle used ones, an unused connection past `CONFIDENTIAL_EVICT_UNUSED_AFTER_S` (60 s) that is not setting up, of the address holding the most (another address for a full node); its deposit charged (`evicted`) only at `CONFIDENTIAL_EVICT_CHARGE_FROM` (5) or more unused connections at its address, else released (`evicted_released`), the counts signed (`deposit.evicted`); clients check them and stop pre-warming for that node for 10 minutes (the threshold is superseded: since the eviction row of 2026-11-23 below the deposit is always charged and `CONFIDENTIAL_EVICT_CHARGE_FROM` is gone) | §8.1, §8.4, §9.2, §10, §12.9, §12.10 |
| a request finalized without a receipt is stated, signed, on the last frame (`request_outcome`: `sid`, `http`, `n`, `outcome`, `reason`, `cost_msats`, `reserved_msats`, `balance_msats`, `time`); clients check it | §10, §12.9, §12.10 |
| provider check H10: the provider's PING and SETTINGS within the control-record allowance | §5.6, §12.9 |
| a cancelled request cannot lend its credential reference (the attack and why each form fails) | §5.3.1 |
| the usage event: `choices` may hold one choice with no content (allow-list), the argument, usage on every chunk, Google unsupported | §5.4 |
| `upstream_models`: org/-prefixed models offered under their public id, the suffix pins the provider's id; receipt `upstream_model` | §2.2, §12.1, §12.4, §12.8 |
| the proof channel's top-up between requests (channel version 2: `topup`, `TopupGrant`, step, bounds, a request waits for it); chain cp's mux cap 512 MiB | §8.5, §9.2, §12.2 |
| `upstream_models` values must be `<prefix>/` + the public id (clients refuse anything else, N never signs it); the other-prefix gap is residual risk 11 | §2.2, §12.1, §10 |
| a provider `HEADER_TABLE_SIZE` below 4096 ends the connection (`h2_table_size`), not only one below the credential entry | §5.6, §12.6 |
| an error head followed by a reset is disclosed; C's checks of the provider's frames (16 KiB, initial window, GOAWAY); `REFUSED_STREAM` as an open question | §9.4, §10.1, §12.8 |
| `context_lengths`: the prompt limit each chat reservation is sized by, signed and frozen with the offer's terms; a client bounds `reserved_msats` only with it (the `/v1/models` row may be another upstream's) | §2.2, §12.1, §12.10 |
| a refused stream is proven (`disclose_reset`: `RST_STREAM(REFUSED_STREAM)`, GOAWAY(`NO_ERROR`) below the stream) and settled like a 429; a disclosed GOAWAY before `body_released` releases the deposit; with nothing of the request written only within the GOAWAY window `min(30 s, h2.idle_secs/4)` after `request_ok`; N waits 60 s after the provider's early close; every receipt's `reserved_msats` equals `request_ok`'s; residual risk 12 | §3.5, §5.4.1, §9.4, §10.1, §12.8–§12.10 |
| the node's offer fields named in full (`notary_pubkey`, `notary_pubkey_curve`, `ws`, `key_length`, `key_alphabet`, `suffix_keys`, `mints`, `reserve_margin_tokens`, `sig_payload`), not `node_pubkey` | §12.1 |
| row 6 holds only while no request was accepted after the 5xx refusal; a sidecar fault or lost socket decides the open request and the deposit whatever came before | §12.10 |
| per-request rows: a 2xx usage without integer token counts, a settlement of the wrong kind, a failed settlement write: each charges the reservation | §12.10 |
| an offer is served while it equals the one the node would sign now (no fetch needed); the security comparison runs against that current offer; a withdrawn framing does not end live connections | §2.2, §3.3, §12.1 |
| limits the table lacked: provider connect and write, proof time, provider bytes before the handshake verifies, CertificateVerify schemes, the pending pool, the client address behind a proxy, `wallet_busy`, the completion margin; an oversized client message is `error` 413 `frame_too_large` without `fault`; `closed` `ended` with or without a deposit outcome | §12.9 |
| the server's key epoch (`key_updates`, `epoch_start`) is C's claim, and why a wrong claim gains nothing | §7.1 |
| `epoch_start` beyond the server records received is refused in every disclosure (both framings); a refusal frame received before `request_ok` refuses nothing; the GOAWAY cutoff counts from N's last write of the head or a request record, not of a control record | §7.1, §12.8 |
| further epoch-0 records of a malicious N: what they can do in each framing | §10 |
| a control record of C written while a request is in flight marks that request, before its first record too: the provider's early close is `client_caused` and a GOAWAY does not refuse it. The connection's first SETTINGS ACK never marks; a PING ACK after a server record since the previous PING ACK does not mark, up to 2 per request | §5.4.1, §12.9 |
| every number in a usage event's `usage` and `cost` has a magnitude below 2^53 | §5.4 |
| an unused connection is not evicted in the 15 s after `head_written`; `CONFIDENTIAL_EVICT_CHARGE_FROM` is at least 2 and C reports an eviction charge at a threshold of 1 (superseded by the eviction row below: no threshold); what the eviction rules do not give | §8.4, §10 risk 13, §12.10 |
| a control socket that ends without the node's last frame while the node holds money of the connection is reported by the SDK and the browser library | §12.10 |
| the 2PC channel: P2 and P8 as the code sends them, the abort bytes of stage B2, no abort byte in K; the conformance file gains `chi`, the label-check pair, the stage report hash and the openings hash | §12.2 |
| eviction (2026-11-23): an evicted unused connection's deposit is always charged (`evicted_released` and `CONFIDENTIAL_EVICT_CHARGE_FROM` are gone, `deposit.evicted` is `{unused_at_address}`); the asking address's own oldest goes when it holds as many evictable unused connections as any; a framing-`"1.1"` request 1 without a ClientHello does not hold the slot; no eviction while the sidecar is unreachable; the offer's `evict_unused_after_s`; what holding, self-eviction and griefing cost | §8.4, §9.2, §10 risk 13, §12.1, §12.9, §12.10 |
| the request outcome: the ceiling per reason (shared vectors), the cross-checks against the frame and the deposit outcome, a failed settlement before `body_released` releases in full; all three clients report a missing last frame | §12.10 |
| an early provider close (2026-11-24) settles a request only with a disclosed answer: `upstream_closed_early` settles nothing by its response bytes (row 8 is no longer used); after it S takes `disclose_head` as well as `disclose_reset` for 60 s (framing `"1.1"`: attested at once, `disclose_head` only), not after a `client_caused` close; a control record written outside a request marks the next one accepted or first written within `W`; a 5xx error head settled before `body_released` costs the abandon fee | §5.4.1, §5.4.2, §8.4, §10 risk 16, §12.8–§12.10 |
| no wire change for honest clients (2026-11-27): a close on the connection head counts for the withdrawal of `"2"` only when the head was written within 5 s of the provider's first byte (was: 15 s of the dial); the client's Finished record must have the header `17 03 03 00 35`; a framing-`"1.1"` provider that closes without a byte in answer to the ClientHello ends the connection with `fault: "upstream"` (row 3), as in framing `"2"`; a RST_STREAM is proven for the stream of the request in flight when it arrived; no record of a request is written after its error head was disclosed (no `body_released` follows it); S's 2PC for a connection stops when the connection's session ends | §2.1, §5.1, §12.10 |
| no wire change (2026-11-27), client checks: a `settled_without_receipt` outcome costs at most what C's own disclosure implies (by the per-request table); a deposit outcome's `cost_msats` is `msat` when charged and 0 when released; a charge after a 5xx refusal of a request that named an API key (not a Cashu token, not `wallet_busy`) with none accepted after it is reported (row 6); `body_released` counts only for a request C released; C refuses a record of an unknown outer type or one longer than 2^14 + 256 bytes, and a SHA-1 certificate signature (TLS-22); the profile tool checks that the provider waits 5 s for the HTTP/2 preface (H11) | §5.6, §12.10, `FORK-NOTES.md` |
| no wire change (2026-11-27), node: a 5xx refusal about the request's own credential does not mark row 6; an ended connection no longer renews its offer's 10 minutes (a setup refreshes the current offer); `idle_timeout_s` at most `h2.idle_secs` − 10; a client frame the node cannot parse is the client's (400); the deposit is judged only after a settlement still writing ends | §3.3, §8, §12.9, §12.10 |
| C's TLS stack: an RSA signature must have the length of the modulus (TLS-20) | `FORK-NOTES.md`, `docs/TWOPC-NODE-GARBLING.md` §4 |
| the shipped Venice offer: `h2.idle_secs` 300 (was 390) | §2.1, `docs/SETUP.md` |
| no wire change (2026-11-24): N garbles only after a complete first OT message, a bounded number at once; an empty multiplexer chunk ends the 2PC or proof channel; a `disclose_head`, `disclose_reset` or `accept` that overtakes the client records' π_WIN result waits for it; the connection's first SETTINGS ACK and a PING ACK after a server record do not make a provider close `after_client_frames` (row 5); a usage event that repeats a key is refused (both clients' parse and S); framing `"1.1"` carries a body in at most `3 + body_len / 4096` records; the images `max_count` of a sidecar offer is 1 to 4; a head template that could render beyond one record is refused at startup; C refuses a protected record whose outer type is not 23 (TLS-21); the clients hold an error receipt before `body_released` and `settled_without_receipt` before it to the abandon fee; a deposit the database could not charge does not pay for the request it ends; the provider obligations of §5.6 on server padding and KeyUpdates | §4, §5.4, §5.6, §8.4, §12.2, §12.10, `FORK-NOTES.md` |
| no wire change (2026-11-27): a GOAWAY(`NO_ERROR`, last-stream-id below the stream) that reached N at most `W` before `request_ok` and less than `h2.idle_secs` after N's last write of the head or of a request record refuses an unmarked request (the provider's shutdown racing it; settled like a 429, the deposit released); a `RST_STREAM` before `request_ok` still refuses nothing; S keeps the latest server records' arrival times; the clients keep the GOAWAY's record when it arrives while the request is being opened | §5.4.1, §10.1, §12.8, §12.10 |
| no wire change (2026-11-28), clients: a framing `"1.1"` usage window `R` holds the usage event's line and `data: [DONE]` and nothing before that line; a chunk boundary inside the event's `data: ` leaves no window, and the client discloses nothing (shared vectors `usage-window-vectors.json`, validated by S) | §5.4 |
| 2026-12-08, from an independent review of the Lean formalization (wire change: `head_written.since_answer_ms`, `request_refused.node_fault`): N counts a connection's first idle time from the provider's first byte, not from `head_written`, so a client holding `release_head` back cannot make the provider's idle close come first (row 5); a provider close while a `request` of C waits for or is in its reservation is not row 5; S handles a disclosure that overtook the client records' π_WIN before writing any further record (a refused request got its records and `body_released` written first); an evicted request with no deposit held keeps the abandon fee (reason `evicted`; the clients' ceiling for `evicted` is the abandon fee); a database failure under a request or its credential check is the node's (row 6); C judges row 6 by `node_fault`; provider requirement H12 (an idle connection whose PINGs go unanswered stays open) | §5.6, §8.2, §12.4, §12.5, §12.8, §12.10 |
| no wire change (2026-12-07), from the Lean formalization (`formal/`): a provider close of a connection that carried no request is marked `after_client_frames` also when it came less than 10 s after S wrote any record of C (a record with a wrong GCM tag, which π_WIN does not cover, is answered at once), so row 5 releases the deposit only for the provider's own close; H5 also asks the provider to keep a connection open with its SETTINGS unacknowledged (as the clients' spares are); `h2.idle_secs` at least 20 (S, N and the clients refuse less; N offers no `"2"` from such a sidecar offer); a GOAWAY after a late first write is refused from `h2.idle_secs − 5 s`; a GOAWAY counts when received less than `W` after `request_ok`; only a 5xx of the node's own reservation path marks row 6; clients refuse an offer whose abandon fee is below its session fee; provider requirements H8 (no frame after END_STREAM; a raw `\ndata: ` only at an event start) and H9 (only record `i` of a refusal at a frame boundary) made explicit; wording of §5.3.1, §7.1, §8.4, §12.6 aligned with the code | §5.3.1, §5.4, §5.4.1, §5.6, §7.1, §8.1, §8.4, §12.6, §12.9, §12.10 |
| no wire change (2026-12-18), from a TLA+ model of S's record queue and N's money (`formal/tla/`): a deferred `accept` or `disclose_head` waits for the proof of a control record C queued meanwhile instead of being refused (C waits for its records' proofs before `accept` too); a `RST_STREAM` refuses the request only in server record `S_k` or later; N decides a closing connection's deposit after a settlement that is still writing, never beside it; operator setting `CONFIDENTIAL_PRICE_BASIS` (the offer's rates from the provider's list price) | §5.4, §5.4.1, §12.8 |
| 2026-12-24 (offer change: `price_list` `tiers`; new outcome reason `node_stopping`; new notice `upstream_lost`): the offer signs the higher rates a provider bills for a whole request with a long prompt, and the reservation covers them, so a client from before this date refuses the reservation of a model that has them; an orderly stop of N releases the request in flight in full, also after `body_released`, and the deposit (row 14); S tells C when the provider's connection is lost during a response; a connection lost before its ClientHello no longer marks framing `"2"` bad; the `evicted` ceiling in the reason table's text is the abandon fee, as implemented | §2.3, §12.1, §12.8, §12.9, §12.10 |
| no wire change (2026-12-26): a request that S fails under after `body_released` (S's own `fault: "node"`, or its socket lost while C is connected and taking its frames) is released in full, `sidecar_failure`, as before `body_released`; a client from before this date reports that release as an unexpected reason and loses nothing by it; an image request is reserved at exactly its quote, never raised to the node's minimum request; the 15 s a framing-`"1.1"` request 1 has for its ClientHello count from `request_ok`; `images` is offered only where a framing carries them; the pending share per address is a setting | §8.4, §12.9, §12.10 |
