# Adversarial Q&A — routstr confidential upstream

*First written 2026-10-09 against the prototype; updated 2026-10-10 to the
integration branches. Adversarial review of the
confidential-upstream protocol against three questions: (Q1) model-name
binding to the reservation, (Q2) transferability beyond Venice, (Q3) what the
node learns and how the reservation economics close. Every specific claim is
grounded in the documents and code listed below; anything not verifiable from
them is marked **unknown** together with the test that would settle it.*

**Sources.** Citations are into this repository; `docs/original/*` are the
authors' working documents and are not published:

- `SPEC` — `docs/original/SPEC-confidential-upstream.md` (protocol contract, v0.1)
- `PLAN` — `docs/original/PLAN-confidential-upstream.md` (implementation contract)
- `WIRE-UP` — `docs/original/WIRE-UP-confidential-upstream.md` (integration spec)
- `VENICE-TESTS` — `docs/original/VENICE-TESTS.md` (provider behaviour, first
  round; the live gate is now `crypto/tools/provider-profile-check.py`)
- `BENCH` — `docs/original/BENCHMARK-keyupdate.md`; current figures: paper §6.2
- Code, cited by symbol rather than line number: `crypto/relay/src/main.rs`
  (the sidecar, N's TLS relay: `handle_setup`, the `Session` struct,
  `ChatSuffix::render`, the `ClientMsg::BodySuffix` and `ClientMsg::Disclose`
  handlers, `validate_r`, `validate_error_head`), `crypto/zkbench/src/statements.rs`
  (`build_pi_nk`, `build_pi_c2s`, `build_pi_c3s`; v1's `build_pi_c1`,
  `build_pi_n`, `build_pi_c2`, `build_pi_c3` and `main.rs` `assemble` are on
  the `v1-poc` branch),
  `routstr-core/routstr/confidential.py` (`reserve`, `settle`,
  `frozen_cost_msats`, `prompt_token_limit`),
  `routstr-core/routstr/confidential_ws.py` (`_apply_settlement`), and the
  clients' parameter checks in `routstr-sdk/client/confidential/params.ts` and
  `crypto/client/src/params.ts`.

> **Protocols v1 and v2 are retired; the protocol is v3** (`PROTOCOL-V3.md`,
> 2026-11-11). This review was first written against v1 and updated for v2.
> Sections Q1 to Q3 keep their v2 wording. Read them for v3 as follows:
>
> | In Q1–Q3 | In v3 |
> |---|---|
> | session | a **request** `(sid, n)` on a **connection**; one connection carries one request (framing `"1.1"`, HTTP/1.1) or many sequential ones (framing `"2"`, HTTP/2) |
> | setup (model, `max_tokens`, body length, fees) | the `request` message; the `setup` names only the framing and the credential |
> | reservation at the setup | a **connection deposit** at the setup, the full-context reservation at each `request` |
> | π_C2S (the final record is the suffix) | **π_WIN** (windows over the client's records: on HTTP/2 each frame header and last byte, the whole HEADERS record and the suffix; on HTTP/1.1 the suffix record) |
> | π_N, π_C3 / π_NK, π_C3S | π_NK (once per connection), π_C3S (per request) |
> | π_C1, the client's KeyUpdates (v1) | gone since v2: the node writes epoch 0 under `K_0`, which the client never learns |
> | session fee per session | once per connection, with request 1 |
> | "HTTP/1.1 is required" (Q2) | required for framing `"1.1"` only; framing `"2"` needs H1–H8 (`PROTOCOL-V3.md` §5.6) |
>
> The model-binding, transferability and reservation arguments carry over.
> What v3 adds (the credential in the provider's HPACK table, many requests
> on one connection, the deposit) is answered in **Q4**.
>
> **Current state (protocol v3, 2026-11-11).** GAP-1, GAP-2 and GAP-3 are
> **closed**; the prototype analysis that found them is kept in Appendix C
> for the record.
>
> - **Q1, model binding.** The sidecar (N's TLS relay) renders the pinned
>   suffix from the `request` values and the signed offer's `chat` block
>   (`docs/CHAT-SUFFIX.md`) and accepts no other. It holds the client's
>   records until π_WIN verifies: on HTTP/1.1 the record that completes the
>   body, on HTTP/2 every record of the request. The provider never sees a
>   complete request with another model or cap, and on HTTP/2 no frame the
>   node did not expect. The node prices the disclosed usage at the request
>   model's frozen rates; a usage event that spells the model otherwise is
>   logged and passed on as `reported_model`, not charged as a breach (§1.5).
> - **Q3, money.** There is no protocol-specific escrow. The client
>   authenticates with its ordinary node credential (API key or Cashu token)
>   and names the signed offer it verified. At the `setup` the node reserves
>   the connection deposit (`connection_deposit_msat`, signed in the offer;
>   by default at least 1 sat). At each `request` it freezes that offer's
>   rates and reserves `max(min_request_msat, ⌈(prompt_limit·max(in,
>   cache_write) + (max_tokens + margin)·out)/1000⌉)`, where `prompt_limit`
>   is the model's full context length (the opaque prompt is never
>   discounted), signed per model in the offer's `context_lengths`, and `margin` is the signed `reserve_margin_tokens` (16 by
>   default). It charges exactly the frozen-rate cost of the π_C3S-verified
>   usage, capped at the reservation, plus the session fee f_s once per
>   connection (with request 1). It releases the reservation if the provider
>   never received the complete request (less the abandon fee f_a) or refused
>   it (less f_s for a 429/503 or a 401/402/403; less f_a for any other 4xx),
>   and charges the reservation for another 5xx or if the client withholds
>   its disclosure. The deposit is released with the first settled request
>   and charged when a connection is opened and wasted (Q4.4).
> - **Q3, the prompt.** The node sees only ciphertext. π_WIN and π_C3S compare
>   inside the circuit and reveal one bit; the client validates their
>   parameters (every window must lie in a range that is public for that
>   record), so the node cannot aim them at other plaintext. On an upstream
>   error the client discloses only the response head.
> - **Not reviewed.** π_WIN, the HTTP/2 frame rules and the key schedule
>   `split-public-3` have had no external review (`docs/SECURITY-CLAIMS.md` lists
>   what is proven, argued and assumed). Venice is the deployed provider;
>   Numes, xKiro, OpenRouter and Cloudflare Workers AI also ran end to end,
>   through a node (`docs/PROVIDERS.md`).
>
> The provider assumptions are re-checked live by
> `crypto/tools/provider-profile-check.py` (A1–A14; the last recorded run
> for Venice, 2026-10-28, passed A1–A13, 13/13, before A14 existed; `--h2`
> checks H1–H8 for framing `"2"`, `--images` I1–I10). "Escrow" in SPEC and in
> Appendix C means what is now the node's reservation.

---

## Q1. Can the client change the model name? Is it verified by the node?

### 1.1 Where the model appears in the protocol

There are exactly four places the model string exists, plus one place it must
never appear:

1. **Setup (plaintext to N).** C chooses `model`, `max_tokens` (≤ cap) and the
   body length `LEN` (SPEC §5.1 step 1). The node reserves for this model
   (`confidential.py` `reserve`); model identity is not private between C and
   N, by design.
2. **The request body (ciphertext to N).** The body is
   `body_private ‖ suffix` under `c_ap_1`, a key N cannot derive (SPEC §5.5,
   §6 row P2). Both `body_private` and the suffix may contain a `"model"` key.
   N never sees either in plaintext.
3. **The public suffix (plaintext to N, proven in ZK).** The suffix is the
   byte string `,"model":"<M>","max_tokens":<T>,…}` that the sidecar's
   `ChatSuffix::render` builds from the setup values and the offer's `chat`
   block (the cap keys and the fixed pins, `docs/CHAT-SUFFIX.md`); C renders
   the same bytes from the signed offer. It is sent to C in `ready`, C
   sends it as `body_suffix`, and it is the public `expected` value of π_C2
   (`statements.rs` `Window.expected`, `build_pi_c2`).
4. **The upstream usage event (disclosed at settlement).** Venice's final SSE
   event carries `"model"` alongside `usage` and `cost`. It is disclosed as
   `R` and bound to the server ciphertext by π_C3 (SPEC §5.7 steps 1–2).
5. **Never in the head.** N writes the request head; the head template
   contains the path, host, Authorization, and `Content-Length`, but no model
   (`main.rs` `default_head_template_for`; offer `head_template`). So N cannot
   inject or alter the model, and the model cannot be used to smuggle data
   into N's record.

**Effective-model semantics.** Venice keeps the *last* value of duplicate JSON
keys, normalizes escaped keys, and rejects malformed JSON and unknown fields
with 400 (SPEC §5.5; VENICE-TESTS "Duplicate keys and malformed JSON";
provider-profile checks A2–A5). Since the suffix is the last bytes of the body,
the suffix's `"model"` is the effective one. This is tested: the `b-decoy`
case of `crypto/tools/adversarial-model-swap.sh` runs the full protocol with a
decoy model in the private part and confirms the session settles as the
suffix model.

### 1.2 The attack

The reservation is priced per model (the offer's `price_list`). A malicious
client wants inference from a 100× more expensive model than the one it
reserved for:

1. At setup, declare `model = cheap`; the node reserves for `cheap`.
2. In the body, make the *effective* model `expensive`, either by putting
   `"model":"expensive"` in the private part or by putting it in the suffix
   itself, or withhold the suffix.
3. Settle. If the node prices `cost = price(cheap, usage)`, or prices
   correctly but the cost exceeds the reservation, the node pays Venice more
   than it collected.

For this to work, the attacker must break **at least one** of three bindings:
(i) suffix model vs setup model, (ii) effective model vs suffix model,
(iii) charged model vs effective model. We take them in turn.

### 1.3 Binding (ii): effective model ≡ suffix model — SOUND (tested)

- The private part cannot win: last-duplicate-key semantics, including escaped
  keys, verified on real Venice (VENICE-TESTS rows 1–3; provider-profile A2;
  `b-decoy` end-to-end).
- The client cannot smuggle the suffix out of reach of the parser: unterminated
  strings, trailing garbage after an early `}`, an unclosed `messages` array,
  `NaN`, trailing commas and comments all yield 400s, i.e. no inference happens
  and no usage event exists (VENICE-TESTS "malformed JSON" rows;
  provider-profile A5).
- π_C2 proves, in ZK, that the last `|suffix|` bytes of the epoch-1 plaintext
  equal the public suffix (`build_pi_c2`). The comparison is inside the
  circuit; the verifier learns one bit. The proof anchors to the session key
  schedule, so it cannot be replayed from another session (`derive_session`,
  `key_schedule_check`).
- The client cannot choose the suffix *after* seeing anything useful: π_C2
  proves equality against the final body record that was **already relayed
  and logged** (the `BodySuffix` handler takes the window from the last record
  in the relay log), and the client's own parameter check requires the window
  to end at the end of that record. There is no time-of-check/time-of-use gap
  between the proven suffix and the body.

So the effective model is always the suffix model. The question reduces to:
**is the suffix model bound to the reserved (setup) model?**

### 1.4 Binding (i): suffix model ≡ setup model — SOUND (GAP-1 closed)

- `handle_setup` stores `model` and `max_tokens` in the `Session` struct after
  checking them (non-empty model, `1 ≤ max_tokens ≤ cap`, body length in
  `[1, max_body]`); the node validates the same values before it reserves.
- `handle_setup` renders the session's pinned suffix once, with
  `ChatSuffix::render(model, max_tokens)` over the offer's `chat` block. The
  `ClientMsg::BodySuffix` handler refuses any `body_suffix` that is not
  byte-equal to it ("body suffix does not match the session's pinned
  suffix"). That suffix is π_C2's public `expected` value. Because the suffix
  pins the offer's cap keys and fixed pins too (for Venice
  `max_completion_tokens`, `n`, `stream`, `stream_options` and
  `venice_parameters`), the whole cost-parameter surface is bound at once.
- The record that completes the body is held until π_C2 verifies. A client
  that sends another suffix, or none, never gets a complete request to the
  provider: no inference, reservation released.
- The node computes the reservation itself from the setup model and the frozen
  rates of the offer the client verified (`reserve`); no client-computed amount
  is trusted.

### 1.5 Binding (iii): charged model ≡ effective model — SOUND (GAP-2 closed)

- The `ClientMsg::Disclose` handler runs `validate_r` (chunk framing, the
  `data: [DONE]` terminator, empty `choices`, the token counts).
- The usage event's `model` is not a condition. Bindings (i) and (ii) already
  fix the effective model to the setup model, so the charged model is the
  setup model by construction. A usage event that spells it otherwise (an
  alias, a canonical id, a case change) is logged by the sidecar and passed
  to the node as `reported_model`.
- The charge uses the node's frozen rates for the setup model
  (`frozen_cost_msats`), never a client-reported price or model, and never the
  provider's spelling of it.

Until 2026-10-28 a usage event naming another model was refused by the
sidecar and charged the full reservation by the node. That added no binding
(the request was already pinned) and turned a harmless change in the
provider's spelling of a model id into a full-reservation charge.

The pinned suffix names the model the client asked for, or the provider's id
for it where the two differ by a provider prefix: the signed offer's
`upstream_models` maps a public id such as `kimi-k3.1-pro` to
`moonshotai/kimi-k3.1-pro` (`PROTOCOL-V3.md` §12.1). That map comes from the
node, so it is the one place where a node could make the suffix pin another
model than the one priced and paid for (`claude-opus-4.5` at Opus rates mapped
to `qwen/qwen3.8-27b`; SDK review finding 17). The rule is that the provider
id equals the public id or ends with `"/"` + the public id. The clients
(SDK, reference client, browser library) refuse an offer that breaks it, and
the node never signs one: a model whose provider id breaks it is left out of
the offer and logged (`pinned_id_problem` in `confidential.py`). Every
mapping of the provider runs of 2026-11-12 (Numes, OpenRouter, xKiro,
Cloudflare's `@cf/meta/<id>`) passes. What stays open is another prefix for
the same name (`someorg/claude-opus-4.5`): it matters only on a provider where
anyone can publish models under their own namespace (§1.6 row 14).

### 1.6 Remaining model-related attacks and their disposition

| # | Attack | Disposition |
|---|---|---|
| 1 | Private-part `"model":"cheap→expensive"` (decoy) | **Sound.** Last-wins, tested incl. escaped keys (VENICE-TESTS; `b-decoy` settles as the setup model). |
| 2 | Suffix model ≠ setup model | **Sound (GAP-1 closed).** Refused by the `BodySuffix` handler; `a-suffix-mismatch` refused, reservation released. |
| 3 | Change suffix between setup and π_C2 | **Sound.** The suffix is π_C2's public input, checked against the already-relayed final body record (`BodySuffix` handler; client parameter check). No TOCTOU. |
| 4 | `max_completion_tokens` bypassing `max_tokens` | **Sound (regressed once, fixed).** Venice lets `max_completion_tokens` override `max_tokens`; the suffix pins both (VENICE-TESTS rows 4–5; provider-profile A6). The per-provider regression gate must keep this case. |
| 5 | `"n":3` for 3× output | **Sound.** Pinned `"n":1` in the suffix; Venice 500s on n>1 anyway (VENICE-TESTS). |
| 6 | Cost-relevant `venice_parameters` (web search, system prompt) | **Sound.** The suffix sets the *whole* `venice_parameters` object; last-wins replaces it wholesale, so nothing inside can survive from the private part (tested: web search off, 16 vs 4675 prompt tokens; VENICE-TESTS). `include_venice_system_prompt:false` pins the ~1.7k-token system prompt (provider-profile A7). |
| 7 | Reasoning tokens inflation | **Sound (bounded).** Reasoning counts toward completion tokens and is capped by the pinned token limit (tested, VENICE-TESTS `reasoning_effort` row; A6). `reasoning_effort` itself is not pinned and does not need to be, because its cost is bounded by `max_completion_tokens`. Any future parameter whose cost is *not* token-bounded (per-call fees) **would** need pinning — see §2.2 item C7. |
| 8 | Cached-token pricing games | **Sound.** Cached reads are *cheaper*; cache writes may be dearer (Venice prices them above `in`). The reservation prices the whole prompt at `max(in, cache_write)`, and settlement charges `min(cached, prompt)` tokens at `min(cached_in, in)` and at most `prompt − cached` written tokens at `cache_write` (`frozen_cost_msats`). This assumes the provider counts cache writes inside `prompt_tokens` (paper §3.1, item 11). |
| 9 | Unknown/novel cost fields in the private part | **Sound, with maintenance burden.** Venice's strict schema 400s unknown fields (sampled: provider-profile A4, A10). The residual risk is *schema evolution*: Venice adding a new cost-relevant known field. The regression gate is the mitigation; the offer's `suffix_keys` must be extended whenever one appears. |
| 10 | Endpoint swap to a differently-priced API | **Sound.** The request line (`POST /api/v1/chat/completions`) is inside N's head record, proven by π_N against the offer template (`build_pi_n`). The client cannot reach `/v1/responses`, embeddings, etc.; the SDK and routstrd also refuse any endpoint but chat completions before a credential is used. |
| 11 | **Model aliases**: the requested name resolves server-side to a differently-priced backend while the usage event reports the requested name | **Unknown — testable, bounded by ops.** Venice's usage event reports the requested string. If Venice ever aliases across price tiers, settlement by the node's price list under-charges while Venice's bill is higher. Mitigation: node-side monitoring comparing realized `cost` against `price_list` per model. **Test:** for each offered model, diff Venice's `cost` against the published per-token price over a sample of requests; alert on drift. |
| 12 | Multimodal token amplification (image URL in `messages` → thousands of image tokens from ~100 body bytes) | **Bounded by the reservation (GAP-3 closed), and billed.** The reservation covers the model's full context at the input rate, whatever the body bytes, so vision models are offered (the shipped `model_allowlist` is empty). The provider reports the image as prompt tokens, which π_C3S discloses and the node charges at the frozen input rate; `provider-profile-check.py` A13 checks that, and on 2026-10-26 Venice's balance moved by exactly tokens x rate for image requests. `regression-modality.py` remains for operators who want text-only models. |
| 13 | Malicious *node* downgrading the model to pocket the spread | **Sound.** The node writes only the head (no model field); the body is sealed under keys it never holds (SPEC §6 P2). It cannot alter the suffix or the private part. The suffix's model comes from the signed offer's `upstream_models` where it differs from the public id, and only by a provider prefix (row 14). |
| 14 | Malicious node signing `upstream_models` that map the public id to a cheaper model (SDK review finding 17) | **Closed for another name; open for another prefix of the same name.** Clients refuse a provider id that is not the public id or `<prefix>/` + the public id, and the node never signs one (`PROTOCOL-V3.md` §12.1). A node can still map `claude-opus-4.5` to `someorg/claude-opus-4.5`; that matters only on a provider where anyone can publish under their own namespace, and closing it needs a per-host list of trusted prefixes or showing the pinned id to the user (`PROTOCOL-V3.md` §10, risk 11). |

### 1.7 Q1 verdict

The model is bound at four points, and each is enforced:

1. **Setup.** The node validates the setup and reserves the declared model's
   full-context prompt plus the pinned `max_tokens`, at the frozen rates of
   the offer the client verified.
2. **Suffix.** The sidecar builds the canonical suffix from the setup values
   and accepts no other.
3. **Before the upstream can start.** The sidecar holds the record that
   completes the body until π_C2 proves the body ends with that suffix.
   Last-wins makes the suffix the effective request. The upstream has an
   incomplete request until then, so a client that swaps the model or the cap,
   or withholds the suffix, gets no inference at all.
4. **Settlement.** The π_C3-disclosed usage is priced at the setup model's
   frozen rates (node `_apply_settlement`); the model the usage event names is
   only logged.

Evidence: the regression gate `crypto/tools/adversarial-model-swap.sh` runs an
honest control and five attack cases against a live node and sidecar, with an
expected outcome per case and a money assertion against the node's billing
log, and exits non-zero on any deviation. Live run 2026-10-10, **6/6 PASS**:

| Case | Expected and observed |
|---|---|
| `control` | honest session settles, verified receipt |
| `a-suffix-mismatch` | refused (suffix ≠ canonical), reservation released |
| `b-decoy` | settles as the setup model |
| `d-no-suffix-swap` (pricier offered model, no suffix) | withheld, 0 response bytes, reservation released |
| `e-unoffered-model` (`claude-fable-5`, no suffix) | withheld, 0 response bytes, reservation released |
| `f-claim-canonical` (body ends with another suffix, client claims the canonical one) | refused by π_C2, reservation released |

No attack case reached the upstream as a complete request; the honest
control and `b-decoy` were charged 19 msats each. The gate writes this table
as `summary.tsv` in its output directory. The files in
`crypto/runs/adversarial/` from 2026-10-09 (`ledger.txt`, `NOTES.md`, showing
`status=kept`) record an interim escrow policy and are not evidence for the
current billing.

---

## Q2. Transferability to other OpenAI-compatible providers

### 2.1 What is Venice-specific vs generic

**Generic (provider-independent) machinery:**

| Piece | Evidence |
|---|---|
| TLS 1.3-only client, single suite `TLS_AES_128_GCM_SHA256`, one key share, tickets off | SPEC §3; PLAN §4 |
| The KeyUpdate epoch dance (KU0 → N's credential record → KU1 → body) | SPEC §4–5.4 |
| Key-schedule derivation and the in-circuit chain (`key_schedule_zk`, RFC 8448-tested) | PLAN §1–2; `crypto/cu-crypto`; `statements.rs` `derive_session`, `key_schedule_check` |
| GCM record assembly from keystream material (CTR/GHASH math) + π_C1/π_N structure | SPEC §5.4; `main.rs` `assemble`; `statements.rs` `build_pi_c1`, `build_pi_n` |
| Head template mechanism (`{KEY:L}`, `{LEN}`, alphabet proof) — works for any static bearer credential in a fixed header position | SPEC §5.0/§5.4; `main.rs` `default_head_template_for`, `placeholder_head` |
| π_C2 "last bytes of body equal public suffix" and π_C3 "disclosed tail decrypts from final server records" as *statements* | `statements.rs` `build_pi_c2`, `build_pi_c3` |
| Reservation/settlement/attestation skeleton (node credential, sid, signed receipt) | `confidential.py` `reserve`, `settle`; `confidential_ws.py` |
| The four proofs' cost profile (π_C1/π_C2/π_C3 ≈ 0.47 s local / ≈ 1.53 s WAN and ≈ 1.6 MB each; π_N ≈ 0.09 s / 0.76 s and ≈ 0.95 MB; ≈ 5.9 MB per session both directions; added TTFT ≈ +1.1 s cold, +0.25–0.3 s pre-warmed reference client) | paper §6.2 |

**Venice-specific (must be re-established per provider):**

| Piece | Venice value | Where pinned |
|---|---|---|
| Head template: path `/api/v1/chat/completions`, `Host`, `Authorization: Bearer {KEY:42}` | Venice path + 42-char key | `main.rs` `default_head_template_for`; offer `head_template` |
| Suffix (keys and pinned values) | `model,max_tokens,max_completion_tokens,n,stream,stream_options,venice_parameters` | the sidecar offer's `chat` block (`relay/offer.venice.json`); docs/CHAT-SUFFIX.md |
| Duplicate-key last-wins + escaped-key normalization + strict-schema 400s | Tested for Venice only | VENICE-TESTS |
| `venice_parameters` semantics (system prompt, web search billing) | Venice-only fields | VENICE-TESTS |
| Usage event shape: last `data:` event before `[DONE]`, `choices:[]`, `usage{prompt_tokens,completion_tokens[,prompt_tokens_details]}`, **`cost{usd,diem}`** | Venice format | VENICE-TESTS; SPEC §5.7 |
| `cost` object as ground-truth billing | Venice-only (OpenRouter has an analogue, §2.4) | VENICE-TESTS |
| TLS behaviour: KeyUpdate accepted mid-request, `update_requested` honoured mid-stream, ALPN `http/1.1` | Tested for Venice only | VENICE-TESTS "TLS"; SPEC §3 |
| "No raw CR/LF inside SSE events" (R-anchoring invariant) | Tested for Venice, incl. adversarial model output | VENICE-TESTS "Adversarial model output"; SPEC §5.7 step 3 |

### 2.2 The provider profile — checklist (critique and extension of SPEC §7)

SPEC §7 lists six upstream requirements. They are correct but incomplete.
Reproduced and extended (**C1–C6** are the SPEC's, sharpened; **C7–C12** are
new):

- **C1 (SPEC §7.1).** TLS 1.3 with AES-128-GCM offered to a restricted client;
  **client KeyUpdate accepted mid-request** and `update_requested` honoured
  mid-stream. *Sharpening:* the test must cover the exact choreography
  (KU → appdata → KU → body), not just "KeyUpdate accepted" — Venice was
  tested exactly this way with the Reclaim client (VENICE-TESTS "TLS" row 5).
- **C2 (SPEC §7.2).** HTTP/1.1 with `Connection: close`; server honours
  `Accept-Encoding: identity` (no gzip/br on the SSE stream — compression would
  destroy the plaintext anchoring π_C3 relies on); ALPN `http/1.1` selectable.
  An h2-only endpoint is disqualifying (record-level tricks need record
  boundaries to align with HTTP framing as the client controls it).
- **C3 (SPEC §7.3).** JSON parser keeps the **last** duplicate key (including
  after escape normalization), rejects malformed JSON and unknown fields.
  *Sharpening:* for **gateway** providers that parse and re-serialize the body
  (OpenRouter, LiteLLM-style proxies), the semantics of the *re-serializer* are
  what matters, not the origin model's parser — a gateway that dedupes
  keeping the *first* occurrence silently defeats the suffix. This must be
  tested on the wire, not read from docs.
- **C4 (SPEC §7.4).** Every cost-relevant parameter is suffix-overridable, and
  the set of cost-relevant parameters is *enumerable* (strict schema helps).
- **C5 (SPEC §7.5).** Streaming usage via `stream_options.include_usage` (or
  equivalent) emitted as the **last** data event before `[DONE]`.
- **C6 (SPEC §7.6).** A per-provider regression suite for C1–C5 is maintained.
- **C7 (new).** *All* cost drivers are token-bounded by pinned parameters **or
  pinnable off**: per-call billed features (web search, code execution,
  retrieval, hosted tools), non-token surcharges (`service_tier`/priority
  tiers), routing/fallback that changes the effective model or price. If a
  billed feature is enabled by a *private-part* field the client legitimately
  controls (e.g. `tools`), and cannot be disabled by a suffix key, the profile
  fails (duplicate keys can overwrite a value, never delete a key — the only
  available pin is an overriding empty value like `"tools":[]`, which itself
  needs a behaviour test).
- **C8 (new).** The usage event carries the **served model** (for the §1.5
  cross-check) and token counts; ideally also the **billed cost** (Venice
  `cost`, OpenRouter `cost`/`cost_details.upstream_inference_cost`), which
  lets settlement track the real bill instead of trusting a static price list.
- **C9 (new).** Static credential in a fixed header at a fixed offset with a
  fixed length/alphabet (π_N needs the template + alphabet proof). API keys in
  a header (`Authorization: Bearer`, `x-api-key`, `api-key`) work. **Request-
  dependent credentials do not**: AWS SigV4 signs the *body hash*, so the
  credential cannot live in a node-written head without the node seeing the
  body — Bedrock is out by construction. Short-lived OAuth tokens (Vertex)
  work mechanically but are an ops burden (template length changes, rotation).
- **C10 (new).** Input-side cost is bounded by the reservation: the node
  reserves the model's full context at the input rate (§3.2), so this item
  needs only that the provider's context limit is known per model. Restricting
  the offer to models that reject multimodal parts (as the Venice offer does)
  remains a conservative choice (§3.4).
- **C11 (new).** SSE hygiene compatible with `R` anchoring: no raw CR/LF
  inside event payloads (JSON string escaping guarantees this for `data:`
  lines — tested adversarially for Venice), and any SSE *comment* lines
  (e.g. OpenRouter's `: OPENROUTER PROCESSING` keepalives) must be tolerated
  by the `R` dechunker/parser. Mid-stream error events (`data: {"error":…}`)
  are acceptable: they mean no usage event, which routes to the abort path
  (SPEC §5.8), not to a wrong settlement.
- **C12 (new).** A machine-readable, stable per-model price surface for the
  offer's `price_list`, plus a monitoring hook comparing billed cost vs price
  list (alias detection, §1.6 row 11).

**Providers that fail structurally (different design, not a profile):**
h2/gRPC-only APIs (Vertex AI gRPC transport), body-signing credentials
(Bedrock SigV4), providers without any streaming usage event and no other
server-signed usage oracle. Fallbacks in §2.6.

### 2.3 OpenRouter — assessment against the checklist

| Item | Status | Notes |
|---|---|---|
| C1 TLS 1.3 + KeyUpdate | **Unknown — testable.** | OpenRouter is Cloudflare-fronted; Venice (also Cloudflare/GTS, VENICE-TESTS "TLS") passed. The same 30-minute test applies: `openssl s_client` `k`/`K` mid-request, then the full Reclaim-client choreography. |
| C2 HTTP/1.1 + identity | **Known-good, verify on wire.** | OpenRouter's API is plain REST/SSE and works with HTTP/1.1 clients; compression behaviour of the SSE stream must still be observed (C2 test). |
| C3 duplicate keys | **Unknown — the critical gateway question.** | OpenRouter is a *gateway*: it parses the body and forwards a re-serialized request to the selected upstream. Whether duplicates survive, and which occurrence wins after re-serialization, is a wire test only (§2.2 C3). If first-wins, the suffix mechanism fails outright for OpenRouter. |
| C4/C7 cost-parameter surface | **Larger than Venice; enumerable.** | Beyond the OpenAI keys: `provider` routing preferences (`order`, `allow_fallbacks`, `sort`, `ignore`), a `models` fallback array, `plugins` (the web plugin bills per search), `transforms` (middle-out compression changes prompt tokens), `reasoning` (token-bounded), `usage:{include:true}`. All are JSON fields, hence pinnable by the suffix **if** C3 holds. Routing/fallback must be pinned to a single provider with no fallback, otherwise the served model legitimately differs from the requested one and the §1.5 model check would fail honest sessions (or worse, priced differently). |
| C5/C8 usage event | **Known-good (documented).** | OpenRouter supports `stream_options.include_usage` and `usage:{include:true}`; the final chunk carries `usage` with `prompt_tokens`/`completion_tokens`, `prompt_tokens_details.cached_tokens`, `completion_tokens_details.reasoning_tokens`, **`cost`** and **`cost_details.upstream_inference_cost`** — richer than Venice and directly usable for ground-truth settlement (C8). It also documents the served-model field on chunks. |
| C9 credential | **Known-good.** | `Authorization: Bearer sk-or-…` static key; alphabet within `[A-Za-z0-9_-]`; length is a profile constant to measure. |
| C11 SSE hygiene | **Needs parser work, not a redesign.** | OpenRouter interleaves `: OPENROUTER PROCESSING` comment lines; the `R` validator must skip comment lines when locating the last data event. Mid-stream `data: {"error":…}` events route to the abort path (C11). The no-raw-CR/LF invariant holds by JSON escaping but must be re-verified on the wire. |
| C10 amplification | **Bounded by the full-context reservation**, as for Venice; OpenRouter-specific billed plugins must be pinned off, which works if C3 holds. | |
| C12 pricing | **Known-good.** | OpenRouter publishes per-model pricing; `cost` in the usage event gives the realized bill. |

**Verdict for OpenRouter:** the most promising second provider — the usage/cost
event is *better* than Venice's. Two wire tests are decisive: duplicate-key
semantics through the gateway (C3) and KeyUpdate mid-request (C1). If C3 fails
(first-wins re-serialization), the suffix design does not transfer and the
fallback is §2.6.

### 2.4 Groq, together.ai, OpenAI, Anthropic — shorter assessments

**Groq.**
C2: HTTP/1.1 REST, fine. C5: OpenAI-compatible streaming; usage-in-stream
support must be confirmed on the wire (documented for the API generally —
*unknown until tested*). C8: usage event has token counts but **no cost
object** — settlement prices from the node's price list (acceptable; Groq's
pricing is public and simple). C3: duplicate-key behaviour **unknown —
testable** (their backend's JSON parser; also confirms strictness — Groq 400s
on unsupported fields like `n>1`, which is encouraging for C4). C7: cost
surface is small (no hosted billed tools in chat completions); `service_tier`
variants if offered must be pinned. C1: **unknown — testable** (same test as
always). C9: static Bearer key, fine.
**Verdict:** plausible profile; cheaper to test than OpenRouter because the
cost surface is small. Blocking unknowns: C1, C3, C5-on-the-wire.

**together.ai.** Same shape as Groq: OpenAI-compatible, HTTP/1.1, static
Bearer key, no cost object in usage (node price list). Blocking unknowns: C1,
C3, and the exact final-event format (C5). No hosted billed tools in the chat
completions path, so C7 looks satisfiable.

**OpenAI (api.openai.com).**
C5/C8: `stream_options.include_usage` is supported; the usage chunk is the
last data event with `choices:[]` — matches the Venice anchoring shape; **no
cost object** (price list needed). C2: HTTP/1.1 works against the API.
C1: **unknown — testable.** C3: **unknown — testable** (parser strictness
matters doubly here: a lenient schema lets the client add *known but unpinned*
cost fields, and OpenAI's known-field surface is large). **C7 is the problem:**
hosted tools
(`web_search_preview`, code interpreter, file search) are billed **per call**
and are enabled via the private `tools` field, which the suffix cannot remove
— the only candidate pin is an overriding `"tools":[]`, whose effective
behaviour is *unknown — testable*. If it doesn't reliably disable hosted
tools, the profile must either exclude models/modes with hosted tools or
accept an unbounded reservation (unacceptable, §3.4). Also `service_tier:
"priority"` is a billed tier that must be pinned (pinnable — it's a plain
field). **Verdict:** transferable *conditionally*, gated on the `tools:[]`
semantics test plus C1/C3; otherwise offer only tool-free sessions on OpenAI.

**Anthropic (api.anthropic.com and Anthropic-compatible gateways).**
Fails C5-as-written, needs a **profile variant**, not just a profile:
- Streaming usage is **split**: input tokens arrive in the `message_start`
  event (beginning of stream), output tokens in `message_delta`
  (`usage.output_tokens`, near the end), terminated by `message_stop` — there
  is no single final usage event. π_C3's current statement anchors `R` at the
  transcript **end** (`statements.rs` `build_pi_c3`; tail-record selection
  in the `main.rs` `Disclose` handler). An Anthropic profile needs *two* disclosed ranges (head
  `message_start` + tail through `message_stop`), i.e. a modified π_C3
  statement — moderate design change, same cryptography.
- Suffix keys differ (`max_tokens` is *required* — good for pinning; no
  `stream_options`; web search/fetch are server-side billed tools toggled in
  the request — same C7 problem as OpenAI, needs a pin test).
- Credential is `x-api-key` + a required `anthropic-version` header — the
  head-template mechanism handles this unchanged (C9 OK).
- C1/C2/C3: unknown — testable.
**Verdict:** portable with a per-provider π_C3 variant; not a drop-in.

**Structural non-candidates (need a different design, not a profile):**
AWS Bedrock (SigV4 signs the body hash — the credential is request-dependent,
violating C9 fundamentally); gRPC/h2-only transports (Vertex AI gRPC). For
these, the answer is §2.6.

### 2.5 The HTTP/1.1 + KeyUpdate landscape

*v3 note. This section is about framing `"1.1"`. Since v3 a provider can
also be served over HTTP/2 (framing `"2"`), where the record boundaries are
the frame boundaries and the client's public bytes are proven by π_WIN. An
HTTP/2-only provider is no longer excluded; it must meet H1–H8
(`PROTOCOL-V3.md` §5.6, `provider-profile-check.py --h2`). Only Venice has
been checked. A KeyUpdate from the node right after the first flight is
needed in both framings.*

The record-level choreography requires HTTP/1.1 (record boundaries the client
controls) and no response compression (C2). Current landscape:

- **Verified:** Venice (VENICE-TESTS "TLS": KeyUpdate accepted mid-request,
  `update_requested` honoured mid-stream, ALPN `http/1.1`; HTTP/1.1 +
  `Connection: close` + `Accept-Encoding: identity` throughout the test
  suite).
- **HTTP/1.1 available (known), KeyUpdate untested:** OpenRouter, Groq,
  together.ai, OpenAI, Anthropic, Azure OpenAI, Google AI Studio (Gemini REST)
  all serve plain HTTP/1.1 REST/SSE. For every one of them, KeyUpdate
  mid-request is **unknown — testable in under an hour** with the exact
  VENICE-TESTS procedure (`openssl s_client -alpn http/1.1`, `k`/`K`
  commands, then the Reclaim-client KU→Authorization→KU→body sequence). The
  fact that Venice passes while sitting behind Cloudflare/GTS is mildly
  encouraging for other Cloudflare-fronted providers, but middleboxes are
  per-property: treat as open.
- **h2-only / gRPC:** Vertex AI's gRPC transport and similar — disqualifying
  (C2 fails).

### 2.6 Fallbacks when the checklist fails

1. **MPC-TLS variant (SPEC §9, "Design A").** Same trust properties with the
   roles flipped (C = TLSNotary prover, N = verifier; API key is N's private
   input). Works over TLS 1.2, needs no KeyUpdate and no suffix semantics —
   the request is proven directly. Cost: measured 5.8 s / 41.5 MB at 2 KB,
   34 s / 377 MB at 32 KB, 129 s / 1.44 GB at 128 KB, and **no live
   streaming** (SPEC §9 measurements, tlsn @4415391, M2 Max). Suitable for
   small-prompt providers that fail C1–C3 but still have a usable usage
   response (usage disclosure via TLSN selective disclosure).
2. **The existing non-confidential path.** routstr-core's current proxy
   (`WIRE-UP §1.1`, pattern 5/13): node sees the prompt, optional TLSN
   verification rail. This is the honest answer for providers failing C2/C7/
   C9 structurally (Bedrock, gRPC): the confidential path should simply not be
   offered for them, with fail-closed client behaviour per WIRE-UP §4
   ("requested-but-unavailable must fail closed by default").
3. **No third option is claimed.** A provider without a server-emitted usage
   oracle of any kind cannot give P4 (verifiable accounting); the design
   correctly does not pretend otherwise.


---

## Q3. Does the node see the prompt? What does it know about size? Reservation economics

### 3.1 Information flow — exactly what N knows at each stage

| Stage | N learns | N never learns |
|---|---|---|
| Setup | `model`, `max_tokens`, `LEN`, `nonce_C`, the client's credential (validated by the node, not forwarded to the sidecar), the signature of the offer the client verified; `sid` | — |
| Handshake | Full handshake transcript; cert chain/hostname/CertificateVerify/Finished verified from the disclosed *handshake* traffic secrets. Application secrets are underivable from these | `HS`, all `*_ap_*` secrets |
| Epoch 0/1 | `\|head\|` (its own template), keystream material `S, H1, T0` for epoch-1 seq 0 (recovering `K1` from it is AES key recovery), the head plaintext `P` (it wrote it), the credential record ciphertext; from π_C1 only the material itself | `K1`, `c_ap_1`, `c_ap_2`; the credential record is never forwarded to C (P1) |
| Body | Record count, each record's ciphertext length (⇒ total body size = `LEN` + framing, consistent with the `Content-Length` N itself wrote), timing; the **suffix** (public, built by the sidecar); π_C2's one-bit result | `body_private`, i.e. the prompt and any tools; π_C2 decodes no decrypted byte, even when it fails |
| Response | Ciphertext, record boundaries (the token-length sequence of a stream), total length, timing, close time; signs the attestation over hashes | All response plaintext (P2) |
| Settlement | Either `R` = usage event + `[DONE]` + chunk framing (⇒ **actual** `prompt_tokens`, `completion_tokens`, served model, Venice `cost`), or for an upstream error only the response head: status line and headers, plus the body length as `skip`. Bound to the wire by π_C3, whose comparison yields one bit | Everything outside `R`, including the error body |

So: **no, the node does not see the prompt** (P2). The proofs that decrypt
under C's keys reveal one equality bit, and C validates their parameters
against its own records (`params.ts`), so the node cannot point them at other
plaintext. **Yes, the node knows the input size exactly**: `LEN` is declared
at setup, written by N into `Content-Length`, and visible as ciphertext length.
N needs it for the `Content-Length` header it writes, not for pricing: the
reservation does not depend on it (§3.2).

**Traffic analysis.** N sees body length, the size of every response record,
timing, and at settlement the exact token counts. Streaming providers emit one
record per token or small token group, so the record sizes form the response's
token-length sequence, a side channel known to reconstruct a large share of
LLM responses (paper §5, residual risk 2). Against the existing Routstr design,
where the node sees plaintext, this is strictly less exposure; against "the
node sees ciphertext only", it is more than volume and timing. C cannot pad
the provider's records; the prompt side can be padded inside the JSON body.
The model identity is not private (N priced it).

### 3.2 Reservation sizing

The prompt is opaque to the node, so the reservation never discounts it
(`confidential.py` `reserve`):

- `reserved = max(min_request_msat, ⌈(prompt_limit · in + max_tokens · out) / 1000⌉)`
  msats, at the per-1k rates of the signed offer the client verified (frozen
  for the session by `offer_sig`). `prompt_limit` is the model's context
  length (`prompt_token_limit`). It is deliberately *not* the visible-body
  helper's "context minus the model's completion limit": the pinned cap is
  usually far below that limit, so the provider accepts a prompt of up to
  context − cap tokens, and the capped charge would leave the difference
  unbilled. Without a known context length the node
  reserves the model's undiscounted maximum cost; fixed-pricing deployments
  keep their per-request reservation.
- Example (2026-10-19, `deepseek-v4-flash`, a 1M-token context): **167,308
  msats** reserved; the session cost 6 msats. (The 2026-10-10 example, 2,282
  msats for a session of 63, predates the full-context reservation.) When the
  catalogue gives a model two context lengths (its own and a top provider's),
  the larger is reserved.
- **The client's ceiling.** The node signs the `prompt_limit` it reserves for
  in the offer (`context_lengths`, PROTOCOL-V3 §12.1) and uses that number,
  frozen with the rates, for every request naming the offer. A client bounds
  `request_ok.reserved_msats` by the formula with only that number: the
  `/v1/models` row is the node's best-ranked upstream for the id, which need
  not be the provider behind the sidecar, and its context length can differ
  (an honest node would then be refused). Without an entry for the model the
  client sets no ceiling: the node then reserves the model's maximum cost,
  which the client cannot recompute.
- **Completion side:** exactly bounded. The suffix pins `max_tokens` **and**
  `max_completion_tokens` to `T ≤ max_tokens_cap` (the cap is checked by the
  node and in `handle_setup`; the dual pin exists because Venice otherwise lets
  `max_completion_tokens` override `max_tokens`). Reasoning tokens count toward
  completion tokens (provider-profile A6). Small overshoots on tiny caps
  (3 → up to 6 observed) fall well inside the full-context prompt side.
- **Prompt side:** the full context window, so prompt size, images or file
  references need no separate bound. The Venice system prompt is pinned off in
  the suffix so the provider does not add tokens of its own.
- **Prepaid, because nothing better exists.** Even with the prompt visible, a
  node cannot know the token count before the upstream tokenizes it; routstr's
  ordinary flow already reserves the maximum and settles the actual cost. The
  confidential path keeps that shape and changes only who can read the prompt.
- **Client side.** The SDK deposits for the same full-context amount
  (`sats_pricing.max_prompt_cost` + completion × `max_tokens`, 5% margin,
  capped at `max_cost`), so a fresh Cashu credential covers the reservation.

### 3.3 Settlement, aborts, and who pays what

- **Happy path.** π_C3-verified usage → `cost = ⌈(in·(prompt − cached −
  written) + min(cached_in, in)·cached + cache_write·written +
  out·completion)/1000⌉` (`written`: the prompt-cache writes the provider
  reports inside `prompt_tokens`; `cache_write` is `in` for an offer signed
  without it), capped at the
  reservation (`frozen_cost_msats`), finalized through the node's existing
  path; the rest of the reservation stays on the credential. A zero cost
  releases the reservation. The client checks `cost ≤ usage × signed rates`,
  which holds exactly because the node charged at those rates.
- **Abort before the final body record is released** (including a failed or
  withheld π_C2, or any refusal at setup): the upstream never received a
  complete request, so the reservation is released.
- **Upstream HTTP error** (400, 429, 503 …): C discloses only the response head
  under π_C3 (`validate_error_head`); the body stays private. 4xx and 503 →
  reservation released; other 5xx → reservation charged (the provider may
  have billed work).
- **Abort after release, no usage event** (client abort, mid-stream error): the
  node charges the reservation. This is self-punishing for a malicious client
  and covers N's outlay if Venice bills partial generation.
- **Settlement failure** (a database error): the node finalizes exactly once,
  charging the reservation if the request reached the provider and releasing
  it otherwise, and sends an error frame.
- **Receipt.** Signed (BIP-340 Schnorr over the canonical receipt JSON):
  `v, sid, model, usage, cost_msats, reserved_msats, balance_msats, rates,
  notary_pubkey, attestation_hash, time`. The client requires the signature,
  reads every field from the signed bytes, and checks `sid` and
  `attestation_hash = sha256(a_json)` against its own session. Unused balance
  is withdrawn with the node's ordinary `/v1/wallet/refund`.

### 3.4 The failure mode: actual cost exceeds the reservation

If the provider's cost exceeded the reservation, the node would absorb the
difference. Every cost driver must therefore be bounded by what the
reservation priced: `(setup model, full context, max_tokens, pinned params)`.

| Cost driver | Bounded by | Status |
|---|---|---|
| Model / cap swapped, or suffix withheld | final body record held until π_C2 verifies | **Sound** (gate cases a, d, e, f: refused or withheld, released) |
| Output tokens (incl. reasoning) | `max_tokens` + `max_completion_tokens` pins; small overshoots on tiny caps fall inside the full-context reservation | **Sound** (provider-profile A6) |
| `n > 1` | `"n":1` pin | **Sound** (Venice 500s otherwise) |
| Venice system prompt | `include_venice_system_prompt:false` pin | **Sound** (A7: 224-byte request billed 6 prompt tokens) |
| Web search (≈4.6k tokens/call) | `venice_parameters.enable_web_search:"off"` pin; the whole `venice_parameters` object is replaced by the suffix | **Sound** (tested: 4675 → 16) |
| Huge prompt | reservation covers the full context window | **Sound** (by construction) |
| Cached tokens | cheaper, not dearer | **Sound** |
| Schema-novel cost fields | strict-schema 400s (sampled, A4/A10) + per-provider regression gate | **Sound, maintained** |
| Multimodal amplification | full-context reservation; images billed as prompt tokens at the input rate | **Sound** (A13; balance check 2026-10-26) |
| Alias/routing to a dearer backend | ops monitoring vs Venice `cost` (§1.6 row 11) | **Unknown — testable** |

### 3.5 Q3 verdict

- The node never sees the prompt or the response; the decrypting proofs reveal
  one bit each, on parameters the client has checked. It knows the prompt's
  **byte size exactly** and its **token count only at settlement**, from the
  upstream's own proven usage event; on an upstream error it learns the status
  line, the response headers and the body length.
- The reservation is the full-context maximum at the signed rates, because the
  prompt is opaque and token counts are unknowable before tokenization; the
  settlement charges the provider-reported usage at the same rates.
- The cost cannot exceed the reservation for any of the drivers above except
  model aliasing, which is an operational check, not a protocol property.

---

## Q4. Protocol v3: the kept connection

v3 writes the credential once per connection and, with framing `"2"`,
lets the client send many requests that name it by HPACK index. These are
the questions that raises. References are to `PROTOCOL-V3.md`.

### 4.1 Can the client read the provider key back out of the HPACK table?

No, as far as the protocol goes; one condition is the provider's.

- The client never had the bytes. The record that carries
  `authorization: Bearer <KEY>` is encrypted under `K_0`, which only the
  node holds (two-party key schedule). Recording the node's traffic gives
  ciphertext.
- An HPACK entry is a (name, value) pair. The indexed form emits the whole
  pair to the **server's** decoder; the name-reference form reuses only
  the name. No encoding puts a stored value under another name or sends it
  back.
- Tables are per direction. A response header block is decoded against the
  response table, which the head sets to size 0 (`HEADER_TABLE_SIZE = 0`,
  honoured by Venice in the live check). A response cannot point into the
  request table.
- HPACK matches whole fields, so there is no "does my guess share a prefix"
  oracle, and the client cannot add entries at all: a header block that
  changes the dynamic table is refused, and the client's HEADERS record is
  proven byte for byte by π_WIN before the node writes it. The compression
  side channels known from CRIME-style attacks need
  attacker-chosen headers next to the secret in one compressed context;
  HPACK has no cross-field compression, and the client chooses no header.
- Server push is disabled in the head.
- What remains: the provider's **application** copying the request's
  `authorization` value into a response (an echo or debug endpoint, an
  error page). The client cannot choose the path (its header block is
  pinned to the offer's chat or images path), so the exposure is those
  paths and their error responses. This is the same condition as on
  HTTP/1.1 (provider profile; H7). Live against Venice: no credential bytes
  in eight response paths. For another provider it is **unknown** until
  `provider-profile-check.py --h2` is run against it.

Residual: a provider-side bug or feature that reflects request headers on
the pinned paths. No external review of this argument.

### 4.2 Can the client smuggle a second request on the connection?

A second request would spend the node's key without a reservation, so
this is the attack that matters to the node. The rules (§5.1) and why
each is there:

| Attempt | What stops it |
|---|---|
| A second HEADERS frame hidden among the DATA frames | one frame per TLS record; for **every** record π_WIN proves bytes 0–8 equal the frame header the node expects (type, flags, stream, length = record length − 10) |
| TLS padding to shift where the frame ends, so a later "payload" starts a new frame | π_WIN proves the record's last plaintext byte is the content type `0x17`: no padding, the frame fills the record |
| A HEADERS record with another path, method or an extra header | the whole HEADERS record is proven equal to the public block built from the offer |
| A second stream while one is open; a request without `request_ok` | the node expects exactly the frames of request `n` on stream `2n + 1`; anything else ends the connection |
| Control frames as a vehicle (CONTINUATION, PRIORITY, a SETTINGS with values, a PUSH_PROMISE, a "PING ACK" whose payload is a HEADERS frame) | only SETTINGS ACK, PING ACK and RST_STREAM on the current stream are allowed, each announced, of fixed length and proven against its own frame header; no WINDOW_UPDATE (its increment was client-chosen, and zero or an overflow makes the provider close) |
| Claiming the provider refused a request it answered (`disclose_reset`, settled like a 429) | π_WIN over the provider's own ciphertext from no later than the request's first interval record to the refusal; every frame in between is walked, and anything on the stream but a WINDOW_UPDATE (a response head, DATA) refuses the claim; only `REFUSED_STREAM` on the request's own stream or a `NO_ERROR` GOAWAY below it counts (`PROTOCOL-V3.md` §5.4.1; gate cases `h2-r-refusal-*`) |
| Force-stopping a request (RST_STREAM) and reusing the stored credential for an unbilled one | a record outside an accepted `request` is refused before it is queued; RST_STREAM is accepted only after all of the request's records and queues behind them; after `body_released` an unsettled request is charged its full reservation; a new TCP/TLS connection has no index 62 (`PROTOCOL-V3.md` §5.3.1) |
| A header block that adds or resizes table entries | refused; the block is public and fixed |
| A KeyUpdate from the client, to move to keys the proof does not anchor | not allowed; π_WIN is anchored on `SHA256(c_ap_1)` with a public update count |
| Sending the body beyond what was proven | the node holds every record until a π_WIN that covers it verifies, and never writes beyond the client's `release` mark |
| Changing the model or cap in the body | the suffix is the tail of the last DATA record (END_STREAM only there) and is proven, as in v2 |
| A second request inside the JSON body | not possible at the HTTP layer: one stream, one request; the body is one JSON document whose last keys are the pinned ones |

A failed proof or an unexpected frame ends the connection. Before
`body_released` the request's reservation is released; if the connection
had no settled request yet, the deposit is charged (Q4.4), otherwise the
abandon fee is kept. The gates `v3-check.sh` and
`v3-node-check.sh` run attack cases of this kind (including the
cancel-and-reuse cases `h2-k-*`, `h11-k-*`) and check the node's balance
afterwards. The frame rules are new and **not externally
reviewed**; that is the main open item of v3.

In framing `"1.1"` the question does not arise: `Connection: close` and
`Content-Length` are in the head the node wrote, and the connection
carries one request.

### 4.3 What does the provider learn from a kept connection (linkability)?

- Requests on one HTTP/2 connection share a TCP connection and a TLS
  session, so the provider knows they come from one client of the node.
  In v2 every request was a new connection from the node's address, under
  the node's key: linkable only by timing and content.
- The provider does not learn who the client is: the connection comes
  from the node's address and carries the node's key, as before.
- A non-confidential client of a provider is linkable by its API key
  anyway. Behind a routstr node the key is shared by all the node's users,
  so the kept connection does take away a property v2 had.
- The client controls it. The pool key is (node, credential,
  `reuseScope`), and a scope never shares a connection with another.
  routstrd derives the scope from the local API key by default
  (`confidentialUpstream.http2.reuse: "per-client" | "shared" | "none"`).
  `none`, or framing `"1.1"`, gives v2's behaviour at v2's cost (a
  two-party handshake per request).
- **The default links more than a conversation.** `per-client` means
  every request made with one local API key shares the pool key, across
  conversations and applications that use the key. A request header
  `x-routstr-reuse-scope` narrows it (one conversation, one task); it never
  widens it. A passive observer of the node's link to the provider sees one
  long-lived flow per connection; a global observer can correlate the
  client–node and node–provider legs by timing and size.
- This linkage is accepted for v3 by design, on the condition that the user
  can turn it off: `http2.reuse: "none"` or `http: "1.1"` in routstrd,
  `confidential.http` / `http2.reuse` in the SDK.
- **Receipts and attestations** of one connection repeat its id,
  transcript hashes, `c_commit`, certificate-chain hash, request numbers and
  intervals. Anyone shown several of them can link them and see their order
  and gaps: treat them as private documents.
- **Compromise scope.** One pair of traffic secrets protects every request
  of the connection (up to `h2.max_requests`; the client may not KeyUpdate).
  A compromise of the client's process exposes the connection's current and
  later traffic; secrets retained after the close would expose all of it.
  The clients drop them at the close.
- **Body size.** The body length is exact unless the client pads to a bucket
  (SDK `confidential.padBucket`, off by default: the node learns the prompt's
  token count at settlement anyway, so padding helps only against
  observers of the connections).
- The node learns the same grouping (which requests share a connection).
  It already knows the credential that pays for each request, so for the
  node this is new only when one-off Cashu tokens pay for requests on one
  connection; those default to a connection per token.

### 4.4 What does a wasted connection cost, and who pays?

A connection costs the node a two-party handshake: garbling (457 MiB peak
memory per run), 16.47 MB of upload and a session slot. v2 charged the
abandon fee for an unused session. v3:

| How the connection ends | Deposit | Who bears the cost of the handshake |
|---|---|---|
| It settled at least one request (usage, `accept`, an error head, or a disclosed refusal of its stream) | released with that settlement; the session fee is charged once, with request 1 | the client, through the session fee, if the node charges one |
| The provider refused a request's stream unprocessed (`RST_STREAM(REFUSED_STREAM)`, or GOAWAY with `NO_ERROR` below the stream), before or after `body_released`, and the client disclosed it (`disclose_reset`; a GOAWAY that reached the node before any record of the request was written (also if records went out after it) only if it arrived within `W = min(30 s, h2.idle_secs/4)` after `request_ok`, or at most `W` before it and under `h2.idle_secs` after the node's last write of the head or a request record, the request not marked (a shutdown GOAWAY that raced the request), so waiting for the provider's idle close gains nothing) | released with that settlement (the request costs the session fee if still due); the connection ends, the client retries elsewhere | the client, through the session fee |
| Opened and never used: the client left, the idle timeout, `head_written` not reached within 600 s, only refused requests | **charged** (`unused`, `idle`, `setup_timeout`) | the client |
| A failed handshake or π_NK, a protocol error, the provider closing during the handshake | **charged** (`unused`) | the client |
| A request was accepted and the connection ended before its `body_released` (a failed π_WIN, the client left) | **charged** (`request_abandoned`); the request's reservation is released in full, so the abandon fee is not taken on top | the client |
| No session slot, the sidecar unreachable or refusing the setup | released (`not_started`) | the node |
| The provider unreachable, `h2` not selected, framing `"2"` withdrawn | released (`provider_unreachable`) | the node |
| The sidecar failed | released (`sidecar_failure`) | the node |
| The provider closed the open, idle connection before any request | released (`provider_closed`) | the node |
| The same, but the client had control frames written on it first (`after_client_frames`) | **charged** (`unused`): the close may be the client's doing | the client |
| The connection was evicted while used (a newer setup needed its slot; an idle connection that already settled a request) | already released by that settlement | nobody |
| The connection was evicted while unused (the node or the address was full, no idle used connection was left, and it was past the minimum age, 60 s by default, with nothing under way; the address holding the most such connections goes first, the asking address's own when it holds as many as any) | **charged** (`evicted`) | the client: the deposit is the price of the handshake its connection did not use |
| The node refused a request with a 5xx and accepted none of the connection's requests after it, or a billing write failed (a 5xx refusal followed by an accepted request that is then abandoned is the abandoned row) | released (`node_failure`) | the node |
| A request was written in full and never settled | released; that request's reservation is charged | the client, through the reservation |
| The sidecar died after a request was written in full, with the client connected and taking its frames | released (`sidecar_failure`), and so is that request's reservation. A client that stalled the relay for 5 s or more in all pays the reservation: a stalled socket can look like a dead sidecar | the node |
| The provider answered a request and closed before its body was complete | released; the request keeps the session fee | the client, through the session fee |

A refused request (`request_refused`, for example a 402) costs nothing
by itself; the connection stays ready and the deposit follows how the
connection ends. The full table, first matching row, is `PROTOCOL-V3.md`
§12.10.

The deposit is `connection_deposit_msat` in the signed offer (node
setting; default the abandon fee, at least the session fee and at least
1 sat). The client refuses an offer whose deposit exceeds its configured
maximum. The outcome is in `closed.deposit` and, when a settlement
released it, in that request's receipt.

Limits of this answer. A client cannot prove that a failure was the
node's; a dishonest node can keep the deposit, as it can keep any
reservation after a failed request. That is the business-honesty trust
the model leaves with the node, now bounded per connection by a small
amount instead of a full-context reservation. On the node's side, a
deposit below the real cost of a handshake leaves a cheap way to make it
work; the per-address limits (12 unused, 16 in all), the session slots
(a full node or address evicts its longest-idle used connection, then its
oldest unused one past the minimum age of the address holding the most,
charging its deposit, before it refuses; the node garbles and sends tables
only as far as the client's own 2PC traffic goes) and the cap of 8 refused requests in a row bound that. One
handshake costs the node about 0.40 s of CPU, 457 MiB peak memory and
16.5 MB of upload in a single run (`crypto/twopc/BENCH.md`); a request on
an open connection about 1 MB of proof-channel download and two proof
verifications, which usage at the frozen rates covers except for the
smallest requests (`PROTOCOL-V3.md` §8.5). Whether the default deposit
covers an operator's handshake cost under load is the operator's
calculation: `[TO MEASURE]` (node CPU per handshake with 32 concurrent).

### 4.5 What if my provider's HTTP/2 misbehaves?

Framing `"2"` depends on provider behaviour that no standard guarantees
(H1–H8): it accepts a KeyUpdate after the first flight, keeps the request
table large enough for the credential entry, honours
`HEADER_TABLE_SIZE = 0`, authenticates an index-only `authorization` (also
after idle), and ends streams the way the usage proof parses them.

- **Before offering it.** The operator runs
  `provider-profile-check.py --h2`. Nothing is probed at run time; the
  operator's offer file is the switch.
- **A provider that changes later.** Most failures show before any body
  is released: ALPN not selected, the provider closing on the head,
  GOAWAY. The sidecar stops offering `"2"` after 5 consecutive connections
  that fail before their first response began, and offers it again after
  10 minutes. A client marks `"2"` bad for that node for 10 minutes and
  serves the request on `"1.1"` on the same node, when the offer lists it.
  A failure that shows only in the response (a 401 because the index no
  longer authenticates) comes after the body was released: that request
  is settled as an error (the session fee at most) and is not retried, and
  neither the sidecar nor the client counts it as a failed open. A
  provider that systematically forgets the entry therefore costs each
  connection one handshake and one session fee until the operator acts;
  the guard is H5 of the profile check, run with the idle time the node
  offers. (Telling such a 401 from a revoked node key would need a
  comparison on framing "1.1" or an independent probe; not built.)
- **A provider that shrinks the table.** The node ends the connection when
  the provider's SETTINGS put `HEADER_TABLE_SIZE` below the default 4096
  (`h2_table_size`): below the credential entry's size the entry is gone,
  and any smaller value makes the decoder expect a table size update the
  pinned request block cannot carry (nghttp2: GOAWAY `COMPRESSION_ERROR`). The client reports the SETTINGS it saw; a client that lies
  only makes its own next request unauthenticated.
- **A provider that evicts or forgets the entry mid-connection.** The
  request is answered 401. The client discloses the error head, the node
  settles it by v2's error rule (the session fee at most, for a 401) and
  the connection closes.
- **Money.** The deposit is released when the sidecar reports the fault
  as the provider's (unreachable, `h2` not selected, framing `"2"`
  withdrawn) or the provider closes an idle connection before any request.
  It is charged when the provider closes during the handshake (Q4.4; see
  the table in `PROTOCOL-V3.md` §12.10 for the exact rows). A failure
  after `body_released` follows the per-request rules; the client does not
  retry elsewhere.
- **No HTTP/2 at all.** The operator lists `["1.1"]`. Every request then
  pays a two-party handshake, as in v2, with the smaller key schedule.
- Unknown: the behaviour of any provider other than Venice, and of
  Venice's edge under load (when it sends GOAWAY, its own idle limit past
  150 s). The node's `max_requests`, `max_lifetime_s` and `idle_timeout_s`
  bound how long the protocol relies on one connection.

---

## Appendix A — GAP summary

| ID | Status | One-liner | Where it is closed |
|---|---|---|---|
| GAP-1 | **CLOSED** | The suffix (incl. `model`) was client-supplied and not bound to the setup values | `crypto/relay/src/main.rs`: `handle_setup` stores model/max_tokens in `Session` and renders the pinned suffix (`ChatSuffix::render`); `BodySuffix` handler requires byte-equality with it; final body record held until π_C2 verifies. Node-side reservation in `confidential.py` `reserve`. Gate case `a-suffix-mismatch`. |
| GAP-2 | **CLOSED** | The usage-event model was not checked against the session model | The charge never depends on it: `_apply_settlement` prices the setup model, which π_C2S binds; the sidecar's `Disclose` handler logs a differing usage model and passes it on as `reported_model` (until 2026-10-28 a mismatch was charged the reservation). |
| GAP-3 | **CLOSED** | The `LEN`→token prompt bound broke under image token amplification | Full-context reservation (`confidential.py` `reserve`, `prompt_token_limit`); images settle as prompt tokens (A13). An operator can still restrict the offer to text-only models (`model_allowlist`, `regression-modality.py`). |
| GAP-4 | **CLOSED** | A client could withhold or swap the suffix after the body reached the provider | `main.rs` `Body` state holds the record that completes the body until π_C2 verifies. |

## Appendix B — Citation index

- Model choice & reservation: SPEC §5.0–5.1; `confidential.py` `reserve`; `main.rs` `handle_setup`
- Suffix semantics & last-duplicate-key: SPEC §5.5; VENICE-TESTS; provider-profile A2–A5; `main.rs` `ChatSuffix`; `docs/CHAT-SUFFIX.md`
- π_C2S statement/public inputs: `statements.rs` `PiC2S`, `build_pi_c2s`, `gadgets.rs` `eq_bytes` (in-circuit equality); `main.rs` `BodySuffix` handler; client checks in `params.ts`
- π_C3S, `R` validation, settlement: `statements.rs` `PiC3S`, `build_pi_c3s`; `main.rs` `Disclose` handler, `validate_r`, `validate_error_head`; `confidential_ws.py` `_apply_settlement`; `confidential.py` `settle`, `frozen_cost_msats`
- Head template / π_NK / endpoint pinning: SPEC §5.4; `main.rs` `default_head_template_for`, `placeholder_head`; `statements.rs` `build_pi_nk`
- Aborts & non-disclosure: SPEC §5.8; `confidential_ws.py` `_finalize`, `_finalize_unsettled`
- Provider requirements & fallback: SPEC §7, §9; `crypto/tools/provider-profile-check.py`
- Benchmarks: paper §6.2
- Known prior art on model-swap risk in the non-confidential rail: `docs/original/REPLY-to-red.md` item 2 ("upstream_models comes from the node, so a node can make a cheap-model swap look verified") — the threat class GAP-1 belongs to, previously flagged for the TLSN rail.

## Appendix C — Historical prototype analysis (2026-10-09, before integration)

The first version of this document reviewed the standalone prototype, whose
sidecar settled with a stub escrow. Its findings are kept here; none applies
to the integration branches, and its line numbers referred to a prototype
revision of `main.rs` that no longer exists.

- **GAP-1 (HIGH).** The prototype's `Setup` carried `model` and `max_tokens`,
  but the session discarded the model; `BodySuffix` was hex-decoded and used
  verbatim as π_C2's `expected`. A client could reserve for a cheap model, put
  an expensive one in the suffix and still pass π_C2. The proposed fix
  (store the setup values, rebuild the canonical suffix on N's side, price on
  N's side) is what the integration implements (Appendix A).
- **GAP-2 (MEDIUM).** The prototype's `validate_r` checked chunk framing, the
  terminator, empty `choices` and the token counts, but not the usage model;
  its stub `settle()` defaulted a missing model to a fixed string.
- **GAP-3 (HIGH if vision models were offered).** The prototype's escrow
  bounded the prompt by body bytes (`prompt_tokens ≤ LEN` plus a margin, at
  the `in` rate). A probe confirmed that a ~50-byte `image_url` can expand to
  over 1,000 prompt tokens on vision models (`crypto/runs/modality/`), which
  breaks that bound. The integration reserves for the full context instead, so
  vision models can be offered: the image is charged as the prompt tokens the
  provider reports (A13).
- **Escrow stub.** `escrow_e` was a client-declared integer hashed into `sid`
  and never priced; settlement used Venice's own `cost.usd` against a
  hard-coded pseudo-escrow. The node's ordinary reservation replaced it.
