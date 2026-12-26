# Lean formalization of routstr-confidential protocol v3

Lean 4.36, core library only (no Mathlib). No `sorry`, no `admit`, no `axiom`, no `native_decide`:
every main theorem depends at most on Lean's standard `propext`, `Classical.choice`, `Quot.sound`.
Cryptographic assumptions are **hypotheses** of the theorems (or freeness of a term algebra), named in
each docstring.

```
cd formal && lake build                      # all modules, prints #print axioms
lake env lean test/MoneyVectors.lean         # request-outcome-vectors.json, price-tier-vectors.json (usage, reservation)
lake env lean test/DisclosureVectors.lean    # usage-window-vectors.json, relay/usage-event-vectors.json
```

| Module | What it covers | Main results |
|---|---|---|
| `KeySchedule` | split-HMAC key schedule (§4), symbolic Dolev–Yao model; 2PC as an ideal functionality | N cannot derive `c_ap_1`, `s_ap_0`, prompt, response, Z, HS, MS, any `OS_k` (claim 1, P2), also with extra epoch-0 records (risk 7); C (and C + eavesdropper) cannot derive `K_0`, `IV_0`, the API key (claim 7, P1); inner-digest collisions, a leaked `OS_k`, C running ECDHE alone, or no commit-before-open each break it (necessity); leakage lemma (8 outcomes ⇒ factor 8, claim 3); exact check of `5·2^-63 + … ≤ 2^-60.6` |
| `ConsistencyCheck` | per-stage check of the authenticated garbling (TWOPC-NODE-GARBLING §4) | `e_k = 0` ⇔ correct AND gate; IT-MAC identity `K_tot − Σ… = Δ·E` in any commutative ring; for `E ≠ 0` at most `2^(n−m)` keys pass ⇒ `2^-63` per stage; KOS leak does not help |
| `Records` | claim 9 at byte level: TLS inner plaintext, padding, HTTP/2 framing of C's records | if every record passes its π_WIN windows, the provider parses exactly one expected frame per record, the only header blocks are the proven public ones, no WINDOW_UPDATE/CONTINUATION; framing "1.1" delivers at most `body_len` bytes ending with the suffix; counterexamples without the last-byte check (TLS-padding shift → hidden HEADERS using the credential) and without the length field |
| `Session` | sidecar framing-"2" state machine (`h2_session.rs`) and framing "1.1"; inductive invariant over all reachable states | nothing written unproven or unreleased; no record of a request before all are proven; HEADERS only for accepted requests, one per request; record outside a request refused; RST only after the last DATA; sequential requests, ≤ 8 refusals; control-record allowance (≤ 376 proofs per 3600 s); a disclosure that overtook a records π_WIN goes before any further record of the request, and an `accept` / `disclose_head` waits for the π_WIN of control records queued meanwhile (two concrete traces, `deferred_refusal_goes_first`, `deferred_waits_for_ctl_proof`; the general ordering is by construction of `onProveWin`, not a theorem); attacks `h2-k-rst-reuse`, `-rst-before-final`, `-ctl-headers` (check = the π_WIN of the control record), `h11-k-extra-record` succeed when the corresponding check is removed |
| `Disclosure` | usage tail (claim 10), error head and refusal (claim 11), epoch claim (claim 12), usage-event allow-list | an accepted usage tail is a suffix of the provider's last event on the request's own stream, the whole event when it starts at a line start (SSE suffix lemma); a frame of another stream refuses the tail, and the LF-start case needs H8 (`lf_start_counterexample`). **Not proved:** that a proper suffix starting inside a JSON string is refused by the event parser (§5.4 "always a whole event"; `mid_event_frame_start`); the RST_STREAM-from-`S_k` rule of `disclose_reset` (no record indices in the model); error head / refusal sound under H9 (from the disclosed record on; a second `:status` after a 2xx is excluded only by HTTP/2, `error_head_after_a_2xx`); walks cannot start inside zero-free JSON text; an accepted event carries no response text; fabricated heads when H9 fails (risk 5) |
| `Money`, `Eviction` | §8, §12.10, claims 15 and 16, GOAWAY window, slot pressure | honest node never charges above `reserved_msats`; the usage at the rates a prompt selects from `tiers` never exceeds the reservation's usage term, the maximum over the entry's own rates and every tier (`usageCost_le_bound`; with no tiers the old formulas, `usageBound_nil`, `usageCost_nil`); a node that stops in an orderly way releases the request and the deposit (row 14, `nodeStopping_money`); a request the sidecar died under costs nothing, and once the provider has it nothing else releases it but the node's own stop (`sidecar_death_is_free`, `released_request_free_only_by_sidecar`); per-request table within the ceiling table; session fee once; deposit vs abandon fee exclusive; total ≤ D + Σ reservations; no cheap exit by a provoked provider close of an unused connection (claim 16, wrong GCM tags, SETTINGS_TIMEOUT, withheld PING ACKs and a slow reservation included); the node's idle close comes first however late the head went out (`node_idle_first`, counted from the provider's first byte); an eviction never makes an accepted request cheaper than its client leaving (`evicted_never_cheaper`: same deposit charge and request cost, any fees, deposit held or not); provider idle GOAWAY never accepted; eviction victim rules of §8.4 |

## What is assumed, not proven

- The 2PC (`split-public-3`) is an ideal functionality in `KeySchedule`; claims 2, 3, 5, 6 (garbling,
  ECtF, selective failure) are argued in the docs, and only their algebra and arithmetic are checked here.
- Primitives as free constructors (one-wayness of SHA-256 / f, PRF assumptions (1), (2), (4) of §4,
  injectivity (3)); GF(2^128) is a field; π_WIN / π_C3S / π_NK are sound (as hypotheses `PiWinSound`,
  ideal verifier); wrong-key decryption never parses (claim 12).
- Provider requirements H5, H8, H9, H12 as hypotheses where used; for claim 16 the timing of a provider's
  close (`Money.Provider.Timely`: a record it rejects is answered within 10 s; it closes an idle
  connection neither for an unacknowledged SETTINGS, H5, nor for an unanswered PING, H12).
- No probability theory: bounds are counts over finite sets / Nat weights.

