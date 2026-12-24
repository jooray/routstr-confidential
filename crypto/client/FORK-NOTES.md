# Fork notes: `client/vendor/tls`

Vendored from `@reclaimprotocol/tls@0.1.4` (`npm pack @reclaimprotocol/tls@0.1.4`).
The published tarball ships compiled JS in `lib/`; the patches below are applied
directly to the compiled `lib/` files and marked in-source with `// FORK PATCH`.

> **Licence.** The published package declares `"license": "See License in
> <https://github.com/reclaimprotocol/.github/blob/main/LICENSE>"` and ships no
> LICENSE file; the upstream repository licence governs. (The plan assumed MIT;
> the actual text is the Reclaim protocol licence.)

## Protocol hooks (six, all in `lib/make-tls-client.js`)

1. **Export the TLS 1.3 handshake traffic secrets.**
   `let handshakeSecrets` captures the `secretType: 'hs'` key set in
   `processServerPubKey`; a new `getHandshakeSecrets()` returns it (`masterSecret`
   = HS, `clientSecret` = client_hs, `serverSecret` = server_hs).

2. **Export the raw handshake messages.** New `getHandshakeMessages()` returns
   `handshakeMsgs.slice()`, so the driver can compute `th_SH = SHA256(CH‖SH)` and
   `th_SF = SHA256(CH‖SH‖EE‖Cert‖CV‖SFin)` itself.

3. **`skipSendSequence(n)`.** Advances `recordSendCount` (the node's credential
   record occupies epoch-1 sequence 0, so the client's KeyUpdate is seq 1).

4. **`updateTrafficKeysSilently()`.** `writeEncryptedPacket` is split into
   `sealEncryptedRecord(opts)` (returns `{header, content}` without writing) and
   `writeEncryptedPacket` (seals, writes, increments the counter). The new
   `updateTrafficKeysSilently` seals a KeyUpdate *without* sending it and rotates
   the traffic keys exactly as `updateTrafficKeys()` does.

5. **Transport injection, cipher suite, ALPN, key share, tickets.** No code change:
   the client is already driven by `write`/`onRead`/`handleReceivedBytes`. The
   driver passes `cipherSuites: ['TLS_AES_128_GCM_SHA256']`,
   `supportedProtocolVersions: ['TLS1_3']`, `namedCurves: ['X25519']`,
   `applicationLayerProtocols: ['http/1.1']`, and never requests a session ticket
   (the library throws on HelloRetryRequest, so a single key share is enforced).
   The ServerHello's version and suite are checked against these lists (TLS-01 below).

6. **Native advice helpers.** Implemented in `client/src/advice.ts` (node:crypto),
   not in the fork: HKDF-Expand-Label, `traffic upd`, AES-128-ECB keystream,
   `H1 = AES_K1(0)`, `T0 = AES_K1(J0)`, GHASH key. The driver asserts
   `advice.c_ap_1 === fork.getKeys().clientSecret` on every run, cross-checking the
   fork against `cu-crypto` at runtime (and the fixtures cross-check it offline).

## Protocol v2 hook: external key schedule

Marked `// FORK PATCH (v2)` (`lib/make-tls-client.js`, `lib/utils/client-hello.js`,
types in `lib/types/tls.d.ts`). Opt-in via the `external` option; without it the
client behaves exactly as before.

```ts
external: {
  keyShare: Uint8Array,  // 65-byte uncompressed P-256 point (a_C + a_N)·G
  onServerHello(serverShare: Uint8Array /*65 B*/, thSH: Uint8Array): Promise<{ clientHs, serverHs }>,
  onServerFinished(thSF: Uint8Array): Promise<{ serverAp0, clientAp1 }>,
}
```

- ClientHello: one cipher suite (default `TLS_AES_128_GCM_SHA256`; any other
  configuration than one TLS 1.3 SHA-256 suite, TLS 1.3 only, throws),
  `supported_groups` = [secp256r1], one key share (the given point, checked on
  the curve), no `pre_shared_key`/`early_data`, and no `psk_key_exchange_modes`
  (so the server sends no NewSessionTicket). A PSK in `startHandshake` throws.
- ServerHello: a HelloRetryRequest (HRR random) is rejected; the server must
  pick TLS 1.3, secp256r1 and no PSK. No ECDHE is computed: `onServerHello`
  gets the server share and th_SH = SHA-256(CH‖SH), and c_hs/s_hs are installed.
- The server flight is verified as before (chain, hostname, CertificateVerify,
  server Finished under s_hs); the client Finished is sent under c_hs; then
  `onServerFinished(th_SF)` (th_SF = SHA-256(CH‖…‖server Finished)) and the
  client installs s_ap_0 (read, seq 0) and c_ap_1 (write, seq 0), then fires
  `onHandshake`. HS/MS are never computed locally (`getHandshakeSecrets().masterSecret`
  is `undefined`); client certificates are refused.
- `getTranscriptHashes()` returns `{ thSH, thSF }`.

Checks: `src/fork-selfcheck.ts` (offline) and `src/layout-test.ts` (live
against the provider, 2PC simulated locally, N's epoch-0 records emulated).

## Protocol v3 hook: `writeInner`

Marked `// FORK PATCH (v3)` (`lib/make-tls-client.js`). `writeInner(inner)`
seals and writes one TLS 1.3 record whose whole inner plaintext the caller
supplies: content, the inner content-type byte, optional zero padding
(1..16385 bytes). The `--http2` mode of the reference driver
(`src/driver-h2.ts`, `PROTOCOL-V3-DESIGN.md` A) sends exactly one HTTP/2 frame
per record with it (`write()` splits at 16 380 bytes, a frame may fill the
whole 2^14), and its adversarial probe needs a padded record. Nothing else
changes; without a call the client behaves as before. **This patch is only in
the reference client's copy**: the SDK fork and the web library do not have it
yet.

## Security patches (TLS-01 … TLS-24)

Marked in-source with `// FORK PATCH (TLS-xx)`. The `.js` files are
identical in the SDK fork (`routstr-sdk/client/confidential/tls-fork`) and the
reference client (`crypto/client/vendor/tls`); only `.d.ts` import extensions differ.

- **TLS-01, version and suite** (`make-tls-client.js`, `assertOfferedVersionAndSuite`).
  The ServerHello must select a version in `supportedProtocolVersions` and a
  cipher suite in `cipherSuites` (each defaults to everything the library
  supports when not given), and the suite must belong to that version.
  Otherwise the handshake fails.
- **TLS-02, certificate path validation** (`utils/parse-certificate.js`
  `verifyCertificateChain`/`buildPath`/`checkIssuer`/`checkNameConstraints`;
  accessors in `utils/x509.js`). RFC 5280 checks: every certificate in the
  path is within validity and has no critical extension other than
  basicConstraints, keyUsage, extendedKeyUsage, subjectAltName and
  nameConstraints. Every issuer, trust anchors included, has
  basicConstraints CA:TRUE and must honour pathLenConstraint. If keyUsage is
  present it must include keyCertSign. If extendedKeyUsage is present it must
  include serverAuth or anyExtendedKeyUsage. The leaf's extendedKeyUsage, if
  present, must include serverAuth or anyExtendedKeyUsage.
  nameConstraints are enforced for dNSName (against the SAN dNSNames of every
  certificate below the constraining CA and the hostname) and for
  directoryName (subject prefix). A constraint of any other name type rejects
  the path if names of that type appear below the CA. Path building
  backtracks over every candidate issuer (trust anchors first) and is bounded
  by 8 certificates and 64 attempts. Root-store entries without CA:TRUE are
  ignored, whether bundled, from `TLS_ADDITIONAL_ROOT_CA_LIST` or passed as
  `rootCAs`. The non-CA `connect.dca.ca.gov` entry was removed from
  `utils/additional-root-cas.js`. nameConstraints are decoded with
  `@peculiar/asn1-x509`, a direct dependency.
- **TLS-04, hostname matching** (`matchHostname`). Follows RFC 6125. If the
  leaf has SAN dNSNames, only those are matched; CN is used only when there
  are none. Matching is case-insensitive and one trailing dot is stripped.
  `*` matches only as the whole leftmost label, matches exactly one label,
  and needs at least two labels after it, so `*.x.y` does not match `x.y`.
- **TLS-05, nonces** (`utils/generics.js` `generateIV`/`packRecordSequence`;
  `utils/wrapped-record.js`). The full 64-bit big-endian sequence number is
  XORed into the IV, and the TLS 1.2 explicit nonce and MAC header also carry
  all 64 bits. A sequence number above 2^48 (`MAX_RECORD_SEQUENCE_NUMBER`) or
  that is not a non-negative safe integer throws, and the record is neither
  sealed nor opened.
- **TLS-06, constant-time compare** (`areUint8ArraysEqualConstantTime`). Used for
  the TLS 1.3 and TLS 1.2 Finished checks and the TLS 1.2 record MAC.
- **TLS-07, extensions** (`utils/parse-extensions.js`). Types are read as
  16-bit values, a repeated extension type aborts parsing, and unknown types
  are skipped.
- **TLS-08, KeyUpdate** (`make-tls-client.js`). A received KeyUpdate is
  accepted only after the TLS 1.3 handshake, with a 1-byte body of 0 or 1.
  The server keys rotate for either value. There is no automatic response,
  because the protocol fixes the client's key epochs: after `update_requested`
  (1) the client owes a KeyUpdate of its own, so its next write throws (a
  request still being written cannot complete); reading continues.
- **TLS-09, AIA** (`verifyCertificateChain`). Issuer certificates are fetched
  from AIA only when the caller passes `fetchCertificateBytes`. By default,
  as in this SDK, the chain must be complete from the server-sent
  intermediates and the root store.
- **TLS-10, record errors** (`make-tls-client.js` `processPacketUnsafe`). Any
  failure while processing a received record (decryption, parsing,
  validation, alerts aside) marks the client ended at once, so queued records
  are dropped, and calls `end(err)`. `handleReceivedBytes()` and
  `handleReceivedPacket()` then reject with that error.
- **TLS-11 … TLS-14** (server flight order and CertificateVerify, record
  padding, root store, leaf keyUsage): in the code, described in the SDK
  copy of this file (`routstr-sdk/client/confidential/tls-fork/FORK-NOTES.md`).
- **TLS-15, application data only after the handshake** (`make-tls-client.js`
  `processRecord`). A record of inner type application data is refused until
  the server Finished verified (`handshakeDone`). Before that the read key is
  the handshake traffic key, and the node holds c_hs and s_hs (public outputs
  of the two-party key schedule). Application data is not in the transcript,
  so a node could seal its own HTTP response under s_hs, put it between the
  ServerHello and the real server flight (re-sealed with the next sequence
  numbers), and CertificateVerify and Finished still verified:
  `onApplicationData` delivered the node's bytes as the provider's response.
- **TLS-16, no plaintext records under TLS 1.3 record protection**
  (`make-tls-client.js` `processPacketInner`). Once the handshake keys are
  installed (after the ServerHello), a plaintext handshake or alert record
  fails the connection; only the compatibility ChangeCipherSpec stays
  accepted (RFC 8446 §5). A plaintext KeyUpdate after the handshake rotated
  the read key, and a plaintext close_notify ended the connection as if the
  server had closed it.
- **TLS-17, one accepted server flight per signature** (`make-tls-client.js`
  `processRecord`; `utils/parse-certificate.js`; `utils/packets.js`).
  The node holds s_hs, so it can open the provider's flight, change it and
  recompute the Finished; the provider's signature covers the transcript up
  to Certificate only. CertificateVerify now ends with its signature, an
  ECDSA signature must be DER, Finished follows CertificateVerify directly,
  the flight holds only its own message types, all three bytes of a
  handshake length are read, and the record of the server Finished ends with
  it. What is left is `(r, s)` and `(r, n − s)` for an ECDSA signature. The
  full text is in the SDK copy of this file.
- **TLS-18, the ServerHello starts the flight and ends its record**
  (`make-tls-client.js` `processRecord`). The first handshake message must
  be the ServerHello, and nothing may follow it in its record (the read key
  changes there, RFC 8446 §5.1). A flight in the ServerHello's plaintext
  record, a message that spans the key change and a message before the
  ServerHello (it entered `th_SH`) were accepted.
- **TLS-19, TLS 1.3 strictness and P-384 signatures** (`make-tls-client.js`;
  `crypto/webcrypto.js`). Refused: a ChangeCipherSpec inside a protected
  record, a zero-length handshake record, an RSASSA-PKCS1-v1_5 signature in
  CertificateVerify. Fixed: a P-384 signature whose r or s is shorter than
  48 bytes (about one in 128) failed to verify. The full text of both is in
  the SDK copy of this file.

- **TLS-21, the outer type of a protected record** (`make-tls-client.js`
  `processPacketInner`). Under TLS 1.3 a protected record has the outer
  type application_data (23), always (RFC 8446 §5.2). Once the server's
  ChangeCipherSpec had arrived, the fork opened a record of any outer type
  (handshake, alert); the sidecar counts records of outer type 23 only, so a
  KeyUpdate sent with outer type 22 shifted every record index the client
  names in a disclosure (`server_records`, `epoch_start`, the error head's
  record) and the request could not be settled. Such a record now fails the
  connection, as OpenSSL refuses it.
- **TLS-20** (an RSA signature has the length of the modulus; the ALPN
  report; no ChangeCipherSpec after the handshake): the full text is in the
  SDK copy of this file.
- **TLS-22, the record layer; no SHA-1 certificate signatures**
  (`utils/packets.js` `makeMessageProcessor`; `make-tls-client.js`
  `processPacketInner`; `utils/x509.js` `getSigAlgorithm`). A record of outer
  type 0 was taken for "no record in progress", so when its body arrived in
  a later read the body was parsed as the next record header, and the
  client's records no longer matched the ones the connection counts on the
  wire. A record of an outer type other than 20 to 23 was logged and skipped;
  it now ends the client (unexpected_message, RFC 8446 §5), and so does a
  record longer than 2^14 + 256 bytes (record_overflow, §5.2). A certificate
  signed with SHA-1 is refused (webpki, the sidecar's verifier, refuses it
  too); trust anchors are not checked by their own signature, so a root
  self-signed with SHA-1 still anchors a path. None of the three is in the
  transcript, and an honest provider sends none of them.
- **TLS-23, handshake fragments and alerts** (`utils/packets.js`
  `readWithLength`; `make-tls-client.js` `processRecord`, `handleAlert`). A
  handshake message header split across records (a record ending 1 to 3
  bytes into it) threw a RangeError and ended the client; it now waits for
  the rest, as a split body did. A KeyUpdate must end its record (RFC 8446
  §5.1): bytes after it came under the old key. A fatal alert or close_notify
  marks the client ended at once, so records read in the same call behind it
  are dropped (`end()` waits for the record queue, which ran them). The
  clients count a KeyUpdate in the record that ends it, across records
  (`KeyUpdateCounter`), for the epoch a disclosure names.
- **TLS-24, distrusted CA keys** (`utils/distrusted-spkis.js`,
  `utils/parse-certificate.js` `checkCertificateCommon`). The private keys of
  some emSign intermediates are public (RUSTSEC-2026-0381, -0382), so anyone,
  the node included, can issue a certificate for the provider's name under
  them. A certificate with one of those public keys is refused anywhere in a
  path, as the sidecar's verifier (webpki) refuses it, and the root store no
  longer has their root (`emSign ECC Root CA - G3`). Both files are generated by
  `crypto/tools/gen-client-roots.py` from the crates the sidecar pins.

Offline check of TLS-15 to TLS-24: `npm run tls-records-check`
(`test/tls-fork-records-check.ts`).

## Runtime dependencies

Installed via `client/package.json`: `@noble/{ciphers,curves,hashes}`,
`@peculiar/{asn1-cms,asn1-ecc,asn1-rsa,asn1-schema,asn1-x509,x509}`, `micro-rsa-dsa-dh`.
The webcrypto provider is selected explicitly:

```ts
import { setCryptoImplementation } from '../vendor/tls/lib/crypto/index.js'
import { webcryptoCrypto } from '../vendor/tls/lib/crypto/webcrypto.js'
setCryptoImplementation(webcryptoCrypto)
```
