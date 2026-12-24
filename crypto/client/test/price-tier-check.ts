// Offline checks of the rates of long prompts (`price_list` `tiers`,
// PROTOCOL-V3.md §12.1, §12.8, §12.10) on the vectors shared with the node,
// the SDK and the browser library (crypto/conformance/price-tier-vectors.json).
//   node --experimental-strip-types test/price-tier-check.ts
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { OfferRefused, checkOffer } from '../src/check-offer.ts'
import { maxUsageCharge, priceTiersProblem, ratesFor } from '../src/offer.ts'
import { makeReceiptChecker, reservationCeiling, reservationUsage } from '../src/receipt-check.ts'

const vectors = JSON.parse(readFileSync(new URL('./fixtures/price-tier-vectors.json', import.meta.url), 'utf8'))
const offerOf = (entry: any, contextLength: number | null | undefined, extra: object = {}) => ({
  price_list: { m: entry },
  ...(contextLength == null ? {} : { context_lengths: { m: contextLength } }),
  ...extra,
})

for (const v of vectors.usage) {
  const entry = vectors.entries[v.entry]
  assert.equal(maxUsageCharge(entry, v.usage), v.cost_msats, v.name)
  assert.equal(ratesFor(entry, v.usage.prompt_tokens).above ?? null, v.tier_above, v.name)
}
for (const v of vectors.reservation) {
  const entry = vectors.entries[v.entry]
  assert.equal(reservationUsage(entry, v.context_length, v.max_tokens + v.margin), v.usage_msats, v.name)
  // The ceiling the client holds `request_ok.reserved_msats` to: with the fee, never below the deposit.
  const offer = offerOf(entry, v.context_length, { reserve_margin_tokens: v.margin, abandon_fee_msat: 7 })
  assert.equal(reservationCeiling(offer, 'm', v.max_tokens, 1), v.usage_msats + 7, v.name)
}

// The offer check itself, on an otherwise honest offer.
const head = 'POST /v1/chat/completions HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {KEY:42}\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Length: {LEN}\r\n\r\n'
const base = {
  v: 3, twopc: 'split-public-3', http: ['1.1'], upstream_host: 'api.example.com', head_template: head, key_length: 42,
  chat: { cap_keys: ['max_tokens'], fixed_pins: [['n', 1], ['stream', true], ['stream_options', { include_usage: true }]] },
  suffix_keys: ['model', 'max_tokens', 'n', 'stream', 'stream_options'],
}
const policy = { trustedHosts: ['api.example.com'], apiBases: ['/v1'], nodeMode: false, maxDeposit: 0 }
for (const v of vectors.valid) {
  const offer = offerOf(v.entry, v.context_length, base)
  assert.equal(priceTiersProblem(offer), null, v.name)
  checkOffer(offer, policy)
}
for (const v of vectors.invalid) {
  const offer = offerOf(v.entry, v.context_length, base)
  assert.notEqual(priceTiersProblem(offer), null, v.name)
  assert.throws(() => checkOffer(offer, policy), (e: unknown) => e instanceof OfferRefused && /offer_malformed: price_list/.test(e.message) && e.code === 4, v.name)
}
assert.equal(priceTiersProblem({}), null)
assert.equal(priceTiersProblem(offerOf(vectors.entries.plain, null)), null)

// The receipt: the charge and the rates it names are those of the prompt's length.
const quiet = console.log
console.log = () => {}
try {
  const entry = vectors.entries.one
  const check = makeReceiptChecker('t', () => ({ offer: offerOf(entry, 1_000_000), sessionFee: 0, abandonFee: 0 }))
  const at = (prompt: number, o: object) => () =>
    check({ model: 'm', ...o }, { n: 1, http: '2', model: 'm', status: 200, usage: { prompt_tokens: prompt, completion_tokens: 10 }, first: false })
  const { tiers, ...own } = entry
  at(256_000, { cost_msats: 128_020, rates: own })()
  at(256_001, { cost_msats: 384_062, rates: tiers[0] })()
  at(256_001, { cost_msats: 384_062 })()
  assert.throws(at(256_000, { cost_msats: 128_021 }), /more than the 128020/)
  assert.throws(at(256_000, { cost_msats: 128_020, rates: tiers[0] }), /names the rates/)
  assert.throws(at(256_001, { cost_msats: 1, rates: own }), /names the rates/)
  assert.throws(at(256_001, { cost_msats: 1, rates: { ...tiers[0], out: 6001 } }), /names the rates/)
  assert.throws(at(256_001, { cost_msats: 1, rates: { ...tiers[0], above: undefined } }), /names the rates/)
} finally {
  console.log = quiet
}
console.log(`price-tier-check: ok (${['usage', 'reservation', 'valid', 'invalid'].map((k) => `${vectors[k].length} ${k}`).join(', ')})`)
