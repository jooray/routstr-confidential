// Offline checks of the framing "1.1" usage disclosure window R
// (`extractR` in src/http1.ts, PROTOCOL-V3.md §5.4, §12.8): R is disclosed to
// the node in plaintext, so it holds the usage event's line and data: [DONE]
// and nothing before that line, however the body is chunked. The shared
// vectors (crypto/conformance/usage-window-vectors.json; the sidecar validates
// every window in them), then a 40-event stream re-chunked at 64 B, 256 B,
// 1 KiB and 4 KiB with every first-chunk length.
//   node --experimental-strip-types test/usage-window-check.ts
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { extractR, usageEventOfR } from '../src/http1.ts'

const vectors = JSON.parse(readFileSync(new URL('./fixtures/usage-window-vectors.json', import.meta.url), 'utf8'))
const enc = new TextEncoder()
const dec = (b: Uint8Array) => new TextDecoder().decode(b)
const done = 'data: [DONE]\n\n'

for (const c of vectors.cases) {
  const r = extractR(enc.encode(c.response))
  assert.equal(r === null ? null : dec(r), c.r, c.name)
  if (r) assert.equal(usageEventOfR(r)?.usage?.completion_tokens, 5, c.name)
}

const usage = '{"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}'
const events: string[] = []
for (let i = 0; i < 39; i++) {
  events.push(`data: {"model":"m","choices":[{"index":0,"delta":{"content":"SECRET_${i}_${'x'.repeat((i * 37) % 90)}"}}]}\n\n`)
}
events.push(`data: ${usage}\n\n`)
const data = events.join('') + done
const u = data.length - done.length - events[events.length - 1].length
const head = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
let good = 0
let none = 0
for (const size of [64, 256, 1024, 4096]) {
  for (let first = 0; first < size; first++) {
    const parts: string[] = []
    let off = 0
    if (first > 0) {
      parts.push(data.slice(0, first))
      off = first
    }
    for (; off < data.length; off += size) parts.push(data.slice(off, off + size))
    const bounds = new Set<number>()
    let acc = 0
    for (const p of parts) bounds.add((acc += p.length))
    const splitsPrefix = !bounds.has(u) && [1, 2, 3, 4, 5].some((k) => bounds.has(u + k))
    const body = parts.map((p) => `${p.length.toString(16)}\r\n${p}\r\n`).join('') + '0\r\n\r\n'
    const r = extractR(enc.encode(head + body))
    const where = `size ${size}, first chunk ${first}`
    if (splitsPrefix) {
      assert.equal(r, null, where)
      none++
      continue
    }
    assert.ok(r, where)
    assert.ok(!dec(r).includes('SECRET'), where)
    assert.equal(usageEventOfR(r)?.usage?.completion_tokens, 5, where)
    good++
  }
}
assert.equal(good + none, 64 + 256 + 1024 + 4096)
assert.ok(none > 0)
console.log(`usage-window-check: ok (${vectors.cases.length} shared vectors, ${good} re-chunked windows, ${none} with none)`)
