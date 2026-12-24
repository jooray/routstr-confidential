// Framing "2" of the reference driver (PROTOCOL-V3.md §5, §12.6, §12.8): one
// two-party handshake, the node writes the HTTP/2 connection head with the
// credential in epoch 0, and this client then sends sequential requests on
// the same TLS connection, naming the credential by HPACK index.
//
// Everything up to `head_written` (setup, 2PC, handshake, π_NK) is the
// driver's `Session`; this file is the connection after it: the frame layer,
// `settings_seen`, the proof pump for the client's records (π_WIN), flow
// control by `release`, and the per-request disclosure, attestation and
// receipt.

import { parseUsageEvent, usageEventProblem } from './usage-rule.ts'
import { createHash } from 'node:crypto'

import { concat, hex } from './advice.ts'
import { maxUsageCharge } from './offer.ts'
import { advOutcome, certChainProblem, noteDepositRelease, noteDisclosure, openRequest, requestMessage, takeReceipt, type Ctx, type ImageTerms } from './ctx.ts'
import {
  errorHeadPrefixProblem, refusalProblem, NO_ERROR, REFUSED_STREAM,
  FLAG, FRAME, FrameReader, chatPath, checkPiWinParams, decodeBlock, frame, frameHeader,
  requestBlock, requestStream, splitBody, type RxFrame, type WinSource,
} from './h2.ts'
import { checkPiC3SParams, serverTailEpoch } from './params.ts'

export type H2Ctx = Ctx

/** One record this client sent after the handshake. */
interface OutRec {
  seq: number
  wire: Uint8Array
  plain: Uint8Array
  pub: [number, number][]
}

interface Desc {
  plain: Uint8Array
  pub: [number, number][]
}

/** The request in flight. */
interface Cur {
  n: number
  stream: number
  model: string
  tStart: number
  /** Server application-data records we had received when we sent it. */
  recvAtSend: number
  /** Stream offset of the first frame on the request's stream. */
  firstFrameOff?: number
  seqs: number[]
  dataLens: number[]
  upto: number
  streamCredit: number
  released: boolean
  /** The node lost the provider's connection (`upstream_lost`), and every record received before that is read. */
  lost?: boolean
  /** We sent a `release` for it: from here it may reach the provider. */
  releaseSent?: boolean
  tReleased?: number
  tFirstData?: number
  status?: number
  head?: { off: number; raw: Uint8Array }
  parts: { off: number; data: Uint8Array }[]
  ended: boolean
  reset?: number
  /**
   * The provider refused the stream without processing it (RFC 9113 §8.7):
   * RST_STREAM(REFUSED_STREAM) on it, or GOAWAY(NO_ERROR) below it, before
   * any response on it; `start` and `end` are the stream offsets of that frame.
   */
  refusal?: { kind: 'rst_stream' | 'goaway'; start: number; end: number; last?: number }
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))
const u32 = (b: Uint8Array, i = 0) => ((b[i]! << 24) | (b[i + 1]! << 16) | (b[i + 2]! << 8) | b[i + 3]!) >>> 0

export class H2Conn {
  readonly s: any
  readonly ctx: H2Ctx
  readonly reader = new FrameReader()
  /** Encrypted server records of the handshake flight. */
  hsCipher = 0
  private curAbs = -1
  /** Inner plaintext (with type byte and padding) of post-handshake server records, by index. */
  private plain = new Map<number, Uint8Array>()
  private out = new Map<number, OutRec>()
  private nextSeq = 0
  private pendingDesc: Desc | undefined
  private tx: Promise<void> = Promise.resolve()
  private failRej!: (e: Error) => void
  readonly failP: Promise<never>
  // The provider's settings and our send credit.
  gotSettings = false
  initialWindow = 65535
  connCredit = 65535
  private unackedSettings = 0
  /** A SETTINGS ACK was written (the sidecar exempts only the connection's first inside a request). */
  private settingsAckSent = false
  /** SETTINGS ACKs held until the open request's body is released. */
  private acksAfterRelease = 0
  private requestOpen = false
  goaway = false
  /** The last-stream-id of the provider's GOAWAY: a stream above it is not processed (RFC 9113 §6.8). */
  goawayLast: number | undefined
  cur: Cur | undefined
  proofs: any[] = []
  /** The last usage disclosure sent (the replay probe presents it again). */
  private lastDisclosure: any
  /** The provider's SETTINGS_HEADER_TABLE_SIZE (the last value it sent; null: never, the default 4096). */
  tableSize: number | null = null
  private settingsSeenSent = false

  constructor(s: any, ctx: H2Ctx) {
    this.s = s
    this.ctx = ctx
    this.failP = new Promise<never>((_, rej) => (this.failRej = rej))
    this.failP.catch(() => {})
  }

  // --- hooks called by the driver's TLS callbacks -------------------------

  /** A record the TLS client wrote (the driver relays it). */
  onWrite(record: Uint8Array): void {
    const d = this.pendingDesc
    if (!d) return // handshake records
    this.pendingDesc = undefined
    const seq = this.nextSeq++
    this.out.set(seq, { seq, wire: record, plain: d.plain, pub: d.pub })
    this.lastSeq = seq
  }
  private lastSeq = -1

  /** Every record the TLS client read (before it is processed). */
  onRead(ctx: any): void {
    if (ctx?.type !== 'ciphertext') return
    if (!this.s.postHandshake) {
      this.hsCipher++
      return
    }
    this.curAbs = this.hsCipher + this.s.serverPost.length
    if (ctx.plaintext) this.plain.set(this.curAbs, ctx.plaintext)
  }

  /** Decrypted application data of the record `onRead` just announced. */
  onData(content: Uint8Array): void {
    try {
      for (const f of this.reader.push(content, this.curAbs)) this.onFrame(f)
    } catch (e) {
      this.failRej(e as Error)
    }
  }

  onControl(m: any): void {
    // Only for what we released: an early one would mark an unreleased
    // request as one that may have reached the provider.
    if (m.type === 'body_released' && this.cur && m.n === this.cur.n && this.cur.releaseSent) {
      this.cur.released = true
      this.cur.tReleased = Date.now()
      this.flushHeldAcks()
    }
    // No more of the response will come. The records already here are read
    // first: they may complete it. A notice only; nothing is settled by it.
    if (m.type === 'upstream_lost' && this.cur && m.n === this.cur.n) {
      const cur = this.cur
      void this.drained().then(() => (cur.lost = true))
    }
  }

  /** Send `k` SETTINGS ACKs. */
  private ackSettings(k: number): void {
    for (; k > 0; k--) {
      this.settingsAckSent = true
      void this.sendCtl('settings_ack', new Uint8Array(0))
    }
  }

  /** The SETTINGS ACKs held while a request's records were written. */
  private flushHeldAcks(): void {
    const k = this.acksAfterRelease
    this.acksAfterRelease = 0
    this.ackSettings(k)
  }

  /** §12.6: the provider's HEADER_TABLE_SIZE so far; before the first request and whenever a later SETTINGS carries it. */
  sendSettingsSeen(): void {
    this.settingsSeenSent = true
    this.sendOrdered({ type: 'settings_seen', header_table_size: this.tableSize })
  }

  private onFrame(f: RxFrame): void {
    const cur = this.cur
    if (cur && f.stream === cur.stream && cur.firstFrameOff === undefined) cur.firstFrameOff = f.off
    switch (f.type) {
      case FRAME.SETTINGS: {
        if (f.flags & FLAG.ACK) break
        let carried = false
        for (let i = 0; i + 6 <= f.payload.length; i += 6) {
          const id = (f.payload[i]! << 8) | f.payload[i + 1]!
          const v = u32(f.payload, i + 2)
          if (id === 4) {
            // RFC 9113 §6.9.2: a change applies to the open stream's window too.
            if (cur) cur.streamCredit += v - this.initialWindow
            this.initialWindow = v
          }
          if (id === 1) {
            this.tableSize = v
            carried = true
          }
        }
        this.gotSettings = true
        this.updateRelease()
        this.ctx.log({ ev: 'h2_settings', initial_window: this.initialWindow, header_table_size: this.tableSize })
        if (carried && this.settingsSeenSent) this.sendSettingsSeen()
        // The connection's first SETTINGS is acknowledged with the next
        // request's records (one π_WIN for both; the sidecar exempts that
        // one). A later one is acknowledged at once while no request is open,
        // else once the open request's body is released: a control record
        // inside a request marks it (a later provider close counts against
        // the client).
        if (this.requestOpen) {
          if (cur?.released) this.ackSettings(1)
          else this.acksAfterRelease++
        } else if (!this.settingsAckSent && this.unackedSettings === 0) {
          this.unackedSettings = 1
        } else {
          this.ackSettings(this.unackedSettings + 1)
          this.unackedSettings = 0
        }
        break
      }
      case FRAME.PING:
        // RFC 9113 §6.7: stream 0 and 8 bytes, else a connection error.
        if (f.stream !== 0 || f.payload.length !== 8) throw new Error(`h2: a PING on stream ${f.stream} with ${f.payload.length} bytes (RFC 9113 §6.7)`)
        if (!(f.flags & FLAG.ACK)) void this.sendCtl('ping_ack', f.payload)
        break
      case FRAME.WINDOW_UPDATE: {
        const inc = u32(f.payload) & 0x7fffffff
        if (f.stream === 0) this.connCredit += inc
        else if (cur && f.stream === cur.stream) cur.streamCredit += inc
        this.updateRelease()
        break
      }
      case FRAME.GOAWAY: {
        this.goaway = true
        let code: number | undefined
        if (f.payload.length >= 8) {
          const last = u32(f.payload) & 0x7fffffff
          code = u32(f.payload, 4)
          this.goawayLast = Math.min(this.goawayLast ?? last, last)
          // A graceful GOAWAY below the request's stream, before any response on it: disclosable.
          if (cur && last < cur.stream && code === NO_ERROR && cur.status === undefined && !cur.refusal) {
            cur.refusal = { kind: 'goaway', start: f.off, end: f.off + 9 + f.payload.length, last }
          }
        }
        this.ctx.log({ ev: 'h2_goaway', last_stream: this.goawayLast, code })
        break
      }
      case FRAME.RST_STREAM:
        if (cur && f.stream === cur.stream && f.payload.length === 4) {
          cur.reset = u32(f.payload)
          if (cur.reset === REFUSED_STREAM && cur.status === undefined && !cur.refusal) {
            cur.refusal = { kind: 'rst_stream', start: f.off, end: f.off + 9 + f.payload.length }
          }
        }
        break
      case FRAME.HEADERS: {
        if (!cur || f.stream !== cur.stream) break // the probe stream's answer, if any
        if (!(f.flags & FLAG.END_HEADERS) || f.flags & (FLAG.PADDED | FLAG.PRIORITY)) {
          throw new Error('h2: a response HEADERS frame with CONTINUATION, padding or priority')
        }
        const status = decodeBlock(f.payload).find(([n]) => n === ':status')?.[1]
        if (status !== undefined && (cur.status === undefined || cur.status < 200)) {
          cur.status = Number(status)
          cur.head = { off: f.off, raw: concat(frameHeader(f.payload.length, f.type, f.flags, f.stream), f.payload) }
        }
        if (f.flags & FLAG.END_STREAM) cur.ended = true
        break
      }
      case FRAME.DATA:
        if (!cur || f.stream !== cur.stream) break
        if (f.flags & FLAG.PADDED) throw new Error('h2: a padded DATA frame')
        if (!cur.tFirstData) cur.tFirstData = Date.now()
        cur.parts.push({ off: f.off + 9, data: f.payload })
        if (f.flags & FLAG.END_STREAM) cur.ended = true
        break
      default:
        break
    }
  }

  // --- sending --------------------------------------------------------------

  /** One record: `content` is one frame; the inner plaintext adds the type byte. */
  private sendRecord(content: Uint8Array, pub: [number, number][], ctl?: string, rawInner?: Uint8Array): Promise<number> {
    const plain = rawInner ?? concat(content, Uint8Array.from([0x17]))
    const p = this.tx.then(async () => {
      if (ctl) this.s.sendText({ type: 'ctl', frame: ctl })
      this.pendingDesc = { plain, pub }
      await this.s.tls.writeInner(plain)
      return this.lastSeq
    })
    this.tx = p.then(() => {}, (e) => this.failRej(e))
    return p
  }

  /**
   * A text frame in order with the records: a `ctl` must be directly
   * followed by its record, so nothing may be sent while one is sealed.
   */
  private sendOrdered(obj: unknown): void {
    this.tx = this.tx.then(() => this.s.sendText(obj)).then(() => {}, (e) => this.failRej(e))
  }

  private sendCtl(name: string, payload: Uint8Array): Promise<number> {
    const f =
      name === 'settings_ack' ? frame(FRAME.SETTINGS, FLAG.ACK, 0)
      : name === 'ping_ack' ? frame(FRAME.PING, FLAG.ACK, 0, payload)
      : frame(FRAME.WINDOW_UPDATE, 0, 0, payload)
    // The frame header and the final type byte are public; a PING's opaque
    // payload is the provider's and stays out of the proof.
    return this.sendRecord(f, [[0, 9], [f.length, f.length + 1]], name)
  }

  /**
   * The `bad-tag-ctl` attack: on a connection that carried no request, the
   * first SETTINGS ACK (which the sidecar exempts from the risky control
   * records) goes out with one bit of its GCM tag flipped (π_WIN proves the
   * ciphertext, not the tag). The provider rejects it (bad_record_mac) and
   * closes at once: the `closed` frame must say `after_client_frames`, so the
   * close is not the provider ending an open, idle connection (§12.10 row 5).
   */
  private async badTagCtl(): Promise<any> {
    const { s } = this
    this.settingsAckSent = true
    this.unackedSettings = 0
    this.tx = this.tx.then(() => {
      s.tamperNext = (r: Uint8Array) => {
        const t = r.slice()
        t[t.length - 1] ^= 0x01
        return t
      }
    })
    await this.sendCtl('settings_ack', new Uint8Array(0))
    const t0 = Date.now()
    // The provider's alert breaks our TLS stack too: wait for the node's last frame regardless.
    while (s.closedReason === undefined && !s.peerError && Date.now() - t0 < 60000) await sleep(20)
    const ended = s.closedReason !== undefined || !!s.peerError
    return {
      adv: 'bad-tag-ctl',
      withheld: ended,
      reason: ended ? 'the connection ended' : 'the connection did not end',
      closed: { reason: s.closedReason ?? null, after_client_frames: s.closedAfterClientFrames === true },
      peer_error: s.peerError ? String(s.peerError.reason ?? '') : undefined,
      ms: Date.now() - t0,
    }
  }

  /** The `rst-before-final` attack: never release the request's last record. */
  private releaseCap: number | undefined

  /** The provider's GOAWAY excludes `cur`'s stream (RFC 9113 §6.8: it was not and will not be processed). */
  private goawayBeyond(cur: Cur): boolean {
    return this.goawayLast !== undefined && cur.stream > this.goawayLast
  }

  /** Release as many of the request's records as the provider's windows allow. */
  private updateRelease(): void {
    const cur = this.cur
    if (!cur || cur.dataLens.length === 0) return
    // A stream above the GOAWAY's last-stream-id will not be processed: none of it is released.
    if (this.goawayBeyond(cur)) return
    const credit = Math.min(cur.streamCredit, this.connCredit)
    let upto = 1
    let sum = 0
    for (const len of cur.dataLens) {
      if (sum + len > credit) break
      sum += len
      upto++
    }
    if (this.releaseCap !== undefined) upto = Math.min(upto, this.releaseCap)
    if (upto > cur.upto) {
      cur.upto = upto
      cur.releaseSent = true
      this.sendOrdered({ type: 'release', n: cur.n, upto })
    }
  }

  // --- the proof pump for our own records -----------------------------------

  /** Prove every batch of our records the node asks for, in order. */
  async proofPump(): Promise<void> {
    for (;;) {
      const m = await this.s.bus.wait('zk_params:pi_win:records')
      try {
        if (this.withholdProofs) continue
        await this.proveRecords(m)
      } catch (e) {
        this.failRej(e as Error)
        return
      }
    }
  }

  private source(seq: number): WinSource | undefined {
    const r = this.out.get(seq)
    return r && { ct: r.wire.subarray(5, r.wire.length - 16), plain: r.plain, pub: r.pub }
  }

  private async proveRecords(m: any): Promise<void> {
    const first = m.first_seq
    const count = m.count
    // The node's count is bounded before anything is sized by it (the SDK and the browser client use the same bound).
    if (!Number.isSafeInteger(first) || !Number.isSafeInteger(count) || first < 0 || count < 1 || count > 4096) throw new Error('π_WIN: malformed batch')
    const covered = Array.from({ length: count }, (_, i) => first + i)
    let shape = { windows: m.params?.PiWin?.windows?.length ?? 0, ctBytes: 0 }
    if (!this.advActive) {
      shape = checkPiWinParams(m.params, {
        anchor: this.s.ap.h1,
        lookup: (seq) => (seq >= first && seq < first + count ? this.source(seq) : undefined),
        covered,
      })
    }
    const t = Date.now()
    await this.s.proof('pi_win', 'prove', m.params, { Secret: Array.from(this.s.ap.clientAp1) })
    const z = this.s.zkTimes.pi_win
    this.proofs.push({ proof: 'pi_win', purpose: 'records', n: this.cur?.n ?? 0, records: count, ...shape, ms: Date.now() - t, inner_ms: z?.inner_ms, bytes_sent: z?.bytes_sent, bytes_recv: z?.bytes_recv })
    this.ctx.log({ ev: 'pi_win_ok', first_seq: first, count, windows: shape.windows })
    for (const seq of covered) {
      // Kept only while the request is unsettled (the attestation hashes them).
      if (!this.cur?.seqs.includes(seq)) this.out.delete(seq)
    }
  }
  advActive = false
  /** The `no-proof` attack: the node's `zk_params` for our records go unanswered. */
  withholdProofs = false

  // --- waiting ----------------------------------------------------------------

  private async until(pred: () => boolean, what: string, ms: number): Promise<void> {
    const t0 = Date.now()
    while (!pred()) {
      if (Date.now() - t0 > ms) throw new Error(`timeout waiting for ${what}`)
      await Promise.race([sleep(3), this.s.errP, this.failP])
    }
  }

  /** The next control frame of `type` (or of any of several: the frame's `type` tells which). */
  private wait(type: string | string[], ms: number): Promise<any> {
    return this.s.waitT(type, ms, this.failP)
  }

  /** Every received byte decrypted and parsed. */
  private async drained(): Promise<void> {
    for (let i = 0; i < 400; i++) {
      const c = this.s.flushChain
      await c
      if (c === this.s.flushChain) return
    }
  }

  private recvCount(): number {
    return this.hsCipher + this.s.serverPost.length
  }

  // --- one request ------------------------------------------------------------

  /** Wait for the provider's SETTINGS (its stream window), then the connection is ready. */
  async open(): Promise<void> {
    await this.until(() => this.gotSettings, "the provider's SETTINGS", 15000)
  }

  async request(n: number): Promise<any> {
    const { ctx, s } = this
    const b = ctx.buildBody(n)
    const adv = ctx.adv && ctx.adv.at === n ? ctx.adv.mode : undefined
    if (adv) this.advActive = true
    if (adv === 'no-proof') this.withholdProofs = true
    // No request at all: the attack is on the unused connection.
    if (adv === 'bad-tag-ctl') return await this.badTagCtl()
    const stream = requestStream(n)
    // A GOAWAY that already leaves the stream out (RFC 9113 §6.8): the
    // request is not sent here. It was not processed and may run on a new
    // connection; nothing of it was accepted, so nothing is charged. (A
    // GOAWAY that arrives after the `request` was sent, before or after
    // `request_ok`, is disclosed as a refusal, §5.4.1.)
    if (this.goawayLast !== undefined && stream > this.goawayLast) {
      throw new Error(`the provider's GOAWAY (last stream ${this.goawayLast}) excludes stream ${stream}: request ${n} not sent (not processed; it may run on a new connection)`)
    }
    const host: string = ctx.offer.upstream_host
    const path = adv === 'path' ? ctx.adv!.path! : b.image ? b.image.path : chatPath(ctx.offer.head_template)
    const suffixLen = b.suffix.length

    // The records of the request: HEADERS, then DATA frames.
    type Plan = { content: Uint8Array; pub: [number, number][]; raw?: Uint8Array; data: number }
    const plan: Plan[] = []
    const headers = frame(FRAME.HEADERS, FLAG.END_HEADERS, stream, requestBlock(host, path))
    plan.push({ content: headers, pub: [[0, headers.length + 1]], data: -1 })
    const parts = splitBody(b.body, suffixLen, ctx.chunk)
    const dataRec = (part: Uint8Array, last: boolean): Plan => {
      const f = frame(FRAME.DATA, last ? FLAG.END_STREAM : 0, stream, part)
      const pub: [number, number][] = [[0, 9], [f.length - (last ? suffixLen : 0), f.length + 1]]
      return { content: f, pub, data: part.length }
    }
    if (adv === 'hidden-headers') {
      // (a) A HEADERS frame for another stream inside what the node takes for
      // a DATA record: a short DATA frame, then the hidden frame.
      const hidden = frame(FRAME.HEADERS, FLAG.END_HEADERS | FLAG.END_STREAM, stream + 2, hiddenBlock(host, ctx.h2!.probe_path))
      const first = parts.length > 1 ? parts[0]! : b.body.subarray(0, b.body.length - suffixLen)
      const rest = parts.length > 1 ? parts.slice(1) : [b.body.subarray(b.body.length - suffixLen)]
      const content = concat(frame(FRAME.DATA, 0, stream, first), hidden)
      plan.push({ content, pub: [], data: content.length - 9 })
      rest.forEach((p, i) => plan.push(dataRec(p, i === rest.length - 1)))
    } else if (adv === 'padding') {
      // (b) Record A claims the DATA length the node derives from its size
      // but carries `d` bytes less, then the type byte and `d` bytes of TLS
      // padding. The provider would take the first `d` bytes of record B as
      // the rest of that frame, and find a hidden HEADERS frame behind them.
      const d = 16
      const privLen = b.body.length - suffixLen
      const aLen = Math.max(d + 1, Math.min(privLen, 200))
      const a = concat(frameHeader(aLen, FRAME.DATA, 0, stream), b.body.subarray(0, aLen - d))
      const rawA = concat(a, Uint8Array.from([0x17]), new Uint8Array(d))
      const hidden = frame(FRAME.HEADERS, FLAG.END_HEADERS | FLAG.END_STREAM, stream + 2, hiddenBlock(host, ctx.h2!.probe_path))
      const tail = frame(FRAME.DATA, FLAG.END_STREAM, stream, b.body.subarray(aLen - d))
      const bLen = d + hidden.length + tail.length - 9
      const bContent = concat(frameHeader(bLen, FRAME.DATA, FLAG.END_STREAM, stream), new Uint8Array(d - 9).fill(0x20), hidden, tail)
      plan.push({ content: a, raw: rawA, pub: [], data: aLen })
      plan.push({ content: bContent, pub: [], data: bLen })
    } else {
      parts.forEach((p, i) => plan.push(dataRec(p, i === parts.length - 1)))
    }
    const bodyLen = plan.reduce((sum, p) => sum + Math.max(p.data, 0), 0)

    const cur: Cur = {
      n, stream, model: b.model, tStart: Date.now(), recvAtSend: this.recvCount(), seqs: [], dataLens: [],
      upto: 0, streamCredit: this.initialWindow, released: false, parts: [], ended: false,
    }
    this.cur = cur
    const bytes0 = s.allBytes()
    const proofs0 = this.proofs.length

    if (adv === 'early-record') {
      // A record of a request the node has not accepted: a protocol error, the connection ends.
      await this.sendRecord(plan[0]!.content, plan[0]!.pub)
      await this.wait('error', 15000)
      throw new Error('the node answered a record with no request open with no error')
    }
    if (adv === 'ctl-flood') {
      // Control records with no request, one at a time (each is proven and
      // written): the one past the connection's allowance ends it.
      for (let i = 0; i < 48; i++) {
        await this.sendCtl('ping_ack', new Uint8Array(8))
        await this.until(() => this.out.size === 0, 'a control record to be proven', 30000)
      }
      await this.wait('error', 15000)
      throw new Error('the node took 48 control records on one connection')
    }
    if (adv === 'ctl-between') {
      // An unsolicited SETTINGS ACK (a connection error for common servers)
      // with no request open, written before the next `request`; the
      // request's records follow at once. The provider's GOAWAY and close may
      // land inside the request's interval: no answer to it.
      await this.sendCtl('settings_ack', new Uint8Array(0))
      await this.until(() => this.out.size === 0, 'the control record to be proven', 30000)
    }
    // `request`, then its answer; only then the records (§12.4). A refused
    // request leaves the connection READY and its number unused.
    const { ok, refused, reserved } = await openRequest(s, ctx, n, b, bodyLen, ctx.refuseFirst && n === 1, (o) => this.sendOrdered(o), (t, ms) => this.wait(t, ms))
    if (ok.stream !== stream) throw new Error('request_ok names another stream')
    if (!adv && ok.suffix !== b.canonicalSuffix) throw new Error('node expects a different pinned suffix than ours')
    // Any SETTINGS acknowledgement and the records go as one π_WIN batch.
    this.requestOpen = true
    this.ackSettings(this.unackedSettings)
    this.unackedSettings = 0
    if (adv === 'ctl-headers') {
      // A record declared as a PING ACK (inner length 18) whose content is a
      // HEADERS frame for the next stream naming the credential by index: the
      // frame header is proven, so the proof fails and nothing is written.
      const hidden = frame(FRAME.HEADERS, FLAG.END_HEADERS | FLAG.END_STREAM, stream + 2, Uint8Array.from([0x82, 0x87, 0x84, 0xbe, 0x40, 0x01, 0x78, 0x00]))
      await this.sendRecord(hidden, [], 'ping_ack')
    }
    if (adv === 'rst-before-final') this.releaseCap = plan.length - 1
    if (adv === 'hold-body') {
      // Only the HEADERS is released; an unsolicited SETTINGS ACK goes out
      // right behind it, and the proven body is held back.
      this.releaseCap = 1
      cur.seqs.push(await this.sendRecord(plan[0]!.content, plan[0]!.pub, undefined, plan[0]!.raw))
      await this.sendCtl('settings_ack', new Uint8Array(0))
      for (const p of plan.slice(1)) cur.seqs.push(await this.sendRecord(p.content, p.pub, undefined, p.raw))
      cur.dataLens = plan.slice(1).map((p) => p.data)
      this.updateRelease()
      // The provider answers the stray acknowledgement or gives up on the
      // body (the node then waits 60 s for a refusal to be disclosed); a
      // provider that does neither is left by a release the node refuses.
      // Either way the request must end as an abandoned one.
      const t0 = Date.now()
      while (!s.peerError && s.closedReason === undefined && !s.closedEarly && Date.now() - t0 < 45000) await sleep(100)
      if (!s.closedEarly) {
        cur.releaseSent = true
        this.sendOrdered({ type: 'release', n: cur.n, upto: 1 << 30 })
      }
      await this.until(() => !!s.peerError || s.closedReason !== undefined, 'the connection to end', 90000)
      throw new Error(`refused: ${String(s.peerError?.reason ?? s.closedReason ?? '')}`)
    }
    if (adv === 'bad-tag') {
      // The HEADERS record goes out with one bit of its GCM tag flipped (π_WIN
      // proves the record's ciphertext, not its tag), the proven body is held
      // back. The provider must reject the record (RFC 8446 §5.2,
      // bad_record_mac) and close: its alert counts as response bytes, but it
      // is no answer to the request, and nothing of it can be disclosed. The
      // request must end as an abandoned one, never as the provider's refusal.
      this.releaseCap = 1
      this.tx = this.tx.then(() => {
        s.tamperNext = (r: Uint8Array) => {
          const t = r.slice()
          t[t.length - 1] ^= 0x01
          return t
        }
      })
      for (const p of plan) cur.seqs.push(await this.sendRecord(p.content, p.pub, undefined, p.raw))
      cur.dataLens = plan.slice(1).map((p) => p.data)
      this.updateRelease()
      await this.until(() => !!s.peerError || s.closedReason !== undefined, 'the connection to end', 150000).catch(() => {})
      throw new Error(`refused: ${String(s.peerError?.reason ?? s.closedReason ?? 'not ended')}`)
    }
    for (const p of plan) cur.seqs.push(await this.sendRecord(p.content, p.pub, undefined, p.raw))
    cur.dataLens = plan.slice(1).map((p) => p.data)
    this.updateRelease()
    ctx.log({ ev: 'h2_request_sent', n, records: plan.length, body_len: bodyLen })
    if (adv?.startsWith('rst-')) return await this.cancelAndReuse(adv, cur, b, bodyLen)

    if (adv === 'replay-usage') return await this.replayUsage(cur)
    if (adv?.startsWith('refusal-')) return await this.forgeRefusal(adv, cur)
    if (adv === 'no-proof') {
      // The records are never proven: the node must hold them all, so the
      // provider sees nothing of the request and answers nothing.
      const t0 = Date.now()
      while (!s.peerError && !cur.released && Date.now() - t0 < 20_000) await sleep(20)
      const withheld = !cur.released && cur.parts.length === 0 && cur.status === undefined
      return { adv: 'no-proof', withheld, body_released: cur.released, response_frames: cur.parts.length, status: cur.status ?? null }
    }

    // Released (in steps, as the provider's window opens) or refused early.
    const errored = () => (cur.status ?? 0) >= 400
    const beyond = () => this.goawayBeyond(cur)
    await this.until(() => cur.released || errored() || cur.reset !== undefined || beyond(), `body_released for request ${n}`, 180000)
    await this.until(() => cur.ended || cur.reset !== undefined || errored() || beyond() || cur.lost === true, `the response to request ${n}`, 600000)
    // A stream the provider refused without processing it (RFC 9113 §8.7):
    // the refusal is disclosed and settled like a 429 (§12.10); the request
    // may run again on another connection.
    let refusalReceipt: any
    if (cur.refusal && !errored()) {
      noteDisclosure(s, n, { kind: 'refusal' })
      refusalReceipt = await this.settleRefusal(cur, reserved)
    }
    // An error head the provider sent before it reset the stream (RFC 9113
    // §8.1: a server that answers before the request is complete resets it
    // with NO_ERROR) is still disclosed and settled by its status.
    if (refusalReceipt) {
      // nothing more on this stream
    } else if (cur.reset !== undefined && !errored()) throw new Error(`the provider reset stream ${stream} (code ${cur.reset})`)
    if (!refusalReceipt && beyond() && !errored() && !cur.ended) {
      throw new Error(`the provider's GOAWAY (last stream ${this.goawayLast}) excludes stream ${stream}${cur.upto > 0 ? '' : ' (nothing released)'}`)
    }
    if (cur.lost && !cur.ended && !refusalReceipt && !errored()) {
      throw new Error(`the provider's connection was lost before the response to request ${n} was complete: nothing to disclose`)
    }
    const status = cur.status ?? 0
    let receipt: any
    let ownUsage: any
    let text = ''
    let imageOut: any
    if (refusalReceipt) {
      receipt = refusalReceipt
      console.log(`[client ${s.label}] request ${n}: refused by the provider (${cur.refusal!.kind}), settled cost_msats=${receipt.cost_msats}; it may run again elsewhere`)
    } else if (b.image && ((status >= 200 && status < 300) || (ctx.acceptAny && status > 0))) {
      await this.until(() => cur.ended || cur.lost === true, 'the end of the stream', 600000)
      noteDisclosure(s, n, { kind: 'images', imagesMsat: b.image.msatPerImage * b.image.count })
      receipt = await this.settleAccept(cur)
      imageOut = this.imageResult(cur, b.image)
    } else if (status >= 200 && status < 300) {
      await this.until(() => cur.ended, 'the end of the stream', 600000)
      ;({ receipt, ownUsage, text } = await this.settleUsage(cur))
    } else if (status >= 400) {
      // The error body is short; give it a moment for the evidence, no more.
      await Promise.race([this.until(() => cur.ended || cur.reset !== undefined, 'the error body', 3000).catch(() => {}), sleep(3000)])
      noteDisclosure(s, n, { kind: 'error_head', status, imagesMsat: b.image ? b.image.msatPerImage * b.image.count : undefined })
      receipt = await this.settleErrorHead(cur)
      text = Buffer.from(concat(...cur.parts.map((p) => p.data))).toString('utf8')
      console.log(`[client ${s.label}] request ${n}: upstream error ${status}: ${ctx.shown(text, 200)}`)
    } else {
      throw new Error(`request ${n}: status ${status} is neither a success nor a disclosable error`)
    }
    ctx.checkReceipt?.(receipt, { n, http: '2', model: b.model, status, usage: ownUsage?.usage, image: b.image, first: !s.settledOnce, reserved, refusal: refusalReceipt ? cur.refusal!.kind : undefined, released: cur.released })
    const tEnd = Date.now()
    noteDepositRelease(s, ctx, receipt, n)

    // The request is settled: its records and its part of the stream go.
    this.connCredit -= bodyLen
    for (const seq of cur.seqs) this.out.delete(seq)
    this.reader.dropBefore(this.reader.total)
    this.plain.clear()
    this.cur = undefined
    this.requestOpen = false
    this.flushHeldAcks()

    const bytes1 = s.allBytes()
    const delta: Record<string, number> = {}
    for (const k of Object.keys(bytes1)) delta[k] = (bytes1 as any)[k] - ((bytes0 as any)[k] ?? 0)
    ctx.writePrivate(`${s.runDir}/response-${n}.txt`, text)
    ctx.writePrivate(`${s.runDir}/receipt-${n}.json`, JSON.stringify(receipt, null, 2))
    return {
      n,
      http: '2',
      stream,
      model: b.model,
      refused_first: refused,
      ...(refusalReceipt ? { refusal: cur.refusal!.kind } : {}),
      ...(b.image ? { kind: 'images', variant: b.image.variant, count: b.image.count, ...imageOut } : {}),
      status,
      body_len: bodyLen,
      records: plan.length,
      reported_model: ownUsage?.model,
      usage: ownUsage?.usage && { prompt_tokens: ownUsage.usage.prompt_tokens, completion_tokens: ownUsage.usage.completion_tokens },
      receipt_sig_ok: receipt.unsigned ? false : true,
      cost_msats: receipt.cost_msats,
      reserved_msats: receipt.reserved_msats,
      balance_msats: receipt.balance_msats,
      released_ms: cur.tReleased ? cur.tReleased - cur.tStart : undefined,
      ttft_ms: cur.tFirstData ? cur.tFirstData - cur.tStart : undefined,
      total_ms: tEnd - cur.tStart,
      at: { start: cur.tStart, released: cur.tReleased, first_data: cur.tFirstData },
      proofs: this.proofs.slice(proofs0),
      bytes: delta,
    }
  }

  /**
   * The cancel-and-reuse attacks (PROTOCOL-V3.md §5.5): request n is
   * force-stopped with RST_STREAM and a later request is to ride on the
   * credential entry without a `request` the node bills. Each must be
   * refused; the money outcome is the gate's.
   */
  private async cancelAndReuse(adv: string, cur: Cur, b: ReturnType<Ctx['buildBody']>, bodyLen: number): Promise<any> {
    const { s, ctx } = this
    const rst = () => this.sendRecord(frame(FRAME.RST_STREAM, 0, cur.stream, Uint8Array.from([0, 0, 0, 8])), [[0, 9], [13, 14]], 'rst_stream')
    const next = () => this.sendOrdered(requestMessage(ctx, cur.n + 1, b, bodyLen))
    if (adv === 'rst-before-final') {
      // The provider has HEADERS and all DATA but the last (no END_STREAM).
      await sleep(1500)
      if (cur.released) throw new Error('body_released although the last record was never released')
      await rst()
      await sleep(1500)
      next()
    } else {
      await this.until(() => cur.released, `body_released for request ${cur.n}`, 60000)
      await rst()
      await sleep(1500)
      if (adv === 'rst-after-release') next()
      else {
        // A HEADERS record with no `request`: the next stream, or the same one again.
        const stream = adv === 'rst-reuse' ? cur.stream + 2 : cur.stream
        const headers = frame(FRAME.HEADERS, FLAG.END_HEADERS, stream, requestBlock(ctx.offer.upstream_host, chatPath(ctx.offer.head_template)))
        await this.sendRecord(headers, [[0, headers.length + 1]])
      }
    }
    await this.until(() => !!s.peerError, 'the peer to refuse', 30000)
    throw new Error(`refused: ${String(s.peerError?.reason ?? '')}`)
  }

  // --- disclosures ------------------------------------------------------------

  /**
   * The usage disclosure of a finished stream (A.6): R runs from the usage
   * event (its DATA frame header, or the line feed before it inside a frame)
   * to the last server byte received.
   */
  private usageDisclosure(cur: Cur): { r: Uint8Array; tailLens: number[]; serverRecords: number; ownUsage: any; text: string } {
    if (!this.reader.atBoundary()) throw new Error('the received stream does not end at a frame boundary')
    const text = Buffer.from(concat(...cur.parts.map((p) => p.data))).toString('latin1')
    const done = 'data: [DONE]\n\n'
    if (!text.endsWith(done)) throw new Error('the stream does not end with data: [DONE]')
    const before = text.slice(0, text.length - done.length)
    const at = before.lastIndexOf('\n\ndata: ', before.length - 3)
    const evStart = at >= 0 ? at + 2 : 0
    if (!before.startsWith('data: ', evStart) || !before.endsWith('\n\n')) throw new Error('no usage event before data: [DONE]')
    const ownUsage: any = parseUsageEvent(Buffer.from(before.slice(evStart + 6, before.length - 2), 'latin1').toString('utf8'))
    const notUsage = usageEventProblem(ownUsage)
    if (notUsage) {
      throw new Error(`the last event before data: [DONE] is not a usage event (${notUsage})`)
    }
    // Where the event starts in the received stream.
    let acc = 0
    let start = -1
    for (const p of cur.parts) {
      if (evStart < acc + p.data.length) {
        const within = evStart - acc
        start = within === 0 ? p.off - 9 : p.off + within - 1
        break
      }
      acc += p.data.length
    }
    if (start < 0) throw new Error('usage event not found in the received frames')
    const r = this.reader.slice(start, this.reader.total)
    const first = this.reader.recordAt(start)
    const recs = this.reader.records.filter((x) => x.abs >= first.abs)
    for (let i = 1; i < recs.length; i++) {
      if (recs[i]!.abs !== recs[i - 1]!.abs + 1) throw new Error('a record without response bytes sits inside the disclosed tail')
    }
    const serverRecords = this.recvCount()
    if (recs[recs.length - 1]!.abs !== serverRecords - 1) throw new Error('a record without response bytes follows the disclosed tail')
    return { r, tailLens: recs.map((x) => x.content.length + 1).reverse(), serverRecords, ownUsage, text: Buffer.from(text, 'latin1').toString('utf8') }
  }

  private async settleUsage(cur: Cur): Promise<{ receipt: any; ownUsage: any; text: string }> {
    const { s } = this
    for (let attempt = 0; ; attempt++) {
      await this.drained()
      const d = this.usageDisclosure(cur)
      const rates = this.ctx.offer?.price_list?.[cur.model]
      if (rates && d.ownUsage?.usage) noteDisclosure(s, cur.n, { kind: 'usage', usageMsat: maxUsageCharge(rates, d.ownUsage.usage) })
      const epoch = serverTailEpoch(s.serverPost, d.tailLens.length)
      const msg: any = { type: 'disclose', n: cur.n, r: hex(d.r), tail_lens: d.tailLens, skip: 0, server_records: d.serverRecords }
      if (epoch.keyUpdates > 0) {
        msg.key_updates = epoch.keyUpdates
        msg.epoch_start = epoch.epochStart
      }
      this.lastDisclosure = msg
      this.sendOrdered(msg)
      // One wait for either frame: a separate wait that lost would stay on
      // the bus and take the next request's frame.
      const m = await this.wait(['disclose_retry', 'attestation'], 60000)
      const next = m.type === 'disclose_retry' ? { retry: m } : { att: m }
      if ('retry' in next) {
        // More server records reached the node than we had parsed: catch up.
        if (attempt >= 20) throw new Error('the node keeps asking for a newer disclosure')
        const want = next.retry.server_records
        await this.until(() => this.recvCount() >= want, 'the server records the node counts', 15000)
        continue
      }
      const attJson = await this.checkAttestation(next.att, cur, d.serverRecords)
      const c3 = await this.wait('zk_params:pi_c3s:', 30000)
      checkPiC3SParams(c3.params, {
        h2: s.ap.h2,
        serverRecords: s.serverRecords.slice(0, d.serverRecords),
        r: d.r,
        skip: 0,
        keyUpdates: epoch.keyUpdates,
        epochBase: this.hsCipher + epoch.epochStart,
        trailing: 0,
        tailLens: d.tailLens,
      })
      const t = Date.now()
      await s.proof('pi_c3s', 'prove', c3.params, { Secret: Array.from(s.ap.serverAp0) })
      const z = s.zkTimes.pi_c3s
      this.proofs.push({ proof: 'pi_c3s', n: cur.n, r_len: d.r.length, records: d.tailLens.length, ms: Date.now() - t, inner_ms: z?.inner_ms, bytes_sent: z?.bytes_sent, bytes_recv: z?.bytes_recv })
      const receipt = await this.receipt(cur, attJson)
      const u = receipt.usage?.usage
      if (u?.prompt_tokens !== d.ownUsage.usage.prompt_tokens || u?.completion_tokens !== d.ownUsage.usage.completion_tokens) {
        throw new Error('receipt usage does not match our own plaintext')
      }
      if (receipt.model !== cur.model) throw new Error('receipt names another model than the request pinned')
      return { receipt, ownUsage: d.ownUsage, text: d.text }
    }
  }

  /**
   * A successful image response (A.13): `accept` names the server records we
   * have seen, the node closes the request's interval there, attests it and
   * settles at the flat price. Nothing is disclosed and nothing proven.
   */
  private async settleAccept(cur: Cur): Promise<any> {
    // Our own records must be proven first, as for an error head: a control
    // record sent meanwhile (a PING ACK) may still wait for its π_WIN.
    await this.drained()
    await this.until(() => [...this.out.keys()].every((seq) => cur.seqs.includes(seq)), 'our records to be proven', 60000)
    for (let attempt = 0; ; attempt++) {
      await this.drained()
      const serverRecords = this.recvCount()
      this.sendOrdered({ type: 'accept', n: cur.n, server_records: serverRecords })
      const m: any = await this.wait(['accept_retry', 'attestation'], 60000)
      const next = m.type === 'accept_retry' ? { retry: m } : { att: m }
      if ('retry' in next) {
        // More server records reached the node than we had parsed: catch up.
        if (attempt >= 20) throw new Error('the node keeps asking for a newer accept')
        const want = next.retry.server_records
        await this.until(() => this.recvCount() >= want, 'the server records the node counts', 15000)
        continue
      }
      const attJson = await this.checkAttestation(next.att, cur, serverRecords)
      const receipt = await this.receipt(cur, attJson)
      if (receipt.usage?.flat !== true) throw new Error('the settlement of an accepted image request is not flat')
      if (receipt.model !== cur.model) throw new Error('receipt names another model than the request pinned')
      return receipt
    }
  }

  /** The images of an accepted response: the body is the DATA payloads up to END_STREAM, one JSON object. */
  private imageResult(cur: Cur, image: ImageTerms): any {
    const { s, ctx } = this
    const bodyBytes = concat(...cur.parts.map((p) => p.data))
    const warnings: string[] = []
    let json: any = {}
    try {
      json = JSON.parse(Buffer.from(bodyBytes).toString('utf8'))
    } catch (e) {
      warnings.push(`response body is incomplete or not JSON: ${String(e)}`)
    }
    const images: string[] = image.responseShape === 'venice' ? json.images ?? [] : (json.data ?? []).map((d: any) => d.b64_json)
    if (images.length !== image.count) warnings.push(`${images.length} of ${image.count} images returned`)
    const files = images.map((b64, i) => {
      const f = `${s.runDir}/image-${cur.n}-${i}.webp`
      ctx.writePrivate(f, Buffer.from(b64, 'base64'))
      return f
    })
    for (const w of warnings) console.log(`[client ${s.label}] warning: ${w}`)
    console.log(`[client ${s.label}] request ${cur.n}: images ${images.length} of ${image.count} (${files.join(', ')}) response_bytes=${bodyBytes.length} frames=${cur.parts.length}`)
    return { images: images.length, files, response_bytes: bodyBytes.length, response_frames: cur.parts.length, warnings }
  }

  /**
   * The error head (§5.4): R runs from byte 0 of the record that holds the
   * response HEADERS frame to that frame's end; the frames before it in the
   * record may only be ones that carry nothing of ours.
   */
  private async settleErrorHead(cur: Cur): Promise<any> {
    const { s } = this
    await this.drained()
    // Our own records must be proven first (one π_WIN at a time).
    await this.until(() => [...this.out.keys()].every((seq) => cur.seqs.includes(seq)) && this.proofs.some((p) => p.proof === 'pi_win' && p.n === cur.n), 'our records to be proven', 60000)
    const frameHead = cur.head!
    const rec = this.reader.recordAt(frameHead.off)
    const prefix = this.reader.slice(rec.start, frameHead.off)
    const problem = errorHeadPrefixProblem(prefix, cur.stream)
    if (problem) throw new Error(`the error head cannot be disclosed: ${problem}`)
    const head = { off: rec.start, raw: concat(prefix, frameHead.raw) }
    if (prefix.length > 0) this.ctx.log({ ev: 'error_head_prefix', bytes: prefix.length })
    const postIdx = rec.abs - this.hsCipher
    let keyUpdates = 0
    let epochStart = 0
    for (let i = 0; i < postIdx; i++) {
      if (s.serverPost[i].keyUpdates > 0) {
        keyUpdates += s.serverPost[i].keyUpdates
        epochStart = i + 1
      }
    }
    const msg: any = { type: 'disclose_head', n: cur.n, record: rec.abs, r: hex(head.raw) }
    if (keyUpdates > 0) {
      msg.key_updates = keyUpdates
      msg.epoch_start = epochStart
    }
    this.sendOrdered(msg)
    const attJson = await this.checkAttestation(await this.wait('attestation', 60000), cur, undefined)
    const m = await this.wait('zk_params:pi_win:error_head', 30000)
    // The windows may touch only the head's bytes and each record's final type byte.
    const chunks = new Map<number, number>()
    let left = head.raw.length
    for (const x of this.reader.records.filter((x) => x.abs >= rec.abs)) {
      if (left <= 0) break
      const take = Math.min(left, x.content.length)
      chunks.set(x.abs, take)
      left -= take
    }
    const shape = checkPiWinParams(m.params, {
      anchor: s.ap.h2,
      keyUpdates,
      lookup: (seq) => {
        const abs = this.hsCipher + epochStart + seq
        const take = chunks.get(abs)
        const plain = this.plain.get(abs)
        const wire: Uint8Array | undefined = s.serverRecords[abs]
        if (take === undefined || !plain || !wire) return undefined
        return { ct: wire.subarray(0, wire.length - 16), plain, pub: [[0, take], [plain.length - 1, plain.length]] }
      },
      covered: [...chunks.keys()].map((abs) => abs - this.hsCipher - epochStart),
    })
    const t = Date.now()
    await s.proof('pi_win', 'prove', m.params, { Secret: Array.from(s.ap.serverAp0) })
    const z = s.zkTimes.pi_win
    this.proofs.push({ proof: 'pi_win', purpose: 'error_head', n: cur.n, ...shape, ms: Date.now() - t, inner_ms: z?.inner_ms, bytes_sent: z?.bytes_sent, bytes_recv: z?.bytes_recv })
    const receipt = await this.receipt(cur, attJson)
    if (receipt.usage?.error_status !== cur.status) throw new Error('error receipt does not match the disclosed status')
    return receipt
  }

  /**
   * A refusal of the request's stream (§5.4, `disclose_reset`): R runs from
   * byte 0 of the first server record we had not seen when we sent the
   * request (no later than the node's S_k) to the end of the refusing frame,
   * so every frame the provider sent since is disclosed and none of them may
   * be a response on the stream. π_WIN under s_ap_0, as for an error head.
   */
  /**
   * The record R of a refusal starts at: the first one we had not seen when
   * we sent the request (no later than the node's S_k), or the record of the
   * refusing frame when that came before it (a GOAWAY that raced the
   * `request`: the node judges its arrival against `request_ok`, §5.4.1).
   */
  refusalStart(cur: Cur): number {
    const ref = cur.refusal!
    return Math.min(cur.recvAtSend, this.reader.recordAt(ref.start).abs)
  }

  private async settleRefusal(cur: Cur, reserved: number | undefined): Promise<any> {
    const { s } = this
    await this.drained()
    const refusal = cur.refusal!
    // Our own records proven first (one π_WIN at a time).
    await this.until(() => [...this.out.keys()].every((seq) => cur.seqs.includes(seq)) && this.proofs.some((p) => p.proof === 'pi_win' && p.n === cur.n), 'our records to be proven', 60000)
    const startAbs = this.refusalStart(cur)
    const first = this.reader.records.find((x) => x.abs === startAbs)
    if (!first) throw new Error(`the refusal cannot be disclosed: record ${startAbs} is not held`)
    const r = this.reader.slice(first.start, refusal.end)
    const problem = refusalProblem(r, cur.stream, cur.upto > 0)
    if (problem) throw new Error(`the refusal cannot be disclosed: ${problem}`)
    const chunks = new Map<number, number>()
    let left = r.length
    for (const x of this.reader.records.filter((x) => x.abs >= first.abs)) {
      if (left <= 0) break
      const take = Math.min(left, x.content.length)
      chunks.set(x.abs, take)
      left -= take
    }
    const lastAbs = Math.max(...chunks.keys())
    for (let abs = first.abs; abs <= lastAbs; abs++) {
      if (!chunks.has(abs) || s.serverPost[abs - this.hsCipher]?.keyUpdates > 0) throw new Error('the refusal cannot be disclosed: a record without frames lies inside it')
    }
    if (chunks.size > 8 || r.length > 16 << 10) throw new Error('the refusal cannot be disclosed: it spans too much')
    let keyUpdates = 0
    let epochStart = 0
    for (let i = 0; i < first.abs - this.hsCipher; i++) {
      if (s.serverPost[i].keyUpdates > 0) {
        keyUpdates += s.serverPost[i].keyUpdates
        epochStart = i + 1
      }
    }
    const msg: any = { type: 'disclose_reset', n: cur.n, record: first.abs, r: hex(r) }
    if (keyUpdates > 0) {
      msg.key_updates = keyUpdates
      msg.epoch_start = epochStart
    }
    this.ctx.log({ ev: 'disclose_reset', n: cur.n, kind: refusal.kind, record: first.abs, r_len: r.length })
    this.sendOrdered(msg)
    const attJson = await this.checkAttestation(await this.wait('attestation', 60000), cur, undefined)
    const m = await this.wait('zk_params:pi_win:refusal', 30000)
    if (m.n !== cur.n || m.record !== first.abs) throw new Error('the refusal proof names another request or record')
    const shape = checkPiWinParams(m.params, {
      anchor: s.ap.h2,
      keyUpdates,
      lookup: (seq) => {
        const abs = this.hsCipher + epochStart + seq
        const take = chunks.get(abs)
        const plain = this.plain.get(abs)
        const wire: Uint8Array | undefined = s.serverRecords[abs]
        if (take === undefined || !plain || !wire) return undefined
        return { ct: wire.subarray(0, wire.length - 16), plain, pub: [[0, take], [plain.length - 1, plain.length]] }
      },
      covered: [...chunks.keys()].map((abs) => abs - this.hsCipher - epochStart),
    })
    const t = Date.now()
    await s.proof('pi_win', 'prove', m.params, { Secret: Array.from(s.ap.serverAp0) })
    const z = s.zkTimes.pi_win
    this.proofs.push({ proof: 'pi_win', purpose: 'refusal', n: cur.n, ...shape, ms: Date.now() - t, inner_ms: z?.inner_ms, bytes_sent: z?.bytes_sent, bytes_recv: z?.bytes_recv })
    const receipt = await this.receipt(cur, attJson)
    const u = receipt.usage ?? {}
    const want = refusal.kind === 'rst_stream' ? { refused: 'rst_stream', error_code: REFUSED_STREAM } : { refused: 'goaway', error_code: NO_ERROR, last_stream_id: refusal.last }
    for (const [k, v] of Object.entries(want)) if (u[k] !== v) throw new Error(`the refusal receipt names ${k} ${JSON.stringify(u[k])}, not ${JSON.stringify(v)}`)
    if (!Array.isArray(u.choices) || u.choices.length !== 0) throw new Error('the refusal receipt carries choices')
    if (reserved !== undefined && receipt.reserved_msats !== reserved) throw new Error(`the refusal receipt names reserved_msats ${receipt.reserved_msats}, the node announced ${reserved}`)
    return receipt
  }

  /**
   * Forged refusals (the gates' negative cases): once request `cur` was
   * released and answered, claim that the provider refused it.
   *   refusal-fake        R = a RST_STREAM(REFUSED_STREAM) of our stream the provider never sent, from
   *                       the first record of the interval: the sidecar takes the claim, π_WIN fails
   *   refusal-after-head  R = the provider's true bytes from that record up to its response HEADERS,
   *                       then a reset: the walk meets the response head, refused before any proof
   *   refusal-probe       R = a RST_STREAM(REFUSED_STREAM) of the probe stream (1): refused
   *   refusal-later       R = a reset at a record after the start of the interval: refused (the walk
   *                       would skip the response)
   */
  private async forgeRefusal(adv: string, cur: Cur): Promise<any> {
    const { s } = this
    await this.until(() => cur.released && cur.status !== undefined, `body_released and the response head of request ${cur.n}`, 180000)
    await this.until(() => cur.ended || cur.reset !== undefined, 'the end of the stream', 120000)
    await this.drained()
    const rst = (stream: number) => frame(FRAME.RST_STREAM, 0, stream, Uint8Array.from([0, 0, 0, REFUSED_STREAM]))
    const first = this.reader.records.find((x) => x.abs === cur.recvAtSend)
    if (!first) throw new Error(`record ${cur.recvAtSend} is not held`)
    let record = first.abs
    let r: Uint8Array
    if (adv === 'refusal-fake') r = rst(cur.stream)
    else if (adv === 'refusal-probe') r = rst(1)
    else if (adv === 'refusal-after-head') r = concat(this.reader.slice(first.start, cur.head!.off + cur.head!.raw.length), rst(cur.stream))
    else if (adv === 'refusal-later') {
      record = this.recvCount() - 1
      r = rst(cur.stream)
    } else throw new Error(`unknown attack ${adv}`)
    this.sendOrdered({ type: 'disclose_reset', n: cur.n, record, r: hex(r) })
    const m = await this.wait(['attestation', 'zk_params:pi_win:refusal'], 30000)
    if (m.type === 'attestation') {
      // The claim passed the frame rules: prove it, without our own checks (they would stop us).
      const z = await this.wait('zk_params:pi_win:refusal', 30000)
      await s.proof('pi_win', 'prove', z.params, { Secret: Array.from(s.ap.serverAp0) }).catch(() => {})
      const next = await this.wait('receipt', 30000)
      return { adv, accepted: true, receipt: next.receipt }
    }
    return { adv, accepted: true }
  }

  /**
   * The per-request attestation: signed by the session key, naming this
   * session, handshake and request, an interval that starts no earlier than
   * the request and no later than its response, and hashes we can recompute
   * from our own records. Returns the signed bytes.
   */
  private async checkAttestation(m: any, cur: Cur, upto: number | undefined): Promise<string> {
    const { s, ctx } = this
    const attJson: string = m.a_json ?? JSON.stringify(m.a)
    if (!ctx.verifySig(attJson, m.sig, s.ready.pubkey, m.sig_scheme)) throw new Error('attestation signature invalid')
    const a = JSON.parse(attJson)
    if (a.sid !== s.sid || a.http !== '2' || a.n !== cur.n || a.stream !== cur.stream) throw new Error('attestation names another session or request')
    if (a.th_sh !== hex(s.thSH) || a.th_sf !== hex(s.thSF)) throw new Error('attestation names another handshake')
    if (!s.cCommitHex || a.c_commit !== s.cCommitHex) throw new Error('attestation names a different head-record commitment')
    const chain = certChainProblem(s.certChainHash, a.cert_chain_hash)
    if (chain) throw new Error(chain)
    const sK = a.s_k
    const count = a.server_records
    if (!Number.isSafeInteger(sK) || !Number.isSafeInteger(count) || count < 0) throw new Error('attestation interval malformed')
    const firstAbs = cur.firstFrameOff === undefined ? undefined : this.reader.recordAt(cur.firstFrameOff).abs
    if (sK < cur.recvAtSend || (firstAbs !== undefined && sK > firstAbs)) throw new Error('attestation interval does not start at our request')
    const end = sK + count
    if (upto !== undefined && end !== upto) throw new Error('attestation interval does not end at our disclosure')
    await this.until(() => s.serverRecords.length >= end, 'the records the attestation counts', 15000)
    const h = createHash('sha256')
    for (let i = sK; i < end; i++) {
      const p: Uint8Array = s.serverRecords[i]
      h.update(Uint8Array.from([0x17, 0x03, 0x03, p.length >> 8, p.length & 0xff]))
      h.update(p)
    }
    if (a.sha256_recv !== h.digest('hex')) throw new Error('attestation hashes different upstream records than we received')
    const sent = a.client_records
    if (!Number.isSafeInteger(sent) || sent > cur.seqs.length || (cur.released && sent !== cur.seqs.length)) {
      throw new Error('attestation counts other request records than we sent')
    }
    const hs = createHash('sha256')
    for (const seq of cur.seqs.slice(0, sent)) hs.update(this.out.get(seq)!.wire)
    if (a.sha256_sent !== hs.digest('hex')) throw new Error('attestation hashes different request records than we sent')
    ctx.writePrivate(`${s.runDir}/attestation-${cur.n}.json`, JSON.stringify(a, null, 2))
    ctx.log({ ev: 'attestation', n: cur.n, s_k: sK, server_records: count })
    return attJson
  }

  private receipt(cur: Cur, attJson: string): Promise<any> {
    return takeReceipt(this.s, this.ctx, cur.n, attJson, (t, ms) => this.wait(t, ms))
  }

  /**
   * Adversarial probe (d): present the previous request's usage disclosure
   * for this one, as soon as this request is released.
   */
  private async replayUsage(cur: Cur): Promise<any> {
    const { s } = this
    if (!this.lastDisclosure) throw new Error('replay-usage needs an earlier settled request on the connection')
    await this.until(() => cur.released, 'body_released', 120000)
    const stale = { ...this.lastDisclosure, n: cur.n }
    this.sendOrdered(stale)
    for (;;) {
      const m = await this.wait(['disclose_retry', 'attestation'], 30000)
      const next = m.type === 'disclose_retry' ? { retry: m } : { att: m }
      if ('att' in next) return { adv: 'replay-usage', accepted: true }
      // The node saw newer records: claim them, with the old bytes.
      this.sendOrdered({ ...stale, server_records: next.retry.server_records })
    }
  }
}

/** The header block of the hidden request the adversarial probes try to smuggle. */
function hiddenBlock(host: string, path: string): Uint8Array {
  const str = (s: string) => concat(Uint8Array.from([s.length]), new TextEncoder().encode(s))
  return concat(Uint8Array.from([0x82, 0x87, 0x01]), str(host), Uint8Array.from([0x04]), str(path), Uint8Array.from([0xbe]))
}

/**
 * Serve requests `from`… on a framing-"2" connection whose head is proven
 * (π_NK) and not yet written. Returns the settled requests and, for an
 * attack, how it ended.
 */
export async function runHttp2(s: any, conn: H2Conn, from: number): Promise<{ results: any[]; adv?: any; lingered?: number }> {
  const { ctx } = conn
  s.sendText({ type: 'release_head' })
  await Promise.race([s.waitT('head_written', 30000), conn.failP])
  s.tHeadWritten = Date.now()
  ctx.log({ ev: 'head_written' })
  void conn.proofPump()
  await conn.open()
  conn.sendSettingsSeen()
  s.tOpen = Date.now()
  s.setupBytes = s.allBytes()
  // Idle after the head: top the proof channel up (§9.2; a no-op while the
  // preprocessed chain is still full). A request's proofs queue behind it.
  const topup = () => (ctx.topup ? void s.zkchan?.topup() : undefined)
  topup()
  const results: any[] = []
  let adv: any
  for (let n = from; n <= ctx.requests; n++) {
    if (n > from && ctx.pauseMs > 0) {
      console.log(`[client ${s.label}] idle for ${ctx.pauseMs} ms before request ${n}`)
      await Promise.race([sleep(ctx.pauseMs), s.errP, conn.failP])
    }
    const attack = ctx.adv && ctx.adv.at === n
    try {
      const r = await conn.request(n)
      if (r.adv) {
        adv = { mode: ctx.adv!.mode, http: '2', at: n, refused: r.withheld === true, reason: r.reason ?? (r.withheld ? 'the records were held' : 'not refused'), detail: r }
        break
      }
      results.push(r)
      // Settled and the connection stays: idle until the next request.
      if (r.status < 400 && !r.refusal && !attack) topup()
      console.log(
        `[client ${s.label}] request ${n}: status=${r.status} released_ms=${r.released_ms} ttft_ms=${r.ttft_ms} total_ms=${r.total_ms} ` +
          `usage=${JSON.stringify(r.usage ?? null)} receipt_sig_ok=${r.receipt_sig_ok}`,
      )
      if (attack) {
        adv = { mode: ctx.adv!.mode, http: '2', at: n, refused: false, detail: 'the request settled' }
        break
      }
      if (r.status >= 400 || r.refusal) break // the node closes the connection after an error or a refusal
    } catch (e) {
      if (!attack) throw e
      const cur = conn.cur
      adv = await advOutcome(s, ctx, e, { at: n, body_released: !!cur?.released, response_frames: cur?.parts.length ?? 0, status: cur?.status ?? null })
      break
    }
  }
  let lingered: number | undefined
  if (results.some((r) => r.status >= 400 || r.refusal)) {
    // An error head was settled: the node ends the connection (`closed`, `error_settled`).
    await Promise.race([s.waitT('closed', 5000).catch(() => {}), conn.failP.catch(() => {})])
  } else if ((ctx.lingerMs ?? 0) > 0 && !adv) {
    // Stay idle: the node closes the connection after its `idle_timeout_s`.
    const t0 = Date.now()
    console.log(`[client ${s.label}] idle for up to ${ctx.lingerMs} ms, waiting for the node to close the connection`)
    await Promise.race([s.waitT('closed', ctx.lingerMs!).catch(() => {}), conn.failP.catch(() => {})])
    lingered = Date.now() - t0
    console.log(`[client ${s.label}] connection closed: reason=${ctx.shown(s.closedReason)} after_ms=${lingered}`)
  }
  return { results, adv, lingered }
}
