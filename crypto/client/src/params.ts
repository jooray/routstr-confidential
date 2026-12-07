/**
 * Client-side checks of the proof parameters the node sends for π_NK
 * (framing "1.1") and π_C3S (protocol v3, PROTOCOL-V3.md §9.3; the π_WIN
 * checks and the framing-"2" π_NK check are in h2.ts).
 *
 * The client is the prover and the node chooses the public parameters, so the
 * client only proves statements about data it already agreed to disclose: the
 * final server records covering its own disclosure (π_C3S). The circuits
 * reveal only an equality bit; these checks make sure the node cannot point
 * even that bit at other plaintext.
 */

class SessionProtocolError extends Error {}

type Bytes = ArrayLike<number>;

function eq(a: Bytes | undefined, b: Bytes): boolean {
  if (!a || a.length !== b.length) return false;
  for (let i = 0; i < b.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function fail(proof: string, what: string): never {
  throw new SessionProtocolError(`${proof}: node-supplied parameters rejected (${what})`);
}

function checkTailRecords(
  proof: string,
  p: Record<string, any>,
  own: {
    serverRecords: Uint8Array[];
    r: Uint8Array;
    skip: number;
    /** Server KeyUpdates we saw before the covered records. */
    keyUpdates?: number;
    /**
     * Records after the covered ones that carry no response bytes (KeyUpdates,
     * a close_notify); absent: one close_notify-sized record may follow.
     */
    trailing?: number;
    /**
     * Wire index (in `serverRecords`) of sequence 0 of the covered records'
     * key epoch; when given, every record's `seq` must be exactly its offset.
     */
    epochBase?: number;
    /**
     * The tail record lengths (content + type byte, last record first) we
     * sent in our disclosure: the minimal tail covering R + skip. When given,
     * the node must name exactly these records, so it cannot pad the proof
     * with earlier ones.
     */
    tailLens?: number[];
  },
): void {
  if (!eq(p.expected, own.r)) fail(proof, "expected bytes are not our disclosure");
  if ((p.skip ?? 0) !== own.skip) fail(proof, "skip differs from ours");
  if ((p.key_updates ?? 0) !== (own.keyUpdates ?? 0)) fail(proof, "server key epoch differs from ours");
  const recs = p.records as { seq: number; ct: Bytes }[] | undefined;
  if (!Array.isArray(recs) || recs.length === 0) fail(proof, "no records");
  let end = own.serverRecords.length;
  if (own.trailing !== undefined) {
    end -= own.trailing;
  } else {
    // One trailing close_notify-sized record (2 + 1 + 16 bytes) may follow.
    const lastRec = own.serverRecords[end - 1];
    if (lastRec && lastRec.length === 19 && recs[recs.length - 1]!.ct?.length !== 3) end -= 1;
  }
  const first = Math.max(0, end - recs.length);
  const mine = own.serverRecords.slice(first, end);
  if (mine.length !== recs.length) fail(proof, "more records than we received");
  if (own.tailLens !== undefined) {
    const want = own.tailLens;
    if (recs.length !== want.length) fail(proof, "records are not the tail we disclosed");
    for (let i = 0; i < mine.length; i++) {
      if (mine[i]!.length - 16 !== want[want.length - 1 - i]) {
        fail(proof, "records are not the tail we disclosed");
      }
    }
  }
  // π_C3S decrypts the first record only from the last block boundary that
  // still covers the disclosure; the offset is determined by our own records.
  const contentOf = (m: Uint8Array) => m.length - 16 - 1;
  const total = mine.reduce((n, m) => n + contentOf(m), 0);
  const need = own.r.length + own.skip;
  const firstContent = contentOf(mine[0]!);
  const expectedOff =
    proof === "π_C3S" && total >= need ? firstTailOffset(firstContent, total - firstContent, need) : 0;
  if (own.epochBase !== undefined && recs[0]!.seq !== first - own.epochBase) {
    fail(proof, "record sequence numbers are not their position in our transcript");
  }
  let covered = 0;
  for (let i = 0; i < recs.length; i++) {
    const { seq, ct } = recs[i]!;
    const off = (recs[i] as { off?: number }).off ?? 0;
    if (!Number.isInteger(seq) || (i > 0 && seq !== recs[i - 1]!.seq + 1)) {
      fail(proof, "records are not contiguous");
    }
    if (off !== (i === 0 ? expectedOff : 0)) fail(proof, "record offset is not the one our disclosure needs");
    const m = mine[i]!;
    if (!eq(ct, m.subarray(off, m.length - 16))) {
      fail(proof, "records are not the end of the transcript we received");
    }
    covered += m.length - 16 - 1;
  }
  if (covered < own.r.length + own.skip) fail(proof, "records do not cover the disclosure");
}

/**
 * The block-aligned offset into the first covered record (`firstContent`
 * content bytes; the later ones hold `rest`) from which π_C3S decrypts it:
 * the last block boundary that still covers `need` bytes, and never past its
 * last content byte, which the proof always decrypts (also when the later
 * records alone cover `need`). The node computes the same offset.
 */
export function firstTailOffset(firstContent: number, rest: number, need: number): number {
  const neededFirst = Math.min(Math.max(need - rest, 1), Math.max(firstContent, 1));
  return Math.floor((firstContent - Math.min(neededFirst, firstContent)) / 16) * 16;
}

// ---------------------------------------------------------------------------
// The proofs anchor on public hashes of the secrets our 2PC output gave us
// (h1 = SHA256(c_ap_1), h2 = SHA256(s_ap_0), hk = SHA256(K_0 ‖ IV_0)).
// ---------------------------------------------------------------------------

/** π_C3S: the final server records as we received them, anchored on our h2. */
export function checkPiC3SParams(
  params: unknown,
  own: {
    h2: Uint8Array;
    serverRecords: Uint8Array[];
    r: Uint8Array;
    skip: number;
    keyUpdates?: number;
    epochBase?: number;
    trailing?: number;
    /** The tail lengths we sent in our disclosure (required). */
    tailLens: number[];
  },
): void {
  const p = (params as { PiC3S?: Record<string, any> } | null)?.PiC3S;
  if (!p) fail("π_C3S", "missing");
  if (!eq(p.h2, own.h2)) fail("π_C3S", "anchor h2 is not the one from our 2PC");
  if (!Array.isArray(own.tailLens) || own.tailLens.length === 0) fail("π_C3S", "no disclosed tail to check against");
  checkTailRecords("π_C3S", p, own);
}

/** A server record after the handshake, as our TLS client decrypted it. */
export interface ServerPostRecord {
  /** Application data (response bytes). */
  data: boolean;
  /** KeyUpdate messages it carries. */
  keyUpdates: number;
}

/**
 * Where the final `covered` application records sit among the server's
 * post-handshake records: how many records after them carry no response bytes
 * (KeyUpdates, a close_notify), and their key epoch: the KeyUpdates before
 * them and the index of that epoch's first record. A KeyUpdate *after* the
 * usage event is legal TLS and leaves the covered records' epoch alone.
 */
export function serverTailEpoch(
  records: ServerPostRecord[],
  covered: number,
): { trailing: number; keyUpdates: number; epochStart: number } {
  let end = records.length;
  while (end > 0 && !records[end - 1]!.data) end--;
  const first = end - covered;
  if (covered <= 0 || first < 0) {
    throw new SessionProtocolError("π_C3S: fewer server records than the disclosure covers");
  }
  if (records.slice(first, end).some((r) => !r.data)) {
    throw new SessionProtocolError("π_C3S: the server changed keys inside the disclosed records");
  }
  let keyUpdates = 0;
  let epochStart = 0;
  for (let i = 0; i < first; i++) {
    if (records[i]!.keyUpdates > 0) {
      keyUpdates += records[i]!.keyUpdates;
      epochStart = i + 1;
    }
  }
  return { trailing: records.length - end, keyUpdates, epochStart };
}

/**
 * π_NK in framing "1.1" (the client verifies; PROTOCOL-V3.md §12.5): rebuild
 * the statement from the *signed* offer's head template of the request's
 * kind, the body length of our own request 1 and the anchor hk from our own
 * 2PC output, so the node cannot prove a different template, key placement,
 * alphabet or key (K_0).
 */
export function checkPiNKParams(
  params: unknown,
  own: {
    offer: { head_template?: string; key_length?: number; key_alphabet?: string; upstream_host?: string };
    hk: Uint8Array;
    bodyLen: number;
    kind?: "chat" | "images";
    /** When given: the route must be one of these API bases plus the endpoint of the kind. */
    apiBases?: string[];
  },
): void {
  const p = (params as { PiNK?: Record<string, any> } | null)?.PiNK;
  if (!p) fail("π_NK", "missing");
  const tpl = own.offer.head_template ?? "";
  checkHeadTemplate(tpl, own.offer.upstream_host ?? "", own.kind ?? "chat");
  if (own.apiBases) {
    const ends = own.kind === "images" ? ["/image/generate", "/images/generations"] : ["/chat/completions"];
    const route = /^POST (\S+) /.exec(tpl)?.[1];
    if (!own.apiBases.some((b) => ends.some((e) => route === b + e))) {
      fail("π_NK", "the template's route is not a trusted API base plus the endpoint");
    }
  }
  const keyLen = own.offer.key_length;
  if (typeof keyLen !== "number" || !Number.isInteger(keyLen) || keyLen <= 0) {
    fail("π_NK", "signed offer has no key length");
  }
  const alphabet = own.offer.key_alphabet ?? "[A-Za-z0-9_-]";
  const token = `{KEY:${keyLen}}`;
  if (!tpl.includes(token)) fail("π_NK", "published template lacks the {KEY:n} token");
  if ((p.key_alphabet ?? alphabet) !== alphabet) fail("π_NK", "key alphabet differs from the signed offer");
  const filled = new TextEncoder().encode(
    tpl.replace(token, "\u0000".repeat(keyLen)).replace("{LEN}", String(own.bodyLen)),
  );
  const offs: number[] = [];
  filled.forEach((b, i) => {
    if (b === 0) offs.push(i);
  });
  if (p.key_len !== keyLen || offs.length !== keyLen) fail("π_NK", "key length mismatch");
  if (!eq(p.template, filled)) fail("π_NK", "template differs from the published one");
  if (!eq(p.key_offsets, offs)) fail("π_NK", "key offsets differ from the template");
  if (p.head_len !== filled.length) fail("π_NK", "head_len mismatch");
  if (!eq(p.hk, own.hk)) fail("π_NK", "hk is not the anchor from our 2PC");
  const n = filled.length + 1;
  if (!eq(p.header, [0x17, 0x03, 0x03, (n + 16) >> 8, (n + 16) & 0xff])) {
    fail("π_NK", "record header mismatch");
  }
  if (!Array.isArray(p.c_commit) || p.c_commit.length !== 32) fail("π_NK", "c_commit missing");
}

/**
 * The published head template must be one HTTP/1.1 POST request head for the
 * offer's upstream host, with exactly the headers a confidential request
 * needs: `Host` names that host, `Authorization` is `Bearer {KEY:n}`,
 * `Content-Type: application/json`, `Accept-Encoding: identity`,
 * `Connection: close` and `Content-Length: {LEN}`, each line `Name: value`
 * with no other whitespace or control bytes. The path has no query and names
 * the endpoint of its kind. (The node writes the head, so this is what
 * π_NK lets us hold it to: a path, query or extra header the node chose could
 * turn on a provider feature or make the session fail on purpose.)
 */
export function checkHeadTemplate(tpl: string, upstreamHost: string, kind: "chat" | "images" = "chat"): void {
  const count = (re: RegExp) => (tpl.match(re) ?? []).length;
  if (count(/\{KEY:\d+\}/g) !== 1) fail("π_NK", "template must carry exactly one {KEY:n} token");
  if (count(/\{LEN\}/g) !== 1) fail("π_NK", "template must carry exactly one {LEN} token");
  if (count(/[{}]/g) !== 4) fail("π_NK", "template carries other placeholders");
  const line = /^POST (\/[\x21-\x7e]*) HTTP\/1\.1\r\n/.exec(tpl);
  if (!line) fail("π_NK", "template is not an HTTP/1.1 POST");
  const path = line![1]!;
  if (/[?#]/.test(path)) fail("π_NK", "template path carries a query or fragment");
  // A canonical path: no dot segments, empty segments, escapes or parameters
  // a provider might normalise onto another route.
  if (!/^(\/(?!\.\.?(?:\/|$))[A-Za-z0-9._~-]+)+$/.test(path)) fail("π_NK", `template path ${path} is not canonical`);
  const paths = kind === "images" ? ["/image/generate", "/images/generations"] : ["/chat/completions"];
  if (!paths.some((p) => path.endsWith(p))) fail("π_NK", `template path is not a ${kind} endpoint`);
  if (!tpl.endsWith("\r\n\r\n") || tpl.indexOf("\r\n\r\n") !== tpl.length - 4) {
    fail("π_NK", "template is not exactly one request head");
  }
  // No control byte (bare CR or LF, tab, NUL, DEL) other than the CRLFs that end lines.
  if (/[\x00-\x1f\x7f]/.test(tpl.replaceAll("\r\n", ""))) fail("π_NK", "template carries a control byte");
  const headers = tpl.slice(0, -4).split("\r\n").slice(1);
  const named = headers.map((h) => {
    // `Name: value`: no space before the colon, one after it, none around the value (no folding).
    const m = /^([A-Za-z0-9-]+): ([\x21-\x7e]+(?: [\x21-\x7e]+)*)$/.exec(h);
    if (!m) fail("π_NK", "template carries a malformed header line");
    return [m![1]!.toLowerCase(), m![2]!] as const;
  });
  const allowed = ["host", "authorization", "content-type", "accept-encoding", "connection", "content-length"];
  const names = named.map(([n]) => n);
  if (names.length !== allowed.length || !allowed.every((n) => names.filter((x) => x === n).length === 1)) {
    fail("π_NK", "template headers are not exactly Host, Authorization, Content-Type, Accept-Encoding, Connection, Content-Length");
  }
  const value = (name: string) => named.find(([n]) => n === name)![1];
  if (!upstreamHost || value("host").toLowerCase() !== upstreamHost.toLowerCase()) {
    fail("π_NK", "template Host is not the offer's upstream host");
  }
  if (!/^Bearer \{KEY:\d+\}$/.test(value("authorization"))) fail("π_NK", "template Authorization is not Bearer {KEY:n}");
  if (value("content-type").toLowerCase() !== "application/json") fail("π_NK", "template Content-Type is not application/json");
  if (value("accept-encoding").toLowerCase() !== "identity") fail("π_NK", "template Accept-Encoding is not identity");
  if (value("connection").toLowerCase() !== "close") fail("π_NK", "template Connection is not close");
  if (value("content-length") !== "{LEN}") fail("π_NK", "template Content-Length is not the body length");
}

/**
 * KeyUpdate messages (type 24) that each decrypted post-handshake handshake
 * record completes, across records: a handshake message may span records
 * (RFC 8446 §5.1), and the server's key changes after the record that ends
 * it. One counter per connection, fed every such record in order.
 */
export class KeyUpdateCounter {
  private hdr: number[] = []
  private type = 0
  /** Body bytes of the current message still to come; -1 between messages. */
  private left = -1

  push(content: Uint8Array): number {
    let n = 0
    let i = 0
    while (i < content.length) {
      if (this.left < 0) {
        this.hdr.push(content[i++]!)
        if (this.hdr.length < 4) continue
        this.type = this.hdr[0]!
        this.left = (this.hdr[1]! << 16) | (this.hdr[2]! << 8) | this.hdr[3]!
        this.hdr = []
      } else {
        const take = Math.min(this.left, content.length - i)
        this.left -= take
        i += take
      }
      if (this.left === 0) {
        if (this.type === 24) n++
        this.left = -1
      }
    }
    return n
  }
}
