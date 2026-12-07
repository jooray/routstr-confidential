//! HTTP/2 pieces of protocol v3, framing "2" (`PROTOCOL-V3.md` §5, §12): the
//! epoch-0 connection head N writes, the request header block, the frame
//! headers N expects of every client record, the windows π_WIN proves, and
//! the two disclosures N parses (the usage tail and the error head).
//!
//! Nothing here speaks HTTP/2 to the provider: N writes one fixed flight
//! under `K_0` and afterwards only relays records whose framing a proof
//! covered.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use zkbench::statements::WinWindow;

use crate::hpack;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const RST_STREAM: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PING: u8 = 6;
pub const GOAWAY: u8 = 7;
pub const WINDOW_UPDATE: u8 = 8;

pub const CONTINUATION: u8 = 9;

/// The probe stream of the connection head (reset by N in the same flight).
pub const PROBE_STREAM: u32 = 1;
/// The frames a late answer to the probe GET may consist of.
const PROBE_FRAMES: [u8; 5] = [HEADERS, CONTINUATION, DATA, RST_STREAM, WINDOW_UPDATE];

pub const END_STREAM: u8 = 0x1;
pub const ACK: u8 = 0x1;
pub const END_HEADERS: u8 = 0x4;

/// The largest frame payload U may send: N's SETTINGS never raise
/// `MAX_FRAME_SIZE` above the default.
pub const MAX_FRAME: usize = 1 << 14;
/// The largest DATA payload in one client record: one frame per record, and
/// a record holds 2^14 plaintext bytes.
pub const MAX_DATA_IN_RECORD: usize = (1 << 14) - 9;

/// The smallest `h2.idle_secs`: the node's idle time is `idle_secs - 10`
/// (10 s below the provider's idle time, so that the node, not the provider,
/// ends an idle connection) and is itself at least 10 s.
pub const MIN_IDLE_SECS: u64 = 20;

/// The offer's `h2` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct H2Block {
    /// The path of the throwaway GET that loads the credential into the
    /// provider's HPACK table (stream 1, reset in the same flight).
    pub probe_path: String,
    /// The sidecar closes a connection this long after its last settlement.
    #[serde(default = "default_idle")]
    pub idle_secs: u64,
    /// Requests per connection.
    #[serde(default = "default_max_requests")]
    pub max_requests: u32,
    /// A connection is closed at the first settlement after this long since
    /// its head was written.
    #[serde(default = "default_max_lifetime")]
    pub max_lifetime_s: u64,
    /// The request kinds a connection serves: `chat`, and `images` when the
    /// offer has an images endpoint (A.13). Absent: chat only.
    #[serde(default = "default_kinds", skip_serializing_if = "chat_only")]
    pub kinds: Vec<String>,
}

fn default_kinds() -> Vec<String> {
    vec!["chat".into()]
}

fn chat_only(kinds: &Vec<String>) -> bool {
    kinds.len() == 1 && kinds[0] == "chat"
}

fn default_idle() -> u64 {
    300
}

fn default_max_requests() -> u32 {
    100
}

fn default_max_lifetime() -> u64 {
    3600
}

/// The longest `max_lifetime_s` an offer may name.
pub const MAX_LIFETIME: std::time::Duration = std::time::Duration::from_secs(86400);

/// RFC 9113 §6.5.2: the initial `SETTINGS_HEADER_TABLE_SIZE`. A provider
/// that announces less needs a table size update the request block cannot carry.
pub const DEFAULT_HEADER_TABLE_SIZE: u64 = 4096;

/// The size of the credential's entry in the provider's HPACK table
/// (RFC 7541 §4.1): name `authorization`, value `Bearer <key>`, 32 overhead.
pub fn credential_entry_size(key_len: usize) -> u64 {
    (32 + 13 + 7 + key_len) as u64
}

/// A path every party renders to the same header bytes and no provider
/// normalises onto another route: canonical segments, no query.
pub fn path_ok(path: &str) -> bool {
    path.len() < 127
        && path.starts_with('/')
        && path[1..].split('/').all(|seg| {
            !seg.is_empty() && seg != "." && seg != ".." && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

impl H2Block {
    /// Startup checks (the clients apply the same to the signed offer).
    pub fn validate(&self, host: &str, key_len: usize) -> Result<()> {
        if !path_ok(&self.probe_path) {
            bail!("h2 probe_path {:?} is not a canonical path under 127 bytes", self.probe_path);
        }
        if host.is_empty() || host.len() >= 127 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
            bail!("h2: the upstream host is not a plain host name under 127 bytes");
        }
        // "Bearer " + key as one HPACK string with a one-byte length.
        if key_len + 7 >= 127 {
            bail!("h2: a key of {key_len} bytes does not fit the head's one-byte string length");
        }
        if !(MIN_IDLE_SECS..=3600).contains(&self.idle_secs) {
            bail!("h2 idle_secs {} outside {MIN_IDLE_SECS}..=3600", self.idle_secs);
        }
        if !(60..=MAX_LIFETIME.as_secs()).contains(&self.max_lifetime_s) {
            bail!("h2 max_lifetime_s {} outside 60..=86400", self.max_lifetime_s);
        }
        if !(1..=1000).contains(&self.max_requests) {
            bail!("h2 max_requests {} outside 1..=1000", self.max_requests);
        }
        if self.kinds != ["chat"] && self.kinds != ["chat", "images"] {
            bail!("h2 kinds {:?} must be [\"chat\"] or [\"chat\", \"images\"]", self.kinds);
        }
        Ok(())
    }

    /// Whether a connection serves requests of `kind`.
    pub fn serves(&self, kind: &str) -> bool {
        self.kinds.iter().any(|k| k == kind)
    }
}

pub fn frame_header(len: usize, ty: u8, flags: u8, stream: u32) -> [u8; 9] {
    let s = stream.to_be_bytes();
    [(len >> 16) as u8, (len >> 8) as u8, len as u8, ty, flags, s[0] & 0x7f, s[1], s[2], s[3]]
}

pub fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = frame_header(payload.len(), ty, flags, stream).to_vec();
    f.extend_from_slice(payload);
    f
}

/// An HPACK string literal without Huffman coding (length under 127).
fn hstr(out: &mut Vec<u8>, s: &[u8]) {
    debug_assert!(s.len() < 127);
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

/// The connection head N writes as the one epoch-0 record (A.3): the client
/// preface, SETTINGS, a connection WINDOW_UPDATE, the probe HEADERS on stream
/// 1 carrying `authorization: Bearer <key>` as a literal with incremental
/// indexing, and RST_STREAM. Returns the bytes with zeros at the key's
/// positions, and those positions.
pub fn head(host: &str, probe_path: &str, key_len: usize) -> Result<(Vec<u8>, Vec<usize>)> {
    if host.len() >= 127 || probe_path.len() >= 127 || key_len + 7 >= 127 || key_len == 0 {
        bail!("h2 head: host, probe path or key too long for one-byte string lengths");
    }
    let mut out = PREFACE.to_vec();
    let mut settings = Vec::new();
    for (id, value) in [(1u16, 0u32), (2, 0), (4, 0x7fff_ffff)] {
        settings.extend_from_slice(&id.to_be_bytes());
        settings.extend_from_slice(&value.to_be_bytes());
    }
    out.extend_from_slice(&frame(SETTINGS, 0, 0, &settings));
    out.extend_from_slice(&frame(WINDOW_UPDATE, 0, 0, &(0x7fff_ffffu32 - 65535).to_be_bytes()));
    let mut block = vec![0x82, 0x87, 0x01];
    hstr(&mut block, host.as_bytes());
    block.push(0x04);
    hstr(&mut block, probe_path.as_bytes());
    block.push(0x57);
    block.push((7 + key_len) as u8);
    block.extend_from_slice(b"Bearer ");
    let key_at = block.len();
    block.resize(block.len() + key_len, 0);
    out.extend_from_slice(&frame_header(block.len(), HEADERS, END_STREAM | END_HEADERS, 1));
    let base = out.len() + key_at;
    out.extend_from_slice(&block);
    out.extend_from_slice(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()));
    Ok((out, (base..base + key_len).collect()))
}

/// The header block of every request (A.5): public, built from the offer.
/// `authorization` is the single byte 0xbe (dynamic index 62).
pub fn request_block(host: &str, path: &str) -> Vec<u8> {
    let mut b = vec![0x83, 0x87, 0x01];
    hstr(&mut b, host.as_bytes());
    b.push(0x04);
    hstr(&mut b, path.as_bytes());
    b.extend_from_slice(&[0x0f, 0x10]);
    hstr(&mut b, b"application/json");
    b.push(0xbe);
    b
}

/// The stream of request `n` (1, 2, …): stream 1 is the probe.
pub fn request_stream(n: u32) -> u32 {
    2 * n + 1
}

/// A control frame C may send (`PROTOCOL-V3.md` §5.1 rule 4).
///
/// No WINDOW_UPDATE: the connection head opens the provider's windows to
/// 2^31-1 (stream and connection) and a connection is retired after 1 GiB
/// received, so C never needs one. Its 4-byte increment would be the one
/// client-chosen payload of a control frame N relays: a zero increment is a
/// connection error and any positive one on stream 0 overflows the window,
/// so the provider would close the connection on a record C chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ctl {
    SettingsAck,
    PingAck,
    RstStream,
}

impl Ctl {
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "settings_ack" => Ctl::SettingsAck,
            "ping_ack" => Ctl::PingAck,
            "rst_stream" => Ctl::RstStream,
            _ => return None,
        })
    }

    pub fn payload_len(self) -> usize {
        match self {
            Ctl::SettingsAck => 0,
            Ctl::PingAck => 8,
            Ctl::RstStream => 4,
        }
    }

    /// The frame header N expects; `stream` is the current request's (used
    /// by RST_STREAM only, everything else is on stream 0).
    pub fn header(self, stream: u32) -> [u8; 9] {
        match self {
            Ctl::SettingsAck => frame_header(0, SETTINGS, ACK, 0),
            Ctl::PingAck => frame_header(8, PING, ACK, 0),
            Ctl::RstStream => frame_header(4, RST_STREAM, 0, stream),
        }
    }
}

/// The π_WIN windows for one record: its plaintext starts with `head`, and
/// ends with `tail` followed by the inner content type 0x17 as the record's
/// **last** byte (so no TLS padding can shift the frame boundary). `payload`
/// is the record's ciphertext with the 16-byte tag, from N's relay buffer.
pub fn windows_for(seq: u64, payload: &[u8], head: &[u8], tail: &[u8]) -> Result<Vec<WinWindow>> {
    let inner = payload.len().checked_sub(16).filter(|n| *n >= 1).ok_or_else(|| anyhow!("record has no content"))?;
    let ct = &payload[..inner];
    if head.len() + tail.len() + 1 > inner {
        bail!("the expected bytes ({} + {} + 1) do not fit a record of {inner} plaintext bytes", head.len(), tail.len());
    }
    let mut last = tail.to_vec();
    last.push(0x17);
    if head.len() + last.len() == inner {
        let mut expected = head.to_vec();
        expected.extend_from_slice(&last);
        return Ok(vec![WinWindow { seq, off: 0, ct: ct.to_vec(), sel_start: 0, expected }]);
    }
    let mut out = Vec::with_capacity(2);
    if !head.is_empty() {
        let n = (head.len().div_ceil(16) * 16).min(inner);
        out.push(WinWindow { seq, off: 0, ct: ct[..n].to_vec(), sel_start: 0, expected: head.to_vec() });
    }
    let start = inner - last.len();
    let off = start / 16 * 16;
    out.push(WinWindow { seq, off, ct: ct[off..].to_vec(), sel_start: start - off, expected: last });
    Ok(out)
}

fn parse_header(b: &[u8]) -> Option<(usize, u8, u8, u32)> {
    if b.len() < 9 {
        return None;
    }
    let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
    // The reserved bit is kept: a set one never equals a stream id below.
    let stream = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
    Some((len, b[3], b[4], stream))
}

/// Parse the disclosed tail `R` of a streamed completion (A.6) and return the
/// SSE text it carries on `stream`.
///
/// `R` is a suffix of the server's plaintext (π_C3S proves that) and starts
/// either at a DATA frame header on `stream`, or at a raw LF inside a DATA
/// frame's payload followed by `data: `. From there SSE text and frames
/// alternate: text runs to the next 0x00 byte, which is the first byte of
/// every frame header (frames are at most 2^14 bytes) and never occurs in
/// SSE text (JSON escapes control bytes). Accepted frames: DATA on `stream`,
/// one HEADERS with END_STREAM on `stream` (trailers), and SETTINGS, PING,
/// WINDOW_UPDATE and GOAWAY on stream 0 (WINDOW_UPDATE also on `stream`).
/// The stream must end (END_STREAM) inside `R`, and nothing may follow on it.
///
/// Frames of the probe stream (stream 1: the GET of the connection head,
/// reset in the same flight) are skipped, whole, payload and all: the
/// provider may still answer it, late, and its answer is no part of the
/// request's event stream. Only stream 1, and only complete frames of the
/// kinds a response to a GET consists of (HEADERS, CONTINUATION, DATA,
/// RST_STREAM, WINDOW_UPDATE); a frame on any other stream is refused.
pub fn parse_usage_tail(r: &[u8], stream: u32) -> Result<String> {
    let mut text: Vec<u8> = Vec::new();
    let mut p = 0usize;
    if r.starts_with(b"\ndata: ") {
        let end = r.iter().position(|b| *b == 0).unwrap_or(r.len());
        text.extend_from_slice(&r[1..end]);
        p = end;
    } else if !matches!(parse_header(r), Some((_, DATA, _, s)) if s == stream) {
        bail!("R: must start at a DATA frame of the request's stream or at a line start inside one");
    }
    let mut ended = false;
    while p < r.len() {
        let (len, ty, flags, s) = parse_header(&r[p..]).ok_or_else(|| anyhow!("R: truncated frame header"))?;
        if len > MAX_FRAME {
            bail!("R: frame of {len} bytes");
        }
        let body = r.get(p + 9..p + 9 + len).ok_or_else(|| anyhow!("R: a frame extends past the disclosed bytes"))?;
        match (ty, s) {
            (DATA, s) if s == stream => {
                if ended || flags & !END_STREAM != 0 {
                    bail!("R: DATA after the stream ended, or with unexpected flags");
                }
                text.extend_from_slice(body);
                ended = flags & END_STREAM != 0;
            }
            (HEADERS, s) if s == stream => {
                if ended || flags != END_STREAM | END_HEADERS {
                    bail!("R: a HEADERS frame that is not the stream's trailers");
                }
                ended = true;
            }
            (SETTINGS, 0) if len % 6 == 0 && flags & !ACK == 0 => {}
            (PING, 0) if len == 8 => {}
            (GOAWAY, 0) if len >= 8 => {}
            (WINDOW_UPDATE, s) if len == 4 && (s == 0 || s == stream) => {}
            (ty, PROBE_STREAM) if PROBE_FRAMES.contains(&ty) && stream != PROBE_STREAM => {}
            _ => bail!("R: unexpected frame type {ty} on stream {s}"),
        }
        p += 9 + len;
    }
    if !ended {
        bail!("R: the request's stream does not end (no END_STREAM)");
    }
    if text.contains(&0) {
        bail!("R: a NUL byte in the event stream");
    }
    String::from_utf8(text).map_err(|_| anyhow!("R: event stream not utf8"))
}

/// The usage event of a disclosed tail: the text is exactly one event, the
/// usage event (`choices` without content, token counts), then `data: [DONE]`.
pub fn usage_event(text: &str) -> Result<serde_json::Value> {
    let ev = text
        .strip_prefix("data: ")
        .and_then(|t| t.strip_suffix("\n\ndata: [DONE]\n\n"))
        .ok_or_else(|| anyhow!("R: the event stream is not one usage event and data: [DONE]"))?;
    if ev.contains('\n') {
        bail!("R: more than one event before data: [DONE]");
    }
    let v = crate::usage_rule::parse_event(ev)?;
    // §5.4: `choices` is [] or one choice with no content (usage_rule).
    crate::usage_rule::check_usage_event(&v)?;
    Ok(v)
}

/// A disclosed error head (`PROTOCOL-V3.md` §5.4): `R` is the plaintext of
/// a server record from its byte 0 to the end of one HEADERS frame on
/// `stream` with END_HEADERS, whose block decodes without a dynamic table to
/// a `:status` of 400..=599. Returns the status.
///
/// The HEADERS frame need not start the record: frames the provider wrote
/// into the same record before it come first in `R`, whole, and may only be
/// SETTINGS, PING, WINDOW_UPDATE or GOAWAY on stream 0, a WINDOW_UPDATE on
/// `stream`, or a frame of the probe stream (stream 1). None of them carries
/// the client's private bytes (the request's own stream has nothing before
/// its response head), and walking them from byte 0 lands on the HEADERS
/// frame exactly as the provider framed it: the claim is no weaker than one
/// at byte 0, which is what every disclosure rests on (residual risk 5).
pub fn parse_error_head(r: &[u8], stream: u32) -> Result<u16> {
    let mut p = 0usize;
    loop {
        let (len, ty, flags, s) = parse_header(&r[p..]).ok_or_else(|| anyhow!("error R: shorter than a frame header"))?;
        if len > MAX_FRAME {
            bail!("error R: frame of {len} bytes");
        }
        let ok = match (ty, s) {
            (HEADERS, s) if s == stream => break,
            (SETTINGS, 0) => len % 6 == 0 && flags & !ACK == 0,
            (PING, 0) => len == 8,
            (GOAWAY, 0) => len >= 8,
            (WINDOW_UPDATE, s) if len == 4 && (s == 0 || s == stream) => true,
            (ty, PROBE_STREAM) => PROBE_FRAMES.contains(&ty) && stream != PROBE_STREAM,
            _ => false,
        };
        if !ok {
            bail!("error R: a frame of type {ty} on stream {s} before the response head");
        }
        p += 9 + len;
        if p >= r.len() {
            bail!("error R: no HEADERS frame on the request's stream");
        }
    }
    let r = &r[p..];
    let (len, ty, flags, s) = parse_header(r).ok_or_else(|| anyhow!("error R: shorter than a frame header"))?;
    if ty != HEADERS || s != stream {
        bail!("error R: not a HEADERS frame on the request's stream");
    }
    if flags & END_HEADERS == 0 || flags & !(END_HEADERS | END_STREAM) != 0 {
        bail!("error R: the HEADERS frame must carry END_HEADERS and no padding or priority");
    }
    if len > MAX_FRAME || r.len() != 9 + len {
        bail!("error R: must be exactly one HEADERS frame");
    }
    let status = hpack::response_status(&r[9..])?;
    if !(400..600).contains(&status) {
        bail!("error R: status {status} is not an error");
    }
    Ok(status)
}

/// RST_STREAM's error code for a stream the server did not process (RFC 9113 §8.7).
pub const REFUSED_STREAM: u32 = 7;
/// GOAWAY's error code of a graceful end (RFC 9113 §7).
pub const NO_ERROR: u32 = 0;

/// A provider's refusal of a stream it did not process (`PROTOCOL-V3.md` §5.4,
/// `disclose_reset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// RST_STREAM(REFUSED_STREAM) on the request's stream.
    RstStream,
    /// GOAWAY(NO_ERROR) whose last-stream-id is below the request's stream.
    GoAway { last_stream_id: u32 },
}

impl Refusal {
    pub fn name(self) -> &'static str {
        match self {
            Refusal::RstStream => "rst_stream",
            Refusal::GoAway { .. } => "goaway",
        }
    }

    /// The `usage` the settlement carries (§12.8): no usage, the frame's kind.
    pub fn usage(self) -> serde_json::Value {
        match self {
            Refusal::RstStream => serde_json::json!({"refused": "rst_stream", "error_code": REFUSED_STREAM, "choices": []}),
            Refusal::GoAway { last_stream_id } => {
                serde_json::json!({"refused": "goaway", "error_code": NO_ERROR, "last_stream_id": last_stream_id, "choices": []})
            }
        }
    }
}

/// A disclosed refusal (`disclose_reset`, `PROTOCOL-V3.md` §5.4): `R` is the
/// plaintext from byte 0 of a server record to the end of the frame that
/// refuses the request's `stream`, walked frame by frame:
///
///   * the refusal: RST_STREAM on `stream` with REFUSED_STREAM (7), or GOAWAY
///     on stream 0 with NO_ERROR whose last-stream-id is below `stream`
///     (`rst_allowed` false: only the GOAWAY form, for a request none of whose
///     records reached the provider);
///   * before it only what the error head allows before a response head:
///     SETTINGS, PING, WINDOW_UPDATE on stream 0, WINDOW_UPDATE on `stream`,
///     a frame of the probe stream, and a GOAWAY that does not refuse
///     `stream` (last-stream-id at least `stream`).
///
/// So the walk proves that the provider sent nothing else on the request's
/// stream (no response HEADERS, no DATA) between the record it starts at and
/// the refusal; the caller makes sure that record is no later than the first
/// one of the request's interval. A refusal of another stream, of the probe
/// stream, a reset with another code, or a GOAWAY with an error (a connection
/// error the client's own frames may have caused) is refused.
pub fn parse_refusal(r: &[u8], stream: u32, rst_allowed: bool) -> Result<Refusal> {
    if stream == PROBE_STREAM || stream == 0 {
        bail!("refusal R: not a request stream");
    }
    let mut p = 0usize;
    loop {
        let (len, ty, flags, s) = parse_header(&r[p..]).ok_or_else(|| anyhow!("refusal R: a partial frame header"))?;
        if len > MAX_FRAME {
            bail!("refusal R: frame of {len} bytes");
        }
        let body = r.get(p + 9..p + 9 + len).ok_or_else(|| anyhow!("refusal R: a frame extends past the disclosed bytes"))?;
        let end = p + 9 + len == r.len();
        let goaway_last = (ty == GOAWAY && s == 0 && len >= 8).then(|| u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & 0x7fff_ffff);
        let code = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let refusal = match (ty, s) {
            (RST_STREAM, s) if s == stream && len == 4 && code(body) == REFUSED_STREAM && rst_allowed => Some(Refusal::RstStream),
            (GOAWAY, 0) if goaway_last.is_some_and(|l| l < stream) && code(&body[4..8]) == NO_ERROR => {
                Some(Refusal::GoAway { last_stream_id: goaway_last.unwrap_or(0) })
            }
            _ => None,
        };
        if let Some(refusal) = refusal {
            if !end {
                bail!("refusal R: must end with the refusing frame");
            }
            return Ok(refusal);
        }
        let ok = match (ty, s) {
            (SETTINGS, 0) => len % 6 == 0 && flags & !ACK == 0,
            (PING, 0) => len == 8,
            (GOAWAY, 0) => goaway_last.is_some_and(|l| l >= stream),
            (WINDOW_UPDATE, s) if len == 4 && (s == 0 || s == stream) => true,
            (ty, PROBE_STREAM) => PROBE_FRAMES.contains(&ty),
            _ => false,
        };
        if !ok {
            bail!("refusal R: a frame of type {ty} on stream {s} before the refusal (or a refusal that does not count)");
        }
        p += 9 + len;
        if end {
            bail!("refusal R: no refusal of the request's stream");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USAGE: &str = r#"{"id":"x","choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3},"model":"m"}"#;

    fn data(stream: u32, flags: u8, s: &str) -> Vec<u8> {
        frame(DATA, flags, stream, s.as_bytes())
    }

    fn venice_tail(stream: u32) -> Vec<u8> {
        // As observed: the usage event in its own DATA frame, a 14-byte
        // `data: [DONE]` frame, an empty DATA frame with END_STREAM.
        let mut r = data(stream, 0, &format!("data: {USAGE}\n\n"));
        r.extend(data(stream, 0, "data: [DONE]\n\n"));
        r.extend(data(stream, END_STREAM, ""));
        r
    }

    fn usage_of(r: &[u8], stream: u32) -> Result<serde_json::Value> {
        usage_event(&parse_usage_tail(r, stream)?)
    }

    #[test]
    fn head_layout() {
        let (h, offs) = head("api.venice.ai", "/api/v1/models", 42).unwrap();
        assert!(h.starts_with(PREFACE));
        // SETTINGS: three settings, HEADER_TABLE_SIZE 0, ENABLE_PUSH 0, INITIAL_WINDOW_SIZE 2^31-1.
        assert_eq!(&h[24..33], &[0, 0, 18, 4, 0, 0, 0, 0, 0]);
        assert_eq!(&h[33..51], &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff]);
        assert_eq!(&h[51..64], &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0]);
        // HEADERS on stream 1, END_STREAM | END_HEADERS.
        let block_len = h[66] as usize;
        assert_eq!(&h[64..73], &[0, 0, block_len as u8, 1, 5, 0, 0, 0, 1]);
        let block = &h[73..73 + block_len];
        assert_eq!(&block[..3], &[0x82, 0x87, 0x01]);
        assert_eq!(block[3] as usize, "api.venice.ai".len());
        assert_eq!(offs.len(), 42);
        assert!(offs.windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(&h[offs[0] - 9..offs[0]], &[0x57, 49, b'B', b'e', b'a', b'r', b'e', b'r', b' ']);
        assert!(offs.iter().all(|o| h[*o] == 0));
        // The key ends the block; RST_STREAM(CANCEL) on stream 1 ends the head.
        assert_eq!(offs[41] + 1, 73 + block_len);
        assert_eq!(&h[73 + block_len..], &[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8]);
        // With a key filled in, the block decodes to the probe request.
        let mut filled = block.to_vec();
        let at = offs[0] - 73;
        filled[at..at + 42].copy_from_slice(&[b'k'; 42]);
        let f = hpack::decode_block(&filled).unwrap();
        let s = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let got: Vec<(String, String)> = f.iter().map(|(n, v)| (s(n), s(v))).collect();
        assert_eq!(
            got,
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "api.venice.ai".into()),
                (":path".into(), "/api/v1/models".into()),
                ("authorization".into(), format!("Bearer {}", "k".repeat(42))),
            ]
        );
        assert!(head("h", "/p", 120).is_err());
    }

    /// The cross-language vectors (`client/src/h2-vectors.json`): what this
    /// module builds and decodes, for the reference client's self-check.
    fn vectors() -> serde_json::Value {
        let (template, offsets) = head("api.venice.ai", "/api/v1/models", 42).unwrap();
        let block = request_block("api.venice.ai", "/api/v1/chat/completions");
        let s = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let mut blocks = Vec::new();
        let huff = |text: &[u8]| {
            let h = hpack::huffman_encode(text);
            let mut v = vec![0x80 | h.len() as u8];
            v.extend(h);
            v
        };
        let mut b404 = vec![0x20, 0x8d, 0x0f, 0x10];
        b404.extend(huff(b"application/json"));
        b404.extend([0x00, 0x04, b'd', b'a', b't', b'e']);
        b404.extend(huff(b"Wed, 11 Nov 2026 12:00:00 GMT"));
        let mut b429 = vec![0x48];
        b429.extend(huff(b"429"));
        b429.extend([0x10]);
        b429.extend(huff(b"x-ratelimit"));
        b429.extend([0x02, b'n', b'o']);
        for b in [b404, b429, vec![0x88, 0x5f, 0x01, b'x']] {
            let fields: Vec<(String, String)> = hpack::decode_block(&b).unwrap().iter().map(|(n, v)| (s(n), s(v))).collect();
            blocks.push(serde_json::json!({"block": hex::encode(&b), "fields": fields}));
        }
        let refused: Vec<String> = [&[0xbe][..], &[0x3f, 0xe1, 0x1f], &[0x8d, 0x20], &[0x08, 0x05, b'4'], &[0x08, 0x81, 0x00]]
            .iter()
            .map(hex::encode)
            .collect();
        let all: Vec<u8> = (0..=255u8).collect();
        serde_json::json!({
            "head": {"host": "api.venice.ai", "probe_path": "/api/v1/models", "key_len": 42, "template": hex::encode(&template), "first_offset": offsets[0]},
            "request_block": {"host": "api.venice.ai", "path": "/api/v1/chat/completions", "block": hex::encode(&block)},
            "blocks": blocks,
            "refused_blocks": refused,
            "huffman_all_bytes": hex::encode(hpack::huffman_encode(&all)),
        })
    }

    #[test]
    fn client_vectors_are_current() {
        let on_disk: serde_json::Value = serde_json::from_str(include_str!("../../client/src/h2-vectors.json")).unwrap();
        assert_eq!(on_disk, vectors(), "regenerate with: cargo test -p cu-sidecar write_client_vectors -- --ignored");
        for b in on_disk["refused_blocks"].as_array().unwrap() {
            assert!(hpack::decode_block(&hex::decode(b.as_str().unwrap()).unwrap()).is_err(), "{b}");
        }
    }

    #[test]
    #[ignore]
    fn write_client_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../client/src/h2-vectors.json");
        std::fs::write(path, serde_json::to_string_pretty(&vectors()).unwrap() + "\n").unwrap();
    }

    #[test]
    fn request_block_layout() {
        let b = request_block("api.venice.ai", "/api/v1/chat/completions");
        assert_eq!(*b.last().unwrap(), 0xbe);
        // Everything but the credential reference decodes statelessly.
        let f = hpack::decode_block(&b[..b.len() - 1]).unwrap();
        let s = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let got: Vec<(String, String)> = f.iter().map(|(n, v)| (s(n), s(v))).collect();
        assert_eq!(
            got,
            vec![
                (":method".into(), "POST".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "api.venice.ai".into()),
                (":path".into(), "/api/v1/chat/completions".into()),
                ("content-type".into(), "application/json".into()),
            ]
        );
        assert_eq!(request_stream(1), 3);
        assert_eq!(request_stream(2), 5);
    }

    #[test]
    fn block_validation() {
        let ok = H2Block { probe_path: "/api/v1/models".into(), idle_secs: 300, max_requests: 100, max_lifetime_s: 3600, kinds: vec!["chat".into()] };
        ok.validate("api.venice.ai", 42).unwrap();
        for path in ["", "models", "/a?b", "/a/../b", "/a//b", "/a b", &format!("/{}", "a".repeat(130))] {
            let b = H2Block { probe_path: path.into(), ..ok.clone() };
            assert!(b.validate("api.venice.ai", 42).is_err(), "{path}");
        }
        assert!(ok.validate("api.venice.ai", 120).is_err());
        assert!(ok.validate("bad host", 42).is_err());
        assert!(H2Block { idle_secs: 5, ..ok.clone() }.validate("h", 42).is_err());
        // The node idles `idle_secs - 10`, at least 10 s: 20 is the smallest.
        for bad in [10, 19, 3601] {
            assert!(H2Block { idle_secs: bad, ..ok.clone() }.validate("h", 42).is_err(), "{bad}");
        }
        for good in [MIN_IDLE_SECS, 3600] {
            H2Block { idle_secs: good, ..ok.clone() }.validate("h", 42).unwrap();
        }
        assert!(H2Block { max_requests: 0, ..ok.clone() }.validate("h", 42).is_err());
        // The kinds: chat, or chat and images, nothing else.
        let kinds = |k: &[&str]| H2Block { kinds: k.iter().map(|s| s.to_string()).collect(), ..ok.clone() };
        assert!(kinds(&["chat", "images"]).validate("h", 42).is_ok());
        for bad in [&[][..], &["images"], &["images", "chat"], &["chat", "chat"], &["chat", "video"], &["chat", "images", "images"]] {
            assert!(kinds(bad).validate("h", 42).is_err(), "{bad:?}");
        }
        assert!(kinds(&["chat", "images"]).serves("images") && !ok.serves("images"));
        // A chat-only block serializes as it did before the field existed.
        assert!(!serde_json::to_string(&ok).unwrap().contains("kinds"));
        assert!(serde_json::to_string(&kinds(&["chat", "images"])).unwrap().contains(r#""kinds":["chat","images"]"#));
    }

    #[test]
    fn windows_cover_head_tail_and_last_byte() {
        let payload = vec![0u8; 5000 + 16];
        // header + type byte
        let w = windows_for(3, &payload, &[1; 9], &[]).unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!((w[0].off, w[0].ct.len(), w[0].sel_start, w[0].expected.len()), (0, 16, 0, 9));
        assert_eq!((w[1].off, w[1].ct.len(), w[1].sel_start), (4992, 8, 7));
        assert_eq!(w[1].expected, vec![0x17]);
        // suffix tail
        let w = windows_for(3, &payload, &[1; 9], &[2; 100]).unwrap();
        assert_eq!(w[1].off % 16, 0);
        assert_eq!(w[1].off + w[1].sel_start + 101, 5000);
        assert_eq!(*w[1].expected.last().unwrap(), 0x17);
        // whole record
        let w = windows_for(0, &vec![0u8; 10 + 16], &[1; 9], &[]).unwrap();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].expected.len(), 10);
        // every window passes the statement's shape checks
        for (head, tail) in [(9usize, 0usize), (9, 100), (4999, 0), (0, 0), (17, 3)] {
            let w = windows_for(1, &payload, &vec![1; head], &vec![2; tail]).unwrap();
            let p = zkbench::statements::PiWin { anchor: [0; 32], key_updates: 0, windows: w };
            zkbench::statements::check_pi_win(&p).unwrap();
        }
        // does not fit / no content
        assert!(windows_for(0, &vec![0u8; 10 + 16], &[1; 9], &[2; 1]).is_err());
        assert!(windows_for(0, &[0u8; 16], &[], &[]).is_err());
    }

    #[test]
    fn usage_tail_as_observed() {
        let v = usage_of(&venice_tail(3), 3).unwrap();
        assert_eq!(v["usage"]["prompt_tokens"], 7);
        // Another stream's id anywhere is refused.
        assert!(usage_of(&venice_tail(3), 5).is_err());
        assert!(usage_of(&venice_tail(5), 3).is_err());
    }

    #[test]
    fn usage_tail_starting_inside_a_frame() {
        // The usage event follows an earlier event in the same DATA frame:
        // R starts at the LF that ends that event's blank line.
        let mut r = format!("\ndata: {USAGE}\n\n").into_bytes();
        r.extend(data(3, 0, "data: [DONE]\n\n"));
        r.extend(data(3, END_STREAM, ""));
        usage_of(&r, 3).unwrap();
        // Everything in one frame, END_STREAM on an empty frame.
        let mut r = format!("\ndata: {USAGE}\n\ndata: [DONE]\n\n").into_bytes();
        r.extend(data(3, END_STREAM, ""));
        usage_of(&r, 3).unwrap();
        // A frame boundary inside the event.
        let (a, b) = USAGE.split_at(20);
        let mut r = format!("\ndata: {a}").into_bytes();
        r.extend(data(3, 0, &format!("{b}\n\ndata: [DONE]\n\n")));
        r.extend(data(3, END_STREAM, ""));
        usage_of(&r, 3).unwrap();
        // Without the LF a "data: " could sit inside a JSON string.
        let mut r = format!("data: {USAGE}\n\ndata: [DONE]\n\n").into_bytes();
        r.extend(data(3, END_STREAM, ""));
        assert!(usage_of(&r, 3).is_err());
    }

    #[test]
    fn usage_tail_control_frames_and_trailers() {
        let mut r = data(3, 0, &format!("data: {USAGE}\n\n"));
        r.extend(frame(PING, 0, 0, &[9; 8]));
        r.extend(frame(WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0]));
        r.extend(data(3, 0, "data: [DONE]\n\n"));
        r.extend(frame(SETTINGS, ACK, 0, &[]));
        r.extend(frame(HEADERS, END_STREAM | END_HEADERS, 3, &[0x00, 0x01, b't', 0x01, b'v']));
        r.extend(frame(GOAWAY, 0, 0, &[0; 8]));
        usage_of(&r, 3).unwrap();
        // Frames the grammar does not know, or on another stream.
        for bad in [
            frame(HEADERS, END_HEADERS, 5, &[0x88]),
            frame(DATA, 0, 5, b"x"),
            frame(RST_STREAM, 0, 3, &[0; 4]),
            frame(9, END_HEADERS, 3, &[]),
            frame(5, 0, 3, &[0; 4]),
            frame(WINDOW_UPDATE, 0, 7, &[0; 4]),
            frame(PING, 0, 3, &[0; 8]),
            frame(DATA, 8, 3, &[0]),
        ] {
            let mut r = data(3, 0, &format!("data: {USAGE}\n\n"));
            r.extend(&bad);
            r.extend(data(3, 0, "data: [DONE]\n\n"));
            r.extend(data(3, END_STREAM, ""));
            assert!(usage_of(&r, 3).is_err(), "{bad:?}");
        }
    }

    /// A late answer to the probe GET (stream 1) inside a usage tail is
    /// skipped: frames of stream 1 only, payloads left out of the text.
    #[test]
    fn usage_tail_skips_late_frames_of_the_probe_stream() {
        let probe = [
            frame(HEADERS, END_HEADERS, PROBE_STREAM, &[0x88]),
            frame(DATA, 0, PROBE_STREAM, b"{\"data\":[]}\x00\x00 not text"),
            frame(CONTINUATION, END_HEADERS, PROBE_STREAM, &[0x00]),
            frame(DATA, END_STREAM, PROBE_STREAM, b""),
            frame(RST_STREAM, 0, PROBE_STREAM, &[0, 0, 0, 8]),
            frame(WINDOW_UPDATE, 0, PROBE_STREAM, &[0, 0, 1, 0]),
        ];
        // Before the usage event's frame (R starting at a line feed inside the
        // previous frame), between its frames, and after END_STREAM.
        let usage = data(3, 0, &format!("data: {USAGE}\n\n"));
        for at in 0..3 {
            let mut r = Vec::new();
            if at == 0 {
                r.extend(b"\n");
                r.extend(&probe[0]);
                r.extend(&probe[1]);
                r.extend(&usage[9..]);
                // (a raw LF must be followed by "data: ": not this one)
                assert!(usage_of(&r, 3).is_err());
                r = Vec::new();
                r.extend(&usage);
                for f in &probe {
                    r.extend(f);
                }
                r.extend(data(3, 0, "data: [DONE]\n\n"));
                r.extend(data(3, END_STREAM, ""));
            } else if at == 1 {
                r.extend(&usage);
                r.extend(data(3, 0, "data: [DONE]\n\n"));
                for f in &probe {
                    r.extend(f);
                }
                r.extend(data(3, END_STREAM, ""));
            } else {
                r.extend(venice_tail(3));
                for f in &probe {
                    r.extend(f);
                }
            }
            let v = usage_of(&r, 3).unwrap();
            assert_eq!(v["usage"]["prompt_tokens"], 7, "case {at}");
        }
        // Nothing of the probe's payload joins the event stream, and other
        // frame types, or other streams, are still refused.
        for bad in [frame(PING, 0, PROBE_STREAM, &[0; 8]), frame(SETTINGS, 0, PROBE_STREAM, &[]), frame(DATA, 0, 5, b"x"), frame(HEADERS, END_HEADERS, 7, &[0x88])] {
            let mut r = usage.clone();
            r.extend(&bad);
            r.extend(data(3, 0, "data: [DONE]\n\n"));
            r.extend(data(3, END_STREAM, ""));
            assert!(usage_of(&r, 3).is_err(), "{bad:?}");
        }
        // A probe DATA frame cannot stand in for the request's own: text in it
        // is not the request's event stream.
        let mut r = data(3, 0, &format!("data: {USAGE}\n\n"));
        r.extend(frame(DATA, 0, PROBE_STREAM, b"data: [DONE]\n\n"));
        r.extend(data(3, END_STREAM, ""));
        assert!(usage_of(&r, 3).is_err());
    }

    #[test]
    fn usage_tail_must_end_the_stream_once() {
        // No END_STREAM.
        let mut r = data(3, 0, &format!("data: {USAGE}\n\n"));
        r.extend(data(3, 0, "data: [DONE]\n\n"));
        assert!(usage_of(&r, 3).is_err());
        // DATA after END_STREAM.
        let mut r = venice_tail(3);
        r.extend(data(3, 0, "x"));
        assert!(usage_of(&r, 3).is_err());
        // Truncated frame, and a frame longer than R.
        let r = venice_tail(3);
        assert!(usage_of(&r[..r.len() - 3], 3).is_err());
        let mut r = venice_tail(3);
        r[2] += 1;
        assert!(usage_of(&r, 3).is_err());
        // Bytes after the last frame that are not a frame.
        let mut r = venice_tail(3);
        r.extend(b"data");
        assert!(usage_of(&r, 3).is_err());
    }

    #[test]
    fn usage_text_is_exactly_one_usage_event() {
        let tail = |text: &str| {
            let mut r = data(3, 0, text);
            r.extend(data(3, END_STREAM, ""));
            r
        };
        usage_of(&tail(&format!("data: {USAGE}\n\ndata: [DONE]\n\n")), 3).unwrap();
        let content = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;
        for text in [
            // an earlier event before the usage event
            format!("data: {content}\n\ndata: {USAGE}\n\ndata: [DONE]\n\n"),
            // no [DONE]
            format!("data: {USAGE}\n\n"),
            // something after [DONE]
            format!("data: {USAGE}\n\ndata: [DONE]\n\ndata: x\n\n"),
            // a content event presented as the usage event
            format!("data: {content}\n\ndata: [DONE]\n\n"),
            // no token counts
            "data: {\"choices\":[],\"usage\":{}}\n\ndata: [DONE]\n\n".to_string(),
            // CRLF line ends
            format!("data: {USAGE}\r\n\r\ndata: [DONE]\r\n\r\n"),
        ] {
            assert!(usage_of(&tail(&text), 3).is_err(), "{text}");
        }
    }

    #[test]
    fn model_output_cannot_fake_a_tail() {
        // Text a client can make the model emit arrives JSON-escaped inside a
        // content event: its quotes are backslash-escaped and it holds no raw
        // LF or NUL, so no position inside it starts a valid R.
        let fake = format!("data: {USAGE}\n\ndata: [DONE]\n\n");
        let escaped = serde_json::to_string(&fake).unwrap();
        let event = format!("data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}}}}]}}\n\n");
        assert!(!event[..event.len() - 2].contains('\n'));
        let mut stream = data(3, 0, &event);
        stream.extend(data(3, 0, "data: [DONE]\n\n"));
        stream.extend(data(3, END_STREAM, ""));
        for start in 0..stream.len() {
            assert!(usage_of(&stream[start..], 3).is_err(), "R from byte {start}");
        }
    }

    #[test]
    fn error_head_forms() {
        let head = |flags: u8, stream: u32, block: &[u8]| frame(HEADERS, flags, stream, block);
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x01, b'x'];
        assert_eq!(parse_error_head(&head(END_HEADERS, 3, &block), 3).unwrap(), 404);
        assert_eq!(parse_error_head(&head(END_HEADERS | END_STREAM, 3, &block), 3).unwrap(), 404);
        // another stream, no END_HEADERS, padded, priority, a DATA frame
        assert!(parse_error_head(&head(END_HEADERS, 5, &block), 3).is_err());
        assert!(parse_error_head(&head(0, 3, &block), 3).is_err());
        assert!(parse_error_head(&head(END_HEADERS | 0x8, 3, &block), 3).is_err());
        assert!(parse_error_head(&head(END_HEADERS | 0x20, 3, &block), 3).is_err());
        assert!(parse_error_head(&frame(DATA, 0, 3, &block), 3).is_err());
        // a success status, bytes after the frame, a short frame
        assert!(parse_error_head(&head(END_HEADERS, 3, &[0x88]), 3).is_err());
        let mut r = head(END_HEADERS, 3, &block);
        r.push(0);
        assert!(parse_error_head(&r, 3).is_err());
        let r = head(END_HEADERS, 3, &block);
        assert!(parse_error_head(&r[..r.len() - 1], 3).is_err());
        assert!(parse_error_head(&r[..5], 3).is_err());
        // the reserved bit set in the stream id
        let mut r = head(END_HEADERS, 3, &block);
        r[5] |= 0x80;
        assert!(parse_error_head(&r, 3).is_err());
    }

    /// The response head need not start its record: the frames before it in
    /// the record (stream 0 control frames, a WINDOW_UPDATE on the stream,
    /// the probe's late answer) come first in R, whole.
    #[test]
    fn error_head_after_other_frames_in_its_record() {
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x01, b'x'];
        let head = frame(HEADERS, END_HEADERS, 3, &block);
        let before = [
            frame(WINDOW_UPDATE, 0, 0, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, PROBE_STREAM, &[0, 0, 1, 0]),
            frame(SETTINGS, ACK, 0, &[]),
            frame(PING, ACK, 0, &[1; 8]),
            frame(DATA, END_STREAM, PROBE_STREAM, b"{\"data\":[]}"),
            frame(HEADERS, END_HEADERS, PROBE_STREAM, &[0x88]),
            frame(RST_STREAM, 0, PROBE_STREAM, &[0, 0, 0, 8]),
            frame(GOAWAY, 0, 0, &[0; 8]),
        ];
        let mut r: Vec<u8> = before.concat();
        r.extend(&head);
        assert_eq!(parse_error_head(&r, 3).unwrap(), 404);
        for (i, f) in before.iter().enumerate() {
            let mut r = f.clone();
            r.extend(&head);
            assert_eq!(parse_error_head(&r, 3).unwrap(), 404, "prefix {i}");
        }
        // Not allowed before it: anything of the request's stream but a
        // WINDOW_UPDATE, another request stream, unknown kinds, a frame that
        // runs into the head, a prefix with no head at all.
        for bad in [
            frame(DATA, 0, 3, b"private"),
            frame(HEADERS, 0, 5, &[0x88]),
            frame(DATA, 0, 5, b"x"),
            frame(RST_STREAM, 0, 3, &[0; 4]),
            frame(PING, 0, 3, &[0; 8]),
            frame(5, 0, 0, &[0; 4]),
            frame(WINDOW_UPDATE, 0, 5, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0, 0]),
            frame(WINDOW_UPDATE, 0, 0, &[0, 0, 1]),
        ] {
            let mut r = bad.clone();
            r.extend(&head);
            assert!(parse_error_head(&r, 3).is_err(), "{bad:?}");
        }
        let mut r = frame(PING, ACK, 0, &[1; 8]);
        r[2] = 12; // its length runs into the head
        r.extend(&head);
        assert!(parse_error_head(&r, 3).is_err());
        assert!(parse_error_head(&frame(PING, ACK, 0, &[1; 8]), 3).is_err());
        // The head must still end R exactly.
        let mut r = before[0].clone();
        r.extend(&head);
        r.extend(frame(DATA, 0, 3, b"{}"));
        assert!(parse_error_head(&r, 3).is_err());
    }

    fn goaway(last: u32, code: u32) -> Vec<u8> {
        let mut p = last.to_be_bytes().to_vec();
        p.extend(code.to_be_bytes());
        frame(GOAWAY, 0, 0, &p)
    }

    /// `disclose_reset` (§5.4): RST_STREAM(REFUSED_STREAM) on the request's
    /// stream or GOAWAY(NO_ERROR) below it, after only frames that carry
    /// nothing of the client's and nothing of the request's response.
    #[test]
    fn refusal_forms() {
        let rst = |stream: u32, code: u32| frame(RST_STREAM, 0, stream, &code.to_be_bytes());
        assert_eq!(parse_refusal(&rst(3, 7), 3, true).unwrap(), Refusal::RstStream);
        assert_eq!(parse_refusal(&goaway(1, 0), 3, true).unwrap(), Refusal::GoAway { last_stream_id: 1 });
        assert_eq!(parse_refusal(&goaway(1, 0), 3, false).unwrap(), Refusal::GoAway { last_stream_id: 1 });
        // The reserved bit of the last-stream-id is ignored.
        assert_eq!(parse_refusal(&goaway(0x8000_0001, 0), 5, true).unwrap(), Refusal::GoAway { last_stream_id: 1 });
        // GOAWAY with debug data.
        let mut g = 3u32.to_be_bytes().to_vec();
        g.extend(0u32.to_be_bytes());
        g.extend(b"shutting down");
        assert_eq!(parse_refusal(&frame(GOAWAY, 0, 0, &g), 5, true).unwrap(), Refusal::GoAway { last_stream_id: 3 });
        let before = [
            frame(WINDOW_UPDATE, 0, 0, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, PROBE_STREAM, &[0, 0, 1, 0]),
            frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]),
            frame(SETTINGS, ACK, 0, &[]),
            frame(PING, 0, 0, &[1; 8]),
            frame(DATA, END_STREAM, PROBE_STREAM, b"{\"data\":[]}"),
            frame(RST_STREAM, 0, PROBE_STREAM, &[0, 0, 0, 7]),
            goaway(3, 0),
            goaway(0x7fff_ffff, 0),
        ];
        let mut r: Vec<u8> = before.concat();
        r.extend(rst(3, 7));
        assert_eq!(parse_refusal(&r, 3, true).unwrap(), Refusal::RstStream);
        for (i, f) in before.iter().enumerate() {
            let mut r = f.clone();
            r.extend(rst(3, 7));
            assert_eq!(parse_refusal(&r, 3, true).unwrap(), Refusal::RstStream, "prefix {i}");
        }
    }

    /// What a client could point at instead of a refusal of a request the
    /// provider did not process: each is refused.
    #[test]
    fn refusals_that_do_not_count() {
        let rst = |stream: u32, code: u32| frame(RST_STREAM, 0, stream, &code.to_be_bytes());
        let block = [0x88];
        for (what, r, rst_ok) in [
            ("another reset code (CANCEL)", rst(3, 8), true),
            ("NO_ERROR reset", rst(3, 0), true),
            ("a reset of another request stream", rst(5, 7), true),
            ("a reset of the probe stream", rst(PROBE_STREAM, 7), true),
            ("a reset before any record was written", rst(3, 7), false),
            ("GOAWAY that covers the stream", goaway(3, 0), true),
            ("GOAWAY with a connection error", goaway(1, 1), true),
            ("GOAWAY ENHANCE_YOUR_CALM", goaway(1, 11), true),
            ("a short GOAWAY", frame(GOAWAY, 0, 0, &[0, 0, 0, 1]), true),
            ("GOAWAY on a stream", frame(GOAWAY, 0, 3, &[0, 0, 0, 1, 0, 0, 0, 0]), true),
            ("a reset with a long payload", frame(RST_STREAM, 0, 3, &[0, 0, 0, 7, 0]), true),
            ("nothing", Vec::new(), true),
        ] {
            assert!(parse_refusal(&r, 3, rst_ok).is_err(), "{what}");
        }
        // No refusal of the probe stream's request itself.
        assert!(parse_refusal(&rst(PROBE_STREAM, 7), PROBE_STREAM, true).is_err());
        // A response head, DATA or trailers of the stream before the reset:
        // the provider processed it.
        for bad in [
            frame(HEADERS, END_HEADERS, 3, &block),
            frame(HEADERS, END_HEADERS | END_STREAM, 3, &block),
            frame(DATA, 0, 3, b"data: {}\n\n"),
            frame(HEADERS, END_HEADERS, 5, &block),
            frame(DATA, 0, 5, b"x"),
            frame(PING, 0, 3, &[0; 8]),
            frame(5, 0, 0, &[0; 4]),
            goaway(1, 2),
            frame(WINDOW_UPDATE, 0, 5, &[0, 0, 1, 0]),
            frame(WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0, 0]),
            frame(WINDOW_UPDATE, 0, 0, &[0, 0, 1]),
        ] {
            let mut r = bad.clone();
            r.extend(rst(3, 7));
            assert!(parse_refusal(&r, 3, true).is_err(), "{bad:?}");
            let mut r = bad.clone();
            r.extend(goaway(1, 0));
            assert!(parse_refusal(&r, 3, true).is_err(), "{bad:?} before GOAWAY");
        }
        // The refusal must end R; R must end on a frame boundary.
        let mut r = rst(3, 7);
        r.extend(frame(PING, 0, 0, &[0; 8]));
        assert!(parse_refusal(&r, 3, true).is_err());
        let r = rst(3, 7);
        assert!(parse_refusal(&r[..r.len() - 1], 3, true).is_err());
        let mut r = frame(PING, ACK, 0, &[1; 8]);
        r[2] = 12; // its length runs into the reset
        r.extend(rst(3, 7));
        assert!(parse_refusal(&r, 3, true).is_err());
        // The reserved bit in the reset's stream id: not the request's stream.
        let mut r = rst(3, 7);
        r[5] |= 0x80;
        assert!(parse_refusal(&r, 3, true).is_err());
    }

    // §5.4's usage event rule on framing "2": the shapes the providers send
    // (2026-11-12), and content next to usage, which is refused.
    const OPENROUTER_LAST: &str = r#"{"id":"gen-1","object":"chat.completion.chunk","model":"liquid/lfm-2.5-2.6b:free","provider":"Liquid","service_tier":null,"choices":[{"index":0,"delta":{"content":"","role":"assistant"},"finish_reason":"length","native_finish_reason":"length"}],"usage":{"prompt_tokens":13,"completion_tokens":4,"total_tokens":17,"cost":0}}"#;
    const CLOUDFLARE_LAST: &str = r#"{"id":"id-1","object":"chat.completion.chunk","model":"@cf/meta/llama-3.2-1b-instruct","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":14,"completion_tokens":3,"total_tokens":17,"neurons":0.08}}"#;

    fn tail_with(stream: u32, events: &[&str]) -> Vec<u8> {
        let mut r = Vec::new();
        for e in events {
            r.extend(data(stream, 0, &format!("data: {e}\n\n")));
        }
        r.extend(data(stream, 0, "data: [DONE]\n\n"));
        r.extend(data(stream, END_STREAM, ""));
        r
    }

    #[test]
    fn usage_event_with_an_empty_choice() {
        for ev in [OPENROUTER_LAST, CLOUDFLARE_LAST] {
            let v = usage_of(&tail_with(3, &[ev]), 3).unwrap();
            assert!(v["usage"]["completion_tokens"].as_u64().is_some());
            // R from the line feed before the event inside one frame.
            let text = format!("x\n\ndata: {ev}\n\n");
            let mut f = data(3, 0, &text);
            f.extend(data(3, END_STREAM, "data: [DONE]\n\n"));
            let at = 9 + text.find("\ndata: ").unwrap();
            assert!(usage_of(&f[at..], 3).is_ok());
        }
        for bad in [
            r#"{"choices":[{"index":0,"delta":{"content":"Hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"reasoning":"hm"}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"refusal":"no"}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
        ] {
            assert!(usage_of(&tail_with(3, &[bad]), 3).is_err(), "{bad}");
        }
    }

    #[test]
    fn usage_on_every_chunk_discloses_only_the_last_event() {
        // Cloudflare: every chunk carries usage. Only the last event before
        // [DONE] may be disclosed: R holding an earlier (content) event as
        // well is refused, and a content chunk is never a usage event.
        let content = r#"{"choices":[{"index":0,"delta":{"content":"Hello"}}],"usage":{"prompt_tokens":0,"completion_tokens":1}}"#;
        let r = tail_with(3, &[content, CLOUDFLARE_LAST]);
        let first_len = 9 + format!("data: {content}\n\n").len();
        assert!(usage_of(&r, 3).is_err(), "R starting at the content event");
        assert!(usage_of(&r[first_len..], 3).is_ok());
        // The content chunk as the last event (usage merged into content).
        assert!(usage_of(&tail_with(3, &[CLOUDFLARE_LAST, content]), 3).is_err());
        // Both events in one frame, R starting at the content one's line.
        let text = format!("x\ndata: {content}\n\ndata: {CLOUDFLARE_LAST}\n\n");
        let mut f = data(3, 0, &text);
        f.extend(data(3, END_STREAM, "data: [DONE]\n\n"));
        assert!(usage_of(&f[10..], 3).is_err());
        let last = 9 + text.rfind("\ndata: ").unwrap();
        assert!(usage_of(&f[last..], 3).is_ok());
    }
}
