//! A framing-"2" connection (`PROTOCOL-V3.md` §5, §12.6, §12.8):
//! one two-party handshake, N writes the HTTP/2 connection head with the
//! credential once in epoch 0, and C then sends sequential requests that
//! refer to it by HPACK index.
//!
//! Security-critical rules, all enforced here:
//!   * Every client record is one HTTP/2 frame, queued in arrival order (the
//!     order of its TLS sequence number) and written to the upstream only
//!     after a π_WIN that covers it verified, and, for a request's records,
//!     only up to the client's `release`.
//!   * N builds every π_WIN and π_C3S parameter from its own buffers: the
//!     queued client records, the server records it received.
//!   * A request's disclosure covers only server records received after N
//!     wrote that request's first record (`S_k`), runs to the last server
//!     record N holds, and must show the request's stream ending.
//!   * After an error, an abort or a failed proof the connection is closed;
//!     only a settled 2xx request leaves it open for the next one.

use std::collections::VecDeque;

use super::*;
use crate::h2::{self, Ctl};

/// Upstream bytes after which a connection is closed at its next settlement:
/// its receive window (2^31-1, set by the connection head) is never
/// replenished, so it is retired long before the window can run out.
pub(crate) const H2_CONN_SOFT_BYTES: usize = 1 << 30;
/// The most a connection may receive at all: the soft limit, the request in
/// flight when it was reached (at most one response cap) and one more.
pub(crate) const H2_CONN_MAX_BYTES: usize = H2_CONN_SOFT_BYTES + 2 * MAX_SERVER_BYTES;
/// Most control records queued unproven.
const MAX_QUEUED_CTL: usize = 16;
/// Control records a connection may carry in all (`ctl_allowance`): this many
/// at once, and one more every `CTL_REFILL` since the connection head was
/// written. Each costs N a π_WIN (and, when the client runs it on a socket of
/// its own, a fresh proof setup) with no request and no reservation behind
/// it, so their number is bounded apart from `h2.max_requests`. An honest
/// client sends one SETTINGS ACK per SETTINGS of the provider, one PING ACK
/// per PING and at most one RST_STREAM per request; a provider that pings
/// more often than every `CTL_REFILL` for longer than the burst lasts is not
/// served (keep-alive pings are tens of seconds apart).
/// `crypto/tools/provider-profile-check.py` keeps a copy of `CTL_BURST`,
/// `CTL_REFILL` and `MAX_QUEUED_CTL` for its check H10 (PROTOCOL-V3.md §5.6):
/// change both together.
pub(crate) const CTL_BURST: u64 = 16;
/// PING ACKs a request may carry that do not mark it (`Req::ctl_written`):
/// the acknowledgements an honest client owes for the provider's keep-alive
/// PINGs while it uploads. Each needs a server record since the previous
/// PING ACK of the connection (`H2::ping_ack_mark`). Keep-alive PINGs are
/// tens of seconds apart; two cover one that arrived just before
/// `request_ok` and one during a long upload.
const OWED_PING_ACKS: u8 = 2;
pub(crate) const CTL_REFILL: std::time::Duration = std::time::Duration::from_secs(10);
/// Most records an error head may span (a response head is about 1 kB).
const MAX_HEAD_RECORDS: usize = 8;
/// Server records kept from the start of a request's interval, beyond the
/// rolling tail of `RelayLog`: an error head or refusal near its start can
/// still be disclosed after a long response body pushed it out of the tail.
const PINNED_RECORDS: usize = 2 * MAX_HEAD_RECORDS;
/// A provider close that arrives less than this after N's last write of a
/// client record, on a connection that carried no request, may be the
/// provider's answer to that record: a record the provider rejects (a wrong
/// GCM tag, which π_WIN does not prove; an unsolicited SETTINGS ACK) is
/// answered within a round trip, far below this bound. Every client record
/// counts here, also the connection's first SETTINGS ACK and an owed PING
/// ACK (`H2::client_frames_before_request`).
pub(crate) const CLIENT_RECORD_ANSWER: std::time::Duration = std::time::Duration::from_secs(10);
/// A request's first record written this long before `h2.idle_secs` after
/// N's last write of the head or of a request record, or later, is a late
/// write (`Req::late_write`): the provider's idle close may cross it in
/// flight (the one-way delay from N to the provider, and the provider's
/// timer granularity, are far below this margin).
pub(crate) const LATE_WRITE_MARGIN: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
enum RecKind {
    Ctl(Ctl),
    Headers,
    Data { last: bool },
}

/// A client record held by N.
struct Rec {
    /// Its TLS sequence number under `c_ap_1` (the first record C writes
    /// after its Finished is 0).
    seq: u64,
    /// The record as received (header, ciphertext, tag).
    bytes: Vec<u8>,
    kind: RecKind,
    /// A verified π_WIN covers it.
    proven: bool,
    /// 1-based position among its request's records; 0 for a control record.
    req_idx: usize,
    /// The stream a control record names (RST_STREAM: the request in flight
    /// when it arrived; 0 otherwise). Fixed at arrival, not when its π_WIN
    /// batch is built: by then another request may be in flight.
    stream: u32,
}

enum WinInflight {
    /// The first `n` unproven queued records.
    Records(usize),
    /// The current request's error head (server records under `s_ap_0`).
    ErrorHead,
    /// A refusal of the current request's stream (`disclose_reset`).
    Refusal,
}

/// One request on the connection.
struct Req {
    n: u32,
    stream: u32,
    model: String,
    /// `Some(count)` for an image request (settled flat on `accept`).
    images: Option<u64>,
    /// Most upstream bytes its interval may hold (the response cap).
    cap: usize,
    body_len: usize,
    suffix: String,
    /// The public header block of its HEADERS frame.
    block: Vec<u8>,
    /// Records received (HEADERS and DATA), DATA payload bytes among them,
    /// and whether the body is complete.
    records: usize,
    data_bytes: usize,
    complete: bool,
    /// The client's release limit and the records written to the upstream.
    upto: usize,
    written: usize,
    released: bool,
    /// `S_k`: the index (among the server's application-data records since
    /// the connection began) of the first server record of this request's
    /// interval; set when N writes the request's first record.
    s_k: Option<usize>,
    /// The interval: server records since `S_k`, until the disclosure.
    interval_open: bool,
    recv: cu_crypto::transcript::Transcript,
    recv_records: usize,
    recv_bytes: usize,
    /// The request's records as written to the upstream.
    sent: cu_crypto::transcript::Transcript,
    /// The disclosed usage (or error status), settled once its proof verifies.
    usage: Option<serde_json::Value>,
    /// The proof the settlement waits for.
    settle_on: Option<&'static str>,
    attestation: Option<serde_json::Value>,
    /// A refusal of its stream was disclosed: nothing more of it is written.
    refused: bool,
    /// When N accepted it (`request_ok`).
    ok_at: std::time::Instant,
    /// Server application-data records received when N accepted it (as
    /// `RelayLog::server_app_records`): a refusal in an earlier record
    /// predates the request and refuses nothing, except a GOAWAY in a record
    /// from `early_from` on.
    ok_records: usize,
    /// The first server record (as `RelayLog::server_app_records`) of the
    /// run, ending at `ok_records`, that arrived at most the GOAWAY window
    /// (`goaway_window`) before `request_ok`, each less than `h2.idle_secs`
    /// after N's last write of the head or of a request record
    /// (`H2::early_from`): a GOAWAY(NO_ERROR) below the request's stream in
    /// one of them is the provider's shutdown racing the request, not an
    /// idle close, and refuses it. `ok_records` when there is none.
    early_from: usize,
    /// The index (as `RelayLog::server_app_records`) of the first server
    /// record that arrived after the GOAWAY window closed (`goaway_window`):
    /// a GOAWAY in it or later that arrived before the request's first
    /// record was written does not refuse it (it may be the provider's idle
    /// close). A GOAWAY after the first write is not a refusal either when
    /// that write came `h2.idle_secs` less `LATE_WRITE_MARGIN` or more after
    /// N's last write of the connection head or of a request record
    /// (`late_write`).
    late_from: Option<usize>,
    /// N wrote the request's first record no sooner than `h2.idle_secs` less
    /// `LATE_WRITE_MARGIN` after its last write of the head or of a request
    /// record (`last_req_write`): the provider's idle timer may have run out,
    /// or run out while the record was on its way, so a GOAWAY then is not a
    /// refusal. Control records do not count as activity, since a client can
    /// have them written at will and a provider need not count them.
    late_write: bool,
    /// The index of the first server record that arrived while the request
    /// was written in part and N had written none of its records for the
    /// GOAWAY window (`goaway_window`): the client held proven records back.
    /// A GOAWAY in it or later does not refuse the request, and a provider
    /// close from then on is not the provider's answer (`early_close`).
    stall_from: Option<usize>,
    /// A control record of the client was written while the request was in
    /// flight and not yet written in full (before its first record too):
    /// a provider close or GOAWAY that follows may be the client's doing (an
    /// unsolicited SETTINGS ACK is a connection error). The connection's
    /// first SETTINGS ACK does not count (`H2::settings_acked`), nor a PING
    /// ACK the client may owe the provider (`OWED_PING_ACKS`).
    ctl_written: bool,
    /// PING ACKs written inside the request that did not mark it.
    owed_ping_acks: u8,
    /// The first `PINNED_RECORDS` server application-data records of the
    /// interval (indices `s_k`, `s_k + 1`, ...), for `record_windows`.
    pinned: Vec<Record>,
}

/// Per-connection state of a framing-"2" connection.
pub(crate) struct H2 {
    cfg: h2::H2Block,
    /// The request path (the chat route of the offer's head template), and
    /// the images route when the connection serves image requests.
    path: String,
    images_path: Option<String>,
    /// Client bytes that do not yet form a record, the records held, and
    /// their size.
    pending: Vec<u8>,
    queue: VecDeque<Rec>,
    held: usize,
    next_seq: u64,
    /// The control frame the client declared for its next record.
    next_ctl: Option<Ctl>,
    win: Option<WinInflight>,
    /// Requests started on this connection.
    requests: u32,
    req: Option<Req>,
    tcp_closed: bool,
    /// A write to the provider failed (`write_record`): nothing more is
    /// written, and its close (`tcp_closed`) is about to be read.
    write_dead: bool,
    /// Set to end the session in order (the loop sends `closed`).
    pub(crate) closing: Option<&'static str>,
    conn_end: Option<tokio::time::Instant>,
    /// When the connection head was written, and whether that was within
    /// `H2_HEAD_PROMPT` of the provider's first byte.
    head_at: Option<std::time::Instant>,
    head_prompt: bool,
    /// A client record was written to the provider on this connection.
    client_written: bool,
    /// A control record of the client that may make the provider close was
    /// written: not the connection's first SETTINGS ACK, not a PING ACK that
    /// may answer a PING of the provider (`flush`).
    risky_ctl_written: bool,
    /// When N last wrote a record of the client (any, control records that
    /// are exempt elsewhere included): `CLIENT_RECORD_ANSWER`.
    last_client_write: Option<std::time::Instant>,
    /// The provider closed a connection that carried no request in a way the
    /// client may have caused (`close_may_be_clients`), set when the close
    /// arrived.
    close_after_client: bool,
    /// The client reported the provider's SETTINGS (`settings_seen`).
    settings_seen: bool,
    /// The first request's response began (told to the offer guard once).
    responded: bool,
    responded_told: bool,
    /// The provider closed before the request in flight was released: only
    /// a proven answer (`disclose_reset`, or `disclose_head` for an error
    /// head) may still settle it, until the session deadline.
    pub(crate) closed_early: bool,
    /// That close was marked as possibly the client's doing (`client_caused`
    /// in `upstream_closed_early`): an error head no longer settles it.
    closed_early_client: bool,
    /// Server application-data records received (as `RelayLog::server_app_records`).
    app_records: usize,
    /// When N last wrote to the provider (the head, a client record).
    last_write: Option<std::time::Instant>,
    /// When N last wrote the connection head or a record of a request (not a
    /// control record): what a provider's idle timer certainly counts.
    last_req_write: Option<std::time::Instant>,
    /// Control records accepted on this connection (`ctl_allowance`).
    ctl_records: u64,
    /// The latest server application-data records' arrivals, at most
    /// `RECENT_RECORDS` and none older than the longest GOAWAY window:
    /// (index, when, whether it arrived less than `h2.idle_secs` after N's
    /// last write of the head or of a request record). `Req::early_from`.
    recent: VecDeque<(usize, std::time::Instant, bool)>,
    /// The connection's first SETTINGS ACK was written. A provider sends its
    /// SETTINGS at the start of every connection and expects exactly this
    /// answer, whenever it comes: it is the one control record that cannot
    /// make a provider close (`Req::ctl_written`).
    settings_acked: bool,
    /// `app_records` when N last wrote a PING ACK: a PING ACK owed to the
    /// provider follows at least one server record (its PING) since the
    /// previous one.
    ping_ack_mark: usize,
    /// When N last wrote a control record of the client that may make a
    /// provider end the connection (not the first SETTINGS ACK, not a PING
    /// ACK after a server record) while no request was in flight or after
    /// the request in flight was written in full. A request accepted, or
    /// first written, within the GOAWAY window of it is marked like one
    /// inside which such a record was written (`Req::ctl_written`): the
    /// provider's reaction can arrive after the request's first record.
    ctl_outside_at: Option<std::time::Instant>,
}

impl H2 {
    fn new(cfg: h2::H2Block, path: String, images_path: Option<String>) -> Self {
        H2 {
            cfg,
            path,
            images_path,
            pending: Vec::new(),
            queue: VecDeque::new(),
            held: 0,
            next_seq: 0,
            next_ctl: None,
            win: None,
            requests: 0,
            req: None,
            tcp_closed: false,
            write_dead: false,
            closing: None,
            conn_end: None,
            head_at: None,
            head_prompt: false,
            client_written: false,
            risky_ctl_written: false,
            last_client_write: None,
            close_after_client: false,
            settings_seen: false,
            responded: false,
            responded_told: false,
            closed_early: false,
            closed_early_client: false,
            app_records: 0,
            last_write: None,
            last_req_write: None,
            ctl_records: 0,
            recent: VecDeque::new(),
            settings_acked: false,
            ping_ack_mark: 0,
            ctl_outside_at: None,
        }
    }

    /// True once, when the first response of the connection began.
    pub(crate) fn first_response(&mut self) -> bool {
        self.responded && !std::mem::replace(&mut self.responded_told, true)
    }

    /// The provider closed the connection on its head alone: soon after it
    /// was written (itself promptly after the provider's first byte), with no response to a
    /// request yet and nothing of the client's written since (`H2Guard`).
    pub(crate) fn open_failed(&self) -> bool {
        self.closed_on_head(std::time::Instant::now())
    }

    fn closed_on_head(&self, now: std::time::Instant) -> bool {
        !self.responded
            && !self.client_written
            && self.head_prompt
            && self.head_at.is_some_and(|t| now.saturating_duration_since(t) < H2_OPEN_WINDOW)
    }

    /// A provider close of a connection that carried no request may be the
    /// client's doing, so it is not "the provider closed the open, idle
    /// connection" (§12.10 row 5):
    ///
    /// - the client had a control record written whose effect on the
    ///   provider is the client's (an unsolicited SETTINGS ACK is a
    ///   connection error for some servers); the connection's first SETTINGS
    ///   ACK and a PING ACK after a server record do not count here: the
    ///   provider asks for the one, and ignores a PING ACK it did not ask for;
    /// - or the close arrived less than `CLIENT_RECORD_ANSWER` after N's last
    ///   write of any client record, exempt ones included: a record the
    ///   provider rejects (a wrong GCM tag, which π_WIN does not prove) is
    ///   answered within a round trip.
    ///
    /// A first SETTINGS ACK never written does not count (`close_may_be_clients`).
    pub(crate) fn client_frames_before_request(&self) -> bool {
        self.requests == 0 && (self.risky_ctl_written || self.close_after_client)
    }

    /// No request in flight: an expired deadline is the idle limit.
    pub(crate) fn idle(&self) -> bool {
        self.req.is_none()
    }

    /// Most client bytes held at once: the request being collected (its body,
    /// framing, and the HEADERS record) and a few control records.
    fn buffer_limit(&self) -> usize {
        let ctl = (MAX_QUEUED_CTL + 1) * 64;
        match &self.req {
            Some(q) => q.body_len + max_records(q.body_len) * 40 + 1024 + ctl,
            None => ctl,
        }
    }

    /// A complete server record, in arrival order: part of the current
    /// request's interval while it is open. A response past the request's
    /// cap ends the connection.
    pub(crate) fn server_record(&mut self, r: &Record) -> Result<()> {
        if r.ctype != CT_APPLICATION_DATA {
            return Ok(());
        }
        let index = self.app_records;
        self.app_records += 1;
        let now = std::time::Instant::now();
        let window = goaway_window(self.cfg.idle_secs);
        let last_req_write = self.last_req_write;
        let idle = std::time::Duration::from_secs(self.cfg.idle_secs);
        // Its arrival, for a GOAWAY that a request accepted soon after may
        // disclose (`Req::early_from`).
        while self.recent.front().is_some_and(|&(_, at, _)| now.saturating_duration_since(at) > MAX_GOAWAY_WINDOW)
            || self.recent.len() >= RECENT_RECORDS
        {
            self.recent.pop_front();
        }
        self.recent.push_back((index, now, last_req_write.is_some_and(|w| now < w + idle)));
        if let Some(q) = self.req.as_mut().filter(|q| q.late_from.is_none()) {
            // Past the window after `request_ok`, or as long after N's last
            // write of the head or of a request record as the provider may
            // keep an idle connection (H5): a GOAWAY from here on may be an
            // idle close the client waited for. Control records do not move
            // this: a client can have them written at will, and a provider
            // need not count them as activity.
            let cutoff = last_req_write.map_or(q.ok_at + window, |w| (q.ok_at + window).min(w + idle));
            if now >= cutoff {
                q.late_from = Some(index);
            }
        }
        if let Some(q) = self.req.as_mut().filter(|q| q.written > 0 && !q.released && q.stall_from.is_none()) {
            if stalled(last_req_write, now, window) {
                q.stall_from = Some(index);
            }
        }
        if let Some(q) = self.req.as_mut().filter(|q| q.interval_open) {
            q.recv.update(&r.header);
            q.recv.update(&r.payload);
            q.recv_records += 1;
            q.recv_bytes += 5 + r.payload.len();
            // The interval opens before any record of it is received, so the
            // first one seen is `s_k`, and `index` counts as `RelayLog` does.
            if q.pinned.len() < PINNED_RECORDS {
                q.pinned.push(r.clone());
            }
            self.responded = true;
            if q.recv_bytes > q.cap {
                bail!("the response to request {} exceeds {} bytes", q.n, q.cap);
            }
        }
        Ok(())
    }

    /// For a request accepted `now`: the first server record of the run,
    /// ending with the latest one, that arrived at most the GOAWAY window
    /// before `now` and less than `h2.idle_secs` after N's last write of the
    /// head or of a request record (`Req::early_from`); `app_records` when
    /// the latest one did not.
    fn early_from(&self, now: std::time::Instant) -> usize {
        let window = goaway_window(self.cfg.idle_secs);
        let mut from = self.app_records;
        for &(index, at, before_idle) in self.recent.iter().rev() {
            if !before_idle || now.saturating_duration_since(at) > window {
                break;
            }
            from = index;
        }
        from
    }

    fn idle_deadline(&self) -> tokio::time::Instant {
        let idle = tokio::time::Instant::now() + std::time::Duration::from_secs(self.cfg.idle_secs);
        self.conn_end.map_or(idle, |end| end.min(idle))
    }
}

/// Control records a connection may have carried in all, `age` after its
/// head was written: `CTL_BURST`, and one more per `CTL_REFILL`.
pub(crate) fn ctl_allowance(age: std::time::Duration) -> u64 {
    CTL_BURST + age.as_secs() / CTL_REFILL.as_secs()
}

/// N wrote no record of the request for `window` or longer (`last` is its
/// last write of one): a client that holds proven records back, not a
/// provider that answers a request it is being sent.
pub(crate) fn stalled(last: Option<std::time::Instant>, now: std::time::Instant, window: std::time::Duration) -> bool {
    last.is_some_and(|w| now.saturating_duration_since(w) >= window)
}

/// Whether the provider's close before a request was written in full may be
/// the client's doing (`client_caused`; then a disclosed error head no longer
/// settles it, §5.4.2): a control record
/// of the client (other than the connection's first SETTINGS ACK) went out
/// while the request was in flight, or the client held proven
/// records back for the GOAWAY window or longer before the close.
fn early_close_is_clients(q: &Req, last_req_write: Option<std::time::Instant>, now: std::time::Instant, window: std::time::Duration) -> bool {
    q.ctl_written || q.stall_from.is_some() || (q.written > 0 && stalled(last_req_write, now, window))
}

/// A control record that may make the provider end the connection was
/// written outside a request (`H2::ctl_outside_at`) less than `window` ago.
fn recent_ctl_outside(at: Option<std::time::Instant>, now: std::time::Instant, window: std::time::Duration) -> bool {
    at.is_some_and(|t| now.saturating_duration_since(t) < window)
}

/// Most records one request may arrive in: its HEADERS, and DATA frames that
/// average at least 4 KiB (a client sends full records and one for the suffix).
pub(crate) fn max_records(body_len: usize) -> usize {
    3 + body_len / 4096
}

/// The images route of an offer whose `h2` block serves image requests
/// (`None` when it does not): the path of the images endpoint's template.
pub(crate) fn images_path(offer: &Offer) -> Result<Option<String>> {
    if !offer.h2.as_ref().is_some_and(|b| b.serves("images")) {
        return Ok(None);
    }
    let ep = offer.endpoints.images.as_ref().ok_or_else(|| anyhow!("h2 kinds lists images, but the offer has no images endpoint"))?;
    Ok(Some(chat_path(&ep.head_template).context("the images endpoint's head template")?))
}

/// The path of a request route (`POST <path> HTTP/1.1` of a head template,
/// checked at startup): the offer's chat template, or its images endpoint's.
pub(crate) fn chat_path(head_template: &str) -> Result<String> {
    head_template
        .strip_prefix("POST ")
        .and_then(|t| t.split_once(" HTTP/1.1\r\n"))
        .map(|(p, _)| p.to_string())
        .filter(|p| h2::path_ok(p))
        .ok_or_else(|| anyhow!("the head template names no usable request path"))
}

/// The setup of a framing-"2" connection: no request terms, only the connection.
pub(crate) fn handle_setup(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    nonce_c: &str,
    escrow: Option<&str>,
    escrow_e: u64,
    armed: bool,
) -> Result<()> {
    let cfg = app.offer.h2.clone().ok_or_else(|| anyhow!("this sidecar offers no http: 2 sessions"))?;
    let (sid, nonce_n) = session_id(nonce_c, escrow, escrow_e)?;
    let (head, _) = h2::head(&app.offer.upstream_host, &cfg.probe_path, app.key.len())?;
    st.sid = Some(sid.clone());
    st.body_len = 0;
    st.head_len = head.len();
    st.h2 = Some(Box::new(H2::new(cfg.clone(), chat_path(&app.offer.head_template)?, images_path(&app.offer)?)));
    let _ = shared;
    st.run_dir = Some(init_run_dir(app, &sid)?);
    app.sessions.lock().unwrap().insert(sid.clone(), shared.clone());
    side(st, format!("setup sid={sid} http=2 armed={armed} node_settles={}", app.node_settles));
    let _ = to_client.send(Message::Text(
        serde_json::json!({
            "type":"ready","v":3,"http":"2","sid":sid,"nonce_n":hex::encode(nonce_n),
            "pubkey":app.offer.notary_pubkey,"armed":armed,"head_len":head.len(),"h2":cfg,
        })
        .to_string()
        .into(),
    ));
    Ok(())
}

/// The head template (zeros at the key's positions) and the key's positions.
pub(crate) fn head_template(app: &AppState, h: &H2) -> Result<(Vec<u8>, Vec<usize>)> {
    h2::head(&app.offer.upstream_host, &h.cfg.probe_path, app.key.len())
}

/// The connection head and the KeyUpdate are written: the connection is
/// open and idle.
pub(crate) fn head_written(st: &mut Session) {
    let Some(h) = st.h2.as_mut() else { return };
    h.conn_end = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(h.cfg.max_lifetime_s));
    h.head_at = Some(std::time::Instant::now());
    h.last_write = h.head_at;
    h.last_req_write = h.head_at;
    h.head_prompt = head_prompt(st.answered_at, std::time::Instant::now());
    st.deadline = Some(h.idle_deadline());
}

/// Whether a head written at `now` was prompt (`H2_HEAD_PROMPT`): measured
/// from the provider's first byte, after which every delay is the client's
/// (its 2PC steps, its Finished, π_NK, `release_head`). The dial does not
/// count: the client cannot make the provider answer sooner.
fn head_prompt(answered_at: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    answered_at.is_some_and(|t| now.saturating_duration_since(t) < H2_HEAD_PROMPT)
}

/// `request`: the terms of the next request (kind, model, cap or count, body length).
#[allow(clippy::too_many_arguments)]
pub(crate) fn on_request(
    app: &Arc<AppState>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    n: u32,
    kind: Option<&str>,
    model: String,
    max_tokens: u64,
    body_len: usize,
    suffix: Option<&str>,
    count: Option<u64>,
) -> Result<()> {
    if st.state != SessionState::Body {
        bail!("request before the connection head was written");
    }
    let sid = st.sid.clone().unwrap_or_default();
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("request on a session that is not framing 2"))?;
    if h.req.is_some() {
        bail!("a request is already in flight (requests are sequential)");
    }
    if h.tcp_closed || h.closing.is_some() {
        bail!("the connection is closing");
    }
    if n != h.requests + 1 {
        bail!("request number {n}, expected {}", h.requests + 1);
    }
    if !h.settings_seen {
        bail!("request before settings_seen (the provider's HEADER_TABLE_SIZE)");
    }
    if n > h.cfg.max_requests {
        bail!("request {n} exceeds max_requests {}", h.cfg.max_requests);
    }
    let images = match kind {
        None | Some("chat") => false,
        Some("images") => true,
        Some(other) => refuse!("unknown request kind {other:?}"),
    };
    if !app.offer.model_allowlist.is_empty() && !app.offer.model_allowlist.contains(&model) {
        refuse!("model {model:?} is not in the offer's model_allowlist");
    }
    // The suffix the request's last record must end with, its path, the
    // image count (an image request) and the response cap.
    let (canonical, path, image_count, cap) = if images {
        // An image request (A.13): the node rendered the suffix from its
        // signed offer; it is checked here byte for byte.
        let (Some(path), Some(ep)) = (h.images_path.as_ref(), app.offer.endpoints.images.as_ref()) else {
            refuse!("this connection serves no image requests");
        };
        if model.is_empty() || max_tokens != 0 {
            refuse!("an image request needs a model and no max_tokens");
        }
        let Some(suffix) = suffix else { refuse!("an image request needs the node's suffix") };
        let c = ep.check_suffix(&model, suffix).map_err(|e| Refused(e.to_string()))?;
        if count.is_some_and(|x| x != c) {
            refuse!("request count {count:?} differs from the suffix's count {c}");
        }
        (suffix.to_string(), path.clone(), Some(c), ep.max_response_bytes)
    } else {
        if model.is_empty() || max_tokens == 0 {
            refuse!("a request needs a model and max_tokens >= 1");
        }
        if max_tokens > app.offer.max_tokens_cap {
            refuse!("max_tokens {max_tokens} exceeds cap {}", app.offer.max_tokens_cap);
        }
        let canonical = app.offer.chat.render(&model, max_tokens);
        if suffix.is_some_and(|s| s != canonical) || count.is_some() {
            refuse!("a chat request's suffix is the canonical one and it has no count");
        }
        (canonical, h.path.clone(), None, MAX_SERVER_BYTES)
    };
    if body_len <= canonical.len() || body_len > app.max_body {
        refuse!("declared body length {body_len} outside {}..={}", canonical.len() + 1, app.max_body);
    }
    let stream = h2::request_stream(n);
    let block = h2::request_block(&app.offer.upstream_host, &path);
    let ok_at = std::time::Instant::now();
    let ctl_before = recent_ctl_outside(h.ctl_outside_at, ok_at, goaway_window(h.cfg.idle_secs));
    let early_from = h.early_from(ok_at);
    h.requests = n;
    h.req = Some(Req {
        n,
        stream,
        model: model.clone(),
        images: image_count,
        cap,
        body_len,
        suffix: canonical.clone(),
        block,
        records: 0,
        data_bytes: 0,
        complete: false,
        upto: 0,
        written: 0,
        released: false,
        s_k: None,
        interval_open: false,
        recv: Default::default(),
        recv_records: 0,
        recv_bytes: 0,
        sent: Default::default(),
        usage: None,
        settle_on: None,
        attestation: None,
        refused: false,
        ok_at,
        ok_records: h.app_records,
        early_from,
        late_from: None,
        late_write: false,
        stall_from: None,
        ctl_written: ctl_before,
        owed_ping_acks: 0,
        pinned: Vec::new(),
    });
    // The per-request limit: up to the release, then
    // again from it.
    st.deadline = Some(tokio::time::Instant::now() + SESSION_TIMEOUT);
    side(st, format!("request n={n} stream={stream} model={model} body_len={body_len} max_tokens={max_tokens} images={image_count:?}"));
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"request_ok","sid":sid,"n":n,"stream":stream,"suffix":canonical}).to_string().into(),
    ));
    Ok(())
}

/// `settings_seen`: the provider's `SETTINGS_HEADER_TABLE_SIZE` as the
/// client read it (`None`: not sent, the default 4096). Any value below 4096
/// ends the connection (`PROTOCOL-V3.md` §5.6, H3 at run time): below the
/// size of the credential's entry the provider no longer holds it, and any
/// smaller table than the default needs a dynamic table size update at the
/// start of the next header block once the client acknowledged the SETTINGS
/// (RFC 7541 §4.2), which the pinned request block cannot carry (nghttp2 then
/// ends the connection with COMPRESSION_ERROR). The value is the client's
/// claim; a lying client only harms its own next request.
pub(crate) fn on_settings_seen(app: &Arc<AppState>, st: &mut Session, header_table_size: Option<u64>) -> Result<()> {
    if st.state != SessionState::Body {
        bail!("settings_seen before the connection head was written");
    }
    let need = h2::credential_entry_size(app.key.len()).max(h2::DEFAULT_HEADER_TABLE_SIZE);
    if let Some(size) = header_table_size.filter(|s| *s < need) {
        warn!(size, need, "the provider's HEADER_TABLE_SIZE (as the client reports it) is below the default 4096: the pinned request block cannot carry the table size update, framing \"2\" does not work with it");
        st.code = Some("h2_table_size");
        bail!("the provider's HEADER_TABLE_SIZE {size} is below {need} bytes (the default; the request block cannot carry a table size update)");
    }
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("settings_seen on a connection that is not framing 2"))?;
    h.settings_seen = true;
    Ok(())
}

/// `ctl`: the client's next record is this control frame.
pub(crate) fn on_ctl(st: &mut Session, frame: &str) -> Result<()> {
    if st.state != SessionState::Body {
        bail!("ctl before the connection head was written");
    }
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("ctl on a session that is not framing 2"))?;
    let c = Ctl::from_name(frame).ok_or_else(|| anyhow!("unknown control frame {frame:?}"))?;
    if h.next_ctl.is_some() || !h.pending.is_empty() {
        bail!("ctl must come right before its record");
    }
    h.next_ctl = Some(c);
    Ok(())
}

/// `release`: the first `upto` records of request `n` may go to the upstream
/// once proven. The limit only grows.
pub(crate) fn on_release(st: &mut Session, n: u32, upto: usize) -> Result<()> {
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("release on a session that is not framing 2"))?;
    let q = h.req.as_mut().filter(|q| q.n == n).ok_or_else(|| anyhow!("release names no request in flight"))?;
    if upto > max_records(q.body_len) {
        bail!("release upto {upto} exceeds what the request can hold");
    }
    q.upto = q.upto.max(upto);
    Ok(())
}

/// Client bytes after the head: complete records are classified and queued.
/// Nothing is written to the upstream here.
pub(crate) fn client_bytes(st: &mut Session, data: &[u8]) -> Result<()> {
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    if h.pending.len() + h.held + data.len() > h.buffer_limit() {
        bail!("client sent more than the {} bytes this connection may hold unreleased", h.buffer_limit());
    }
    h.pending.extend_from_slice(data);
    let (recs, used) = parse_records(&h.pending);
    for r in recs {
        if r.ctype != CT_APPLICATION_DATA || 5 + r.payload.len() > MAX_TLS_RECORD {
            bail!("unexpected client record");
        }
        // One frame per record: a 9-byte frame header, the payload, the
        // inner content type; at most 2^14 bytes of content.
        let inner = r
            .payload
            .len()
            .checked_sub(16)
            .filter(|n| (10..=(1 << 14) + 1).contains(n))
            .ok_or_else(|| anyhow!("a client record does not hold one HTTP/2 frame"))?;
        let (kind, req_idx) = if let Some(c) = h.next_ctl.take() {
            if inner != 10 + c.payload_len() {
                bail!("the record is not the declared control frame ({c:?})");
            }
            if c == Ctl::RstStream && !h.req.as_ref().is_some_and(|q| q.complete) {
                bail!("RST_STREAM without a complete request in flight");
            }
            if h.queue.iter().filter(|x| matches!(x.kind, RecKind::Ctl(_))).count() >= MAX_QUEUED_CTL {
                bail!("too many unproven control records");
            }
            let allowed = ctl_allowance(h.head_at.map_or(std::time::Duration::ZERO, |t| t.elapsed()));
            if h.ctl_records >= allowed {
                bail!("more control records than a connection may carry ({allowed} so far: {CTL_BURST}, and one more every {} s)", CTL_REFILL.as_secs());
            }
            h.ctl_records += 1;
            (RecKind::Ctl(c), 0)
        } else {
            let q = h
                .req
                .as_mut()
                .filter(|q| !q.complete)
                .ok_or_else(|| anyhow!("a client record outside a request (control frames are declared with ctl)"))?;
            let kind = if q.records == 0 {
                if inner != 9 + q.block.len() + 1 {
                    bail!("the request's first record is not its HEADERS frame");
                }
                RecKind::Headers
            } else {
                let n = inner - 10;
                if q.data_bytes + n > q.body_len {
                    bail!("the request body exceeds its declared length {}", q.body_len);
                }
                q.data_bytes += n;
                let last = q.data_bytes == q.body_len;
                if n == 0 || (last && n < q.suffix.len()) {
                    bail!("an empty DATA frame, or a last one shorter than the pinned suffix");
                }
                if q.records + 1 > max_records(q.body_len) {
                    bail!("the request arrives in more than {} records", max_records(q.body_len));
                }
                q.complete = last;
                RecKind::Data { last }
            };
            q.records += 1;
            (kind, q.records)
        };
        let stream = match kind {
            RecKind::Ctl(Ctl::RstStream) => h.req.as_ref().map_or(0, |q| q.stream),
            _ => 0,
        };
        let bytes = r.bytes();
        h.held += bytes.len();
        h.queue.push_back(Rec { seq: h.next_seq, bytes, kind, proven: false, req_idx, stream });
        h.next_seq += 1;
    }
    h.pending.drain(..used);
    Ok(())
}

/// Write what may be written, then ask for the next proof if records wait.
pub(crate) async fn pump(
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    if st.h2.is_none() || st.state != SessionState::Body {
        return Ok(());
    }
    flush(to_client, st, log, tcp_tx).await?;
    next_batch(shared, to_client, st)
}

/// Write queued records to the upstream, in order: each must be proven, and
/// a request's record within the client's release limit.
async fn flush(
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    loop {
        let deadline = st.deadline;
        let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
        let (last_req_write, idle) = (h.last_req_write, std::time::Duration::from_secs(h.cfg.idle_secs));
        let (ctl_outside_at, window) = (h.ctl_outside_at, goaway_window(h.cfg.idle_secs));
        let now = std::time::Instant::now();
        let Some(front) = h.queue.front() else { break };
        // Nothing goes to a provider that closed the connection.
        if !front.proven || h.tcp_closed || h.write_dead {
            break;
        }
        if front.req_idx > 0 {
            // No record of a request is written before every one of its
            // records is proven (a long body takes several π_WIN batches).
            if !request_proven(h) {
                break;
            }
            let q = h.req.as_mut().ok_or_else(|| anyhow!("a request record without its request"))?;
            // A refused request (its refusal disclosed), or one whose error
            // head was disclosed before it was written in full, gets nothing
            // more written: the provider answered it, and a later
            // `body_released` would turn the settlement of that answer into
            // one of a request the provider had in full.
            if front.req_idx > q.upto || q.refused || q.usage.is_some() {
                break;
            }
            if q.s_k.is_none() {
                // The interval starts before the first byte of the request
                // can reach the upstream.
                q.late_write = last_req_write.is_some_and(|w| now + LATE_WRITE_MARGIN >= w + idle);
                q.s_k = Some(log.server_app_records);
                q.interval_open = true;
                // A control record written outside a request just before: the
                // provider's reaction to it may arrive inside this interval.
                if recent_ctl_outside(ctl_outside_at, now, window) {
                    q.ctl_written = true;
                }
            }
        }
        let rec = h.queue.pop_front().expect("front exists");
        h.held -= rec.bytes.len();
        h.client_written = true;
        h.last_write = Some(std::time::Instant::now());
        h.last_client_write = h.last_write;
        if rec.req_idx > 0 {
            h.last_req_write = h.last_write;
        } else if matches!(rec.kind, RecKind::Ctl(Ctl::SettingsAck)) && !h.settings_acked {
            // The answer the provider's own SETTINGS asks for.
            h.settings_acked = true;
        } else {
            // A PING ACK that may answer a PING of the provider: a server
            // record arrived since the previous PING ACK (N cannot read the
            // provider's records, so it cannot know more). A compliant
            // provider ignores a PING ACK it did not ask for (RFC 9113 §6.7),
            // so an exempt one cannot cause a close.
            let ping = matches!(rec.kind, RecKind::Ctl(Ctl::PingAck));
            let after_server_record = h.app_records > h.ping_ack_mark;
            if ping {
                h.ping_ack_mark = h.app_records;
            }
            let owed = ping && after_server_record;
            if !owed {
                h.risky_ctl_written = true;
            }
            if h.req.as_ref().is_none_or(|q| q.released) {
                // No request in flight, or one written in full: nothing to
                // mark now, but the next request accepted or first written
                // within the GOAWAY window is (`H2::ctl_outside_at`). A PING
                // ACK after a server record may answer a keep-alive PING.
                if !owed {
                    h.ctl_outside_at = Some(now);
                }
            } else if let Some(q) = h.req.as_mut() {
                if owed && q.owed_ping_acks < OWED_PING_ACKS {
                    q.owed_ping_acks += 1;
                } else {
                    // Also before the request's first record: the queue is
                    // written in order, so a control record ahead of the
                    // HEADERS goes out in the same pass and the provider's
                    // reaction falls in the interval. A later SETTINGS ACK
                    // stays here: N cannot see whether the provider sent a
                    // SETTINGS, and an unsolicited SETTINGS ACK is a
                    // connection error for common servers.
                    q.ctl_written = true;
                }
            }
        }
        if !write_record(tcp_tx, &rec.bytes, deadline).await? {
            // Not sent in full: the record counts nowhere as written, so
            // the request is not released, and its age is judged by the last
            // record that was (`stalled`). The marks of a control record stay:
            // part of it may have reached the provider.
            let h = st.h2.as_mut().expect("checked above");
            h.write_dead = true;
            h.last_req_write = last_req_write;
            side(st, "the provider is gone: a proven record was not written".into());
            break;
        }
        st.sent.update(&rec.bytes);
        if rec.req_idx == 0 {
            continue;
        }
        let h = st.h2.as_mut().expect("checked above");
        let q = h.req.as_mut().expect("checked above");
        q.sent.update(&rec.bytes);
        q.written += 1;
        if q.written == 1 {
            let note = format!("request n={} first record written; S_k={}", q.n, q.s_k.unwrap_or(0));
            side(st, note);
        }
        let h = st.h2.as_mut().expect("checked above");
        let q = h.req.as_mut().expect("checked above");
        if q.complete && q.written == q.records {
            q.released = true;
            let n = q.n;
            // The upstream has the whole request: the reservation is at
            // stake from here, and the request gets a fresh time limit.
            let _ = to_client.send(Message::Text(serde_json::json!({"type":"body_released","n":n}).to_string().into()));
            st.deadline = Some(tokio::time::Instant::now() + SESSION_TIMEOUT);
            info!(n, "π_WIN verified; request released to the upstream");
            side(st, format!("request n={n} released"));
        }
    }
    Ok(())
}

/// The request in flight is complete and every one of its queued records is
/// proven: only then may any of them be written (`PROTOCOL-V3.md` §5.1 rule 2).
fn request_proven(h: &H2) -> bool {
    h.req.as_ref().is_some_and(|q| q.complete) && h.queue.iter().all(|r| r.req_idx == 0 || r.proven)
}

/// If no π_WIN is in flight and unproven records wait (and no request is
/// half received), fix the parameters of the next one and send them.
///
/// One π_WIN holds at most `MAX_WIN_WINDOWS` windows and `MAX_WIN_BYTES` of
/// ciphertext. A body the record rules allow (up to `max_records(body_len)`
/// records) can need more, so the queued records are proven in consecutive,
/// disjoint batches, each as large as the limits allow; `flush` writes none
/// of the request's records before the last batch verified.
fn next_batch(shared: &Arc<SessionShared>, to_client: &mpsc::UnboundedSender<Message>, st: &mut Session) -> Result<()> {
    let h1 = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?.h1;
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    if h.win.is_some() || h.req.as_ref().is_some_and(|q| !q.complete) {
        return Ok(());
    }
    let Some(first) = h.queue.iter().position(|r| !r.proven) else { return Ok(()) };
    let (windows, count) = batch_windows(h, first)?;
    let first_seq = h.queue[first].seq;
    let p = zkbench::statements::PiWin { anchor: h1, key_updates: 0, windows };
    zkbench::statements::check_pi_win(&p).context("a π_WIN batch exceeds the statement's limits")?;
    let params = Params::PiWin(p);
    shared.set_params("pi_win", params.clone());
    h.win = Some(WinInflight::Records(count));
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"zk_params","proof":"pi_win","purpose":"records","first_seq":first_seq,"count":count,"params":params})
            .to_string()
            .into(),
    ));
    Ok(())
}

/// The windows of the next batch, starting at the queued record `first`:
/// as many consecutive unproven records as fit one π_WIN. Returns the
/// windows and the number of records they cover (at least one).
fn batch_windows(h: &H2, first: usize) -> Result<(Vec<zkbench::statements::WinWindow>, usize)> {
    use zkbench::statements::{MAX_WIN_BYTES, MAX_WIN_WINDOWS};
    let mut windows = Vec::new();
    let mut ct_bytes = 0usize;
    let mut count = 0usize;
    for rec in h.queue.iter().skip(first) {
        let payload = &rec.bytes[5..];
        let inner = payload.len() - 16;
        let (head, tail): (Vec<u8>, &[u8]) = match rec.kind {
            RecKind::Ctl(c) => (c.header(rec.stream).to_vec(), &[]),
            RecKind::Headers => {
                let q = h.req.as_ref().ok_or_else(|| anyhow!("a HEADERS record without its request"))?;
                (h2::frame(h2::HEADERS, h2::END_HEADERS, q.stream, &q.block), &[])
            }
            RecKind::Data { last } => {
                let q = h.req.as_ref().ok_or_else(|| anyhow!("a DATA record without its request"))?;
                let flags = if last { h2::END_STREAM } else { 0 };
                let tail: &[u8] = if last { q.suffix.as_bytes() } else { &[] };
                (h2::frame_header(inner - 10, h2::DATA, flags, q.stream).to_vec(), tail)
            }
        };
        let w = h2::windows_for(rec.seq, payload, &head, tail)?;
        let bytes: usize = w.iter().map(|x| x.ct.len()).sum();
        if count > 0 && (windows.len() + w.len() > MAX_WIN_WINDOWS || ct_bytes + bytes > MAX_WIN_BYTES) {
            break;
        }
        windows.extend(w);
        ct_bytes += bytes;
        count += 1;
    }
    Ok((windows, count))
}

/// A π_WIN or π_C3S of this session verified against `proven`.
pub(crate) async fn proof_done(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
    proof: &str,
    proven: Option<&Params>,
) -> Result<()> {
    if !same_params(proven, shared.params.lock().unwrap().get(proof)) {
        bail!("{proof} parameters changed after the proof started");
    }
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    match (proof, h.win.take()) {
        ("pi_win", Some(WinInflight::Records(count))) => {
            let mut left = count;
            for rec in h.queue.iter_mut().filter(|r| !r.proven) {
                if left == 0 {
                    break;
                }
                rec.proven = true;
                left -= 1;
            }
            if left != 0 {
                bail!("π_WIN covered records that are no longer queued");
            }
            side(st, format!("pi_win verified for {count} client record(s)"));
            if st.deferred.is_some() {
                // A disclosure that overtook this proof goes first
                // (`run_deferred`, which pumps after it): a refusal or an
                // error head of the request stops its remaining records, so
                // pumping now would write them, start the next batch, or
                // send `body_released` ahead of the provider's answer.
                return Ok(());
            }
            pump(shared, to_client, st, log, tcp_tx).await
        }
        ("pi_win", Some(WinInflight::ErrorHead | WinInflight::Refusal)) => settle(app, st, to_client, "pi_win", log.recv_len),
        ("pi_c3s", win) => {
            h.win = win;
            settle(app, st, to_client, "pi_c3s", log.recv_len)
        }
        _ => bail!("{proof} verified with nothing waiting for it"),
    }
}

/// A disclosure deferred behind a records π_WIN that needs every client
/// record proven (`accept`, `disclose_head`) found more queued meanwhile: a
/// control record the client sent while that proof ran (a PING ACK owed to
/// the provider). Prove them first and keep the disclosure deferred; the
/// records are written only after it (`run_deferred` pumps then). True when
/// a batch started; false when none can (nothing unproven, or a request
/// still half received), and the disclosure is then handled as it is.
pub(crate) fn prove_rest_first(shared: &Arc<SessionShared>, to_client: &mpsc::UnboundedSender<Message>, st: &mut Session) -> Result<bool> {
    let waiting = st.h2.as_ref().is_some_and(|h| h.win.is_none() && h.queue.iter().any(|x| !x.proven));
    if !waiting {
        return Ok(false);
    }
    next_batch(shared, to_client, st)?;
    Ok(records_proof_in_flight(st))
}

/// A π_WIN on the client's records is in flight (framing "2").
pub(crate) fn records_proof_in_flight(st: &Session) -> bool {
    st.h2.as_ref().is_some_and(|h| matches!(h.win, Some(WinInflight::Records(_))))
}

/// `disclose`: the tail of a successful streamed completion (A.6).
#[allow(clippy::too_many_arguments)]
pub(crate) fn on_disclose(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    n: Option<u32>,
    r: &str,
    tail_lens: &[usize],
    skip: usize,
    key_updates: u32,
    epoch_start: usize,
    trailing: Option<usize>,
    server_records: Option<usize>,
) -> Result<()> {
    let hs_records = st.handshake.as_ref().ok_or_else(|| anyhow!("no handshake"))?.server_handshake_records;
    let anchor = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?.h2;
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    let q = h.req.as_mut().filter(|q| Some(q.n) == n).ok_or_else(|| anyhow!("disclose names no request in flight"))?;
    if !q.released || q.usage.is_some() {
        bail!("disclose out of order or repeated");
    }
    if q.images.is_some() {
        bail!("an image request settles on accept or on an error head, never on a usage disclosure");
    }
    if skip != 0 || trailing.is_some() {
        bail!("a framing-2 usage disclosure ends at the last server record (no skip, no trailing records)");
    }
    // R must run to the last server record N holds. If more arrived since
    // the client built it, the client rebuilds.
    let upto = server_records.ok_or_else(|| anyhow!("a framing-2 disclosure names the server records it has seen (server_records)"))?;
    if upto > log.server_app_records {
        bail!("the disclosure counts {upto} server records, the node received {}", log.server_app_records);
    }
    if upto < log.server_app_records {
        let _ = to_client.send(Message::Text(
            serde_json::json!({"type":"disclose_retry","n":q.n,"server_records":log.server_app_records}).to_string().into(),
        ));
        return Ok(());
    }
    if r.len() > 2 * MAX_DISCLOSE_R {
        bail!("disclosed R is too long");
    }
    let floor = epoch_floor(key_updates, hs_records, epoch_start, log.server_app_records)?;
    let r = hex::decode(r)?;
    check_disclosure_size(r.len(), 0)?;
    // The covered records: the last `tail_lens.len()` N holds, all inside
    // the request's interval.
    let k = tail_lens.len();
    if k == 0 || k > MAX_DISCLOSE_RECORDS || k > log.server_tail.len() {
        bail!("disclosure covers {k} records (limit {MAX_DISCLOSE_RECORDS}, and the node keeps the last {})", log.server_tail.len());
    }
    let first_abs = log.server_app_records - k;
    let s_k = q.s_k.ok_or_else(|| anyhow!("the request has no interval"))?;
    if first_abs < s_k || first_abs < floor {
        bail!("the disclosed records start before the request's interval (or its key epoch)");
    }
    let chosen: Vec<&Record> = log.server_tail.iter().skip(log.server_tail.len() - k).collect();
    for (rec, want) in chosen.iter().zip(tail_lens.iter().rev()) {
        if rec.payload.len() < 16 + 2 || rec.payload.len() - 16 != *want {
            bail!("tail record lengths do not match the end of the transcript");
        }
    }
    let total: usize = chosen.iter().map(|rec| rec.payload.len() - 17).sum();
    if total < r.len() {
        bail!("disclosed records ({total}) do not cover R ({})", r.len());
    }
    // R itself: one usage event and the end of the request's stream.
    let usage = h2::usage_event(&h2::parse_usage_tail(&r, q.stream)?)?;
    let umodel = usage.get("model").and_then(|m| m.as_str()).unwrap_or("");
    if umodel != q.model {
        warn!(reported = umodel, pinned = %q.model, "usage event model differs from the pinned model");
    }
    let first_content = chosen[0].payload.len() - 17;
    let first_off = first_tail_offset(first_content, total - first_content, r.len());
    let records: Vec<zkbench::statements::TailRecord> = chosen
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let off = if i == 0 { first_off } else { 0 };
            zkbench::statements::TailRecord {
                seq: (first_abs + i - floor) as u64,
                ct: rec.payload[off..rec.payload.len() - 16].to_vec(),
                off,
            }
        })
        .collect();
    check_c3s_records(&records)?;
    q.usage = Some(usage);
    q.settle_on = Some("pi_c3s");
    let params = Params::PiC3S(zkbench::statements::PiC3S { h2: anchor, records, expected: r, skip: 0, key_updates });
    let n = q.n;
    attest(app, st, to_client)?;
    shared.set_params("pi_c3s", params.clone());
    let _ = to_client.send(Message::Text(serde_json::json!({"type":"zk_params","proof":"pi_c3s","n":n,"params":params}).to_string().into()));
    Ok(())
}

/// `disclose_head`: the response head of a request the provider refused
/// (A.7): one complete HEADERS frame at the start of server record `record`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn on_disclose_head(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    n: u32,
    record: usize,
    r: &str,
    key_updates: u32,
    epoch_start: usize,
) -> Result<()> {
    let hs_records = st.handshake.as_ref().ok_or_else(|| anyhow!("no handshake"))?.server_handshake_records;
    let anchor = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?.h2;
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    // One π_WIN at a time: the client's records are proven first.
    if h.win.is_some() || h.queue.iter().any(|x| !x.proven) {
        bail!("disclose_head while client records are unproven");
    }
    // A provider that closed before the request was complete: its error head
    // (a response from the request's head alone) still settles the request,
    // unless the close may be the client's doing (`client_caused`), whose
    // provider's answer is no answer to the request (§12.9, §12.10).
    if h.closed_early && h.closed_early_client {
        bail!("disclose_head after a provider close the client may have caused (it held the request back, or had a control frame written around it)");
    }
    let q = h.req.as_mut().filter(|q| q.n == n).ok_or_else(|| anyhow!("disclose_head names no request in flight"))?;
    let s_k = q.s_k.ok_or_else(|| anyhow!("disclose_head before any of the request reached the upstream"))?;
    if q.usage.is_some() {
        bail!("disclose_head out of order or repeated");
    }
    if r.len() > 2 * MAX_DISCLOSE_R {
        bail!("disclosed R is too long");
    }
    let floor = epoch_floor(key_updates, hs_records, epoch_start, log.server_app_records)?;
    let r = hex::decode(r)?;
    let status = h2::parse_error_head(&r, q.stream)?;
    // Record `record` is in the request's interval and still held.
    if record < s_k {
        bail!("server record {record} is outside the request's interval");
    }
    let p = record_windows(anchor, key_updates, log, floor, record, &r, Some((s_k, &q.pinned)))?;
    q.usage = Some(serde_json::json!({ "error_status": status, "choices": [] }));
    q.settle_on = Some("pi_win");
    h.win = Some(WinInflight::ErrorHead);
    if h.closed_early {
        st.deadline = Some(tokio::time::Instant::now() + REFUSAL_GRACE);
    }
    let params = Params::PiWin(p);
    attest(app, st, to_client)?;
    shared.set_params("pi_win", params.clone());
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"zk_params","proof":"pi_win","purpose":"error_head","n":n,"record":record,"params":params}).to_string().into(),
    ));
    Ok(())
}

/// How long a request whose provider closed before it was released waits for
/// its answer to be disclosed and proven (`disclose_reset`, `disclose_head`).
pub(crate) const REFUSAL_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long after `request_ok` a GOAWAY may refuse a request none of whose
/// records was written: min(30 s, h2.idle_secs / 4). A provider closes an
/// idle connection no sooner than `h2.idle_secs` after the last activity
/// (H5), and the node's own idle limit (`idle_timeout_s`) is at most that, so
/// a GOAWAY this soon after the request was accepted is the provider's own
/// decision (a shutdown, a restart), not an idle close a client provoked by
/// holding the request unwritten. 30 s is far more than an honest client
/// needs between `request_ok` and its first release (its records are proven
/// in well under a second to a few seconds) and is the bound when the
/// provider's idle time is long; a quarter of `idle_secs` keeps the window
/// clear of short idle times (at the smallest, 20 s, it is 5 s).
/// The window does not judge a GOAWAY after the first write; there a request
/// whose first record was written `h2.idle_secs` less `LATE_WRITE_MARGIN` or
/// more after N's last write of the head or of a request record
/// (`Req::late_write`) is not refused by it either. Control records do not
/// count: a provider may not count them as activity, and a client can have
/// them written at will.
pub(crate) fn goaway_window(idle_secs: u64) -> std::time::Duration {
    std::time::Duration::from_millis((idle_secs * 1000 / 4).min(30_000))
}

/// A provider close at `now` of a connection that carried no request may be
/// the client's doing (`H2::client_frames_before_request`) when it arrived
/// less than `CLIENT_RECORD_ANSWER` after N's last write of a client record
/// (`last_client_write`). A close for an unacknowledged SETTINGS frame is not
/// judged here: the clients hold the connection's first SETTINGS ACK until
/// their first request, and a provider is offered framing "2" only when it
/// keeps such a connection open for `h2.idle_secs` (`PROTOCOL-V3.md` §5.6,
/// H5).
pub(crate) fn close_may_be_clients(last_client_write: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last_client_write.is_some_and(|w| now.saturating_duration_since(w) < CLIENT_RECORD_ANSWER)
}

/// The longest GOAWAY window (`goaway_window`): how long N keeps a server
/// record's arrival for `Req::early_from`.
const MAX_GOAWAY_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// Most server record arrivals N keeps for `Req::early_from`. A GOAWAY that
/// raced a request is among the latest records before `request_ok`; one
/// further back is judged as received before the request (refused).
const RECENT_RECORDS: usize = 256;

/// `disclose_reset`: the provider refused the request's stream without
/// processing it (`PROTOCOL-V3.md` §5.4, §12.8): RST_STREAM(REFUSED_STREAM)
/// on the stream, or GOAWAY(NO_ERROR) with a last-stream-id below it. `R`
/// runs from byte 0 of server record `record` to the end of the refusing
/// frame (`h2::parse_refusal`), and `record` is no later than the first
/// record of the request's interval (`S_k`): every frame the provider sent
/// since the request's first record was written is walked, so none of them
/// was a response on the stream. Before any of the request was written only
/// the GOAWAY form counts (the provider cannot reset a stream it never saw),
/// and the interval is then fixed, empty, at the disclosure. A GOAWAY also
/// does not refuse a request whose first record N wrote `h2.idle_secs` less
/// `LATE_WRITE_MARGIN` or more after its last write of the head or of a
/// request record (`Req::late_write`): the provider's idle close may already
/// have been on its way, or cross that record in flight. Control records do not count as activity: a client can have them
/// written at will, and a provider need not count them. A refusing frame
/// received before `request_ok` refuses the request only as a GOAWAY that
/// arrived at most the GOAWAY window before it and less than `h2.idle_secs`
/// after N's last write of the head or of a request record
/// (`Req::early_from`; the provider's shutdown racing the request), and
/// never a marked request (`Req::ctl_written`). Settled like a 429
/// (§12.10); the connection closes after it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn on_disclose_reset(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    n: u32,
    record: usize,
    r: &str,
    key_updates: u32,
    epoch_start: usize,
) -> Result<()> {
    let hs_records = st.handshake.as_ref().ok_or_else(|| anyhow!("no handshake"))?.server_handshake_records;
    let anchor = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?.h2;
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    // One π_WIN at a time. Unproven records of the request may wait: none of
    // them is written once the refusal is disclosed.
    if h.win.is_some() {
        bail!("disclose_reset while a proof of client records is running");
    }
    let window = goaway_window(h.cfg.idle_secs);
    let q = h.req.as_mut().filter(|q| q.n == n).ok_or_else(|| anyhow!("disclose_reset names no request in flight"))?;
    if q.usage.is_some() {
        bail!("disclose_reset out of order or repeated");
    }
    if r.len() > 2 * MAX_DISCLOSE_R {
        bail!("disclosed R is too long");
    }
    let floor = epoch_floor(key_updates, hs_records, epoch_start, log.server_app_records)?;
    let r = hex::decode(r)?;
    let refusal = h2::parse_refusal(&r, q.stream, q.s_k.is_some())?;
    if q.s_k.is_some_and(|s_k| record > s_k) {
        bail!("server record {record} is after the start of the request's interval: the walk must cover all of it");
    }
    let pinned = q.s_k.map(|s_k| (s_k, q.pinned.as_slice()));
    let p = record_windows(anchor, key_updates, log, floor, record, &r, pinned)?;
    // The refusing frame must have arrived after N accepted the request,
    // with one exception: a GOAWAY that arrived at most the GOAWAY window
    // before `request_ok` and less than `h2.idle_secs` after N's last write
    // of the head or of a request record (`Req::early_from`). That is the
    // provider's shutdown racing the request (an honest race is one round
    // trip), never its idle close; nothing of the request was written before
    // it. A reset received before `request_ok` refuses nothing: no stream of
    // the request existed. The frame ends in the last record R covers.
    let covered = p.windows.iter().map(|w| w.seq).collect::<std::collections::BTreeSet<_>>().len();
    let refusing_record = record + covered.max(1) - 1;
    if refusing_record < q.ok_records {
        let goaway = matches!(refusal, h2::Refusal::GoAway { .. });
        if !goaway {
            bail!("a reset that arrived before request {n} was accepted refuses nothing of it (server record {refusing_record}, the request was accepted at {})", q.ok_records);
        }
        if refusing_record < q.early_from {
            bail!(
                "a GOAWAY that arrived before request {n} was accepted refuses it only within {window:?} before request_ok and before the provider's idle time (server record {refusing_record}; accepted at {}, the window from {})",
                q.ok_records,
                q.early_from
            );
        }
    }
    if let h2::Refusal::GoAway { .. } = refusal {
        // A GOAWAY that arrived before any record of the request was written
        // counts only when it arrived within the window after `request_ok`
        // (N's own clock; the record holding its last byte is the last one R
        // covers). That holds also when the client released records after
        // the GOAWAY arrived, while the provider still read (S_k set later):
        // the provider never saw the stream when it decided to close.
        let goaway_record = refusing_record;
        let before_write = q.s_k.is_none_or(|s_k| goaway_record < s_k);
        if before_write && q.late_from.is_some_and(|late| goaway_record >= late) {
            bail!(
                "a GOAWAY that arrived more than {:?} after request_ok (or as long after the last write as an idle close), before any record of the request was written, does not refuse it",
                window
            );
        }
        if !before_write && q.late_write {
            bail!("a GOAWAY after a request whose first record was written no sooner than the provider's idle time after the last request activity does not refuse it");
        }
        if !before_write && q.stall_from.is_some_and(|stall| goaway_record >= stall) {
            bail!("a GOAWAY that arrived after the client held proven records of the request back for {:?} or longer does not refuse it", window);
        }
        if q.ctl_written {
            bail!("a GOAWAY after a control record of the client was written inside the request does not refuse it");
        }
    }
    // A RST_STREAM refuses the stream only once the provider had it: in a
    // record from the request's interval on (its first record written). One
    // received earlier is a reset of an idle stream (RFC 9113 §5.1, a
    // protocol error the provider may still answer past), so it proves no
    // refusal of the request that the client then sent on it.
    if !matches!(refusal, h2::Refusal::GoAway { .. }) && q.s_k.is_none_or(|s_k| refusing_record < s_k) {
        bail!("a RST_STREAM that arrived before any record of request {n} was written refuses nothing of it (server record {refusing_record})");
    }
    if q.s_k.is_none() {
        // Nothing of the request reached the provider: its interval is empty,
        // here, and stays so (a refused request is never written).
        q.s_k = Some(log.server_app_records);
    }
    q.refused = true;
    q.usage = Some(refusal.usage());
    q.settle_on = Some("pi_win");
    h.win = Some(WinInflight::Refusal);
    if h.closed_early {
        st.deadline = Some(tokio::time::Instant::now() + REFUSAL_GRACE);
    }
    let params = Params::PiWin(p);
    attest(app, st, to_client)?;
    side(st, format!("request n={n}: refusal disclosed ({})", refusal.name()));
    shared.set_params("pi_win", params.clone());
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"zk_params","proof":"pi_win","purpose":"refusal","n":n,"record":record,"params":params}).to_string().into(),
    ));
    Ok(())
}

/// The index (as `RelayLog::server_app_records`) of the first server record
/// of the key epoch the client names: the handshake flight, then
/// `epoch_start` records. Client-supplied, so checked: it must fit the
/// KeyUpdate count and lie within the records received (a value past them
/// would otherwise wrap, or panic where overflow is checked).
pub(crate) fn epoch_floor(key_updates: u32, hs_records: usize, epoch_start: usize, received: usize) -> Result<usize> {
    if key_updates > zkbench::statements::MAX_SERVER_KEY_UPDATES || (key_updates == 0) != (epoch_start == 0) {
        bail!("epoch_start {epoch_start} does not fit {key_updates} server KeyUpdates");
    }
    hs_records
        .checked_add(epoch_start)
        .filter(|floor| *floor <= received)
        .ok_or_else(|| anyhow!("epoch_start {epoch_start} is past the {received} server records received"))
}

/// The π_WIN of a disclosure that starts at byte 0 of server record `record`
/// (an error head, a refusal): per covered record its bytes from offset 0 and
/// its last byte (`0x17`: application data, no padding). The record must
/// still be held, in `log`'s rolling tail or among the request's pinned first
/// records (`pinned` = `S_k` and those records), and in the key epoch the
/// client names.
#[allow(clippy::too_many_arguments)]
fn record_windows(
    anchor: [u8; 32],
    key_updates: u32,
    log: &RelayLog,
    floor: usize,
    record: usize,
    r: &[u8],
    pinned: Option<(usize, &[Record])>,
) -> Result<zkbench::statements::PiWin> {
    let base = log.server_app_records - log.server_tail.len();
    // Record `j` is in the tail, or among the pinned ones.
    let held = |j: usize| -> Option<&Record> {
        if j >= log.server_app_records {
            None
        } else if j >= base {
            log.server_tail.get(j - base)
        } else {
            pinned.and_then(|(s_k, p)| j.checked_sub(s_k).and_then(|k| p.get(k)))
        }
    };
    if record >= log.server_app_records || record < floor || held(record).is_none() {
        bail!("server record {record} is no longer held, not yet received, or outside the key epoch");
    }
    let mut windows = Vec::new();
    let mut rest: &[u8] = r;
    for i in 0.. {
        if rest.is_empty() {
            break;
        }
        if i >= MAX_HEAD_RECORDS {
            bail!("the disclosure spans more than {MAX_HEAD_RECORDS} records");
        }
        let Some(rec) = record.checked_add(i).and_then(held) else { break };
        let content = rec.payload.len().checked_sub(17).filter(|c| *c > 0).ok_or_else(|| anyhow!("a covered record has no content"))?;
        let (chunk, tail) = rest.split_at(rest.len().min(content));
        let seq = (record + i - floor) as u64;
        // The frame's bytes from offset 0, and the record's last byte: it
        // is application data, not a handshake record that could carry them.
        windows.extend(h2::windows_for(seq, &rec.payload, chunk, &[])?);
        rest = tail;
    }
    if !rest.is_empty() {
        bail!("the disclosure extends past the server records received");
    }
    let p = zkbench::statements::PiWin { anchor, key_updates, windows };
    zkbench::statements::check_pi_win(&p)?;
    Ok(p)
}

/// `accept`: a successful image response (A.13). The price was fixed by the
/// request, so nothing is disclosed and nothing proven: the interval closes
/// at the records the client has seen, and the request is settled flat.
pub(crate) fn on_accept(
    app: &Arc<AppState>,
    st: &mut Session,
    to_client: &mpsc::UnboundedSender<Message>,
    log: &RelayLog,
    n: Option<u32>,
    server_records: Option<usize>,
) -> Result<()> {
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    if h.win.is_some() || h.queue.iter().any(|x| !x.proven) {
        bail!("accept while client records are unproven");
    }
    let q = h.req.as_mut().filter(|q| Some(q.n) == n).ok_or_else(|| anyhow!("accept names no request in flight"))?;
    let Some(count) = q.images else { bail!("accept is for image requests only") };
    if !q.released || q.usage.is_some() {
        bail!("accept out of order or repeated");
    }
    // The interval ends at the last server record the client has: if more
    // arrived since, the client catches up first (as for a disclosure).
    let upto = server_records.ok_or_else(|| anyhow!("a framing-2 accept names the server records it has seen (server_records)"))?;
    if upto > log.server_app_records {
        bail!("the accept counts {upto} server records, the node received {}", log.server_app_records);
    }
    if upto < log.server_app_records {
        let _ = to_client.send(Message::Text(
            serde_json::json!({"type":"accept_retry","n":q.n,"server_records":log.server_app_records}).to_string().into(),
        ));
        return Ok(());
    }
    q.usage = Some(serde_json::json!({"flat": true, "kind": "images", "count": count}));
    q.settle_on = Some("accept");
    let n = q.n;
    attest(app, st, to_client)?;
    side(st, format!("request n={n} accepted: flat charge for {count} image(s)"));
    settle(app, st, to_client, "accept", log.recv_len)
}

/// Close the current request's interval and sign its attestation.
fn attest(app: &Arc<AppState>, st: &mut Session, to_client: &mpsc::UnboundedSender<Message>) -> Result<()> {
    let hs = st.handshake.as_ref().ok_or_else(|| anyhow!("no handshake"))?;
    let (cert, th_sh, th_sf) = (hex::encode(hs.cert_chain_hash), hex::encode(hs.th_sh), hex::encode(hs.th_sf));
    let c_commit = st.c_commit.map(hex::encode);
    let sid = st.sid.clone();
    let run_dir = st.run_dir.clone();
    let q = st.h2.as_mut().and_then(|h| h.req.as_mut()).ok_or_else(|| anyhow!("no request in flight"))?;
    q.interval_open = false;
    let a = serde_json::json!({
        "sid": sid,
        "http": "2",
        "n": q.n,
        "stream": q.stream,
        "s_k": q.s_k,
        "server_records": q.recv_records,
        "sha256_recv": hex::encode(q.recv.hash()),
        "client_records": q.written,
        "sha256_sent": hex::encode(q.sent.hash()),
        "cert_chain_hash": cert,
        "th_sh": th_sh,
        "th_sf": th_sf,
        "c_commit": c_commit,
        "time": now_unix(),
    });
    let sig = app.signer.sign(a.to_string().as_bytes());
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"attestation","n":q.n,"a":a,"sig":hex::encode(sig.to_bytes())}).to_string().into(),
    ));
    q.attestation = Some(a.clone());
    let n = q.n;
    write_attestation(&run_dir, &a);
    side(st, format!("attestation n={n} {a}"));
    Ok(())
}

/// The disclosure's proof verified: hand the usage to the node (or sign the
/// stub receipt), then either accept the next request or close.
fn settle(app: &Arc<AppState>, st: &mut Session, to_client: &mpsc::UnboundedSender<Message>, proof: &str, recv_len: usize) -> Result<()> {
    let sid = st.sid.clone();
    let run_dir = st.run_dir.clone();
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    let q = h.req.take().filter(|q| q.settle_on == Some(proof)).ok_or_else(|| anyhow!("{proof} verified with no disclosure waiting for it"))?;
    let usage = q.usage.clone().ok_or_else(|| anyhow!("no disclosed usage"))?;
    // An error head or a refusal: the connection closes after it.
    let error = usage.get("error_status").is_some() || usage.get("refused").is_some();
    if app.node_settles {
        let mut msg = serde_json::json!({"type":"usage","sid":sid,"http":"2","n":q.n,"model":q.model,"usage":usage});
        if let Some(rm) = usage.get("model").and_then(|m| m.as_str()).filter(|m| *m != q.model) {
            msg["reported_model"] = rm.into();
        }
        let _ = to_client.send(Message::Text(msg.to_string().into()));
    } else {
        let cost_usd = usage.pointer("/cost/usd").and_then(|c| c.as_f64()).unwrap_or(0.0);
        let receipt = serde_json::json!({
            "sid": sid,
            "http": "2",
            "n": q.n,
            "usage": usage,
            "model": q.model,
            "cost_usd": cost_usd,
            "cost_diem": usage.pointer("/cost/diem").cloned().unwrap_or(serde_json::json!(0)),
            "refund_diem": (1000.0 - cost_usd * 1e6).max(0.0),
            "attestation_hash": q.attestation.as_ref().map(|a| hex::encode(cu_crypto::transcript::hash(a.to_string().as_bytes()))),
            "notary_pubkey": app.offer.notary_pubkey,
            "time": now_unix(),
        });
        let receipt_json = receipt.to_string();
        let sig = app.signer.sign(receipt_json.as_bytes());
        let _ = to_client.send(Message::Text(
            serde_json::json!({"type":"receipt","n":q.n,"receipt":receipt,"receipt_json":receipt_json,"sig":hex::encode(sig.to_bytes())})
                .to_string()
                .into(),
        ));
        write_receipt(&run_dir, &receipt);
    }
    // Only a settled 2xx leaves the connection open.
    if error {
        h.closing = Some("error_settled");
    } else if h.tcp_closed {
        h.closing = Some("upstream_closed");
    } else if h.requests >= h.cfg.max_requests {
        h.closing = Some("max_requests");
    } else if recv_len >= H2_CONN_SOFT_BYTES {
        h.closing = Some("max_bytes");
    } else if h.conn_end.is_some_and(|end| end <= tokio::time::Instant::now()) {
        h.closing = Some("max_lifetime");
    }
    let idle = h.idle_deadline();
    st.deadline = Some(idle);
    side(st, format!("request n={} settled ({proof}); error={error}", q.n));
    Ok(())
}

/// The upstream closed the connection. With no request in flight the session
/// ends in order; a request that never fully reached the upstream ends it
/// with nothing at stake; a released request may still be disclosed.
///
/// A request not yet released: `upstream_closed_early` tells the node how
/// much the provider sent in its interval. The response bytes alone settle
/// nothing: they may be no answer to the request at all (a TLS alert for a
/// record the client corrupted, the reaction to a control frame). Only a
/// proven answer does: a refusal (`disclose_reset`) or an error head
/// (`disclose_head`; not after a close marked `client_caused`), disclosed
/// within `REFUSAL_GRACE` or already under way, goes on to its settlement;
/// otherwise the session ends with `CLOSED_EARLY` and the node settles an
/// abandoned request (§12.10 row 9).
pub(crate) fn tcp_closed(st: &mut Session, to_client: &mpsc::UnboundedSender<Message>) -> Result<()> {
    let h = st.h2.as_mut().ok_or_else(|| anyhow!("not a framing-2 connection"))?;
    h.tcp_closed = true;
    let (last_req_write, window) = (h.last_req_write, goaway_window(h.cfg.idle_secs));
    if h.requests == 0 {
        h.close_after_client = close_may_be_clients(h.last_client_write, std::time::Instant::now());
    }
    match &h.req {
        None => h.closing = Some("upstream_closed"),
        Some(q) if !q.released => {
            let (n, response_bytes) = (q.n, q.recv_bytes);
            let mut msg = serde_json::json!({"type":"upstream_closed_early","n":n,"response_bytes":response_bytes});
            let client = early_close_is_clients(q, last_req_write, std::time::Instant::now(), window);
            if client {
                // Not the provider's answer to a request it was being sent:
                // the node settles it as an abandoned one.
                msg["client_caused"] = true.into();
            }
            let _ = to_client.send(Message::Text(msg.to_string().into()));
            h.closed_early = true;
            h.closed_early_client = client;
            st.deadline = Some(tokio::time::Instant::now() + REFUSAL_GRACE);
            side(st, format!("upstream closed early; request n={n}, {response_bytes} response bytes, client_caused={client}"));
        }
        // Written in full, and nothing of its answer disclosed yet. The client
        // may hold the complete answer or only a part of it; N cannot read
        // the records and says only that no more will come, so the client
        // does not wait for the rest until its time limit.
        Some(q) if q.usage.is_none() && !q.refused => {
            let n = q.n;
            let _ = to_client.send(Message::Text(serde_json::json!({"type":"upstream_lost","n":n}).to_string().into()));
            side(st, format!("upstream closed after request n={n} was released"));
        }
        Some(_) => {}
    }
    Ok(())
}

/// How a session ends whose provider closed before its request was complete
/// and no answer to it (a refusal, an error head) was disclosed and proven.
pub(crate) const CLOSED_EARLY: &str =
    "upstream closed the connection before the request was complete, and no answer to it was disclosed and proven (an abandoned request)";

/// The session deadline passed: true when that is the end of a request whose
/// provider closed early and whose answer was not disclosed and proven in time.
pub(crate) fn closed_early_unsettled(st: &Session) -> bool {
    st.h2.as_ref().is_some_and(|h| h.closed_early && h.req.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_path_of_the_template() {
        let t = "POST /api/v1/chat/completions HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(chat_path(t).unwrap(), "/api/v1/chat/completions");
        assert!(chat_path("GET / HTTP/1.1\r\n").is_err());
        assert!(chat_path("POST /a?b HTTP/1.1\r\n").is_err());
    }

    fn session_with_request(body_len: usize, suffix: &str) -> Session {
        let mut st = Session { state: SessionState::Body, ..Session::default() };
        let mut h = H2::new(h2::H2Block { probe_path: "/p".into(), idle_secs: 300, max_requests: 3, max_lifetime_s: 3600, kinds: vec!["chat".into()] }, "/api/v1/chat/completions".into(), None);
        h.settings_seen = true;
        h.requests = 1;
        h.req = Some(Req {
            n: 1,
            stream: 3,
            model: "m".into(),
            images: None,
            cap: MAX_SERVER_BYTES,
            body_len,
            suffix: suffix.into(),
            block: h2::request_block("h", "/api/v1/chat/completions"),
            records: 0,
            data_bytes: 0,
            complete: false,
            upto: 0,
            written: 0,
            released: false,
            s_k: None,
            interval_open: false,
            recv: Default::default(),
            recv_records: 0,
            recv_bytes: 0,
            sent: Default::default(),
            usage: None,
            settle_on: None,
            attestation: None,
            refused: false,
            ok_at: std::time::Instant::now(),
            ok_records: h.app_records,
            early_from: h.app_records,
            late_from: None,
            late_write: false,
            stall_from: None,
            ctl_written: false,
            owed_ping_acks: 0,
            pinned: Vec::new(),
        });
        st.h2 = Some(Box::new(h));
        st
    }

    /// A record of `inner` plaintext bytes (content and type byte), as N sees it.
    fn record(inner: usize) -> Vec<u8> {
        let n = inner + 16;
        let mut r = vec![0x17, 3, 3, (n >> 8) as u8, n as u8];
        r.resize(5 + n, 0xaa);
        r
    }

    fn kinds(st: &Session) -> Vec<String> {
        st.h2.as_ref().unwrap().queue.iter().map(|r| format!("{:?}/{}", r.kind, r.req_idx)).collect()
    }

    #[test]
    fn records_are_classified_by_position_and_length() {
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        let mut st = session_with_request(5000, ",\"model\":\"m\"}");
        // HEADERS, a DATA frame of 4000 bytes, the last one of 1000; fed in odd pieces.
        let mut bytes = record(9 + block + 1);
        bytes.extend(record(10 + 4000));
        bytes.extend(record(10 + 1000));
        for chunk in bytes.chunks(777) {
            client_bytes(&mut st, chunk).unwrap();
        }
        assert_eq!(kinds(&st), vec!["Headers/1", "Data { last: false }/2", "Data { last: true }/3"]);
        let h = st.h2.as_ref().unwrap();
        assert!(h.req.as_ref().unwrap().complete);
        assert_eq!(h.queue.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert!(h.queue.iter().all(|r| !r.proven));
        // Anything after the complete request, undeclared, is refused.
        assert!(client_bytes(&mut st, &record(10 + 5)).is_err());
    }

    #[test]
    fn malformed_request_records_are_refused() {
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        // A first record that is not the HEADERS frame's length.
        let mut st = session_with_request(5000, "sfx");
        assert!(client_bytes(&mut st, &record(9 + block + 2)).is_err());
        // More body than declared.
        let mut st = session_with_request(5000, "sfx");
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        assert!(client_bytes(&mut st, &record(10 + 5001)).is_err());
        // An empty DATA frame.
        let mut st = session_with_request(5000, "sfx");
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        assert!(client_bytes(&mut st, &record(10)).is_err());
        // A last frame shorter than the suffix.
        let mut st = session_with_request(5000, "a-suffix-of-18-bytes");
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        client_bytes(&mut st, &record(10 + 4990)).unwrap();
        assert!(client_bytes(&mut st, &record(10 + 10)).is_err());
        // Too many small frames.
        let mut st = session_with_request(5000, "sfx");
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        let mut refused = false;
        for _ in 0..10 {
            if client_bytes(&mut st, &record(10 + 1)).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
        // Not application data, shorter than a frame, longer than a record.
        let mut st = session_with_request(5000, "sfx");
        let mut hs = record(9 + block + 1);
        hs[0] = 0x16;
        assert!(client_bytes(&mut st, &hs).is_err());
        let mut st = session_with_request(5000, "sfx");
        assert!(client_bytes(&mut st, &record(9)).is_err());
        // No request at all.
        let mut st = session_with_request(5000, "sfx");
        st.h2.as_mut().unwrap().req = None;
        assert!(client_bytes(&mut st, &record(9 + block + 1)).is_err());
    }

    #[test]
    fn control_records_are_declared_and_sized() {
        let mut st = session_with_request(5000, "sfx");
        st.h2.as_mut().unwrap().req = None;
        on_ctl(&mut st, "settings_ack").unwrap();
        // A second declaration before the record is refused.
        assert!(on_ctl(&mut st, "ping_ack").is_err());
        client_bytes(&mut st, &record(10)).unwrap();
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        // No WINDOW_UPDATE: its increment is the client's to choose (zero or an
        // overflow makes the provider close the connection).
        assert!(on_ctl(&mut st, "window_update").is_err());
        assert_eq!(kinds(&st), vec!["Ctl(SettingsAck)/0", "Ctl(PingAck)/0"]);
        // The wrong size for the declared frame, an unknown name, a reset with no request.
        on_ctl(&mut st, "settings_ack").unwrap();
        assert!(client_bytes(&mut st, &record(11)).is_err());
        let mut st = session_with_request(5000, "sfx");
        assert!(on_ctl(&mut st, "headers").is_err());
        on_ctl(&mut st, "rst_stream").unwrap();
        assert!(client_bytes(&mut st, &record(14)).is_err());
        // A declaration in the middle of a record is refused.
        let mut st = session_with_request(5000, "sfx");
        client_bytes(&mut st, &record(60)[..7]).unwrap();
        assert!(on_ctl(&mut st, "ping_ack").is_err());
    }

    /// Cancel and reuse: once a request is complete, a RST_STREAM may follow,
    /// but no further request record without a `request` (a HEADERS record
    /// for the next stream or the same one again is refused before it is
    /// queued, so it can never reach the provider); after the settlement there
    /// is no request at all to attach one to. A control record is proven
    /// against the frame header of its declared kind, so a "PING ACK" that
    /// carries a HEADERS frame fails its proof.
    #[test]
    fn a_cancelled_request_lends_its_credential_reference_to_nothing() {
        let block = h2::request_block("h", "/api/v1/chat/completions");
        for next_stream in [3u32, 5] {
            let mut st = session_with_request(300, "sfx");
            client_bytes(&mut st, &record(9 + block.len() + 1)).unwrap();
            client_bytes(&mut st, &record(10 + 300)).unwrap();
            on_ctl(&mut st, "rst_stream").unwrap();
            client_bytes(&mut st, &record(14)).unwrap();
            let before = st.h2.as_ref().unwrap().queue.len();
            let err = client_bytes(&mut st, &record(9 + block.len() + 1)).unwrap_err();
            assert!(err.to_string().contains("outside a request"), "stream {next_stream}: {err}");
            assert_eq!(st.h2.as_ref().unwrap().queue.len(), before);
        }
        // A RST_STREAM before the request's records are all in is refused.
        let mut st = session_with_request(300, "sfx");
        client_bytes(&mut st, &record(9 + block.len() + 1)).unwrap();
        on_ctl(&mut st, "rst_stream").unwrap();
        assert!(client_bytes(&mut st, &record(14)).is_err());
        // The windows of a declared PING ACK pin its header.
        let mut st = session_with_request(300, "sfx");
        st.h2.as_mut().unwrap().req = None;
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        let h = st.h2.as_ref().unwrap();
        let (w, count) = batch_windows(h, 0).unwrap();
        assert_eq!(count, 1);
        assert_eq!(w[0].expected, h2::frame_header(8, h2::PING, h2::ACK, 0));
    }

    /// A RST_STREAM names the request that was in flight when it arrived, even
    /// when its π_WIN batch is built only after the next request started: it
    /// can never be proven, and written, as a reset of a stream the provider
    /// has not seen yet.
    #[test]
    fn a_reset_keeps_the_stream_it_arrived_under() {
        let block = h2::request_block("h", "/api/v1/chat/completions");
        let mut st = session_with_request(300, "sfx");
        client_bytes(&mut st, &record(9 + block.len() + 1)).unwrap();
        client_bytes(&mut st, &record(10 + 300)).unwrap();
        on_ctl(&mut st, "rst_stream").unwrap();
        client_bytes(&mut st, &record(14)).unwrap();
        // The request settles and the next one is in flight on stream 5
        // before the reset's batch is built.
        let h = st.h2.as_mut().unwrap();
        h.queue.retain(|r| r.req_idx == 0);
        let q = h.req.as_mut().unwrap();
        (q.n, q.stream, q.records, q.complete) = (2, 5, 0, true);
        let (w, count) = batch_windows(st.h2.as_ref().unwrap(), 0).unwrap();
        assert_eq!(count, 1);
        assert_eq!(w[0].expected, h2::frame_header(4, h2::RST_STREAM, 0, 3));
    }

    /// A provider close after the client wrote control frames on a connection
    /// that carried no request is flagged (`after_client_frames`): the node
    /// does not read it as the provider closing an idle connection.
    #[test]
    fn client_frames_before_any_request_are_flagged() {
        let mut st = session_with_request(5000, "sfx");
        let h = st.h2.as_mut().unwrap();
        h.req = None;
        h.requests = 0;
        assert!(!h.client_frames_before_request());
        h.risky_ctl_written = true;
        assert!(h.client_frames_before_request());
        h.requests = 1;
        assert!(!h.client_frames_before_request());
    }

    /// A provider close of a connection that carried no request is flagged
    /// when it arrives less than `CLIENT_RECORD_ANSWER` after N's last write
    /// of a client record, the exempt ones included (a record with a wrong GCM
    /// tag is answered within a round trip). An idle close long after the
    /// client's last record, or with no record of the client written (the
    /// clients hold the first SETTINGS ACK until their first request), is not
    /// flagged.
    #[test]
    fn a_close_that_may_answer_a_client_record_is_flagged() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let secs = std::time::Duration::from_secs;
        let close = |last: Option<std::time::Duration>, acked: bool, requests: u32| {
            let mut st = open_session(300);
            let h = st.h2.as_mut().unwrap();
            (h.req, h.requests) = (None, requests);
            h.app_records = 3;
            h.settings_acked = acked;
            h.last_client_write = last.map(|d| std::time::Instant::now().checked_sub(d).unwrap());
            tcp_closed(&mut st, &tx).unwrap();
            let h = st.h2.as_ref().unwrap();
            assert_eq!(h.closing, Some("upstream_closed"));
            h.client_frames_before_request()
        };
        // (b) A close right after a client record, even the exempt first
        // SETTINGS ACK.
        assert!(close(Some(secs(0)), true, 0));
        assert!(close(Some(CLIENT_RECORD_ANSWER - secs(1)), true, 0));
        // The honest idle close: the client's last record long before, or
        // none written (the first SETTINGS ACK held for the first request).
        assert!(!close(Some(secs(200)), true, 0));
        assert!(!close(Some(CLIENT_RECORD_ANSWER), true, 0));
        assert!(!close(None, false, 0));
        // A connection that carried a request is judged by its requests.
        assert!(!close(Some(secs(0)), false, 1));
        let now = std::time::Instant::now();
        assert!(close_may_be_clients(Some(now), now));
        assert!(!close_may_be_clients(Some(now), now + CLIENT_RECORD_ANSWER));
        assert!(!close_may_be_clients(None, now));
    }

    /// The exempt first SETTINGS ACK, written by `flush`, starts the
    /// `CLIENT_RECORD_ANSWER` bound: a provider close at once (as for a
    /// record with a wrong tag) is flagged, one long after is not.
    #[tokio::test]
    async fn a_close_right_after_the_first_settings_ack_is_flagged() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        for (what, long_ago) in [("at once", false), ("long after", true)] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            let h = st.h2.as_mut().unwrap();
            (h.req, h.requests) = (None, 0);
            feed(&mut st, &mut log, &[1u8; 40]);
            on_ctl(&mut st, "settings_ack").unwrap();
            client_bytes(&mut st, &record(10)).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let h = st.h2.as_mut().unwrap();
            assert!(h.queue.is_empty() && h.settings_acked && !h.risky_ctl_written, "{what}");
            if long_ago {
                h.last_client_write = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(200));
            }
            tcp_closed(&mut st, &tx).unwrap();
            assert_eq!(st.h2.as_ref().unwrap().client_frames_before_request(), !long_ago, "{what}");
        }
    }

    /// On a connection without a request, the first SETTINGS ACK and a PING
    /// ACK after a server record are not flagged; a second SETTINGS ACK, or a
    /// PING ACK with no server record since the previous one, is.
    #[tokio::test]
    async fn the_answers_a_provider_asks_for_are_not_flagged() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let bare = || {
            let mut st = open_session(300);
            let h = st.h2.as_mut().unwrap();
            (h.req, h.requests) = (None, 0);
            st
        };
        let mut st = bare();
        let write_ctl = |st: &mut Session, what: &str, len: usize| {
            on_ctl(st, what).unwrap();
            client_bytes(st, &record(len)).unwrap();
        };
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        write_ctl(&mut st, "settings_ack", 10);
        write_ctl(&mut st, "ping_ack", 18);
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let h = st.h2.as_ref().unwrap();
        assert!(h.queue.is_empty() && h.client_written);
        assert!(!h.client_frames_before_request(), "the first SETTINGS ACK and an owed PING ACK");
        // A PING ACK with no server record since the previous one.
        write_ctl(&mut st, "ping_ack", 18);
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert!(st.h2.as_ref().unwrap().client_frames_before_request());
        // A second SETTINGS ACK.
        let mut st = bare();
        feed(&mut st, &mut log, &[1u8; 40]);
        for _ in 0..2 {
            write_ctl(&mut st, "settings_ack", 10);
        }
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert!(st.h2.as_ref().unwrap().client_frames_before_request());
    }

    #[test]
    fn the_buffer_is_bounded_by_the_request() {
        let mut st = session_with_request(5000, "sfx");
        let limit = st.h2.as_ref().unwrap().buffer_limit();
        assert!(limit < 5000 + 4096);
        assert!(client_bytes(&mut st, &vec![0x17; limit + 1]).is_err());
        // Idle: only a few control records.
        st.h2.as_mut().unwrap().req = None;
        assert!(st.h2.as_ref().unwrap().buffer_limit() < 2048);
    }

    #[test]
    fn release_only_grows() {
        let mut st = session_with_request(5000, "sfx");
        on_release(&mut st, 1, 2).unwrap();
        on_release(&mut st, 1, 1).unwrap();
        assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().upto, 2);
        assert!(on_release(&mut st, 2, 1).is_err());
        assert!(on_release(&mut st, 1, 1 << 20).is_err());
    }

    #[test]
    fn a_header_table_size_below_the_default_ends_the_connection() {
        // nghttp2 (Node's http2 server) answers the first request after a
        // SETTINGS_HEADER_TABLE_SIZE of 1024 or 4095 with GOAWAY
        // COMPRESSION_ERROR: it expects a table size update the pinned
        // request block cannot carry. 4096 and above, or none, are fine.
        let app = app_state(false);
        assert!(h2::credential_entry_size(app.key.len()) < 1024);
        for size in [0, 1023, 1024, 4095] {
            let mut st = session_with_request(10, "s");
            st.h2.as_mut().unwrap().settings_seen = false;
            assert!(on_settings_seen(&app, &mut st, Some(size)).is_err(), "{size}");
            assert_eq!(st.code, Some("h2_table_size"), "{size}");
            assert!(!st.h2.as_ref().unwrap().settings_seen);
        }
        for size in [None, Some(4096), Some(65536)] {
            let mut st = session_with_request(10, "s");
            st.h2.as_mut().unwrap().settings_seen = false;
            on_settings_seen(&app, &mut st, size).unwrap();
            assert!(st.h2.as_ref().unwrap().settings_seen && st.code.is_none(), "{size:?}");
        }
    }

    // --- disclosures, proofs and the write gate, against a loopback "upstream" ---

    fn app_state(node_settles: bool) -> Arc<AppState> {
        let offer: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        Arc::new(AppState {
            key: Arc::new(Zeroizing::new(b"k".repeat(42))),
            offer: Arc::new(offer),
            host: "api.venice.ai".into(),
            upstream: "127.0.0.1:9".into(),
            signer: Arc::new(SigningKey::from_bytes(&[7; 32])),
            runs_dir: std::env::temp_dir(),
            runs_keep: std::time::Duration::from_secs(3600),
            node_settles,
            sessions: StdMutex::new(HashMap::new()),
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
            max_body: 1 << 20,
            token_hash: None,
            h2_guard: H2Guard::new(H2_WITHDRAW_FOR, None),
            stats: Default::default(),
            stopping: Default::default(),
        })
    }

    fn shared(app: &AppState) -> (Arc<SessionShared>, mpsc::UnboundedReceiver<Ev>) {
        let (evt, rx) = mpsc::unbounded_channel();
        let s = Arc::new(SessionShared {
            params: StdMutex::new(HashMap::new()),
            twopc_rx: StdMutex::new(None),
            k0_iv0: StdMutex::new(None),
            key: app.key.clone(),
            evt,
            zk_lock: tokio::sync::Mutex::new(()),
            zkchan_taken: std::sync::atomic::AtomicBool::new(false),
            zk_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            proofs_run: StdMutex::new(Default::default()),
            fresh: StdMutex::new(Default::default()),
        });
        (s, rx)
    }

    const SFX: &str = ",\"model\":\"m\"}";
    const USAGE: &str = r#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3},"model":"m"}"#;

    /// A session after the head: handshake verified (2 handshake records),
    /// 2PC outputs present, one request open.
    fn open_session(body_len: usize) -> Session {
        let mut st = session_with_request(body_len, SFX);
        st.sid = Some("ab".repeat(32));
        st.handshake = Some(HandshakeInfo {
            client_hs: [0; 32],
            server_hs: [0; 32],
            th_sh: [1; 32],
            th_sf: [2; 32],
            cert_chain_hash: [3; 32],
            leaf_der: Vec::new(),
            server_handshake_records: 2,
            alpn: Some(b"h2".to_vec()),
        });
        st.ap = Some(Box::new(ApN { k0: Zeroizing::new([0; 16]), iv0: Zeroizing::new([0; 12]), h1: [0x11; 32], h2: [0x22; 32], hk: [0x33; 32] }));
        st.c_commit = Some([4; 32]);
        st
    }

    fn server_rec(content: &[u8]) -> Record {
        let n = content.len() + 17;
        let mut payload = content.to_vec();
        payload.push(0x17);
        payload.extend_from_slice(&[0xee; 16]);
        Record { ctype: CT_APPLICATION_DATA, header: [0x17, 3, 3, (n >> 8) as u8, n as u8], payload }
    }

    fn feed(st: &mut Session, log: &mut RelayLog, content: &[u8]) {
        let r = server_rec(content);
        st.h2.as_mut().unwrap().server_record(&r).unwrap();
        log.server_record(r);
    }

    fn texts(rx: &mut mpsc::UnboundedReceiver<Message>) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while let Ok(m) = rx.try_recv() {
            if let Message::Text(t) = m {
                out.push(serde_json::from_str(&t).unwrap());
            }
        }
        out
    }

    /// The request's two records (HEADERS, one DATA) arrive; returns them.
    fn send_request(st: &mut Session, body_len: usize) -> Vec<Vec<u8>> {
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        let recs = vec![record(9 + block + 1), record(10 + body_len)];
        for r in &recs {
            client_bytes(st, r).unwrap();
        }
        recs
    }

    async fn upstream() -> (tokio::net::tcp::OwnedWriteHalf, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        let (_r, w) = c.into_split();
        (w, s)
    }

    async fn read_some(s: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        // Everything that arrives until the socket stays quiet.
        while let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_millis(150), s.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        out
    }

    /// Mark the stored π_WIN batch proven, as the session loop does on `ZkDone`.
    async fn prove(
        app: &Arc<AppState>,
        sh: &Arc<SessionShared>,
        tx: &mpsc::UnboundedSender<Message>,
        st: &mut Session,
        log: &RelayLog,
        w: &mut tokio::net::tcp::OwnedWriteHalf,
        proof: &str,
    ) -> Result<()> {
        let params = sh.params.lock().unwrap().get(proof).cloned();
        sh.claim_proof(proof)?;
        proof_done(app, sh, tx, st, log, w, proof, params.as_ref()).await
    }

    #[tokio::test]
    async fn nothing_reaches_the_upstream_unproven_or_unreleased() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let mut log = RelayLog::default();
        log.server_app_records = 5;
        let mut st = open_session(300);
        // A SETTINGS ACK declared before the request's records: one batch.
        on_ctl(&mut st, "settings_ack").unwrap();
        client_bytes(&mut st, &record(10)).unwrap();
        // While the request is incomplete no proof is asked for.
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(texts(&mut rx).is_empty());
        client_bytes(&mut st, &record(10 + 300)).unwrap();
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        let msgs = texts(&mut rx);
        assert_eq!(msgs.len(), 1);
        assert_eq!((msgs[0]["proof"].as_str(), msgs[0]["purpose"].as_str()), (Some("pi_win"), Some("records")));
        assert_eq!((msgs[0]["first_seq"].as_u64(), msgs[0]["count"].as_u64()), (Some(0), Some(3)));
        // The windows: the ACK and HEADERS records in full, the DATA record's
        // header and its suffix tail; all anchored on h1.
        let Params::PiWin(p) = serde_json::from_value(msgs[0]["params"].clone()).unwrap() else { panic!() };
        assert_eq!(p.anchor, [0x11; 32]);
        assert_eq!(p.windows.iter().map(|w| w.seq).collect::<Vec<_>>(), vec![0, 1, 2, 2]);
        assert_eq!(p.windows[0].expected, [0, 0, 0, 4, 1, 0, 0, 0, 0, 0x17]);
        assert_eq!(p.windows[1].expected.len(), 9 + block + 1);
        assert_eq!(&p.windows[1].expected[..9], &h2::frame_header(block, h2::HEADERS, h2::END_HEADERS, 3));
        assert_eq!(p.windows[2].expected, h2::frame_header(300, h2::DATA, h2::END_STREAM, 3));
        let mut tail = SFX.as_bytes().to_vec();
        tail.push(0x17);
        assert_eq!(p.windows[3].expected, tail);
        // Released but unproven: nothing was written, and a second pump asks
        // for no second proof.
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(texts(&mut rx).is_empty());
        assert!(read_some(&mut up).await.is_empty(), "unproven records reached the upstream");
        // Proven: everything goes, in order; S_k is the record count at the write.
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let wrote = read_some(&mut up).await;
        let mut want = record(10);
        want.extend(record(9 + block + 1));
        want.extend(record(10 + 300));
        assert_eq!(wrote, want);
        let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
        assert!(q.released && q.interval_open);
        assert_eq!(q.s_k, Some(5));
        assert_eq!(texts(&mut rx).iter().filter(|m| m["type"] == "body_released").count(), 1);
        // The same proof cannot be claimed twice.
        assert!(sh.claim_proof("pi_win").is_err());
    }

    /// A request of one record (none exists today: chat and images have a
    /// body) is released by its first and only write: `flush` checks for
    /// `body_released` on every write of a request record.
    #[tokio::test]
    async fn a_one_record_request_is_released_by_its_first_write() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let log = RelayLog::default();
        let mut st = session_with_request(0, "");
        let h = st.h2.as_mut().unwrap();
        let bytes = record(20);
        h.queue.push_back(Rec { seq: 0, bytes: bytes.clone(), kind: RecKind::Headers, proven: true, req_idx: 1, stream: 3 });
        h.held = bytes.len();
        let q = h.req.as_mut().unwrap();
        (q.records, q.complete, q.upto) = (1, true, 1);
        flush(&tx, &mut st, &log, &mut w).await.unwrap();
        assert_eq!(read_some(&mut up).await, bytes);
        let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
        assert!(q.written == 1 && q.released);
        assert_eq!(texts(&mut rx).iter().filter(|m| m["type"] == "body_released").count(), 1);
    }

    #[tokio::test]
    async fn proven_records_wait_for_the_release_limit() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let log = RelayLog::default();
        let mut st = open_session(9000);
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        for inner in [9 + block + 1, 10 + 4000, 10 + 4000, 10 + 1000] {
            client_bytes(&mut st, &record(inner)).unwrap();
        }
        // A control record behind the request keeps its place in the order.
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        // Proven, no release yet: nothing.
        assert!(read_some(&mut up).await.is_empty());
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert_eq!(read_some(&mut up).await.len(), record(9 + block + 1).len() + record(10 + 4000).len());
        assert!(!st.h2.as_ref().unwrap().req.as_ref().unwrap().released);
        assert!(texts(&mut rx).iter().all(|m| m["type"] != "body_released"));
        // The rest, then the control record behind it.
        on_release(&mut st, 1, 4).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert_eq!(read_some(&mut up).await.len(), record(10 + 4000).len() + record(10 + 1000).len() + record(18).len());
        assert!(st.h2.as_ref().unwrap().req.as_ref().unwrap().released);
        assert!(st.h2.as_ref().unwrap().queue.is_empty());
    }

    /// An error head disclosed before the request was written in full stops
    /// its writing: a `release` that comes after it writes nothing, and no
    /// `body_released` follows the provider's answer.
    #[tokio::test]
    async fn nothing_of_a_request_is_written_after_its_error_head_was_disclosed() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let log = RelayLog::default();
        let mut st = open_session(9000);
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        for inner in [9 + block + 1, 10 + 4000, 10 + 4000, 10 + 1000] {
            client_bytes(&mut st, &record(inner)).unwrap();
        }
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert_eq!(read_some(&mut up).await.len(), record(9 + block + 1).len() + record(10 + 4000).len());
        // The error head is disclosed (its proof in flight), then the rest released.
        let q = st.h2.as_mut().unwrap().req.as_mut().unwrap();
        q.usage = Some(serde_json::json!({"error_status": 503, "choices": []}));
        on_release(&mut st, 1, 4).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(read_some(&mut up).await.is_empty());
        assert!(!st.h2.as_ref().unwrap().req.as_ref().unwrap().released);
        assert!(texts(&mut rx).iter().all(|m| m["type"] != "body_released"));
    }

    /// Feed a request of `data` DATA records (each `size` payload bytes, the
    /// last holding the rest) and return the HEADERS record's inner length.
    fn feed_many(st: &mut Session, body_len: usize, data: usize, size: usize) {
        let block = h2::request_block("h", "/api/v1/chat/completions").len();
        client_bytes(st, &record(9 + block + 1)).unwrap();
        for i in 0..data {
            let n = if i + 1 == data { body_len - size * (data - 1) } else { size };
            client_bytes(st, &record(10 + n)).unwrap();
        }
        assert!(st.h2.as_ref().unwrap().req.as_ref().unwrap().complete);
    }

    /// The largest body the record rules allow, in the most records they
    /// allow: more windows than one π_WIN holds. It is proven in several
    /// disjoint batches, every one within the statement's limits, and not one
    /// record reaches the upstream before the last batch verified.
    #[tokio::test]
    async fn a_body_of_the_most_records_is_proven_in_batches_before_any_is_written() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        // The upstream reads all the time (8 MiB does not fit a socket buffer).
        let got = Arc::new(StdMutex::new(Vec::new()));
        let sink = got.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 1 << 16];
            while let Ok(n) = up.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        let log = RelayLog::default();
        let body_len = 8 << 20;
        let mut st = open_session(body_len);
        let data = max_records(body_len) - 1;
        feed_many(&mut st, body_len, data, 4092);
        on_release(&mut st, 1, data + 1).unwrap();
        let mut batches = Vec::new();
        loop {
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            let asked: Vec<_> = texts(&mut rx).into_iter().filter(|m| m["type"] == "zk_params").collect();
            if asked.is_empty() {
                break;
            }
            assert_eq!(asked.len(), 1, "one π_WIN at a time");
            let Params::PiWin(p) = serde_json::from_value(asked[0]["params"].clone()).unwrap() else { panic!() };
            zkbench::statements::check_pi_win(&p).unwrap();
            batches.push((asked[0]["first_seq"].as_u64().unwrap(), asked[0]["count"].as_u64().unwrap()));
            let all_proven = st.h2.as_ref().unwrap().queue.iter().filter(|r| !r.proven).count() as u64 == batches.last().unwrap().1;
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            if !all_proven {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert!(got.lock().unwrap().is_empty(), "a record was written before the whole request was proven");
                assert!(!st.h2.as_ref().unwrap().req.as_ref().unwrap().released);
            }
        }
        assert!(batches.len() >= 2, "{batches:?}");
        // Disjoint and consecutive, covering every record.
        let mut next = 0;
        for (first, count) in &batches {
            assert_eq!(*first, next);
            next += count;
        }
        assert_eq!(next as usize, data + 1);
        assert!(st.h2.as_ref().unwrap().req.as_ref().unwrap().released);
        assert!(st.h2.as_ref().unwrap().queue.is_empty());
        let want = (data + 1) * 21 + 10 + h2::request_block("h", "/api/v1/chat/completions").len() + data * 10 + body_len;
        drop(w);
        reader.await.unwrap();
        assert_eq!(got.lock().unwrap().len(), want);
    }

    /// The boundary: a HEADERS record (one window) and 1099 DATA records (two
    /// each) are 2199 windows, one proof; one DATA record more is two.
    #[test]
    fn the_batch_boundary_follows_the_window_limit() {
        for (data, batches) in [(1099usize, 1usize), (1100, 2)] {
            let body_len = data * 4096;
            let mut st = open_session(body_len);
            feed_many(&mut st, body_len, data, 4096);
            let h = st.h2.as_ref().unwrap();
            let (w, count) = batch_windows(h, 0).unwrap();
            assert!(w.len() <= zkbench::statements::MAX_WIN_WINDOWS);
            assert_eq!(count == data + 1, batches == 1, "{data} DATA records: {count} in the first batch");
            if batches == 2 {
                let (w2, rest) = batch_windows(h, count).unwrap();
                assert_eq!(count + rest, data + 1);
                assert!(!w2.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_proof_on_other_parameters_releases_nothing() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let log = RelayLog::default();
        let mut st = open_session(300);
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        let Some(Params::PiWin(mut other)) = sh.params.lock().unwrap().get("pi_win").cloned() else { panic!() };
        other.windows.pop();
        assert!(proof_done(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win", Some(&Params::PiWin(other))).await.is_err());
        assert!(proof_done(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win", None).await.is_err());
        // A π_C3S result with no disclosure waiting is an error too.
        let win = sh.params.lock().unwrap().get("pi_win").cloned().unwrap();
        sh.set_params("pi_c3s", win);
        let p = sh.params.lock().unwrap().get("pi_c3s").cloned();
        assert!(proof_done(&app, &sh, &tx, &mut st, &log, &mut w, "pi_c3s", p.as_ref()).await.is_err());
        assert!(read_some(&mut up).await.is_empty());
    }

    /// A released request with its response in the log; returns the tail R
    /// (the last three records) and their lengths, last first.
    async fn released(
        app: &Arc<AppState>,
        sh: &Arc<SessionShared>,
        tx: &mpsc::UnboundedSender<Message>,
        st: &mut Session,
        log: &mut RelayLog,
        w: &mut tokio::net::tcp::OwnedWriteHalf,
    ) -> (Vec<u8>, Vec<usize>) {
        // Before the request: the handshake flight and the provider's SETTINGS.
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(st, log, c);
        }
        send_request(st, 300);
        on_release(st, 1, 2).unwrap();
        pump(sh, tx, st, log, w).await.unwrap();
        prove(app, sh, tx, st, log, w, "pi_win").await.unwrap();
        // The response: head, content, then the tail as Venice sends it.
        feed(st, log, &h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &[0x88]));
        feed(st, log, &h2::frame(h2::DATA, 0, 3, b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"));
        let tail = [
            h2::frame(h2::DATA, 0, 3, format!("data: {USAGE}\n\n").as_bytes()),
            h2::frame(h2::DATA, 0, 3, b"data: [DONE]\n\n"),
            h2::frame(h2::DATA, h2::END_STREAM, 3, b""),
        ];
        let mut r = Vec::new();
        let mut lens = Vec::new();
        for f in &tail {
            feed(st, log, f);
            r.extend_from_slice(f);
            lens.insert(0, f.len() + 1);
        }
        (r, lens)
    }

    #[tokio::test]
    async fn usage_disclosure_is_bound_to_the_interval_and_the_end() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        let (r, lens) = released(&app, &sh, &tx, &mut st, &mut log, &mut w).await;
        texts(&mut rx);
        let n = log.server_app_records;
        assert_eq!((n, st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k), (8, Some(3)));
        let go = |st: &mut Session, log: &RelayLog, nn: Option<u32>, r: &[u8], lens: &[usize], skip, trailing, count: Option<usize>| {
            on_disclose(&app, &sh, &tx, st, log, nn, &hex::encode(r), lens, skip, 0, 0, trailing, count)
        };
        // Refused, leaving the request as it was: another request number, a
        // skip, trailing records, no count, a count ahead of the node.
        assert!(go(&mut st, &log, Some(2), &r, &lens, 0, None, Some(n)).is_err());
        assert!(go(&mut st, &log, None, &r, &lens, 0, None, Some(n)).is_err());
        assert!(go(&mut st, &log, Some(1), &r, &lens, 1, None, Some(n)).is_err());
        assert!(go(&mut st, &log, Some(1), &r, &lens, 0, Some(0), Some(n)).is_err());
        assert!(go(&mut st, &log, Some(1), &r, &lens, 0, None, None).is_err());
        assert!(go(&mut st, &log, Some(1), &r, &lens, 0, None, Some(n + 1)).is_err());
        // Lengths that are not the node's last records; records that do not cover R.
        assert!(go(&mut st, &log, Some(1), &r, &[lens[0], lens[1], lens[2] + 1], 0, None, Some(n)).is_err());
        assert!(go(&mut st, &log, Some(1), &r, &lens[..2], 0, None, Some(n)).is_err());
        // An R that is not a usage tail of this stream (the content event,
        // another stream's tail).
        let mut other = r.clone();
        other[8] = 5;
        assert!(go(&mut st, &log, Some(1), &other, &lens, 0, None, Some(n)).is_err());
        assert!(texts(&mut rx).is_empty());
        // Behind the node: a retry, nothing else changes.
        go(&mut st, &log, Some(1), &r, &lens, 0, None, Some(n - 1)).unwrap();
        let m = texts(&mut rx);
        assert_eq!((m.len(), m[0]["type"].as_str(), m[0]["server_records"].as_u64()), (1, Some("disclose_retry"), Some(n as u64)));
        assert!(st.h2.as_ref().unwrap().req.as_ref().unwrap().usage.is_none());
        // Honest: attestation, then the π_C3S parameters from N's own records.
        go(&mut st, &log, Some(1), &r, &lens, 0, None, Some(n)).unwrap();
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
        let a = &m[0]["a"];
        assert_eq!((a["n"].as_u64(), a["stream"].as_u64(), a["s_k"].as_u64(), a["server_records"].as_u64(), a["client_records"].as_u64()), (Some(1), Some(3), Some(3), Some(5), Some(2)));
        assert_eq!(a["http"], "2");
        let Params::PiC3S(p) = serde_json::from_value(m[1]["params"].clone()).unwrap() else { panic!() };
        assert_eq!(p.h2, [0x22; 32]);
        assert_eq!(p.expected, r);
        // Sequence numbers count from the first record after the handshake flight (2 records).
        assert_eq!(p.records.iter().map(|x| x.seq).collect::<Vec<_>>(), vec![3, 4, 5]);
        assert_eq!(p.records[2].ct, log.server_tail[7].payload[..log.server_tail[7].payload.len() - 16]);
        // Once only.
        assert!(go(&mut st, &log, Some(1), &r, &lens, 0, None, Some(n)).is_err());
        // The proof verifies: settled, the connection is idle again.
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_c3s").await.unwrap();
        let m = texts(&mut rx);
        assert_eq!((m[0]["type"].as_str(), m[0]["n"].as_u64()), (Some("receipt"), Some(1)));
        assert_eq!(m[0]["receipt"]["usage"]["usage"]["prompt_tokens"], 7);
        let h = st.h2.as_ref().unwrap();
        assert!(h.req.is_none() && h.closing.is_none());
    }

    /// The image suffix the node would render for the shipped offer (model
    /// `img`, one image, WebP).
    fn image_suffix(app: &AppState, model: &str, count: u64) -> String {
        let ep = app.offer.endpoints.images.as_ref().unwrap();
        ep.render_suffix(model, count, &[("format".to_string(), serde_json::json!("webp"))])
    }

    /// An idle open connection (no request yet) on the shipped h2 offer.
    /// §2.1: a close after the head is a failed open only when the provider
    /// had nothing of the client's to object to.
    #[test]
    fn a_close_on_the_head_counts_only_when_no_client_can_have_caused_it() {
        let app = app_state(false);
        let now = std::time::Instant::now();
        let head = |f: &dyn Fn(&mut H2)| {
            let mut st = idle_session(&app);
            let h = st.h2.as_mut().unwrap();
            h.head_at = Some(now);
            h.head_prompt = true;
            h.responded = false;
            h.client_written = false;
            f(h);
            st.h2.unwrap().closed_on_head(now + std::time::Duration::from_secs(1))
        };
        // The provider closed on N's head alone, promptly written: counted.
        assert!(head(&|_| {}));
        // The client stalled its release_head (a provider timer may have fired).
        assert!(!head(&|h| h.head_prompt = false));
        // A client record reached the provider (a control frame's payload and
        // a request body are the client's bytes).
        assert!(!head(&|h| h.client_written = true));
        // A response began: the connection opened.
        assert!(!head(&|h| h.responded = true));
        // No head written, or long ago.
        assert!(!head(&|h| h.head_at = None));
        let mut st = idle_session(&app);
        let h = st.h2.as_mut().unwrap();
        (h.head_at, h.head_prompt, h.responded, h.client_written) = (Some(now), true, false, false);
        assert!(!h.closed_on_head(now + H2_OPEN_WINDOW));
    }

    /// §2.1: the client's say over when the head is written starts at the
    /// provider's first byte, so the bound on it is measured from there.
    #[test]
    fn a_head_is_prompt_only_soon_after_the_providers_first_byte() {
        let t = std::time::Instant::now();
        let s = std::time::Duration::from_millis;
        assert!(head_prompt(Some(t), t + s(800)));
        assert!(head_prompt(Some(t), t + H2_HEAD_PROMPT - s(1)));
        // A client that held its Finished, π_NK or release_head this long
        // can have met a provider timer: not counted.
        assert!(!head_prompt(Some(t), t + H2_HEAD_PROMPT));
        assert!(!head_prompt(Some(t), t + H2_HEAD_PROMPT + s(9000)));
        // No byte from the provider: no handshake, no head to count.
        assert!(!head_prompt(None, t));
        // The bound leaves no room for a client to wait out a preface timer
        // of ten seconds or more, counted from the provider's own flight.
        assert!(H2_HEAD_PROMPT < std::time::Duration::from_secs(10));
    }

    /// `head_written` takes the time from the provider's first byte, not
    /// from the dial: a slow dial is not the client's, a late release is.
    #[test]
    fn head_written_measures_from_the_providers_first_byte() {
        let app = app_state(false);
        let mut st = idle_session(&app);
        let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(60);
        st.dialed_at = Some(long_ago);
        st.answered_at = Some(std::time::Instant::now());
        head_written(&mut st);
        assert!(st.h2.as_ref().unwrap().head_prompt);
        let mut st = idle_session(&app);
        st.dialed_at = Some(std::time::Instant::now());
        st.answered_at = Some(long_ago);
        head_written(&mut st);
        assert!(!st.h2.as_ref().unwrap().head_prompt);
    }

    fn idle_session(app: &AppState) -> Session {
        let mut st = open_session(300);
        let h = st.h2.as_mut().unwrap();
        *h = Box::new(H2::new(app.offer.h2.clone().unwrap(), chat_path(&app.offer.head_template).unwrap(), images_path(&app.offer).unwrap()));
        h.settings_seen = true;
        st
    }

    #[test]
    fn the_images_route_comes_from_the_offers_endpoint() {
        let app = app_state(true);
        assert_eq!(images_path(&app.offer).unwrap().as_deref(), Some("/api/v1/image/generate"));
        // A chat-only h2 block: no image requests, whatever endpoints exist.
        let mut o = (*app.offer).clone();
        o.h2.as_mut().unwrap().kinds = vec!["chat".into()];
        assert_eq!(images_path(&o).unwrap(), None);
        // `images` without an images endpoint is refused at startup.
        let mut o = (*app.offer).clone();
        o.endpoints.images = None;
        assert!(images_path(&o).is_err());
    }

    #[test]
    fn an_image_request_takes_the_nodes_suffix_and_the_images_path() {
        let app = app_state(true);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sfx = image_suffix(&app, "img", 2);
        let req = |st: &mut Session, kind: Option<&str>, max_tokens: u64, suffix: Option<&str>, count: Option<u64>| {
            on_request(&app, &tx, st, 1, kind, "img".into(), max_tokens, sfx.len() + 40, suffix, count)
        };
        // Refused: no suffix, max_tokens, a count that is not the suffix's, a
        // suffix for another model, a tampered pin, an unknown kind; a chat
        // request with a count.
        for (kind, max_tokens, suffix, count) in [
            (Some("images"), 0, None, Some(2)),
            (Some("images"), 20, Some(sfx.as_str()), Some(2)),
            (Some("images"), 0, Some(sfx.as_str()), Some(1)),
            (Some("images"), 0, Some(image_suffix(&app, "other", 2).as_str()), Some(2)),
            (Some("images"), 0, Some(sfx.replace("\"return_binary\":false", "\"return_binary\":true").as_str()), Some(2)),
            (Some("video"), 0, Some(sfx.as_str()), Some(2)),
            (None, 20, None, Some(1)),
        ] {
            let mut st = idle_session(&app);
            assert!(req(&mut st, kind, max_tokens, suffix, count).is_err(), "{kind:?} {max_tokens} {suffix:?} {count:?}");
            assert!(st.h2.as_ref().unwrap().req.is_none());
        }
        assert!(texts(&mut rx).is_empty());
        // Honest: the suffix is echoed, the HEADERS block names the images path.
        let mut st = idle_session(&app);
        req(&mut st, Some("images"), 0, Some(&sfx), Some(2)).unwrap();
        let m = texts(&mut rx);
        assert_eq!((m[0]["type"].as_str(), m[0]["suffix"].as_str(), m[0]["stream"].as_u64()), (Some("request_ok"), Some(sfx.as_str()), Some(3)));
        let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
        assert_eq!(q.images, Some(2));
        assert_eq!(q.block, h2::request_block("api.venice.ai", "/api/v1/image/generate"));
        assert_ne!(q.block, h2::request_block("api.venice.ai", "/api/v1/chat/completions"));
        assert_eq!(q.cap, app.offer.endpoints.images.as_ref().unwrap().max_response_bytes);
        // A connection whose offer serves chat only refuses an image request.
        let mut st = open_session(300);
        st.h2.as_mut().unwrap().req = None;
        st.h2.as_mut().unwrap().requests = 0;
        assert!(req(&mut st, Some("images"), 0, Some(&sfx), Some(2)).is_err());
    }

    /// An image request written to the upstream in full, its response in the log.
    async fn image_released(
        app: &Arc<AppState>,
        sh: &Arc<SessionShared>,
        tx: &mpsc::UnboundedSender<Message>,
        st: &mut Session,
        log: &mut RelayLog,
        w: &mut tokio::net::tcp::OwnedWriteHalf,
        n: u32,
    ) {
        let sfx = image_suffix(app, "img", 1);
        let body_len = sfx.len() + 60;
        on_request(app, tx, st, n, Some("images"), "img".into(), 0, body_len, Some(&sfx), Some(1)).unwrap();
        let block = h2::request_block("api.venice.ai", "/api/v1/image/generate").len();
        for r in [record(9 + block + 1), record(10 + body_len)] {
            client_bytes(st, &r).unwrap();
        }
        on_release(st, n, 2).unwrap();
        pump(sh, tx, st, log, w).await.unwrap();
        prove(app, sh, tx, st, log, w, "pi_win").await.unwrap();
        let stream = h2::request_stream(n);
        feed(st, log, &h2::frame(h2::HEADERS, h2::END_HEADERS, stream, &[0x88]));
        feed(st, log, &h2::frame(h2::DATA, 0, stream, &[b'A'; 9000]));
        feed(st, log, &h2::frame(h2::DATA, h2::END_STREAM, stream, b"\"]}"));
    }

    #[tokio::test]
    async fn an_image_request_is_proven_like_chat_and_settles_flat_on_accept() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = idle_session(&app);
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        // Before the proof: nothing can be accepted.
        let sfx = image_suffix(&app, "img", 1);
        on_request(&app, &tx, &mut st, 1, Some("images"), "img".into(), 0, sfx.len() + 60, Some(&sfx), Some(1)).unwrap();
        assert!(on_accept(&app, &mut st, &tx, &log, Some(1), Some(log.server_app_records)).is_err());
        st.h2.as_mut().unwrap().req = None;
        st.h2.as_mut().unwrap().requests = 0;
        texts(&mut rx);

        image_released(&app, &sh, &tx, &mut st, &mut log, &mut w, 1).await;
        let m = texts(&mut rx);
        // π_WIN pins the whole HEADERS record and the last record's tail = suffix ‖ 0x17.
        let zk = m.iter().find(|x| x["type"] == "zk_params").unwrap();
        let Params::PiWin(p) = serde_json::from_value(zk["params"].clone()).unwrap() else { panic!() };
        let mut tail = sfx.clone().into_bytes();
        tail.push(0x17);
        assert!(p.windows.iter().any(|x| x.seq == 1 && x.expected.ends_with(&tail)));
        let headers = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &h2::request_block("api.venice.ai", "/api/v1/image/generate"));
        assert!(p.windows.iter().any(|x| x.seq == 0 && x.expected.starts_with(&headers[..16])));
        assert!(m.iter().any(|x| x["type"] == "body_released"));

        let n = log.server_app_records;
        // A usage disclosure is refused for an image request.
        assert!(on_disclose(&app, &sh, &tx, &mut st, &log, Some(1), "00", &[5], 0, 0, 0, None, Some(n)).is_err());
        // Refused: another request, no record count, a count ahead of the node.
        assert!(on_accept(&app, &mut st, &tx, &log, Some(2), Some(n)).is_err());
        assert!(on_accept(&app, &mut st, &tx, &log, None, Some(n)).is_err());
        assert!(on_accept(&app, &mut st, &tx, &log, Some(1), None).is_err());
        assert!(on_accept(&app, &mut st, &tx, &log, Some(1), Some(n + 1)).is_err());
        assert!(texts(&mut rx).is_empty());
        // Behind the node: a retry, nothing else changes.
        on_accept(&app, &mut st, &tx, &log, Some(1), Some(n - 1)).unwrap();
        let m = texts(&mut rx);
        assert_eq!((m.len(), m[0]["type"].as_str(), m[0]["server_records"].as_u64()), (1, Some("accept_retry"), Some(n as u64)));
        // Honest: the attestation of the request's interval, then the flat usage for the node.
        on_accept(&app, &mut st, &tx, &log, Some(1), Some(n)).unwrap();
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "usage"]);
        let a = &m[0]["a"];
        assert_eq!((a["n"].as_u64(), a["stream"].as_u64(), a["s_k"].as_u64(), a["server_records"].as_u64(), a["client_records"].as_u64()), (Some(1), Some(3), Some(3), Some(3), Some(2)));
        assert_eq!(m[1]["usage"], serde_json::json!({"flat": true, "kind": "images", "count": 1}));
        assert_eq!((m[1]["n"].as_u64(), m[1]["model"].as_str(), m[1]["http"].as_str()), (Some(1), Some("img"), Some("2")));
        // Settled: the connection is idle, and a second accept has no request.
        let h = st.h2.as_ref().unwrap();
        assert!(h.req.is_none() && h.closing.is_none());
        assert!(on_accept(&app, &mut st, &tx, &log, Some(1), Some(n)).is_err());

        // A chat request on the same connection is not settled by accept.
        on_request(&app, &tx, &mut st, 2, None, "m".into(), 20, 400, None, None).unwrap();
        assert!(on_accept(&app, &mut st, &tx, &log, Some(2), Some(log.server_app_records)).is_err());
    }

    #[tokio::test]
    async fn an_image_requests_error_head_is_disclosed_like_chats() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = idle_session(&app);
        // Before the request: the handshake flight and the provider's SETTINGS.
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        let sfx = image_suffix(&app, "img", 1);
        let body_len = sfx.len() + 60;
        on_request(&app, &tx, &mut st, 1, Some("images"), "img".into(), 0, body_len, Some(&sfx), Some(1)).unwrap();
        let block = h2::request_block("api.venice.ai", "/api/v1/image/generate").len();
        for r in [record(9 + block + 1), record(10 + body_len)] {
            client_bytes(&mut st, &r).unwrap();
        }
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        // 400: `:status` literal, END_STREAM on the body.
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &[0x8c]);
        feed(&mut st, &mut log, &head);
        feed(&mut st, &mut log, &h2::frame(h2::DATA, h2::END_STREAM, 3, b"{\"error\":\"bad\"}"));
        texts(&mut rx);
        on_disclose_head(&app, &sh, &tx, &mut st, &log, 1, 3, &hex::encode(&head), 0, 0).unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let m = texts(&mut rx);
        let usage = m.iter().find(|x| x["type"] == "usage").unwrap();
        assert_eq!(usage["usage"]["error_status"], 400);
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
    }

    #[test]
    fn a_response_past_its_requests_cap_ends_the_connection() {
        let mut st = session_with_request(300, SFX);
        let h = st.h2.as_mut().unwrap();
        let q = h.req.as_mut().unwrap();
        q.interval_open = true;
        q.cap = 100;
        assert!(h.server_record(&server_rec(&[0; 60])).is_ok());
        assert!(h.server_record(&server_rec(&[0; 60])).is_err());
        // Outside a request's interval nothing is counted against a request.
        let mut st = session_with_request(300, SFX);
        let h = st.h2.as_mut().unwrap();
        h.req.as_mut().unwrap().cap = 10;
        assert!(h.server_record(&server_rec(&[0; 60])).is_ok());
        // The connection's own cap is above the point where it is retired.
        assert!(H2_CONN_MAX_BYTES > H2_CONN_SOFT_BYTES && H2_CONN_MAX_BYTES < (1usize << 31) - 1);
    }

    #[tokio::test]
    async fn a_connection_is_retired_after_its_byte_limit() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = idle_session(&app);
        image_released(&app, &sh, &tx, &mut st, &mut log, &mut w, 1).await;
        texts(&mut rx);
        log.recv_len = H2_CONN_SOFT_BYTES;
        on_accept(&app, &mut st, &tx, &log, Some(1), Some(log.server_app_records)).unwrap();
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("max_bytes"));
    }

    #[tokio::test]
    async fn an_earlier_requests_tail_is_outside_the_interval() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        let (r, lens) = released(&app, &sh, &tx, &mut st, &mut log, &mut w).await;
        let n = log.server_app_records;
        on_disclose(&app, &sh, &tx, &mut st, &log, Some(1), &hex::encode(&r), &lens, 0, 0, 0, None, Some(n)).unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_c3s").await.unwrap();
        // With a node that settles: the usage frame, per request.
        let m = texts(&mut rx);
        let u = m.iter().find(|x| x["type"] == "usage").unwrap();
        assert_eq!((u["n"].as_u64(), u["http"].as_str(), u["model"].as_str()), (Some(1), Some("2"), Some("m")));
        // Request 2 on the same connection, released; no response yet.
        on_request(&app, &tx, &mut st, 2, None, "m".into(), 20, 400, None, None).unwrap();
        let block = st.h2.as_ref().unwrap().req.as_ref().unwrap().block.len();
        client_bytes(&mut st, &record(9 + block + 1)).unwrap();
        client_bytes(&mut st, &record(10 + 400)).unwrap();
        on_release(&mut st, 2, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(n));
        // (d) Request 1's tail presented for request 2: its records lie
        // before S_2. The same bytes with stream 5 written into the frame
        // headers do not help.
        let err = on_disclose(&app, &sh, &tx, &mut st, &log, Some(2), &hex::encode(&r), &lens, 0, 0, 0, None, Some(n)).unwrap_err();
        assert!(err.to_string().contains("interval"), "{err}");
        let mut forged = r.clone();
        let mut at = 0;
        while at < forged.len() {
            forged[at + 8] = 5;
            at += 9 + forged[at + 2] as usize + ((forged[at + 1] as usize) << 8);
        }
        assert!(h2::parse_usage_tail(&forged, 5).is_ok());
        let err = on_disclose(&app, &sh, &tx, &mut st, &log, Some(2), &hex::encode(&forged), &lens, 0, 0, 0, None, Some(n)).unwrap_err();
        assert!(err.to_string().contains("interval"), "{err}");
    }

    #[tokio::test]
    async fn a_disclosure_that_overtakes_the_records_proof_waits_for_it() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x03, b'x', b'y', b'z'];
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &block);
        for what in ["disclose_head", "accept"] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
                feed(&mut st, &mut log, c);
            }
            send_request(&mut st, 300);
            on_release(&mut st, 1, 2).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            // A PING ACK after the request, in a batch of its own, still in
            // flight when the provider's error head arrives.
            on_ctl(&mut st, "ping_ack").unwrap();
            client_bytes(&mut st, &record(18)).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            assert!(records_proof_in_flight(&st));
            feed(&mut st, &mut log, &head);
            texts(&mut rx);
            let msg = if what == "accept" {
                serde_json::json!({"type":"accept","n":1,"server_records":log.server_app_records})
            } else {
                serde_json::json!({"type":"disclose_head","n":1,"record":3,"r":hex::encode(&head),"key_updates":0,"epoch_start":0})
            };
            let msg: ClientMsg = serde_json::from_value(msg).unwrap();
            handle_control(msg, &app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
            assert!(texts(&mut rx).is_empty(), "{what}: nothing before the proof is done");
            assert!(st.deferred.is_some());
            // The proof's result arrives: the disclosure is handled then.
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let r = run_deferred(&app, &sh, &tx, &mut st, &mut log, &mut w).await;
            assert!(st.deferred.is_none());
            let m = texts(&mut rx);
            if what == "accept" {
                // A chat request does not settle on accept: refused as before.
                assert!(r.is_err(), "{what}");
            } else {
                r.unwrap();
                assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
                assert_eq!(m[1]["purpose"], "error_head");
            }
        }
    }

    #[tokio::test]
    async fn a_deferred_disclosure_waits_for_a_control_record_queued_behind_it() {
        // The disclosure waits for a records π_WIN; meanwhile the client
        // queues a PING ACK (the provider pinged again). The deferred
        // disclosure must not fail on that unproven record: it is proven in
        // a batch of its own first, and the disclosure is handled after it.
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x03, b'x', b'y', b'z'];
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &block);
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(records_proof_in_flight(&st));
        feed(&mut st, &mut log, &head);
        texts(&mut rx);
        let msg: ClientMsg = serde_json::from_value(
            serde_json::json!({"type":"disclose_head","n":1,"record":3,"r":hex::encode(&head),"key_updates":0,"epoch_start":0}),
        )
        .unwrap();
        handle_control(msg, &app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
        assert!(st.deferred.is_some());
        // A second PING ACK, queued while the first one's proof runs.
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        run_deferred(&app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
        assert!(st.deferred.is_some(), "still deferred while the second PING ACK is proven");
        assert!(records_proof_in_flight(&st), "a batch for the second PING ACK started");
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["zk_params"]);
        assert_eq!(m[0]["purpose"], "records");
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        run_deferred(&app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
        assert!(st.deferred.is_none());
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
        assert_eq!(m[1]["purpose"], "error_head");
    }

    #[tokio::test]
    async fn error_head_disclosure() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        // The head may not be disclosed while our records are unproven.
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x03, b'x', b'y', b'z'];
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &block);
        assert!(on_disclose_head(&app, &sh, &tx, &mut st, &log, 1, 3, &hex::encode(&head), 0, 0).is_err());
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        // The 404 head split over two records (index 3 and 4), the second
        // also holding the start of the error body.
        feed(&mut st, &mut log, &head[..12]);
        let mut second = head[12..].to_vec();
        second.extend_from_slice(&h2::frame(h2::DATA, h2::END_STREAM, 3, b"{\"error\":\"no\"}"));
        feed(&mut st, &mut log, &second);
        texts(&mut rx);
        let go = |st: &mut Session, n: u32, record: usize, r: &[u8]| on_disclose_head(&app, &sh, &tx, st, &log, n, record, &hex::encode(r), 0, 0);
        // A record before the interval, one not received, another request,
        // a success head, a frame on another stream, more than the frame.
        assert!(go(&mut st, 1, 2, &head).is_err());
        assert!(go(&mut st, 1, 5, &head).is_err());
        assert!(go(&mut st, 2, 3, &head).is_err());
        assert!(go(&mut st, 1, 3, &h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &[0x88])).is_err());
        assert!(go(&mut st, 1, 3, &h2::frame(h2::HEADERS, h2::END_HEADERS, 5, &block)).is_err());
        let mut long = head.clone();
        long.push(0);
        assert!(go(&mut st, 1, 3, &long).is_err());
        // A head that would run past the records received.
        let mut big = vec![0x8d, 0x00, 0x01, b'x', 80];
        big.extend_from_slice(&[b'v'; 80]);
        assert!(go(&mut st, 1, 4, &h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &big)).is_err());
        assert!(texts(&mut rx).is_empty());
        go(&mut st, 1, 3, &head).unwrap();
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
        assert_eq!((m[1]["proof"].as_str(), m[1]["purpose"].as_str()), (Some("pi_win"), Some("error_head")));
        let Params::PiWin(p) = serde_json::from_value(m[1]["params"].clone()).unwrap() else { panic!() };
        // Anchored on h2; record 3 in full (head bytes and its type byte),
        // record 4 from offset 0 for the rest, and its last byte.
        assert_eq!(p.anchor, [0x22; 32]);
        assert_eq!(p.windows.iter().map(|w| w.seq).collect::<Vec<_>>(), vec![1, 2, 2]);
        let mut first = head[..12].to_vec();
        first.push(0x17);
        assert_eq!(p.windows[0].expected, first);
        assert_eq!(p.windows[1].expected, head[12..]);
        assert_eq!(p.windows[2].expected, [0x17]);
        // While that proof is out, the client's own records get no batch.
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(texts(&mut rx).is_empty());
        // Verified: an error receipt, and the connection closes.
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let m = texts(&mut rx);
        assert_eq!(m[0]["receipt"]["usage"]["error_status"], 404);
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
    }

    fn goaway_frame(last: u32, code: u32) -> Vec<u8> {
        let mut p = last.to_be_bytes().to_vec();
        p.extend(code.to_be_bytes());
        h2::frame(h2::GOAWAY, 0, 0, &p)
    }

    fn rst_frame(stream: u32, code: u32) -> Vec<u8> {
        h2::frame(h2::RST_STREAM, 0, stream, &code.to_be_bytes())
    }

    /// A request written in full, then refused (RST_STREAM(REFUSED_STREAM)
    /// after a WINDOW_UPDATE): `disclose_reset` from the first record of the
    /// interval; it settles as a refusal and the connection closes. What a
    /// client could point at instead is refused.
    #[tokio::test]
    async fn a_refused_stream_is_disclosed_from_the_start_of_its_interval() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(3));
        let wu = h2::frame(h2::WINDOW_UPDATE, 0, 3, &[0, 0, 1, 0]);
        feed(&mut st, &mut log, &wu); // record 3 = S_k
        feed(&mut st, &mut log, &rst_frame(3, 7)); // record 4
        texts(&mut rx);
        let r = [wu.clone(), rst_frame(3, 7)].concat();
        let go = |st: &mut Session, n: u32, record: usize, r: &[u8]| on_disclose_reset(&app, &sh, &tx, st, &log, n, record, &hex::encode(r), 0, 0);
        // From a record after S_k: the walk would skip part of the interval.
        assert!(go(&mut st, 1, 4, &rst_frame(3, 7)).unwrap_err().to_string().contains("interval"));
        // Before S_k: record 2 is the provider's earlier bytes, not frames.
        assert!(go(&mut st, 1, 2, &[vec![3u8; 30], r.clone()].concat()).is_err());
        // Another request, not received, R not ending at the reset.
        assert!(go(&mut st, 2, 3, &r).is_err());
        assert!(go(&mut st, 1, 5, &r).is_err());
        assert!(go(&mut st, 1, 3, &r[..r.len() - 1]).is_err());
        // The bytes the provider sent must be R: a reset with another code, of
        // another stream or of the probe stream is not what it sent; and even
        // if it were, none of them counts.
        for bad in [rst_frame(3, 8), rst_frame(5, 7), rst_frame(1, 7)] {
            assert!(go(&mut st, 1, 3, &[wu.clone(), bad].concat()).is_err());
        }
        assert!(texts(&mut rx).is_empty());
        go(&mut st, 1, 3, &r).unwrap();
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
        assert_eq!((m[1]["proof"].as_str(), m[1]["purpose"].as_str(), m[1]["record"].as_u64()), (Some("pi_win"), Some("refusal"), Some(3)));
        assert_eq!(m[0]["a"]["s_k"], 3);
        let Params::PiWin(p) = serde_json::from_value(m[1]["params"].clone()).unwrap() else { panic!() };
        // Anchored on h2 (the server's key); both records in full with their type byte.
        assert_eq!(p.anchor, [0x22; 32]);
        assert_eq!(p.windows.iter().map(|w| w.seq).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(p.windows[0].expected, [wu.clone(), vec![0x17]].concat());
        assert_eq!(p.windows[1].expected, [rst_frame(3, 7), vec![0x17]].concat());
        // Repeated: refused.
        assert!(go(&mut st, 1, 3, &r).is_err());
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let m = texts(&mut rx);
        assert_eq!(m[0]["receipt"]["usage"], serde_json::json!({"refused": "rst_stream", "error_code": 7, "choices": []}));
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
        assert!(st.h2.as_ref().unwrap().req.is_none());
    }

    /// A refusal that overtakes the π_WIN of the request's records (the
    /// client released them all, then the provider's GOAWAY arrived) is
    /// handled before anything of the request is written: the records stay
    /// held, no `body_released`, and the refusal settles.
    #[tokio::test]
    async fn a_deferred_refusal_goes_before_the_proven_records() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        assert!(records_proof_in_flight(&st));
        let g = goaway_frame(1, 0);
        feed(&mut st, &mut log, &g); // record 2
        texts(&mut rx);
        let msg = serde_json::json!({"type":"disclose_reset","n":1,"record":2,"r":hex::encode(&g),"key_updates":0,"epoch_start":0});
        let msg: ClientMsg = serde_json::from_value(msg).unwrap();
        handle_control(msg, &app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
        assert!(st.deferred.is_some());
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        // The proof's result alone writes nothing while the refusal waits.
        assert!(st.deferred.is_some());
        assert!(read_some(&mut up).await.is_empty());
        run_deferred(&app, &sh, &tx, &mut st, &mut log, &mut w).await.unwrap();
        let m = texts(&mut rx);
        assert!(m.iter().all(|x| x["type"] != "body_released"), "{m:?}");
        assert!(m.iter().any(|x| x["purpose"] == "refusal"), "{m:?}");
        assert!(read_some(&mut up).await.is_empty(), "a refused request gets nothing written");
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let m = texts(&mut rx);
        assert_eq!(m[0]["receipt"]["usage"]["refused"], "goaway");
        assert!(read_some(&mut up).await.is_empty());
    }

    /// A response head on the stream before the reset: the provider processed
    /// the request; no refusal can be disclosed past it, from any record.
    #[tokio::test]
    async fn no_refusal_after_a_response_on_the_stream() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &[0x88]);
        let data = h2::frame(h2::DATA, 0, 3, b"data: {}\n\n");
        feed(&mut st, &mut log, &head); // record 2 = S_k
        feed(&mut st, &mut log, &data);
        feed(&mut st, &mut log, &rst_frame(3, 7));
        texts(&mut rx);
        for (record, r) in [
            (2usize, [head.clone(), data.clone(), rst_frame(3, 7)].concat()),
            (2, [head.clone(), rst_frame(3, 7)].concat()),
            (3, [data.clone(), rst_frame(3, 7)].concat()),
            (4, rst_frame(3, 7)),
        ] {
            assert!(on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, record, &hex::encode(&r), 0, 0).is_err(), "record {record}");
        }
        assert!(texts(&mut rx).is_empty());
    }

    /// GOAWAY before any of the request was written (the client saw it and
    /// released nothing): only the GOAWAY form, from the record that holds
    /// it; the interval is fixed, empty, at the disclosure; the provider's
    /// close then waits for the proof, and nothing of the request is written.
    #[tokio::test]
    async fn a_goaway_before_the_request_was_written_is_disclosed() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let g = goaway_frame(1, 0);
        feed(&mut st, &mut log, &g); // record 2
        texts(&mut rx);
        let go = |st: &mut Session, record: usize, r: &[u8]| on_disclose_reset(&app, &sh, &tx, st, &log, 1, record, &hex::encode(r), 0, 0);
        assert!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k.is_none());
        // A GOAWAY with an error code: the client's control frames may have caused it.
        assert!(go(&mut st, 2, &goaway_frame(1, 1)).is_err());
        go(&mut st, 2, &g).unwrap();
        // Released now: nothing is written all the same.
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        let m = texts(&mut rx);
        assert_eq!(m[0]["type"], "attestation");
        assert_eq!((m[0]["a"]["s_k"].as_u64(), m[0]["a"]["server_records"].as_u64(), m[0]["a"]["client_records"].as_u64()), (Some(3), Some(0), Some(0)));
        assert_eq!(m[1]["purpose"], "refusal");
        // The provider closes while the proof runs: the settlement goes on.
        tcp_closed(&mut st, &tx).unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert!(!closed_early_unsettled(&st));
        let m = texts(&mut rx);
        let u = m.iter().find(|x| x["type"] == "usage").unwrap();
        assert_eq!(u["usage"], serde_json::json!({"refused": "goaway", "error_code": 0, "last_stream_id": 1, "choices": []}));
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
        assert!(read_some(&mut up).await.is_empty(), "a refused request reached the provider");
    }

    /// The idle stall: a client holds an accepted request unwritten until the
    /// provider's idle timer sends GOAWAY. A GOAWAY that arrived after the
    /// window (`goaway_window` after `request_ok`, or `h2.idle_secs` after
    /// N's last write) does not refuse a request none of whose records was
    /// written before it arrived, also when a record was written after it
    /// (S_k set later); a GOAWAY that arrived after a record was written is
    /// not judged by the window.
    #[tokio::test]
    async fn a_goaway_after_the_window_does_not_refuse_an_unwritten_request() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let idle = st_idle_secs(&open_session(300));
        assert_eq!(goaway_window(idle), std::time::Duration::from_millis((idle * 1000 / 4).min(30_000)));
        assert_eq!(goaway_window(3600), std::time::Duration::from_secs(30));
        assert_eq!(goaway_window(10), std::time::Duration::from_millis(2500));
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        for (what, stale_ok, stale_write) in [("after request_ok", true, false), ("after the last write", false, true)] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            send_request(&mut st, 300);
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let h = st.h2.as_mut().unwrap();
            if stale_ok {
                h.req.as_mut().unwrap().ok_at = past(goaway_window(idle) + std::time::Duration::from_secs(1));
            }
            if stale_write {
                h.last_write = Some(past(std::time::Duration::from_secs(idle + 1)));
                h.last_req_write = h.last_write;
            }
            let g = goaway_frame(1, 0);
            feed(&mut st, &mut log, &g); // record 2
            texts(&mut rx);
            let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap_err();
            assert!(err.to_string().contains("does not refuse"), "{what}: {err}");
            assert!(texts(&mut rx).is_empty(), "{what}: nothing attested");
        }
        // The bypass: the late GOAWAY arrives first (record 2), then the client
        // releases a record while the TCP connection is still open (S_k = 3).
        // R from record 2 is no later than S_k, but the GOAWAY precedes the
        // first write: refused.
        {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            send_request(&mut st, 300);
            st.h2.as_mut().unwrap().req.as_mut().unwrap().ok_at = past(goaway_window(idle) + std::time::Duration::from_secs(1));
            let g = goaway_frame(1, 0);
            feed(&mut st, &mut log, &g); // record 2, late
            on_release(&mut st, 1, 1).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(3));
            texts(&mut rx);
            let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap_err();
            assert!(err.to_string().contains("does not refuse"), "write after a late GOAWAY: {err}");
            assert!(texts(&mut rx).is_empty(), "write after a late GOAWAY: nothing attested");
        }
        // The same late GOAWAY after the request's HEADERS was written (S_k set): it counts.
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 1).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(2));
        st.h2.as_mut().unwrap().req.as_mut().unwrap().ok_at = past(std::time::Duration::from_secs(120));
        let g = goaway_frame(1, 0);
        feed(&mut st, &mut log, &g);
        on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap();
    }

    /// An open connection with no request yet: the head written just now
    /// (N's last write), two server records received (0, 1).
    fn before_request(app: &AppState) -> (Session, RelayLog) {
        let mut log = RelayLog::default();
        let mut st = idle_session(app);
        st.h2.as_mut().unwrap().last_req_write = Some(std::time::Instant::now());
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        (st, log)
    }

    /// Request 1 (stream 3), accepted now.
    fn accept_first(app: &Arc<AppState>, tx: &mpsc::UnboundedSender<Message>, st: &mut Session) {
        on_request(app, tx, st, 1, None, "m".into(), 20, 400, None, None).unwrap();
    }

    /// The records of the request `accept_first` accepted (HEADERS, one DATA).
    fn send_accepted(st: &mut Session) {
        let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
        let recs = [record(9 + q.block.len() + 1), record(10 + q.body_len)];
        for r in &recs {
            client_bytes(st, r).unwrap();
        }
    }

    /// The provider's shutdown GOAWAY races the request: it reaches N just
    /// before `request_ok` (one round trip), less than `h2.idle_secs` after
    /// N's last write. It refuses the request, settled like a 429, also when
    /// the client released a record after it (S_k set later).
    #[tokio::test]
    async fn a_goaway_that_raced_request_ok_refuses_the_request() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, mut up) = upstream().await;
        for write_after in [false, true] {
            let (mut st, log) = {
                let (mut st, mut log) = before_request(&app);
                feed(&mut st, &mut log, &goaway_frame(1, 0)); // record 2
                (st, log)
            };
            accept_first(&app, &tx, &mut st);
            let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
            assert_eq!((q.ok_records, q.early_from), (3, 0));
            if write_after {
                send_accepted(&mut st);
                on_release(&mut st, 1, 1).unwrap();
                pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
                prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
                assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(3));
                read_some(&mut up).await;
            }
            texts(&mut rx);
            on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(goaway_frame(1, 0)), 0, 0).unwrap();
            let m = texts(&mut rx);
            assert_eq!((m[0]["type"].as_str(), m[1]["purpose"].as_str()), (Some("attestation"), Some("refusal")), "write_after {write_after}");
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let m = texts(&mut rx);
            let u = m.iter().find(|x| x["type"] == "usage").unwrap();
            assert_eq!(u["usage"], serde_json::json!({"refused": "goaway", "error_code": 0, "last_stream_id": 1, "choices": []}));
            assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
        }
        assert!(read_some(&mut up).await.is_empty(), "a refused request reached the provider");
    }

    /// What a GOAWAY received before `request_ok` cannot refuse: one older
    /// than the window before it, one at or past the idle cutoff (N's last
    /// write of the head or of a request record), a marked request, a GOAWAY
    /// with an error code. A reset received before `request_ok` never counts
    /// (no stream of the request existed).
    #[tokio::test]
    async fn a_refusal_received_before_request_ok_counts_only_as_a_raced_goaway() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        let idle = app.offer.h2.as_ref().unwrap().idle_secs;
        let window = goaway_window(idle);
        let s = std::time::Duration::from_secs;
        type Setup = Box<dyn Fn(&mut H2)>;
        type Case = (&'static str, Vec<u8>, Setup, Setup, &'static str);
        let cases: Vec<Case> = vec![
            // Arrived more than W before request_ok.
            ("older than W", goaway_frame(1, 0), Box::new(|_| {}), Box::new(move |h| {
                for e in h.recent.iter_mut() {
                    e.1 = past(window + std::time::Duration::from_millis(500));
                }
            }), "refuses it only within"),
            // Arrived `h2.idle_secs` after N's last write: an idle close.
            ("at the idle cutoff", goaway_frame(1, 0), Box::new(move |h| h.last_req_write = Some(past(s(idle)))), Box::new(|_| {}), "refuses it only within"),
            ("past the idle cutoff", goaway_frame(1, 0), Box::new(move |h| h.last_req_write = Some(past(s(idle + 5)))), Box::new(|_| {}), "refuses it only within"),
            // A control record outside a request just before: the request is marked.
            ("marked", goaway_frame(1, 0), Box::new(|_| {}), Box::new(|h| h.ctl_outside_at = Some(std::time::Instant::now())), "control record"),
            // A connection error: the client's frames may have caused it.
            ("error code", goaway_frame(1, 2), Box::new(|_| {}), Box::new(|_| {}), "refusal R"),
            // Names the request's stream as processed.
            ("not below the stream", goaway_frame(3, 0), Box::new(|_| {}), Box::new(|_| {}), "refusal R"),
        ];
        for (what, g, before, after, msg) in cases {
            let (mut st, mut log) = before_request(&app);
            before(st.h2.as_mut().unwrap());
            feed(&mut st, &mut log, &g); // record 2
            after(st.h2.as_mut().unwrap());
            accept_first(&app, &tx, &mut st);
            texts(&mut rx);
            let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap_err();
            assert!(err.to_string().contains(msg), "{what}: {err}");
            assert!(texts(&mut rx).is_empty(), "{what}: nothing attested");
        }
        // RST_STREAM(REFUSED_STREAM) on the request's stream before
        // request_ok, disclosed once a record of the request was written.
        let (mut st, mut log) = before_request(&app);
        let rst = rst_frame(3, 7);
        feed(&mut st, &mut log, &rst); // record 2
        accept_first(&app, &tx, &mut st);
        send_accepted(&mut st);
        on_release(&mut st, 1, 1).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        texts(&mut rx);
        let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&rst), 0, 0).unwrap_err();
        assert!(err.to_string().contains("a reset that arrived before request 1 was accepted"), "{err}");
        assert!(texts(&mut rx).is_empty(), "reset: nothing attested");
    }

    #[tokio::test]
    async fn a_reset_before_the_first_record_written_refuses_nothing() {
        // RST_STREAM(REFUSED_STREAM) on the request's stream after
        // request_ok but before any record of the request reached the
        // provider: a reset of an idle stream, not a refusal of the request.
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let (mut st, mut log) = before_request(&app);
        accept_first(&app, &tx, &mut st);
        let rst = rst_frame(3, 7);
        feed(&mut st, &mut log, &rst); // record 2, after request_ok
        send_accepted(&mut st);
        on_release(&mut st, 1, 1).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        texts(&mut rx);
        let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&rst), 0, 0).unwrap_err();
        assert!(err.to_string().contains("before any record of request 1 was written"), "{err}");
        assert!(texts(&mut rx).is_empty(), "nothing attested");
    }

    /// The graceful shutdown of RFC 9113 §6.8: GOAWAY(2^31-1) first, then
    /// GOAWAY with the last processed stream. With the first before
    /// `request_ok` and the second after it, R may start at either; with
    /// both before it (within the window), it refuses the request too.
    #[tokio::test]
    async fn a_two_goaway_shutdown_around_request_ok_refuses_the_request() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (first, second) = (goaway_frame(0x7fff_ffff, 0), goaway_frame(1, 0));
        for (both_before, record) in [(false, 2usize), (false, 3), (true, 2), (true, 3)] {
            let (mut st, mut log) = before_request(&app);
            feed(&mut st, &mut log, &first); // record 2
            if both_before {
                feed(&mut st, &mut log, &second); // record 3
            }
            accept_first(&app, &tx, &mut st);
            if !both_before {
                feed(&mut st, &mut log, &second); // record 3
            }
            texts(&mut rx);
            let r = if record == 2 { [first.clone(), second.clone()].concat() } else { second.clone() };
            on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, record, &hex::encode(&r), 0, 0)
                .unwrap_or_else(|e| panic!("both_before {both_before}, record {record}: {e}"));
            assert_eq!(texts(&mut rx)[1]["purpose"], "refusal");
        }
        // The first GOAWAY alone refuses nothing: it names every stream as
        // possibly processed.
        let (mut st, mut log) = before_request(&app);
        feed(&mut st, &mut log, &first);
        accept_first(&app, &tx, &mut st);
        assert!(on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&first), 0, 0).is_err());
    }

    /// `H2::early_from`: the run of the latest server records that arrived
    /// at most the window before `request_ok`, each before the idle cutoff;
    /// the arrivals kept are bounded in number and age.
    #[test]
    fn the_raced_goaway_run_ends_at_the_window_and_the_idle_cutoff() {
        let app = app_state(true);
        let mut st = idle_session(&app);
        let h = st.h2.as_mut().unwrap();
        let window = goaway_window(h.cfg.idle_secs);
        let now = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        h.app_records = 8;
        assert_eq!(h.early_from(now), 8, "no arrivals kept");
        h.recent = VecDeque::from(vec![(5, now - window - ms(1), true), (6, now - window, true), (7, now - ms(10), true)]);
        assert_eq!(h.early_from(now), 6);
        h.recent = VecDeque::from(vec![(5, now - ms(20), true), (6, now - ms(15), false), (7, now - ms(10), true)]);
        assert_eq!(h.early_from(now), 7, "a record past the idle cutoff ends the run");
        h.recent.back_mut().unwrap().2 = false;
        assert_eq!(h.early_from(now), 8);
        assert!(window <= MAX_GOAWAY_WINDOW && goaway_window(u64::MAX / 1000) == MAX_GOAWAY_WINDOW);
        let mut log = RelayLog::default();
        let mut st = idle_session(&app);
        for _ in 0..RECENT_RECORDS + 10 {
            feed(&mut st, &mut log, &[1u8; 10]);
        }
        let h = st.h2.as_ref().unwrap();
        assert_eq!(h.recent.len(), RECENT_RECORDS);
        assert_eq!(h.recent.back().unwrap().0, RECENT_RECORDS + 9);
    }

    /// The cutoff after which a GOAWAY may be an idle close counts from N's
    /// last write of the head or of a request record: a control record (a
    /// PING ACK) written shortly before the provider's idle close does not
    /// move it.
    #[tokio::test]
    async fn a_control_record_does_not_move_the_idle_cutoff() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let idle = st_idle_secs(&open_session(300));
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        let h = st.h2.as_mut().unwrap();
        // The last request activity is older than the idle time; a PING ACK
        // went out a second ago.
        h.last_req_write = Some(past(std::time::Duration::from_secs(idle + 1)));
        h.last_write = Some(past(std::time::Duration::from_secs(1)));
        let g = goaway_frame(1, 0);
        feed(&mut st, &mut log, &g); // record 2
        texts(&mut rx);
        let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap_err();
        assert!(err.to_string().contains("does not refuse"), "{err}");
    }

    /// `epoch_start` is the client's: a value past the records received, or
    /// one whose sum with the handshake records overflows, is a client error
    /// in every disclosure, never a wrap or a panic.
    #[tokio::test]
    async fn an_epoch_start_out_of_range_is_refused() {
        let hs = 2usize;
        for (e, ok) in [(0usize, true), (1, true), (3, true), (4, false), (usize::MAX - hs, false), (usize::MAX - hs + 1, false), (usize::MAX, false)] {
            let ku = if e == 0 { 0 } else { 1 };
            assert_eq!(epoch_floor(ku, hs, e, 5).is_ok(), ok, "epoch_start {e}");
        }
        assert_eq!(epoch_floor(1, hs, 3, 5).unwrap(), 5);
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        for e in [usize::MAX - hs + 1, usize::MAX - hs, usize::MAX, 1 << 40] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            let g = goaway_frame(1, 0);
            feed(&mut st, &mut log, &g);
            let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 1, e).unwrap_err();
            assert!(err.to_string().contains("epoch_start"), "disclose_reset {e}: {err}");
            st.h2.as_mut().unwrap().req.as_mut().unwrap().s_k = Some(2);
            let err = on_disclose_head(&app, &sh, &tx, &mut st, &log, 1, 2, "00", 1, e).unwrap_err();
            assert!(err.to_string().contains("epoch_start"), "disclose_head {e}: {err}");
            let q = st.h2.as_mut().unwrap().req.as_mut().unwrap();
            q.released = true;
            let err = on_disclose(&app, &sh, &tx, &mut st, &log, Some(1), "00", &[1], 0, 1, e, None, Some(log.server_app_records)).unwrap_err();
            assert!(err.to_string().contains("epoch_start"), "disclose {e}: {err}");
        }
    }

    /// The idle stall with a late first write: the client holds its proven
    /// request unwritten until just before the provider's idle timer fires,
    /// releases one record, and the provider's GOAWAY (already in flight)
    /// arrives after that write. It does not refuse the request when the first
    /// record was written `h2.idle_secs` less `LATE_WRITE_MARGIN` or more after
    /// N's last write of the head or of a request record (so a first write
    /// that crosses the idle close in flight is late too); an earlier one is
    /// accepted, and a control record does not count as that activity.
    #[tokio::test]
    async fn a_goaway_after_a_late_first_write_does_not_refuse_the_request() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let idle = st_idle_secs(&open_session(300));
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        let secs = std::time::Duration::from_secs;
        let margin = LATE_WRITE_MARGIN;
        for (what, ago, stale) in [
            ("past the idle time", secs(idle + 1), true),
            ("inside the margin", secs(idle) - margin + secs(1), true),
            ("just before the margin", secs(idle) - margin - secs(1), false),
            ("fresh last write", std::time::Duration::ZERO, false),
        ] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            send_request(&mut st, 300);
            st.h2.as_mut().unwrap().last_req_write = Some(past(ago));
            on_release(&mut st, 1, 1).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
            assert_eq!((q.s_k, q.late_write), (Some(2), stale), "{what}");
            // The GOAWAY arrives after the write (record index >= S_k).
            let g = goaway_frame(1, 0);
            feed(&mut st, &mut log, &g);
            texts(&mut rx);
            let res = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0);
            if stale {
                let err = res.unwrap_err();
                assert!(err.to_string().contains("does not refuse"), "{what}: {err}");
                assert!(texts(&mut rx).is_empty(), "{what}: nothing attested");
            } else {
                res.unwrap();
            }
        }
        // A control record written just before the request's first record
        // leaves `last_req_write` alone (so the write is still late); a request
        // record sets it.
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        let old = past(std::time::Duration::from_secs(idle + 1));
        st.h2.as_mut().unwrap().last_req_write = Some(old);
        on_ctl(&mut st, "ping_ack").unwrap();
        client_bytes(&mut st, &record(18)).unwrap();
        send_request(&mut st, 300);
        on_release(&mut st, 1, 1).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let h = st.h2.as_ref().unwrap();
        assert!(h.req.as_ref().unwrap().late_write, "the control record did not refresh the activity");
        assert!(h.last_req_write.unwrap() > old, "a request record sets it");
    }

    /// An error head near the start of a response that outgrew the rolling
    /// tail is still disclosed, from the records pinned at the interval's
    /// start; a record before both is not held.
    #[tokio::test]
    async fn an_error_head_evicted_from_the_tail_is_disclosed_from_the_pinned_records() {
        let app = app_state(false);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900], &[3; 30]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let block = [0x20, 0x8d, 0x00, 0x04, b'd', b'a', b't', b'e', 0x03, b'x', b'y', b'z'];
        let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &block);
        feed(&mut st, &mut log, &head); // record 3 = S_k
        for _ in 0..100 {
            feed(&mut st, &mut log, &[0; 20]);
        }
        texts(&mut rx);
        let base = log.server_app_records - log.server_tail.len();
        assert!(base > 3 + PINNED_RECORDS, "the head and the pinned range left the tail");
        let go = |st: &mut Session, record: usize, r: &[u8]| on_disclose_head(&app, &sh, &tx, st, &log, 1, record, &hex::encode(r), 0, 0);
        // Neither in the tail nor pinned (the first record past the pinned ones).
        assert!(go(&mut st, 3 + PINNED_RECORDS, &head).unwrap_err().to_string().contains("no longer held"));
        assert!(texts(&mut rx).is_empty());
        go(&mut st, 3, &head).unwrap();
        let m = texts(&mut rx);
        assert_eq!(m.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), vec!["attestation", "zk_params"]);
        let Params::PiWin(p) = serde_json::from_value(m[1]["params"].clone()).unwrap() else { panic!() };
        assert_eq!(p.windows.iter().map(|w| w.seq).collect::<Vec<_>>(), vec![1]);
    }

    fn st_idle_secs(st: &Session) -> u64 {
        st.h2.as_ref().unwrap().cfg.idle_secs
    }

    /// The provider sends GOAWAY and closes before the client could disclose
    /// it: the session waits for the disclosure, and settles it.
    #[tokio::test]
    async fn a_refusal_is_disclosed_after_the_providers_close() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let mut log = RelayLog::default();
        let mut st = open_session(300);
        for c in [&[1u8; 40][..], &[2; 900]] {
            feed(&mut st, &mut log, c);
        }
        send_request(&mut st, 300);
        on_release(&mut st, 1, 1).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        // The HEADERS went out (S_k = 2), the body is held by the client's release.
        assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(2));
        let g = goaway_frame(1, 0);
        feed(&mut st, &mut log, &g);
        tcp_closed(&mut st, &tx).unwrap();
        assert!(closed_early_unsettled(&st));
        texts(&mut rx);
        on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap();
        // Released further meanwhile: nothing goes to a closed provider.
        on_release(&mut st, 1, 2).unwrap();
        pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
        prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
        let m = texts(&mut rx);
        assert!(m.iter().any(|x| x["type"] == "usage" && x["usage"]["refused"] == "goaway"));
        assert!(!closed_early_unsettled(&st));
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
    }

    #[test]
    fn requests_are_sequential_and_limited() {
        let app = app_state(false);
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut st = open_session(300);
        // One in flight: no second.
        assert!(on_request(&app, &tx, &mut st, 2, None, "m".into(), 20, 400, None, None).is_err());
        st.h2.as_mut().unwrap().req = None;
        let ok = |st: &mut Session, n: u32, kind: Option<&str>, model: &str, max_tokens: u64, len: usize, suffix: Option<&str>| {
            let r = on_request(&app, &tx, st, n, kind, model.into(), max_tokens, len, suffix, None);
            if r.is_ok() {
                let h = st.h2.as_mut().unwrap();
                h.req = None;
                h.requests -= 1;
            }
            r
        };
        ok(&mut st, 2, Some("chat"), "m", 20, 400, None).unwrap();
        assert!(ok(&mut st, 3, None, "m", 20, 400, None).is_err(), "out of order");
        assert!(ok(&mut st, 2, Some("images"), "m", 20, 400, None).is_err());
        assert!(ok(&mut st, 2, None, "", 20, 400, None).is_err());
        assert!(ok(&mut st, 2, None, "m", 0, 400, None).is_err());
        assert!(ok(&mut st, 2, None, "m", 1 << 20, 400, None).is_err());
        assert!(ok(&mut st, 2, None, "m", 20, 10, None).is_err(), "shorter than the suffix");
        assert!(ok(&mut st, 2, None, "m", 20, (1 << 20) + 1, None).is_err());
        assert!(ok(&mut st, 2, None, "m", 20, 400, Some(",\"model\":\"other\"}")).is_err());
        let canonical = app.offer.chat.render("m", 20);
        ok(&mut st, 2, None, "m", 20, 400, Some(&canonical)).unwrap();
        // The connection's request limit, and a closing connection.
        st.h2.as_mut().unwrap().requests = 3;
        assert!(ok(&mut st, 4, None, "m", 20, 400, None).is_err());
        st.h2.as_mut().unwrap().requests = 1;
        st.h2.as_mut().unwrap().tcp_closed = true;
        assert!(ok(&mut st, 2, None, "m", 20, 400, None).is_err());
        // Before the head is written.
        let mut early = open_session(300);
        early.h2.as_mut().unwrap().req = None;
        early.state = SessionState::AwaitHead;
        assert!(on_request(&app, &tx, &mut early, 2, None, "m".into(), 20, 400, None, None).is_err());
    }

    /// Control records are bounded for the whole connection, not only while
    /// queued: a burst, and one more per `CTL_REFILL` of the connection's age.
    #[test]
    fn control_records_are_bounded_per_connection() {
        assert_eq!(ctl_allowance(std::time::Duration::ZERO), CTL_BURST);
        assert_eq!(ctl_allowance(std::time::Duration::from_secs(3600)), CTL_BURST + 360);
        let mut st = session_with_request(5000, "sfx");
        let h = st.h2.as_mut().unwrap();
        h.req = None;
        h.head_at = Some(std::time::Instant::now());
        let mut send = |st: &mut Session| -> Result<()> {
            on_ctl(st, "ping_ack")?;
            client_bytes(st, &record(18))?;
            // Proven and written: the record leaves the queue.
            let h = st.h2.as_mut().unwrap();
            h.queue.clear();
            h.held = 0;
            Ok(())
        };
        for _ in 0..CTL_BURST {
            send(&mut st).unwrap();
        }
        let err = send(&mut st).unwrap_err();
        assert!(err.to_string().contains("more control records than a connection may carry"), "{err}");
        // 25 s after the head: two more, not three.
        let mut st = session_with_request(5000, "sfx");
        let h = st.h2.as_mut().unwrap();
        h.req = None;
        h.head_at = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(25));
        for _ in 0..CTL_BURST + 2 {
            send(&mut st).unwrap();
        }
        assert!(send(&mut st).is_err());
    }

    /// A client that has its HEADERS written and then holds the proven body
    /// back (or has a control record written inside the request) does not get
    /// the provider's close counted as the provider's answer, and a GOAWAY
    /// that arrives after the stall does not refuse the request. A close
    /// while the request is being written still counts.
    #[tokio::test]
    async fn a_close_after_the_client_held_the_body_back_is_not_the_providers_answer() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let window = goaway_window(st_idle_secs(&open_session(300)));
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        // `ctl`: 0 none; 1 two PING ACKs between the request's records (the
        // second with no server record since the first); 2 the same ahead of
        // its HEADERS; 3 the connection's first SETTINGS ACK ahead of the
        // HEADERS, which the provider expects; 4 one PING ACK inside, after
        // server records (owed to a PING of the provider); 5 a second
        // SETTINGS ACK inside (N cannot know a SETTINGS came).
        for (what, stall, ctl) in [
            ("prompt close", false, 0),
            ("stall", true, 0),
            ("control record inside", false, 1),
            ("control record first", false, 2),
            ("the first SETTINGS ACK", false, 3),
            ("an owed PING ACK", false, 4),
            ("a later SETTINGS ACK", false, 5),
        ] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            let ping = |st: &mut Session| {
                on_ctl(st, "ping_ack").unwrap();
                client_bytes(st, &record(10 + 8)).unwrap();
            };
            let block = h2::request_block("h", "/api/v1/chat/completions").len();
            if ctl == 2 {
                ping(&mut st);
                ping(&mut st);
            }
            if ctl == 3 || ctl == 5 {
                on_ctl(&mut st, "settings_ack").unwrap();
                client_bytes(&mut st, &record(10)).unwrap();
            }
            client_bytes(&mut st, &record(9 + block + 1)).unwrap();
            if ctl == 1 {
                ping(&mut st);
                ping(&mut st);
            }
            if ctl == 4 {
                ping(&mut st);
            }
            if ctl == 5 {
                on_ctl(&mut st, "settings_ack").unwrap();
                client_bytes(&mut st, &record(10)).unwrap();
            }
            client_bytes(&mut st, &record(10 + 300)).unwrap();
            let ctl = matches!(ctl, 1 | 2 | 5);
            on_release(&mut st, 1, 1).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let q = st.h2.as_ref().unwrap().req.as_ref().unwrap();
            assert_eq!((q.written, q.released, q.s_k), (1, false, Some(2)), "{what}: only the HEADERS is written");
            assert_eq!(q.ctl_written, ctl, "{what}");
            if stall {
                st.h2.as_mut().unwrap().last_req_write = Some(past(window + std::time::Duration::from_secs(1)));
            }
            // The provider's GOAWAY (NO_ERROR, below the stream) and its close.
            let g = goaway_frame(1, 0);
            feed(&mut st, &mut log, &g); // record 2
            texts(&mut rx);
            if stall || ctl {
                let err = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap_err();
                let want = if stall { "held proven records" } else { "control record of the client" };
                assert!(err.to_string().contains(want), "{what}: {err}");
                assert!(texts(&mut rx).is_empty(), "{what}: nothing attested");
            }
            tcp_closed(&mut st, &tx).unwrap();
            let m = &texts(&mut rx)[0];
            assert_eq!(m["type"], "upstream_closed_early", "{what}");
            assert!(m["response_bytes"].as_u64().unwrap() > 0, "{what}");
            assert_eq!(m.get("client_caused").and_then(|v| v.as_bool()), (stall || ctl).then_some(true), "{what}");
            if !stall && !ctl {
                // The provider's own refusal is still disclosed after its close.
                on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&g), 0, 0).unwrap();
            }
        }
        // The stall is also seen when nothing arrives before the close.
        texts(&mut rx);
        let mut st = open_session(300);
        let h = st.h2.as_mut().unwrap();
        h.req.as_mut().unwrap().written = 1;
        h.req.as_mut().unwrap().recv_bytes = 30;
        h.last_req_write = Some(past(window + std::time::Duration::from_secs(1)));
        tcp_closed(&mut st, &tx).unwrap();
        assert_eq!(texts(&mut rx)[0]["client_caused"], true);
        assert!(stalled(Some(past(std::time::Duration::from_secs(31))), std::time::Instant::now(), EARLY_ANSWER_WINDOW));
        assert!(!stalled(Some(past(std::time::Duration::from_secs(5))), std::time::Instant::now(), EARLY_ANSWER_WINDOW));
        assert!(!stalled(None, std::time::Instant::now(), EARLY_ANSWER_WINDOW));
    }

    /// The PING ACKs a request may carry without being marked: each after a
    /// server record since the previous PING ACK of the connection, at most
    /// `OWED_PING_ACKS`. Two in a row, or one more than the bound, mark it.
    #[tokio::test]
    async fn owed_ping_acks_are_bounded_and_need_a_server_record_each() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        // Steps: 's' a server record arrives, 'p' a PING ACK is proven and
        // written. Expected: whether the request ends up marked.
        for (steps, marked) in [
            ("sp", false),
            ("spsp", false),
            ("pp", true),
            ("spp", true),
            ("spspsp", true),
            ("ssspp", true),
            ("p", true),
        ] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            // The request starts with no server record seen (as `open_session`
            // has it, before any `feed`), so "p" alone owes nothing.
            for c in steps.chars() {
                if c == 's' {
                    feed(&mut st, &mut log, &[7u8; 17]);
                } else {
                    on_ctl(&mut st, "ping_ack").unwrap();
                    client_bytes(&mut st, &record(10 + 8)).unwrap();
                    // As a verified π_WIN leaves it (the proof itself is
                    // covered elsewhere): written by the next pump.
                    st.h2.as_mut().unwrap().queue.back_mut().unwrap().proven = true;
                    pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
                }
            }
            let h = st.h2.as_ref().unwrap();
            assert!(h.queue.is_empty(), "{steps}: every PING ACK written");
            assert_eq!(h.req.as_ref().unwrap().ctl_written, marked, "{steps}");
        }
    }

    #[test]
    fn upstream_close_by_request_state() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        // Idle: the session ends in order.
        let mut st = open_session(300);
        st.h2.as_mut().unwrap().req = None;
        tcp_closed(&mut st, &tx).unwrap();
        assert_eq!(st.h2.as_ref().unwrap().closing, Some("upstream_closed"));
        // A request not fully released: nothing is at stake; it waits only
        // for a refusal to be disclosed, until a short deadline.
        let mut st = open_session(300);
        tcp_closed(&mut st, &tx).unwrap();
        assert_eq!(texts(&mut rx)[0]["type"], "upstream_closed_early");
        assert!(st.h2.as_ref().unwrap().closed_early && closed_early_unsettled(&st));
        assert!(st.deadline.unwrap() <= tokio::time::Instant::now() + REFUSAL_GRACE);
        // An error head disclosure already running goes on to its settlement,
        // within the same deadline.
        let mut st = open_session(300);
        st.h2.as_mut().unwrap().req.as_mut().unwrap().usage = Some(serde_json::json!({"error_status": 500}));
        tcp_closed(&mut st, &tx).unwrap();
        assert!(st.h2.as_ref().unwrap().closed_early);
        assert!(st.deadline.unwrap() <= tokio::time::Instant::now() + REFUSAL_GRACE);
        texts(&mut rx);
        // A released one may still be disclosed; the client is told that
        // nothing more will come, unless it disclosed already.
        for disclosed in [false, true] {
            let mut st = open_session(300);
            let q = st.h2.as_mut().unwrap().req.as_mut().unwrap();
            q.released = true;
            q.usage = disclosed.then(|| serde_json::json!({}));
            tcp_closed(&mut st, &tx).unwrap();
            assert!(st.h2.as_ref().unwrap().closing.is_none());
            assert!(!closed_early_unsettled(&st));
            let want = if disclosed { vec![] } else { vec![serde_json::json!({"type":"upstream_lost","n":1})] };
            assert_eq!(texts(&mut rx), want);
        }
    }

    /// The provider refuses a request and closes over its unread bytes (a
    /// reset) while N still writes the rest of it: the failed write ends
    /// nothing. The refusal and the close, still in the event queue then,
    /// settle the request as when no write was in progress, and the body is
    /// never `body_released`.
    #[tokio::test]
    async fn a_write_that_meets_an_early_close_leaves_the_refusal_to_settle() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        // `stalled`: the client held the rest back past the window first. The
        // failed write must not hide it.
        for stalled in [false, true] {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (mut w, up) = upstream().await;
            let mut log = RelayLog::default();
            let mut st = open_session(9000);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            let block = h2::request_block("h", "/api/v1/chat/completions").len();
            for inner in [9 + block + 1, 10 + 4000, 10 + 4000, 10 + 1000] {
                client_bytes(&mut st, &record(inner)).unwrap();
            }
            on_release(&mut st, 1, 1).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let sent = st.sent.hash();
            assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().written, 1);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(up);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if stalled {
                let h = st.h2.as_mut().unwrap();
                h.last_req_write = h.last_req_write.map(|t| t - goaway_window(h.cfg.idle_secs));
            }
            texts(&mut rx);
            on_release(&mut st, 1, 4).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            {
                let h = st.h2.as_ref().unwrap();
                let q = h.req.as_ref().unwrap();
                assert!(h.write_dead && !q.released);
                assert_eq!((q.written, st.sent.hash()), (1, sent), "an unwritten record counts nowhere");
            }
            assert!(texts(&mut rx).is_empty(), "no body_released");
            // What the provider sent before it closed.
            let refusal = goaway_frame(1, 0);
            feed(&mut st, &mut log, &refusal); // record 2
            tcp_closed(&mut st, &tx).unwrap();
            let m = texts(&mut rx);
            assert_eq!(m[0]["type"], "upstream_closed_early");
            assert_eq!(m[0].get("client_caused").and_then(|v| v.as_bool()), stalled.then_some(true));
            let r = on_disclose_reset(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&refusal), 0, 0);
            if stalled {
                assert!(r.is_err());
                assert!(closed_early_unsettled(&st));
                continue;
            }
            r.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            let m = texts(&mut rx);
            assert!(m.iter().any(|x| x["type"] == "usage" && x["usage"]["refused"] == "goaway"), "{m:?}");
            assert!(m.iter().all(|x| x["type"] != "body_released"));
            assert!(!closed_early_unsettled(&st));
        }
    }

    #[test]
    fn interval_counts_only_while_open() {
        let mut st = session_with_request(5000, "sfx");
        let rec = Record { ctype: CT_APPLICATION_DATA, header: [0x17, 3, 3, 0, 20], payload: vec![1; 20] };
        let h = st.h2.as_mut().unwrap();
        h.server_record(&rec);
        assert_eq!(h.req.as_ref().unwrap().recv_records, 0);
        h.req.as_mut().unwrap().interval_open = true;
        h.server_record(&rec);
        h.server_record(&Record { ctype: 21, header: [21, 3, 3, 0, 2], payload: vec![1, 0] });
        let q = h.req.as_ref().unwrap();
        assert_eq!((q.recv_records, q.recv_bytes), (1, 25));
        let mut want = cu_crypto::transcript::Transcript::new();
        want.update(&[0x17, 3, 3, 0, 20]);
        want.update(&[1; 20]);
        assert_eq!(q.recv.hash(), want.hash());
    }

    /// The provider answers a request from its HEADERS alone with an error
    /// head and closes before the body was written: the error head, disclosed
    /// after the close, settles the request by its status. Response bytes
    /// alone settle nothing: a close with no disclosure ends as an abandoned
    /// request (`CLOSED_EARLY`), and a close the client may have caused (a
    /// control record written around the request) takes no error head.
    #[tokio::test]
    async fn an_error_head_settles_a_request_after_the_providers_early_close() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        // 0: the head is disclosed after the close; 1: nothing is disclosed;
        // 2: a SETTINGS ACK (not the connection's first) went out inside the
        // request; 3: the same SETTINGS ACK went out just before the request,
        // with no request in flight.
        for case in 0..4 {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (mut w, mut up) = upstream().await;
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            for c in [&[1u8; 40][..], &[2; 900]] {
                feed(&mut st, &mut log, c);
            }
            let settings_ack = |st: &mut Session| {
                on_ctl(st, "settings_ack").unwrap();
                client_bytes(st, &record(10)).unwrap();
            };
            st.h2.as_mut().unwrap().settings_acked = true;
            if case == 3 {
                // Written with no request in flight (as after a settled one).
                let q = st.h2.as_mut().unwrap().req.take();
                settings_ack(&mut st);
                st.h2.as_mut().unwrap().queue.back_mut().unwrap().proven = true;
                pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
                assert!(st.h2.as_ref().unwrap().ctl_outside_at.is_some());
                st.h2.as_mut().unwrap().requests = 0;
                let h = st.h2.as_mut().unwrap();
                h.req = q;
                // Accepted within the window of it: marked from the start.
                let now = std::time::Instant::now();
                assert!(recent_ctl_outside(h.ctl_outside_at, now, goaway_window(h.cfg.idle_secs)));
                h.req.as_mut().unwrap().ctl_written = true;
            }
            let block = h2::request_block("h", "/api/v1/chat/completions").len();
            client_bytes(&mut st, &record(9 + block + 1)).unwrap();
            if case == 2 {
                settings_ack(&mut st);
            }
            client_bytes(&mut st, &record(10 + 300)).unwrap();
            on_release(&mut st, 1, 1).unwrap();
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
            assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().s_k, Some(2), "case {case}");
            // The provider's error head (a 400) on the request's stream, then its close.
            let head = h2::frame(h2::HEADERS, h2::END_HEADERS, 3, &[0x8c]);
            feed(&mut st, &mut log, &head); // record 2
            texts(&mut rx);
            tcp_closed(&mut st, &tx).unwrap();
            let m = &texts(&mut rx)[0];
            assert_eq!(m["type"], "upstream_closed_early", "case {case}");
            assert!(m["response_bytes"].as_u64().unwrap() > 0, "case {case}");
            assert_eq!(m.get("client_caused").and_then(|v| v.as_bool()), (case >= 2).then_some(true), "case {case}");
            assert!(closed_early_unsettled(&st), "case {case}");
            let res = on_disclose_head(&app, &sh, &tx, &mut st, &log, 1, 2, &hex::encode(&head), 0, 0);
            match case {
                0 => {
                    res.unwrap();
                    let m = texts(&mut rx);
                    assert_eq!(m[0]["type"], "attestation");
                    assert_eq!(m[1]["purpose"], "error_head");
                    prove(&app, &sh, &tx, &mut st, &log, &mut w, "pi_win").await.unwrap();
                    let m = texts(&mut rx);
                    let u = m.iter().find(|x| x["type"] == "usage").unwrap();
                    assert_eq!(u["usage"]["error_status"], 400);
                    assert!(!closed_early_unsettled(&st));
                    assert_eq!(st.h2.as_ref().unwrap().closing, Some("error_settled"));
                }
                1 => {
                    drop(res);
                    // Nothing disclosed: the deadline ends it as an abandoned request.
                    assert!(st.deadline.unwrap() <= tokio::time::Instant::now() + REFUSAL_GRACE);
                }
                _ => {
                    let err = res.unwrap_err();
                    assert!(err.to_string().contains("client may have caused"), "case {case}: {err}");
                    assert!(texts(&mut rx).is_empty(), "case {case}: nothing attested");
                    assert!(closed_early_unsettled(&st), "case {case}");
                }
            }
            // The body never reached the provider.
            let got = read_some(&mut up).await;
            assert!(got.len() < 400, "case {case}: {} bytes written", got.len());
        }
    }

    /// A control record that may make the provider end the connection,
    /// written while no request was in flight (or after one was written in
    /// full), marks the next request accepted or first written within the
    /// GOAWAY window of it; later, or for the exempt kinds, it marks nothing.
    #[tokio::test]
    async fn a_control_record_between_requests_marks_the_next_one_within_the_window() {
        let app = app_state(true);
        let (sh, _ev) = shared(&app);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (mut w, _up) = upstream().await;
        let past = |d: std::time::Duration| std::time::Instant::now().checked_sub(d).unwrap();
        let window = goaway_window(30);
        for (kind, age, marked) in [
            ("settings_ack", std::time::Duration::ZERO, true),
            ("settings_ack", window + std::time::Duration::from_secs(1), false),
            ("ping_ack_after_record", std::time::Duration::ZERO, false),
            ("ping_ack", std::time::Duration::ZERO, true),
        ] {
            let mut log = RelayLog::default();
            let mut st = open_session(300);
            st.h2.as_mut().unwrap().cfg.idle_secs = 30;
            st.h2.as_mut().unwrap().settings_acked = true;
            // No request in flight: the connection between two requests.
            let h = st.h2.as_mut().unwrap();
            h.req = None;
            h.requests = 0;
            if kind == "ping_ack_after_record" {
                feed(&mut st, &mut log, &[7u8; 17]);
            }
            let frame = if kind == "settings_ack" { "settings_ack" } else { "ping_ack" };
            on_ctl(&mut st, frame).unwrap();
            client_bytes(&mut st, &record(if frame == "settings_ack" { 10 } else { 18 })).unwrap();
            st.h2.as_mut().unwrap().queue.back_mut().unwrap().proven = true;
            pump(&sh, &tx, &mut st, &log, &mut w).await.unwrap();
            if let Some(t) = st.h2.as_mut().unwrap().ctl_outside_at.as_mut() {
                *t = past(age);
            }
            st.h2.as_mut().unwrap().settings_seen = true;
            st.state = SessionState::Body;
            on_request(&app, &tx, &mut st, 1, None, "m".into(), 10, 300, None, None).unwrap();
            assert_eq!(st.h2.as_ref().unwrap().req.as_ref().unwrap().ctl_written, marked, "{kind} {age:?}");
        }
    }
}
