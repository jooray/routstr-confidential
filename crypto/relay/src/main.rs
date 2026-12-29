//! `cu-sidecar` — the node (N) side of the confidential-upstream protocol,
//! version 3 (`PROTOCOL-V3.md`; §12 is the wire format).
//!
//! One WebSocket per connection carries the control channel and the relayed
//! TLS records; further WebSockets carry the two-party key schedule and the
//! proofs (mpz VOLE).
//!
//! One lifecycle, two framings of the inner connection to the provider:
//!   SETUP (no request terms) → 2PC preprocessing → joint key share (armed;
//!   no provider connection) → [framing "1.1": REQUEST 1] → ClientHello
//!   (canonical, with exactly the joint P-256 share; the upstream is dialed
//!   now) → joint key
//!   schedule → HS_VERIFIED → head record assembled under K_0, π_NK params →
//!   π_NK (the client verifies it; N, the prover, learns no verdict) →
//!   RELEASE_HEAD (the client's acceptance) → [head record ‖ KeyUpdate]
//!   (atomic, epoch 0) → requests.
//!   Framing "2" (`h2_session`): the head is the HTTP/2 connection head;
//!   every client record waits for a π_WIN that covers it.
//!   Framing "1.1" (this file): the head is request 1's HTTP/1.1 head; body
//!   records are relayed, the final record (the pinned suffix, alone) is
//!   held until a one-window π_WIN verifies; the provider closes; ATTESTED →
//!   π_C3S (or `accept`) → SETTLED → `closed`.
//!   Everything up to the release of a request's last record must happen
//!   within 600 s; the release starts a fresh 600 s for the response and
//!   the disclosure.
//!
//! The API key lives only in memory, is never logged (only its length), and
//! appears only inside the single head record written to the upstream.

mod h2;
mod h2_session;
mod hpack;
mod tls;
mod tls_v2;
mod usage_rule;
mod wsio;

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ed25519_dalek::{Signer, SigningKey};
use futures::{FutureExt, SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{info, warn};
use zeroize::Zeroizing;

use zkbench::statements::{Params, Witness};
use zkbench::Role;

use crate::tls::{parse_records, verify_handshake, HandshakeInfo, HsSecrets, Record, CT_APPLICATION_DATA};
use crate::wsio::ws_duplex;

// ---------------------------------------------------------------------------
// Offer / head template
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Offer {
    /// Protocol version: always 3 (`PROTOCOL-V3.md`). An offer file that
    /// names another is refused at startup.
    #[serde(default = "default_protocol")]
    v: u8,
    /// The two-party key schedule (`PROTOCOL-V3.md` §4). Set at startup.
    #[serde(default)]
    twopc: String,
    upstream_host: String,
    #[serde(default)]
    head_template: String,
    #[serde(default = "default_key_alphabet")]
    key_alphabet: String,
    #[serde(default)]
    key_length: usize,
    /// The keys the chat suffix pins, in order: derived from `chat` (an
    /// offer file that lists them must list exactly those).
    #[serde(default)]
    suffix_keys: Vec<String>,
    /// The pinned JSON suffix of a chat request (docs/CHAT-SUFFIX.md).
    #[serde(default)]
    chat: ChatSuffix,
    #[serde(default = "default_max_tokens_cap")]
    max_tokens_cap: u64,
    #[serde(default)]
    notary_pubkey: String,
    /// Optional model allowlist; empty = every model the node serves through
    /// `upstream_host`. Models and prices come from the node, which signs
    /// the offer clients see (this file carries no prices). A list of ids;
    /// the earlier name `text_only_ok` (a map `{id: true}`) is accepted too.
    /// It was a modality gate while escrow priced the prompt by the body
    /// length; the node now reserves a full-context prompt, which bounds
    /// image parts as well, so the shipped offer leaves it empty.
    #[serde(default, alias = "text_only_ok", deserialize_with = "de_model_allowlist")]
    model_allowlist: Vec<String>,
    /// Optional node-side chat model filter (routstr-core
    /// `confidential.chat_model_filter`): the node does not offer a model whose
    /// catalogue lists a request parameter in `exclude_if_supports`, or a
    /// non-zero pricing component in `exclude_if_priced`. The sidecar only
    /// checks its shape and passes it on in `GET /offer`; the node reads it
    /// and does not sign it into its own offer. Absent: no such filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chat_model_filter: Option<ChatModelFilter>,
    /// Set from `--node-settles` when served: the sidecar hands the verified
    /// usage to the node instead of signing a stub receipt. A node in front of
    /// a sidecar without it would charge every session its full reservation.
    #[serde(default)]
    node_settles: bool,
    /// Further request kinds beside chat completions (absent: chat only).
    #[serde(default, skip_serializing_if = "Endpoints::is_empty")]
    endpoints: Endpoints,
    /// The framings a connection may ask for (`setup.http`), in the
    /// operator's order of preference: `"2"` (needs the `h2` block) and
    /// `"1.1"`. Absent: `["1.1"]`. `GET /offer` leaves `"2"` out while it is
    /// withdrawn (`H2Guard`).
    #[serde(default)]
    http: Vec<String>,
    /// Framing `"2"`: one handshake per connection, the credential by HPACK
    /// index, sequential requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    h2: Option<h2::H2Block>,
}

/// See `Offer::chat_model_filter`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatModelFilter {
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "de_filter_keys")]
    exclude_if_supports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "de_filter_keys")]
    exclude_if_priced: Vec<String>,
}

/// Identifier names (`^[A-Za-z_][A-Za-z0-9_]*$`), as the node requires.
fn de_filter_keys<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let v: Vec<String> = Vec::deserialize(d)?;
    for k in &v {
        let mut cs = k.chars();
        let ok = cs.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && cs.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok {
            return Err(serde::de::Error::custom(format!("chat_model_filter: {k:?} is not an identifier")));
        }
    }
    Ok(v)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Endpoints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    images: Option<ImagesEndpoint>,
}

impl Endpoints {
    fn is_empty(&self) -> bool {
        self.images.is_none()
    }
}

/// The keys a chat suffix may carry the token cap under.
const CHAT_CAP_KEYS: [&str; 3] = ["max_tokens", "max_completion_tokens", "max_output_tokens"];

/// The most bytes the fixed pins of a chat suffix may render to.
const MAX_CHAT_PINS_LEN: usize = 1024;

/// The pinned JSON suffix of a chat request (docs/CHAT-SUFFIX.md): `model`,
/// the token cap under each of `cap_keys`, then `fixed_pins` in order. The
/// operator writes it in the offer file; the node signs it into its offer and
/// clients render the same bytes from there.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatSuffix {
    cap_keys: Vec<String>,
    #[serde(default)]
    fixed_pins: Vec<(String, serde_json::Value)>,
}

impl Default for ChatSuffix {
    /// Provider-neutral: no provider's own extras (the Venice offer file adds
    /// `venice_parameters`).
    fn default() -> Self {
        ChatSuffix {
            cap_keys: vec!["max_tokens".into(), "max_completion_tokens".into()],
            fixed_pins: vec![
                ("n".into(), serde_json::json!(1)),
                ("stream".into(), serde_json::json!(true)),
                ("stream_options".into(), serde_json::json!({"include_usage": true})),
            ],
        }
    }
}

impl ChatSuffix {
    /// The keys the suffix pins, in order.
    fn keys(&self) -> Vec<String> {
        std::iter::once("model".to_string())
            .chain(self.cap_keys.iter().cloned())
            .chain(self.fixed_pins.iter().map(|(k, _)| k.clone()))
            .collect()
    }

    /// The suffix for `model` and `max_tokens`, byte for byte as the clients
    /// render it (compact JSON, object members sorted).
    fn render(&self, model: &str, max_tokens: u64) -> String {
        let j = |v: &serde_json::Value| serde_json::to_string(v).unwrap_or_default();
        let mut parts = vec![format!("\"model\":{}", j(&serde_json::Value::from(model)))];
        for k in &self.cap_keys {
            parts.push(format!("{}:{max_tokens}", j(&serde_json::Value::from(k.as_str()))));
        }
        if !self.fixed_pins.is_empty() {
            parts.push(self.render_pins());
        }
        format!(",{}}}", parts.join(","))
    }

    fn render_pins(&self) -> String {
        let j = |v: &serde_json::Value| serde_json::to_string(v).unwrap_or_default();
        self.fixed_pins
            .iter()
            .map(|(k, v)| format!("{}:{}", j(&serde_json::Value::from(k.as_str())), j(v)))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The policy every client applies to the signed offer (docs/CHAT-SUFFIX.md):
    /// checked at startup, so an offer clients would refuse never goes out.
    fn validate(&self) -> Result<()> {
        if self.cap_keys.is_empty() {
            bail!("chat cap_keys is empty");
        }
        let mut seen = std::collections::HashSet::new();
        for k in &self.cap_keys {
            if !CHAT_CAP_KEYS.contains(&k.as_str()) {
                bail!("chat cap key {k:?} is not one of {CHAT_CAP_KEYS:?}");
            }
            if !seen.insert(k.as_str()) {
                bail!("chat cap key {k:?} is repeated");
            }
        }
        for (k, v) in &self.fixed_pins {
            if !pin_key_ok(k) || k == "model" || CHAT_CAP_KEYS.contains(&k.as_str()) || !seen.insert(k.as_str()) {
                bail!("chat pin key {k:?} is malformed, repeated, model or a cap key");
            }
            if !pin_value_ok(v) {
                bail!("chat pin {k:?} has a value outside the pin grammar (booleans, integers, plain ASCII strings, lists, objects)");
            }
            if let Some(bad) = refused_pin_key(k, v) {
                bail!("chat pin {k:?} names {bad:?}: a negated or protective key cannot be pinned off");
            }
            let ok = match k.as_str() {
                "stream" => *v == serde_json::Value::Bool(true),
                "n" => *v == serde_json::json!(1),
                "stream_options" => *v == serde_json::json!({"include_usage": true}),
                _ => pin_is_off(v),
            };
            if !ok {
                bail!("chat pin {k:?} is not allowed: stream must be true, n 1, stream_options exactly {{\"include_usage\":true}}, and every other pin switch something off (false, \"off\", [] or a non-empty object of those)");
            }
        }
        for need in ["stream", "stream_options"] {
            if !self.fixed_pins.iter().any(|(k, _)| k == need) {
                bail!("chat fixed_pins must pin {need:?} (the usage proof reads the streamed usage event)");
            }
        }
        // The client's part of the body is opaque to the node: the suffix must
        // pin one completion and every cap alias the reservation is sized for.
        if !self.fixed_pins.iter().any(|(k, v)| k == "n" && *v == serde_json::json!(1)) {
            bail!("chat fixed_pins must pin [\"n\", 1]");
        }
        for need in ["max_tokens", "max_completion_tokens"] {
            if !self.cap_keys.iter().any(|k| k == need) {
                bail!("chat cap_keys must include {need:?}");
            }
        }
        if self.render_pins().len() > MAX_CHAT_PINS_LEN {
            bail!("chat fixed_pins render to more than {MAX_CHAT_PINS_LEN} bytes");
        }
        Ok(())
    }
}

/// A pinned request key: an identifier.
fn pin_key_ok(k: &str) -> bool {
    let mut c = k.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// A value every party serializes to the same bytes: booleans, integers below
/// 2^53, printable ASCII strings without quote or backslash, lists and objects
/// of those (object keys as for request keys).
fn pin_value_ok(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Bool(_) => true,
        Value::Number(n) => n.as_i64().is_some_and(|i| i.unsigned_abs() < 1 << 53),
        Value::String(s) => s.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\'),
        Value::Array(a) => a.iter().all(pin_value_ok),
        Value::Object(o) => o.iter().all(|(k, x)| pin_key_ok(k) && pin_value_ok(x)),
        Value::Null => false,
    }
}

/// A pin that switches something off: `false`, `"off"`, `[]`, or a non-empty
/// object of those (an empty object can itself switch a feature on).
fn pin_is_off(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Bool(b) => !b,
        Value::String(s) => s == "off",
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => !o.is_empty() && o.values().all(pin_is_off),
        _ => false,
    }
}

/// Key names an "off" value cannot be trusted under: after a negating prefix
/// `false` switches a feature on, and a protective key can only be pinned to
/// switch a protection off (left to the caller or the provider default).
const PIN_NEGATING_PREFIXES: [&str; 7] = ["disable", "no_", "skip", "without", "exclude", "omit", "hide"];
const PIN_PROTECTIVE_PARTS: [&str; 6] = ["safe", "moderat", "filter", "nsfw", "censor", "guard"];

/// The first key of the pin `k: v`, at any depth, that may not be pinned.
fn refused_pin_key(k: &str, v: &serde_json::Value) -> Option<String> {
    let l = k.to_ascii_lowercase();
    if PIN_NEGATING_PREFIXES.iter().any(|p| l.starts_with(p)) || PIN_PROTECTIVE_PARTS.iter().any(|p| l.contains(p)) {
        return Some(k.to_string());
    }
    refused_member_key(v)
}

fn refused_member_key(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Object(o) => o.iter().find_map(|(m, x)| refused_pin_key(m, x)),
        serde_json::Value::Array(a) => a.iter().find_map(refused_member_key),
        _ => None,
    }
}

/// Image generation at a flat per-image price (docs/CONFIDENTIAL-IMAGES.md).
/// The node prices the variants and renders the suffix; the sidecar checks
/// that the suffix it is handed has exactly the shape this block allows.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImagesEndpoint {
    head_template: String,
    #[serde(default = "default_images_billing")]
    billing: String,
    response_shape: String,
    /// The request key that carries the image count (pinned after `model`).
    count_key: String,
    #[serde(default = "default_images_max_count")]
    max_count: u64,
    /// Pinned in this order after the count, for every request.
    #[serde(default)]
    fixed_pins: Vec<(String, serde_json::Value)>,
    /// The per-variant keys and the values they may take.
    #[serde(default)]
    param_space: std::collections::BTreeMap<String, Vec<serde_json::Value>>,
    #[serde(default = "default_images_max_response")]
    max_response_bytes: usize,
    #[serde(default = "default_images_idle")]
    response_idle_s: u64,
}

fn default_images_billing() -> String {
    "flat".into()
}

fn default_images_max_count() -> u64 {
    4
}

fn default_images_max_response() -> usize {
    MAX_SERVER_BYTES
}

fn default_images_idle() -> u64 {
    300
}

impl ImagesEndpoint {
    /// Startup checks: a template the relay and π_NK can use, and pins whose
    /// keys never collide (the suffix check relies on unique keys).
    fn validate(&self, host: &str, key_len: usize) -> Result<()> {
        check_head_template(&self.head_template, host, key_len, IMAGES_ROUTES).context("images head_template")?;
        if self.billing != "flat" {
            bail!("images billing {:?} is not supported (only flat)", self.billing);
        }
        if !matches!(self.response_shape.as_str(), "venice" | "openai") {
            bail!("images response_shape {:?} is not venice or openai", self.response_shape);
        }
        // The clients and the node refuse a count above 4 (§12.4).
        if !(1..=4).contains(&self.max_count) {
            bail!("images max_count {} outside 1..=4", self.max_count);
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_SERVER_BYTES {
            bail!("images max_response_bytes outside 1..={MAX_SERVER_BYTES}");
        }
        // Clients wait this long for the image; past the session limit the
        // relay ends the session anyway, and a value they refuse would make
        // them refuse the whole signed offer.
        if !(30..=SESSION_TIMEOUT.as_secs()).contains(&self.response_idle_s) {
            bail!("images response_idle_s {} outside 30..={}", self.response_idle_s, SESSION_TIMEOUT.as_secs());
        }
        // The count is pinned under this key and charged per image: under a
        // key the endpoint does not read, the provider would make its default
        // number of images. Clients refuse such an offer; fail here first.
        match image_count_key_for_route(&self.head_template) {
            Some(k) if k == self.count_key => {}
            Some(k) => bail!("images count_key {:?} is not the one the endpoint reads ({k:?})", self.count_key),
            None => bail!("images head_template does not name an image endpoint with a known count key"),
        }
        let mut keys = std::collections::HashSet::new();
        for k in std::iter::once(&"model".to_string())
            .chain(std::iter::once(&self.count_key))
            .chain(self.fixed_pins.iter().map(|(k, _)| k))
            .chain(self.param_space.keys())
        {
            if k.is_empty() || !keys.insert(k.clone()) {
                bail!("images pin key {k:?} is empty or repeated");
            }
            // As for the chat block: every party renders the suffix byte for
            // byte, so keys and values keep to the shared pin grammar.
            if !pin_key_ok(k) {
                bail!("images pin key {k:?} is not an identifier");
            }
        }
        if self.param_space.values().any(|v| v.is_empty()) {
            bail!("images param_space has a key with no allowed values");
        }
        for (k, v) in self.fixed_pins.iter().map(|(k, v)| (k, v)).chain(self.param_space.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k, v)))) {
            if !pin_value_ok(v) {
                bail!("images pin {k:?} has a value {v} that not every client renders the same way");
            }
        }
        // A fixed pin only switches a provider extra off; clients refuse any
        // other value, so an offer carrying one would serve nobody.
        for (k, v) in &self.fixed_pins {
            let off = *v == serde_json::Value::Bool(false) || v.as_array().is_some_and(|a| a.is_empty());
            if !off {
                bail!("images fixed pin {k:?} must be false or [] (it may only switch an extra off)");
            }
            if refused_pin_key(k, v).is_some() {
                bail!("images fixed pin {k:?} is a negated or protective key and cannot be pinned off");
            }
        }
        Ok(())
    }

    /// The pinned suffix for `model`, `count` and the variant's `pins`, byte
    /// for byte as the node and the clients render it.
    fn render_suffix(&self, model: &str, count: u64, pins: &[(String, serde_json::Value)]) -> String {
        let j = |v: &serde_json::Value| serde_json::to_string(v).unwrap_or_default();
        let mut parts = vec![
            format!("\"model\":{}", j(&serde_json::Value::from(model))),
            format!("{}:{count}", j(&serde_json::Value::from(self.count_key.as_str()))),
        ];
        for (k, v) in self.fixed_pins.iter().chain(pins) {
            parts.push(format!("{}:{}", j(&serde_json::Value::from(k.as_str())), j(v)));
        }
        format!(",{}}}", parts.join(","))
    }

    /// The image count `suffix` pins, if it is exactly a suffix this endpoint
    /// allows for `model`: model, count in 1..=max_count, the fixed pins in
    /// order, then variant pins from `param_space` with allowed values, keys
    /// unique, compact.
    fn check_suffix(&self, model: &str, suffix: &str) -> Result<u64> {
        let body = suffix.strip_prefix(',').ok_or_else(|| anyhow!("images suffix must start with ','"))?;
        let pairs: Pairs = serde_json::from_str(&format!("{{{body}"))
            .map_err(|_| anyhow!("images suffix is not the tail of a JSON object"))?;
        let pairs = pairs.0;
        let nf = self.fixed_pins.len();
        if pairs.len() < 2 + nf {
            bail!("images suffix pins too few keys");
        }
        if pairs[0] != ("model".to_string(), serde_json::Value::from(model)) {
            bail!("images suffix does not pin the setup's model first");
        }
        if pairs[1].0 != self.count_key {
            bail!("images suffix does not pin {:?} second", self.count_key);
        }
        let count = pairs[1].1.as_u64().filter(|c| (1..=self.max_count).contains(c))
            .ok_or_else(|| anyhow!("images count outside 1..={}", self.max_count))?;
        if pairs[2..2 + nf] != self.fixed_pins[..] {
            bail!("images suffix does not carry the fixed pins in order");
        }
        let mut seen = std::collections::HashSet::new();
        for (k, _) in &pairs {
            if !seen.insert(k) {
                bail!("images suffix repeats {k:?}");
            }
        }
        let pins = &pairs[2 + nf..];
        for (k, v) in pins {
            let allowed = self.param_space.get(k).ok_or_else(|| anyhow!("images suffix pins {k:?}, not a variant key"))?;
            if !allowed.contains(v) {
                bail!("images suffix pins {k:?} to a value the offer does not allow");
            }
        }
        if self.render_suffix(model, count, pins) != suffix {
            bail!("images suffix is not in canonical form");
        }
        Ok(count)
    }
}

/// A JSON object's members in order, duplicates kept (so they can be refused).
struct Pairs(Vec<(String, serde_json::Value)>);

impl<'de> Deserialize<'de> for Pairs {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Pairs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> std::result::Result<Pairs, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, serde_json::Value>()? {
                    out.push((k, v));
                }
                Ok(Pairs(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// `["id", …]`, or the legacy `{"id": true, …}` map (entries marked true).
fn de_model_allowlist<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Allow {
        List(Vec<String>),
        Map(HashMap<String, bool>),
    }
    let mut ids = match Allow::deserialize(d)? {
        Allow::List(v) => v,
        Allow::Map(m) => m.into_iter().filter(|(_, ok)| *ok).map(|(id, _)| id).collect(),
    };
    ids.sort();
    ids.dedup();
    Ok(ids)
}

fn default_protocol() -> u8 {
    3
}

/// The two-party key schedule this sidecar runs (`PROTOCOL-V3.md` §4).
const TWOPC_PROTOCOL: &str = "split-public-3";

fn default_key_alphabet() -> String {
    "[A-Za-z0-9_-]".to_string()
}

fn default_max_tokens_cap() -> u64 {
    4096
}

fn default_head_template_for(host: &str, key_len: usize) -> String {
    format!(
        "POST /api/v1/chat/completions HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {{KEY:{key_len}}}\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Length: {{LEN}}\r\n\r\n"
    )
}

/// The routes a head template may post to, by kind (as the clients hold them).
const CHAT_ROUTES: &[&str] = &["/chat/completions"];

/// The request key an image endpoint reads the image count from, by the route
/// its head template names: `n` for the OpenAI-style `/images/generations`,
/// `variants` for `/image/generate`.
fn image_count_key_for_route(head_template: &str) -> Option<&'static str> {
    let path = head_template.strip_prefix("POST ")?.split(' ').next()?.split('?').next()?;
    if path.ends_with("/images/generations") {
        Some("n")
    } else if path.ends_with("/image/generate") {
        Some("variants")
    } else {
        None
    }
}
const IMAGES_ROUTES: &[&str] = &["/image/generate", "/images/generations"];
/// The headers a head template sets, each exactly once.
const TEMPLATE_HEADERS: [&str; 6] = ["host", "authorization", "content-type", "accept-encoding", "connection", "content-length"];

/// Startup check of a head template, the same rules clients apply to the
/// signed offer: one HTTP/1.1 POST head to a canonical path ending in one of
/// `routes`, exactly the `TEMPLATE_HEADERS` in strict `Name: value` lines
/// (`Bearer {KEY:n}`, `{LEN}` for the length, identity encoding, close), no
/// other placeholder or control byte. A template the clients would refuse
/// must stop the sidecar, not every session after its reservation.
fn check_head_template(t: &str, host: &str, key_len: usize, routes: &[&str]) -> Result<()> {
    let key_token = format!("{{KEY:{key_len}}}");
    if t.matches("{KEY:").count() != 1 || !t.contains(&key_token) {
        bail!("must carry exactly one {key_token}");
    }
    if t.matches("{LEN}").count() != 1 {
        bail!("must carry exactly one {{LEN}}");
    }
    if t.bytes().filter(|b| *b == b'{' || *b == b'}').count() != 4 {
        bail!("carries other placeholders");
    }
    if !t.ends_with("\r\n\r\n") || t.find("\r\n\r\n") != Some(t.len() - 4) {
        bail!("is not exactly one request head");
    }
    if t.replace("\r\n", "").bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("carries a control byte");
    }
    let mut lines = t[..t.len() - 4].split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.strip_prefix("POST "))
        .and_then(|l| l.strip_suffix(" HTTP/1.1"))
        .ok_or_else(|| anyhow!("is not an HTTP/1.1 POST"))?;
    let canonical = path.starts_with('/')
        && path[1..].split('/').all(|seg| {
            !seg.is_empty() && seg != "." && seg != ".." && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        });
    if !canonical {
        bail!("path {path:?} is not canonical");
    }
    if !routes.iter().any(|r| path.ends_with(r)) {
        bail!("path {path} is not one of the endpoints {routes:?}");
    }
    let mut seen: HashMap<String, &str> = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(": ").ok_or_else(|| anyhow!("carries a malformed header line"))?;
        let name_ok = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let value_ok = value.split(' ').all(|w| !w.is_empty() && w.bytes().all(|b| (0x21..=0x7e).contains(&b)));
        if !name_ok || !value_ok {
            bail!("carries a malformed header line");
        }
        let name = name.to_ascii_lowercase();
        if !TEMPLATE_HEADERS.contains(&name.as_str()) {
            bail!("sets the header {name}");
        }
        if seen.insert(name.clone(), value).is_some() {
            bail!("repeats the header {name}");
        }
    }
    for need in TEMPLATE_HEADERS {
        if !seen.contains_key(need) {
            bail!("lacks the header {need}");
        }
    }
    let ok = |name: &str, want: &str| seen[name].eq_ignore_ascii_case(want);
    if !ok("host", host) {
        bail!("Host is not the upstream host {host}");
    }
    if seen["authorization"] != format!("Bearer {key_token}") {
        bail!("Authorization is not Bearer {key_token}");
    }
    if !ok("content-type", "application/json") || !ok("accept-encoding", "identity") || !ok("connection", "close") {
        bail!("Content-Type, Accept-Encoding or Connection is not application/json, identity, close");
    }
    if seen["content-length"] != "{LEN}" {
        bail!("Content-Length is not {{LEN}}");
    }
    placeholder_head(t, key_len, 1)?;
    // The head goes out as one record (π_NK proves one), whatever the body's
    // length: rendered with the longest Content-Length it must still fit.
    let (longest, _) = placeholder_head(t, key_len, usize::MAX)?;
    if longest.len() + 1 > cu_crypto::aesgcm::MAX_INNER_PLAINTEXT {
        bail!("renders a head of up to {} bytes, more than one TLS record holds", longest.len());
    }
    Ok(())
}

/// Point the template's `{KEY:N}` token at the loaded key's real length.
fn with_key_length(template: &str, key_len: usize) -> String {
    match (template.find("{KEY:"), template.find("{KEY:").and_then(|i| template[i..].find('}').map(|j| i + j))) {
        (Some(start), Some(end)) => format!("{}{{KEY:{key_len}}}{}", &template[..start], &template[end + 1..]),
        _ => template.to_string(),
    }
}

/// Strip the port (if any) from an `host:port` upstream spec.
fn host_of(upstream: &str) -> String {
    upstream.split(':').next().unwrap_or(upstream).to_string()
}

/// `GET /offer` — the static offer the node fetches, augments with its own
/// price list/notary key and re-serves (signed) from `/v1/confidential/offer`.
async fn offer_http(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let mut offer = (*app.offer).clone();
    // Framing "2" is left out while it is withdrawn (its block stays).
    if app.h2_guard.withdrawn() {
        offer.http.retain(|h| h != "2");
    }
    axum::Json(offer)
}

/// `GET /healthz`: what this sidecar speaks and serves now, and its session
/// counts. No key, no session ids, no client data; behind the node's token
/// like every other route.
async fn healthz_http(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    use std::sync::atomic::Ordering::SeqCst;
    let (withdrawn, left, fails) = app.h2_guard.status();
    let mut v = version_info();
    let http: Vec<&String> = app.offer.http.iter().filter(|h| !(withdrawn && *h == "2")).collect();
    v["http"] = serde_json::json!(http);
    v["h2_withdrawn"] = withdrawn.into();
    v["h2_withdrawn_secs_left"] = left.into();
    v["h2_failed_opens"] = fails.into();
    v["sessions"] = serde_json::json!({
        "active": app.stats.active.load(SeqCst),
        "armed": app.stats.armed.load(SeqCst),
        "with_provider_connection": app.stats.upstream.load(SeqCst),
    });
    axum::Json(v)
}

/// Run-time guard of framing `"2"` (`PROTOCOL-V3.md` §2.1): after
/// `H2_FAILS_TO_WITHDRAW` consecutive HTTP/2 connections that failed to open,
/// `"2"` is withdrawn from the offer (and refused at the setup) for `retry`,
/// then offered again.
///
/// The withdrawal is for every client, so a **failed open is only something
/// no client can cause**. Before the provider's first response a client has
/// these levers, and none of them reaches a counted failure:
///
/// | Lever | Why it does not count |
/// |---|---|
/// | the ClientHello's bytes | canonical (`tls_v2::canonical_client_hello`): only the random and the session id are the client's, the joint share is a valid point it cannot choose; one record, version `03 03` |
/// | when the ClientHello is written | the sidecar dials when the checked hello and the joint share are there and writes it at once |
/// | records after the ClientHello, before the provider answered (a CCS, a "Finished", anything) | held until the provider's first byte has arrived (`handshake_record_step`), so a provider that closes without a byte has seen the hello alone; after it, at most one CCS of exactly `14 03 03 00 01 01` and one application-data record with the header `17 03 03 00 35` (one Finished, no padding) |
/// | its Finished, π_NK, `release_head` (wrong, late or never; a handshake record holding anything besides the one Finished, which `verify_handshake` refuses without `fault`) | the provider has sent its flight by then, so bytes were received and the head is not written: "closed during the handshake", not counted |
/// | leaving | the sidecar closes the connection itself; no provider close is seen |
/// | a late `release_head` (or a slow Finished or π_NK), so that a provider timer that runs from its handshake fires just as the head arrives | the close after the head counts only when the head was written within `H2_HEAD_PROMPT` of the provider's first byte: every provider timer that can end a connection waiting for its preface starts no earlier, so the client's whole say over the head's time is that bound, whatever the provider's timer is |
/// | records after the head (control frames with free payloads, e.g. a WINDOW_UPDATE of 0; a request body) | the close after the head counts only while **no client record** was written to the provider |
/// | `settings_seen` (its claim of the provider's table size) | ends the connection without counting (§5.6) |
///
/// What counts, and whose bytes the provider had seen then:
///
/// 1. The provider closed with **not one byte** received after the canonical
///    ClientHello was written: only the hello (fixed up to opaque values).
/// 2. A **verified** handshake did not select `h2`: EncryptedExtensions is
///    the provider's, authenticated by its Finished, in answer to a hello
///    whose ALPN is exactly `h2`.
/// 3. The provider closed within `H2_OPEN_WINDOW` of the connection head,
///    which was written within `H2_HEAD_PROMPT` of the provider's first byte
///    (its ServerHello), with no response
///    to a request and no client record written: the hello, the client's
///    Finished (verified by N) and N's own head and KeyUpdate.
///
/// What remains of the client's timing: a provider that ends a connection
/// whose HTTP/2 preface comes less than `H2_HEAD_PROMPT` after its own
/// flight can be met by a client that takes nearly that long. Such a
/// provider also fails honest clients on a slow link, and `"2"` needs a
/// provider that waits at least `H2_HEAD_PROMPT` for the preface (§5.6).
///
/// A provider that closes an alert or a HelloRetryRequest into the hello
/// (bytes received) fails framing "1.1" the same way and is not counted.
/// A provider that fails only on a request's records is not seen here: the
/// body is the client's. `provider-profile-check.py --h2` and the client's
/// own fallback (§2.3) cover that.
struct H2Guard {
    fails: std::sync::atomic::AtomicU32,
    until: StdMutex<Option<std::time::Instant>>,
    retry: std::time::Duration,
    /// Test hook (`CU_TEST_H2_FAIL_FILE`, loopback only): while this file
    /// exists every framing-"2" open is failed at its ClientHello.
    fail_file: Option<std::path::PathBuf>,
}

const H2_FAILS_TO_WITHDRAW: u32 = 5;
const H2_WITHDRAW_FOR: std::time::Duration = std::time::Duration::from_secs(600);
/// A provider that closes an HTTP/2 connection this soon after the head,
/// with no response to a request yet, failed the open.
const H2_OPEN_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
/// ...when the head was written this soon after the provider's first byte
/// (its ServerHello). Measured from there, not from the dial: whatever the
/// client does to delay the head (its 2PC steps, its Finished, π_NK,
/// `release_head`) happens after that byte, and a provider timer that waits
/// for the preface cannot start before it. An honest client needs the 2PC's
/// handshake and application steps, its Finished and π_NK (about a second);
/// one that is slower, or that stalls to meet a timer of the provider, is
/// past this and its connection does not count (a missed count, never a
/// wrong one).
const H2_HEAD_PROMPT: std::time::Duration = std::time::Duration::from_secs(5);

impl H2Guard {
    fn new(retry: std::time::Duration, fail_file: Option<std::path::PathBuf>) -> Self {
        H2Guard { fails: Default::default(), until: StdMutex::new(None), retry, fail_file }
    }

    /// Whether `"2"` is withdrawn now; the withdrawal ends by itself.
    fn withdrawn(&self) -> bool {
        let mut until = self.until.lock().unwrap_or_else(|e| e.into_inner());
        match *until {
            Some(t) if t > std::time::Instant::now() => true,
            Some(_) => {
                *until = None;
                self.fails.store(0, std::sync::atomic::Ordering::SeqCst);
                info!("framing \"2\" is offered again");
                false
            }
            None => false,
        }
    }

    /// An HTTP/2 connection failed before its first response began.
    fn failed(&self, why: &str) {
        let n = self.fails.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        warn!(consecutive = n, why, "an HTTP/2 connection failed to open");
        if n >= H2_FAILS_TO_WITHDRAW {
            let mut until = self.until.lock().unwrap_or_else(|e| e.into_inner());
            if until.is_none() {
                *until = Some(std::time::Instant::now() + self.retry);
                warn!(for_secs = self.retry.as_secs(), "framing \"2\" withdrawn from the offer: {n} consecutive HTTP/2 connections failed");
            }
        }
    }

    /// For `GET /healthz`: whether `"2"` is withdrawn, the seconds left of
    /// the withdrawal, and the consecutive failed opens.
    fn status(&self) -> (bool, u64, u32) {
        let withdrawn = self.withdrawn();
        let left = self
            .until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|t| t.saturating_duration_since(std::time::Instant::now()).as_secs())
            .unwrap_or(0);
        (withdrawn, left, self.fails.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// The first response of an HTTP/2 connection began.
    fn opened(&self) {
        self.fails.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn forced_failure(&self) -> bool {
        self.fail_file.as_ref().is_some_and(|f| f.exists())
    }
}

/// The advertised template with `{KEY:L}` replaced by zero placeholders and
/// `{LEN}` by the decimal body length. Returns the bytes and key positions.
fn placeholder_head(template: &str, key_len: usize, len: usize) -> Result<(Vec<u8>, Vec<usize>)> {
    let key_token = format!("{{KEY:{key_len}}}");
    if !template.contains(&key_token) {
        bail!("head template missing {key_token}");
    }
    let filled = template.replace(&key_token, &"\u{0}".repeat(key_len));
    let filled = filled.replace("{LEN}", &len.to_string());
    let bytes = filled.into_bytes();
    let offsets: Vec<usize> = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == 0)
        .map(|(i, _)| i)
        .collect();
    if offsets.len() != key_len {
        bail!(
            "key placeholder count {} != key length {key_len}",
            offsets.len()
        );
    }
    Ok((bytes, offsets))
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

struct AppState {
    key: Arc<Zeroizing<Vec<u8>>>,
    offer: Arc<Offer>,
    host: String,
    upstream: String,
    signer: Arc<SigningKey>,
    /// Where per-session artifacts (attestation/receipt/sidecar log) are written.
    /// `--runs-dir` overrides the default `CARGO_MANIFEST_DIR/../runs`.
    runs_dir: std::path::PathBuf,
    /// How long a finished session's run files are kept (`--runs-keep-hours`,
    /// default 24); zero removes them when the session ends.
    runs_keep: std::time::Duration,
    /// When true the sidecar does *not* settle: it emits the π_C3S-verified
    /// `usage` frame and lets the node (which holds the Cashu wallet and the
    /// Nostr key) price, refund and sign the receipt.
    node_settles: bool,
    sessions: StdMutex<HashMap<String, Arc<SessionShared>>>,
    /// Concurrent sessions; a session holds a slot from setup to close.
    slots: Arc<tokio::sync::Semaphore>,
    /// Largest request body (`setup.len`) a session may declare.
    max_body: usize,
    /// SHA-256 of the node's shared token (`--token-env`); `None` = no check.
    /// The sidecar does not check client credentials (the node does, before
    /// it dials), so anyone who reaches it spends the provider key.
    token_hash: Option<[u8; 32]>,
    h2_guard: H2Guard,
    /// Session counts for `GET /healthz`.
    stats: SessionStats,
    /// Asked to stop (`drained`): no new session is set up.
    stopping: std::sync::atomic::AtomicBool,
}

impl AppState {
    fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// How long a sidecar asked to stop waits for its sessions to end. Below the
/// ten seconds after which container runtimes kill a process by default.
const STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(8);

/// SIGTERM or SIGINT. Handled explicitly: as a container's first process a
/// program without a handler ignores both.
async fn stop_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    Ok(())
}

/// Refuse new sessions and return when no session is left, at the latest
/// after `limit`. The sessions go on meanwhile (their proofs need `/zk`, so
/// the server keeps serving). True when all of them ended.
async fn drained(app: &AppState, limit: std::time::Duration) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    app.stopping.store(true, SeqCst);
    let end = tokio::time::Instant::now() + limit;
    while app.stats.tasks.load(SeqCst) > 0 {
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    true
}

/// How many sessions are connected, armed (the joint key share is ready, no
/// provider connection yet) and holding a provider connection.
#[derive(Default)]
struct SessionStats {
    active: Arc<std::sync::atomic::AtomicUsize>,
    armed: Arc<std::sync::atomic::AtomicUsize>,
    upstream: Arc<std::sync::atomic::AtomicUsize>,
    /// Session tasks, from the socket to the end of its close (`drained`).
    tasks: Arc<std::sync::atomic::AtomicUsize>,
}

/// One unit of a `SessionStats` count, held while it applies.
struct Gauge(Arc<std::sync::atomic::AtomicUsize>);

impl Gauge {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Gauge(count.clone())
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A session must send its `setup` this soon after connecting.
const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Hard limit on a session up to the release of its final body record, from
/// its connection (armed time included), and again from that release to
/// settlement. The node's limits are as long; the first counts from its own,
/// earlier accept, so it ends a session that is never released first, and
/// the second from its receipt of `body_released`.
const SESSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
/// Framing "1.1": a provider that answers a request from its head alone and
/// closes does so while the client is still sending. A close that comes this
/// long or longer after N's last write of the head or of a body record is
/// marked `client_caused` in `upstream_closed_early`: the client may have
/// held the rest of the body back until the provider gave up on it, so a
/// disclosed error head no longer settles the request (§5.4.2).
const EARLY_ANSWER_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
/// Largest TLS 1.3 record on the wire: header + 2^14 plaintext + 256 expansion.
const MAX_TLS_RECORD: usize = 5 + (1 << 14) + 256;
/// Limits on a π_C3S disclosure (the verifier decrypts every covered record in
/// the circuit): covered records, bytes of R, and R plus the undisclosed bytes
/// after it. They are the proof's own limits (`zkbench::statements`), so a
/// disclosure the sidecar accepts can be proven.
const MAX_DISCLOSE_RECORDS: usize = zkbench::statements::MAX_C3S_RECORDS;
const MAX_DISCLOSE_R: usize = 16 << 10;
const MAX_DISCLOSE_NEED: usize = zkbench::statements::MAX_C3S_NEED;
/// Largest control message after setup. The largest honest one is a
/// disclosure (R ≤ 16 KiB as hex) or a body suffix (under one record, JSON
/// escaped); parsing buffers the whole message first, so bound it here.
const MAX_CONTROL_TEXT: usize = 256 << 10;
/// Reads `tail_lens` but stops at one element past the limit, so a disclosure
/// with a huge array is refused while it is parsed, not after it is allocated.
fn disclose_tail_lens<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<usize>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<usize>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "at most {MAX_DISCLOSE_RECORDS} record lengths")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Vec<usize>, A::Error> {
            let mut out = Vec::new();
            while let Some(x) = seq.next_element()? {
                if out.len() == MAX_DISCLOSE_RECORDS {
                    return Err(serde::de::Error::custom(format!(
                        "disclosure covers more than {MAX_DISCLOSE_RECORDS} records"
                    )));
                }
                out.push(x);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(V)
}
/// Server application-data records kept for a disclosure: the covered ones
/// and the KeyUpdates and close_notify that may follow them.
const SERVER_TAIL_RECORDS: usize = MAX_DISCLOSE_RECORDS + zkbench::statements::MAX_SERVER_KEY_UPDATES as usize + 1;
/// Largest server record that may follow the covered ones: a KeyUpdate
/// (4-byte header + request_update, inner type, 16-byte tag).
const MAX_TRAILING_RECORD: usize = 4 + 1 + 1 + 16;

/// Most client bytes a connection buffers before relaying them (during the 2PC
/// preprocessing and until the credential record is written): the ClientHello,
/// CCS and Finished, then a body of `body_len` bytes in full-size records with
/// the suffix in its own record. Anything beyond is not an honest client.
fn client_buffer_cap(body_len: usize) -> usize {
    body_len + body_len / 256 + 4 * MAX_TLS_RECORD
}

/// The WebSocket read limit of `/session`: above the largest message the
/// node forwards (16 MiB), so every message it relays reaches
/// `client_message_size`.
const MAX_WS_MESSAGE: usize = 17 << 20;

/// A client message larger than a whole buffered body is no honest client's:
/// the session ends with `error` 413 `frame_too_large`, the client's doing
/// (no `fault`).
fn client_message_size(st: &mut Session, len: usize, max_body: usize) -> Result<()> {
    let cap = client_buffer_cap(max_body);
    if len > cap {
        st.status = Some(413);
        st.code = Some("frame_too_large");
        st.fault = None;
        bail!("a client message of {len} bytes (limit {cap})");
    }
    Ok(())
}

/// Append client bytes to a pre-relay buffer, failing once it exceeds the cap.
fn buffer_client(buf: &mut Vec<u8>, data: &[u8], body_len: usize) -> Result<()> {
    if buf.len() + data.len() > client_buffer_cap(body_len) {
        bail!("client sent more than {} bytes before they could be relayed", client_buffer_cap(body_len));
    }
    buf.extend_from_slice(data);
    Ok(())
}

/// Dialing the upstream, and each write to it, must finish within these.
const UPSTREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const UPSTREAM_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Most bytes one session accepts from the upstream. A response is bounded by
/// `max_tokens_cap`; the records are kept for the usage proof.
const MAX_SERVER_BYTES: usize = 64 << 20;
/// Most upstream bytes queued for a client that reads slowly: the upstream
/// reader stops reading until the client catches up.
const TO_CLIENT_BUDGET: usize = 4 << 20;
/// Limits on the proof connections (`/zk`): a proof waits this long for the
/// session's proof lock, then has as long to run; and a session has at most
/// this many open (2PC, proof channel, and per-proof fallbacks).
const PROOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_ZK_CONNS_PER_SESSION: usize = 6;

/// Write to the upstream within `UPSTREAM_WRITE_TIMEOUT`, and never past the
/// session `deadline`: an upstream that stops reading must not hold the
/// session past it (the session loop does not watch its deadline while a
/// write is in progress).
async fn write_upstream(
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
    deadline: Option<tokio::time::Instant>,
) -> Result<()> {
    write_within(tcp_tx, data, deadline).await??;
    Ok(())
}

/// The outer error is the time limit, the inner one the connection's.
async fn write_within(
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
    deadline: Option<tokio::time::Instant>,
) -> Result<std::io::Result<()>> {
    let limit = tokio::time::Instant::now() + UPSTREAM_WRITE_TIMEOUT;
    let limit = deadline.map_or(limit, |d| d.min(limit));
    tokio::time::timeout_at(limit, tcp_tx.write_all(data))
        .await
        .map_err(|_| anyhow!("upstream did not accept {} bytes before the write or session time limit", data.len()))
}

/// Write a record after the connection head. False when the provider is gone
/// (the write failed): the record did not go out in full, and nothing more
/// may be written. That does not end the session. A provider that answers
/// early and closes makes the next write fail (a reset) while its answer and
/// its close still wait in the session's event queue: they decide what
/// becomes of the request (`Ev::TcpClosed`), as when no write was in
/// progress. An upstream that only stops reading (the time limit) is an error.
async fn write_record(
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
    deadline: Option<tokio::time::Instant>,
) -> Result<bool> {
    match write_within(tcp_tx, data, deadline).await? {
        Ok(()) => Ok(true),
        Err(e) => {
            info!("the upstream took no more records: {e}");
            Ok(false)
        }
    }
}

enum Ev {
    ServerBytes(Vec<u8>),
    /// The joint P-256 key share P = P_C + P_N.
    KeyShare([u8; 65]),
    /// The handshake traffic secrets from 2PC phase A.
    Hs(HsSecrets),
    /// N's outputs of 2PC phase B.
    Ap(Box<ApN>),
    TcpClosed,
    ZkDone {
        proof: String,
        ok: bool,
        err: Option<String>,
        /// The exact parameters the proof ran against (snapshot taken when the
        /// proof started), so state changed meanwhile cannot ride on it.
        params: Option<Params>,
    },
}

/// Names the event only: its payload (relayed bytes, traffic secrets, keys)
/// never reaches a log line or an error frame.
impl std::fmt::Debug for Ev {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ev::ServerBytes(b) => write!(f, "ServerBytes({} bytes)", b.len()),
            Ev::KeyShare(_) => f.write_str("KeyShare"),
            Ev::Hs(_) => f.write_str("Hs"),
            Ev::Ap(_) => f.write_str("Ap"),
            Ev::TcpClosed => f.write_str("TcpClosed"),
            Ev::ZkDone { proof, ok, .. } => write!(f, "ZkDone({proof}, ok={ok})"),
        }
    }
}

/// N's outputs of the two-party key schedule (K_0/IV_0 never leave N).
struct ApN {
    k0: Zeroizing<[u8; 16]>,
    iv0: Zeroizing<[u8; 12]>,
    h1: [u8; 32],
    h2: [u8; 32],
    hk: [u8; 32],
}

/// What the session hands the 2PC task once U's messages arrive.
#[derive(Debug)]
enum TwoPcCmd {
    Handshake { server_share: [u8; 65], th_sh: [u8; 32] },
    App { th_sf: [u8; 32] },
}

struct SessionShared {
    params: StdMutex<HashMap<String, Params>>,
    /// The command channel of this session's 2PC (taken by `/zk?proof=twopc`).
    twopc_rx: StdMutex<Option<mpsc::UnboundedReceiver<TwoPcCmd>>>,
    /// N's epoch-0 key and IV, for the π_NK witness.
    k0_iv0: StdMutex<Option<Zeroizing<Vec<u8>>>>,
    key: Arc<Zeroizing<Vec<u8>>>,
    evt: mpsc::UnboundedSender<Ev>,
    /// Serializes the ZK proofs of one session. The client may run π_WIN
    /// concurrently with generation and start π_C3S before π_WIN has finished;
    /// running two mpz proofs at once on one node stalls (the VOLE/rayon paths
    /// contend). Proofs are per-session independent, so serializing inside a
    /// session costs nothing on the critical path and removes the contention.
    zk_lock: tokio::sync::Mutex<()>,
    /// The session's proof channel (`/zk?proof=zkchan`) was opened.
    zkchan_taken: std::sync::atomic::AtomicBool,
    /// Open `/zk` connections of this session (`MAX_ZK_CONNS_PER_SESSION`).
    zk_conns: Arc<std::sync::atomic::AtomicUsize>,
    /// Proofs that started running (on the channel or their own connection):
    /// each runs at most once per session.
    proofs_run: StdMutex<std::collections::HashSet<String>>,
    /// π_WIN and π_C3S run once per stored parameter set (`set_params`);
    /// every other proof once per connection.
    fresh: StdMutex<std::collections::HashSet<String>>,
}

impl SessionShared {
    /// Store the parameters of the next run of `proof` (π_WIN, π_C3S): they
    /// may be proven once.
    fn set_params(&self, proof: &str, params: Params) {
        self.params.lock().unwrap().insert(proof.to_string(), params);
        self.fresh.lock().unwrap().insert(proof.to_string());
    }

    /// Claim `proof`'s one run, refusing a second one. π_WIN and π_C3S run
    /// once per stored parameter set.
    fn claim_proof(&self, proof: &str) -> Result<()> {
        if matches!(proof, "pi_win" | "pi_c3s") {
            if !self.fresh.lock().unwrap().remove(proof) {
                bail!("{proof}: no unproven parameters for this session");
            }
            return Ok(());
        }
        if !self.proofs_run.lock().unwrap().insert(proof.to_string()) {
            bail!("{proof} already ran for this session");
        }
        Ok(())
    }
}

/// One open `/zk` connection, counted against its session's limit.
struct ZkConnSlot(Arc<std::sync::atomic::AtomicUsize>);

impl ZkConnSlot {
    fn take(count: &Arc<std::sync::atomic::AtomicUsize>) -> Result<Self> {
        use std::sync::atomic::Ordering;
        let mut cur = count.load(Ordering::SeqCst);
        loop {
            if cur >= MAX_ZK_CONNS_PER_SESSION {
                bail!("too many proof connections for this session (limit {MAX_ZK_CONNS_PER_SESSION})");
            }
            match count.compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Ok(Self(count.clone())),
                Err(now) => cur = now,
            }
        }
    }
}

impl Drop for ZkConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Recorded relay state needed for the proofs.
#[derive(Default)]
struct RelayLog {
    /// The endpoint's response cap (image sessions); `MAX_SERVER_BYTES` otherwise.
    max_server_bytes: Option<usize>,
    /// The client's handshake flight as relayed (ClientHello, CCS, Finished)
    /// and the raw upstream bytes up to the handshake verification (it and
    /// the 2PC need them); later upstream bytes are only hashed and counted.
    client_raw: Vec<u8>,
    server_raw: Vec<u8>,
    /// SHA-256 and length of every byte received from the upstream.
    recv: cu_crypto::transcript::Transcript,
    recv_len: usize,
    /// Client body records relayed, and the last of them (the held final
    /// record π_WIN reads): earlier records are not kept.
    client_app_records: usize,
    client_app_last: Option<Record>,
    /// Server records received (every content type), for the attestation.
    server_records: usize,
    /// Server application-data records received (the encrypted handshake
    /// flight included), and the last `SERVER_TAIL_RECORDS` of them: a
    /// disclosure covers only records at the end of the response (a framing-2
    /// request also pins the first records of its interval,
    /// `h2_session::Req::pinned`, for an error head or a refusal near its start).
    server_app_records: usize,
    server_tail: std::collections::VecDeque<Record>,
}

impl RelayLog {
    /// A client handshake record, as relayed upstream. Only the handshake
    /// flight is kept (at most three records, each at most `MAX_TLS_RECORD`):
    /// the body stays in the relay buffers alone.
    fn client_handshake_record(&mut self, record: &[u8]) -> Result<()> {
        if self.client_raw.len() + record.len() > 3 * MAX_TLS_RECORD {
            bail!("client handshake flight longer than three records");
        }
        self.client_raw.extend_from_slice(record);
        Ok(())
    }

    /// A client body record, as relayed: counted, and kept only while last.
    fn client_body_record(&mut self, r: Record) {
        self.client_app_records += 1;
        self.client_app_last = Some(r);
    }

    /// A complete server record: counted, and kept while it is among the last
    /// `SERVER_TAIL_RECORDS` application-data records.
    fn server_record(&mut self, r: Record) {
        self.server_records += 1;
        if r.ctype != CT_APPLICATION_DATA {
            return;
        }
        self.server_app_records += 1;
        if self.server_tail.len() == SERVER_TAIL_RECORDS {
            self.server_tail.pop_front();
        }
        self.server_tail.push_back(r);
    }

    /// The records covering a disclosure (`locate_tail`), each with its index
    /// among the response's application-data records, which start after the
    /// `first_response` records of the encrypted handshake flight.
    fn covered_records(&self, first_response: usize, tail_lens: &[usize], trailing: Option<usize>) -> Result<Vec<(usize, &Record)>> {
        // Only the last records are kept: `base` is the index of the first
        // kept one among all application-data records.
        let base = self.server_app_records - self.server_tail.len();
        let lens: Vec<usize> = self.server_tail.iter().map(|x| x.payload.len()).collect();
        Ok(locate_tail(&lens, first_response.saturating_sub(base), tail_lens, trailing)?
            .into_iter()
            .map(|j| (base + j - first_response, &self.server_tail[j]))
            .collect())
    }

    /// Upstream bytes: hashed and counted for the attestation, kept raw until
    /// the handshake is verified, and refused past `MAX_SERVER_BYTES`.
    fn server_bytes(&mut self, data: &[u8], handshake_verified: bool) -> Result<()> {
        let cap = self.max_server_bytes.unwrap_or(MAX_SERVER_BYTES);
        if self.recv_len + data.len() > cap {
            bail!("upstream sent more than {cap} bytes");
        }
        if !handshake_verified && self.server_raw.len() + data.len() > MAX_PRE_HANDSHAKE_SERVER_BYTES {
            bail!("upstream sent more than {MAX_PRE_HANDSHAKE_SERVER_BYTES} bytes before the handshake was verified");
        }
        self.recv_len += data.len();
        self.recv.update(data);
        if !handshake_verified {
            self.server_raw.extend_from_slice(data);
        }
        Ok(())
    }

    /// Before the handshake is verified the raw upstream bytes are kept and
    /// parsed again as records arrive, so their record count is bounded too.
    fn check_pre_handshake_records(&self, handshake_verified: bool) -> Result<()> {
        if !handshake_verified && self.server_records > MAX_PRE_HANDSHAKE_SERVER_RECORDS {
            bail!("upstream sent more than {MAX_PRE_HANDSHAKE_SERVER_RECORDS} records before the handshake was verified");
        }
        Ok(())
    }
}

/// Upstream bytes kept before the handshake is verified: the ServerHello,
/// the encrypted flight with the certificate chain (tens of kB at most) and
/// any early session tickets, with a wide margin. A provider past it ends the
/// session (`fault: "upstream"`).
const MAX_PRE_HANDSHAKE_SERVER_BYTES: usize = 256 << 10;
/// Records in the same span (a real flight has fewer than twenty).
const MAX_PRE_HANDSHAKE_SERVER_RECORDS: usize = 64;

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const HELP: &str = "\
cu-sidecar: the node's TLS relay for confidential connections (protocol v3)

Options:
  --listen ADDR           listen address (default 127.0.0.1:7443)
  --upstream HOST:PORT    provider to relay to (default api.venice.ai:443, the
                          case-study provider; set it for any other)
  --host NAME             TLS server name to verify (default: the --upstream host)
  --key-env VAR           environment variable holding the provider API key
                          (default VENICE_API_KEY, the case-study provider's)
  --offer FILE            sidecar offer file (head template, chat block, endpoints,
                          http: the framings served, in order of preference,
                          e.g. [2, 1.1] as strings; 2 needs the h2 block)
  --node-settles          hand verified usage to the node to settle (production)
  --token-env VAR         node token variable (default CU_SIDECAR_TOKEN; required
                          off loopback)
  --max-sessions N        concurrent sessions (default 32)
  --max-body BYTES        request body cap (default 8388608)
  --runs-dir DIR          session evidence directory (default crypto/runs)
  --runs-keep-hours N     keep run files N hours (default 24; 0 = remove at the end)
  --version               crate version, build commit, protocol, 2PC and
                          proof-channel versions
  -h, --help              this text

GET /healthz (behind the token like every route) reports the versions above,
the framings served now, whether framing 2 is withdrawn, and session counts.

Framing 2 (HTTP/2) is offered only when the offer file lists it; check the
provider first: crypto/tools/provider-profile-check.py --h2 --offer FILE. After
5 consecutive HTTP/2 connections that failed to open through no client's doing
the sidecar withdraws framing 2 from GET /offer for 600 s (it logs both).

Test hooks (loopback only): CU_TEST_H2_FAIL_FILE=<path> fails every framing-2
open while the file exists; CU_TEST_H2_RETRY_SECS=<n> shortens the 600 s after
which a withdrawn framing 2 is offered again.
";

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cu_sidecar=info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{}", version_line());
        return Ok(());
    }
    let arg = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1).cloned())
    };

    let listen = arg("--listen").unwrap_or_else(|| "127.0.0.1:7443".into());
    let upstream = arg("--upstream").unwrap_or_else(|| "api.venice.ai:443".into());
    let key_env = arg("--key-env").unwrap_or_else(|| "VENICE_API_KEY".into());
    let token_env = arg("--token-env").unwrap_or_else(|| "CU_SIDECAR_TOKEN".into());
    if args.iter().any(|a| a == "--insecure-no-proofs") {
        bail!("--insecure-no-proofs was a protocol v1 test mode; v1 is retired (branch v1-poc)");
    }
    let node_settles = args.iter().any(|a| a == "--node-settles");
    let host = arg("--host").unwrap_or_else(|| host_of(&upstream));
    let max_sessions: usize = arg("--max-sessions").map(|v| v.parse()).transpose()?.unwrap_or(32);
    let max_body: usize = arg("--max-body").map(|v| v.parse()).transpose()?.unwrap_or(8 << 20);
    let runs_dir = arg("--runs-dir")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../runs")
        });
    let runs_keep_hours: u64 = arg("--runs-keep-hours").map(|v| v.parse()).transpose()?.unwrap_or(24);
    let runs_keep = std::time::Duration::from_secs(runs_keep_hours * 3600);

    let raw_key = std::env::var(&key_env).with_context(|| format!("{key_env} is not set"))?;
    let key = Zeroizing::new(raw_key.into_bytes());
    // The key length is a proof parameter (the head template's `{KEY:L}`), and
    // π_NK proves membership in one fixed alphabet; a key outside either
    // cannot be proven, so refuse to start (never printing the key).
    if !(16..=256).contains(&key.len()) {
        bail!("unexpected key length {} (expected 16..=256)", key.len());
    }
    if !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-') {
        bail!("the upstream key has characters outside [A-Za-z0-9_-]; π_NK cannot prove it");
    }
    info!(key_len = key.len(), "loaded upstream API key");

    // The node's credential. Required off loopback: any peer that reaches the
    // sidecar gets sessions on the provider key without the node's billing.
    let token_hash = match std::env::var(&token_env) {
        Ok(t) if !t.is_empty() => {
            if t.len() < 16 {
                bail!("{token_env} is too short (at least 16 characters)");
            }
            Some(cu_crypto::transcript::hash(t.as_bytes()))
        }
        _ if is_loopback(&listen) => None,
        _ => bail!(
            "{token_env} is not set; a sidecar listening on {listen} (not loopback) needs the \
             node's token (CONFIDENTIAL_SIDECAR_TOKEN on the node)"
        ),
    };

    let mut offer = if let Some(path) = arg("--offer") {
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        serde_json::from_str::<Offer>(&text).with_context(|| format!("parsing {path}"))?
    } else {
        Offer {
            v: default_protocol(),
            twopc: String::new(),
            upstream_host: host.clone(),
            head_template: default_head_template_for(&host, key.len()),
            key_alphabet: default_key_alphabet(),
            key_length: key.len(),
            suffix_keys: Vec::new(),
            chat: ChatSuffix::default(),
            max_tokens_cap: default_max_tokens_cap(),
            notary_pubkey: String::new(),
            model_allowlist: Vec::new(),
            chat_model_filter: None,
            node_settles: false,
            endpoints: Endpoints::default(),
            http: Vec::new(),
            h2: None,
        }
    };
    offer.node_settles = node_settles;
    if !node_settles {
        warn!("running WITHOUT --node-settles: the stub settlement signs its own receipts; a node in front of this sidecar would charge every request its full reservation");
    }
    if arg("--protocol").is_some() {
        bail!("--protocol is gone: this sidecar speaks protocol v3 only (v2: branch twopc-v2)");
    }
    if offer.v != 3 {
        bail!("the offer names protocol v{}; this sidecar speaks v3 only", offer.v);
    }
    if !offer.twopc.is_empty() && offer.twopc != TWOPC_PROTOCOL {
        bail!("the offer names the key schedule {:?}; this sidecar runs {TWOPC_PROTOCOL:?}", offer.twopc);
    }
    offer.twopc = TWOPC_PROTOCOL.to_string();
    check_offer_host(&mut offer, &host)?;
    if offer.head_template.is_empty() {
        offer.head_template = default_head_template_for(&offer.upstream_host, key.len());
    }
    offer.head_template = with_key_length(&offer.head_template, key.len());
    check_head_template(&offer.head_template, &offer.upstream_host, key.len(), CHAT_ROUTES)
        .context("the offer's head_template")?;
    // The chat suffix is the offer's `chat` block; `suffix_keys` lists its
    // keys, so an offer file naming others is refused.
    offer.chat.validate().context("the offer's chat block")?;
    let keys = offer.chat.keys();
    if !offer.suffix_keys.is_empty() && offer.suffix_keys != keys {
        bail!("the offer's suffix_keys {:?} differ from the keys its chat block pins {keys:?}", offer.suffix_keys);
    }
    offer.suffix_keys = keys;
    offer.key_length = key.len();
    if let Some(images) = offer.endpoints.images.as_mut() {
        images.head_template = with_key_length(&images.head_template, key.len());
        let host = offer.upstream_host.clone();
        images.validate(&host, key.len())?;
    }
    // The framings are the operator's statement about the upstream, in their
    // order of preference; nothing is probed.
    crate::check_http_list(&mut offer)?;
    if let Some(block) = offer.h2.as_ref().filter(|_| offer.http.iter().any(|h| h == "2")) {
        block.validate(&offer.upstream_host, key.len()).context("the offer's h2 block")?;
        h2_session::chat_path(&offer.head_template).context("the offer's h2 block")?;
        h2_session::images_path(&offer).context("the offer's h2 block")?;
        info!(probe_path = %block.probe_path, idle_secs = block.idle_secs, max_requests = block.max_requests, max_lifetime_s = block.max_lifetime_s, kinds = ?block.kinds, "framing \"2\" offered");
    }
    info!(http = ?offer.http, "framings offered, in order of preference");
    // Test hooks, never off loopback: a gate forces HTTP/2 opens to fail and
    // shortens the time after which a withdrawn "2" is offered again.
    let fail_file = std::env::var("CU_TEST_H2_FAIL_FILE").ok().filter(|v| !v.is_empty());
    let retry_secs = std::env::var("CU_TEST_H2_RETRY_SECS").ok().filter(|v| !v.is_empty());
    if (fail_file.is_some() || retry_secs.is_some()) && !is_loopback(&listen) {
        bail!("CU_TEST_H2_FAIL_FILE / CU_TEST_H2_RETRY_SECS are test hooks: refused on a sidecar listening on {listen} (not loopback)");
    }
    let h2_retry = match retry_secs {
        Some(v) => std::time::Duration::from_secs(v.parse().context("CU_TEST_H2_RETRY_SECS")?),
        None => H2_WITHDRAW_FOR,
    };
    if fail_file.is_some() || h2_retry != H2_WITHDRAW_FOR {
        warn!(fail_file = ?fail_file, retry_secs = h2_retry.as_secs(), "TEST HOOKS for framing \"2\" are active");
    }
    // The π_NK membership circuit is a fixed-size check over one alphabet. An
    // offer demanding another alphabet must fail here rather than let the
    // sidecar prove membership in the wrong set.
    if offer.key_alphabet != zkbench::statements::SUPPORTED_KEY_ALPHABET {
        bail!(
            "unsupported key_alphabet {:?}: the π_NK circuit is fixed to {:?}",
            offer.key_alphabet,
            zkbench::statements::SUPPORTED_KEY_ALPHABET
        );
    }
    // The key length is a proof parameter, not a compile-time constant, so any
    // key length the head template declares is provable; it is pinned to the
    // loaded key's real length here.

    let signer = SigningKey::from_bytes(&os_random_32());
    offer.notary_pubkey = hex::encode(signer.verifying_key().to_bytes());

    let state = Arc::new(AppState {
        key: Arc::new(key),
        offer: Arc::new(offer),
        host: host.clone(),
        upstream,
        signer: Arc::new(signer),
        runs_dir,
        runs_keep,
        node_settles,
        sessions: StdMutex::new(HashMap::new()),
        slots: Arc::new(tokio::sync::Semaphore::new(max_sessions)),
        max_body,
        token_hash,
        h2_guard: H2Guard::new(h2_retry, fail_file.map(std::path::PathBuf::from)),
        stats: Default::default(),
        stopping: Default::default(),
    });

    let app = router(state.clone());

    tokio::spawn(prune_runs_forever(state.clone()));

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    info!(%listen, token = state.token_hash.is_some(), "cu-sidecar listening");
    // Control frames are small and answered one by one: no Nagle delay.
    let listener = axum::serve::ListenerExt::tap_io(listener, |tcp| {
        let _ = tcp.set_nodelay(true);
    });
    tokio::select! {
        served = async { axum::serve(listener, app).await } => served?,
        stop = stop_signal() => {
            stop?;
            info!(sessions = state.stats.tasks.load(std::sync::atomic::Ordering::SeqCst), "asked to stop: no new sessions");
            tokio::select! {
                all = drained(&state, STOP_LIMIT) => info!(all_sessions_ended = all, "stopped"),
                // Asked again: stop now.
                _ = stop_signal() => info!("stopped at the second signal"),
            }
            // Not through the runtime's shutdown, which would wait for a
            // garbling or a proof still running on a blocking thread.
            std::process::exit(0);
        }
    }
    Ok(())
}

/// What this binary speaks (`--version`, `GET /healthz`): the crate version,
/// the commit it was built from (`unknown` outside a checkout, unless
/// `CU_BUILD_COMMIT` named it at build time), the protocol, the two-party key
/// schedule and the proof channel's version.
fn version_info() -> serde_json::Value {
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("CU_BUILD_COMMIT"),
        "protocol": default_protocol(),
        "twopc": TWOPC_PROTOCOL,
        "proof_channel": zkbench::channel::CHANNEL_VERSION,
    })
}

/// `--version`: one line, `name version key=value...`.
fn version_line() -> String {
    let v = version_info();
    format!(
        "cu-sidecar {} commit={} protocol={} twopc={} proof_channel={}",
        v["version"].as_str().unwrap_or(""),
        v["commit"].as_str().unwrap_or(""),
        v["protocol"],
        v["twopc"].as_str().unwrap_or(""),
        v["proof_channel"]
    )
}

/// The sidecar's routes, each behind the node's token when one is set.
fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/offer", get(offer_http))
        .route("/healthz", get(healthz_http))
        .route("/session", get(session_ws))
        .route("/zk", get(zk_ws))
        .layer(middleware::from_fn_with_state(state.clone(), require_token))
        .with_state(state)
}

/// The provider host the sidecar verifies the certificate against (`--host`,
/// or the host of `--upstream`) is the one the offer names: an offer without
/// `upstream_host` takes it, an offer naming another one is refused (its
/// head template, ClientHello SNI and the certificate check would disagree).
fn check_offer_host(offer: &mut Offer, host: &str) -> Result<()> {
    if offer.upstream_host.is_empty() {
        offer.upstream_host = host.to_string();
    } else if offer.upstream_host != host {
        bail!(
            "the offer names upstream_host {:?} but the sidecar verifies the provider as {host:?} (--host, or the host of --upstream)",
            offer.upstream_host
        );
    }
    Ok(())
}

/// The offer's `http` list: non-empty (default `["1.1"]`), distinct, known
/// values; `"2"` needs the `h2` block.
fn check_http_list(offer: &mut Offer) -> Result<()> {
    if offer.http.is_empty() {
        offer.http = vec!["1.1".to_string()];
    }
    for (i, h) in offer.http.iter().enumerate() {
        if h != "2" && h != "1.1" {
            bail!("the offer's http lists {h:?}; the framings are \"2\" and \"1.1\"");
        }
        if offer.http[..i].contains(h) {
            bail!("the offer's http lists {h:?} twice");
        }
    }
    let wants_h2 = offer.http.iter().any(|h| h == "2");
    if wants_h2 && offer.h2.is_none() {
        bail!("the offer's http lists \"2\" but there is no h2 block");
    }
    if !wants_h2 && offer.h2.is_some() {
        warn!("the offer has an h2 block but its http does not list \"2\": framing \"2\" is not offered");
    }
    Ok(())
}

/// `--listen` names a loopback address (127.0.0.0/8, ::1 or localhost).
fn is_loopback(listen: &str) -> bool {
    if let Ok(addr) = listen.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    listen.rsplit_once(':').is_some_and(|(host, _)| host == "localhost")
}

/// Every route needs `Authorization: Bearer <token>` when a token is set.
/// Compared as SHA-256 digests, in constant time.
async fn require_token(State(app): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if let Some(want) = &app.token_hash {
        let got = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| cu_crypto::transcript::hash(t.as_bytes()));
        let ok = got.is_some_and(|g| g.iter().zip(want).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0);
        if !ok {
            warn!(path = %req.uri().path(), "rejected a request without the node's token");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    next.run(req).await
}

fn os_random_32() -> [u8; 32] {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("os randomness");
    b
}

// ---------------------------------------------------------------------------
// /session
// ---------------------------------------------------------------------------

async fn session_ws(ws: WebSocketUpgrade, State(app): State<Arc<AppState>>) -> impl IntoResponse {
    // No honest message is larger than a whole buffered body.
    // The read limit is above anything the node forwards (`MAX_WS_MESSAGE`),
    // so a larger message than the sidecar buffers is read and answered as
    // the client's error (`client_message_size`) instead of failing the read,
    // which would look like a lost sidecar.
    let max = MAX_WS_MESSAGE.max(client_buffer_cap(app.max_body) + 1);
    ws.max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| session_handler(socket, app))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMsg {
    /// `setup`: the connection, no request terms (`PROTOCOL-V3.md` §12.3).
    Setup {
        /// Must be 3.
        #[serde(default)]
        v: Option<serde_json::Value>,
        nonce_c: String,
        /// The framing: `"2"` or `"1.1"`.
        #[serde(default)]
        http: Option<serde_json::Value>,
        #[serde(default)]
        escrow_e: u64,
        /// What makes the sid unique (the node passes its deposit's
        /// reservation id); only hashed into `sid`.
        #[serde(default)]
        escrow: Option<String>,
        /// Pre-warm: the client stops after the key share and waits. The
        /// sidecar does nothing differently (it dials at the ClientHello).
        #[serde(default)]
        armed: bool,
        /// Request terms do not belong to a setup: any of these is refused.
        #[serde(default)]
        model: Option<serde_json::Value>,
        #[serde(default)]
        max_tokens: Option<serde_json::Value>,
        #[serde(default)]
        len: Option<serde_json::Value>,
        #[serde(default)]
        body_len: Option<serde_json::Value>,
        #[serde(default)]
        kind: Option<serde_json::Value>,
        #[serde(default)]
        suffix: Option<serde_json::Value>,
        #[serde(default)]
        count: Option<serde_json::Value>,
        #[serde(default)]
        variant: Option<serde_json::Value>,
    },
    Disclose {
        r: String,
        /// Ciphertext lengths of the trailing content records that cover R
        /// (and `skip`), ordered from the end (to locate them unambiguously).
        #[serde(deserialize_with = "disclose_tail_lens")]
        tail_lens: Vec<usize>,
        /// Content bytes between the end of R and the end of the response:
        /// 0 for a usage event; for an upstream error R is only the response
        /// head and `skip` is the undisclosed body length after it.
        #[serde(default)]
        skip: usize,
        /// Server KeyUpdates before the covered records (they are under
        /// `s_ap_k`), and the index, among the response's application-data
        /// records, of the first record of that epoch (its sequence 0).
        #[serde(default)]
        key_updates: u32,
        #[serde(default)]
        epoch_start: usize,
        /// Server records after the covered ones that carry no response
        /// bytes: KeyUpdates and a close_notify. Each is at most a KeyUpdate's
        /// size. Absent: one trailing close_notify-sized record may be skipped.
        #[serde(default)]
        trailing: Option<usize>,
        /// The request the disclosure is for, and (framing "2") the number
        /// of server application-data records the client had received when
        /// it built R (R runs to the end of the last of them).
        #[serde(default)]
        n: Option<u32>,
        #[serde(default)]
        server_records: Option<usize>,
    },
    /// The terms of the next request on the connection (the node reserves
    /// on it). Framing "1.1": request 1, before the ClientHello.
    Request {
        n: u32,
        #[serde(default)]
        kind: Option<String>,
        model: String,
        #[serde(default)]
        max_tokens: u64,
        body_len: usize,
        #[serde(default)]
        suffix: Option<String>,
        /// An image request: the image count (it must be the suffix's).
        #[serde(default)]
        count: Option<u64>,
    },
    /// Framing "2": the client's next record is this control frame
    /// (`settings_ack`, `ping_ack`, `rst_stream`; no `window_update`, §5.1).
    Ctl {
        frame: String,
    },
    /// Framing "2": the provider's `SETTINGS_HEADER_TABLE_SIZE` as the
    /// client read it (`null`: never sent, the default 4096).
    SettingsSeen {
        #[serde(default)]
        header_table_size: Option<u64>,
    },
    /// Framing "2": the first `upto` records of request `n` may be written to
    /// the upstream once proven (flow control is the client's to follow).
    Release {
        n: u32,
        upto: usize,
    },
    /// The response head of a request the provider refused. Framing "2":
    /// one HEADERS frame at the start of server application-data record
    /// `record`. Framing "1.1": the HTTP/1.1 response head, located like a
    /// usage disclosure (`tail_lens`, `skip` = the body after it, `trailing`).
    DiscloseHead {
        n: u32,
        #[serde(default)]
        record: Option<usize>,
        r: String,
        #[serde(default, deserialize_with = "disclose_tail_lens")]
        tail_lens: Vec<usize>,
        #[serde(default)]
        skip: usize,
        #[serde(default)]
        trailing: Option<usize>,
        #[serde(default)]
        key_updates: u32,
        #[serde(default)]
        epoch_start: usize,
    },
    /// Framing "2": the provider refused request `n`'s stream without
    /// processing it (RST_STREAM(REFUSED_STREAM) on it, or GOAWAY(NO_ERROR)
    /// below it): `r` runs from byte 0 of server application-data record
    /// `record` to the end of the refusing frame (`PROTOCOL-V3.md` §12.8).
    DiscloseReset {
        n: u32,
        record: usize,
        r: String,
        #[serde(default)]
        key_updates: u32,
        #[serde(default)]
        epoch_start: usize,
    },
    /// The client accepts π_NK (it verified it) and claims the session; N
    /// writes the credential record and the KeyUpdate under K_0.
    ReleaseHead {},
    /// An image request: the client accepts a successful response. The
    /// charge is the flat price fixed by the request, so nothing is
    /// disclosed. It names the request and (framing "2") the server records
    /// the client has seen (the end of the request's interval).
    Accept {
        #[serde(default)]
        n: Option<u32>,
        #[serde(default)]
        server_records: Option<usize>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SessionState {
    #[default]
    Handshake,
    /// The client Finished is relayed; client records are held until N
    /// has written the credential record and the KeyUpdate.
    AwaitHead,
    Body,
    Attested,
    Settled,
    Closed,
}

struct Assembled {
    record: Vec<u8>,
    c_commit: [u8; 32],
}

async fn session_handler(socket: WebSocket, app: Arc<AppState>) {
    let _task = Gauge::new(&app.stats.tasks);
    if let Err(e) = session_inner(socket, app).await {
        warn!(error = %e, "session ended with error");
    }
}

async fn session_inner(socket: WebSocket, app: Arc<AppState>) -> Result<()> {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (to_client, mut from_client) = mpsc::unbounded_channel::<Message>();
    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<Ev>();
    let (twopc_tx, twopc_rx) = mpsc::unbounded_channel::<TwoPcCmd>();
    let shared = Arc::new(SessionShared {
        params: StdMutex::new(HashMap::new()),
        twopc_rx: StdMutex::new(Some(twopc_rx)),
        k0_iv0: StdMutex::new(None),
        key: app.key.clone(),
        evt: evt_tx.clone(),
        zk_lock: tokio::sync::Mutex::new(()),
        zkchan_taken: std::sync::atomic::AtomicBool::new(false),
        zk_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        proofs_run: StdMutex::new(Default::default()),
        fresh: StdMutex::new(Default::default()),
    });

    // Upstream bytes in flight to the client (queued or being sent) hold
    // permits of this budget; they are returned once the bytes are sent.
    let budget = Arc::new(tokio::sync::Semaphore::new(TO_CLIENT_BUDGET));
    let send_budget = budget.clone();
    let send_task = tokio::spawn(async move {
        while let Some(m) = from_client.recv().await {
            let n = if let Message::Binary(b) = &m { b.len() } else { 0 };
            if ws_tx.send(m).await.is_err() {
                break;
            }
            send_budget.add_permits(n);
        }
        // The last frame is out: say goodbye in order.
        let _ = ws_tx.send(Message::Close(None)).await;
    });

    let mut st = Session { twopc_tx: Some(twopc_tx), ..Session::default() };
    let mut log = RelayLog::default();
    let mut client_pending: Vec<u8> = Vec::new();
    let mut server_pending: Vec<u8> = Vec::new();
    let mut cleanup = SessionCleanup { app: app.clone(), shared: shared.clone(), budget: budget.clone(), reader: None };

    let session_end = tokio::time::Instant::now() + SESSION_TIMEOUT;
    let result = std::panic::AssertUnwindSafe(async {
    // A connection holds a session slot from the start, so connections that
    // never send a setup are bounded too.
    let _slot = app
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| anyhow!("sidecar at capacity; retry later"))?;
    let _active = Gauge::new(&app.stats.active);
    // Nothing reaches the upstream before a valid setup: an idle or malformed
    // connection costs no provider socket.
    let first = match tokio::time::timeout(SETUP_TIMEOUT, ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => {
            client_message_size(&mut st, t.len(), app.max_body)?;
            t
        }
        Ok(Some(Ok(Message::Binary(b)))) => {
            client_message_size(&mut st, b.len(), app.max_body)?;
            bail!("expected a setup frame")
        }
        Ok(_) => bail!("expected a setup frame"),
        Err(_) => bail!("no setup within {}s", SETUP_TIMEOUT.as_secs()),
    };
    let setup: ClientMsg = serde_json::from_str(&first).map_err(|e| anyhow!("bad setup: {e}"))?;
    if app.stopping() {
        // Nobody's fault but the node's: it releases what the connection holds.
        st.fault = Some("node");
        bail!("the node is restarting; connect again in a moment");
    }
    handle_setup(setup, &app, &shared, &to_client, &mut st)?;
    if st.h2.is_some() {
        // A connection carries many responses: each request has its own cap
        // (`h2_session`), the connection a larger one.
        log.max_server_bytes = Some(h2_session::H2_CONN_MAX_BYTES);
    }

    // The 2PC preprocessing (tens of MB over the client's link) runs before
    // the ClientHello exists, and a pre-warmed session then waits for a request.
    // The provider closes an idle connection within seconds (Cloudflare: ~15 s
    // with no ClientHello), so dial it only when the client's ClientHello
    // arrives, after the joint key share is ready.
    {
        let prep = tokio::time::sleep(TWOPC_TIMEOUT);
        tokio::pin!(prep);
        let armed = tokio::time::sleep_until(session_end);
        tokio::pin!(armed);
        // Counted as armed from the joint key share to the dial.
        let mut _armed_gauge: Option<Gauge> = None;
        // Wait for a ClientHello that passes the checks: a client that
        // sends anything else never makes the sidecar dial the provider.
        while !check_hello(&mut st, &client_pending, &app.offer.upstream_host)? {
            tokio::select! {
                _ = &mut prep, if st.joint.is_none() => bail!("2PC preprocessing did not finish within {}s", TWOPC_TIMEOUT.as_secs()),
                _ = &mut armed => bail!("pre-warmed session unused for {}s", SESSION_TIMEOUT.as_secs()),
                ev = evt_rx.recv() => match ev {
                    Some(Ev::KeyShare(p)) if st.joint.is_none() => {
                        st.joint = Some(p);
                        _armed_gauge = Some(Gauge::new(&app.stats.armed));
                        side(&mut st, "2pc key share ready".into());
                    }
                    Some(Ev::ZkDone { proof, err, .. }) => {
                        if err.as_deref().is_some_and(|e| e.contains(twopc::VERSION_MISMATCH)) {
                            st.code = Some(twopc::VERSION_MISMATCH);
                        }
                        bail!("{proof} failed before the handshake: {err:?}")
                    }
                    Some(other) => bail!("unexpected event before the key share: {other:?}"),
                    None => bail!("session events closed"),
                },
                msg = ws_rx.next() => match msg {
                    Some(Ok(Message::Binary(data))) => {
                        client_message_size(&mut st, data.len(), app.max_body)?;
                        if st.framing11 && !st.req1 {
                            bail!("framing 1.1: a record before request_ok (request 1 precedes the ClientHello)");
                        }
                        buffer_client(&mut client_pending, &data, st.body_len)?;
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => bail!("client left before the handshake"),
                    // Framing "1.1": request 1 comes before the ClientHello,
                    // because the head N commits to names its path and length.
                    Some(Ok(Message::Text(t))) if st.framing11 => {
                        client_message_size(&mut st, t.len(), app.max_body)?;
                        if t.len() > MAX_CONTROL_TEXT {
                            bail!("control message of {} bytes (limit {MAX_CONTROL_TEXT})", t.len());
                        }
                        match serde_json::from_str::<ClientMsg>(&t).map_err(|e| anyhow!("bad control: {e}"))? {
                            ClientMsg::Request { n, kind, model, max_tokens, body_len, suffix, count } => {
                                if !client_pending.is_empty() {
                                    bail!("framing 1.1: a request after the ClientHello");
                                }
                                match request_11(&app, &to_client, &mut st, n, kind.as_deref(), model, max_tokens, body_len, suffix.as_deref(), count) {
                                    Err(e) if e.is::<Refused>() => send_refused(&to_client, &mut st, n, &e),
                                    other => other?,
                                }
                                if st.images_count.is_some() {
                                    log.max_server_bytes = app.offer.endpoints.images.as_ref().map(|e| e.max_response_bytes);
                                }
                            }
                            _ => bail!("framing 1.1: only request 1 may precede the ClientHello"),
                        }
                    }
                    Some(Ok(Message::Text(t))) => {
                        client_message_size(&mut st, t.len(), app.max_body)?;
                        bail!("unexpected control message during 2PC preprocessing")
                    }
                    _ => {}
                },
            }
        }
    }

    // Test hook: a forced failure of this HTTP/2 open, before anything is dialed.
    if st.h2.is_some() && app.h2_guard.forced_failure() {
        app.h2_guard.failed("test hook");
        st.fault = Some("upstream");
        st.code = Some("h2_not_selected");
        bail!("test hook: this HTTP/2 open is forced to fail");
    }

    // The session deadline (`SESSION_TIMEOUT` from the connection) covers
    // dialing the upstream too; releasing the final body record restarts it.
    let deadline_at = session_end;
    st.deadline = Some(deadline_at);
    let deadline = tokio::time::sleep_until(deadline_at);
    tokio::pin!(deadline);
    // A failure to reach the upstream is nobody's protocol error: the error
    // frame says so (`fault`), and the node does not hold the client to it.
    st.fault = Some("upstream");
    st.code = Some("upstream_unreachable");
    let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&app.upstream))
        .await
        .map_err(|_| anyhow!("connecting to {} timed out after {}s", app.upstream, UPSTREAM_CONNECT_TIMEOUT.as_secs()))?
        .with_context(|| format!("connecting to {}", app.upstream))?;
    // Records are written as they are proven, often a small one after another:
    // Nagle's algorithm would hold each back until the previous one is acknowledged.
    let _ = tcp.set_nodelay(true);
    st.fault = None;
    st.code = None;
    st.dialed_at = Some(std::time::Instant::now());
    st.upstream_gauge = Some(Gauge::new(&app.stats.upstream));
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    {
        let evt = evt_tx.clone();
        let budget = budget.clone();
        cleanup.reader = Some(tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match tcp_rx.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = evt.send(Ev::TcpClosed);
                        break;
                    }
                    Ok(n) => {
                        // Wait while the client is behind; the budget is
                        // closed when the session ends.
                        match budget.acquire_many(n as u32).await {
                            Ok(p) => p.forget(),
                            Err(_) => break,
                        }
                        if evt.send(Ev::ServerBytes(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    v2_pump_client(&mut st, &mut log, &mut client_pending, &mut tcp_tx).await?;

        loop {
            if let Some(reason) = st.closing11.take() {
                let _ = to_client.send(Message::Text(serde_json::json!({"type":"closed","reason":reason}).to_string().into()));
                side(&mut st, format!("connection closed: {reason}"));
                break;
            }
            final_record_params(&shared, &to_client, &mut st, &log)?;
            if let Some(h) = st.h2.as_mut() {
                // A framing-"2" connection ends in order (idle, its request
                // limit, a settled error), and its deadline moves with its
                // requests.
                if let Some(reason) = h.closing.take() {
                    let mut closed = serde_json::json!({"type":"closed","reason":reason});
                    if reason == "upstream_closed" && h.client_frames_before_request() {
                        // No request yet, and the close may be the client's
                        // doing (a risky control record, a close right after
                        // a client record): not §12.10 row 5.
                        closed["after_client_frames"] = true.into();
                    }
                    let _ = to_client.send(Message::Text(closed.to_string().into()));
                    side(&mut st, format!("connection closed: {reason}"));
                    break;
                }
                if let Some(d) = st.deadline.filter(|d| *d != deadline.deadline()) {
                    deadline.as_mut().reset(d);
                }
            }
            tokio::select! {
                _ = &mut deadline => {
                    if let Some(h) = st.h2.as_mut().filter(|h| h.idle()) {
                        h.closing = Some("idle");
                        st.deadline = None;
                        deadline.as_mut().reset(tokio::time::Instant::now() + SESSION_TIMEOUT);
                        continue;
                    }
                    if h2_session::closed_early_unsettled(&st) || (st.closed_early11 && st.state != SessionState::Settled) {
                        // No answer was disclosed and proven after the provider's early close.
                        bail!("{}", h2_session::CLOSED_EARLY);
                    }
                    bail!("session time limit ({}s) reached", SESSION_TIMEOUT.as_secs())
                },
                msg = ws_rx.next() => {
                    let Some(Ok(msg)) = msg else { break };
                    match &msg {
                        Message::Text(t) => client_message_size(&mut st, t.len(), app.max_body)?,
                        Message::Binary(b) => client_message_size(&mut st, b.len(), app.max_body)?,
                        _ => {}
                    }
                    match msg {
                        Message::Text(t) => {
                            if t.len() > MAX_CONTROL_TEXT {
                                bail!("control message of {} bytes (limit {MAX_CONTROL_TEXT})", t.len());
                            }
                            let parsed: ClientMsg = match serde_json::from_str(&t) {
                                Ok(p) => p, Err(e) => { return Err(anyhow!("bad control: {e}")); }
                            };
                            if let Err(e) = handle_control(parsed, &app, &shared, &to_client, &mut st, &mut log, &mut tcp_tx).await {
                                warn!("control error: {e}");
                                // Propagate: the outer handler sends an explicit
                                // {type:"error"} frame before closing, so the
                                // client fails fast instead of timing out.
                                return Err(e);
                            }
                            h2_session::pump(&shared, &to_client, &mut st, &log, &mut tcp_tx).await?;
                        }
                    Message::Binary(data) => {
                        if st.sid.is_none() {
                            bail!("TLS bytes before setup");
                        }
                        match st.state {
                            SessionState::Handshake => {
                                buffer_client(&mut client_pending, &data, st.body_len)?;
                                v2_pump_client(&mut st, &mut log, &mut client_pending, &mut tcp_tx).await?;
                            }
                            SessionState::AwaitHead if st.h2.is_some() => bail!("framing 2: a client record before the connection head was written"),
                            SessionState::AwaitHead => buffer_client(&mut st.held_client, &data, st.body_len)?,
                            SessionState::Body if st.h2.is_some() => {
                                h2_session::client_bytes(&mut st, &data)?;
                                h2_session::pump(&shared, &to_client, &mut st, &log, &mut tcp_tx).await?;
                            }
                            // The provider is gone: what the client still sends
                            // of the body goes nowhere.
                            SessionState::Attested | SessionState::Settled if st.closed_early11 => {}
                            SessionState::Body => {
                                if !st.held_client.is_empty() {
                                    // The partial record left over from the head write.
                                    let mut rest = std::mem::take(&mut st.held_client);
                                    rest.append(&mut client_pending);
                                    client_pending = rest;
                                }
                                buffer_client(&mut client_pending, &data, st.body_len)?;
                                relay_body(&mut st, &mut log, &mut client_pending, &mut tcp_tx).await?;
                            }
                            _ => bail!("unexpected client record in state {:?}", st.state),
                        }
                        v2_progress(&app, &shared, &to_client, &mut st, &mut log).await?;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            ev = evt_rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    Ev::ServerBytes(bytes) => {
                        st.answered_at.get_or_insert_with(std::time::Instant::now);
                        let verified = st.handshake.is_some();
                        if let Err(e) = log.server_bytes(&bytes, verified) {
                            if !verified { st.fault = Some("upstream"); }
                            return Err(e);
                        }
                        server_pending.extend_from_slice(&bytes);
                        let (recs, used) = parse_records(&server_pending);
                        for r in recs {
                            if let Some(h) = st.h2.as_mut() { h.server_record(&r)?; }
                            log.server_record(r);
                        }
                        if let Err(e) = log.check_pre_handshake_records(verified) {
                            st.fault = Some("upstream");
                            return Err(e);
                        }
                        if st.h2.as_mut().is_some_and(|h| h.first_response()) {
                            app.h2_guard.opened();
                        }
                        server_pending.drain(..used);
                        if to_client.send(Message::Binary(bytes.into())).is_err() { break; }
                        // Client records held until the provider's first byte
                        // (`handshake_record_step`) go out now, in order.
                        v2_pump_client(&mut st, &mut log, &mut client_pending, &mut tcp_tx).await?;
                        v2_progress(&app, &shared, &to_client, &mut st, &mut log).await?;
                    }
                    Ev::KeyShare(p) => {
                        if st.joint.is_some() { bail!("unexpected key share"); }
                        st.joint = Some(p);
                        side(&mut st, "2pc key share ready".into());
                        v2_pump_client(&mut st, &mut log, &mut client_pending, &mut tcp_tx).await?;
                        v2_progress(&app, &shared, &to_client, &mut st, &mut log).await?;
                    }
                    Ev::Hs(s) => {
                        if st.hs_secrets.is_some() { bail!("unexpected handshake secrets"); }
                        st.hs_secrets = Some(s);
                        v2_progress(&app, &shared, &to_client, &mut st, &mut log).await?;
                    }
                    Ev::Ap(ap) => {
                        if st.ap.is_some() { bail!("unexpected 2PC application output"); }
                        let mut kiv = Zeroizing::new(ap.k0.to_vec());
                        kiv.extend_from_slice(&ap.iv0[..]);
                        *shared.k0_iv0.lock().unwrap() = Some(kiv);
                        st.ap = Some(ap);
                        v2_progress(&app, &shared, &to_client, &mut st, &mut log).await?;
                    }
                    Ev::TcpClosed if st.h2.is_some() => {
                        st.upstream_gauge = None;
                        info!("upstream closed the connection");
                        // A failed open (§2.1, `H2Guard`): not a byte in
                        // answer to the canonical ClientHello, or the provider
                        // closing on the connection head alone.
                        let why = if unanswered_close(&mut st, &log) {
                            Some("the provider closed without answering the ClientHello")
                        } else if st.h2.as_ref().is_some_and(|h| h.open_failed()) {
                            Some("the provider closed on the connection head")
                        } else {
                            None
                        };
                        if let Some(why) = why {
                            app.h2_guard.failed(why);
                            st.fault = Some("upstream");
                        }
                        if st.state != SessionState::Body {
                            bail!("the provider closed the connection during the handshake");
                        }
                        h2_session::tcp_closed(&mut st, &to_client)?;
                    }
                    Ev::TcpClosed => {
                        st.upstream_gauge = None;
                        info!("upstream closed the connection");
                        // Before the final body record was released the upstream
                        // never had a complete request: end the session here, so
                        // the node releases the reservation. Letting it go on
                        // would let a later π_WIN send `body_released` for a
                        // record that can no longer be written, and the node
                        // would charge the full reservation for nothing.
                        if !st.released {
                            // A provider that closed without a byte in answer
                            // to the canonical ClientHello (nothing else of the
                            // client's reached it, `handshake_record_step`):
                            // no client can cause that, as for framing "2"
                            // (`H2Guard` row 1), so the error frame says so and
                            // the node releases what the connection holds.
                            unanswered_close(&mut st, &log);
                            // Tell the node how much the upstream sent after
                            // the credential record (logged only: bytes alone
                            // settle nothing, §5.4.2). Bytes before the head
                            // (session tickets) do not count.
                            let response_bytes = st
                                .recv_at_head
                                .map_or(0, |at| log.recv_len.saturating_sub(at));
                            let mut msg = serde_json::json!({"type":"upstream_closed_early","n":1,"response_bytes":response_bytes});
                            let client = h2_session::stalled(st.last_write, std::time::Instant::now(), EARLY_ANSWER_WINDOW);
                            if client {
                                // The client sent nothing of the request for
                                // the window before the provider closed: its
                                // answer may be to the stall (a body timeout),
                                // and the node settles an abandoned request.
                                msg["client_caused"] = true.into();
                            }
                            let _ = to_client.send(Message::Text(msg.to_string().into()));
                            side(&mut st, format!("upstream closed early; {response_bytes} response bytes after the credential record, client_caused={client}"));
                            // The response bytes alone settle nothing: they may
                            // be a TLS alert for a record the client corrupted.
                            // The provider's error head can, once the client
                            // discloses it (π_C3S, head mode): the session is
                            // attested and waits for it. Without one (or with
                            // no response byte, or a close the client may have
                            // caused) the request ends as an abandoned one.
                            if response_bytes == 0 || client || st.state != SessionState::Body || st.handshake.is_none() {
                                bail!("{}", h2_session::CLOSED_EARLY);
                            }
                            st.closed_early11 = true;
                            st.held = None;
                            let grace = tokio::time::Instant::now() + h2_session::REFUSAL_GRACE;
                            st.deadline = Some(grace);
                            deadline.as_mut().reset(grace);
                        }
                        let mut att_chain: Option<String> = None;
                        if let (Some(sid), Some(hs)) = (st.sid.as_ref(), st.handshake.as_ref()) {
                            let a = serde_json::json!({
                                "sid": sid,
                                "http": "1.1",
                                "n": 1,
                                "cert_chain_hash": hex::encode(hs.cert_chain_hash),
                                "th_sh": hex::encode(hs.th_sh),
                                "th_sf": hex::encode(hs.th_sf),
                                "sha256_sent": hex::encode(st.sent.hash()),
                                "sha256_recv": hex::encode(log.recv.hash()),
                                "client_records": log.client_app_records,
                                "server_records": log.server_records,
                                "c_commit": st.c_commit.map(hex::encode),
                                "time": now_unix(),
                            });
                            let sig = app.signer.sign(a.to_string().as_bytes());
                            let _ = to_client.send(Message::Text(
                                serde_json::json!({"type":"attestation","n":1,"a":a,"sig":hex::encode(sig.to_bytes())}).to_string().into(),
                            ));
                            st.attestation = Some(a.clone());
                            att_chain = Some(hex::encode(hs.cert_chain_hash));
                            write_attestation(&st.run_dir, &a);
                            st.state = SessionState::Attested;
                        }
                        if let Some(c) = att_chain {
                            side(&mut st, format!("attestation cert_chain_hash={c}"));
                        }
                    }
                    Ev::ZkDone { proof, ok, err, params: proven } => {
                        info!(proof, ok, ?err, "zk result");
                        side(&mut st, format!("zk proof={} ok={} err={:?}", proof, ok, err));
                        if st.closed_early11 && proof == "pi_win" {
                            // The final body record has nowhere to go.
                            continue;
                        }
                        if !ok {
                            // Nothing can change a settled session: a late
                            // failure (a proof connection dropping) only ends
                            // that connection.
                            if st.state == SessionState::Settled {
                                continue;
                            }
                            if err.as_deref().is_some_and(|e| e.contains(twopc::VERSION_MISMATCH)) {
                                st.code = Some(twopc::VERSION_MISMATCH);
                            }
                            bail!("proof {proof} failed: {err:?}");
                        }
                        if st.h2.is_some() && matches!(proof.as_str(), "pi_win" | "pi_c3s") {
                            h2_session::proof_done(&app, &shared, &to_client, &mut st, &log, &mut tcp_tx, &proof, proven.as_ref()).await?;
                            run_deferred(&app, &shared, &to_client, &mut st, &mut log, &mut tcp_tx).await?;
                            continue;
                        }
                        match proof.as_str() {
                            "pi_nk" => {
                                // π_NK ran to completion on the session's own
                                // stored parameters. N is the prover and learns
                                // no verdict: the client's `release_head` is the
                                // acceptance, and both are needed for the write.
                                let same = same_params(proven.as_ref(), shared.params.lock().unwrap().get(proof.as_str()));
                                if same {
                                    st.head_proof_ok = true;
                                    write_head(&mut st, &mut log, &to_client, &mut tcp_tx).await?;
                                }
                            }
                            "pi_win" => {
                                // Framing "1.1": the final record is the
                                // pinned suffix; release it.
                                if !same_params(proven.as_ref(), shared.params.lock().unwrap().get(proof.as_str())) {
                                    bail!("π_WIN parameters changed after the proof started");
                                }
                                if st.released {
                                    bail!("π_WIN verified with nothing waiting for it");
                                }
                                if release_final_record(&mut st, &to_client, &mut tcp_tx).await? {
                                    let deadline_at = tokio::time::Instant::now() + SESSION_TIMEOUT;
                                    st.deadline = Some(deadline_at);
                                    deadline.as_mut().reset(deadline_at);
                                }
                            }
                            "pi_c3s" => {
                                if st.state == SessionState::Settled {
                                    continue;
                                }
                                if !st.released && !st.closed_early11 {
                                    bail!("π_C3S before the request was released: the suffix (model, caps) is not proven");
                                }
                                let same = same_params(proven.as_ref(), shared.params.lock().unwrap().get(proof.as_str()));
                                if !same {
                                    bail!("π_C3S parameters changed after the proof started");
                                }
                                if st.usage.is_some() {
                                    emit_settlement(&app, &mut st, &to_client);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    Ok(())
    })
    .catch_unwind()
    .await
    // A bug that panics ends the session like an error: the client still gets
    // its error frame, the log is written, and `cleanup` runs.
    .unwrap_or_else(|_| Err(anyhow!(INTERNAL_ERROR)));

    if let Err(e) = &result {
        // Send an explicit error frame so the client fails fast instead of
        // waiting out its protocol timeout (the timeout remains the backstop).
        // `fault` is set when the cause is not the client: the upstream could
        // not be reached ("upstream"), or this sidecar failed ("node").
        let mut frame = serde_json::json!({"type":"error","reason":e.to_string()});
        if let Some(fault) = st.fault.or((e.to_string() == INTERNAL_ERROR).then_some("node")) {
            frame["fault"] = fault.into();
        }
        if let Some(code) = st.code {
            frame["code"] = code.into();
        }
        if let Some(status) = st.status {
            frame["status"] = status.into();
        }
        let _ = to_client.send(Message::Text(frame.to_string().into()));
    }
    if let Some(dir) = &st.run_dir {
        // Keep a record only of sessions that wrote a credential record: the rest
        // (abandoned armed sessions, failed setups) would pile up unbounded.
        // Kept records expire after `--runs-keep-hours` (prune_runs).
        if matches!(st.state, SessionState::Handshake | SessionState::AwaitHead) || app.runs_keep.is_zero() {
            remove_run(dir);
        } else {
            write_run_file(dir, "sidecar.jsonl", (st.side_log.join("\n") + "\n").as_bytes());
        }
    }
    drop(cleanup);
    // Close the outbound queue so the sender task drains and flushes any last
    // frame (e.g. the explicit {type:"error"} abort) before the socket goes.
    drop(to_client);
    let mut send_task = send_task;
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut send_task).await.is_err() {
        // The client reads nothing: do not leave the task (and up to the
        // whole client budget of bytes) behind.
        send_task.abort();
    }
    // A session that ends in an error often ends while the client is still
    // sending (its body records, when the first one was refused). Closing the
    // socket over unread data resets the connection, and a reset can destroy
    // the `error` frame before the client has read it: the client would then
    // see a socket error instead of the reason. So read what the client still
    // sends, and drop it, until it closes or a moment has passed.
    if result.is_err() {
        let _ = tokio::time::timeout(ERROR_LINGER, async {
            while let Some(Ok(m)) = ws_rx.next().await {
                if matches!(m, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
    }
    result
}

/// How long a session that ended in an error keeps reading (and dropping)
/// what the client sends, so that its `error` frame arrives.
const ERROR_LINGER: std::time::Duration = std::time::Duration::from_secs(2);

/// The reason of a session that ended in a panic.
const INTERNAL_ERROR: &str = "internal error in the session";

/// Releases what a session holds however its task ends (error, panic or
/// cancellation): the upstream reader (which may be parked on a read while
/// the upstream idles, or on the client budget) with its socket, and the
/// session's entry in the table, so `/zk` stops admitting it.
struct SessionCleanup {
    app: Arc<AppState>,
    shared: Arc<SessionShared>,
    budget: Arc<tokio::sync::Semaphore>,
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        self.budget.close();
        if let Some(reader) = self.reader.take() {
            reader.abort();
        }
        let mut sessions = self.app.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, s| !Arc::ptr_eq(s, &self.shared));
    }
}

/// Per-session mutable state kept inside the handler task.
#[derive(Default)]
struct Session {
    state: SessionState,
    /// The session deadline (set when the upstream is dialed); upstream
    /// writes end by it too.
    deadline: Option<tokio::time::Instant>,
    twopc_tx: Option<mpsc::UnboundedSender<TwoPcCmd>>,
    joint: Option<[u8; 65]>,
    ch_checked: bool,
    /// The checked ClientHello was relayed to the upstream.
    ch_sent: bool,
    /// The client's ChangeCipherSpec was relayed (at most one).
    ccs_sent: bool,
    /// Client handshake records relayed after the ClientHello (CCS, Finished).
    post_hello_records: u8,
    /// The ClientHello and ServerHello messages, once both are in the logs.
    hellos: Option<(Vec<u8>, Vec<u8>)>,
    /// (server records, client handshake bytes) when the hellos, and the
    /// server flight's th_SF, were last looked for and not found.
    hellos_tried_at: Option<(usize, usize)>,
    th_sf_tried_at: Option<(usize, usize)>,
    /// When the TCP connection to the provider was up (the ClientHello is
    /// written right after).
    dialed_at: Option<std::time::Instant>,
    /// When the provider's first byte arrived (`H2_HEAD_PROMPT`).
    answered_at: Option<std::time::Instant>,
    hs_cmd_sent: bool,
    /// The transcript hash through the server Finished fed to the 2PC
    /// application phase (the keys of the credential record derive from it).
    app_th_sf: Option<[u8; 32]>,
    ap: Option<Box<ApN>>,
    /// Client bytes after its Finished, held until the head is written.
    held_client: Vec<u8>,
    /// The KeyUpdate record N writes after the credential record.
    ku_record: Option<Vec<u8>>,
    /// π_NK ran to completion on the session's stored parameters. Not a
    /// verdict (N is the prover and never learns the client's); the client's
    /// `release_head` is its acceptance.
    head_proof_ok: bool,
    /// The client asked for the credential record (`release_head`):
    /// the KeyUpdate record to write right after it.
    head_release: Option<Vec<u8>>,
    sid: Option<String>,
    body_len: usize,
    head_len: usize,
    assembled: Option<Assembled>,
    c_commit: Option<[u8; 32]>,
    handshake: Option<HandshakeInfo>,
    hs_secrets: Option<HsSecrets>,
    /// Upstream bytes received when the credential record was written: what
    /// arrives after it (before the body is complete) is the provider's
    /// early answer, not its post-handshake tickets.
    recv_at_head: Option<usize>,
    /// Framing "1.1": when N last wrote the head or a body record to the
    /// upstream (`EARLY_ANSWER_WINDOW`).
    last_write: Option<std::time::Instant>,
    /// Framing "1.1": a write to the upstream failed (`write_record`), so
    /// nothing more is written; its close is about to be read.
    write_dead: bool,
    /// The record completing the body, withheld from the upstream until π_WIN.
    held: Option<Vec<u8>>,
    /// SHA-256 of every byte written to the upstream (for the attestation).
    sent: cu_crypto::transcript::Transcript,
    /// Setup values the suffix must pin.
    model: String,
    max_tokens: u64,
    /// `Some(count)` for an image session, `None` for chat.
    images_count: Option<u64>,
    /// The suffix the final body record must end with (rendered at setup).
    suffix: String,
    /// The request head template for this session's kind.
    head_template: String,
    accepted: bool,
    /// Body (epoch 1) accounting: records and content bytes relayed.
    body_records: usize,
    body_bytes: usize,
    win_requested: bool,
    released: bool,
    disclosed: bool,
    /// Framing "1.1": the provider closed before the final body record was
    /// written, after it had sent response bytes, and the close was not
    /// marked as possibly the client's doing. The session waits
    /// `h2_session::REFUSAL_GRACE` for the one answer that can settle the
    /// request: a disclosed error head (`disclose_head`).
    closed_early11: bool,
    attestation: Option<serde_json::Value>,
    usage: Option<serde_json::Value>,
    run_dir: Option<std::path::PathBuf>,
    side_log: Vec<String>,
    /// `Some` for a framing-"2" connection.
    h2: Option<Box<h2_session::H2>>,
    /// A framing-"1.1" connection, and whether its one request was accepted
    /// (`request_ok`; it precedes the ClientHello).
    framing11: bool,
    req1: bool,
    /// Framing "1.1": set to end the connection in order (`closed`).
    closing11: Option<&'static str>,
    /// The machine-readable `code` of the error frame, when the failure has one.
    code: Option<&'static str>,
    /// The error frame's HTTP-like `status`, when the failure has one.
    status: Option<u16>,
    /// Held while the session has a provider connection (`GET /healthz`).
    upstream_gauge: Option<Gauge>,
    /// Set while a failure would not be the client's doing (reaching the
    /// upstream): the error frame then carries it as `fault`.
    fault: Option<&'static str>,
    /// Framing "2": a `disclose_head`, `disclose_reset` or `accept` that
    /// arrived while a π_WIN on the client's records was still in flight
    /// here. The client may learn that proof's verdict before this session
    /// does (the verifier answers the prover first), so its disclosure can
    /// overtake the proof's result; it is handled once the proof is done.
    deferred: Option<ClientMsg>,
}

fn side(st: &mut Session, ev: String) {
    st.side_log
        .push(serde_json::json!({"t": now_unix(), "ev": ev}).to_string());
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A request the sidecar does not serve, refused before any of its records
/// were sent: answered with `request_refused`, and the connection stays.
#[derive(Debug)]
pub(crate) struct Refused(pub(crate) String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

macro_rules! refuse {
    ($($arg:tt)*) => { return Err(Refused(format!($($arg)*)).into()) };
}
pub(crate) use refuse;

fn send_refused(to_client: &mpsc::UnboundedSender<Message>, st: &mut Session, n: u32, e: &anyhow::Error) {
    let reason = e.to_string();
    side(st, format!("request n={n} refused: {reason}"));
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"request_refused","n":n,"status":400,"reason":reason}).to_string().into(),
    ));
}

/// The connection's first frame. Validated and bound to a sid before the
/// sidecar opens any connection to the upstream. It names no request.
fn handle_setup(
    msg: ClientMsg,
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
) -> Result<()> {
    let ClientMsg::Setup { v, nonce_c, http, escrow_e, escrow, armed, model, max_tokens, len, body_len, kind, suffix, count, variant } = msg else {
        bail!("expected a setup frame");
    };
    if st.sid.is_some() || st.state != SessionState::Handshake {
        bail!("duplicate setup");
    }
    if v.as_ref().and_then(|v| v.as_u64()) != Some(3) {
        st.code = Some("upgrade_required");
        bail!("upgrade_required: this sidecar speaks routstr-confidential v3 (setup.v must be 3)");
    }
    if [&model, &max_tokens, &len, &body_len, &kind, &suffix, &count, &variant].iter().any(|x| x.is_some()) {
        bail!("a setup names no kind, model, max_tokens, variant, count, length or suffix: they belong to its requests");
    }
    let framing = match http.as_ref().and_then(|h| h.as_str()) {
        Some("2") => "2",
        Some("1.1") => "1.1",
        _ => bail!("setup.http must be \"2\" or \"1.1\""),
    };
    if !app.offer.http.iter().any(|h| h == framing) {
        bail!("this sidecar does not offer framing {framing:?}");
    }
    if framing == "2" {
        if app.h2_guard.withdrawn() {
            st.fault = Some("upstream");
            st.code = Some("h2_withdrawn");
            bail!("framing \"2\" is withdrawn: the provider's HTTP/2 connections failed; use \"1.1\"");
        }
        return h2_session::handle_setup(app, shared, to_client, st, &nonce_c, escrow.as_deref(), escrow_e, armed);
    }
    let (sid, nonce_n) = session_id(&nonce_c, escrow.as_deref(), escrow_e)?;
    st.sid = Some(sid.clone());
    st.framing11 = true;
    st.run_dir = Some(init_run_dir(app, &sid)?);
    app.sessions.lock().unwrap().insert(sid.clone(), shared.clone());
    side(st, format!("setup sid={sid} http=1.1 armed={armed} node_settles={}", app.node_settles));
    let _ = to_client.send(Message::Text(
        serde_json::json!({
            "type":"ready","v":3,"http":"1.1","sid":sid,"nonce_n":hex::encode(nonce_n),
            "pubkey":app.offer.notary_pubkey,"armed":armed,
        })
        .to_string()
        .into(),
    ));
    Ok(())
}

/// Framing "1.1": `request` 1, before the ClientHello. Its terms fix the
/// head N will write (path, `Content-Length`) and the suffix the final body
/// record must be.
#[allow(clippy::too_many_arguments)]
fn request_11(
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
    if st.req1 {
        bail!("framing 1.1 carries exactly one request");
    }
    if n != 1 {
        bail!("request number {n}, expected 1");
    }
    let images = match kind {
        None | Some("chat") => false,
        Some("images") => true,
        Some(other) => refuse!("unknown request kind {other:?}"),
    };
    // The operator's optional allowlist (empty = all; the node applies the same list).
    if !app.offer.model_allowlist.is_empty() && !app.offer.model_allowlist.contains(&model) {
        refuse!("model {model:?} is not in the offer's model_allowlist");
    }
    let (canonical, template, images_count) = if images {
        let Some(ep) = app.offer.endpoints.images.as_ref() else { refuse!("this sidecar offers no images endpoint") };
        if model.is_empty() || max_tokens != 0 {
            refuse!("an image request needs a model and no max_tokens");
        }
        let Some(suffix) = suffix else { refuse!("an image request needs the node's suffix") };
        let c = ep.check_suffix(&model, suffix).map_err(|e| Refused(e.to_string()))?;
        if count.is_some_and(|x| x != c) {
            refuse!("request count {count:?} differs from the suffix's count {c}");
        }
        (suffix.to_string(), ep.head_template.clone(), Some(c))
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
        (canonical, app.offer.head_template.clone(), None)
    };
    if body_len <= canonical.len() || body_len > app.max_body {
        refuse!("declared body length {body_len} outside {}..={}", canonical.len() + 1, app.max_body);
    }
    let (head, _) = placeholder_head(&template, app.key.len(), body_len)?;
    st.req1 = true;
    st.body_len = body_len;
    st.model = model.clone();
    st.max_tokens = max_tokens;
    st.images_count = images_count;
    st.suffix = canonical.clone();
    st.head_template = template;
    st.head_len = head.len();
    side(st, format!("request n=1 model={model} body_len={body_len} max_tokens={max_tokens} images={images_count:?}"));
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"request_ok","sid":st.sid,"n":1,"suffix":canonical,"head_len":head.len()}).to_string().into(),
    ));
    Ok(())
}

/// Framing "1.1": once the final body record (the pinned suffix, alone) is
/// held, fix the parameters of its π_WIN (one window: the whole record) and
/// send them. The client proves; `ZkDone` releases the record.
fn final_record_params(
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
) -> Result<()> {
    if !st.framing11 || st.win_requested || st.held.is_none() {
        return Ok(());
    }
    let last = log.client_app_last.as_ref().ok_or_else(|| anyhow!("no body record"))?;
    // Epoch-1 sequence of the final body record (the body starts at 0).
    let seq = (st.body_records - 1) as u64;
    let ap = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?;
    let windows = h2::windows_for(seq, &last.payload, st.suffix.as_bytes(), &[])?;
    if windows.len() != 1 {
        bail!("the final body record is not the pinned suffix alone");
    }
    let p = zkbench::statements::PiWin { anchor: ap.h1, key_updates: 0, windows };
    zkbench::statements::check_pi_win(&p).context("the final body record exceeds one π_WIN")?;
    let params = Params::PiWin(p);
    shared.set_params("pi_win", params.clone());
    st.win_requested = true;
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"zk_params","proof":"pi_win","purpose":"records","first_seq":seq,"count":1,"params":params}).to_string().into(),
    ));
    Ok(())
}

/// A fresh node nonce and the session id it gives with the client's:
/// SPEC §5.1, sid = SHA256(nonce_C ‖ nonce_N ‖ SHA256(cashu_token)). Without
/// a token (prototype / armed session before claim) the placeholder
/// preserves the same shape.
fn session_id(nonce_c: &str, escrow: Option<&str>, escrow_e: u64) -> Result<(String, [u8; 32])> {
    let nonce_c = hex::decode(nonce_c).ok().filter(|n| n.len() == 32).ok_or_else(|| anyhow!("nonce_c must be 32 bytes of hex"))?;
    let nonce_n = os_random_32();
    let mut h = nonce_c;
    h.extend_from_slice(&nonce_n);
    match escrow {
        Some(token) => h.extend_from_slice(&cu_crypto::transcript::hash(token.as_bytes())),
        None => {
            let mut esc = b"stub-cashu".to_vec();
            esc.extend_from_slice(&escrow_e.to_be_bytes());
            h.extend_from_slice(&cu_crypto::transcript::hash(&esc));
        }
    }
    Ok((hex::encode(cu_crypto::transcript::hash(&h)), nonce_n))
}

#[allow(clippy::too_many_arguments)]
/// A disclosure deferred while the client records' π_WIN was in flight
/// (`Session::deferred`), handled once no such proof is.
async fn run_deferred(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &mut RelayLog,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    if h2_session::records_proof_in_flight(st) {
        return Ok(());
    }
    if matches!(st.deferred, Some(ClientMsg::Accept { .. } | ClientMsg::DiscloseHead { .. }))
        && h2_session::prove_rest_first(shared, to_client, st)?
    {
        return Ok(());
    }
    let Some(msg) = st.deferred.take() else { return Ok(()) };
    handle_control(msg, app, shared, to_client, st, log, tcp_tx).await?;
    h2_session::pump(shared, to_client, st, log, tcp_tx).await
}

async fn handle_control(
    msg: ClientMsg,
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &mut RelayLog,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    let send = |v: serde_json::Value| {
        let _ = to_client.send(Message::Text(v.to_string().into()));
    };

    if matches!(msg, ClientMsg::DiscloseHead { .. } | ClientMsg::DiscloseReset { .. } | ClientMsg::Accept { .. })
        && h2_session::records_proof_in_flight(st)
    {
        if st.deferred.is_some() {
            bail!("a second disclosure while one waits for the client records' proof");
        }
        st.deferred = Some(msg);
        return Ok(());
    }
    match msg {
        // Handled once, before the upstream connection exists (handle_setup).
        ClientMsg::Setup { .. } => bail!("duplicate setup"),
        ClientMsg::Request { n, kind, model, max_tokens, body_len, suffix, count } => {
            if st.h2.is_none() {
                bail!("framing 1.1 carries one request, sent before the ClientHello");
            }
            match h2_session::on_request(app, to_client, st, n, kind.as_deref(), model, max_tokens, body_len, suffix.as_deref(), count) {
                Err(e) if e.is::<Refused>() => send_refused(to_client, st, n, &e),
                other => other?,
            }
        }
        ClientMsg::Ctl { frame } => h2_session::on_ctl(st, &frame)?,
        ClientMsg::SettingsSeen { header_table_size } => h2_session::on_settings_seen(app, st, header_table_size)?,
        ClientMsg::Release { n, upto } => h2_session::on_release(st, n, upto)?,
        ClientMsg::DiscloseHead { n, record, r, key_updates, epoch_start, tail_lens, skip, trailing } if st.h2.is_some() => {
            if !tail_lens.is_empty() || skip != 0 || trailing.is_some() {
                bail!("framing 2: an error head names its server record (no tail_lens, skip or trailing)");
            }
            let record = record.ok_or_else(|| anyhow!("framing 2: disclose_head names the server record of the head"))?;
            h2_session::on_disclose_head(app, shared, to_client, st, log, n, record, &r, key_updates, epoch_start)?;
        }
        ClientMsg::DiscloseReset { n, record, r, key_updates, epoch_start } => {
            if st.h2.is_none() {
                bail!("framing 1.1: no disclose_reset (the provider closes the connection after its answer)");
            }
            h2_session::on_disclose_reset(app, shared, to_client, st, log, n, record, &r, key_updates, epoch_start)?;
        }
        ClientMsg::Disclose { r, tail_lens, skip, key_updates, epoch_start, trailing, n, server_records } if st.h2.is_some() => {
            h2_session::on_disclose(app, shared, to_client, st, log, n, &r, &tail_lens, skip, key_updates, epoch_start, trailing, server_records)?;
        }
        ClientMsg::Accept { n, server_records } if st.h2.is_some() => {
            h2_session::on_accept(app, st, to_client, log, n, server_records)?;
        }
        ClientMsg::ReleaseHead {} => {
            if st.state != SessionState::AwaitHead || st.head_release.is_some() {
                bail!("release_head out of order");
            }
            if st.assembled.is_none() {
                bail!("credential record not assembled");
            }
            st.head_release = Some(st.ku_record.clone().ok_or_else(|| anyhow!("no KeyUpdate record"))?);
            write_head(st, log, to_client, tcp_tx).await?;
        }
        ClientMsg::Accept { n, .. } => {
            if n != Some(1) {
                bail!("accept names no request in flight");
            }
            let Some(count) = st.images_count else { bail!("accept is for image requests only") };
            if st.state != SessionState::Attested || st.disclosed || st.accepted || !st.released {
                bail!("accept out of order or repeated");
            }
            st.accepted = true;
            st.usage = Some(serde_json::json!({"flat": true, "kind": "images", "count": count, "model": st.model}));
            side(st, format!("accepted: flat charge for {count} image(s)"));
            emit_settlement(app, st, to_client);
        }
        ClientMsg::DiscloseHead { n, record, r, key_updates, epoch_start, tail_lens, skip, trailing } => {
            if n != 1 || record.is_some() {
                bail!("framing 1.1: disclose_head names request 1 and no record index");
            }
            disclose_11(app, shared, to_client, st, log, &r, &tail_lens, skip, key_updates, epoch_start, trailing, true)?;
        }
        ClientMsg::Disclose { r, tail_lens, skip, key_updates, epoch_start, trailing, n, server_records } => {
            if n != Some(1) || server_records.is_some() {
                bail!("framing 1.1: disclose names request 1 and no server_records");
            }
            disclose_11(app, shared, to_client, st, log, &r, &tail_lens, skip, key_updates, epoch_start, trailing, false)?;
        }
    }
    Ok(())
}

/// Framing "1.1": the disclosure after the provider closed. `head` = an
/// error head (`disclose_head`), else the usage tail (`disclose`).
#[allow(clippy::too_many_arguments)]
fn disclose_11(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &RelayLog,
    r: &str,
    tail_lens: &[usize],
    skip: usize,
    key_updates: u32,
    epoch_start: usize,
    trailing: Option<usize>,
    head: bool,
) -> Result<()> {
    let _ = app;
    let send = |v: serde_json::Value| {
        let _ = to_client.send(Message::Text(v.to_string().into()));
    };
    {
        {
            // Only once, and only after the upstream closed: the anchor is the
            // end of the final transcript.
            if st.state != SessionState::Attested || st.disclosed || st.accepted {
                bail!("disclose out of order or repeated");
            }
            st.disclosed = true;
            // Bound the verifier's work: π_C3S decrypts every covered record in
            // the circuit. An honest disclosure is the last one or two records
            // (usage event) or a short error head plus its body in `skip`.
            if tail_lens.len() > MAX_DISCLOSE_RECORDS {
                bail!("disclosure covers {} records (limit {MAX_DISCLOSE_RECORDS})", tail_lens.len());
            }
            if r.len() > 2 * MAX_DISCLOSE_R {
                bail!("disclosed R is too long");
            }
            if skip > MAX_DISCLOSE_NEED {
                bail!("skip {skip} exceeds {MAX_DISCLOSE_NEED}");
            }
            if key_updates > zkbench::statements::MAX_SERVER_KEY_UPDATES {
                bail!("{key_updates} server KeyUpdates (limit {})", zkbench::statements::MAX_SERVER_KEY_UPDATES);
            }
            if (key_updates == 0) != (epoch_start == 0) {
                bail!("epoch_start {epoch_start} does not fit {key_updates} server KeyUpdates");
            }
            // `epoch_start` counts records after the handshake flight: bounded
            // by those received (client-supplied, so checked; again below).
            if let Some(info) = st.handshake.as_ref() {
                h2_session::epoch_floor(key_updates, info.server_handshake_records, epoch_start, log.server_app_records)?;
            }
            let r = hex::decode(r)?;
            check_disclosure_size(r.len(), skip)?;
            // Either the terminal usage event of a successful stream (anchored
            // at the end of the transcript), or, for an upstream error, only the
            // response head: its status decides the charge, the body stays
            // private (it sits in the `skip` bytes after the head).
            let error_head = r.starts_with(b"HTTP/1.");
            if error_head != head {
                bail!("an error head is disclosed with disclose_head, a usage tail with disclose");
            }
            if st.closed_early11 && !error_head {
                bail!("the provider closed before the request was complete: only its error head can be disclosed");
            }
            if st.images_count.is_some() && !error_head {
                bail!("an image session discloses only an error head (a success is accepted)");
            }
            let usage = if error_head {
                validate_error_head(&r)?
            } else {
                if skip != 0 {
                    bail!("a usage disclosure must end the transcript (skip = {skip})");
                }
                let usage = validate_r(&r)?;
                // π_WIN already proved the model the request names. The
                // provider may report it under another spelling (an alias, a
                // canonical id, a case change): that is logged and handed to
                // the node, which settles at the pinned model.
                let umodel = usage.get("model").and_then(|m| m.as_str()).unwrap_or("");
                if umodel != st.model {
                    warn!(reported = umodel, pinned = %st.model, "usage event model differs from the pinned model");
                    let note = format!("usage event model {umodel:?} differs from pinned model {:?}", st.model);
                    side(st, note);
                }
                usage
            };
            st.usage = Some(usage);
            let info = st.handshake.as_ref().ok_or_else(|| anyhow!("no handshake"))?;
            h2_session::epoch_floor(key_updates, info.server_handshake_records, epoch_start, log.server_app_records)?;
            let chosen = log.covered_records(info.server_handshake_records, tail_lens, trailing)?;
            // Covered records are in the last epoch: sequence numbers restart
            // at its first record. (A wrong claim only makes the proof fail:
            // the records then decrypt to noise under the derived key.)
            if chosen.first().is_some_and(|(idx, _)| *idx < epoch_start) {
                bail!("covered records start before the claimed key epoch");
            }
            let total: usize = chosen
                .iter()
                .map(|(_, rec)| rec.payload.len().saturating_sub(16 + 1))
                .sum();
            let need = r.len().checked_add(skip).ok_or_else(|| anyhow!("skip overflow"))?;
            if total < need {
                bail!("disclosed records ({total}) do not cover R + skip ({need})");
            }
            // An error head is the start of the response: it begins the first
            // covered record, and the records after it hold only its body.
            if error_head && total != need {
                bail!("an error head must start the first covered record ({total} content bytes, R + skip {need})");
            }
            // The proof decrypts the first covered record only from the
            // last block boundary that still covers R + skip, so its cost
            // follows the disclosure, not the size of the provider's records.
            // The proof decrypts at least one content byte of every covered
            // record: an empty one cannot be proven.
            if chosen.iter().any(|(_, rec)| rec.payload.len() < 16 + 2) {
                bail!("a covered record has no content");
            }
            let first_content = chosen.first().map(|(_, rec)| rec.payload.len().saturating_sub(16 + 1)).unwrap_or(0);
            let first_off = first_tail_offset(first_content, total - first_content, need);
            let records: Vec<zkbench::statements::TailRecord> = chosen
                .iter()
                .enumerate()
                .map(|(i, (idx, rec))| {
                    let off = if i == 0 { first_off } else { 0 };
                    zkbench::statements::TailRecord {
                        seq: (*idx - epoch_start) as u64,
                        ct: rec.payload[off..rec.payload.len() - 16].to_vec(),
                        off,
                    }
                })
                .collect();
            check_c3s_records(&records)?;
            info!(
                seqs = ?records.iter().map(|x| x.seq).collect::<Vec<_>>(),
                lens = ?records.iter().map(|x| x.ct.len()).collect::<Vec<_>>(),
                r_len = r.len(),
                "pi_c3s records"
            );
            let ap = st.ap.as_ref().ok_or_else(|| anyhow!("no 2PC output"))?;
            let params = Params::PiC3S(zkbench::statements::PiC3S { h2: ap.h2, records, expected: r, skip, key_updates });
            shared.set_params("pi_c3s", params.clone());
            let mut msg = serde_json::json!({"type":"zk_params","proof":"pi_c3s","n":1,"params":params});
            if head {
                msg["purpose"] = "error_head".into();
            }
            send(msg);
        }
    }
    Ok(())
}

/// R and `skip` within what a usage proof can cover: R at most
/// `MAX_DISCLOSE_R`, and R + skip at most `MAX_DISCLOSE_NEED`, which always
/// fits the proof's ciphertext limit with the minimal tail.
fn check_disclosure_size(r_len: usize, skip: usize) -> Result<()> {
    if r_len > MAX_DISCLOSE_R {
        bail!("disclosed R is {r_len} bytes (limit {MAX_DISCLOSE_R})");
    }
    let need = r_len.checked_add(skip).ok_or_else(|| anyhow!("skip overflow"))?;
    if need > MAX_DISCLOSE_NEED {
        bail!("disclosed R + skip is {need} bytes (limit {MAX_DISCLOSE_NEED}): the usage proof cannot cover it");
    }
    Ok(())
}

/// The covered records within the usage proof's limits (count, and summed
/// ciphertext bytes), so the node never sends parameters that cannot be proven.
fn check_c3s_records(records: &[zkbench::statements::TailRecord]) -> Result<()> {
    use zkbench::statements::{MAX_C3S_BYTES, MAX_C3S_RECORDS};
    if records.len() > MAX_C3S_RECORDS {
        bail!("disclosure covers {} records (limit {MAX_C3S_RECORDS})", records.len());
    }
    let total = records.iter().try_fold(0usize, |acc, r| acc.checked_add(r.ct.len()));
    if total.is_none_or(|t| t > MAX_C3S_BYTES) {
        bail!("the covered records exceed {MAX_C3S_BYTES} ciphertext bytes: the usage proof cannot cover them");
    }
    Ok(())
}

/// The block-aligned offset into the first covered record (`first_content`
/// content bytes; the later ones hold `rest`) from which the usage proof
/// decrypts it: the last block boundary that still covers `need` bytes, and
/// never past its last content byte, which the proof always decrypts (also
/// when the later records alone cover `need`).
fn first_tail_offset(first_content: usize, rest: usize, need: usize) -> usize {
    let needed_first = need.saturating_sub(rest).clamp(1, first_content.max(1));
    (first_content - needed_first.min(first_content)) / 16 * 16
}

/// Indices (into the response's application-data records, ascending) of the
/// records that cover a disclosure: the final contiguous ones, matched from
/// the end by `tail_lens` (content length + 1, last record first). Only
/// records too short to carry response bytes may follow them: the server's
/// KeyUpdates (4 + 1 + 1 + 16 = 22 bytes) and a close_notify (2 + 1 + 16 =
/// 19). R ends in the terminal chunk, so nothing of the response can sit
/// after it anyway. Without `trailing`, one close_notify-sized record may be
/// skipped.
fn locate_tail(lens: &[usize], first_response: usize, tail_lens: &[usize], trailing: Option<usize>) -> Result<Vec<usize>> {
    let mut j: isize = lens.len() as isize - 1;
    match trailing {
        Some(n) => {
            if n > zkbench::statements::MAX_SERVER_KEY_UPDATES as usize + 1 {
                bail!("{n} trailing records (limit {})", zkbench::statements::MAX_SERVER_KEY_UPDATES + 1);
            }
            for _ in 0..n {
                if j < first_response as isize || lens[j as usize] > MAX_TRAILING_RECORD {
                    bail!("trailing records are not KeyUpdates or a close_notify");
                }
                j -= 1;
            }
        }
        None => {
            if let Some(first_want) = tail_lens.first() {
                if j >= first_response as isize && lens[j as usize] == 19 && lens[j as usize] - 16 != *first_want {
                    j -= 1;
                }
            }
        }
    }
    let mut chosen = Vec::with_capacity(tail_lens.len());
    for want in tail_lens {
        if j < first_response as isize {
            bail!("could not locate tail record of ciphertext length {want}");
        }
        if lens[j as usize].saturating_sub(16) != *want {
            bail!("tail record lengths do not match the end of the transcript");
        }
        chosen.push(j as usize);
        j -= 1;
    }
    chosen.reverse();
    Ok(chosen)
}

/// Whether the parameters a proof ran on are the session's stored ones. Both
/// must be present and serialize: a failure on either side is "changed".
fn same_params(proven: Option<&Params>, stored: Option<&Params>) -> bool {
    match (proven.map(serde_json::to_value), stored.map(serde_json::to_value)) {
        (Some(Ok(a)), Some(Ok(b))) => a == b,
        _ => false,
    }
}

/// Relay complete body records from `buf` (leaving a partial one in it). The
/// body plaintext must be exactly the declared length, and the record that
/// completes it (the pinned suffix) is held until π_WIN verifies.
async fn relay_body(
    st: &mut Session,
    log: &mut RelayLog,
    buf: &mut Vec<u8>,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    let (recs, used) = parse_records(buf);
    for r in recs {
        // Bytes past the declared Content-Length would be a smuggled second
        // request, and records after the proven final record would let the
        // proven suffix not be the body's tail.
        if r.ctype != CT_APPLICATION_DATA || r.payload.len() < 18 || 5 + r.payload.len() > MAX_TLS_RECORD {
            bail!("unexpected body record");
        }
        let content = r.payload.len() - 17;
        if st.body_bytes + content > st.body_len {
            bail!("client body exceeds declared length {}", st.body_len);
        }
        st.body_bytes += content;
        st.body_records += 1;
        // As in framing "2" (`h2_session::max_records`): records that average
        // at least 4 KiB and one for the suffix, not a write per few bytes.
        if st.body_records > h2_session::max_records(st.body_len) {
            bail!("the request body arrives in more than {} records", h2_session::max_records(st.body_len));
        }
        if st.body_bytes == st.body_len {
            // The final record is the pinned suffix and nothing else, so one
            // whole-record π_WIN window proves it. The upstream cannot start
            // inference without the full body, so a client that swaps the
            // model or caps is stopped before it costs anything.
            if content != st.suffix.len() {
                bail!("the final body record must be the pinned suffix alone ({} bytes), it carries {content}", st.suffix.len());
            }
            st.held = Some(r.bytes());
            info!("final body record held until π_WIN verifies");
        } else if st.write_dead || !write_record(tcp_tx, &r.bytes(), st.deadline).await? {
            // The provider is gone: the record is checked like any other,
            // but it was not sent and counts nowhere as sent.
            st.write_dead = true;
            continue;
        } else {
            st.sent.update(&r.bytes());
            st.last_write = Some(std::time::Instant::now());
        }
        log.client_body_record(r);
    }
    buf.drain(..used);
    Ok(())
}

/// Write the credential record and the KeyUpdate after it in one write, once
/// the client accepted (`release_head`) and π_NK (the record matches the
/// published template) ran to completion on the session's stored parameters;
/// whichever comes last triggers it. N, the prover, never learns the client's
/// verdict: `release_head` is the acceptance.
async fn write_head(
    st: &mut Session,
    log: &mut RelayLog,
    to_client: &mpsc::UnboundedSender<Message>,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    if !st.head_proof_ok || st.head_release.is_none() {
        return Ok(());
    }
    if st.state != SessionState::AwaitHead {
        bail!("credential record requested in state {:?}", st.state);
    }
    let ku = st.head_release.take().unwrap_or_default();
    let a = st.assembled.as_ref().ok_or_else(|| anyhow!("credential record not assembled"))?;
    // Atomic write: the credential record (seq 0) then the KeyUpdate (seq 1).
    let mut out = a.record.clone();
    out.extend_from_slice(&ku);
    write_upstream(tcp_tx, &out, st.deadline).await?;
    st.sent.update(&out);
    let (len, commit) = (a.record.len(), hex::encode(a.c_commit));
    st.state = SessionState::Body;
    st.recv_at_head = Some(log.recv_len);
    st.last_write = Some(std::time::Instant::now());
    info!(record_len = len, "credential record + KeyUpdate written to upstream");
    side(st, format!("credential_written len={len} c_commit={commit}"));
    // How long after the provider's first byte the head went out: a
    // provider's idle or preface timer may run from its handshake, not from
    // the head, so N counts the connection's first idle time from that byte
    // (`since_answer_ms`). A client that holds `release_head` back cannot
    // make the provider's idle close come before N's own (§8.2, §12.10 row 5).
    let since_answer_ms = st.answered_at.map_or(0, |t| t.elapsed().as_millis() as u64);
    let _ = to_client.send(Message::Text(
        serde_json::json!({"type":"head_written","since_answer_ms":since_answer_ms}).to_string().into(),
    ));
    if st.h2.is_some() {
        // The connection is open; the client's records are held by π_WIN.
        h2_session::head_written(st);
        return Ok(());
    }
    let mut held = std::mem::take(&mut st.held_client);
    relay_body(st, log, &mut held, tcp_tx).await?;
    // A record split across WebSocket frames: its start stays here and the
    // Body state completes it with the next bytes.
    st.held_client = held;
    Ok(())
}

/// Framing "1.1", π_WIN verified: write the held final body record and say
/// so (`body_released`). False when the provider is gone: it never got a
/// complete request, so nothing is released and nothing is claimed; its
/// close, which follows in the event queue, finds the request not released.
async fn release_final_record(
    st: &mut Session,
    to_client: &mpsc::UnboundedSender<Message>,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<bool> {
    let held = st.held.take().ok_or_else(|| anyhow!("π_WIN verified but no held body record"))?;
    if st.write_dead || !write_record(tcp_tx, &held, st.deadline).await? {
        st.write_dead = true;
        side(st, "pi_win verified; the provider is gone, final body record not written".into());
        return Ok(false);
    }
    st.released = true;
    st.sent.update(&held);
    // The upstream has the full request: the node treats the reservation as
    // at stake from here.
    let _ = to_client.send(Message::Text(serde_json::json!({"type":"body_released","n":1}).to_string().into()));
    info!("π_WIN verified; final body record released to the upstream");
    side(st, "pi_win verified; final body record released".into());
    Ok(true)
}

/// Whether `pending` starts with the canonical ClientHello for this
/// connection (`tls_v2::canonical_client_hello`: the offer's host, the joint
/// key share, the framing's ALPN), alone in one record of version `03 03`.
/// Checked once, as soon as the hello and the joint share are there: false
/// while either is missing, an error for anything else.
fn check_hello(st: &mut Session, pending: &[u8], host: &str) -> Result<bool> {
    if st.ch_checked {
        return Ok(true);
    }
    if pending.first().is_some_and(|t| *t != tls::CT_HANDSHAKE) {
        bail!("first client record must be the ClientHello");
    }
    let Some(joint) = st.joint else { return Ok(false) };
    let (recs, _) = parse_records(pending);
    let Some(r) = recs.first() else { return Ok(false) };
    let msgs = tls::parse_handshake_messages(&r.payload);
    let [(ty, msg)] = msgs.as_slice() else { bail!("ClientHello must be one message in one record") };
    if *ty != tls::HS_CLIENT_HELLO || msg.len() != r.payload.len() {
        bail!("first client record must be exactly the ClientHello");
    }
    if r.header[1..3] != tls_v2::RECORD_VERSION {
        bail!("the ClientHello record must carry record version 03 03");
    }
    tls_v2::check_client_hello(msg, &joint, host, st.h2.is_some())?;
    st.ch_checked = true;
    info!("ClientHello checked: canonical, one P-256 share, the joint key");
    Ok(true)
}

/// Before the client Finished: relay the ClientHello only once the joint
/// key share is known and the hello offers exactly that share (else C could
/// complete the handshake alone), then CCS and the client Finished. Anything
/// after the Finished waits for the credential record.
async fn v2_pump_client(
    st: &mut Session,
    log: &mut RelayLog,
    pending: &mut Vec<u8>,
    tcp_tx: &mut tokio::net::tcp::OwnedWriteHalf,
) -> Result<()> {
    if st.state != SessionState::Handshake {
        return Ok(());
    }
    loop {
        let (recs, _) = parse_records(pending);
        let Some(r) = recs.into_iter().next() else { return Ok(()) };
        let n = 5 + r.payload.len();
        if n > MAX_TLS_RECORD {
            bail!("client record of {n} bytes exceeds the TLS 1.3 limit");
        }
        match handshake_record_step(st.ch_sent, log.recv_len, st.ccs_sent, r.ctype, &pending[..n])? {
            HsStep::Hold => return Ok(()),
            HsStep::Hello => {
                // The session dials only after `check_hello` passed.
                if !st.ch_checked {
                    bail!("the ClientHello was not checked before the dial");
                }
                st.ch_sent = true;
            }
            HsStep::Ccs => {
                st.ccs_sent = true;
                st.post_hello_records += 1;
            }
            HsStep::Finished => {
                // The client Finished (one encrypted record); then C waits for N.
                st.post_hello_records += 1;
                st.state = SessionState::AwaitHead;
            }
        }
        log.client_handshake_record(&pending[..n])?;
        write_upstream(tcp_tx, &pending[..n], st.deadline).await?;
        st.sent.update(&pending[..n]);
        pending.drain(..n);
        if st.state == SessionState::AwaitHead {
            st.held_client.append(pending);
            return Ok(());
        }
    }
}

/// The middlebox-compatibility ChangeCipherSpec record (RFC 8446 §D.4).
const CLIENT_CCS: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// The header of the client's Finished record: record version `03 03`, and
/// the length of one Finished under TLS_AES_128_GCM_SHA256 with no padding
/// (4 + 32 bytes of message, 1 of inner type, 16 of tag). The record version
/// is only additional data to GCM, so N's own check of the Finished would
/// pass another one; the provider may refuse it and close after N's head.
const CLIENT_FINISHED_HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x35];

#[derive(Debug, PartialEq)]
enum HsStep {
    /// The checked ClientHello: relay it.
    Hello,
    /// Keep the record in the buffer: the provider has not answered yet.
    Hold,
    /// The one ChangeCipherSpec: relay it.
    Ccs,
    /// The client Finished: relay it, then wait for the connection head.
    Finished,
}

/// What to do with the next client record of the handshake. Nothing after
/// the ClientHello reaches the provider before its first byte has arrived:
/// an honest client has nothing to send before the provider's flight (a
/// compatibility CCS waits with no harm), and so the provider closing
/// without a byte can only be its answer to the canonical hello (`H2Guard`).
/// After the hello: at most one CCS, exactly `14 03 03 00 01 01`, and one
/// application-data record with the Finished's exact header
/// (`CLIENT_FINISHED_HEADER`).
fn handshake_record_step(ch_sent: bool, recv_len: usize, ccs_sent: bool, ctype: u8, raw: &[u8]) -> Result<HsStep> {
    if !ch_sent {
        return Ok(HsStep::Hello);
    }
    if recv_len == 0 {
        return Ok(HsStep::Hold);
    }
    match ctype {
        tls::CT_CHANGE_CIPHER_SPEC if ccs_sent => bail!("a second ChangeCipherSpec during the handshake"),
        tls::CT_CHANGE_CIPHER_SPEC if raw != CLIENT_CCS => bail!("a ChangeCipherSpec record other than 14 03 03 00 01 01"),
        tls::CT_CHANGE_CIPHER_SPEC => Ok(HsStep::Ccs),
        CT_APPLICATION_DATA if raw.get(..5) != Some(&CLIENT_FINISHED_HEADER[..]) => {
            bail!("the client Finished record must have the header 17 03 03 00 35 (one Finished, no padding)")
        }
        CT_APPLICATION_DATA => Ok(HsStep::Finished),
        t => bail!("unexpected client record type {t} during the handshake"),
    }
}

/// A failed open by row 1 of `H2Guard`: the provider closed with not one
/// byte received, and the only client bytes it had were the canonical
/// ClientHello (`handshake_record_step` holds everything else until the
/// provider's first byte).
fn hello_unanswered(st: &Session, log: &RelayLog) -> bool {
    st.ch_sent && log.recv_len == 0 && st.post_hello_records == 0
}

/// The provider closed: when it had not answered the ClientHello with one
/// byte (`hello_unanswered`), no client can have caused the close, in either
/// framing, and the session's error frame carries `fault: "upstream"` (the
/// node then keeps nothing of the connection's deposit or request).
fn unanswered_close(st: &mut Session, log: &RelayLog) -> bool {
    let unanswered = hello_unanswered(st, log);
    if unanswered {
        st.fault = Some("upstream");
    }
    unanswered
}

/// Advance the joint handshake as U's messages and the 2PC outputs arrive.
async fn v2_progress(
    app: &Arc<AppState>,
    shared: &Arc<SessionShared>,
    to_client: &mpsc::UnboundedSender<Message>,
    st: &mut Session,
    log: &mut RelayLog,
) -> Result<()> {
    // Done once the credential record is assembled (and the raw logs stop
    // growing once the handshake is verified).
    if st.assembled.is_some() {
        return Ok(());
    }
    // The raw logs are parsed again only when a complete server record (or
    // a client handshake record) arrived since the last attempt; the hellos
    // are kept once found.
    let seen = (log.server_records, log.client_raw.len());
    if st.hellos.is_none() {
        if st.hellos_tried_at == Some(seen) {
            return Ok(());
        }
        st.hellos_tried_at = Some(seen);
        st.hellos = tls_v2::hellos(&log.client_raw, &log.server_raw)?;
    }
    let Some((ch, sh)) = st.hellos.clone() else { return Ok(()) };
    if !st.ch_checked {
        return Ok(());
    }
    let cmd = st.twopc_tx.clone().ok_or_else(|| anyhow!("no 2PC channel"))?;
    if !st.hs_cmd_sent {
        let server_share = tls_v2::server_hello_share(&sh)?;
        cmd.send(TwoPcCmd::Handshake { server_share, th_sh: tls_v2::th_sh(&ch, &sh) })
            .map_err(|_| anyhow!("2PC task gone"))?;
        st.hs_cmd_sent = true;
    }
    let Some(hs) = st.hs_secrets.clone() else { return Ok(()) };
    if st.app_th_sf.is_none() {
        if st.th_sf_tried_at == Some(seen) {
            return Ok(());
        }
        let Some(th_sf) = tls_v2::th_sf(&ch, &sh, &log.server_raw, &hs.server_hs)? else {
            st.th_sf_tried_at = Some(seen);
            return Ok(());
        };
        cmd.send(TwoPcCmd::App { th_sf }).map_err(|_| anyhow!("2PC task gone"))?;
        st.app_th_sf = Some(th_sf);
    }
    if st.handshake.is_none() && st.state == SessionState::AwaitHead {
        // The full fail-closed check (chain, hostname, CertificateVerify, both
        // Finished) before anything is written under K_0.
        let info = verify_handshake(&log.client_raw, &log.server_raw, &hs, &app.host)?;
        // The verified transcript must be the one the 2PC derived K_0 from.
        if st.app_th_sf != Some(info.th_sf) {
            bail!("verified handshake transcript differs from the one fed to the 2PC");
        }
        info!(th_sh = %hex::encode(info.th_sh), "handshake verified: chain + hostname + CertificateVerify + both Finished");
        side(st, format!("handshake_verified th_sh={}", hex::encode(info.th_sh)));
        // A framing-"2" connection: the provider must have selected h2, or the
        // connection head N is about to write would not be HTTP/2.
        if st.h2.is_some() && info.alpn.as_deref() != Some(b"h2") {
            app.h2_guard.failed("the provider did not select h2");
            st.fault = Some("upstream");
            st.code = Some("h2_not_selected");
            bail!("the provider did not select h2 (ALPN) for a framing-2 connection");
        }
        st.handshake = Some(info);
        let _ = to_client.send(Message::Text(serde_json::json!({"type":"hs_verified"}).to_string().into()));
    }
    if st.assembled.is_none() && st.handshake.is_some() {
        let Some(ap) = st.ap.as_ref() else { return Ok(()) };
        let (head, offsets) = fill_head_now(app, st)?;
        let rec = tls_v2::seal_record(&ap.k0, &ap.iv0, 0, &head, CT_APPLICATION_DATA)?;
        let header: [u8; 5] = rec[..5].try_into()?;
        let c_commit = cu_crypto::transcript::hash(&rec[..rec.len() - 16]);
        st.ku_record = Some(tls_v2::seal_record(&ap.k0, &ap.iv0, 1, &tls_v2::KEY_UPDATE_NOT_REQUESTED, tls::CT_HANDSHAKE)?);
        let (template, _) = head_template_now(app, st)?;
        let params = Params::PiNK(zkbench::statements::PiNK {
            hk: ap.hk,
            head_len: st.head_len,
            key_len: app.key.len(),
            key_alphabet: app.offer.key_alphabet.clone(),
            key_offsets: offsets,
            template,
            c_commit,
            header,
        });
        shared.params.lock().unwrap().insert("pi_nk".into(), params.clone());
        st.c_commit = Some(c_commit);
        st.assembled = Some(Assembled { record: rec, c_commit });
        let _ = to_client.send(Message::Text(serde_json::json!({
            "type":"c_commit","params": params, "c_commit": hex::encode(c_commit),
            "h1": hex::encode(ap.h1), "h2": hex::encode(ap.h2), "hk": hex::encode(ap.hk),
        }).to_string().into()));
        info!("head record assembled under K_0; π_NK params sent");
    }
    Ok(())
}

/// Limit on one session's 2PC preprocessing and key share (the session may
/// then stay armed, waiting for a request, up to `SESSION_TIMEOUT`).
const TWOPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// N's side of the two-party key schedule, driven by the session task.
async fn run_twopc_n<Io>(io: Io, mut rx: mpsc::UnboundedReceiver<TwoPcCmd>, evt: mpsc::UnboundedSender<Ev>) -> Result<()>
where
    Io: futures::AsyncRead + futures::AsyncWrite + Send + Unpin + 'static,
{
    let mut party = twopc::Party::new(twopc::Role::N, io).await?;
    let joint = tokio::time::timeout(TWOPC_TIMEOUT, async {
        party.preprocess().await?;
        party.key_share().await
    })
    .await
    .map_err(|_| anyhow!("2PC preprocessing timed out"))??;
    let _ = evt.send(Ev::KeyShare(joint));
    let Some(TwoPcCmd::Handshake { server_share, th_sh }) = rx.recv().await else {
        bail!("session ended before the ServerHello");
    };
    let hs = party.handshake(&server_share, th_sh).await?;
    let _ = evt.send(Ev::Hs(HsSecrets { client_hs: hs.c_hs, server_hs: hs.s_hs }));
    let Some(TwoPcCmd::App { th_sf }) = rx.recv().await else {
        bail!("session ended before the server Finished");
    };
    match party.application(th_sf).await? {
        twopc::ApOut::N { k0, iv0, h1, h2, hk } => {
            let _ = evt.send(Ev::Ap(Box::new(ApN { k0: Zeroizing::new(k0), iv0: Zeroizing::new(iv0), h1, h2, hk })));
        }
        _ => bail!("2PC returned the client's outputs to the node"),
    }
    let steps: Vec<String> = party.take_timings().iter().map(|t| format!("{}={}ms", t.step, t.ms)).collect();
    info!(steps = %steps.join(" "), "2pc done");
    party.close().await;
    Ok(())
}

/// The session's head with zeros at the key's positions, and those
/// positions: the HTTP/1.1 request head of a connection, or the HTTP/2
/// connection head of an framing "2" one.
fn head_template_now(app: &Arc<AppState>, st: &Session) -> Result<(Vec<u8>, Vec<usize>)> {
    match &st.h2 {
        Some(h) => h2_session::head_template(app, h),
        None => placeholder_head(&st.head_template, app.key.len(), st.body_len),
    }
}

/// The head with the API key spliced in; zeroized when dropped.
fn fill_head_now(app: &Arc<AppState>, st: &Session) -> Result<(Zeroizing<Vec<u8>>, Vec<usize>)> {
    let (head, offsets) = head_template_now(app, st)?;
    let mut head = Zeroizing::new(head);
    for (i, off) in offsets.iter().enumerate() {
        head[*off] = app.key[i];
    }
    Ok((head, offsets))
}

// ---------------------------------------------------------------------------
// /zk
// ---------------------------------------------------------------------------

async fn zk_ws(
    ws: WebSocketUpgrade,
    Query(q): Query<HashMap<String, String>>,
    State(app): State<Arc<AppState>>,
) -> impl IntoResponse {
    // Clients relay their prover's output as it comes (pipe-sized chunks,
    // one mux frame is at most 1 MiB): refuse much larger messages before
    // they are buffered (axum's default is 64 MiB).
    ws.max_message_size(ZK_MAX_MESSAGE)
        .max_frame_size(ZK_MAX_MESSAGE)
        .on_upgrade(move |socket| zk_handler(socket, q, app))
}

/// Largest `/zk` WebSocket message.
const ZK_MAX_MESSAGE: usize = 4 << 20;

/// The proof names a `/zk` connection may carry.
const ZK_PROOFS: [&str; 5] = ["twopc", "zkchan", "pi_nk", "pi_c3s", "pi_win"];

async fn zk_handler(socket: WebSocket, q: HashMap<String, String>, app: Arc<AppState>) {
    let proof = q.get("proof").cloned().unwrap_or_default();
    let sid = q.get("sid").cloned().unwrap_or_default();
    // Only a proof that actually ran reports its result to the session (and a
    // failed one ends it); zk_inner sends that report itself. A connection
    // refused before that (unknown proof name, no parameters yet, a second
    // 2PC or proof channel, a proof that already ran, too many connections,
    // the proof lock busy) only
    // closes, so whoever learns a live sid cannot end the session that way.
    // A proof channel that fails outside a proof also reports nothing: the
    // client falls back to the per-proof path.
    if let Err(e) = zk_inner(socket, &proof, &sid, &app).await {
        warn!(proof, error = %e, "zk session failed");
    }
}

/// Admit a `/zk` connection: a proof name the sidecar serves, a live sid,
/// and a free connection slot of that session. Reports nothing to the session.
fn zk_admit(app: &AppState, proof: &str, sid: &str) -> Result<(Arc<SessionShared>, ZkConnSlot)> {
    if !ZK_PROOFS.contains(&proof) {
        bail!("unknown proof name");
    }
    let shared = app.sessions.lock().unwrap().get(sid).cloned().ok_or_else(|| anyhow!("unknown sid"))?;
    let conn = ZkConnSlot::take(&shared.zk_conns)?;
    Ok((shared, conn))
}

async fn zk_inner(socket: WebSocket, proof: &str, sid: &str, app: &Arc<AppState>) -> Result<()> {
    let started = std::time::Instant::now();
    let (shared, _conn) = zk_admit(app, proof, sid)?;
    // The sid admits proof channels while the session is live: logged short.
    info!(proof, sid = sid.get(..12).unwrap_or(sid), "zk start");
    if proof == "twopc" {
        let rx = shared.twopc_rx.lock().unwrap().take().ok_or_else(|| anyhow!("2PC not available for this session"))?;
        let (io, bridge) = ws_duplex(socket);
        // The 2PC ends with its session: once the session's task is gone (it
        // drops the event receiver) no garbling or evaluation goes on for
        // it, so a client that drops its control socket and keeps feeding
        // this one holds no work without a session slot.
        let evt = shared.evt.clone();
        let result = tokio::select! {
            r = tokio::time::timeout(SESSION_TIMEOUT, run_twopc_n(io, rx, shared.evt.clone())) => {
                r.unwrap_or_else(|_| Err(anyhow!("2PC timed out")))
            }
            _ = evt.closed() => Err(anyhow!("2PC stopped: its session ended")),
        };
        bridge.finish().await;
        info!(elapsed_ms = started.elapsed().as_millis() as u64, ok = result.is_ok(), "2pc end");
        if let Err(e) = &result {
            let _ = shared.evt.send(Ev::ZkDone { proof: "twopc".into(), ok: false, err: Some(e.to_string()), params: None });
        }
        return result;
    }
    if proof == "zkchan" {
        if shared.zkchan_taken.swap(true, std::sync::atomic::Ordering::SeqCst) {
            bail!("proof channel already open for this session");
        }
        let (io, bridge) = ws_duplex(socket);
        // The channel ends with its connection: at most the longest
        // `h2.max_lifetime_s` plus its last request (framing "1.1": two
        // `SESSION_TIMEOUT`s).
        let limit = h2::MAX_LIFETIME + 2 * SESSION_TIMEOUT;
        let result = tokio::time::timeout(limit, run_zkchan(io, &shared))
            .await
            .unwrap_or_else(|_| Err(anyhow!("proof channel reached the session time limit")));
        bridge.finish().await;
        info!(elapsed_ms = started.elapsed().as_millis() as u64, ok = result.is_ok(), "zkchan end");
        return result;
    }
    let params = shared.params.lock().unwrap().get(proof).cloned().ok_or_else(|| anyhow!("no params for {proof}"))?;
    // One proof at a time per session (see SessionShared::zk_lock), waiting
    // for it at most PROOF_TIMEOUT. A proof that never got the lock did not
    // run, so it reports nothing.
    let Ok(_guard) = tokio::time::timeout(PROOF_TIMEOUT, shared.zk_lock.lock()).await else {
        bail!("zk proof waited {}s for the session's previous proof", PROOF_TIMEOUT.as_secs());
    };
    let (role, mut witness) = node_side(proof, &shared)?;
    shared.claim_proof(proof)?;
    let (io, bridge) = ws_duplex(socket);
    let result = match tokio::time::timeout(PROOF_TIMEOUT, zkbench::proofs::run_io(io, role, &params, witness.as_ref())).await {
        Ok(r) => r,
        Err(_) => {
            warn!(proof, "zk proof timed out ({}s)", PROOF_TIMEOUT.as_secs());
            Err(anyhow!("zk proof timed out after {}s", PROOF_TIMEOUT.as_secs()))
        }
    };
    wipe_witness(&mut witness);
    drop(_guard);
    // `run_io` dropped its endpoint; drain the outbound pump into the socket
    // before the handler returns and the WebSocket closes, or the verifier's
    // final message can be lost and the prover stalls until its timeout.
    bridge.finish().await;
    info!(proof, elapsed_ms = started.elapsed().as_millis() as u64, "zk end");
    let (ok, err) = match &result {
        Ok(checks) => (checks.iter().all(|c| c.ok), None),
        Err(e) => (false, Some(e.to_string())),
    };
    let _ = shared.evt.send(Ev::ZkDone { proof: proof.to_string(), ok, err, params: Some(params) });
    result.map(|_| ())
}

/// The node's role and witness for `proof`.
fn node_side(proof: &str, shared: &SessionShared) -> Result<(Role, Option<Witness>)> {
    Ok(match proof {
        "pi_nk" => {
            let kiv = shared.k0_iv0.lock().unwrap().clone().ok_or_else(|| anyhow!("no K_0 yet"))?;
            let witness = Witness::NodeKey {
                k0: <[u8; 16]>::try_from(&kiv[..16])?,
                iv0: <[u8; 12]>::try_from(&kiv[16..28])?,
                key: shared.key.to_vec(),
            };
            (Role::Prover, Some(witness))
        }
        _ => (Role::Verifier, None),
    })
}

/// Overwrite the node's copy of the API key and K_0/IV_0 in a π_NK witness
/// once the proof is done (the witness owns a plain copy of them).
fn wipe_witness(witness: &mut Option<Witness>) {
    use zeroize::Zeroize;
    if let Some(Witness::NodeKey { k0, iv0, key }) = witness {
        k0.zeroize();
        iv0.zeroize();
        key.zeroize();
    }
    *witness = None;
}

/// The session's long-lived proof channel (`zkbench::channel`). The
/// correlations for π_NK (node proves) and π_WIN/π_C3S (client proves) are
/// generated while the session is armed; at claim time the client requests
/// each proof by name and the node runs it against *its own* parameters for
/// that name (exactly like the per-proof path), reporting `Ev::ZkDone`.
///
/// Failure semantics: setup or transport failure outside a proof, and a
/// request the node cannot run (a name it does not serve, no parameters yet,
/// the proof lock busy), report nothing and close the channel (the client may
/// fall back to `/zk?proof=pi_*`); a proof that fails or times out on the
/// channel reports `ZkDone { ok: false }` and the session aborts, as with the
/// per-proof path. The channel never runs a second proof
/// after a failure, and each proof at most once.
async fn run_zkchan<Io>(io: Io, shared: &Arc<SessionShared>) -> Result<()>
where
    Io: futures::AsyncRead + futures::AsyncWrite + Send + Unpin + 'static,
{
    use zkbench::channel::{Party, Prealloc, ZkChannel};
    let mut ch = tokio::time::timeout(TWOPC_TIMEOUT, ZkChannel::open(io, Party::Node, Prealloc::default()))
        .await
        .map_err(|_| anyhow!("proof channel preprocessing timed out"))??;
    let steps: Vec<String> = ch.take_timings().iter().map(|t| format!("{}={:.0}ms/{}B", t.step, t.ms, t.bytes_sent + t.bytes_recv)).collect();
    info!(steps = %steps.join(" "), "zkchan ready");
    loop {
        // The session may end while the channel idles (its task drops the
        // event receiver): stop serving then.
        let req = tokio::select! {
            r = ch.next_request() => r?,
            _ = shared.evt.closed() => None,
        };
        let Some(req) = req else { break };
        let proof = req.proof;
        let t = std::time::Instant::now();
        if proof == zkbench::channel::TOPUP {
            // Between requests (PROTOCOL-V3.md §9.2): granted only while no
            // proof's parameters wait (a proof the node asked for is never
            // delayed by a top-up) and within the channel's own bounds
            // (`serve_topup`). A failure ends the channel; the session goes on
            // until its next proof cannot run.
            let allow = shared.fresh.lock().unwrap().is_empty();
            match tokio::time::timeout(PROOF_TIMEOUT, ch.serve_topup(allow)).await {
                Ok(Ok(o)) => {
                    let (step, n, total) = ch.topup_stats();
                    info!(allow, before = o.before, after = o.after, bytes = o.bytes, step, topups = n, topup_bytes = total,
                          elapsed_ms = t.elapsed().as_millis() as u64, "zkchan topup");
                    continue;
                }
                Ok(Err(e)) => {
                    warn!(error = %e, "proof channel top-up failed");
                    break;
                }
                Err(_) => {
                    ch.poison();
                    warn!("proof channel top-up timed out");
                    break;
                }
            }
        }
        // A request the node cannot run (a name it does not serve, no
        // parameters yet, the proof lock busy, a proof that already ran) did
        // not run a proof: it closes
        // the channel without reporting to the session, which goes on (the
        // client may fall back to the per-proof path).
        let ready = async {
            if !matches!(proof.as_str(), "pi_nk" | "pi_c3s" | "pi_win") {
                bail!("{proof} is not served on the proof channel");
            }
            let params = shared.params.lock().unwrap().get(proof.as_str()).cloned().ok_or_else(|| anyhow!("no params for {proof}"))?;
            let Ok(guard) = tokio::time::timeout(PROOF_TIMEOUT, shared.zk_lock.lock()).await else {
                bail!("{proof} waited {}s for the session's previous proof", PROOF_TIMEOUT.as_secs());
            };
            let (_, witness) = node_side(&proof, shared)?;
            shared.claim_proof(&proof)?;
            Ok((params, guard, witness))
        }
        .await;
        let (params, guard, mut witness) = match ready {
            Ok(x) => x,
            Err(e) => {
                ch.poison();
                warn!(error = %e, "proof channel request refused");
                break;
            }
        };
        let result = match tokio::time::timeout(PROOF_TIMEOUT, ch.serve(&proof, &params, witness.as_ref())).await {
            Ok(r) => r,
            Err(_) => {
                ch.poison();
                Err(anyhow!("zk proof timed out after {}s", PROOF_TIMEOUT.as_secs()))
            }
        };
        wipe_witness(&mut witness);
        drop(guard);
        let params = Some(params);
        let (ok, err) = match &result {
            Ok(checks) => (checks.iter().all(|c| c.ok), None),
            Err(e) => (false, Some(e.to_string())),
        };
        info!(proof, ok, elapsed_ms = t.elapsed().as_millis() as u64, "zkchan proof");
        let _ = shared.evt.send(Ev::ZkDone { proof: proof.clone(), ok, err, params });
        if !ok {
            break;
        }
    }
    ch.close().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// R validation (§5) and settlement
// ---------------------------------------------------------------------------

/// A disclosed upstream HTTP error response *head* (status >= 400).
///
/// R is exactly the status line and the header block, ending in the blank
/// line; π_C3S proves it sits `skip` bytes before the end of the response, so
/// the body stays private, and the disclosure check pins it to the start of a
/// record. Sound because a strict status line followed by
/// well-formed `Name: value` header lines cannot be produced by anything but
/// the provider's own response head: model output travels in JSON strings
/// (no raw CR/LF) and chunk framing lines are bare hex sizes, not headers. The
/// session carries a single response (`Connection: close`). Returns a usage
/// value with `error_status`, which the node settles from the status alone.
fn validate_error_head(r: &[u8]) -> Result<serde_json::Value> {
    if !r.ends_with(b"\r\n\r\n") {
        bail!("error R: must be exactly the response head");
    }
    let head = std::str::from_utf8(&r[..r.len() - 4]).context("error R: head not utf8")?;
    if head.contains("\r\n\r\n") {
        bail!("error R: more than one header block");
    }
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    // Field text: visible characters, spaces and tabs (obs-text allowed),
    // never a control character such as the LF that ends an event-stream line.
    let is_field_text = |v: &str| !v.chars().any(|c| c.is_ascii_control() && c != '\t');
    let mut parts = status_line.splitn(3, ' ');
    let (ver, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !(ver == "HTTP/1.1" || ver == "HTTP/1.0") || code.len() != 3 || !is_field_text(parts.next().unwrap_or("")) {
        bail!("error R: malformed status line");
    }
    let status: u16 = code.parse().context("error R: status not numeric")?;
    if !(400..600).contains(&status) {
        bail!("error R: status {status} is not an error");
    }
    let is_tchar = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    let mut headers = 0usize;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or_else(|| anyhow!("error R: malformed header"))?;
        if k.is_empty() || !k.chars().all(is_tchar) || !is_field_text(v) {
            bail!("error R: malformed header");
        }
        headers += 1;
    }
    if headers == 0 {
        bail!("error R: no headers");
    }
    Ok(serde_json::json!({ "error_status": status, "choices": [] }))
}

fn validate_r(r: &[u8]) -> Result<serde_json::Value> {
    let mut off = 0usize;
    let mut data = Vec::new();
    // R starts either at a chunk-size line, or at an SSE line inside a chunk:
    // a raw "\n" then "data: ". Raw LF (and CR) never occur inside JSON
    // strings, so that LF ends a previous line of the event stream, and the
    // chunk's data runs to the first CRLF (SSE data carries no CR).
    if r.starts_with(b"\ndata: ") {
        let end = r
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("R: chunk data not terminated"))?;
        data.extend_from_slice(&r[1..end]);
        off = end + 2;
    }
    loop {
        let nl = r[off..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("R: missing chunk-size CRLF"))?;
        let line = std::str::from_utf8(&r[off..off + nl]).context("R: chunk size not utf8")?;
        // Exactly `1*HEXDIG CRLF`: no whitespace, sign or chunk extension.
        if line.is_empty() || line.len() > 16 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("R: bad chunk size {line:?}");
        }
        let len = usize::from_str_radix(line, 16)
            .with_context(|| format!("R: bad chunk size {line:?}"))?;
        off += nl + 2;
        if len == 0 {
            if r.len() < off + 2 || &r[off..off + 2] != b"\r\n" {
                bail!("R: terminal chunk not aligned with end of plaintext");
            }
            if off + 2 != r.len() {
                bail!("R: trailing bytes after terminal chunk");
            }
            break;
        }
        // `len` is up to 16 hex digits: the bounds use checked arithmetic.
        let end = off
            .checked_add(len)
            .filter(|e| e.checked_add(2).is_some_and(|t| t <= r.len()))
            .ok_or_else(|| anyhow!("R: chunk extends past the disclosed range"))?;
        data.extend_from_slice(&r[off..end]);
        off = end;
        if &r[off..off + 2] != b"\r\n" {
            bail!("R: chunk data not terminated");
        }
        off += 2;
    }
    let text = String::from_utf8(data).context("R: dechunked data not utf8")?;
    if !text.ends_with("data: [DONE]\n\n") {
        bail!("R: dechunked tail does not end with data: [DONE]");
    }
    let before = &text[..text.len() - "data: [DONE]\n\n".len()];
    // The last event starts at a line start: after the previous event's blank
    // line, or at the start of R (which begins at an event boundary).
    let start = match before.rfind("\ndata: ") {
        Some(i) => i + 7,
        None if before.starts_with("data: ") => 6,
        None => bail!("R: no data event before the terminator"),
    };
    let ev = before[start..].trim();
    let v = usage_rule::parse_event(ev)?;
    // §5.4: `choices` is [] or one choice with no content (usage_rule).
    usage_rule::check_usage_event(&v)?;
    Ok(v)
}

/// Hand the verified usage (π_C3S) or an image session's flat acceptance to
/// the node, or, without `--node-settles`, sign a stub receipt.
fn emit_settlement(app: &Arc<AppState>, st: &mut Session, to_client: &mpsc::UnboundedSender<Message>) {
    let Some(usage) = st.usage.clone() else { return };
    let error = usage.get("error_status").is_some();
    if app.node_settles {
        // The node holds the wallet and the Nostr key: it prices, refunds
        // and signs. The model is always the pinned one (π_WIN proved the
        // request names it); a chat usage event that reports another
        // spelling is passed along as `reported_model`.
        let model = st.model.clone();
        let reported_model = if st.images_count.is_some() {
            None
        } else {
            usage
                .get("model")
                .and_then(|m| m.as_str())
                .filter(|m| *m != model)
                .map(str::to_string)
        };
        // An accepted image session is charged flat; its error head (like a
        // chat one) is handed over as verified by π_C3S.
        let usage = match (st.accepted, st.images_count) {
            (true, Some(count)) => serde_json::json!({"flat": true, "kind": "images", "count": count}),
            _ => usage,
        };
        let mut msg = serde_json::json!({
            "type":"usage",
            "sid": st.sid,
            "http": "1.1",
            "n": 1,
            "model": model,
            "usage": usage,
        });
        if let Some(rm) = reported_model {
            msg["reported_model"] = serde_json::Value::String(rm);
        }
        let _ = to_client.send(Message::Text(msg.to_string().into()));
        side(st, "usage handed to the node to settle".into());
        st.state = SessionState::Settled;
    } else if let Some(receipt) = settle(app, st) {
        // Prototype/stub settlement (sidecar signs). Sign the exact
        // serialized bytes so the client can verify without JSON
        // re-serialization drift.
        let receipt_json = receipt.to_string();
        let sig = app.signer.sign(receipt_json.as_bytes());
        let _ = to_client.send(Message::Text(
            serde_json::json!({
                "type":"receipt","n":1,"receipt":receipt,
                "receipt_json":receipt_json,
                "sig":hex::encode(sig.to_bytes()),
            }).to_string().into(),
        ));
        write_receipt(&st.run_dir, &receipt);
        st.state = SessionState::Settled;
    }
    if st.state == SessionState::Settled {
        // The connection carried its one request: it ends in order.
        st.closing11 = Some(if error { "error_settled" } else { "done" });
    }
}

fn settle(app: &Arc<AppState>, st: &Session) -> Option<serde_json::Value> {
    let sid = st.sid.clone()?;
    let usage = st.usage.clone().unwrap_or(serde_json::json!({}));
    // Pricing stub: Venice's own `cost.usd` if present, else 0. Escrow E is a
    // plain integer (stub), so refund = E - cost is bounded by the stub escrow.
    let cost_usd = usage
        .pointer("/cost/usd")
        .and_then(|c| c.as_f64())
        .unwrap_or(0.0);
    let model = st.model.clone();
    let receipt = serde_json::json!({
        "sid": sid,
        "http": "1.1",
        "n": 1,
        "usage": usage,
        "model": model,
        "cost_usd": cost_usd,
        "cost_diem": usage.pointer("/cost/diem").cloned().unwrap_or(serde_json::json!(0)),
        "refund_diem": (1000.0 - cost_usd * 1e6).max(0.0),
        "attestation_hash": st.attestation.as_ref().map(|a| hex::encode(cu_crypto::transcript::hash(a.to_string().as_bytes()))),
        "notary_pubkey": app.offer.notary_pubkey,
        "time": now_unix(),
    });
    Some(receipt)
}

// ---------------------------------------------------------------------------
// Artifacts
// ---------------------------------------------------------------------------

/// A session's run directory, readable by this user only (it holds the
/// session's transcript hashes and metadata).
fn init_run_dir(app: &Arc<AppState>, sid: &str) -> Result<std::path::PathBuf> {
    let dir = app.runs_dir.join(sid);
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&dir)?;
    Ok(dir)
}

/// Write a run file readable by this user only (mode 0600, also when it
/// already existed with another mode).
fn write_private(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    f.write_all(contents)
}

/// The files the sidecar writes into a run directory. Pruning removes only
/// these, so a directory shared with a local client's evidence (the default
/// `crypto/runs`) keeps the client's files.
const SIDECAR_RUN_FILES: [&str; 3] = ["sidecar.jsonl", "attestation.json", "receipt.json"];

/// Remove the sidecar's files from a run directory, and the directory if
/// nothing else is in it. The session's data is not needed after it ends:
/// the node settles from its own records and the client holds the
/// attestation and receipt.
fn remove_run(dir: &std::path::Path) {
    for f in SIDECAR_RUN_FILES {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let _ = std::fs::remove_dir(dir);
}

/// When a run directory last changed: the directory itself (files added) or
/// one of the sidecar's files in it (rewritten in place, which leaves the
/// directory's own time as it was).
fn run_last_change(dir: &std::path::Path) -> Option<std::time::SystemTime> {
    let m = std::fs::metadata(dir).ok().filter(|m| m.is_dir())?;
    let files = SIDECAR_RUN_FILES.iter().filter_map(|f| std::fs::metadata(dir.join(f)).and_then(|m| m.modified()).ok());
    m.modified().ok().into_iter().chain(files).max()
}

/// Remove the run directories (named by a session id) last changed before
/// `cutoff`, except those of live sessions (`live`: their sids), whose
/// connection may last longer than the retention (`h2.max_lifetime_s`).
/// Returns how many were removed.
fn prune_runs(root: &std::path::Path, cutoff: std::time::SystemTime, live: &std::collections::HashSet<String>) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else { return 0 };
    let mut removed = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let is_sid = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_sid || live.contains(name) {
            continue;
        }
        if run_last_change(&e.path()).is_some_and(|t| t < cutoff) {
            remove_run(&e.path());
            removed += usize::from(!e.path().exists());
        }
    }
    removed
}

/// Prune finished runs every ten minutes. A run younger than an hour is never
/// touched, and a live session's never, so a live session keeps its files
/// even with `--runs-keep-hours 0` (which removes them at the session's end).
async fn prune_runs_forever(app: Arc<AppState>) {
    let keep = app.runs_keep.max(std::time::Duration::from_secs(3600));
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
    loop {
        tick.tick().await;
        let root = app.runs_dir.clone();
        let live: std::collections::HashSet<String> =
            app.sessions.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        let removed = tokio::task::spawn_blocking(move || {
            std::time::SystemTime::now().checked_sub(keep).map_or(0, |cutoff| prune_runs(&root, cutoff, &live))
        })
        .await
        .unwrap_or(0);
        if removed > 0 {
            info!(removed, "pruned expired run directories");
        }
    }
}

/// Write one of the sidecar's run files; a failure is logged, not fatal
/// (the node settles from its own records and the client holds its copies).
fn write_run_file(dir: &std::path::Path, name: &str, contents: &[u8]) {
    if let Err(e) = write_private(&dir.join(name), contents) {
        warn!(dir = %dir.display(), file = name, "could not write a run file: {e}");
    }
}

fn write_attestation(dir: &Option<std::path::PathBuf>, a: &serde_json::Value) {
    if let Some(dir) = dir {
        write_run_file(dir, "attestation.json", serde_json::to_string_pretty(a).unwrap_or_default().as_bytes());
    }
}

fn write_receipt(dir: &Option<std::path::PathBuf>, r: &serde_json::Value) {
    if let Some(dir) = dir {
        write_run_file(dir, "receipt.json", serde_json::to_string_pretty(r).unwrap_or_default().as_bytes());
    }
}

#[cfg(test)]
mod offer_tests {
    use super::Offer;

    fn parse(extra: &str) -> Offer {
        let text = format!(r#"{{"upstream_host": "api.example.com"{extra}}}"#);
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn model_allowlist_list_map_and_legacy_fields() {
        assert!(parse("").model_allowlist.is_empty());
        assert_eq!(parse(r#", "model_allowlist": ["b", "a", "a"]"#).model_allowlist, vec!["a", "b"]);
        // legacy name and shape: only entries marked true
        assert_eq!(parse(r#", "text_only_ok": {"a": true, "b": false}"#).model_allowlist, vec!["a"]);
        // an old offer file with a price_list still parses (the field is ignored)
        let o = parse(r#", "price_list": {"m": {"in": 0.0}}, "text_only_ok": {}"#);
        assert!(o.model_allowlist.is_empty());
        assert!(!serde_json::to_string(&o).unwrap().contains("price_list"));
    }

    #[test]
    fn chat_model_filter_passes_through_and_is_checked() {
        assert!(parse("").chat_model_filter.is_none());
        assert!(!serde_json::to_string(&parse("")).unwrap().contains("chat_model_filter"));
        let o = parse(r#", "chat_model_filter": {"exclude_if_supports": ["web_search_options"], "exclude_if_priced": ["overrides"]}"#);
        let v = serde_json::to_value(&o).unwrap();
        assert_eq!(v["chat_model_filter"], serde_json::json!({"exclude_if_supports": ["web_search_options"], "exclude_if_priced": ["overrides"]}));
        for bad in [r#"{"exclude_if_support": []}"#, r#"{"exclude_if_supports": "x"}"#, r#"{"exclude_if_priced": ["a b"]}"#, r#"["web_search_options"]"#] {
            let text = format!(r#"{{"upstream_host": "h", "chat_model_filter": {bad}}}"#);
            assert!(serde_json::from_str::<Offer>(&text).is_err(), "{bad}");
        }
        let or: Offer = serde_json::from_str(include_str!("../offer.openrouter.json")).unwrap();
        assert!(or.chat_model_filter.is_some());
    }

    #[test]
    fn openrouter_tools_offer_removes_tools_and_web_search_options_pins() {
        let base: Offer = serde_json::from_str(include_str!("../offer.openrouter.json")).unwrap();
        let tools: Offer =
            serde_json::from_str(include_str!("../offer.openrouter.tools.json")).unwrap();
        assert!(base
            .chat
            .fixed_pins
            .iter()
            .any(|(k, v)| k == "tools" && *v == serde_json::json!([])));
        assert!(!tools.chat.fixed_pins.iter().any(|(k, _)| k == "tools"));
        assert!(!tools
            .chat
            .fixed_pins
            .iter()
            .any(|(k, _)| k == "web_search_options"));
        let mut expected = base;
        expected
            .chat
            .fixed_pins
            .retain(|(k, _)| k != "tools" && k != "web_search_options");
        assert_eq!(
            serde_json::to_value(&tools.chat).unwrap(),
            serde_json::to_value(&expected.chat).unwrap()
        );
        tools.chat.validate().unwrap();
    }

    #[test]
    fn shipped_offer_parses() {
        let o: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        assert!(o.model_allowlist.is_empty());
        // The shipped offer serves both framings, "2" first; the example
        // for a provider without HTTP/2 differs only in `http` and `h2`.
        let mut o = o;
        crate::check_http_list(&mut o).unwrap();
        assert_eq!(o.http, ["2", "1.1"]);
        let block = o.h2.clone().expect("h2 block");
        block.validate(&o.upstream_host, o.key_length).unwrap();
        assert_eq!(block.max_lifetime_s, 3600);
        assert_eq!(crate::h2_session::chat_path(&o.head_template).unwrap(), "/api/v1/chat/completions");
        let mut h: Offer = serde_json::from_str(include_str!("../offer.venice.http11.json")).unwrap();
        crate::check_http_list(&mut h).unwrap();
        assert_eq!(h.http, ["1.1"]);
        assert!(h.h2.is_none());
        let mut a = serde_json::to_value(&o).unwrap();
        a.as_object_mut().unwrap().remove("h2");
        a["http"] = serde_json::json!(["1.1"]);
        assert_eq!(a, serde_json::to_value(&h).unwrap());
    }

    #[test]
    fn the_http_list_is_checked() {
        let base: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        // Absent: "1.1" only.
        let mut o = Offer { http: vec![], h2: None, ..base.clone() };
        crate::check_http_list(&mut o).unwrap();
        assert_eq!(o.http, ["1.1"]);
        // The operator's order is kept.
        let mut o = Offer { http: vec!["1.1".into(), "2".into()], ..base.clone() };
        crate::check_http_list(&mut o).unwrap();
        assert_eq!(o.http, ["1.1", "2"]);
        for bad in [vec!["2", "2"], vec!["3"], vec!["2", "h2"]] {
            let mut o = Offer { http: bad.iter().map(|x| x.to_string()).collect(), ..base.clone() };
            assert!(crate::check_http_list(&mut o).is_err(), "{bad:?}");
        }
        // "2" without its block.
        let mut o = Offer { http: vec!["2".into()], h2: None, ..base.clone() };
        assert!(crate::check_http_list(&mut o).is_err());
    }

    #[test]
    fn framing_2_is_withdrawn_after_five_failed_opens_and_comes_back() {
        let g = crate::H2Guard::new(std::time::Duration::from_millis(40), None);
        for _ in 0..4 {
            g.failed("test");
        }
        assert!(!g.withdrawn());
        // A response resets the count.
        g.opened();
        for _ in 0..4 {
            g.failed("test");
        }
        assert!(!g.withdrawn());
        g.failed("test");
        assert!(g.withdrawn());
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(!g.withdrawn());
        // It starts counting afresh.
        g.failed("test");
        assert!(!g.withdrawn());
    }
}

#[cfg(test)]
mod buffer_tests {
    use super::{buffer_client, client_buffer_cap, MAX_TLS_RECORD};

    #[test]
    fn honest_body_fits_and_excess_is_refused() {
        let body_len = 8 << 20;
        // The body in full-size records (+22 bytes each), the suffix record,
        // ClientHello, CCS and Finished.
        let records = body_len / (1 << 14) + 1;
        let honest = body_len + records * 22 + 3 * MAX_TLS_RECORD;
        assert!(honest <= client_buffer_cap(body_len));

        let mut buf = Vec::new();
        let chunk = vec![0u8; 64 * 1024];
        while buf.len() + chunk.len() <= client_buffer_cap(body_len) {
            buffer_client(&mut buf, &chunk, body_len).unwrap();
        }
        let before = buf.len();
        assert!(buffer_client(&mut buf, &chunk, body_len).is_err());
        assert_eq!(buf.len(), before, "a refused chunk is not buffered");
        // A small body caps the buffer near its size, not at the global limit.
        assert!(client_buffer_cap(100) < 5 * MAX_TLS_RECORD);
    }
}

/// The chat block of the shipped Venice offer file.
#[cfg(test)]
fn venice_chat() -> ChatSuffix {
    let v: serde_json::Value = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
    serde_json::from_value(v["chat"].clone()).unwrap()
}

#[cfg(test)]
mod suffix_tests {
    #[test]
    fn proof_fixtures_use_the_production_suffix() {
        let s = super::venice_chat().render("mistral-small-3-2-24b-instruct", 12);
        assert_eq!(s.as_bytes(), zkbench::fixtures::SUFFIX);
    }
}

#[cfg(test)]
mod disclosure_tests {
    use super::validate_r;

    fn chunked(body: &str) -> Vec<u8> {
        format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()).into_bytes()
    }

    #[test]
    fn usage_event_must_start_a_line() {
        let usage = r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2},"model":"m"}"#;
        // At the start of R, or after the previous event's blank line.
        assert!(validate_r(&chunked(&format!("data: {usage}\n\ndata: [DONE]\n\n"))).is_ok());
        assert!(validate_r(&chunked(&format!("x\n\ndata: {usage}\n\ndata: [DONE]\n\n"))).is_ok());
        // "data: " inside a line is not an event start.
        assert!(validate_r(&chunked(&format!("xdata: {usage}\n\ndata: [DONE]\n\n"))).is_err());
    }

    #[test]
    fn chunk_size_lines_are_bare_hex() {
        let usage = r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2},"model":"m"}"#;
        let body = format!("data: {usage}\n\ndata: [DONE]\n\n");
        let n = body.len();
        assert!(validate_r(format!("{n:X}\r\n{body}\r\n0\r\n\r\n").as_bytes()).is_ok());
        for size in [format!("+{n:x}"), format!(" {n:x}"), format!("{n:x} "), format!("{n:x};ext=1"), format!("\t{n:x}"), String::new()] {
            let r = format!("{size}\r\n{body}\r\n0\r\n\r\n");
            assert!(validate_r(r.as_bytes()).is_err(), "accepted chunk size {size:?}");
        }
        let r = format!("{n:x}\r\n{body}\r\n+0\r\n\r\n");
        assert!(validate_r(r.as_bytes()).is_err());
    }
}

#[cfg(test)]
mod usage_shape_tests {
    use super::validate_r;

    fn chunked(body: &str) -> Vec<u8> {
        format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()).into_bytes()
    }
    const OPENROUTER_LAST: &str = r#"{"id":"gen-1","model":"liquid/lfm-2.5-2.6b:free","choices":[{"index":0,"delta":{"content":"","role":"assistant"},"finish_reason":"length","native_finish_reason":"length"}],"usage":{"prompt_tokens":13,"completion_tokens":4}}"#;
    const CLOUDFLARE_LAST: &str = r#"{"id":"id-1","model":"@cf/meta/llama-3.2-1b-instruct","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":14,"completion_tokens":3}}"#;

    #[test]
    fn usage_event_with_an_empty_choice() {
        for ev in [OPENROUTER_LAST, CLOUDFLARE_LAST] {
            assert!(validate_r(&chunked(&format!("data: {ev}\n\ndata: [DONE]\n\n"))).is_ok());
            // One chunk per event, R starting at the event's own line.
            let r = format!("\ndata: {ev}\n\n\r\ne\r\ndata: [DONE]\n\n\r\n0\r\n\r\n");
            assert!(validate_r(r.as_bytes()).is_ok());
        }
        for bad in [
            r#"{"choices":[{"index":0,"delta":{"content":"Hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"reasoning_content":"hm"}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"index":0,"delta":{"audio":{"transcript":"hi"}}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
        ] {
            assert!(validate_r(&chunked(&format!("data: {bad}\n\ndata: [DONE]\n\n"))).is_err(), "{bad}");
        }
    }

    #[test]
    fn usage_on_every_chunk_takes_the_last_event() {
        // Cloudflare: usage on every chunk. The event judged is always the
        // last one before [DONE]; a content chunk there (usage merged into
        // content) is refused.
        let content = r#"{"choices":[{"index":0,"delta":{"content":"Hello"}}],"usage":{"prompt_tokens":0,"completion_tokens":1}}"#;
        let ok = format!("data: {content}\n\ndata: {CLOUDFLARE_LAST}\n\ndata: [DONE]\n\n");
        let v = validate_r(&chunked(&ok)).unwrap();
        assert_eq!(v["usage"]["completion_tokens"], 3);
        let bad = format!("data: {CLOUDFLARE_LAST}\n\ndata: {content}\n\ndata: [DONE]\n\n");
        assert!(validate_r(&chunked(&bad)).is_err());
    }
}

#[cfg(test)]
mod disclosure_line_start_tests {
    use super::validate_r;

    #[test]
    fn r_may_start_at_an_event_line_inside_a_chunk() {
        let usage = r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2},"model":"m"}"#;
        // The usage event and [DONE] in the middle of one big chunk.
        let r = format!("\ndata: {usage}\n\ndata: [DONE]\n\n\r\n0\r\n\r\n").into_bytes();
        assert!(validate_r(&r).is_ok());
        // Split across a chunk boundary after the event.
        let r = format!("\ndata: {usage}\n\n\r\ne\r\ndata: [DONE]\n\n\r\n0\r\n\r\n").into_bytes();
        assert!(validate_r(&r).is_ok());
        // Without the leading LF, a "data: " could be inside a JSON string.
        let r = format!("data: {usage}\n\ndata: [DONE]\n\n\r\n0\r\n\r\n").into_bytes();
        assert!(validate_r(&r).is_err());
    }

    /// Every window the clients choose (the shared vectors) is one this
    /// sidecar settles, and it ends the response.
    #[test]
    fn the_clients_usage_windows_validate() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../conformance/usage-window-vectors.json")).unwrap();
        let mut n = 0;
        for c in all["cases"].as_array().unwrap() {
            let Some(r) = c["r"].as_str() else { continue };
            let name = c["name"].as_str().unwrap();
            assert!(c["response"].as_str().unwrap().ends_with(r), "{name}: r is not a suffix");
            let v = validate_r(r.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(v["usage"]["completion_tokens"], 5, "{name}");
            n += 1;
        }
        assert!(n >= 10);
    }
}

#[cfg(test)]
mod tail_offset_tests {
    use super::first_tail_offset;
    use cu_crypto::aesgcm;
    use zkbench::fixtures;
    use zkbench::proofs::run_pair_ideal;
    use zkbench::statements::{Params, PiC3S, TailRecord, Witness};

    #[test]
    fn the_first_record_keeps_a_content_byte() {
        // R + skip reaches into the first record: the last block boundary
        // that still covers it.
        assert_eq!(first_tail_offset(100, 10, 30), 80);
        assert_eq!(first_tail_offset(100, 10, 110), 0);
        assert_eq!(first_tail_offset(32, 10, 11), 16);
        // The later records alone cover R + skip: the proof still decrypts
        // the first record's last content byte (a tail of >= 2 bytes).
        for content in 1..100 {
            let off = first_tail_offset(content, 50, 40);
            assert_eq!(off % 16, 0);
            assert!(content + 1 - off >= 2, "content {content}: tail from {off}");
        }
        assert_eq!(first_tail_offset(32, 50, 40), 16);
    }

    fn sealed(secret: &cu_crypto::keyschedule::Secret, seq: u64, content: &[u8]) -> Vec<u8> {
        let mut inner = content.to_vec();
        inner.push(0x17);
        let ks = aesgcm::ctr_keystream(&secret.key(), &secret.iv(), seq, inner.len());
        inner.iter().zip(ks).map(|(a, b)| a ^ b).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disclosure_with_an_unneeded_first_record_proves() {
        // Two covered records; the second alone holds R, the first has 32
        // content bytes (a multiple of 16).
        let v = fixtures::v2_secrets();
        let secret = cu_crypto::keyschedule::Secret::new(v.s_ap_0);
        let Params::PiC3S(base) = fixtures::pi_c3s().0 else { unreachable!() };
        let r = base.expected.clone();
        let first = sealed(&secret, 4, &[b'y'; 32]);
        let second = sealed(&secret, 5, &r);
        let params = |off: usize| {
            Params::PiC3S(PiC3S {
                h2: v.h2(),
                records: vec![
                    TailRecord { seq: 4, ct: first[off..].to_vec(), off },
                    TailRecord { seq: 5, ct: second.clone(), off: 0 },
                ],
                expected: r.clone(),
                skip: 0,
                key_updates: 0,
            })
        };
        let witness = Witness::Secret(v.s_ap_0);
        // Starting at the end of its content leaves a 1-byte tail: unprovable.
        assert!(run_pair_ideal(&params(32), &witness).await.is_err());
        let off = first_tail_offset(32, r.len(), r.len());
        let res = run_pair_ideal(&params(off), &witness).await.unwrap();
        assert!(res.iter().all(|c| c.ok), "tail from {off}");
    }
}

#[cfg(test)]
mod relay_log_tests {
    use super::{client_buffer_cap, RelayLog, ZkConnSlot, MAX_SERVER_BYTES, MAX_ZK_CONNS_PER_SESSION};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn raw_logs_stop_at_the_handshake_and_hashes_cover_everything() {
        let mut log = RelayLog::default();
        log.server_bytes(b"hello ", false).unwrap();
        log.server_bytes(b"world", true).unwrap();
        assert_eq!(log.server_raw, b"hello ");
        assert_eq!(log.recv_len, 11);
        assert_eq!(log.recv.hash(), cu_crypto::transcript::hash(b"hello world"));
    }

    #[test]
    fn upstream_bytes_before_the_handshake_are_capped() {
        use super::{MAX_PRE_HANDSHAKE_SERVER_BYTES, MAX_PRE_HANDSHAKE_SERVER_RECORDS};
        let mut log = RelayLog { max_server_bytes: Some(1 << 30), ..RelayLog::default() };
        log.server_bytes(&vec![0; MAX_PRE_HANDSHAKE_SERVER_BYTES], false).unwrap();
        assert!(log.server_bytes(b"x", false).is_err());
        assert_eq!(log.server_raw.len(), MAX_PRE_HANDSHAKE_SERVER_BYTES);
        // Once verified, only the connection's own cap applies.
        log.server_bytes(&vec![0; MAX_PRE_HANDSHAKE_SERVER_BYTES], true).unwrap();
        log.server_records = MAX_PRE_HANDSHAKE_SERVER_RECORDS;
        log.check_pre_handshake_records(false).unwrap();
        log.server_records += 1;
        assert!(log.check_pre_handshake_records(false).is_err());
        log.check_pre_handshake_records(true).unwrap();
    }

    #[test]
    fn nothing_after_the_hello_is_relayed_before_the_provider_answers() {
        use super::{handshake_record_step, hello_unanswered, HsStep, Session, CLIENT_CCS};
        let mut fin = vec![0x17, 3, 3, 0, 0x35];
        fin.extend_from_slice(&[0u8; 0x35]);
        // Before the hello was written: the hello.
        assert_eq!(handshake_record_step(false, 0, false, 0x16, &[0x16]).unwrap(), HsStep::Hello);
        // After it, with no provider byte: every record is held.
        for (ct, raw) in [(0x14u8, &CLIENT_CCS[..]), (0x17, &fin[..]), (0x15, &[0x15, 3, 3, 0, 0][..])] {
            assert_eq!(handshake_record_step(true, 0, false, ct, raw).unwrap(), HsStep::Hold);
        }
        // After the provider's first byte: one exact CCS, then the Finished.
        assert_eq!(handshake_record_step(true, 1, false, 0x14, &CLIENT_CCS).unwrap(), HsStep::Ccs);
        assert!(handshake_record_step(true, 1, true, 0x14, &CLIENT_CCS).is_err());
        assert!(handshake_record_step(true, 1, false, 0x14, &[0x14, 3, 3, 0, 1, 2]).is_err());
        assert!(handshake_record_step(true, 1, false, 0x14, &[0x14, 3, 3, 0, 2, 1, 1]).is_err());
        assert_eq!(handshake_record_step(true, 1, true, 0x17, &fin).unwrap(), HsStep::Finished);
        assert!(handshake_record_step(true, 1, false, 0x15, &[0x15, 3, 3, 0, 0]).is_err());
        // The Finished record exactly: another record version, or padding
        // (a longer record), is refused before it reaches the provider.
        let mut v = fin.clone();
        v[2] = 1;
        assert!(handshake_record_step(true, 1, false, 0x17, &v).is_err());
        let mut padded = vec![0x17, 3, 3, 0, 0x36];
        padded.extend_from_slice(&[0u8; 0x36]);
        assert!(handshake_record_step(true, 1, false, 0x17, &padded).is_err());
        assert!(handshake_record_step(true, 1, false, 0x17, &[0x17, 3, 3, 0, 1, 0]).is_err());

        // A close with no byte after the hello is the provider's in both
        // framings (framing "1.1" reserved request 1 before the hello).
        for framing11 in [true, false] {
            let mut st = Session { ch_sent: true, framing11, req1: framing11, ..Session::default() };
            assert!(super::unanswered_close(&mut st, &RelayLog::default()));
            assert_eq!(st.fault, Some("upstream"));
            let mut answered = RelayLog::default();
            answered.server_bytes(&[0x16], false).unwrap();
            let mut st = Session { ch_sent: true, framing11, req1: framing11, ..Session::default() };
            assert!(!super::unanswered_close(&mut st, &answered));
            assert_eq!(st.fault, None);
        }

        // The zero-response attribution counts only the hello alone.
        let log = RelayLog::default();
        let mut st = Session { ch_sent: true, ..Session::default() };
        assert!(hello_unanswered(&st, &log));
        st.post_hello_records = 1;
        assert!(!hello_unanswered(&st, &log));
        let st = Session { ch_sent: false, ..Session::default() };
        assert!(!hello_unanswered(&st, &log));
        let st = Session { ch_sent: true, ..Session::default() };
        let mut answered = RelayLog::default();
        answered.server_bytes(b"\x16", false).unwrap();
        assert!(!hello_unanswered(&st, &answered));
    }

    #[test]
    fn unverified_client_bytes_and_server_bytes_are_capped() {
        let mut log = RelayLog::default();
        let big = vec![0u8; client_buffer_cap(100) + 1];
        assert!(super::buffer_client(&mut Vec::new(), &big, 100).is_err());

        let chunk = vec![0u8; 1 << 20];
        for _ in 0..MAX_SERVER_BYTES >> 20 {
            log.server_bytes(&chunk, true).unwrap();
        }
        assert!(log.server_bytes(b"x", true).is_err());
    }

    #[test]
    fn only_the_last_body_record_is_kept() {
        let mut log = RelayLog::default();
        for i in 0..1000u16 {
            let l = 18u16.to_be_bytes();
            let p = vec![(i & 0xff) as u8; 18];
            log.client_body_record(super::Record { ctype: 0x17, header: [0x17, 3, 3, l[0], l[1]], payload: p });
        }
        assert_eq!(log.client_app_records, 1000);
        assert_eq!(log.client_app_last.as_ref().unwrap().payload, vec![(999 & 0xff) as u8; 18]);
    }

    #[test]
    fn proof_connections_are_counted() {
        let count = Arc::new(AtomicUsize::new(0));
        let slots: Vec<_> = (0..MAX_ZK_CONNS_PER_SESSION).map(|_| ZkConnSlot::take(&count).unwrap()).collect();
        assert!(ZkConnSlot::take(&count).is_err());
        drop(slots);
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert!(ZkConnSlot::take(&count).is_ok());
    }
}

#[cfg(test)]
mod head_release_tests {
    use super::{relay_body, release_final_record, write_head, Assembled, RelayLog, Session, SessionState};
    use axum::extract::ws::Message;
    use tokio::io::AsyncReadExt;
    use tokio::sync::mpsc;

    async fn pair() -> (tokio::net::tcp::OwnedWriteHalf, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        (c.unwrap().into_split().1, s.unwrap().0)
    }

    #[tokio::test]
    async fn the_head_waits_for_both_the_request_and_the_proof() {
        let (mut tx, mut peer) = pair().await;
        let (to_client, mut from) = mpsc::unbounded_channel::<Message>();
        let mut log = RelayLog::default();
        let mut st = Session {
            state: SessionState::AwaitHead,
            assembled: Some(Assembled { record: b"HEAD".to_vec(), c_commit: [0; 32] }),
            ..Session::default()
        };
        // Requested, proof not yet run: nothing is written.
        st.head_release = Some(b"KU".to_vec());
        write_head(&mut st, &mut log, &to_client, &mut tx).await.unwrap();
        assert!(st.head_release.is_some() && from.try_recv().is_err());
        // The proof completes: the record and the KeyUpdate go out at once.
        st.head_proof_ok = true;
        write_head(&mut st, &mut log, &to_client, &mut tx).await.unwrap();
        assert_eq!(st.state, SessionState::Body);
        assert!(matches!(from.try_recv(), Ok(Message::Text(t)) if t.contains("head_written")));
        drop(tx);
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"HEADKU");
        // A body record split across frames stays buffered for the Body state.
        let (mut tx, _peer) = pair().await;
        let mut whole = vec![23, 3, 3, 0, 20];
        whole.extend([0; 20]);
        let mut st3 = Session {
            state: SessionState::AwaitHead,
            assembled: Some(Assembled { record: b"HEAD".to_vec(), c_commit: [0; 32] }),
            head_release: Some(b"KU".to_vec()),
            head_proof_ok: true,
            body_len: 100,
            held_client: [whole.clone(), whole[..9].to_vec()].concat(),
            ..Session::default()
        };
        write_head(&mut st3, &mut log, &to_client, &mut tx).await.unwrap();
        assert_eq!(st3.state, SessionState::Body);
        assert_eq!((st3.body_records, st3.held_client.as_slice()), (1, &whole[..9]));
        // Proof done but not requested: nothing happens.
        let (mut tx, _peer) = pair().await;
        let mut st2 = Session { head_proof_ok: true, state: SessionState::AwaitHead, ..Session::default() };
        write_head(&mut st2, &mut log, &to_client, &mut tx).await.unwrap();
        assert_eq!(st2.state, SessionState::AwaitHead);
    }

    /// Framing "1.1": the provider closes early (over unread bytes, so with a
    /// reset) while the body is being written. The failed write ends nothing
    /// and claims nothing: the body is still checked, its records count
    /// nowhere as sent, the proven final record is not `body_released`, and
    /// the time of the last real write stays.
    #[tokio::test]
    async fn a_body_write_to_a_provider_that_closed_early_is_no_error() {
        let rec = |content: usize| {
            let mut r = vec![23, 3, 3];
            r.extend(((content + 17) as u16).to_be_bytes());
            r.resize(5 + content + 17, 7);
            r
        };
        for gone in [false, true] {
            let (mut tx, peer) = pair().await;
            let (to_client, mut from) = mpsc::unbounded_channel::<Message>();
            let mut log = RelayLog::default();
            let mut st = Session { state: SessionState::Body, body_len: 4200, suffix: "abcde".into(), ..Session::default() };
            relay_body(&mut st, &mut log, &mut rec(20), &mut tx).await.unwrap();
            let (sent, written_at) = (st.sent.hash(), st.last_write);
            assert!(written_at.is_some() && !st.write_dead);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _kept = if gone {
                drop(peer);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                None
            } else {
                Some(peer)
            };
            // Two more records in one go, then the suffix.
            relay_body(&mut st, &mut log, &mut [rec(4000), rec(175)].concat(), &mut tx).await.unwrap();
            relay_body(&mut st, &mut log, &mut rec(5), &mut tx).await.unwrap();
            assert_eq!((st.write_dead, st.body_records, st.body_bytes), (gone, 4, 4200));
            assert!(st.held.is_some());
            assert_eq!(release_final_record(&mut st, &to_client, &mut tx).await.unwrap(), !gone);
            assert_eq!(st.released, !gone);
            assert_eq!(from.try_recv().is_ok(), !gone, "body_released only for a body that was written");
            if gone {
                assert_eq!((st.sent.hash(), st.last_write), (sent, written_at));
                assert_eq!(log.client_app_records, 2, "the written record and the held one");
                // The body is checked all the same.
                assert!(relay_body(&mut st, &mut log, &mut rec(1), &mut tx).await.is_err());
            }
        }
    }
}

#[cfg(test)]
mod tail_locator_tests {
    use super::locate_tail;

    #[test]
    fn records_after_the_usage_event_are_skipped_only_when_tiny() {
        // Two handshake records, then the response: 80, 70, a KeyUpdate (22)
        // and a close_notify (19).
        let lens = [100, 100, 80, 70, 22, 19];
        assert_eq!(locate_tail(&lens, 2, &[54, 64], Some(2)).unwrap(), vec![2, 3]);
        // The legacy form skips only a close_notify.
        assert!(locate_tail(&lens, 2, &[54, 64], None).is_err());
        assert_eq!(locate_tail(&lens[..5], 2, &[6], None).unwrap(), vec![4]);
        assert_eq!(locate_tail(&lens[..4], 2, &[54], None).unwrap(), vec![3]);
        // Skipping a record that can carry response bytes is refused.
        assert!(locate_tail(&lens, 2, &[64], Some(3)).is_err());
        assert!(locate_tail(&[100, 80, 70, 23], 1, &[54], Some(1)).is_err());
        // Nor may the skip reach into the handshake flight.
        assert!(locate_tail(&[19, 19], 1, &[3], Some(2)).is_err());
        assert!(locate_tail(&lens, 2, &[54, 64], Some(99)).is_err());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn the_chat_head_template_is_checked_at_startup() {
        let good = default_head_template_for("api.venice.ai", 42);
        check_head_template(&good, "api.venice.ai", 42, CHAT_ROUTES).unwrap();
        // The images route is not a chat endpoint, and vice versa.
        assert!(check_head_template(&good, "api.venice.ai", 42, IMAGES_ROUTES).is_err());
        let swap = |from: &str, to: &str| good.replacen(from, to, 1);
        for bad in [
            swap("Content-Length: {LEN}", "Content-Length: 12"),
            swap("{KEY:42}", "{KEY:41}"),
            swap("Host: api.venice.ai", "Host: evil.example"),
            swap("Connection: close", "Connection: keep-alive"),
            swap("Accept-Encoding: identity", "Accept-Encoding: gzip"),
            swap("Bearer {KEY:42}", "Basic {KEY:42}"),
            swap("POST /api/v1/chat/completions", "POST /api/v1/../chat/completions"),
            swap("POST /api/v1/chat/completions", "POST /api/v1/chat/completions?x=1"),
            swap("POST ", "GET "),
            swap("\r\nConnection: close", "\r\nConstructor: x\r\nConnection: close"),
            swap("\r\nConnection: close", "\r\nConnection: close\r\nConnection: close"),
            swap("Connection: close", "Connection:  close"),
            swap("\r\nConnection", "\nConnection"),
            swap("\r\n\r\n", "\r\n\r\nX: {y}\r\n\r\n"),
            good.replace("\r\nContent-Type: application/json", ""),
            swap("POST /api/v1/chat/completions", &format!("POST /{}/api/v1/chat/completions", "a".repeat(16 * 1024))),
        ] {
            assert!(check_head_template(&bad, "api.venice.ai", 42, CHAT_ROUTES).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn run_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cu-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let app = AppState { runs_dir: dir.clone(), ..Arc::try_unwrap(app_state()).ok().unwrap() };
        let run = init_run_dir(&Arc::new(app), "ab").unwrap();
        assert_eq!(std::fs::metadata(&run).unwrap().permissions().mode() & 0o777, 0o700);
        let f = run.join("receipt.json");
        std::fs::write(&f, "old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_receipt(&Some(run.clone()), &serde_json::json!({"x": 1}));
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_to_string(&f).unwrap().contains("\"x\": 1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn rec(ctype: u8, len: usize) -> Record {
        let l = (len as u16).to_be_bytes();
        Record { ctype, header: [ctype, 3, 3, l[0], l[1]], payload: vec![0; len] }
    }

    fn app_state() -> Arc<AppState> {
        Arc::new(AppState {
            key: Arc::new(Zeroizing::new(b"k".repeat(32))),
            offer: Arc::new({
                let mut o: Offer = serde_json::from_str(r#"{"upstream_host": "api.example.com", "http": ["1.1"]}"#).unwrap();
                o.head_template = default_head_template_for("api.example.com", 32);
                o
            }),
            host: "api.example.com".into(),
            upstream: "127.0.0.1:9".into(),
            signer: Arc::new(SigningKey::from_bytes(&[7; 32])),
            runs_dir: std::env::temp_dir(),
            runs_keep: std::time::Duration::from_secs(3600),
            node_settles: true,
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

    fn venice_images() -> ImagesEndpoint {
        let offer: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        let ep = offer.endpoints.images.unwrap();
        ep.validate("api.venice.ai", 42).unwrap();
        ep
    }

    fn images_app() -> Arc<AppState> {
        let mut offer: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        let ep = offer.endpoints.images.as_mut().unwrap();
        ep.head_template = with_key_length(&ep.head_template, 32);
        offer.head_template = with_key_length(&offer.head_template, 32);
        let base = app_state();
        Arc::new(AppState {
            key: base.key.clone(),
            offer: Arc::new(offer),
            host: base.host.clone(),
            upstream: base.upstream.clone(),
            signer: base.signer.clone(),
            runs_dir: base.runs_dir.clone(),
            runs_keep: base.runs_keep,
            node_settles: true,
            sessions: StdMutex::new(HashMap::new()),
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
            max_body: 1 << 20,
            token_hash: None,
            h2_guard: H2Guard::new(H2_WITHDRAW_FOR, None),
            stats: Default::default(),
            stopping: Default::default(),
        })
    }

    #[test]
    fn the_images_suffix_matches_the_shared_test_vector() {
        let ep = venice_images();
        let pins = vec![("format".to_string(), serde_json::json!("webp"))];
        let s = ep.render_suffix("z-image-turbo", 2, &pins);
        assert_eq!(
            s,
            r#","model":"z-image-turbo","variants":2,"return_binary":false,"enhance_prompt":false,"enable_web_search":false,"style_references":[],"format":"webp"}"#
        );
        assert_eq!(ep.check_suffix("z-image-turbo", &s).unwrap(), 2);
        let res = ep.render_suffix("m", 1, &[("resolution".into(), "2K".into()), ("format".into(), "webp".into())]);
        assert_eq!(ep.check_suffix("m", &res).unwrap(), 1);
    }

    #[test]
    fn an_images_suffix_outside_the_offer_is_refused() {
        let ep = venice_images();
        let ok = ep.render_suffix("m", 1, &[("format".into(), "webp".into())]);
        let fixed = r#""return_binary":false,"enhance_prompt":false,"enable_web_search":false,"style_references":[]"#;
        let bad = [
            ok.replace(r#""model":"m""#, r#""model":"other""#),
            ok.replace(r#""variants":1"#, r#""variants":0"#),
            ok.replace(r#""variants":1"#, r#""variants":5"#),
            ok.replace(r#""variants":1"#, r#""variants":"1""#),
            ok.replace(r#""enhance_prompt":false"#, r#""enhance_prompt":true"#),
            ok.replace(&format!(",{fixed}"), ""),
            ok.replace(r#""format":"webp""#, r#""format":"png""#),
            ok.replace(r#""format":"webp""#, r#""quality":"ultra""#),
            ok.replace(r#""format":"webp""#, r#""seed":1"#),
            ok.replace(r#""format":"webp""#, r#""format":"webp","format":"webp""#),
            ok.replace(r#""format":"webp""#, r#""variants":1"#),
            ok.replace(":", ": "),
            ok.trim_start_matches(',').to_string(),
            ok.trim_end_matches('}').to_string(),
            r#","model":"m","variants":1,"x":"}"#.to_string(),
        ];
        for b in bad {
            assert!(ep.check_suffix("m", &b).is_err(), "accepted {b}");
        }
    }

    #[test]
    fn an_offer_with_colliding_image_pins_is_refused() {
        let mut ep = venice_images();
        ep.param_space.insert("enhance_prompt".into(), vec![false.into()]);
        assert!(ep.validate("api.venice.ai", 42).is_err());
        let mut ep = venice_images();
        ep.count_key = "model".into();
        assert!(ep.validate("api.venice.ai", 42).is_err());
        // The count key is the one the route reads.
        let mut ep = venice_images();
        ep.count_key = "n".into();
        let e = ep.validate("api.venice.ai", 42).unwrap_err();
        assert!(format!("{e:#}").contains("count_key"), "{e:#}");
        assert_eq!(image_count_key_for_route("POST /v1/images/generations HTTP/1.1\r\n"), Some("n"));
        assert_eq!(image_count_key_for_route("POST /api/v1/image/generate?x=1 HTTP/1.1\r\n"), Some("variants"));
        assert_eq!(image_count_key_for_route("POST /v1/chat/completions HTTP/1.1\r\n"), None);
        let mut ep = venice_images();
        ep.head_template = ep.head_template.replace("Connection: close", "Connection: keep-alive");
        assert!(ep.validate("api.venice.ai", 42).is_err());
        assert!(venice_images().validate("api.other.ai", 42).is_err());
        for (count, ok) in [(0, false), (1, true), (4, true), (5, false), (10, false)] {
            let mut ep = venice_images();
            ep.max_count = count;
            assert_eq!(ep.validate("api.venice.ai", 42).is_ok(), ok, "max_count {count}");
        }
        for idle in [0, 29, 601] {
            let mut ep = venice_images();
            ep.response_idle_s = idle;
            assert!(ep.validate("api.venice.ai", 42).is_err(), "response_idle_s {idle}");
        }
        // A fixed pin may only switch an extra off.
        for on in [serde_json::json!(true), serde_json::json!(["x"]), serde_json::json!("on"), serde_json::json!(1)] {
            let mut ep = venice_images();
            ep.fixed_pins.push(("embed_exif_metadata".into(), on.clone()));
            assert!(ep.validate("api.venice.ai", 42).is_err(), "fixed pin {on}");
        }
        let mut ep = venice_images();
        ep.fixed_pins.push(("embed_exif_metadata".into(), serde_json::json!(false)));
        assert!(ep.validate("api.venice.ai", 42).is_ok());
        // false under a negated or protective key switches something on or a protection off.
        for k in ["safe_mode", "hide_watermark", "disable_nsfw_check", "Moderation"] {
            let mut ep = venice_images();
            ep.fixed_pins.push((k.into(), serde_json::json!(false)));
            assert!(ep.validate("api.venice.ai", 42).is_err(), "fixed pin {k}");
        }
    }

    #[test]
    fn an_images_block_outside_the_pin_grammar_is_refused() {
        let mut ep = venice_images();
        ep.count_key = "n-images".into();
        assert!(ep.validate("api.venice.ai", 42).is_err());
        let mut ep = venice_images();
        ep.param_space.insert("cfg scale".into(), vec![serde_json::json!(1)]);
        assert!(ep.validate("api.venice.ai", 42).is_err());
        for bad in [serde_json::json!(1.0), serde_json::json!(0.5), serde_json::json!("a\"b"), serde_json::json!(null), serde_json::json!(1u64 << 53)] {
            let mut ep = venice_images();
            ep.param_space.insert("cfg_scale".into(), vec![serde_json::json!(1), bad.clone()]);
            assert!(ep.validate("api.venice.ai", 42).is_err(), "param value {bad}");
        }
        let mut ep = venice_images();
        ep.fixed_pins.push(("bad key".into(), serde_json::json!(false)));
        assert!(ep.validate("api.venice.ai", 42).is_err());
        let mut ep = venice_images();
        ep.param_space.insert("cfg_scale".into(), vec![serde_json::json!(1), serde_json::json!(7)]);
        assert!(ep.validate("api.venice.ai", 42).is_ok());
    }

    fn setup(http: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut v = serde_json::json!({"type": "setup", "v": 3, "http": http, "nonce_c": "11".repeat(32)});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    fn run_setup(app: &Arc<AppState>, v: serde_json::Value) -> Result<(Session, serde_json::Value)> {
        let (s, _rx) = shared(app);
        let (tx, mut out) = mpsc::unbounded_channel();
        let mut st = Session::default();
        if let Err(e) = handle_setup(serde_json::from_value(v)?, app, &s, &tx, &mut st) {
            return Err(e.context(format!("code={:?}", st.code)));
        }
        let Some(Message::Text(t)) = out.try_recv().ok() else { bail!("no ready") };
        Ok((st, serde_json::from_str(&t)?))
    }

    /// A sidecar on a loopback port, serving `app`.
    async fn serve(app: Arc<AppState>) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, router(app)).await.unwrap() });
        addr
    }

    /// A sidecar asked to stop refuses a new session as the node's doing, lets
    /// the live ones end, and waits for them no longer than the limit.
    #[tokio::test]
    async fn a_stopping_sidecar_refuses_setups_and_waits_for_its_sessions() {
        use futures::SinkExt;
        let app = app_state();
        assert!(drained(&app, std::time::Duration::ZERO).await, "nothing to wait for");
        app.stopping.store(false, std::sync::atomic::Ordering::SeqCst);
        let addr = serve(app.clone()).await;
        let url = format!("ws://{addr}/session");
        let (live, _) = tokio_tungstenite::connect_async(url.as_str()).await.unwrap();
        while app.stats.tasks.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let t = std::time::Instant::now();
        assert!(!drained(&app, std::time::Duration::from_millis(200)).await, "a live session holds it until the limit");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        // The session that connected before the stop but sets up after it.
        let mut ws = live;
        let setup = format!(r#"{{"type":"setup","v":3,"http":"1.1","nonce_c":"{}"}}"#, "ab".repeat(32));
        ws.send(tokio_tungstenite::tungstenite::Message::Text(setup.into())).await.unwrap();
        let e = error_frame(&mut ws).await;
        assert_eq!(e["fault"], "node", "{e}");
        assert!(e["reason"].as_str().unwrap().contains("restarting"), "{e}");
        drop(ws);
        assert!(drained(&app, std::time::Duration::from_secs(10)).await);
    }

    /// The `error` frame a session ends with (other frames before it are skipped).
    async fn error_frame<S>(ws: &mut S) -> serde_json::Value
    where
        S: futures::Stream<Item = Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        use futures::StreamExt;
        loop {
            let m = tokio::time::timeout(std::time::Duration::from_secs(10), ws.next()).await.expect("no error frame in time");
            match m {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "error" {
                        return v;
                    }
                }
                Some(Ok(_)) => {}
                other => panic!("the session ended without an error frame: {other:?}"),
            }
        }
    }

    /// A client message larger than the sidecar buffers (but within what the
    /// node forwards) is the client's doing: an `error` frame with 413 and
    /// `frame_too_large`, without `fault`, before and after the setup.
    #[tokio::test]
    async fn an_oversized_client_message_is_the_clients_error() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message as M;
        let app = Arc::new(AppState {
            max_body: 8 << 20,
            slots: Arc::new(tokio::sync::Semaphore::new(8)),
            ..Arc::try_unwrap(app_state()).ok().unwrap()
        });
        let addr = serve(app.clone()).await;
        let url = format!("ws://{addr}/session");
        let big = vec![0x17u8; 9 << 20];
        assert!(big.len() > client_buffer_cap(app.max_body));
        // After the setup, while the 2PC runs.
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws.send(M::Text(setup("1.1", serde_json::json!({})).to_string().into())).await.unwrap();
        ws.send(M::Binary(big.clone().into())).await.unwrap();
        let e = error_frame(&mut ws).await;
        assert_eq!((e["status"].as_u64(), e["code"].as_str()), (Some(413), Some("frame_too_large")), "{e}");
        assert!(e.get("fault").is_none(), "{e}");
        // Before the setup.
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws.send(M::Binary(big.clone().into())).await.unwrap();
        let e = error_frame(&mut ws).await;
        assert_eq!((e["status"].as_u64(), e["code"].as_str()), (Some(413), Some("frame_too_large")), "{e}");
        assert!(e.get("fault").is_none(), "{e}");
        // An oversized text frame after the setup.
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws.send(M::Text(setup("1.1", serde_json::json!({})).to_string().into())).await.unwrap();
        ws.send(M::Text(" ".repeat(9 << 20).into())).await.unwrap();
        let e = error_frame(&mut ws).await;
        assert_eq!((e["status"].as_u64(), e["code"].as_str()), (Some(413), Some("frame_too_large")), "{e}");
        assert!(e.get("fault").is_none(), "{e}");
    }

    /// `GET path` on a loopback sidecar; the status and the body.
    async fn http_get(addr: std::net::SocketAddr, path: &str, token: Option<&str>) -> (u16, String) {
        use tokio::io::AsyncWriteExt;
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8(out).unwrap();
        let status = text[9..12].parse().unwrap();
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn healthz_reports_versions_framings_and_sessions_behind_the_token() {
        let token = "a-node-token-of-some-length";
        let app = Arc::new(AppState {
            token_hash: Some(cu_crypto::transcript::hash(token.as_bytes())),
            ..Arc::try_unwrap(app_state()).ok().unwrap()
        });
        let addr = serve(app.clone()).await;
        assert_eq!(http_get(addr, "/healthz", None).await.0, 401);
        assert_eq!(http_get(addr, "/healthz", Some("another-token-of-some-length")).await.0, 401);
        let (status, body) = http_get(addr, "/healthz", Some(token)).await;
        assert_eq!(status, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["protocol"], 3);
        assert_eq!(v["twopc"], "split-public-3");
        assert_eq!(v["proof_channel"], zkbench::channel::CHANNEL_VERSION);
        assert!(v["commit"].is_string());
        assert_eq!(v["http"], serde_json::json!(["1.1"]));
        assert_eq!((v["h2_withdrawn"].as_bool(), v["h2_withdrawn_secs_left"].as_u64(), v["h2_failed_opens"].as_u64()), (Some(false), Some(0), Some(0)));
        assert_eq!(v["sessions"], serde_json::json!({"active": 0, "armed": 0, "with_provider_connection": 0}));
        // Nothing else: no key, no session ids, no token.
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        let mut want = vec!["commit", "h2_failed_opens", "h2_withdrawn", "h2_withdrawn_secs_left", "http", "proof_channel", "protocol", "sessions", "twopc", "version"];
        want.sort();
        assert_eq!(keys, want);
        assert!(!body.contains(token) && !body.contains("kkkk"));
        // A session that has set up counts as active.
        use futures::SinkExt;
        let (mut ws, _) = tokio_tungstenite::connect_async(
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{addr}/session"))
                .map(|mut r| {
                    r.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
                    r
                })
                .unwrap(),
        )
        .await
        .unwrap();
        ws.send(tokio_tungstenite::tungstenite::Message::Text(setup("1.1", serde_json::json!({})).to_string().into())).await.unwrap();
        let mut active = 0;
        for _ in 0..50 {
            let v: serde_json::Value = serde_json::from_str(&http_get(addr, "/healthz", Some(token)).await.1).unwrap();
            active = v["sessions"]["active"].as_u64().unwrap();
            if active == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(active, 1);
        drop(ws);
        // A withdrawn "2" shows, with the failed opens and the time left.
        let mut offer = (*app.offer).clone();
        offer.http = vec!["2".into(), "1.1".into()];
        let h2app = Arc::new(AppState { offer: Arc::new(offer), token_hash: None, ..Arc::try_unwrap(app_state()).ok().unwrap() });
        let addr = serve(h2app.clone()).await;
        let v: serde_json::Value = serde_json::from_str(&http_get(addr, "/healthz", None).await.1).unwrap();
        assert_eq!(v["http"], serde_json::json!(["2", "1.1"]));
        for _ in 0..H2_FAILS_TO_WITHDRAW {
            h2app.h2_guard.failed("test");
        }
        let v: serde_json::Value = serde_json::from_str(&http_get(addr, "/healthz", None).await.1).unwrap();
        assert_eq!(v["http"], serde_json::json!(["1.1"]));
        assert_eq!(v["h2_withdrawn"], true);
        assert_eq!(v["h2_failed_opens"], H2_FAILS_TO_WITHDRAW);
        assert!(v["h2_withdrawn_secs_left"].as_u64().unwrap() > H2_WITHDRAW_FOR.as_secs() - 5);
    }

    #[test]
    fn the_version_names_what_the_sidecar_speaks() {
        let v = version_info();
        assert_eq!(v["protocol"], 3);
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert!(!v["commit"].as_str().unwrap().is_empty());
        // The 2PC name is the one the transport's version tag carries.
        assert_eq!(twopc::VERSION_TAG, format!("routstr-2pc/{}\n", v["twopc"].as_str().unwrap()).as_bytes());
        assert_eq!(v["proof_channel"], zkbench::channel::CHANNEL_VERSION);
        let line = version_line();
        assert!(line.starts_with("cu-sidecar ") && line.contains(" protocol=3 twopc=split-public-3 proof_channel="), "{line}");
    }

    #[test]
    fn the_offer_host_is_the_verified_host() {
        let mut offer: Offer = serde_json::from_str(include_str!("../offer.venice.json")).unwrap();
        let named = offer.upstream_host.clone();
        assert!(!named.is_empty());
        check_offer_host(&mut offer, &named).unwrap();
        assert_eq!(offer.upstream_host, named);
        // Another host, or the same one spelled with a port: refused, unchanged.
        for other in ["api.example.com", "127.0.0.1", &format!("{named}:443"), ""] {
            let mut o = offer.clone();
            assert!(check_offer_host(&mut o, other).is_err(), "{other}");
            assert_eq!(o.upstream_host, named);
        }
        // An offer without a host takes the verified one.
        offer.upstream_host.clear();
        check_offer_host(&mut offer, "api.example.com").unwrap();
        assert_eq!(offer.upstream_host, "api.example.com");
    }

    #[test]
    fn a_setup_names_the_framing_and_no_request() {
        let app = images_app();
        let (st, ready) = run_setup(&app, setup("1.1", serde_json::json!({"armed": true}))).unwrap();
        assert!(st.framing11 && !st.req1 && st.h2.is_none());
        assert_eq!((ready["v"].as_u64(), ready["http"].as_str(), ready["armed"].as_bool()), (Some(3), Some("1.1"), Some(true)));
        assert!(ready.get("head_len").is_none() && ready.get("suffix").is_none());
        let (st, ready) = run_setup(&app, setup("2", serde_json::json!({}))).unwrap();
        assert!(st.h2.is_some() && !st.framing11);
        assert_eq!(ready["http"], "2");
        assert!(ready["head_len"].as_u64().is_some() && ready["h2"].is_object());
        // Request terms, another framing, a number for `http`.
        for bad in [
            setup("1.1", serde_json::json!({"model": "m"})),
            setup("1.1", serde_json::json!({"max_tokens": 7})),
            setup("2", serde_json::json!({"len": 100})),
            setup("2", serde_json::json!({"kind": "chat"})),
            setup("1.1", serde_json::json!({"suffix": "x"})),
            setup("1.1", serde_json::json!({"count": 1})),
            setup("3", serde_json::json!({})),
            setup("1.1", serde_json::json!({"http": 2})),
            setup("1.1", serde_json::json!({"http": null})),
        ] {
            assert!(run_setup(&app, bad.clone()).is_err(), "accepted {bad}");
        }
        // A v2 setup, or none: the upgrade error.
        for old in [serde_json::json!({"v": 2}), serde_json::json!({"v": null}), serde_json::json!({"v": "3"})] {
            let e = run_setup(&app, setup("1.1", old)).err().unwrap();
            assert!(format!("{e:#}").contains("upgrade_required"), "{e:#}");
        }
        let v2 = serde_json::json!({"type": "setup", "nonce_c": "11".repeat(32), "model": "m", "max_tokens": 7, "len": 100});
        assert!(format!("{:#}", run_setup(&app, v2).err().unwrap()).contains("code=Some(\"upgrade_required\")"));
        // A framing the offer does not list.
        let mut offer = (*app.offer).clone();
        offer.http = vec!["1.1".into()];
        let only11 = Arc::new(AppState { offer: Arc::new(offer), key: app.key.clone(), host: app.host.clone(), upstream: app.upstream.clone(), signer: app.signer.clone(), runs_dir: app.runs_dir.clone(), runs_keep: app.runs_keep, node_settles: false, sessions: StdMutex::new(HashMap::new()), slots: app.slots.clone(), max_body: app.max_body, token_hash: None, h2_guard: H2Guard::new(H2_WITHDRAW_FOR, None), stats: Default::default(), stopping: Default::default() });
        assert!(run_setup(&only11, setup("2", serde_json::json!({}))).is_err());
        // Withdrawn: refused as the provider's fault.
        for _ in 0..H2_FAILS_TO_WITHDRAW {
            app.h2_guard.failed("test");
        }
        let e = run_setup(&app, setup("2", serde_json::json!({}))).err().unwrap();
        assert!(format!("{e:#}").contains("h2_withdrawn"), "{e:#}");
        run_setup(&app, setup("1.1", serde_json::json!({}))).unwrap();
    }

    fn request_1(app: &Arc<AppState>, st: &mut Session, kind: Option<&str>, model: &str, max_tokens: u64, body_len: usize, suffix: Option<&str>, count: Option<u64>) -> Result<serde_json::Value> {
        let (tx, mut out) = mpsc::unbounded_channel();
        request_11(app, &tx, st, 1, kind, model.into(), max_tokens, body_len, suffix, count)?;
        let Some(Message::Text(t)) = out.try_recv().ok() else { bail!("no request_ok") };
        Ok(serde_json::from_str(&t)?)
    }

    #[test]
    fn request_1_of_framing_11_fixes_the_head_and_the_suffix() {
        let app = images_app();
        let new = || run_setup(&app, setup("1.1", serde_json::json!({}))).unwrap().0;
        let suffix = venice_images().render_suffix("m", 3, &[("format".into(), "webp".into())]);
        let mut st = new();
        let ok = request_1(&app, &mut st, Some("images"), "m", 0, 500, Some(&suffix), Some(3)).unwrap();
        assert_eq!(st.images_count, Some(3));
        assert_eq!((ok["type"].as_str(), ok["n"].as_u64(), ok["suffix"].as_str()), (Some("request_ok"), Some(1), Some(suffix.as_str())));
        assert!(st.head_template.starts_with("POST /api/v1/image/generate "));
        assert_eq!(ok["head_len"].as_u64(), Some(st.head_len as u64));
        // One request per connection: a second is a protocol error, not a refusal.
        let e = request_1(&app, &mut st, None, "m", 7, 500, None, None).unwrap_err();
        assert!(!e.is::<Refused>());
        let mut st = new();
        let ok = request_1(&app, &mut st, None, "m", 7, 500, None, None).unwrap();
        assert_eq!(ok["suffix"], app.offer.chat.render("m", 7));
        assert!(st.req1 && st.body_len == 500 && st.images_count.is_none());
        // Terms the sidecar does not serve are refusals: the connection
        // stays armed and takes another request 1.
        let mut st = new();
        let cap = app.offer.max_tokens_cap;
        let refused: Vec<Box<dyn Fn(&mut Session) -> Result<serde_json::Value>>> = vec![
            Box::new(|st| request_1(&app, st, Some("video"), "m", 7, 500, None, None)),
            Box::new(|st| request_1(&app, st, None, "m", cap + 1, 500, None, None)),
            Box::new(|st| request_1(&app, st, None, "m", 0, 500, None, None)),
            Box::new(|st| request_1(&app, st, None, "m", 7, 5, None, None)),
            Box::new(|st| request_1(&app, st, None, "m", 7, app.max_body + 1, None, None)),
            Box::new(|st| request_1(&app, st, None, "m", 7, 500, Some("x"), None)),
            Box::new(|st| request_1(&app, st, None, "m", 7, 500, None, Some(1))),
            Box::new(|st| request_1(&app, st, Some("images"), "m", 0, 500, None, None)),
            Box::new(|st| request_1(&app, st, Some("images"), "m", 0, 500, Some(&suffix), Some(2))),
            Box::new(|st| request_1(&app, st, Some("images"), "m", 7, 500, Some(&suffix), None)),
        ];
        for (i, f) in refused.iter().enumerate() {
            let e = f(&mut st).unwrap_err();
            assert!(e.is::<Refused>(), "case {i}: {e:#}");
            assert!(!st.req1, "case {i}");
        }
        request_1(&app, &mut st, None, "m", 7, 500, None, None).unwrap();
        // A wrong number is a protocol error.
        let mut st = new();
        let (tx, _out) = mpsc::unbounded_channel();
        let e = request_11(&app, &tx, &mut st, 2, None, "m".into(), 7, 500, None, None).unwrap_err();
        assert!(!e.is::<Refused>());
        // A sidecar without the images endpoint refuses image requests.
        let plain = app_state();
        let mut st = run_setup(&plain, setup("1.1", serde_json::json!({}))).unwrap().0;
        assert!(request_1(&plain, &mut st, Some("images"), "m", 0, 500, Some(&suffix), None).unwrap_err().is::<Refused>());
    }

    fn body_record(content: usize) -> Vec<u8> {
        let n = content + 17;
        let mut r = vec![0x17, 3, 3, (n >> 8) as u8, n as u8];
        r.resize(5 + n, 0xaa);
        r
    }

    #[tokio::test]
    async fn the_final_record_of_framing_11_is_the_suffix_alone_and_waits_for_pi_win() {
        let app = app_state();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut up, _) = l.accept().await.unwrap();
        let (_r, mut w) = c.into_split();
        let new = || {
            let mut st = run_setup(&app, setup("1.1", serde_json::json!({}))).unwrap().0;
            request_1(&app, &mut st, None, "m", 7, 0, None, None).unwrap_err();
            let suffix = app.offer.chat.render("m", 7);
            request_1(&app, &mut st, None, "m", 7, 300 + suffix.len(), None, None).unwrap();
            st.state = SessionState::Body;
            st.ap = Some(Box::new(ApN { k0: Zeroizing::new([0; 16]), iv0: Zeroizing::new([0; 12]), h1: [0x11; 32], h2: [0x22; 32], hk: [0x33; 32] }));
            (st, suffix)
        };
        // Honest: 300 private bytes, then the suffix alone.
        let (mut st, suffix) = new();
        let (s, _rx) = shared(&app);
        let (tx, mut out) = mpsc::unbounded_channel();
        let mut log = RelayLog::default();
        let mut buf = body_record(300);
        buf.extend(body_record(suffix.len()));
        relay_body(&mut st, &mut log, &mut buf, &mut w).await.unwrap();
        assert!(st.held.is_some() && !st.released);
        final_record_params(&s, &tx, &mut st, &log).unwrap();
        final_record_params(&s, &tx, &mut st, &log).unwrap();
        let Some(Message::Text(t)) = out.try_recv().ok() else { panic!("no zk_params") };
        assert!(out.try_recv().is_err(), "the parameters are sent once");
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        assert_eq!((v["proof"].as_str(), v["purpose"].as_str(), v["first_seq"].as_u64(), v["count"].as_u64()), (Some("pi_win"), Some("records"), Some(1), Some(1)));
        let Params::PiWin(p) = serde_json::from_value(v["params"].clone()).unwrap() else { panic!() };
        assert_eq!(p.anchor, [0x11; 32]);
        assert_eq!(p.windows.len(), 1);
        let mut want = suffix.as_bytes().to_vec();
        want.push(0x17);
        assert_eq!((p.windows[0].seq, p.windows[0].off, p.windows[0].sel_start), (1, 0, 0));
        assert_eq!(p.windows[0].expected, want);
        assert_eq!(p.windows[0].ct.len(), want.len());
        // Only the first record reached the upstream.
        let mut got = vec![0u8; 1 << 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), up.read(&mut got)).await.unwrap().unwrap();
        assert_eq!(n, body_record(300).len());
        assert!(tokio::time::timeout(std::time::Duration::from_millis(150), up.read(&mut got)).await.is_err());
        // The suffix at the end of a larger record, a final record longer
        // than the suffix, or bytes past the declared length: refused.
        let (mut st, suffix) = new();
        let mut buf = body_record(300 + suffix.len());
        assert!(relay_body(&mut st, &mut RelayLog::default(), &mut buf, &mut w).await.is_err());
        let (mut st, suffix) = new();
        let mut buf = body_record(299);
        buf.extend(body_record(suffix.len() + 1));
        assert!(relay_body(&mut st, &mut RelayLog::default(), &mut buf, &mut w).await.is_err());
        let (mut st, suffix) = new();
        let mut buf = body_record(300);
        buf.extend(body_record(suffix.len() + 5));
        assert!(relay_body(&mut st, &mut RelayLog::default(), &mut buf, &mut w).await.is_err());
        // The body in more records than a client writes (at most 3 here):
        // two and the suffix pass, four and the suffix are refused.
        let (mut st, suffix) = new();
        let mut buf = [body_record(150), body_record(150), body_record(suffix.len())].concat();
        relay_body(&mut st, &mut RelayLog::default(), &mut buf, &mut w).await.unwrap();
        assert!(st.held.is_some());
        let (mut st, suffix) = new();
        let mut buf = [body_record(75), body_record(75), body_record(75), body_record(75), body_record(suffix.len())].concat();
        let e = relay_body(&mut st, &mut RelayLog::default(), &mut buf, &mut w).await.unwrap_err();
        assert!(e.to_string().contains("more than 3 records"), "{e}");
    }

    #[test]
    fn accept_is_for_attested_image_sessions_once() {
        let app = images_app();
        let (s, _rx) = shared(&app);
        let (tx, mut out) = mpsc::unbounded_channel();
        let mut st = Session { images_count: Some(2), model: "m".into(), sid: Some("ab".into()), ..Session::default() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (_r, mut w) = c.into_split();
            let mut log = RelayLog::default();
            let mut go = |st: &mut Session| {
                let msg = ClientMsg::Accept { n: Some(1), server_records: None };
                let fut = handle_control(msg, &app, &s, &tx, st, &mut log, &mut w);
                futures_executor_block(fut)
            };
            st.state = SessionState::Body;
            assert!(go(&mut st).is_err(), "before the attestation");
            st.state = SessionState::Attested;
            assert!(go(&mut st).is_err(), "before π_WIN");
            st.released = true;
            go(&mut st).unwrap();
            let Some(Message::Text(t)) = out.try_recv().ok() else { panic!("no usage frame") };
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            assert_eq!(v["usage"], serde_json::json!({"flat": true, "kind": "images", "count": 2}));
            assert_eq!(v["model"], "m");
            assert_eq!(st.state, SessionState::Settled);
            st.state = SessionState::Attested;
            assert!(go(&mut st).is_err(), "twice");
            let mut chat = Session { state: SessionState::Attested, released: true, ..Session::default() };
            assert!(go(&mut chat).is_err(), "on a chat session");
            let mut disclosed = Session { images_count: Some(1), state: SessionState::Attested, released: true, disclosed: true, ..Session::default() };
            assert!(go(&mut disclosed).is_err(), "after a disclosure");
            // An image session discloses only an error head, never a usage event.
            let mut img = Session { images_count: Some(1), state: SessionState::Attested, released: true, ..Session::default() };
            let usage = ClientMsg::Disclose {
                r: hex::encode(b"data: {\"usage\":{}}\n\n"),
                tail_lens: vec![40],
                skip: 0,
                key_updates: 0,
                epoch_start: 0,
                trailing: None,
                n: Some(1),
                server_records: None,
            };
            let err = futures_executor_block(handle_control(usage, &app, &s, &tx, &mut img, &mut log, &mut w)).unwrap_err();
            assert!(err.to_string().contains("only an error head"), "{err}");
        });
    }

    /// Framing "1.1": a client `epoch_start` past the records received (or
    /// one that would overflow with the handshake records) is a client error
    /// in both disclosures, never a wrap or a panic.
    #[test]
    fn an_epoch_start_out_of_range_is_refused_in_framing_11() {
        let app = images_app();
        let (s, _rx) = shared(&app);
        let (tx, _out) = mpsc::unbounded_channel();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (_r, mut w) = c.into_split();
            let hs = 2usize;
            for e in [usize::MAX - hs + 1, usize::MAX - hs, usize::MAX, 1 << 40] {
                for head in [false, true] {
                    let mut log = RelayLog::default();
                    let mut st = Session { state: SessionState::Attested, released: true, model: "m".into(), ..Session::default() };
                    st.handshake = Some(HandshakeInfo {
                        client_hs: [0; 32],
                        server_hs: [0; 32],
                        th_sh: [1; 32],
                        th_sf: [2; 32],
                        cert_chain_hash: [3; 32],
                        leaf_der: Vec::new(),
                        server_handshake_records: hs,
                        alpn: Some(b"http/1.1".to_vec()),
                    });
                    let r = if head { hex::encode(b"HTTP/1.1 400 Bad Request\r\n\r\n") } else { hex::encode(b"\ndata: {}") };
                    let msg = if head {
                        ClientMsg::DiscloseHead { n: 1, record: None, r, tail_lens: vec![40], skip: 0, trailing: None, key_updates: 1, epoch_start: e }
                    } else {
                        ClientMsg::Disclose { r, tail_lens: vec![40], skip: 0, key_updates: 1, epoch_start: e, trailing: None, n: Some(1), server_records: None }
                    };
                    let res = futures_executor_block(handle_control(msg, &app, &s, &tx, &mut st, &mut log, &mut w));
                    let err = res.unwrap_err().to_string();
                    assert!(err.contains("epoch_start"), "head={head} {e}: {err}");
                }
            }
        });
    }

    /// Poll a future that never actually waits (the accept path does no I/O).
    fn futures_executor_block<F: std::future::Future>(f: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("accept waited"),
        }
    }

    #[test]
    fn an_image_session_caps_the_response_at_its_endpoint_limit() {
        let mut log = RelayLog { max_server_bytes: Some(10), ..RelayLog::default() };
        assert!(log.server_bytes(&[0; 8], true).is_ok());
        assert!(log.server_bytes(&[0; 3], true).is_err());
    }

    #[test]
    fn the_chat_suffix_renders_from_the_offer() {
        let s = venice_chat().render("m", 5);
        assert_eq!(
            s,
            r#","model":"m","max_tokens":5,"max_completion_tokens":5,"n":1,"stream":true,"stream_options":{"include_usage":true},"venice_parameters":{"enable_web_search":"off","include_venice_system_prompt":false}}"#
        );
        let keys: Vec<String> = serde_json::from_str::<Pairs>(&format!("{{{}", &s[1..])).unwrap().0.into_iter().map(|p| p.0).collect();
        assert_eq!(keys, venice_chat().keys());
        // Object members render sorted, whatever order the file wrote them in.
        let mut c = ChatSuffix::default();
        c.fixed_pins.push(("x".into(), serde_json::from_str(r#"{"b":false,"a":"off"}"#).unwrap()));
        assert!(c.render("m", 1).ends_with(r#""x":{"a":"off","b":false}}"#));
        assert!(ChatSuffix::default().validate().is_ok());
        assert!(venice_chat().validate().is_ok());
    }

    #[test]
    fn a_chat_block_clients_would_refuse_is_refused_at_startup() {
        let with = |k: &str, v: serde_json::Value| {
            let mut c = ChatSuffix::default();
            c.fixed_pins.push((k.into(), v));
            c.validate()
        };
        use serde_json::json;
        for (k, v) in [
            ("temperature", json!(2)),
            ("tools", json!([{"type": "function"}])),
            ("reasoning", json!({"effort": "high"})),
            ("web_search", json!("on")),
            ("x", json!(null)),
            ("x", json!(0.5)),
            ("x", json!("a\"b")),
            ("max_output_tokens", json!(false)),
            ("model", json!(false)),
            ("n", json!(false)),
            ("1x", json!(false)),
            ("stream", json!(false)),
            // An empty object is not off; a negated or protective key, at
            // any depth, cannot be judged by its value.
            ("web_search_options", json!({})),
            ("reasoning", json!({"exclude": false})),
            ("disable_thinking", json!(false)),
            ("venice_parameters", json!({"disable_thinking": false})),
            ("x", json!({"y": {"No_Logging": false}})),
            ("safe_mode", json!(false)),
            ("extras", json!({"content_filter": "off"})),
            ("skip_x", json!([])),
        ] {
            assert!(with(k, v.clone()).is_err(), "{k}={v} accepted");
        }
        assert!(with("parallel_tool_calls", json!(false)).is_ok());
        assert!(with("extras", json!({"search": "off", "tags": []})).is_ok());
        let mut c = ChatSuffix::default();
        c.fixed_pins.retain(|(k, _)| k != "stream_options");
        assert!(c.validate().is_err(), "stream_options is required");
        for so in [json!({"include_usage": false}), json!({"include_usage": true, "include_obfuscation": false}), json!({})] {
            let mut c = ChatSuffix::default();
            c.fixed_pins[2].1 = so.clone();
            assert!(c.validate().is_err(), "stream_options {so} accepted");
        }
        // The node reserves for one completion under every cap alias.
        let mut c = ChatSuffix::default();
        c.fixed_pins.retain(|(k, _)| k != "n");
        assert!(c.validate().is_err(), "n is required");
        for caps in [vec![], vec!["max_tokens", "max_tokens"], vec!["temperature"], vec!["max_completion_tokens"], vec!["max_tokens"]] {
            let c = ChatSuffix { cap_keys: caps.iter().map(|k| k.to_string()).collect(), ..ChatSuffix::default() };
            assert!(c.validate().is_err(), "{caps:?} accepted");
        }
        let mut c = ChatSuffix::default();
        c.fixed_pins.push(("big".into(), json!(vec!["off"; 200])));
        assert!(c.validate().is_err(), "pins past the size limit");
    }

    #[test]
    fn an_error_head_is_a_strict_status_line_and_headers() {
        let ok = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(validate_error_head(ok).unwrap()["error_status"], 503);
        // A reason phrase or header value carrying an event-stream line end.
        assert!(validate_error_head(b"HTTP/1.1 503 x\"}]}\n\n\r\nA: b\r\n\r\n").is_err());
        assert!(validate_error_head(b"HTTP/1.1 503 x\r\nA: b\n\r\n\r\n").is_err());
        assert!(validate_error_head(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\n").is_err());
        assert!(validate_error_head(b"HTTP/1.1 503 x\r\n1a3\r\n\r\n").is_err());
    }

    #[test]
    fn anything_but_a_client_hello_is_refused_before_the_dial() {
        const H: &str = "api.example.com";
        let mut st = Session::default();
        // Before the key share: a handshake record is awaited, anything else refused.
        assert!(!check_hello(&mut st, &[], H).unwrap());
        assert!(!check_hello(&mut st, &[tls::CT_HANDSHAKE, 3, 1], H).unwrap());
        assert!(check_hello(&mut st, &[CT_APPLICATION_DATA], H).is_err());
        st.joint = Some([4; 65]);
        let mut garbage = rec(tls::CT_HANDSHAKE, 8).bytes();
        assert!(!check_hello(&mut st, &garbage[..7], H).unwrap());
        garbage[5] = tls::HS_CLIENT_HELLO;
        assert!(check_hello(&mut st, &garbage, H).is_err());
        assert!(!st.ch_checked);
    }

    /// The canonical ClientHello of `joint` in a record with the given version.
    fn hello_record(joint: &[u8; 65], host: &str, h2: bool, version: [u8; 2]) -> Vec<u8> {
        let msg = tls_v2::canonical_client_hello(&[5; 32], &[6; 32], host, joint, h2).unwrap();
        let mut r = vec![tls::CT_HANDSHAKE, version[0], version[1], (msg.len() >> 8) as u8, msg.len() as u8];
        r.extend_from_slice(&msg);
        r
    }

    #[test]
    fn only_the_canonical_client_hello_record_makes_the_sidecar_dial() {
        const H: &str = "api.example.com";
        let joint = [4u8; 65];
        let fresh = || Session { joint: Some(joint), ..Session::default() };
        // Framing "1.1" (no `h2` state): the http/1.1 hello, one record, version 03 03.
        let ok = hello_record(&joint, H, false, [3, 3]);
        let mut st = fresh();
        assert!(check_hello(&mut st, &ok, H).unwrap());
        assert!(st.ch_checked);
        // Without the key share yet: wait, nothing checked.
        let mut st = Session::default();
        assert!(!check_hello(&mut st, &ok, H).unwrap());
        assert!(!st.ch_checked);
        let refused = |bytes: &[u8], host: &str, why: &str| {
            let mut st = fresh();
            assert!(check_hello(&mut st, bytes, host).is_err(), "{why}");
            assert!(!st.ch_checked, "{why}");
        };
        refused(&hello_record(&joint, H, false, [3, 1]), H, "record version 03 01");
        refused(&hello_record(&joint, H, true, [3, 3]), H, "the h2 hello on a framing-1.1 connection");
        refused(&ok, "other.example.com", "another SNI than the offer's host");
        let mut other = joint;
        other[9] = 9;
        refused(&hello_record(&other, H, false, [3, 3]), H, "another share");
        // The hello split over two records, or followed by a second message.
        let msg = &ok[5..];
        let mut split = vec![tls::CT_HANDSHAKE, 3, 3, 0, 100];
        split.extend_from_slice(&msg[..100]);
        split.extend_from_slice(&[tls::CT_HANDSHAKE, 3, 3, 0, (msg.len() - 100) as u8]);
        split.extend_from_slice(&msg[100..]);
        refused(&split, H, "a fragmented hello");
        let mut two = vec![tls::CT_HANDSHAKE, 3, 3, 0, (msg.len() + 4) as u8];
        two.extend_from_slice(msg);
        two.extend_from_slice(&[tls::HS_CLIENT_HELLO, 0, 0, 0]);
        refused(&two, H, "two messages in the record");
    }

    #[test]
    fn each_proof_runs_once_per_session() {
        let app = app_state();
        let (s, _rx) = shared(&app);
        // π_NK once per connection; π_WIN and π_C3S once per parameter set.
        assert!(s.claim_proof("pi_nk").is_ok());
        assert!(s.claim_proof("pi_nk").is_err());
        assert!(s.claim_proof("pi_c3s").is_err(), "no parameters yet");
        let (p, _) = zkbench::fixtures::pi_c3s();
        for _ in 0..2 {
            s.set_params("pi_c3s", p.clone());
            assert!(s.claim_proof("pi_c3s").is_ok());
            assert!(s.claim_proof("pi_c3s").is_err());
        }
        assert!(s.claim_proof("pi_win").is_err());
    }

    #[test]
    fn a_huge_chunk_size_is_an_error_not_a_panic() {
        // 16 hex digits = usize::MAX: the bounds arithmetic must not wrap.
        assert!(validate_r(b"ffffffffffffffff\r\nAAAA\r\n0\r\n\r\n").is_err());
        assert!(validate_r(b"fffffffffffffffe\r\nAAAA\r\n0\r\n\r\n").is_err());
        assert!(validate_r(b"\ndata: x\r\nffffffffffffffff\r\nAAAA\r\n0\r\n\r\n").is_err());
        // A chunk ending exactly at the end of R, without its CRLF.
        assert!(validate_r(b"4\r\nAAAA").is_err());
    }

    #[test]
    fn the_first_tail_offset_keeps_what_the_proof_needs() {
        // For every shape: block-aligned, at least one content byte (plus the
        // inner type byte) decrypted, and enough of the record to cover the
        // part of R + skip the later records do not.
        for first in 1..80usize {
            for rest in [0usize, 1, 15, 16, 17, 50] {
                for need in 1..=first + rest {
                    let off = first_tail_offset(first, rest, need);
                    assert_eq!(off % 16, 0);
                    assert!(off < first, "{first} {rest} {need}: off {off}");
                    assert!(first - off >= need.saturating_sub(rest), "{first} {rest} {need}: off {off}");
                    // The last boundary that does: one block later fails.
                    let next = off + 16;
                    assert!(next >= first || first - next < need.saturating_sub(rest).max(1));
                }
            }
        }
    }

    #[test]
    fn only_the_response_tail_is_kept_and_indices_stay_absolute() {
        let mut log = RelayLog::default();
        // Unencrypted handshake records, 3 encrypted handshake records, then
        // a long response, a KeyUpdate and a close_notify.
        log.server_record(rec(tls::CT_HANDSHAKE, 90));
        log.server_record(rec(tls::CT_CHANGE_CIPHER_SPEC, 1));
        for _ in 0..3 {
            log.server_record(rec(CT_APPLICATION_DATA, 500));
        }
        let n = 1000;
        for i in 0..n {
            log.server_record(rec(CT_APPLICATION_DATA, 100 + i % 7));
        }
        log.server_record(rec(CT_APPLICATION_DATA, 22));
        log.server_record(rec(CT_APPLICATION_DATA, 19));
        assert_eq!(log.server_records, 2 + 3 + n + 2);
        assert_eq!(log.server_tail.len(), SERVER_TAIL_RECORDS);
        // The last two response records (lengths 100 + 998 % 7, 100 + 999 % 7).
        let want = [100 + 998 % 7 - 16, 100 + 999 % 7 - 16];
        let got = log.covered_records(3, &[want[1], want[0]], Some(2)).unwrap();
        let idx: Vec<usize> = got.iter().map(|(i, _)| *i).collect();
        assert_eq!(idx, vec![n - 2, n - 1]);
        // The largest disclosure still fits in what is kept.
        let lens: Vec<usize> = (n + 2 - MAX_DISCLOSE_RECORDS - 2..n).rev().map(|i| 100 + i % 7 - 16).collect();
        let got = log.covered_records(3, &lens, Some(2)).unwrap();
        assert_eq!(got.len(), MAX_DISCLOSE_RECORDS);
        assert_eq!(got[0].0, n - MAX_DISCLOSE_RECORDS);
        // A short response: the handshake flight is still excluded.
        let mut log = RelayLog::default();
        for len in [500, 500, 80, 70] {
            log.server_record(rec(CT_APPLICATION_DATA, len));
        }
        assert_eq!(log.covered_records(2, &[54, 64], Some(0)).unwrap().iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0, 1]);
        assert!(log.covered_records(2, &[54, 64, 484], Some(0)).is_err());
    }

    #[tokio::test]
    async fn an_upstream_write_ends_at_the_session_deadline() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), l.accept());
        let _peer = s.unwrap().0; // never reads
        let (_, mut tx) = c.unwrap().into_split();
        let big = vec![0u8; 64 << 20];
        let t = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        assert!(write_upstream(&mut tx, &big, Some(deadline)).await.is_err());
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "took {:?}", t.elapsed());
    }

    #[test]
    fn debug_output_names_events_without_their_bytes() {
        let hs = HsSecrets { client_hs: [0xab; 32], server_hs: [0xcd; 32] };
        assert!(!format!("{hs:?}").contains("171"));
        let ev = Ev::Hs(hs);
        assert_eq!(format!("{ev:?}"), "Hs");
        let ap = Ev::Ap(Box::new(ApN {
            k0: Zeroizing::new([0xab; 16]),
            iv0: Zeroizing::new([0xab; 12]),
            h1: [0xab; 32],
            h2: [0xab; 32],
            hk: [0xab; 32],
        }));
        assert_eq!(format!("{ap:?}"), "Ap");
        assert_eq!(format!("{:?}", Ev::ServerBytes(vec![0xab; 5])), "ServerBytes(5 bytes)");
    }

    #[test]
    fn the_node_witness_is_wiped_after_use() {
        let app = app_state();
        let (s, _rx) = shared(&app);
        let mut kiv = Zeroizing::new(vec![1u8; 16]);
        kiv.extend_from_slice(&[2u8; 12]);
        *s.k0_iv0.lock().unwrap() = Some(kiv);
        let (role, mut w) = node_side("pi_nk", &s).unwrap();
        assert!(matches!(role, Role::Prover));
        match &w {
            Some(Witness::NodeKey { k0, iv0, key }) => {
                assert_eq!(k0[..], [1u8; 16]);
                assert_eq!(iv0[..], [2u8; 12]);
                assert_eq!(key[..], app.key[..]);
            }
            _ => panic!("π_NK needs the node's key"),
        }
        wipe_witness(&mut w);
        assert!(w.is_none());
        assert!(matches!(node_side("pi_win", &s).unwrap(), (Role::Verifier, None)));
    }

    #[tokio::test]
    async fn zk_refusals_before_a_proof_report_nothing() {
        let app = app_state();
        let (s, mut rx) = shared(&app);
        app.sessions.lock().unwrap().insert("sid".into(), s.clone());
        assert!(zk_admit(&app, "pi_bogus", "sid").is_err());
        assert!(zk_admit(&app, "pi_nk", "other").is_err());
        let held: Vec<_> = (0..MAX_ZK_CONNS_PER_SESSION).map(|_| zk_admit(&app, "pi_c3s", "sid").unwrap()).collect();
        assert!(zk_admit(&app, "pi_c3s", "sid").is_err());
        drop(held);
        assert!(zk_admit(&app, "twopc", "sid").is_ok());
        // None of these reached the session's event loop.
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn session_cleanup_runs_on_drop() {
        let app = app_state();
        let (s, _rx) = shared(&app);
        let (other, _rx2) = shared(&app);
        app.sessions.lock().unwrap().insert("a".into(), s.clone());
        app.sessions.lock().unwrap().insert("b".into(), other);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        // A reader parked forever (as on an idle upstream socket).
        let reader = tokio::spawn(std::future::pending::<()>());
        let abort = reader.abort_handle();
        let cleanup = SessionCleanup { app: app.clone(), shared: s, budget: budget.clone(), reader: Some(reader) };
        drop(cleanup);
        tokio::task::yield_now().await;
        assert!(budget.is_closed());
        assert!(abort.is_finished());
        let sessions = app.sessions.lock().unwrap();
        assert!(!sessions.contains_key("a") && sessions.contains_key("b"));
    }

    #[tokio::test]
    async fn a_panicking_session_still_cleans_up() {
        let app = app_state();
        let (s, _rx) = shared(&app);
        app.sessions.lock().unwrap().insert("a".into(), s.clone());
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let app2 = app.clone();
        let b2 = budget.clone();
        let task = tokio::spawn(async move {
            let _cleanup = SessionCleanup { app: app2, shared: s, budget: b2, reader: None };
            let r: Result<()> = std::panic::AssertUnwindSafe(async {
                let _ = validate_r(b"0\r\n\r\n");
                panic!("bug");
            })
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(anyhow!("internal error in the session")));
            r
        });
        assert!(task.await.unwrap().is_err());
        assert!(budget.is_closed());
        assert!(app.sessions.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod disclosure_limit_tests {
    use super::{check_c3s_records, check_disclosure_size, MAX_DISCLOSE_NEED, MAX_DISCLOSE_R};
    use zkbench::statements::{TailRecord, MAX_C3S_BYTES, MAX_C3S_RECORDS};

    fn rec(len: usize) -> TailRecord {
        TailRecord { seq: 0, ct: vec![0; len], off: 0 }
    }

    #[test]
    fn disclosures_the_proof_cannot_cover_are_refused() {
        assert!(check_disclosure_size(200, 0).is_ok());
        assert!(check_disclosure_size(MAX_DISCLOSE_R, MAX_DISCLOSE_NEED - MAX_DISCLOSE_R).is_ok());
        assert!(check_disclosure_size(MAX_DISCLOSE_R + 1, 0).is_err());
        assert!(check_disclosure_size(100, MAX_DISCLOSE_NEED - 99).is_err());
        assert!(check_disclosure_size(100, 1 << 20).is_err());
        assert!(check_disclosure_size(100, usize::MAX).is_err());

        assert!(check_c3s_records(&[rec(MAX_C3S_BYTES - 100), rec(100)]).is_ok());
        assert!(check_c3s_records(&[rec(MAX_C3S_BYTES - 100), rec(101)]).is_err());
        let many: Vec<_> = (0..=MAX_C3S_RECORDS).map(|_| rec(2)).collect();
        assert!(check_c3s_records(&many).is_err());
        assert!(check_c3s_records(&many[1..]).is_ok());
    }

    /// RUSTSEC-2026-0650: `axum` turns on serde_json's `raw_value`, and before
    /// 1.0.157 a nested `$serde_json::private::RawValue` in a client's message
    /// got around the depth limit and overflowed the stack, which ends the
    /// whole process. The message fits the WebSocket limit; the thread has the
    /// stack of a tokio worker.
    #[test]
    fn a_nested_raw_value_in_a_setup_is_refused() {
        use super::{ClientMsg, MAX_WS_MESSAGE};
        let mut nested = "1".to_string();
        for _ in 0..60 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120)).replace('\\', "\\u005c").replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        let msg = format!(r#"{{"type":"setup","v":{nested},"nonce_c":""}}"#);
        assert!(msg.len() < MAX_WS_MESSAGE, "{}", msg.len());
        let refused = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || serde_json::from_str::<ClientMsg>(&msg).is_err())
            .unwrap()
            .join()
            .unwrap();
        assert!(refused);
    }

    #[test]
    fn a_disclosure_with_too_many_record_lengths_does_not_parse() {
        use super::{ClientMsg, MAX_DISCLOSE_RECORDS};
        let msg = |n: usize| format!(r#"{{"type":"disclose","r":"00","tail_lens":{:?}}}"#, vec![40usize; n]);
        let ok: ClientMsg = serde_json::from_str(&msg(MAX_DISCLOSE_RECORDS)).unwrap();
        assert!(matches!(ok, ClientMsg::Disclose { tail_lens, .. } if tail_lens.len() == MAX_DISCLOSE_RECORDS));
        let e = serde_json::from_str::<ClientMsg>(&msg(MAX_DISCLOSE_RECORDS + 1)).unwrap_err();
        assert!(e.to_string().contains("more than"), "{e}");
    }
}

#[cfg(test)]
mod same_params_tests {
    use super::same_params;
    use zkbench::fixtures;

    #[test]
    fn only_equal_present_params_are_the_same() {
        let (a, _) = fixtures::pi_win();
        let (b, _) = fixtures::pi_win_body(300);
        assert!(same_params(Some(&a), Some(&a.clone())));
        assert!(!same_params(Some(&a), Some(&b)));
        assert!(!same_params(Some(&a), None));
        assert!(!same_params(None, Some(&a)));
        assert!(!same_params(None, None));
    }
}

#[cfg(test)]
mod run_retention_tests {
    use super::{prune_runs, SIDECAR_RUN_FILES};

    #[test]
    fn pruning_removes_only_old_sidecar_runs() {
        let root = std::env::temp_dir().join(format!("cu-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sid = |c: char| root.join(c.to_string().repeat(64));
        for c in ['a', 'b'] {
            std::fs::create_dir_all(sid(c)).unwrap();
            for f in SIDECAR_RUN_FILES {
                std::fs::write(sid(c).join(f), b"{}").unwrap();
            }
        }
        // A run a local client shares with the sidecar, and a non-run directory.
        std::fs::write(sid('b').join("response.txt"), b"x").unwrap();
        std::fs::create_dir_all(root.join("adversarial-images")).unwrap();
        // Nothing is older than an hour ago.
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let none = std::collections::HashSet::new();
        assert_eq!(prune_runs(&root, hour_ago, &none), 0);
        assert!(sid('a').exists());
        // Everything is older than a minute from now, but a live session's
        // run is kept whatever its age.
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let live: std::collections::HashSet<String> = ["a".repeat(64)].into_iter().collect();
        assert_eq!(prune_runs(&root, later, &live), 0);
        assert!(sid('a').exists());
        assert_eq!(prune_runs(&root, later, &none), 1);
        assert!(!sid('a').exists());
        let left: Vec<_> = std::fs::read_dir(sid('b')).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("response.txt")]);
        assert!(root.join("adversarial-images").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_file_rewritten_in_place_keeps_its_run() {
        let root = std::env::temp_dir().join(format!("cu-prune-rw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("c".repeat(64));
        std::fs::create_dir_all(&dir).unwrap();
        super::write_private(&dir.join("attestation.json"), b"{}").unwrap();
        // The directory's own time is in the past; the file was just rewritten.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::open(&dir).unwrap().set_modified(old).unwrap();
        super::write_private(&dir.join("attestation.json"), b"{\"n\":2}").unwrap();
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        assert_eq!(prune_runs(&root, hour_ago, &std::collections::HashSet::new()), 0);
        assert!(dir.join("attestation.json").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
