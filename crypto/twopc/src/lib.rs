//! Two-party TLS 1.3 key schedule, version `split-public-3` (protocol v3,
//! `PROTOCOL-V3.md` §4; `docs/TWOPC-DESIGN.md`, `docs/TWOPC-NODE-GARBLING.md`).
//! Only N garbles (authenticated garbling with garbler-held masks and an
//! IT-MAC consistency check), and the garbled circuit holds only the part of
//! the key schedule that needs a secret: the HMAC key-pad states and the outer
//! compressions.
//!
//! C (the client) and N (the node) jointly run the client side of a TLS 1.3
//! ECDHE(P-256) + SHA-256 key schedule so that neither learns the ECDHE secret
//! or any secret that belongs to the other party:
//!
//! | output | C | N |
//! |---|---|---|
//! | c_hs, s_hs | yes | yes |
//! | s_ap_0, c_ap_1 | yes | never |
//! | K_0, IV_0 (of c_ap_0) | never | yes |
//! | h1 = SHA256(c_ap_1), h2 = SHA256(s_ap_0), hk = SHA256(K_0‖IV_0) | yes | yes |
//! | IS_HS, IS_dHS, IS_MS, IS_c0 (inner key-pad states) | yes | yes |
//!
//! # API
//!
//! ```ignore
//! let mut p = Party::new(Role::C, io).await?;   // io: futures AsyncRead + AsyncWrite; exchanges VERSION_TAG
//! p.preprocess().await?;                         // input independent (pre-warm)
//! let joint: [u8; 65] = p.key_share().await?;    // commit-then-open joint P-256 share
//! let hs: HsSecrets = p.handshake(&server_share, th_sh).await?;  // ECtF + stages A1–A3
//! let ap: ApOut = p.application(th_sf).await?;   // stages B1, B2 (with the anchors)
//! p.close().await;
//! ```
//!
//! `Party::new` needs a running tokio runtime (it spawns the channel
//! multiplexer). It writes [`VERSION_TAG`] as the first bytes on the
//! transport and reads the peer's; anything else is
//! [`Error::VersionMismatch`] (`twopc_version_mismatch`). `close` flushes the
//! transport; `take_timings` returns per-step wall time and transport bytes.
//!
//! The library sets no deadlines: a receive waits until the peer's data or
//! EOF arrives, so a half-open transport stalls a step. Callers bound each
//! step themselves (the sidecar and the SDK do; `cu-2pc` has a per-step
//! watchdog).
//!
//! # Protocol
//!
//! `HMAC(k, m) = f(OS_k, pad(f(IS_k, m)))` with `f` the SHA-256 compression
//! function. Every HKDF message of the key schedule is public, so the garbled
//! circuit ([`circuits::Split`], one circuit evaluated in five stages)
//! computes only `IS_k`, `OS_k`, the outer compressions and the anchors.
//! `IS_k` is a **public output** of its stage. Both parties compute the inner
//! digests `d = f(IS_k, m)` in the clear; N sends the labels of the digest's
//! input wires and C pins them with pointer checks against opened,
//! authenticated masks. `OS_k` never leaves the circuit.
//!
//! Garbling, the IT-MACs on N's masks, the product check and the AND-gate
//! consistency check are in [`gc`]; the check runs **per stage**, over exactly
//! that stage's AND gates, before any output of the stage is decoded, reported
//! or used.
//!
//! * **Preprocess.** C sends a salt. N draws the garbling hash's parameters
//!   ([`gc::HashG`]), garbles the circuit, and streams the parameters, then
//!   the tables. Random COTs with C as sender (Δ_B; Ferret over KOS)
//!   authenticate N's masks and the AND products (`Fix`). N's own input to
//!   the circuit is a random mask ρ < p: N sends its labels, and salted
//!   commitments to both labels of every other input wire (C's share, the
//!   digests). C sends its challenge seed only after all of that arrived, so
//!   N has fixed everything that determines C's pointer bits before it knows
//!   the challenge. The check rows are keyed by the seed ([`gc::RowHash`]).
//!   N then sends the product check, the
//!   opened masks (C's input wires, the digest input wires, every output that
//!   C may decode) with one hash of their MACs, per stage the check rows and
//!   `Y_N`, and the *label-check pairs*: for every output wire that C reports
//!   to N, two salted 128-bit hashes of its two labels. KOS COTs with N as
//!   sender (Δ_A) cover C's 256 input bits.
//! * **Online, per stage.** Stage A1: N sends `δ = x_N − ρ mod p` and C
//!   uses `x_C' = x_C + δ mod p` as its input (the circuit adds ρ, so it gets
//!   `x_C + x_N`), sends `d = x_C' ⊕ b` and gets N's corrections; later
//!   stages: the digest labels. C checks every input label's pointer bit and
//!   its commitment, evaluates, runs the stage's consistency check, checks the
//!   label-check pair of every output wire it is about to report, and only
//!   then sends one message: the pointer bits of the outputs N may know and
//!   one hash over their labels. N checks the hash (C cannot report a wrong
//!   bit without an inactive label), decodes `IS_k`, computes the next
//!   stage's inner digests and answers with their labels. One round trip per
//!   stage.
//!
//! # Security (sketch; `docs/TWOPC-DESIGN.md` has the argument and its limits)
//!
//! * **Malicious N** is held stage by stage: an AND gate evaluated
//!   inconsistently with the committed masks is caught by that stage's check
//!   (≤ 2^-63 per stage). N's remaining power is selective failure: one
//!   observable abort per stage. The label-check pairs make N commit to the
//!   labels it expects *before* it sees anything derived from them, so the
//!   report hash carries no information beyond that abort. A digest label for
//!   another bit fails the pointer check, whatever C's secrets are.
//! * **Malicious C** cannot report a wrong output bit (it needs an inactive
//!   label, i.e. Δ_A) and has exactly one label per digest input wire, the one
//!   N computed from the `IS_k` C reported under its labels.
//! * **Both parties see `IS_k`.** Beyond "HMAC-SHA256 is a PRF" this needs the
//!   two assumptions of Bellare's HMAC proof, used directly: `f` keyed by its
//!   chaining input is a PRF, and `OS_k` is pseudorandom given `IS_k`.
//! * **Inputs are never revealed.** ECtF is semi-honest A2M/M2A.
//! * **N knows its key-share scalar.** With its point `P_N` N sends a Schnorr
//!   proof of knowledge of `a_N` (`ks_prove`), bound to C's commitment and
//!   to the preprocessing, and C opens `P_C` only after it verified.

pub mod circuits;

mod ectf;
pub mod gc;
mod mux;
#[doc(hidden)]
pub mod testutil;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Instant;

use futures::{AsyncRead, AsyncWrite};
use mpz_common::{Context, Flush};
use mpz_core::Block;
use mpz_fields::p256::P256 as Fp;
use mpz_ot::{chou_orlandi, ferret, kos};
use mpz_ot_core::rcot::{RCOTReceiver, RCOTReceiverOutput, RCOTSender, RCOTSenderOutput};
use p256::elliptic_curve::PrimeField;
use p256::elliptic_curve::bigint::U256;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use sha2::{Digest, Sha256};
use tokio_util::compat::TokioAsyncReadCompatExt;
use zeroize::{Zeroize, Zeroizing};

use circuits::{HS_STAGES, N_STAGES, OutKind, Split, from_bits, to_bits};
use ectf::SecretFp;
use gc::SecretBlocks;
pub use mux::Counters;
use mux::{FrameChan, Mux};

/// Errors. `Abort` means a check failed (possible cheating); the session must
/// be discarded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("abort: {0}")]
    Abort(String),
    #[error("invalid input: {0}")]
    Input(String),
    #[error("wrong call order: {0}")]
    State(&'static str),
    /// The peer's first bytes were not [`VERSION_TAG`]: it speaks another
    /// version of the two-party key schedule (or another protocol). The
    /// field is what was read up to the first differing byte, in hex. The
    /// message starts with the error code `twopc_version_mismatch`.
    #[error("twopc_version_mismatch: this side speaks routstr-2pc/split-public-3, the peer's first bytes were 0x{0}")]
    VersionMismatch(String),
}

/// The error code of [`Error::VersionMismatch`], as callers report it.
pub const VERSION_MISMATCH: &str = "twopc_version_mismatch";

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    C,
    N,
}

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct HsSecrets {
    pub c_hs: [u8; 32],
    pub s_hs: [u8; 32],
}

impl std::fmt::Debug for HsSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HsSecrets(<redacted>)")
    }
}

#[derive(Clone)]
pub enum ApOut {
    C {
        s_ap_0: [u8; 32],
        c_ap_1: [u8; 32],
        h1: [u8; 32],
        h2: [u8; 32],
        hk: [u8; 32],
    },
    N {
        k0: [u8; 16],
        iv0: [u8; 12],
        h1: [u8; 32],
        h2: [u8; 32],
        hk: [u8; 32],
    },
}

impl std::fmt::Debug for ApOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApOut(<redacted>)")
    }
}

impl Drop for ApOut {
    fn drop(&mut self) {
        match self {
            ApOut::C { s_ap_0, c_ap_1, .. } => {
                s_ap_0.zeroize();
                c_ap_1.zeroize();
            }
            ApOut::N { k0, iv0, .. } => {
                k0.zeroize();
                iv0.zeroize();
            }
        }
    }
}

/// Wall time and transport bytes of one step.
#[derive(Debug, Clone)]
pub struct StepTiming {
    pub step: &'static str,
    pub ms: f64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

/// Circuit statistics (for reports).
#[derive(Debug, Clone)]
pub struct CircuitStats {
    pub name: &'static str,
    pub and_gates: usize,
    pub xor_gates: usize,
    pub compressions: usize,
    pub c_input_bits: usize,
    pub n_input_bits: usize,
    /// Public inner-digest input bits (labels chosen by N, pinned by C).
    pub digest_input_bits: usize,
    pub output_bits: usize,
}

/// The garbled circuit.
pub fn circuit_stats() -> CircuitStats {
    let sp = &*circuits::SPLIT;
    CircuitStats {
        name: "split-public-3",
        and_gates: sp.circ.and_count(),
        xor_gates: sp.circ.xor_count(),
        compressions: sp.compressions,
        c_input_bits: sp.xc.len(),
        n_input_bits: sp.xn.len(),
        digest_input_bits: sp.dig.iter().map(|d| d.len()).sum(),
        output_bits: sp.circ.outputs().len(),
    }
}

/// AND gates at the end of each stage of the circuit.
pub fn stage_and_ends() -> [usize; N_STAGES] {
    circuits::SPLIT.and_end
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    New,
    Preprocessed,
    KeyShared,
    Handshaken,
    Done,
    Failed,
}

/// Test-only deviations. `usize` arguments are stage indices (0..5).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Cheat {
    #[default]
    None,
    /// N: corrupt the half-ciphertexts of 64 AND gates of a stage.
    CorruptGate(usize),
    /// N: flip control (dicing) bits of 64 AND gates of a stage.
    CorruptControlBits(usize),
    /// N: commit the mask of one AND output of a stage flipped (turns that
    /// AND into a NAND as far as the decoded values go, "logic change").
    FlipLambda(usize),
    /// N: wrong t_k for one AND gate (product check must fail).
    BadT,
    /// N: lie about one opened output mask of a stage (flips C's output).
    LieOpen(usize),
    /// N: lie about the opened mask of an input wire, by its position among
    /// the opened inputs (0..256: C's x share; then the digest inputs).
    LieOpenIn(usize),
    /// N: send a garbage label (right pointer bit) for its first own input
    /// (stage 0; in preprocessing) or for the first digest input of a later
    /// stage.
    BadInputLabel(usize),
    /// N: a third label (right pointer bit) for C's first input wire.
    BadInputLabelC,
    /// N: a wrong commitment for the label with pointer bit 1 of the input
    /// wire at this position of the opened inputs.
    BadInCom(usize),
    /// N: sends the tables without the hash parameters before them.
    OmitHparams,
    /// N: sends the input-label commitments where its own input labels belong.
    OmitGl,
    /// N: sends the input-label commitments 16 bytes short.
    ShortInCom,
    /// N: hash parameters with u1 = u2 = 0.
    DegenerateHparams,
    /// N: δ ≥ p.
    DeltaOutOfRange,
    /// N: garbles the even gates of the first adder as `(¬A)∧B` (their
    /// violation is N's input bit while the carry is 0), one later gate of
    /// stage A1 as a NAND, and after the seed solves for the input bits that
    /// cancel the NAND in the check of stage A1. It can put the solution only
    /// into δ.
    AdderSwitch,
    /// N: as `AdderSwitch`, but in the message order of `split-public-1`:
    /// its input labels go out after the seed, for the solution (needs a C
    /// with `DeadCarries(true)`).
    AdderSwitchLate,
    /// C: forces the even bits of its input to 1 (every carry the attack
    /// starts dies at the next gate); with `true`, also sends its seed before
    /// N's input labels and commitments arrived.
    DeadCarries(bool),
    /// N: substitutes its point in ECtF (on the curve: Q_N + G; off it:
    /// (x2 + 1, y2)).
    EctfOtherPoint(bool),
    /// N: feeds 0 to the M2A.
    EctfZeroC,
    /// N: adds 1 to its share before stage A1 (in δ).
    EctfShift,
    /// N: the label of the flipped bit (shifted by Δ_A) for one digest input.
    FlipDigestLabel(usize),
    /// N: valid labels, but of another inner digest (the next block's of the
    /// stage, or the digest of a modified block if the stage has one).
    OtherDigest(usize),
    /// N: run the COTs under Δ_A with a different Δ than garbling.
    KosDelta,
    /// N: add random offsets to every check row of a stage.
    BadRows(usize),
    /// N: computes the check rows of a stage under a row key derived from
    /// another seed (one bit flipped).
    WrongRowKey(usize),
    /// N: flip Y_N of a stage.
    BadYn(usize),
    /// N: the two halves of the label-check pair of one reported wire of a
    /// stage swapped.
    BadPair(usize),
    /// N: the label-check pairs of a stage's first reported group are right
    /// for the bit 0 and wrong for the bit 1 (an abort that depends on the
    /// group's value).
    BadPairHalf(usize),
    /// C: report one flipped bit of the named output group to N.
    FlipReported(&'static str),
    /// C: opens its key-share commitment to a different point.
    BadOpen,
    /// N: a key-share proof that does not verify. 0: one bit of `s` flipped;
    /// 1: a valid proof, sent with another point (`P_N + G`); 2: a valid
    /// proof for another commitment of C; 3: a valid proof for another
    /// preprocessing; 4: `s` ≥ the group order.
    BadKsProof(u8),
    /// C: uses another label than the one it got for a digest input of a
    /// stage, ignores its own checks and reports what it computed.
    FeedOther(usize),
}

type KosS = kos::Sender<chou_orlandi::Receiver>;
type KosR = kos::Receiver<chou_orlandi::Sender>;
type FerS = ferret::Sender<KosS>;
type FerR = ferret::Receiver<KosR>;

/// N's state after preprocessing.
struct NState {
    /// Zero-labels of the circuit inputs and outputs (with Δ_A, both labels).
    k_in: SecretBlocks,
    k_out: SecretBlocks,
    /// Masks of the outputs.
    lam_out: Zeroizing<Vec<bool>>,
    /// COT keys under Δ_A for C's inputs.
    cota: SecretBlocks,
    /// N's garbled input: a uniform ρ < p (little-endian); wiped once δ is sent.
    rho: Zeroizing<[u8; 32]>,
    /// The row parameters (from C's seed and N's hash parameters): the
    /// session value in the key-share proof.
    rparams: [u8; 32],
    /// Decoded values of the reported output groups.
    vals: Vec<Option<Zeroizing<Vec<bool>>>>,
    next: usize,
    /// Test: the input that cancels the planted violations (`AdderSwitch`).
    #[cfg(test)]
    adder_v: Option<Zeroizing<[u8; 32]>>,
}

/// C's state after preprocessing.
struct CState {
    tables: Vec<gc::Gate3>,
    /// Active label of every feed evaluated so far.
    l: SecretBlocks,
    ck: Vec<Option<gc::CheckKeys>>,
    rows: Vec<Vec<u64>>,
    y_n: Vec<u64>,
    /// Salt of the label-check pairs (from the challenge seed).
    pair_salt: [u8; 16],
    /// N's hash parameters and the row parameters (from the seed); not
    /// secret from N, the ciphers are rebuilt from them per stage.
    hparams: Zeroizing<[u8; 32]>,
    rparams: Zeroizing<[u8; 32]>,
    /// Labels of N's garbled input ρ (received before the seed).
    gl: SecretBlocks,
    /// Commitments to both labels of each opened input wire, by its position
    /// in `Lay::open_in` and by pointer bit.
    in_com: Vec<[[u8; 16]; 2]>,
    /// C's salt of the input-label commitments.
    in_salt: [u8; 16],
    /// Opened masks, by input wire / output index (false where not opened).
    lam_in: Zeroizing<Vec<bool>>,
    lam_out: Zeroizing<Vec<bool>>,
    /// Label-check pairs, by `Lay::e_idx`.
    pairs: Vec<[[u8; 16]; 2]>,
    /// COTs under Δ_A for C's inputs (`msg = key ⊕ choice·Δ_A`).
    cot_choices: Zeroizing<Vec<bool>>,
    cot_msgs: SecretBlocks,
    /// Decoded values of the output groups (pointer bits for `ToN` groups).
    vals: Vec<Option<Zeroizing<Vec<bool>>>>,
    /// Inner digests C computed, waiting for N's labels.
    dig: Vec<Option<Zeroizing<Vec<bool>>>>,
    next: usize,
}

impl CState {
    /// Whether `lab` on input wire `w` opens N's commitment for its pointer
    /// bit (the commitments are indexed by pointer bit, not by value).
    fn com_ok(&self, w: usize, lab: Block) -> bool {
        let Some(i) = lay().open_pos[w] else { return false };
        let p = lab.lsb();
        in_com(&self.in_salt, w, p, lab) == self.in_com[i][p as usize]
    }
}

enum Pre {
    N(Box<NState>),
    C(Box<CState>),
}

const CH_COTA: usize = 0; // COTs under Δ_A (N sender): C's inputs
const CH_COTB: usize = 1; // MAC COTs (C sender, Δ_B)
const CH_SC: usize = 2; // share conversion
const CH_N2C: usize = 3; // all N→C protocol messages
const CH_C2N: usize = 4; // all C→N protocol messages
const CH_TAB: usize = 5; // N→C garbled tables (bulk: lowest priority on the link)
const N_CH: usize = 6;

/// The version tag: the first bytes each party writes on the transport,
/// before any multiplexer frame. A peer that reads anything else fails with
/// [`Error::VersionMismatch`].
pub const VERSION_TAG: &[u8] = b"routstr-2pc/split-public-3\n";

/// N streams the first part of the tables (stages A1–A3) once this many
/// MAC-COT bytes from C arrived (C has N's OT bootstrap messages and is
/// uploading the first part of the Ferret extension), and the rest once C is
/// past the first part (484 184 bytes with mpz2 rev 8f89783, for this
/// circuit's 960 988 COTs as for v2's 1.31 million; measured with
/// `TWOPC_TRACE=1`), i.e. past the small N→C Ferret message between the two
/// parts. Either gate also opens when N's MAC COTs are complete. There is no
/// time limit: a gate opens only on C's progress, so a client that uploads
/// nothing gets no tables (the preprocessing then ends by the caller's
/// timeout, or by an error when C closes). Re-measured for this circuit
/// (`BENCH.md`, "Table scheduling"): other thresholds were equal within noise
/// or slower.
const TABLES_GATE: [u64; 2] = [64 * 1024, 500_000];

/// Garblings that may run at once in one process (N side): one per core, at
/// least two and at most eight.
fn garble_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| {
        let n = std::thread::available_parallelism().map_or(2, |n| n.get());
        tokio::sync::Semaphore::new(n.clamp(2, 8))
    })
}

const TAG_KS: &[u8] = b"routstr-twopc-v2 key-share commit";
const TAG_OPEN: &[u8] = b"routstr-twopc-ag open";
const TAG_OUT: &[u8] = b"routstr-twopc-split output labels";
const TAG_CHI: &[u8] = b"routstr-twopc-ag chi";
const TAG_PAIR: &[u8] = b"routstr-twopc-split label check";
const TAG_INCOM: &[u8] = b"routstr-twopc-ag input label";
const TAG_KSP: &[u8] = b"routstr-twopc-split key-share proof";

/// N's key-share message: `P_N` (65-byte uncompressed SEC1) and the proof
/// `e ‖ s` (32 + 32 bytes).
const KS_MSG: usize = 65 + 64;

/// COTs under Δ_A: one per bit of C's x-coordinate share.
const N_COTA: usize = 256;

/// Everything derived from the circuit, computed once.
struct Lay {
    sp: &'static Split,
    shapes: Vec<gc::StageShape>,
    ands: Vec<(usize, usize, usize)>,
    base: Vec<usize>,
    n_in: usize,
    n_and: usize,
    n_out: usize,
    /// Feed id of output 0.
    out0: usize,
    /// Input wires whose mask is opened to C: its x share, the digest inputs.
    /// N commits to both labels of each of them before the seed.
    open_in: Vec<usize>,
    /// Position of an input wire in `open_in`.
    open_pos: Vec<Option<usize>>,
    /// Per output: index of its label-check pair (the outputs C reports).
    e_idx: Vec<Option<usize>>,
    n_pairs: usize,
    /// Δ_B pool: base masks and products (fixed), then 128 product-check
    /// mask COTs.
    mac_fixed: usize,
    n_mac: usize,
}

impl Lay {
    fn new() -> Lay {
        let sp: &'static Split = &circuits::SPLIT;
        let circ = &sp.circ;
        let shapes = gc::stage_shapes(circ, &sp.gate_end);
        for (s, sh) in shapes.iter().enumerate() {
            assert_eq!(sh.ands.end, sp.and_end[s]);
        }
        let n_in = circ.inputs().len();
        let n_and = circ.and_count();
        let n_out = circ.outputs().len();
        assert_eq!(sp.xc.len(), N_COTA);
        let mut open_in: Vec<usize> = sp.xc.clone().collect();
        for d in &sp.dig {
            open_in.extend(d.clone());
        }
        let mut open_pos = vec![None; n_in];
        for (i, &w) in open_in.iter().enumerate() {
            open_pos[w] = Some(i);
        }
        let mut e_idx = vec![None; n_out];
        let mut n_pairs = 0;
        for g in &sp.outs {
            if g.kind != OutKind::ToC {
                for i in 0..g.len {
                    e_idx[g.off + i] = Some(n_pairs);
                    n_pairs += 1;
                }
            }
        }
        let mac_fixed = n_in + 2 * n_and;
        Lay {
            sp,
            ands: gc::and_gates(circ),
            base: gc::base_wires(circ),
            shapes,
            n_in,
            n_and,
            n_out,
            out0: circ.outputs().start,
            open_in,
            open_pos,
            e_idx,
            n_pairs,
            mac_fixed,
            n_mac: mac_fixed + 128,
        }
    }

    /// Output groups C opens (decodes).
    fn opened(&self, gi: usize) -> bool {
        self.sp.outs[gi].kind != OutKind::ToN
    }

    /// Output groups of `stage` that C reports to N (pointer bits).
    fn reported(&self, stage: usize) -> Vec<usize> {
        (0..self.sp.outs.len())
            .filter(|&gi| {
                let g = &self.sp.outs[gi];
                g.stage == stage && g.kind != OutKind::ToC
            })
            .collect()
    }
}

static LAY: LazyLock<Lay> = LazyLock::new(Lay::new);

fn lay() -> &'static Lay {
    &LAY
}

/// The inner state whose digests feed `stage` (1..=4).
fn is_group(sp: &Split, stage: usize) -> usize {
    sp.group(["IS_HS", "IS_dHS", "IS_MS", "IS_c0"][stage - 1])
}

pub struct Party {
    role: Role,
    mux: Option<Mux>,
    counters: Arc<Counters>,
    ctx_a: Context,
    ctx_b: Context,
    ctx_sc: Context,
    n2c: FrameChan,
    c2n: FrameChan,
    tab: FrameChan,
    rng: StdRng,
    /// N: garbling offset Δ_A. C: MAC key Δ_B.
    delta: Block,
    kos_a_s: Option<KosS>,
    kos_a_r: Option<KosR>,
    /// MAC COTs (C = Ferret sender with Δ_B, N = receiver).
    mac_s: Option<Box<FerS>>,
    mac_r: Option<Box<FerR>>,
    sc: ectf::Sc,
    stage: Stage,
    pre: Option<Pre>,
    scalar: Option<Scalar>,
    timings: Vec<StepTiming>,
    #[cfg(test)]
    pub(crate) cheat: Cheat,
    /// Test: set when N's garbling job starts.
    #[cfg(test)]
    pub(crate) garbled: Arc<std::sync::atomic::AtomicBool>,
    /// Test: this party's ECtF output (little-endian).
    #[cfg(test)]
    pub(crate) ectf_share: Option<[u8; 32]>,
}

impl Drop for Party {
    fn drop(&mut self) {
        // Labels, masks, COT keys and MAC keys go with `pre` (their own
        // `Drop`s); copies inside mpz2's OT/OLE state are out of reach.
        if let Some(a) = self.scalar.as_mut() {
            a.zeroize();
        }
        self.scalar = None;
        self.delta.as_mut().zeroize();
    }
}

static TRACE: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var_os("TWOPC_TRACE").is_some());
fn tr(t0: Instant, who: &str, what: &str) {
    if *TRACE {
        eprintln!("[{who} {:8.1} ms] {what}", t0.elapsed().as_secs_f64() * 1e3);
    }
}

fn os_rng() -> StdRng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    let r = StdRng::from_seed(seed);
    seed.zeroize();
    r
}

fn blocks_to_bytes(v: &[Block]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 * v.len());
    for b in v {
        out.extend_from_slice(b.as_bytes());
    }
    out
}

fn bytes_to_blocks(b: &[u8]) -> Vec<Block> {
    b.chunks_exact(16).map(|c| Block::new(c.try_into().unwrap())).collect()
}

fn unpack(bytes: &[u8], n: usize) -> Vec<bool> {
    let mut b = to_bits(bytes);
    b.truncate(n);
    b
}

fn sel(bit: bool, b: Block) -> Block {
    // A mask from the bit by arithmetic, not a table read at a secret index.
    Block::mask(bit) & b
}

/// A challenge derived from C's seed; both parties compute it the same way.
/// Never zero (χ = 0 would make the checks vacuous): a zero value, which an
/// honest seed gives with probability 2^-128, is re-drawn deterministically
/// by appending a counter, so every non-zero first draw is unchanged.
fn chi(seed: &[u8], what: &[u8]) -> Block {
    first_nonzero(|ctr| chi_draw(seed, what, ctr))
}

fn chi_draw(seed: &[u8], what: &[u8], ctr: u32) -> Block {
    let mut h = Sha256::new().chain_update(TAG_CHI).chain_update(seed).chain_update(what);
    if ctr > 0 {
        h.update(ctr.to_be_bytes());
    }
    let h: [u8; 32] = h.finalize().into();
    Block::new(h[..16].try_into().unwrap())
}

fn first_nonzero(mut draw: impl FnMut(u32) -> Block) -> Block {
    (0u32..)
        .map(&mut draw)
        .find(|c| *c != Block::ZERO)
        .expect("a non-zero draw")
}

/// One half of a label-check pair: a salted hash of the value C holds for
/// output `o` when its reported bit is `p`.
fn pair_hash(salt: &[u8; 16], o: usize, p: bool, x: Block) -> [u8; 16] {
    let h: [u8; 32] = Sha256::new()
        .chain_update(TAG_PAIR)
        .chain_update(salt)
        .chain_update((o as u32).to_be_bytes())
        .chain_update([p as u8])
        .chain_update(x.as_bytes())
        .finalize()
        .into();
    h[..16].try_into().unwrap()
}

/// The hash that ends stage `s`'s report: over the tag, the stage as one
/// byte, then the 16 bytes of each reported label, in report order.
fn report_hasher(s: usize) -> Sha256 {
    Sha256::new().chain_update(TAG_OUT).chain_update([s as u8])
}

/// The hash that ends the openings message: over the tag, then the 16 bytes
/// of the MAC of each opened mask, in the order the bits are sent.
fn open_hasher() -> Sha256 {
    Sha256::new().chain_update(TAG_OPEN)
}

/// The row parameters of the check-row hash ([`gc::RowHash`]): one SHA-256
/// over C's seed and N's hash parameters, read with the layout of the hash
/// parameters.
fn row_params(seed: &[u8; 32], hparams: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(TAG_CHI)
        .chain_update(seed)
        .chain_update(b"row-params")
        .chain_update(hparams)
        .finalize()
        .into()
}

/// The commitment to the label `x` with pointer bit `p` of input wire `w`
/// (feed id), under C's salt.
fn in_com(salt: &[u8; 16], w: usize, p: bool, x: Block) -> [u8; 16] {
    let h: [u8; 32] = Sha256::new()
        .chain_update(TAG_INCOM)
        .chain_update(salt)
        .chain_update((w as u32).to_be_bytes())
        .chain_update([p as u8])
        .chain_update(x.as_bytes())
        .finalize()
        .into();
    h[..16].try_into().unwrap()
}

/// A uniform field element: 32 random bytes as a little-endian integer,
/// redrawn while ≥ p (not reduced mod p, which would make small values twice
/// as likely; the mask must hide `x_N` exactly).
fn random_fp_le(rng: &mut StdRng) -> Zeroizing<[u8; 32]> {
    loop {
        let b = Zeroizing::new(rng.random::<[u8; 32]>());
        if let Ok(mut f) = Fp::try_from(*b) {
            ectf::wipe_fp(&mut f);
            return b;
        }
    }
}

fn parse_point(b: &[u8]) -> Result<ProjectivePoint> {
    if b.len() != 65 || b[0] != 0x04 {
        return Err(Error::Input("point must be 65-byte uncompressed SEC1".into()));
    }
    let ep = EncodedPoint::from_bytes(b).map_err(|_| Error::Input("bad SEC1 point".into()))?;
    let ap: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    let ap = ap.ok_or_else(|| Error::Input("point not on P-256".into()))?;
    let p = ProjectivePoint::from(ap);
    if bool::from(p.is_identity()) {
        return Err(Error::Input("identity point".into()));
    }
    Ok(p)
}

fn encode_point(p: &ProjectivePoint) -> [u8; 65] {
    let ep = p.to_affine().to_encoded_point(false);
    ep.as_bytes().try_into().expect("65 bytes")
}

fn random_scalar(rng: &mut StdRng) -> Scalar {
    loop {
        let mut b: [u8; 32] = rng.random();
        let s: Option<Scalar> = Scalar::from_repr(b.into()).into();
        b.zeroize();
        if let Some(s) = s {
            if !bool::from(p256::elliptic_curve::Field::is_zero(&s)) {
                return s;
            }
        }
    }
}

/// The challenge of the key-share proof: SHA-256 over the tag, the row
/// parameters (C's seed and N's hash parameters: this preprocessing), C's
/// commitment to `P_C` (fresh per key share), `P_N` and the proof's
/// commitment `R`, the points as 65-byte uncompressed SEC1. Every field has
/// a fixed length.
fn ks_challenge(rparams: &[u8; 32], com: &[u8; 32], p_n: &[u8; 65], r: &[u8; 65]) -> [u8; 32] {
    Sha256::new()
        .chain_update(TAG_KSP)
        .chain_update(rparams)
        .chain_update(com)
        .chain_update(p_n)
        .chain_update(r)
        .finalize()
        .into()
}

/// The challenge as a scalar: the 32 bytes as a big-endian integer mod n.
fn ks_scalar(e: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&(*e).into())
}

/// N: the Schnorr proof of knowledge of `a` with `P_N = a·G`, non-interactive
/// by [`ks_challenge`]: `R = k·G`, `e = H(…, P_N, R)`, `s = k + e·a mod n`;
/// the proof is `e ‖ s`, `s` big-endian. `k` must be uniform, secret and used
/// for this proof only. The scalar arithmetic and `k·G` are p256's
/// constant-time operations.
fn ks_prove(a: &Scalar, k: &Scalar, rparams: &[u8; 32], com: &[u8; 32], p_n: &[u8; 65]) -> [u8; 64] {
    let r = encode_point(&(ProjectivePoint::GENERATOR * *k));
    let e = ks_challenge(rparams, com, p_n, &r);
    // e·a alone would give `a` away (e is public).
    let mut ea = ks_scalar(&e) * *a;
    let mut s = *k + ea;
    ea.zeroize();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&e);
    out[32..].copy_from_slice(&s.to_repr());
    s.zeroize();
    out
}

/// C: checks the proof `e ‖ s` for the point `p_n`: the point parses (65
/// bytes uncompressed, on the curve, coordinates below p), `s` < n,
/// `R' = s·G − e·P_N` is not the identity, and the challenge of `R'` equals
/// `e` byte for byte. All inputs are public to both parties.
fn ks_verify(rparams: &[u8; 32], com: &[u8; 32], p_n: &[u8; 65], proof: &[u8; 64]) -> bool {
    let Ok(point) = parse_point(p_n) else { return false };
    let e: [u8; 32] = proof[..32].try_into().expect("32 bytes");
    let s: [u8; 32] = proof[32..].try_into().expect("32 bytes");
    let s: Option<Scalar> = Scalar::from_repr(s.into()).into();
    let Some(s) = s else { return false };
    let r = ProjectivePoint::GENERATOR * s - point * ks_scalar(&e);
    if bool::from(r.is_identity()) {
        return false;
    }
    ks_challenge(rparams, com, p_n, &encode_point(&r)) == e
}

fn fp_from_be(be: &[u8]) -> Result<Fp> {
    let mut le: [u8; 32] = be.try_into().map_err(|_| Error::Protocol("coord".into()))?;
    le.reverse();
    let r = Fp::try_from(le).map_err(|_| Error::Protocol("non-canonical coordinate".into()));
    le.zeroize();
    r
}

/// Writes [`VERSION_TAG`] and reads the peer's, byte by byte, so that a peer
/// speaking anything else (a v2 peer starts with a multiplexer frame header)
/// is refused at its first differing byte and nothing past the tag is read.
async fn exchange_version<IO>(io: IO) -> Result<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    use futures::{AsyncReadExt, AsyncWriteExt};
    let (mut rd, mut wr) = io.split();
    let send = async {
        wr.write_all(VERSION_TAG).await?;
        wr.flush().await?;
        Ok::<_, Error>(())
    };
    let recv = async {
        let mut got = Vec::with_capacity(VERSION_TAG.len());
        let mut b = [0u8; 1];
        while got.len() < VERSION_TAG.len() {
            rd.read_exact(&mut b).await?;
            got.push(b[0]);
            if b[0] != VERSION_TAG[got.len() - 1] {
                return Err(Error::VersionMismatch(hex::encode(&got)));
            }
        }
        Ok(())
    };
    futures::try_join!(send, recv)?;
    rd.reunite(wr).map_err(|_| Error::Protocol("transport halves".into()))
}

/// C: N's input labels (of ρ) and the input-label commitments, both before
/// the seed.
async fn c_recv_inputs(n2c: &mut FrameChan) -> Result<(SecretBlocks, Vec<[[u8; 16]; 2]>)> {
    let gl = SecretBlocks(bytes_to_blocks(&n2c.recv_exact(16 * 256).await?));
    let com = n2c.recv_exact(32 * lay().open_in.len()).await?;
    let com = com
        .chunks_exact(32)
        .map(|c| [c[..16].try_into().unwrap(), c[16..].try_into().unwrap()])
        .collect();
    Ok((gl, com))
}

fn perr<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |e| Error::Protocol(format!("{what}: {e}"))
}

fn fcfg() -> ferret::FerretConfig {
    ferret::FerretConfig::builder()
        .lpn_type(ferret::LpnType::Regular)
        .build()
        .expect("ferret config")
}

macro_rules! rcot_send {
    ($s:expr, $ctx:expr, $n:expr) => {{
        let s = $s;
        s.alloc($n).map_err(perr("cot alloc"))?;
        let f = s.queue_send_rcot($n).map_err(perr("cot queue"))?;
        s.flush($ctx).await.map_err(perr("cot flush"))?;
        let RCOTSenderOutput { keys, .. } = f.await.map_err(perr("cot"))?;
        keys
    }};
}

macro_rules! rcot_recv {
    ($r:expr, $ctx:expr, $n:expr) => {{
        let r = $r;
        r.alloc($n).map_err(perr("cot alloc"))?;
        let f = r.queue_recv_rcot($n).map_err(perr("cot queue"))?;
        r.flush($ctx).await.map_err(perr("cot flush"))?;
        let RCOTReceiverOutput { choices, msgs, .. } = f.await.map_err(perr("cot"))?;
        (choices, msgs)
    }};
}

impl Party {
    pub async fn new<IO>(role: Role, io: IO) -> Result<Party>
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // The version tag, both ways, before anything else.
        let io = exchange_version(io).await?;
        // What the peer may send per channel. N (the node) is the exposed
        // party: C's honest upload is about 1.1 MB in all (Ferret on CH_COTB;
        // 12 KB of KOS on CH_COTA), a few KB of ECtF traffic and under 1 KB
        // of protocol messages; N→C-only channels accept nothing from C. C
        // bounds N too, so a malicious node cannot grow the client's memory:
        // an honest N sends about 0.5 MB on CH_COTB, a few KB on CH_COTA,
        // 21 KB on CH_SC, about 4.2 MB on CH_N2C and 11.8 MB of tables (the
        // circuit is fixed).
        const MIB: u64 = 1 << 20;
        let caps: [u64; N_CH] = match role {
            Role::N => [MIB, 16 * MIB, 4 * MIB, 0, MIB, 0],
            Role::C => [MIB, 4 * MIB, MIB, 16 * MIB, 0, 32 * MIB],
        };
        let (mux, mut chans) = Mux::start(io, N_CH, &[CH_TAB], &caps);
        let counters = mux.counters.clone();
        let tag = VERSION_TAG.len() as u64;
        counters.sent.fetch_add(tag, std::sync::atomic::Ordering::Relaxed);
        counters.recv.fetch_add(tag, std::sync::atomic::Ordering::Relaxed);
        let mut take = |i: usize| std::mem::replace(&mut chans[i], tokio::io::duplex(1).0);
        let ctx_a = Context::new_single_threaded(take(CH_COTA).compat());
        let ctx_b = Context::new_single_threaded(take(CH_COTB).compat());
        let ctx_sc = Context::new_single_threaded(take(CH_SC).compat());
        let n2c = FrameChan::new(take(CH_N2C));
        let tab = FrameChan::new(take(CH_TAB));
        // N never receives a protocol message over a few KB on C→N.
        let c2n = match role {
            Role::N => FrameChan::with_max_msg(take(CH_C2N), 1 << 16),
            Role::C => FrameChan::new(take(CH_C2N)),
        };

        let mut rng = os_rng();
        let mut delta = Block::random(&mut rng);
        delta.set_lsb(true);
        let sc = match role {
            Role::C => ectf::Sc::new_sender(&mut rng),
            Role::N => ectf::Sc::new_receiver(&mut rng),
        };
        let (mut kos_a_s, mut kos_a_r, mut mac_s, mut mac_r) = (None, None, None, None);
        match role {
            Role::N => {
                kos_a_s = Some(kos::Sender::new(
                    kos::SenderConfig::default(),
                    delta,
                    chou_orlandi::Receiver::new_with_seed(rng.random()),
                ));
                let kr = kos::Receiver::new(
                    kos::ReceiverConfig::default(),
                    chou_orlandi::Sender::new_with_seed(rng.random()),
                );
                mac_r = Some(Box::new(ferret::Receiver::new(fcfg(), rng.random(), kr)));
            }
            Role::C => {
                kos_a_r = Some(kos::Receiver::new(
                    kos::ReceiverConfig::default(),
                    chou_orlandi::Sender::new_with_seed(rng.random()),
                ));
                let ks = kos::Sender::new(
                    kos::SenderConfig::default(),
                    delta,
                    chou_orlandi::Receiver::new_with_seed(rng.random()),
                );
                mac_s = Some(Box::new(ferret::Sender::new(fcfg(), rng.random(), ks)));
            }
        }
        Ok(Party {
            role,
            mux: Some(mux),
            counters,
            ctx_a,
            ctx_b,
            ctx_sc,
            n2c,
            tab,
            c2n,
            rng,
            delta,
            kos_a_s,
            kos_a_r,
            mac_s,
            mac_r,
            sc,
            stage: Stage::New,
            pre: None,
            scalar: None,
            timings: Vec::new(),
            #[cfg(test)]
            cheat: Cheat::None,
            #[cfg(test)]
            garbled: Default::default(),
            #[cfg(test)]
            ectf_share: None,
        })
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn counters(&self) -> Arc<Counters> {
        self.counters.clone()
    }

    pub fn take_timings(&mut self) -> Vec<StepTiming> {
        std::mem::take(&mut self.timings)
    }

    pub async fn close(mut self) {
        let mux = self.mux.take();
        drop(self);
        if let Some(m) = mux {
            m.close().await;
        }
    }

    fn mark(&self) -> (Instant, u64, u64) {
        (Instant::now(), self.counters.sent(), self.counters.recv())
    }

    fn record(&mut self, step: &'static str, m: (Instant, u64, u64)) {
        self.timings.push(StepTiming {
            step,
            ms: m.0.elapsed().as_secs_f64() * 1e3,
            bytes_sent: self.counters.sent() - m.1,
            bytes_recv: self.counters.recv() - m.2,
        });
    }

    fn check_stage(&self, want: Stage, what: &'static str) -> Result<()> {
        if self.stage != want {
            return Err(Error::State(what));
        }
        Ok(())
    }

    fn fail<T>(&mut self, r: Result<T>) -> Result<T> {
        if r.is_err() {
            self.stage = Stage::Failed;
        }
        r
    }

    #[cfg(test)]
    fn cheat(&self) -> Cheat {
        self.cheat
    }
    #[cfg(not(test))]
    #[inline(always)]
    fn cheat(&self) {}

    fn nst(&mut self) -> Result<&mut NState> {
        match self.pre.as_mut() {
            Some(Pre::N(s)) => Ok(s),
            _ => Err(Error::State("not preprocessed")),
        }
    }

    fn cst(&mut self) -> Result<&mut CState> {
        match self.pre.as_mut() {
            Some(Pre::C(s)) => Ok(s),
            _ => Err(Error::State("not preprocessed")),
        }
    }

    /// Input-independent preprocessing.
    pub async fn preprocess(&mut self) -> Result<()> {
        self.check_stage(Stage::New, "preprocess must be first")?;
        if *TRACE {
            let c = self.counters.clone();
            let who = if self.role == Role::C { "C" } else { "N" };
            tokio::spawn(async move {
                let t0 = Instant::now();
                let mut last = (0, 0, 0);
                for _ in 0..200 {
                    let v = (c.ch_recv(CH_COTA), c.ch_recv(CH_COTB), c.ch_recv(CH_TAB));
                    if v != last {
                        eprintln!(
                            "[{who} {:8.1} ms] recv cota={} cotb={} tab={}",
                            t0.elapsed().as_secs_f64() * 1e3,
                            v.0,
                            v.1,
                            v.2
                        );
                        last = v;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            });
        }
        let m = self.mark();
        let r = match self.role {
            Role::N => self.preprocess_n().await,
            Role::C => self.preprocess_c().await,
        };
        let r = self.fail(r);
        self.record("preprocess", m);
        r?;
        self.stage = Stage::Preprocessed;
        Ok(())
    }

    async fn preprocess_n(&mut self) -> Result<()> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let delta = self.delta;
        let mut grng = StdRng::from_seed(self.rng.random());
        // The hash parameters, fresh per session and fixed before garbling
        // (no check of C rests on them; C gets them right before the tables).
        #[allow(unused_mut)]
        let mut hparams: [u8; 32] = self.rng.random();
        #[cfg(test)]
        if cheat == Cheat::DegenerateHparams {
            hparams[16..].fill(0);
        }
        // N's garbled input: a mask ρ < p, fixed now; its labels go out before
        // the seed, and the share enters as δ = x_N − ρ in the handshake.
        #[allow(unused_mut)]
        let mut rho = random_fp_le(&mut self.rng);

        // The garbling job. It starts only once C sent what an honest C sends
        // first (`send_fut`): a client that stays silent costs no garbling.
        #[cfg(test)]
        let garbled = self.garbled.clone();
        let garble_job = move || {
            #[cfg(test)]
            garbled.store(true, std::sync::atomic::Ordering::Relaxed);
            let hg = gc::HashG::new(&hparams);
            let in_keys = SecretBlocks((0..lay.n_in).map(|_| Block::random(&mut grng)).collect());
            #[cfg(test)]
            if matches!(cheat, Cheat::AdderSwitch | Cheat::AdderSwitchLate) {
                let (k, tables) = gc::garble_dev(&sp.circ, &hg, delta, &in_keys, &mut grng, tests::adder_switch_gates);
                return (SecretBlocks(k), tables);
            }
            let (k, tables) = gc::garble(&sp.circ, &hg, delta, &in_keys, &mut grng);
            (SecretBlocks(k), tables)
        };

        #[allow(unused_mut)]
        let mut kos_delta_cheat = false;
        #[cfg(test)]
        if cheat == Cheat::KosDelta {
            kos_delta_cheat = true;
        }
        if kos_delta_cheat {
            let mut d2 = Block::random(&mut self.rng);
            d2.set_lsb(true);
            self.kos_a_s = Some(kos::Sender::new(
                kos::SenderConfig::default(),
                d2,
                chou_orlandi::Receiver::new_with_seed(self.rng.random()),
            ));
        }
        let mut kos_a = self.kos_a_s.take().ok_or(Error::State("preprocess already ran"))?;

        let Party {
            ctx_a,
            ctx_b,
            ctx_sc,
            n2c,
            c2n,
            tab,
            mac_r,
            sc,
            counters,
            ..
        } = self;

        // Garble and stream the tables while the OTs run, scheduled around C's
        // MAC-COT upload (Ferret, about 1 MB C→N, in two parts separated by a
        // small N→C message). Any small N→C message sent after the tables sits
        // behind them in the link buffers and stalls an OT round trip, so the
        // first part of the tables waits until C is uploading (N's OT setup
        // messages have arrived) and the second until C is past the first
        // part (`TABLES_GATE`). The download then overlaps C's upload.
        //
        // Nothing of this starts before C sent what an honest C sends first:
        // its salt (the first message on C→N, read here, used for the
        // input-label commitments below) and a complete first OT message
        // (its base-OT setup on CH_COTA), which it sends at once without
        // waiting for N. Garbling
        // starts only then, and the tables follow only C's progress (no time
        // limit), so a client that sends nothing after the version tag gets
        // no garbling and no table byte. An honest C's bytes and their order
        // on the wire are the same as with an immediate start.
        let mac_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = |threshold: u64| {
            let counters = counters.clone();
            let mac_done = mac_done.clone();
            async move {
                while counters.ch_recv(CH_COTB) < threshold && !mac_done.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            }
        };
        let mut gates = vec![gate(TABLES_GATE[0]), gate(TABLES_GATE[1])].into_iter();
        // C's OT traffic has started once N's OT layer has accepted a whole
        // message of it: N is the base-OT receiver of the KOS instance on
        // CH_COTA, so its first byte there answers C's complete base-OT setup
        // (a raw byte count would start garbling on one byte of anything).
        let ot_started = {
            let counters = counters.clone();
            async move {
                while counters.ch_sent(CH_COTA) == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            }
        };
        let send_fut = async {
            let in_salt: [u8; 16] = c2n.recv_exact(16).await?.try_into().expect("16 bytes");
            ot_started.await;
            // At most a few garblings at once in the process, whatever the
            // number of sessions (each is a CPU-bound burst).
            let permit = garble_slots().acquire().await.map_err(perr("garbling slot"))?;
            // The slot goes with the job: dropping this future (the client
            // left) does not stop the garbling, so it must not free its slot.
            #[allow(unused_mut)]
            let (k, mut tables) = tokio::task::spawn_blocking(move || {
                let (_permit, mut garble_job) = (permit, garble_job);
                garble_job()
            })
            .await
            .map_err(perr("garbling task"))?;
            #[cfg(test)]
            if let Cheat::CorruptGate(s) | Cheat::CorruptControlBits(s) = cheat {
                let r = lay.shapes[s].ands.clone();
                for g in 0..64 {
                    let t = &mut tables[r.start + g * (r.len() / 64)];
                    if matches!(cheat, Cheat::CorruptGate(_)) {
                        t.g[0] ^= 1;
                        t.g[2] ^= 1 << 40;
                    } else {
                        t.z ^= 0b00011;
                    }
                }
            }
            let cut = sp.and_end[HS_STAGES - 1];
            for (i, part) in [&tables[..cut], &tables[cut..]].into_iter().enumerate() {
                if let Some(g) = gates.next() {
                    g.await;
                }
                #[allow(unused_mut)]
                let mut send_hp = i == 0;
                #[cfg(test)]
                if cheat == Cheat::OmitHparams {
                    send_hp = false;
                }
                if send_hp {
                    tab.send(&hparams).await?;
                }
                tab.send(&gc::tables_to_bytes(part)).await?;
            }
            Ok::<_, Error>((k, in_salt))
        };
        let cot_a_fut = async {
            let keys = rcot_send!(&mut kos_a, ctx_a, N_COTA);
            Ok::<_, Error>(SecretBlocks(keys))
        };
        let cot_b_fut = async {
            let (r, m) = rcot_recv!(mac_r.as_mut().unwrap().as_mut(), ctx_b, lay.n_mac);
            mac_done.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok::<_, Error>((Zeroizing::new(r), SecretBlocks(m)))
        };
        let sc_fut = sc.preprocess(ctx_sc);
        // The first failure ends all four (a client whose OT traffic fails
        // gets no further table byte).
        let ((k, in_salt), cota, (r_bits, r_macs), ()) = futures::try_join!(send_fut, cot_a_fut, cot_b_fut, sc_fut)?;
        if cota.len() != N_COTA || r_bits.len() != lay.n_mac {
            return Err(Error::Protocol("cot count".into()));
        }

        // Commit (Fix) λ for the base wires and t for every AND gate.
        let nb = lay.base.len();
        #[allow(unused_mut)]
        let mut base_lam: Vec<bool> = lay.base.iter().map(|&w| k[w].lsb()).collect();
        #[cfg(test)]
        if let Cheat::FlipLambda(s) = cheat {
            // An AND gate half-way through the stage.
            let r = &lay.shapes[s].ands;
            let i = lay.n_in + (r.start + r.end) / 2;
            base_lam[i] = !base_lam[i];
        }
        let mut d_bits = Vec::with_capacity(lay.mac_fixed);
        for (i, l) in base_lam.iter().enumerate() {
            d_bits.push(l ^ r_bits[i]);
        }
        let (lam, mac) = gc::propagate_n(&sp.circ, &base_lam, &r_macs[..nb]);
        let (lam, mac) = (Zeroizing::new(lam), SecretBlocks(mac));
        for (a, &(i, j, _)) in lay.ands.iter().enumerate() {
            #[allow(unused_mut)]
            let mut t = lam[i] & lam[j];
            #[cfg(test)]
            if cheat == Cheat::BadT && a == lay.n_and - 1000 {
                t = !t;
            }
            d_bits.push(t ^ r_bits[nb + a]);
        }
        let t_mac = SecretBlocks(r_macs[nb..nb + lay.n_and].to_vec());
        let off = lay.mac_fixed;
        let mask_bits = Zeroizing::new(r_bits[off..off + 128].to_vec());
        let mask_macs = SecretBlocks(r_macs[off..off + 128].to_vec());
        drop((r_bits, r_macs));
        n2c.send(&from_bits(&d_bits)).await?;

        // Before the seed: the labels of ρ on N's input wires, then the
        // commitments to both labels of every other input wire (under C's
        // salt, the first message C sent, read before garbling started).
        #[allow(unused_mut)]
        let mut late = false;
        #[cfg(test)]
        if cheat == Cheat::AdderSwitchLate {
            late = true;
        }
        #[allow(unused_mut)]
        let mut omit_gl = late;
        #[cfg(test)]
        if cheat == Cheat::OmitGl {
            omit_gl = true;
        }
        let gl_of = |rho: &[u8; 32]| -> Vec<u8> {
            let bits = Zeroizing::new(to_bits(rho));
            #[allow(unused_mut)]
            let mut labels: Vec<Block> = sp.xn.clone().zip(bits.iter()).map(|(w, b)| k[w] ^ sel(*b, delta)).collect();
            #[cfg(test)]
            if cheat == Cheat::BadInputLabel(0) {
                labels[0] = labels[0] ^ Block::new([0x5a; 16]);
            }
            let out = blocks_to_bytes(&labels);
            gc::wipe_blocks(&mut labels);
            out
        };
        if !omit_gl {
            let mut gl = Zeroizing::new(gl_of(&rho));
            n2c.send(&gl).await?;
            gl.zeroize();
        }
        #[allow(unused_mut)]
        let mut coms = Vec::with_capacity(32 * lay.open_in.len());
        #[allow(unused_variables)]
        for (j, &w) in lay.open_in.iter().enumerate() {
            let p0 = k[w] ^ sel(lam[w], delta);
            #[allow(unused_mut)]
            let mut c = [in_com(&in_salt, w, false, p0), in_com(&in_salt, w, true, p0 ^ delta)];
            #[cfg(test)]
            if cheat == Cheat::BadInCom(j) {
                c[1][0] ^= 1;
            }
            coms.extend_from_slice(&c[0]);
            coms.extend_from_slice(&c[1]);
        }
        #[cfg(test)]
        if cheat == Cheat::ShortInCom {
            coms.truncate(coms.len() - 16);
        }
        if !late {
            n2c.send(&coms).await?;
        }

        // Challenge.
        let seed: [u8; 32] = c2n.recv_exact(32).await?.try_into().expect("32 bytes");
        let t_seed = Instant::now();
        let chi_dv = chi(&seed, b"dvzk");
        let chi_ck: Vec<Block> = (0..N_STAGES).map(|s| chi(&seed, format!("check{s}").as_bytes())).collect();
        let salt_b = chi(&seed, b"check-salt").to_bytes();
        let rparams = row_params(&seed, &hparams);
        #[allow(unused_mut)]
        let mut rparams_of = [rparams; N_STAGES];
        #[cfg(test)]
        if let Cheat::WrongRowKey(s) = cheat {
            let mut other = seed;
            other[0] ^= 1;
            rparams_of[s] = row_params(&other, &hparams);
        }
        #[cfg(test)]
        let mut adder_v: Option<Zeroizing<[u8; 32]>> = None;
        #[cfg(test)]
        if matches!(cheat, Cheat::AdderSwitch | Cheat::AdderSwitchLate) {
            let v = tests::adder_switch_solution(chi_ck[0]);
            if late {
                // The order of `split-public-1`: the input labels after the
                // challenge, for the solution itself.
                rho = Zeroizing::new(*v);
                let mut gl = Zeroizing::new(gl_of(&rho));
                n2c.send(&gl).await?;
                gl.zeroize();
                n2c.send(&coms).await?;
            }
            adder_v = Some(v);
        }

        // Product check, openings, consistency-check material, label-check
        // pairs (CPU, blocking).
        let (st, msgs) = tokio::task::spawn_blocking(move || {
            let hg = gc::HashG::new(&hparams);
            let hg = &hg;
            let rows_of = |s: usize| -> (Vec<u8>, Vec<u8>) {
                let sh = &lay.shapes[s];
                let pw = gc::powers(chi_ck[s], sh.ands.len());
                let rh = gc::RowHash::new(hg, &rparams_of[s]);
                let cm = gc::check_material(
                    &sp.circ,
                    sh.gates.clone(),
                    &rh,
                    s,
                    &lay.ands[sh.ands.clone()],
                    &sh.rows,
                    &k,
                    &lam,
                    &mac,
                    &t_mac[sh.ands.clone()],
                    &pw,
                    delta,
                );
                #[allow(unused_mut)]
                let mut y_n = cm.y_n;
                #[cfg(test)]
                if cheat == Cheat::BadYn(s) {
                    y_n ^= 1;
                }
                #[allow(unused_mut)]
                let mut rows = cm.rows;
                #[cfg(test)]
                if cheat == Cheat::BadRows(s) {
                    let mut r = os_rng();
                    for x in rows.iter_mut() {
                        *x ^= r.random::<u64>();
                    }
                }
                (rows.iter().flat_map(|r| r.to_le_bytes()).collect(), y_n.to_le_bytes().to_vec())
            };
            let mut msgs: Vec<Vec<u8>> = Vec::new();
            let rows = std::thread::scope(|sc| {
                let hs: Vec<_> = (0..N_STAGES).map(|s| sc.spawn(move || rows_of(s))).collect();
                let pw = gc::powers(chi_dv, lay.n_and);
                let mut acc = (Block::ZERO, Block::ZERO);
                gc::dvzk_prover_acc(&lay.ands, &lam, &mac, &t_mac, &pw, &mut acc);
                // Random mask a* = Σ r_i X^i.
                let mut a_star = Block::ZERO;
                let mut m_star = Block::ZERO;
                for i in 0..128 {
                    a_star ^= sel(mask_bits[i], Block::MONOMIAL[i]);
                    m_star ^= Block::MONOMIAL[i].gfmul(mask_macs[i]);
                }
                msgs.push(blocks_to_bytes(&[acc.0 ^ m_star, acc.1 ^ a_star]));

                // Openings: C's input wires, the digest input wires, every
                // output C decodes; one MAC hash.
                let mut bits = Vec::new();
                let mut h = open_hasher();
                #[allow(unused_variables)]
                for (j, &w) in lay.open_in.iter().enumerate() {
                    #[cfg(test)]
                    let lie = cheat == Cheat::LieOpenIn(j);
                    #[cfg(not(test))]
                    let lie = false;
                    bits.push(lam[w] ^ lie);
                    h.update(mac[w].as_bytes());
                }
                for (gi, g) in sp.outs.iter().enumerate() {
                    if !lay.opened(gi) {
                        continue;
                    }
                    #[cfg(test)]
                    let lie = cheat == Cheat::LieOpen(g.stage)
                        && sp.outs.iter().position(|x| x.stage == g.stage && x.kind != OutKind::ToN) == Some(gi);
                    #[cfg(not(test))]
                    let lie = false;
                    for i in 0..g.len {
                        let w = lay.out0 + g.off + i;
                        bits.push(lam[w] ^ (lie && i == 1));
                        h.update(mac[w].as_bytes());
                    }
                }
                let hd: [u8; 32] = h.finalize().into();
                let mut open = from_bits(&bits);
                open.extend_from_slice(&hd);
                msgs.push(open);
                hs.into_iter().map(|h| h.join().expect("rows thread")).collect::<Vec<_>>()
            });
            for (r, y) in rows {
                msgs.push(r);
                msgs.push(y);
            }

            // Label-check pairs: for each output wire C reports, the salted
            // hashes of its two labels, by pointer bit.
            let mut pairs = Vec::with_capacity(32 * lay.n_pairs);
            #[allow(unused_variables)]
            for (gi, g) in sp.outs.iter().enumerate() {
                for i in 0..g.len {
                    let o = g.off + i;
                    if lay.e_idx[o].is_none() {
                        continue;
                    }
                    // The label with pointer bit 0: k ⊕ λ·Δ_A.
                    let x0 = k[lay.out0 + o] ^ sel(lam[lay.out0 + o], delta);
                    #[allow(unused_mut)]
                    let mut pair = [pair_hash(&salt_b, o, false, x0), pair_hash(&salt_b, o, true, x0 ^ delta)];
                    #[cfg(test)]
                    if lay.reported(g.stage)[0] == gi {
                        if cheat == Cheat::BadPair(g.stage) && i == 3 {
                            pair.swap(0, 1);
                        }
                        if cheat == Cheat::BadPairHalf(g.stage) {
                            pair[1][0] ^= 1;
                        }
                    }
                    pairs.extend_from_slice(&pair[0]);
                    pairs.extend_from_slice(&pair[1]);
                }
            }
            msgs.push(pairs);

            let outs = sp.circ.outputs();
            let st = NState {
                k_in: SecretBlocks(k[..lay.n_in].to_vec()),
                k_out: SecretBlocks(k[outs.clone()].to_vec()),
                lam_out: Zeroizing::new(lam[outs].to_vec()),
                cota,
                rho,
                rparams,
                vals: (0..sp.outs.len()).map(|_| None).collect(),
                next: 0,
                #[cfg(test)]
                adder_v,
            };
            (st, msgs)
        })
        .await
        .map_err(perr("preprocess task"))?;
        tr(t_seed, "N", "post-seed compute done");
        for msg in msgs {
            n2c.send(&msg).await?;
        }
        self.pre = Some(Pre::N(Box::new(st)));
        Ok(())
    }

    async fn preprocess_c(&mut self) -> Result<()> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let delta_b = self.delta;
        let seed: [u8; 32] = self.rng.random();
        let in_salt: [u8; 16] = self.rng.random();
        let mut kos_a = self.kos_a_r.take().ok_or(Error::State("preprocess already ran"))?;
        let Party {
            ctx_a,
            ctx_b,
            ctx_sc,
            n2c,
            c2n,
            tab,
            mac_s,
            sc,
            ..
        } = self;

        let t0 = Instant::now();
        // The salt of N's input-label commitments: the first message to N.
        c2n.send(&in_salt).await?;
        let recv_fut = async {
            // The hash parameters come first, then the tables.
            let hparams = Zeroizing::new(<[u8; 32]>::try_from(tab.recv_exact(32).await?).expect("32 bytes"));
            let mut t = Vec::with_capacity(lay.n_and);
            let cut = sp.and_end[HS_STAGES - 1];
            for n in [cut, lay.n_and - cut] {
                let b = tab.recv_exact(gc::tables_len(n)).await?;
                tr(t0, "C", "tables part recv");
                t.extend(gc::tables_from_bytes(&b, n).ok_or_else(|| Error::Protocol("tables".into()))?);
            }
            let d = n2c.recv_exact(lay.mac_fixed.div_ceil(8)).await?;
            tr(t0, "C", "d recv");
            Ok::<_, Error>((hparams, t, unpack(&d, lay.mac_fixed)))
        };
        let cot_a_fut = async {
            let (c, m) = rcot_recv!(&mut kos_a, ctx_a, N_COTA);
            tr(t0, "C", "cot (delta_A) done");
            Ok::<_, Error>((c, m))
        };
        let cot_b_fut = async {
            let keys = rcot_send!(mac_s.as_mut().unwrap().as_mut(), ctx_b, lay.n_mac);
            tr(t0, "C", "mac cot done");
            Ok::<_, Error>(keys)
        };
        let sc_fut = async {
            let r = sc.preprocess(ctx_sc).await;
            tr(t0, "C", "ole done");
            r
        };
        let (rcv, cr, kb, scr) = futures::join!(recv_fut, cot_a_fut, cot_b_fut, sc_fut);
        let (hparams, tables, d) = rcv?;
        let (cot_choices, cot_msgs) = cr?;
        let kb = SecretBlocks(kb?);
        scr?;
        let (cot_choices, cot_msgs) = (Zeroizing::new(cot_choices), SecretBlocks(cot_msgs));
        if kb.len() != lay.n_mac || cot_choices.len() != N_COTA {
            return Err(Error::Protocol("cot count".into()));
        }
        // Keys of the committed values: K[x] = K[r] ⊕ d·Δ_B. The 128 COTs
        // after them stay random: the product-check mask.
        let kfix = SecretBlocks(
            kb.iter()
                .enumerate()
                .map(|(i, k)| if i < d.len() { *k ^ sel(d[i], delta_b) } else { *k })
                .collect(),
        );
        drop(kb);
        // N's input labels and the input-label commitments: what N fixes
        // before the challenge, besides the tables and the masks.
        #[allow(unused_mut)]
        let mut seed_early = false;
        #[cfg(test)]
        if cheat == Cheat::DeadCarries(true) {
            seed_early = true;
        }
        let mut inputs = None;
        if !seed_early {
            inputs = Some(c_recv_inputs(n2c).await?);
        }
        // The χ challenge only after everything N commits to is in.
        c2n.send(&seed).await?;
        tr(t0, "C", "seed sent");
        let (gl, in_com) = match inputs {
            Some(v) => v,
            None => c_recv_inputs(n2c).await?,
        };

        // Receive the rest while computing the keys.
        let n_open: usize = lay.open_in.len()
            + sp.outs.iter().enumerate().filter(|(gi, _)| lay.opened(*gi)).map(|(_, g)| g.len).sum::<usize>();
        let recv2 = async {
            let dv = n2c.recv_exact(32).await?;
            let open = n2c.recv_exact(n_open.div_ceil(8) + 32).await?;
            let mut rows = Vec::new();
            for s in 0..N_STAGES {
                let r = n2c.recv_exact(8 * lay.shapes[s].rows.len()).await?;
                let y = n2c.recv_exact(8).await?;
                let r: Vec<u64> = r.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
                rows.push((r, u64::from_le_bytes(y[..].try_into().unwrap())));
            }
            let pairs = n2c.recv_exact(32 * lay.n_pairs).await?;
            Ok::<_, Error>((dv, open, rows, pairs))
        };
        let chi_dv = chi(&seed, b"dvzk");
        let chi_ck: Vec<Block> = (0..N_STAGES).map(|s| chi(&seed, format!("check{s}").as_bytes())).collect();
        let pair_salt = chi(&seed, b"check-salt").to_bytes();
        let rparams = Zeroizing::new(row_params(&seed, &hparams));
        let compute = tokio::task::spawn_blocking(move || {
            let nb = lay.base.len();
            let key = SecretBlocks(gc::propagate_c(&sp.circ, &kfix[..nb], delta_b));
            let t_key = &kfix[nb..nb + lay.n_and];
            let mut acc = Block::ZERO;
            let pw = gc::powers(chi_dv, lay.n_and);
            gc::dvzk_verifier_acc(&lay.ands, &key, t_key, delta_b, &pw, &mut acc);
            let cks: Vec<gc::CheckKeys> = (0..N_STAGES)
                .map(|s| {
                    let sh = &lay.shapes[s];
                    let pw = gc::powers(chi_ck[s], sh.ands.len());
                    gc::check_keys(&lay.ands[sh.ands.clone()], &key, &t_key[sh.ands.clone()], &pw)
                })
                .collect();
            let off = lay.mac_fixed;
            let mut k_star = Block::ZERO;
            for i in 0..128 {
                k_star ^= Block::MONOMIAL[i].gfmul(kfix[off + i]);
            }
            (key, cks, acc ^ k_star)
        });
        let (r2, comp) = futures::join!(recv2, compute);
        tr(t0, "C", "rows recv + keys computed");
        let (dv, open, rows, pairs) = r2?;
        let (key, cks, w) = comp.map_err(perr("preprocess task"))?;

        // Product check: Σχ B ⊕ K* = U ⊕ V·Δ_B.
        let uv = bytes_to_blocks(&dv);
        if w != uv[0] ^ uv[1].gfmul(delta_b) {
            return Err(Error::Abort("AND-product (t = λ_i·λ_j) check failed".into()));
        }

        // Openings.
        let mut bits = unpack(&open[..open.len() - 32], n_open).into_iter();
        let mut h = open_hasher();
        let mut take = |w: usize| -> bool {
            let b = bits.next().unwrap_or(false);
            h.update((key[w] ^ sel(b, delta_b)).as_bytes());
            b
        };
        let mut lam_in = Zeroizing::new(vec![false; lay.n_in]);
        for &w in &lay.open_in {
            lam_in[w] = take(w);
        }
        let mut lam_out = Zeroizing::new(vec![false; lay.n_out]);
        for (gi, g) in sp.outs.iter().enumerate() {
            if lay.opened(gi) {
                for o in g.off..g.off + g.len {
                    lam_out[o] = take(lay.out0 + o);
                }
            }
        }
        let hd: [u8; 32] = h.finalize().into();
        if hd[..] != open[open.len() - 32..] {
            return Err(Error::Abort("opened masks do not match their MACs".into()));
        }
        let (rows, y_n): (Vec<Vec<u64>>, Vec<u64>) = rows.into_iter().unzip();
        let pairs = pairs
            .chunks_exact(32)
            .map(|c| [c[..16].try_into().unwrap(), c[16..].try_into().unwrap()])
            .collect();
        let st = CState {
            tables,
            l: SecretBlocks(vec![Block::ZERO; sp.circ.feed_count()]),
            ck: cks.into_iter().map(Some).collect(),
            rows,
            y_n,
            pair_salt,
            hparams,
            rparams,
            gl,
            in_com,
            in_salt,
            lam_in,
            lam_out,
            pairs,
            cot_choices,
            cot_msgs,
            vals: (0..sp.outs.len()).map(|_| None).collect(),
            dig: (0..sp.dig.len()).map(|_| None).collect(),
            next: 0,
        };
        self.pre = Some(Pre::C(Box::new(st)));
        Ok(())
    }

    /// Joint P-256 key share: C commits to `P_C`, N sends `P_N` with a proof
    /// of knowledge of its scalar, C verifies it and opens.
    pub async fn key_share(&mut self) -> Result<[u8; 65]> {
        self.check_stage(Stage::Preprocessed, "key_share after preprocess")?;
        let m = self.mark();
        let r = self.key_share_inner().await;
        let r = self.fail(r);
        self.record("key_share", m);
        let p = r?;
        self.stage = Stage::KeyShared;
        Ok(p)
    }

    async fn key_share_inner(&mut self) -> Result<[u8; 65]> {
        let mut a = random_scalar(&mut self.rng);
        let p_own = ProjectivePoint::GENERATOR * a;
        let own = encode_point(&p_own);
        self.scalar = Some(a);
        a.zeroize();
        let joint = match self.role {
            Role::C => {
                let nonce: [u8; 32] = self.rng.random();
                let com: [u8; 32] = Sha256::new()
                    .chain_update(TAG_KS)
                    .chain_update(own)
                    .chain_update(nonce)
                    .finalize()
                    .into();
                self.c2n.send(&com).await?;
                let msg = self.n2c.recv_exact(KS_MSG).await?;
                let pn: [u8; 65] = msg[..65].try_into().expect("65 bytes");
                let p_n = parse_point(&pn)?;
                // Before the opening: an N that cannot prove knowledge of
                // its scalar never sees P_C. The check reads public values
                // only, so its outcome tells N nothing about C.
                let rparams = *self.cst()?.rparams;
                if !ks_verify(&rparams, &com, &pn, msg[65..].try_into().expect("64 bytes")) {
                    return Err(Error::Abort("key-share proof does not verify".into()));
                }
                #[allow(unused_mut)]
                let mut open = own.to_vec();
                #[cfg(test)]
                if self.cheat == Cheat::BadOpen {
                    let t = ProjectivePoint::GENERATOR * Scalar::from(7u64);
                    open = encode_point(&(t - p_n)).to_vec();
                }
                open.extend_from_slice(&nonce);
                self.c2n.send(&open).await?;
                p_own + p_n
            }
            Role::N => {
                let com: [u8; 32] = self.c2n.recv_exact(32).await?.try_into().expect("32 bytes");
                let rparams = self.nst()?.rparams;
                // The nonce is drawn like the scalar and used once; a
                // scalar has one proof.
                let a = Zeroizing::new(self.scalar.ok_or(Error::State("no scalar"))?);
                let k = Zeroizing::new(random_scalar(&mut self.rng));
                #[allow(unused_mut)]
                let mut proof = ks_prove(&a, &k, &rparams, &com, &own);
                drop(k);
                #[allow(unused_mut)]
                let mut msg = own.to_vec();
                #[cfg(test)]
                if let Cheat::BadKsProof(mode) = self.cheat {
                    let k = Zeroizing::new(random_scalar(&mut self.rng));
                    let (mut rp, mut cm) = (rparams, com);
                    match mode {
                        0 => proof[63] ^= 1,
                        1 => msg = encode_point(&(p_own + ProjectivePoint::GENERATOR)).to_vec(),
                        2 => cm[0] ^= 1,
                        3 => rp[0] ^= 1,
                        _ => proof[32..].fill(0xff),
                    }
                    if mode == 2 || mode == 3 {
                        proof = ks_prove(&a, &k, &rp, &cm, &own);
                    }
                }
                drop(a);
                msg.extend_from_slice(&proof);
                self.n2c.send(&msg).await?;
                let open = self.c2n.recv_exact(97).await?;
                let check: [u8; 32] = Sha256::new()
                    .chain_update(TAG_KS)
                    .chain_update(&open[..65])
                    .chain_update(&open[65..])
                    .finalize()
                    .into();
                if check[..] != com[..] {
                    return Err(Error::Abort("key-share commitment does not open".into()));
                }
                let p_c = parse_point(&open[..65])?;
                p_c + p_own
            }
        };
        if bool::from(joint.is_identity()) {
            return Err(Error::Abort("joint key share is the identity".into()));
        }
        Ok(encode_point(&joint))
    }

    /// ECtF + stages A1–A3.
    pub async fn handshake(&mut self, server_share: &[u8], th_sh: [u8; 32]) -> Result<HsSecrets> {
        self.check_stage(Stage::KeyShared, "handshake after key_share")?;
        let r = self.handshake_inner(server_share, th_sh).await;
        let r = self.fail(r);
        let hs = r?;
        self.stage = Stage::Handshaken;
        Ok(hs)
    }

    async fn handshake_inner(&mut self, server_share: &[u8], th_sh: [u8; 32]) -> Result<HsSecrets> {
        let s = parse_point(server_share)?;
        // This party's ECDHE share a·S and everything derived from it are
        // overwritten when they go out of scope, error paths included.
        let a = Zeroizing::new(self.scalar.take().ok_or(Error::State("no scalar"))?);
        let q = Zeroizing::new((s * *a).to_affine());
        drop(a);
        #[cfg(test)]
        let q = if self.role == Role::N && self.cheat == Cheat::EctfOtherPoint(true) {
            Zeroizing::new((ProjectivePoint::from(*q) + ProjectivePoint::GENERATOR).to_affine())
        } else {
            q
        };
        let ep = Zeroizing::new(q.to_encoded_point(false));
        drop(q);
        #[allow(unused_mut)]
        let mut x = SecretFp(fp_from_be(ep.x().ok_or_else(|| Error::Protocol("identity".into()))?)?);
        let y = SecretFp(fp_from_be(ep.y().ok_or_else(|| Error::Protocol("identity".into()))?)?);
        drop(ep);
        #[allow(unused_mut)]
        let mut dev = ectf::Dev::default();
        #[cfg(test)]
        if self.role == Role::N {
            use mpz_fields::Field;
            if self.cheat == Cheat::EctfOtherPoint(false) {
                x.0 = x.0 + Fp::one();
            }
            dev.zero_c = self.cheat == Cheat::EctfZeroC;
        }

        let m = self.mark();
        let share = SecretFp(self.sc.point_add_x(&mut self.ctx_sc, x.0, y.0, &mut dev).await?);
        drop((x, y));
        self.record("ectf", m);
        #[cfg(test)]
        {
            self.ectf_share = Some(share.0.into());
        }

        let m = self.mark();
        let r = match self.role {
            Role::N => self.handshake_n(share, th_sh).await,
            Role::C => self.handshake_c(share, th_sh).await,
        };
        self.record("phase_a", m);
        r
    }

    /// Stages B1, B2 and the anchors.
    pub async fn application(&mut self, th_sf: [u8; 32]) -> Result<ApOut> {
        self.check_stage(Stage::Handshaken, "application after handshake")?;
        let m = self.mark();
        let r = match self.role {
            Role::N => self.application_n(th_sf).await,
            Role::C => self.application_c(th_sf).await,
        };
        self.record("phase_b", m);
        let r = self.fail(r);
        let o = r?;
        self.stage = Stage::Done;
        Ok(o)
    }

    // ----------------------------------------------------------------- N --

    /// N found the peer cheating (or malformed): tell C, so that it does not
    /// wait for an answer, and pass the error on.
    async fn n_rej<T>(&mut self, r: Result<T>) -> Result<T> {
        if r.is_err() {
            let _ = self.n2c.send(&[0u8]).await;
        }
        r
    }

    async fn handshake_n(&mut self, share: SecretFp, th: [u8; 32]) -> Result<HsSecrets> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let delta = self.delta;
        // N's input labels (of ρ) went out before the seed; its share enters
        // as the public correction δ = x_N − ρ mod p, sent at once. Any δ is
        // the honest message for the share δ + ρ.
        #[allow(unused_mut)]
        let mut dl: [u8; 32] = {
            let st = self.nst()?;
            if st.next != 0 {
                return Err(Error::State("handshake already ran"));
            }
            let rho = SecretFp(Fp::try_from(*st.rho).map_err(|_| Error::State("mask"))?);
            #[allow(unused_mut)]
            let mut x = SecretFp(share.0);
            #[cfg(test)]
            {
                use mpz_fields::Field;
                if cheat == Cheat::EctfShift {
                    x.0 = x.0 + Fp::one();
                }
                if let (Cheat::AdderSwitch, Some(v)) = (cheat, st.adder_v.as_ref()) {
                    x.0 = x.0 + Fp::try_from(**v).expect("below p");
                }
            }
            let d = SecretFp(x.0 - rho.0);
            st.rho.zeroize();
            d.0.into()
        };
        drop(share);
        #[cfg(test)]
        if cheat == Cheat::DeltaOutOfRange {
            dl = [0xff; 32];
        }
        self.n2c.send(&dl).await?;
        dl.zeroize();
        let d = unpack(&self.c2n.recv_exact(32).await?, 256);
        #[allow(unused_mut)]
        let mut adj: Vec<Block> = {
            let st = self.nst()?;
            sp.xc.clone().enumerate().map(|(j, w)| st.k_in[w] ^ st.cota[j] ^ sel(d[j], delta)).collect()
        };
        #[cfg(test)]
        if cheat == Cheat::BadInputLabelC {
            adj[0] = adj[0] ^ Block::new([0x5a; 16]);
        }
        self.n2c.send(&blocks_to_bytes(&adj)).await?;
        gc::wipe_blocks(&mut adj);

        for s in 0..HS_STAGES {
            let r = self.n_report(s).await;
            self.n_rej(r).await?;
            if s + 1 < HS_STAGES {
                let lab = self.n_digest_labels(s + 1, &th)?;
                self.n2c.send(&lab).await?;
            }
        }
        let st = self.nst()?;
        let get = |name: &str| -> Result<[u8; 32]> {
            let v = st.vals[sp.group(name)].as_ref().ok_or(Error::State("output missing"))?;
            Ok(from_bits(v).try_into().expect("32 bytes"))
        };
        Ok(HsSecrets {
            c_hs: get("c_hs")?,
            s_hs: get("s_hs")?,
        })
    }

    async fn application_n(&mut self, th: [u8; 32]) -> Result<ApOut> {
        let lay = lay();
        let sp = lay.sp;
        // Stage B1's digests need th_SF; `IS_MS` came with the A3 report.
        let lab = self.n_digest_labels(HS_STAGES, &th)?;
        self.n2c.send(&lab).await?;
        for s in HS_STAGES..N_STAGES {
            let r = self.n_report(s).await;
            self.n_rej(r).await?;
            if s + 1 < N_STAGES {
                let lab = self.n_digest_labels(s + 1, &th)?;
                self.n2c.send(&lab).await?;
            }
        }
        let st = self.nst()?;
        let get = |name: &str| -> Result<[u8; 32]> {
            let v = st.vals[sp.group(name)].as_ref().ok_or(Error::State("output missing"))?;
            Ok(from_bits(v).try_into().expect("32 bytes"))
        };
        let (h1, h2, hk) = (get("h1")?, get("h2")?, get("hk")?);
        let mut kiv: [u8; 28] = from_bits(st.vals[sp.group("kiv")].as_ref().ok_or(Error::State("output missing"))?)
            .try_into()
            .expect("28 bytes");
        // The circuit computed hk over the same wires; a difference means C's
        // report went through although the labels were not N's (not reachable
        // without Δ_A), so this is a self-check.
        if Sha256::digest(kiv)[..] != hk {
            kiv.zeroize();
            return Err(Error::Abort("anchor mismatch".into()));
        }
        let o = ApOut::N {
            k0: kiv[..16].try_into().unwrap(),
            iv0: kiv[16..].try_into().unwrap(),
            h1,
            h2,
            hk,
        };
        kiv.zeroize();
        Ok(o)
    }

    /// Receives C's report of stage `s` and checks it against N's labels: for
    /// every reported pointer bit N recomputes the label C must hold and
    /// compares one hash, so C cannot report a bit it has no label for.
    async fn n_report(&mut self, s: usize) -> Result<()> {
        let lay = lay();
        let sp = lay.sp;
        let delta = self.delta;
        let msg = self.c2n.recv().await?;
        if msg.first() != Some(&1) {
            return Err(Error::Abort("peer aborted (a check failed on C)".into()));
        }
        let groups = lay.reported(s);
        let body: usize = groups.iter().map(|&gi| sp.outs[gi].len / 8).sum();
        if msg.len() != 1 + body + 32 {
            return Err(Error::Protocol("report length".into()));
        }
        let st = self.nst()?;
        if st.next != s {
            return Err(Error::State("stage order"));
        }
        let mut h = report_hasher(s);
        let mut off = 1;
        let mut parsed = Vec::new();
        for &gi in &groups {
            let g = &sp.outs[gi];
            let bits = unpack(&msg[off..off + g.len / 8], g.len);
            off += g.len / 8;
            for (i, p) in bits.iter().enumerate() {
                let o = g.off + i;
                // The label with pointer bit p: k ⊕ (p ⊕ λ)·Δ_A.
                let x = st.k_out[o] ^ sel(*p ^ st.lam_out[o], delta);
                h.update(x.as_bytes());
            }
            parsed.push((gi, bits));
        }
        let hd: [u8; 32] = h.finalize().into();
        if hd[..] != msg[off..] {
            return Err(Error::Abort("output labels do not authenticate".into()));
        }
        for (gi, bits) in parsed {
            let g = &sp.outs[gi];
            let v: Vec<bool> = bits.iter().enumerate().map(|(i, p)| p ^ st.lam_out[g.off + i]).collect();
            st.vals[gi] = Some(Zeroizing::new(v));
        }
        st.next = s + 1;
        Ok(())
    }

    /// The labels of stage `s`'s digest inputs: N computes the inner digests
    /// from the public `IS` (which C reported under its labels in the stage
    /// before) and its own transcript hash, and sends the label of every
    /// digest bit. C gets one label per wire and nothing to choose from.
    fn n_digest_labels(&mut self, s: usize, th: &[u8; 32]) -> Result<Vec<u8>> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let delta = self.delta;
        let st = self.nst()?;
        if st.next != s {
            return Err(Error::State("stage order"));
        }
        #[allow(unused_mut)]
        let mut blocks = circuits::digest_blocks(s, th);
        #[cfg(test)]
        if cheat == Cheat::OtherDigest(s) {
            if blocks.len() > 1 {
                blocks.rotate_left(1);
            } else {
                blocks[0][0] ^= 1;
            }
        }
        let digs = sp.digs_of(s);
        let is = st.vals[is_group(sp, s)].as_ref().ok_or(Error::State("no inner state"))?;
        let mut labels: Vec<Block> = Vec::with_capacity(256 * digs.len());
        for (n, blk) in blocks.iter().enumerate() {
            let d = Zeroizing::new(circuits::inner_digest(is, blk));
            for (i, w) in sp.dig[digs[n]].clone().enumerate() {
                labels.push(st.k_in[w] ^ sel(d[i], delta));
            }
        }
        #[cfg(test)]
        if cheat == Cheat::BadInputLabel(s) {
            labels[0] = labels[0] ^ Block::new([0x5a; 16]);
        }
        #[cfg(test)]
        if cheat == Cheat::FlipDigestLabel(s) {
            labels[0] = labels[0] ^ delta;
        }
        let out = blocks_to_bytes(&labels);
        gc::wipe_blocks(&mut labels);
        Ok(out)
    }

    // ----------------------------------------------------------------- C --

    /// A message from N of exactly `n` bytes; a single zero byte instead
    /// means N rejected C's last message.
    async fn c_recv(&mut self, n: usize) -> Result<Vec<u8>> {
        let m = self.n2c.recv().await?;
        if m.len() == 1 && m[0] == 0 && n != 1 {
            return Err(Error::Abort("peer aborted (N rejected a report)".into()));
        }
        if m.len() != n {
            return Err(Error::Protocol(format!("unexpected message length {} (expected {n})", m.len())));
        }
        Ok(m)
    }

    async fn handshake_c(&mut self, share: SecretFp, th: [u8; 32]) -> Result<HsSecrets> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        if self.cst()?.next != 0 {
            return Err(Error::State("handshake already ran"));
        }
        // N's correction first: C's input is x_C' = x_C + δ mod p (the circuit
        // adds ρ). A δ ≥ p is malformed; nothing secret decides that.
        let dl: [u8; 32] = self.c_recv(32).await?.try_into().expect("32 bytes");
        let delta = Fp::try_from(dl).map_err(|_| Error::Protocol("δ is not below p".into()))?;
        let x = SecretFp(share.0 + delta);
        drop(share);
        let mut x_le: [u8; 32] = x.0.into();
        drop(x);
        #[allow(unused_mut)]
        let mut x_bits = Zeroizing::new(to_bits(&x_le));
        x_le.zeroize();
        #[cfg(test)]
        if let Cheat::DeadCarries(_) = cheat {
            for r in 0..128 {
                x_bits[2 * r] = true;
            }
        }
        let d: Zeroizing<Vec<bool>> = {
            let st = self.cst()?;
            Zeroizing::new(x_bits.iter().zip(st.cot_choices.iter()).map(|(x, r)| x ^ r).collect())
        };
        self.c2n.send(&from_bits(&d)).await?;
        let el = SecretBlocks(bytes_to_blocks(&self.c_recv(16 * 256).await?));
        // Active labels: with N's zero-labels and Δ_A they give C's inputs.
        // Each must have the pointer bit of C's input and open N's
        // commitment for that pointer bit.
        let mut ok_in = (true, true);
        {
            let st = self.cst()?;
            for (j, w) in sp.xc.clone().enumerate() {
                let lab = el[j] ^ st.cot_msgs[j];
                st.l[w] = lab;
                ok_in.0 &= lab.lsb() == x_bits[j] ^ st.lam_in[w];
                ok_in.1 &= st.com_ok(w, lab);
            }
            for (j, w) in sp.xn.clone().enumerate() {
                st.l[w] = st.gl[j];
            }
        }
        for s in 0..HS_STAGES {
            let msg = self.c_stage(s, ok_in).await?;
            self.c2n.send(&msg).await?;
            if s + 1 < HS_STAGES {
                ok_in = self.c_next_digests(s + 1, &th).await?;
            }
        }
        let st = self.cst()?;
        let get = |name: &str| -> Result<[u8; 32]> {
            let v = st.vals[sp.group(name)].as_ref().ok_or(Error::State("output missing"))?;
            Ok(from_bits(v).try_into().expect("32 bytes"))
        };
        Ok(HsSecrets {
            c_hs: get("c_hs")?,
            s_hs: get("s_hs")?,
        })
    }

    async fn application_c(&mut self, th: [u8; 32]) -> Result<ApOut> {
        let lay = lay();
        let sp = lay.sp;
        let mut ok_in = self.c_next_digests(HS_STAGES, &th).await?;
        for s in HS_STAGES..N_STAGES {
            let msg = self.c_stage(s, ok_in).await?;
            if s + 1 < N_STAGES {
                self.c2n.send(&msg).await?;
                ok_in = self.c_next_digests(s + 1, &th).await?;
                continue;
            }
            // Last stage: C compares the anchors with its own outputs before
            // it reports anything of the stage (N gets K_0 with that report).
            let st = self.cst()?;
            let get = |name: &str| -> Result<[u8; 32]> {
                let v = st.vals[sp.group(name)].as_ref().ok_or(Error::State("output missing"))?;
                Ok(from_bits(v).try_into().expect("32 bytes"))
            };
            let (h1, h2, hk) = (get("h1")?, get("h2")?, get("hk")?);
            let (mut s_ap_0, mut c_ap_1) = (get("s_ap_0")?, get("c_ap_1")?);
            if Sha256::digest(c_ap_1)[..] != h1 || Sha256::digest(s_ap_0)[..] != h2 {
                s_ap_0.zeroize();
                c_ap_1.zeroize();
                let _ = self.c2n.send(&[0u8]).await;
                return Err(Error::Abort("anchor mismatch".into()));
            }
            let o = ApOut::C {
                s_ap_0,
                c_ap_1,
                h1,
                h2,
                hk,
            };
            s_ap_0.zeroize();
            c_ap_1.zeroize();
            self.c2n.send(&msg).await?;
            return Ok(o);
        }
        unreachable!("the last stage returns")
    }

    /// Evaluates stage `s` and runs its checks; only if all pass does it
    /// decode the stage's outputs and return the report for N (`1 ‖ bits ‖
    /// hash`). On a failure it tells N (one zero byte) and aborts.
    ///
    /// The checks, in this order: the pointer bits of the stage's input
    /// labels and their commitments (`ok_in`, done by the caller against
    /// opened masks and the commitments of preprocessing), the
    /// consistency check of every AND gate of the stage, and the label check
    /// of every output wire that is reported: the label C holds must hash to
    /// the half of N's pair that belongs to the pointer bit C is about to
    /// send. N fixed the pairs in preprocessing, so the hash C then sends
    /// tells N nothing it did not commit to. Whatever fails, C evaluates the
    /// whole stage first and sends the same single byte.
    async fn c_stage(&mut self, s: usize, ok_in: (bool, bool)) -> Result<Vec<u8>> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let delta_b = self.delta;
        let st = self.cst()?;
        if st.next != s {
            return Err(Error::State("stage order"));
        }
        let ck = st.ck[s].take().ok_or(Error::State("stage already used"))?;
        let rows = std::mem::take(&mut st.rows[s]);
        let y_n = st.y_n[s];
        let (hparams, rparams) = (st.hparams.clone(), st.rparams.clone());
        let tables = std::mem::take(&mut st.tables);
        let mut l = std::mem::take(&mut st.l);
        let (ok_check, tables, l) = tokio::task::spawn_blocking(move || {
            let sh = &lay.shapes[s];
            let hg = gc::HashG::new(&hparams);
            gc::evaluate_range(&sp.circ, &hg, &mut l, &tables, sh.gates.clone(), sh.ands.start);
            let rh = gc::RowHash::new(&hg, &rparams);
            let ok = gc::run_check(&rh, s, &lay.ands[sh.ands.clone()], &sh.rows, &l, &ck, &rows, y_n, delta_b);
            (ok, tables, l)
        })
        .await
        .map_err(perr("eval task"))?;
        let st = self.cst()?;
        st.tables = tables;
        st.l = l;
        if s + 1 == N_STAGES {
            st.tables = Vec::new();
        }

        let salt_b = st.pair_salt;
        let mut ok_pair = true;
        let mut body = vec![1u8];
        let mut h = report_hasher(s);
        let mut decoded = Vec::new();
        #[allow(unused_mut, unused_variables)]
        let mut flip_at: Option<usize> = None;
        for (gi, g) in sp.outs.iter().enumerate().filter(|(_, g)| g.stage == s) {
            let mut vals = Vec::with_capacity(g.len);
            let mut bits = Vec::with_capacity(g.len);
            for i in 0..g.len {
                let o = g.off + i;
                let lab = st.l[lay.out0 + o];
                // N's own outputs: their masks are not opened (`lam_out` is
                // false there), so C keeps only the pointer bit.
                vals.push(lab.lsb() ^ st.lam_out[o]);
                if let Some(e) = lay.e_idx[o] {
                    let p = lab.lsb();
                    ok_pair &= pair_hash(&salt_b, o, p, lab) == st.pairs[e][p as usize];
                    h.update(lab.as_bytes());
                    bits.push(p);
                }
            }
            if !bits.is_empty() {
                #[cfg(test)]
                if cheat == Cheat::FlipReported(g.name) {
                    flip_at = Some(body.len() + 1);
                }
                body.extend_from_slice(&from_bits(&bits));
            }
            decoded.push((gi, Zeroizing::new(vals)));
        }
        let hd: [u8; 32] = h.finalize().into();
        body.extend_from_slice(&hd);

        #[allow(unused_mut)]
        let mut ignore = false;
        #[cfg(test)]
        if cheat == Cheat::FeedOther(s) {
            ignore = true;
        }
        if !(ok_in.0 && ok_in.1 && ok_check && ok_pair) && !ignore {
            let _ = self.c2n.send(&[0u8]).await;
            return Err(Error::Abort(
                if !ok_in.0 {
                    "input label pointer bits do not match the opened masks"
                } else if !ok_in.1 {
                    "input label does not open N's commitment"
                } else if !ok_check {
                    "garbled-circuit consistency check failed"
                } else {
                    "output label check failed"
                }
                .into(),
            ));
        }
        #[cfg(test)]
        if let Some(at) = flip_at {
            body[at] ^= 0x10;
        }
        // Only now are the outputs used.
        for (gi, v) in decoded {
            st.vals[gi] = Some(v);
        }
        st.next = s + 1;
        Ok(body)
    }

    /// Computes the inner digests of stage `s`'s inputs from the public `IS`
    /// and C's own transcript hash, receives N's labels for them and checks
    /// every label's pointer bit against the opened, authenticated mask of
    /// its wire and C's own digest bit, and against N's commitment. Returns
    /// whether all pointer bits and all commitments matched (the caller
    /// aborts in `c_stage`, after evaluating, like for any other failed
    /// check of the stage).
    async fn c_next_digests(&mut self, s: usize, th: &[u8; 32]) -> Result<(bool, bool)> {
        #[allow(unused_variables)]
        let cheat = self.cheat();
        let lay = lay();
        let sp = lay.sp;
        let digs = sp.digs_of(s);
        {
            let st = self.cst()?;
            let is = st.vals[is_group(sp, s)].clone().ok_or(Error::State("no inner state"))?;
            for (n, blk) in circuits::digest_blocks(s, th).iter().enumerate() {
                st.dig[digs[n]] = Some(Zeroizing::new(circuits::inner_digest(&is, blk)));
            }
        }
        let msg = self.c_recv(16 * 256 * digs.len()).await?;
        let blocks = SecretBlocks(bytes_to_blocks(&msg));
        let st = self.cst()?;
        let mut ok = (true, true);
        for (n, &j) in digs.iter().enumerate() {
            let bits = st.dig[j].take().ok_or(Error::State("digest missing"))?;
            for (i, w) in sp.dig[j].clone().enumerate() {
                let lab = blocks[256 * n + i];
                st.l[w] = lab;
                ok.0 &= lab.lsb() == bits[i] ^ st.lam_in[w];
                ok.1 &= st.com_ok(w, lab);
            }
        }
        #[cfg(test)]
        if cheat == Cheat::FeedOther(s) {
            // "Another digest": C has no other label, the best it can do is
            // to guess one (here: a random offset with the pointer flipped).
            let w = sp.dig[digs[0]].start + 5;
            let mut x = Block::random(&mut self.rng);
            x.set_lsb(true);
            let st = self.cst()?;
            st.l[w] = st.l[w] ^ x;
        }
        Ok(ok)
    }
}

/// Bytes of the protocol messages per session, by direction (C→N, N→C), as
/// computed from the circuit sizes (for reports). Excludes OT traffic and
/// the version tag.
pub fn message_sizes() -> (usize, usize) {
    let l = lay();
    let sp = l.sp;
    let mut n2c = gc::tables_len(l.n_and) + l.mac_fixed.div_ceil(8) + 32 + 32 * l.n_pairs;
    let n_open: usize = l.open_in.len()
        + sp.outs.iter().enumerate().filter(|(gi, _)| l.opened(*gi)).map(|(_, g)| g.len).sum::<usize>();
    n2c += n_open.div_ceil(8) + 32;
    n2c += l.shapes.iter().map(|s| 8 * s.rows.len() + 8).sum::<usize>();
    // Hash parameters, input-label commitments; every input label (N's
    // before the seed, C's corrections, the digests), N's key share with
    // its proof, δ.
    n2c += 32 + 32 * l.open_in.len();
    n2c += 16 * l.n_in + KS_MSG + 32;
    let mut c2n = 16 + 32 + 32 + 32 + 97; // salt, seed, d, key-share commitment and opening
    for s in 0..N_STAGES {
        c2n += 1 + 32 + l.reported(s).iter().map(|&g| sp.outs[g].len / 8).sum::<usize>();
    }
    (c2n, n2c)
}

/// Bytes N→C by kind (hash parameters, tables, check rows and Y_N, mask
/// commitment bits, label-check pairs, input-label commitments, N's input
/// labels, online labels, N's key share with its proof), for reports.
pub fn download_breakdown() -> [(&'static str, usize); 9] {
    let l = lay();
    let n_n = l.sp.xn.len();
    [
        ("hash parameters", 32),
        ("three-halves tables", gc::tables_len(l.n_and)),
        ("check rows and Y_N", l.shapes.iter().map(|s| 8 * s.rows.len() + 8).sum()),
        ("mask commitment bits", l.mac_fixed.div_ceil(8)),
        ("label-check pairs", 32 * l.n_pairs),
        ("input-label commitments", 32 * l.open_in.len()),
        ("labels of N's input mask (before the seed)", 16 * n_n),
        ("online labels, corrections and delta", 16 * (l.n_in - n_n) + 32),
        ("key share and its proof of knowledge", KS_MSG),
    ]
}
