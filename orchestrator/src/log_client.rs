//! Client for the enclave's replicated-log routes (`/v1/perp/log/*`).
//!
//! The routes are thin relays to one ecall each; the enclave validates everything. A refusal comes back
//! as HTTP 409 (500 when the ecall did not run) with the enclave's own code in `ret`, so every outcome
//! here is TYPED: callers match on [`LogOutcome`] instead of parsing message text.
//!
//! The producer and follower that call this land in the next increments.
#![allow(dead_code)]

use anyhow::{Context, Result};
use serde_json::{json, Value};

/// The enclave's log return codes this host acts on. Values mirror `perp_log.h` / `perp_log_view.h`
/// in the enclave repository.
pub mod rc {
    pub const OK: i64 = 0;
    pub const ALREADY_APPLIED: i64 = 1;
    pub const GAP: i64 = -60;
    pub const NOT_YET: i64 = -61;
    pub const DIVERGED: i64 = -62;
    pub const MALFORMED: i64 = -63;
    pub const BAD_INPUT: i64 = -64;
    pub const FULL: i64 = -65;
    pub const BAD_SIG: i64 = -67;
    pub const STALE: i64 = -68;
    pub const FENCED: i64 = -69;
    pub const BAD_BLOB: i64 = -70;
    pub const PROLOGUE_FAILED: i64 = -71;
    /// D11.2: the batch's term is below this node's head term — a deposed leader's batch (or, at begin,
    /// this host's term is behind). A refusal of that copy, never a halt.
    pub const STALE_TERM: i64 = -148;
    /// A sign/persist ecall refused because this node is fenced.
    pub const ERR_FENCED: i64 = -128;
    /// No log before genesis: the log's trust section is not seeded yet.
    pub const OFF: i64 = -134;
    /// Log mode is one-way: genesis on an enclave already in log mode.
    pub const LOG_MODE: i64 = -125;
    /// D11.3: fewer than q distinct authenticated head reports from OTHER members.
    pub const REJOIN_SHORT: i64 = -157;
    /// D11.3: two reports at the same seq and term with different chain hashes, or this node holds
    /// another batch at the target (it fences).
    pub const REJOIN_FORK: i64 = -158;
    /// Two signer sets at one roster epoch: among the reports, or this node's set against the target.
    pub const REJOIN_SET_FORK: i64 = -170;
    /// Log mode: one allowlist epoch, two allowlists (two reports disagree, or this node's allowlist
    /// against the target). The enclave fences; an operator decides which allowlist holds (a state
    /// transfer does not carry the allowlist, so this halt is not repaired by one).
    pub const REJOIN_ALLOW_FORK: i64 = -178;
    /// D11.3: this enclave restarted and has not rejoined (it may not lead, sign or certify).
    pub const AMNESIC: i64 = -159;
    /// D11.3: this node's head is ahead of its sealed state.
    pub const UNSEALED: i64 = -160;
    /// Inc 11 genesis: quorum above num/den or below the 80% floor.
    pub const GENESIS_QUORUM: i64 = -162;
    /// Inc 11 genesis: the governance key did not sign this exact descriptor.
    pub const GENESIS_GOV: i64 = -163;
    /// Inc 11 genesis: a malformed descriptor or signature list.
    pub const GENESIS_BAD: i64 = -164;
    /// Inc 11 genesis: the state's price-publisher dials differ from the descriptor's.
    pub const GENESIS_DIALS: i64 = -165;
    /// O-c state transfer (perp_log_xfer.h).
    pub const XFER_NO_CHALLENGE: i64 = -440;
    pub const XFER_ADMIT: i64 = -441;
    pub const XFER_BINDING: i64 = -442;
    pub const XFER_CERT: i64 = -443;
    pub const XFER_ENCODE: i64 = -444;
    pub const XFER_NO_TRANSFER: i64 = -445;
    pub const XFER_ALLOC: i64 = -447;
    pub const XFER_HEADER: i64 = -448;
    /// The sender's signer list or allowlist differs from the receiver's (the sets do not travel yet).
    pub const XFER_SETS: i64 = -450;
    /// The install would not move this node forward (below its head or fence seq, or at its own seq on
    /// a healthy node): wait for the cluster to certify a later head.
    pub const XFER_BACKWARD: i64 = -451;
    pub const XFER_AEAD: i64 = -452;
    pub const XFER_ECDH: i64 = -453;
    /// Retiring an uncertified batch (NACK / ABANDON). Apply: this node refused this exact batch
    /// before (it signed a NACK for it, or retired it as its own head); another copy may apply. Never a halt.
    pub const LOG_REFUSED: i64 = -242;
    /// NACK: the batch is still inside the live window on the asked member's clock.
    pub const NACK_LIVE: i64 = -243;
    /// NACK: the asked member holds that batch, or is past its seq.
    pub const NACK_HEAD: i64 = -244;
    /// NACK: the asked member built that batch and retired it itself.
    pub const NACK_SIGNED: i64 = -245;
    /// The member's refusal record has no free slot.
    pub const REFUSALS_FULL: i64 = -246;
    /// ABANDON: the batch is not this node's head batch.
    pub const ABANDON_NOT_HEAD: i64 = -247;
    /// ABANDON: the head batch is still inside the live window on this node's clock.
    pub const ABANDON_LIVE: i64 = -248;
    /// ABANDON: fewer distinct NACKs from other members than the rule needs.
    pub const ABANDON_SHORT: i64 = -249;
    /// ABANDON: a NACK names another seq, chain or member.
    pub const ABANDON_NACK: i64 = -250;
    /// ABANDON: a NACK names another roster epoch or signer set.
    pub const ABANDON_EPOCH: i64 = -251;
    /// ABANDON: a NACK by this node itself, or two by one member.
    pub const ABANDON_DUP: i64 = -252;
    /// Install after ABANDON: the parent seq on another chain than the retired batch's parent, or the
    /// retired batch itself.
    pub const INSTALL_PARENT: i64 = -253;
    /// Cosign (the leader's APPLIED share over its own head batch): the batch is not this node's head.
    pub const COSIGN_NOT_HEAD: i64 = -257;
    /// Cosign: this node's head batch was not built by this node.
    pub const COSIGN_NOT_OWN: i64 = -258;
    /// Cosign: the other member's share handed in is this node's own.
    pub const COSIGN_SELF: i64 = -259;
    /// The signing horizon after an enclave start: this node may not sign, or apply live, a batch at
    /// this seq (it may have signed another one there before the start). A certificate catches it up.
    /// Transient: it ends once the cluster has moved past the seq.
    pub const HORIZON: i64 = -260;
    /// ABANDON: this node signed an APPLIED share for its head batch; it never retires it.
    pub const ABANDON_SIGNED: i64 = -261;
    /// Witnessed apply: the witness share handed in is this node's own.
    pub const WITNESS_SELF: i64 = -264;
    /// Cosign: the head batch is no longer live on this node's clock; it is never cosigned.
    pub const COSIGN_STALE: i64 = -262;
    /// The head was loaded from state saved before the mark bound existed: it carries no pin, so this
    /// node builds and applies nothing until its pin is seeded from the head batch (`seed_pin`).
    /// Transient: seeding clears it.
    pub const PIN_UNSEEDED: i64 = -269;
    /// Seeding refused: already seeded, a genesis head, or bytes that are not the head batch.
    pub const PIN_SEED_BAD: i64 = -270;
    /// The ecall did not run (enclave not initialised, SGX status, malformed account on the host side).
    pub const NOT_RUN: i64 = -1000;
    /// HOST code, never an enclave's: 10d-1c Q-P5, this node's producer left a batch open in its
    /// enclave that cannot be committed (or a commit's outcome is unknown). Sticky until an operator
    /// restarts the enclave (which drops the unsealed batch; the node rejoins).
    pub const PRODUCER_WEDGED: i64 = -1001;
}

/// `perp_log.h` PERP_LOG_NACK_LEN: seq u64 | chain hash 32 | member account 20 | roster epoch u64 |
/// roster digest 32 | a member signature entry padded to its maximum.
pub const NACK_LEN: usize = 206;
/// `perp_log.h` PERP_LOG_NACK_MAX: the NACKs one ABANDON may carry.
pub const NACK_MAX: usize = 16;

/// What a log call came back with, classified for the caller's loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogOutcome {
    /// Success; the body is in the `Ok` value of the call.
    Ok,
    /// `seq <= head`: an idempotent no-op, move on.
    AlreadyApplied,
    /// Retry later or fetch again: never a reason to stop (GAP, NOT_YET, STALE, BAD_BLOB, BAD_SIG).
    Transient(i64),
    /// This node can no longer follow (DIVERGED, FENCED, a prologue failure, or a sign/persist refusal
    /// while fenced). Stop applying, raise the alarm, mark reads diverged.
    Halted(i64),
    /// The log is not on yet (before genesis).
    Off,
    /// The ecall did not run.
    NotRun,
    /// Any other refusal, with its code (a malformed batch, a full builder, an entry's own code).
    Refused(i64),
}

impl LogOutcome {
    pub fn from_rc(code: i64) -> Self {
        match code {
            rc::OK => LogOutcome::Ok,
            rc::ALREADY_APPLIED => LogOutcome::AlreadyApplied,
            rc::GAP
            | rc::NOT_YET
            | rc::STALE
            | rc::BAD_BLOB
            | rc::BAD_SIG
            | rc::HORIZON
            | rc::PIN_UNSEEDED => LogOutcome::Transient(code),
            rc::DIVERGED
            | rc::FENCED
            | rc::PROLOGUE_FAILED
            | rc::ERR_FENCED
            | rc::REJOIN_FORK
            | rc::REJOIN_SET_FORK
            | rc::REJOIN_ALLOW_FORK => LogOutcome::Halted(code),
            rc::OFF => LogOutcome::Off,
            rc::NOT_RUN => LogOutcome::NotRun,
            // the incremental sealed-state store: a save that aborted before its commit point
            // moved nothing and may be retried; a latched save or a state that does not load
            // stops this node until an operator acts
            other => match crate::enclave_store_codes::lookup(other).map(|c| c.class) {
                Some(crate::enclave_store_codes::StoreClass::SaveAborted) => {
                    LogOutcome::Transient(other)
                }
                Some(_) => LogOutcome::Halted(other),
                None => LogOutcome::Refused(other),
            },
        }
    }
}

/// A non-success answer from a log route.
#[derive(Debug)]
pub enum LogError {
    /// The enclave answered with a code.
    Enclave(LogOutcome),
    /// The server answered without a code (bad request, unknown route, unreadable body).
    Http { status: u16, body: String },
    /// The request never completed.
    Transport(String),
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogError::Enclave(o) => write!(f, "log refused: {o:?}"),
            LogError::Http { status, body } => write!(f, "log route HTTP {status}: {body}"),
            LogError::Transport(e) => write!(f, "log route unreachable: {e}"),
        }
    }
}

impl std::error::Error for LogError {}

/// A 200 answer to `seed_pin`: success, or the server's fallback for an unknown route
/// (`{"status":"error","message":"Not found"}`), which means the enclave predates the route.
pub fn seed_pin_answer(v: Value) -> Result<bool, LogError> {
    match v.get("status").and_then(Value::as_str) {
        Some("success") => Ok(true),
        Some("error") if v.get("message").and_then(Value::as_str) == Some("Not found") => Ok(false),
        _ => Err(LogError::Http {
            status: 200,
            body: v.to_string(),
        }),
    }
}

/// Classify a non-200 answer. 409/500 carrying an integer `ret` are the enclave's; anything else is HTTP.
pub fn classify_failure(status: u16, body: &str) -> LogError {
    if status == 409 || status == 500 {
        if let Some(code) = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v.get("ret").and_then(Value::as_i64))
        {
            return LogError::Enclave(LogOutcome::from_rc(code));
        }
    }
    LogError::Http {
        status,
        body: body.trim().to_string(),
    }
}

/// What the enclave says about its log when asked at startup or by the watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The enclave build has no replicated log.
    Absent,
    Head(Head),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub t_batch: u64,
    pub chain_hash: [u8; 32],
    /// D11.2: the term of the head batch (the highest term this node's enclave applied).
    pub term: u64,
    pub fenced: bool,
    /// Log mode: the enclave's log trust is seeded (before genesis the head reads seq 0 either way).
    pub on: bool,
}

/// 10d-1d R5': what a read checks before and after it reads the enclave. The read saw committed,
/// undamaged state only if both checks show one seq, no open batch and no fence: the builder closes
/// only at commit (which advances seq), and a failed prologue or apply fences without advancing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadHead {
    pub seq: u64,
    pub fenced: bool,
    pub builder_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub seq: u64,
    pub chain_hash: [u8; 32],
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub batch: Vec<u8>,
    /// This node's member signature over the batch.
    pub sig: Vec<u8>,
    /// This node's APPLIED share for the batch: empty from an enclave whose leader share is a cosign
    /// (#282: the share is signed only against another member's share, [`LogClient::cosign`]).
    pub cert: Vec<u8>,
    /// This node's post-batch view digest: the share is signed over it.
    pub view: [u8; 32],
}

/// What one apply returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// This node's APPLIED share; empty when the apply signs none (a catch-up, or unsignable).
    pub share: Vec<u8>,
    /// This node's post-batch view digest; `None` when the enclave could not compute it (then there
    /// is no share either).
    pub view: Option<[u8; 32]>,
}

/// One live order of the enclave book (the binding hash stays inside the enclave).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookOrder {
    pub order_id: u64,
    pub user_id: String,
    pub side: u8,
    pub kind: u8,
    pub tif: u8,
    pub reduce_only: u8,
    pub target_position_id: u32,
    pub limit: i64,
    pub size: i64,
    pub filled: i64,
    pub leverage: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookPage {
    pub orders: Vec<BookOrder>,
    pub total: u32,
    pub last_order_id: u64,
}

/// Width of the user id field in a book record (`USER_ID_SIZE` in the enclave).
pub const BOOK_USER_ID_LEN: usize = 36;
/// One book record: order_id 8 | user_id 36 | side kind tif reduce_only 4 | target 4 | 4 × i64.
pub const BOOK_REC_LEN: usize = 8 + BOOK_USER_ID_LEN + 4 + 4 + 32;

/// An account id safe to put in a query string as is.
pub fn plain_account_id(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= BOOK_USER_ID_LEN
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Decode a page of book records. Strict: the length must be exactly `n` whole records, and a user id
/// must be printable ASCII up to its first NUL, with only zeros after it.
pub fn decode_book_page(page: &[u8], n: u32) -> Result<Vec<BookOrder>> {
    let n = n as usize;
    anyhow::ensure!(
        page.len()
            == n.checked_mul(BOOK_REC_LEN)
                .context("record count overflows")?,
        "book page is {} bytes, expected {} records of {}",
        page.len(),
        n,
        BOOK_REC_LEN
    );
    let be64 = |b: &[u8]| u64::from_be_bytes(b.try_into().expect("8 bytes"));
    let mut out = Vec::with_capacity(n);
    for r in page.chunks_exact(BOOK_REC_LEN) {
        let uid = &r[8..8 + BOOK_USER_ID_LEN];
        let end = uid.iter().position(|&c| c == 0).unwrap_or(BOOK_USER_ID_LEN);
        anyhow::ensure!(
            uid[end..].iter().all(|&c| c == 0),
            "user id has bytes after its terminator"
        );
        anyhow::ensure!(
            uid[..end].iter().all(|c| c.is_ascii_graphic()),
            "user id is not printable ASCII"
        );
        let p = 8 + BOOK_USER_ID_LEN;
        out.push(BookOrder {
            order_id: be64(&r[0..8]),
            user_id: String::from_utf8(uid[..end].to_vec()).expect("checked ASCII"),
            side: r[p],
            kind: r[p + 1],
            tif: r[p + 2],
            reduce_only: r[p + 3],
            target_position_id: u32::from_be_bytes(r[p + 4..p + 8].try_into().expect("4 bytes")),
            limit: be64(&r[p + 8..p + 16]) as i64,
            size: be64(&r[p + 16..p + 24]) as i64,
            filled: be64(&r[p + 24..p + 32]) as i64,
            leverage: be64(&r[p + 32..p + 40]) as i64,
        });
    }
    Ok(out)
}

fn hex32(v: &Value, key: &str) -> Result<[u8; 32]> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {key}"))?;
    let b = hex::decode(s).with_context(|| format!("{key} is not hex"))?;
    b.try_into()
        .map_err(|_| anyhow::anyhow!("{key} is not 32 bytes"))
}

/// `perp_log_xfer.h` PERP_LOG_XFER_HEADER_LEN.
pub const XFER_HEADER_LEN: usize = 254;

/// The receiver's attestation of its transfer key, as the sender's enclave admits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XferEvidence {
    /// A DCAP quote; the sender's host runs QvE over it (cross-machine).
    Quote(Vec<u8>),
    /// An LA report addressed to the sender's enclave (same platform).
    LaReport(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct XferOpened {
    pub eph_pub: Vec<u8>,
    /// One member signature entry over the binding (wrap it in a bundle to send).
    pub binding_sig: Vec<u8>,
    pub evidence: XferEvidence,
}

#[derive(Debug, Clone)]
pub struct XferExported {
    pub header: Vec<u8>,
    /// One member signature entry over the header digest.
    pub header_sig: Vec<u8>,
}

fn hexv(v: &Value, key: &str) -> Result<Vec<u8>> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {key}"))?;
    hex::decode(s).with_context(|| format!("{key} is not hex"))
}

/// The enclave's FP8 decimal (`formatFP8`: optional '-', digits, '.', exactly 8 digits) as raw FP8,
/// checked: an overflow is an error, never a wrapped value.
pub fn parse_fp8_strict(s: &str) -> Result<i64> {
    let (neg, body) = match s.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, s),
    };
    let (w, f) = body.split_once('.').context("FP8 needs a '.'")?;
    anyhow::ensure!(
        !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()),
        "FP8 whole part is not digits"
    );
    anyhow::ensure!(
        f.len() == 8 && f.bytes().all(|b| b.is_ascii_digit()),
        "FP8 needs exactly 8 fraction digits"
    );
    let whole: i64 = w.parse().context("FP8 whole part out of range")?;
    let frac: i64 = f.parse().context("FP8 fraction")?;
    let v = whole
        .checked_mul(100_000_000)
        .and_then(|x| x.checked_add(frac))
        .context("FP8 out of range")?;
    Ok(if neg { -v } else { v })
}

fn u64f(v: &Value, key: &str) -> Result<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("missing {key}"))
}

/// The inputs of one apply: what the follower received for a batch.
pub struct ApplyInput<'a> {
    pub batch: &'a [u8],
    pub quote_blob: &'a [u8],
    pub market_id: u32,
    pub side_blobs: &'a [u8],
    pub sig_bundle: &'a [u8],
    pub cert_bundle: &'a [u8],
    /// The view digest `cert_bundle` signs; required exactly when a certificate is passed.
    /// With `witness`, the view that share signs.
    pub cert_view: Option<&'a [u8; 32]>,
    /// #282 (b) the witnessed apply: ONE APPLIED share entry of ANOTHER member over this batch and
    /// `cert_view`, for a batch stale on this node's clock (never with `cert_bundle`). The enclave then
    /// applies and signs as on a live apply.
    pub witness: Option<&'a [u8]>,
}

/// `capabilities.wd_settle_kind5` of a `/version` answer: true only when present and `true` (a missing
/// map, a missing key or any other value is false, so an older enclave reads as not capable).
pub fn wd_settle_kind5_capability(v: &Value) -> bool {
    capability(v, "wd_settle_kind5")
}

/// `capabilities.deposit_historical`: the enclave takes the historical deposit entry.
/// Only a present `true` counts, so an older enclave reads as not capable.
pub fn deposit_historical_capability(v: &Value) -> bool {
    capability(v, "deposit_historical")
}

/// `capabilities.wd_settle_kind6` (R-f proven historically), read the same way: only a present
/// `true` counts, so an enclave that predates kind 6 reads as not capable.
pub fn wd_settle_kind6_capability(v: &Value) -> bool {
    capability(v, "wd_settle_kind6")
}

fn capability(v: &Value, key: &str) -> bool {
    v.get("capabilities")
        .and_then(|c| c.get(key))
        .and_then(Value::as_bool)
        == Some(true)
}

#[derive(Clone)]
pub struct LogClient {
    base_url: String,
    client: reqwest::Client,
}

/// The error and every cause under it: reqwest's own text ("error sending request for url") names
/// none of the reasons a request fails (refused, reset, closed, timed out), and those decide what to do.
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

impl LogClient {
    /// Same loopback rule as the main enclave client: TLS checks are relaxed only for a loopback URL.
    pub fn new(base_url: &str) -> Result<Self> {
        crate::http_helpers::ensure_loopback_url(base_url)
            .context("LogClient requires a loopback enclave URL")?;
        // A fresh connection per request. The enclave server closes every connection after one
        // response (civetweb runs without keep-alive) yet does not say so on every route, so a pooled
        // connection races that close: a read then fails and a write's outcome is unknown, which the
        // producer must treat as a wedge. On loopback a new connection costs little; an unknown outcome
        // costs the node.
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(30))
            .pool_max_idle_per_host(0)
            .build()
            .context("failed to build reqwest client")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        })
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Value, LogError> {
        let resp = req
            .send()
            .await
            .map_err(|e| LogError::Transport(error_chain(&e)))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| LogError::Transport(error_chain(&e)))?;
        if status != 200 {
            return Err(classify_failure(status, &text));
        }
        serde_json::from_str(&text).map_err(|_| LogError::Http { status, body: text })
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, LogError> {
        self.send(
            self.client
                .post(format!("{}{}", self.base_url, path))
                .json(&body),
        )
        .await
    }

    async fn get(&self, path: &str) -> Result<Value, LogError> {
        self.send(self.client.get(format!("{}{}", self.base_url, path)))
            .await
    }

    async fn get_owned(&self, path: String) -> Result<Value, LogError> {
        self.get(&path).await
    }

    fn shape<T>(v: Value, f: impl FnOnce(&Value) -> Result<T>) -> Result<T, LogError> {
        f(&v).map_err(|e| LogError::Http {
            status: 200,
            body: format!("{e}: {v}"),
        })
    }

    /// The head, or `Absent` when the enclave has no replicated log at all (a build before it): the
    /// server's fallback for an unknown route is `200 {"status":"error","message":"Not found"}`.
    pub async fn probe(&self) -> Result<Probe, LogError> {
        let v = self.get("/perp/log/head").await?;
        if v.get("status").and_then(Value::as_str) == Some("error")
            && v.get("message").and_then(Value::as_str) == Some("Not found")
        {
            return Ok(Probe::Absent);
        }
        Self::parse_head(v).map(Probe::Head)
    }

    pub async fn head(&self) -> Result<Head, LogError> {
        Self::parse_head(self.get("/perp/log/head").await?)
    }

    fn parse_head(v: Value) -> Result<Head, LogError> {
        Self::shape(v, |v| {
            Ok(Head {
                seq: u64f(v, "seq")?,
                t_batch: u64f(v, "t_batch")?,
                chain_hash: hex32(v, "chain_hash")?,
                term: u64f(v, "term")?,
                fenced: v
                    .get("fenced")
                    .and_then(Value::as_bool)
                    .context("missing fenced")?,
                on: v.get("on").and_then(Value::as_bool).context("missing on")?,
            })
        })
    }

    /// The head and whether a batch is open, from one read (the Path-A export gate).
    pub async fn head_and_builder(&self) -> Result<(Head, bool), LogError> {
        let v = self.get("/perp/log/head").await?;
        let open = Self::shape(v.clone(), |v| {
            v.get("builder_open")
                .and_then(Value::as_bool)
                .context("missing builder_open")
        })?;
        Ok((Self::parse_head(v)?, open))
    }

    /// R5': the head as a read gate. An enclave that does not report `builder_open` is an error, so
    /// the read is refused (fail-closed), never served unchecked.
    pub async fn read_head(&self) -> Result<ReadHead, LogError> {
        Self::parse_read_head(self.get("/perp/log/head").await?)
    }

    fn parse_read_head(v: Value) -> Result<ReadHead, LogError> {
        Self::shape(v, |v| {
            let flag = |k: &str| {
                v.get(k)
                    .and_then(Value::as_bool)
                    .with_context(|| format!("missing {k}"))
            };
            Ok(ReadHead {
                seq: u64f(v, "seq")?,
                fenced: flag("fenced")?,
                builder_open: flag("builder_open")?,
            })
        })
    }

    #[cfg(test)]
    pub fn parse_read_head_for_test(v: Value) -> Result<ReadHead, LogError> {
        Self::parse_read_head(v)
    }

    pub async fn view(&self) -> Result<View, LogError> {
        let v = self.get("/perp/log/view").await?;
        Self::shape(v, |v| {
            Ok(View {
                seq: u64f(v, "seq")?,
                chain_hash: hex32(v, "chain_hash")?,
                digest: hex32(v, "digest")?,
            })
        })
    }

    /// E2: the log's trust section (`GET /v1/perp/log/trust`). `None` before log genesis (unseeded).
    pub async fn trust(&self) -> Result<Option<crate::unl_e2::Section>, LogError> {
        let v = self.get("/perp/log/trust").await?;
        Self::shape(v, |v| {
            let seeded = v
                .get("seeded")
                .and_then(Value::as_bool)
                .context("missing seeded")?;
            if !seeded {
                return Ok(None);
            }
            let u32f = |k: &str| -> Result<u32> {
                u32::try_from(u64f(v, k)?).with_context(|| format!("{k} out of u32 range"))
            };
            Ok(Some(crate::unl_e2::Section {
                unl_epoch: u64f(v, "unl_epoch")?,
                digest: hex32(v, "digest")?,
                pinned_ledger_seq: u64f(v, "pinned_ledger_seq")?,
                quorum_num: u32f("quorum_num")?,
                quorum_den: u32f("quorum_den")?,
                proven_ledger: u64f(v, "proven_ledger")?,
            }))
        })
    }

    /// The whole book, page by page, with the last order id (10d-1c: the producer's mirror).
    pub async fn book_all(&self) -> Result<BookPage, LogError> {
        let mut all = Vec::new();
        loop {
            let off = u32::try_from(all.len()).map_err(|_| LogError::Http {
                status: 200,
                body: "book larger than u32".into(),
            })?;
            let page = self.book(off, 256).await?;
            let got = page.orders.len();
            all.extend(page.orders);
            if got == 0 || all.len() >= page.total as usize {
                return Ok(BookPage {
                    orders: all,
                    total: page.total,
                    last_order_id: page.last_order_id,
                });
            }
        }
    }

    /// Whether the log head carries a mark pin (`/perp/price/status` `log_pin_set`). `None` when the
    /// enclave does not report it (a build without the mark bound).
    pub async fn pin_set(&self) -> Result<Option<bool>, LogError> {
        let v = self.get("/perp/price/status").await?;
        Ok(v.get("log_pin_set").and_then(Value::as_bool))
    }

    /// Seed the head's mark pin from the head batch's bytes. `Ok(false)` when the enclave has no such
    /// route (a build without the mark bound: nothing to seed). The enclave checks the bytes itself:
    /// they must hash to its head chain hash.
    pub async fn seed_pin(&self, batch: &[u8]) -> Result<bool, LogError> {
        match self
            .post("/perp/log/seed_pin", json!({ "batch": hex::encode(batch) }))
            .await
        {
            Ok(v) => seed_pin_answer(v),
            Err(LogError::Http { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The enclave's fill band in basis points (`/perp/price/status` `fill_band_bp`).
    pub async fn fill_band_bp(&self) -> Result<i64, LogError> {
        let v = self.get("/perp/price/status").await?;
        Self::shape(v, |v| {
            v.get("fill_band_bp")
                .and_then(Value::as_i64)
                .filter(|b| *b >= 0)
                .context("missing fill_band_bp")
        })
    }

    /// The size (FP8) of `user`'s open position `position_id`, or `None` when it has no such open
    /// position (`/perp/balance`).
    pub async fn position_size(
        &self,
        user: &str,
        position_id: u32,
    ) -> Result<Option<i64>, LogError> {
        if !plain_account_id(user) {
            return Err(LogError::Http {
                status: 400,
                body: "user id is not a plain account id".into(),
            });
        }
        let v = self.balance_all(user).await?;
        Self::shape(v, |v| {
            let ps = v
                .pointer("/data/positions")
                .and_then(Value::as_array)
                .context("missing data.positions")?;
            for p in ps {
                if p.get("position_id").and_then(Value::as_u64) == Some(u64::from(position_id)) {
                    let sz = p
                        .get("size")
                        .and_then(Value::as_str)
                        .context("missing size")?;
                    return parse_fp8_strict(sz).map(Some);
                }
            }
            Ok(None)
        })
    }

    /// 10d-1d R1: `user`'s balance and positions from the enclave (`/perp/balance` `data`, every
    /// page of positions), or `None` when the enclave has none for it (the route answers 500
    /// without a code for an unknown account, on the first page).
    pub async fn balance(&self, user: &str) -> Result<Option<Value>, LogError> {
        if !plain_account_id(user) {
            return Err(LogError::Http {
                status: 400,
                body: "user id is not a plain account id".into(),
            });
        }
        match self.balance_all(user).await {
            Ok(v) => Self::shape(v, |v| {
                v.get("data").cloned().context("missing data").map(Some)
            }),
            Err(LogError::Http { status: 500, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The balance route's whole answer with every page of `user`'s positions merged
    /// (`crate::balance_pages`). Only the first page's error passes through as it came (so an
    /// unknown account stays a 500); a later page's 500 is reported as 502, never as "no account".
    async fn balance_all(&self, user: &str) -> Result<Value, LogError> {
        use crate::balance_pages::{balance_path, walk, WalkError};
        walk(|off| self.get_owned(balance_path(user, off)))
            .await
            .map_err(|e| match e {
                WalkError::Fetch { page: 0, err, .. } => err,
                WalkError::Fetch {
                    err: LogError::Http { status: 500, body },
                    page,
                    offset,
                } => LogError::Http {
                    status: 502,
                    body: format!("balance page {page} (positions_offset {offset}): {body}"),
                },
                WalkError::Fetch { err, .. } => err,
                WalkError::Shape(m) => LogError::Http {
                    status: 200,
                    body: m,
                },
            })
    }

    pub async fn book(&self, offset: u32, limit: u32) -> Result<BookPage, LogError> {
        let v = self
            .get(&format!("/perp/log/book?offset={offset}&limit={limit}"))
            .await?;
        Self::shape(v, |v| {
            let n = u32::try_from(u64f(v, "n")?).context("n out of range")?;
            Ok(BookPage {
                orders: decode_book_page(&hexv(v, "page")?, n)?,
                total: u32::try_from(u64f(v, "total")?).context("total out of range")?,
                last_order_id: u64f(v, "last_order_id")?,
            })
        })
    }

    /// Open the next batch in `term` (the host's election term; the enclave refuses a term below its
    /// head's with STALE_TERM).
    pub async fn begin(
        &self,
        quote_blob: &[u8],
        market_id: u32,
        term: u64,
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/begin",
            json!({"quote_blob": hex::encode(quote_blob), "market_id": market_id, "term": term}),
        )
        .await?;
        Ok(())
    }

    /// Do these APPLIED signatures for (seq, term, chain_hash, view) verify inside the enclave against the sealed
    /// signer list — one share (`quorum` false) or a whole certificate (`quorum` true)? `Ok(())` = yes;
    /// a refusal (`BAD_SIG`) = no.
    pub async fn check_applied(
        &self,
        seq: u64,
        term: u64,
        chain_hash: &[u8; 32],
        view: &[u8; 32],
        bundle: &[u8],
        quorum: bool,
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/check_applied",
            json!({"seq": seq, "term": term, "chain_hash": hex::encode(chain_hash), "view": hex::encode(view), "bundle": hex::encode(bundle), "quorum": quorum}),
        )
        .await?;
        Ok(())
    }

    pub async fn add(&self, entry: &[u8], blob: &[u8]) -> Result<(), LogError> {
        self.post(
            "/perp/log/add",
            json!({"entry": hex::encode(entry), "blob": hex::encode(blob)}),
        )
        .await?;
        Ok(())
    }

    pub async fn commit(
        &self,
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<Committed, LogError> {
        let v = self
            .post(
                "/perp/log/commit",
                json!({"account_id": account_id, "session_key": hex::encode(session_key)}),
            )
            .await?;
        Self::shape(v, |v| {
            Ok(Committed {
                batch: hexv(v, "batch")?,
                sig: hexv(v, "sig")?,
                cert: hexv(v, "cert")?,
                view: hex32(v, "view")?,
            })
        })
    }

    /// D11.3: a fresh in-enclave challenge for this node's rejoin (one use).
    pub async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
        let v = self.post("/perp/log/rejoin_challenge", json!({})).await?;
        Self::shape(v, |v| hex32(v, "challenge"))
    }

    // ── #225 10d-1d O-c: the state transfer (the host carries bytes; the enclaves decide) ──

    /// Sender: a fresh single-use challenge (the next one replaces it; the export consumes it).
    pub async fn xfer_challenge(&self) -> Result<[u8; 32], LogError> {
        let v = self.post("/perp/log/xfer/challenge", json!({})).await?;
        Self::shape(v, |v| hex32(v, "challenge"))
    }

    /// Sender: this enclave's report target info (512 bytes), for a receiver on the SAME platform to
    /// address an LA report to it.
    pub async fn target_info(&self) -> Result<Vec<u8>, LogError> {
        let v = self.post("/path-a/target-info", json!({})).await?;
        Self::shape(v, |v| {
            let t = hexv(v, "target_info_hex")?;
            anyhow::ensure!(t.len() == 512, "target info of {} bytes", t.len());
            Ok(t)
        })
    }

    /// Receiver: open a transfer over the sender's `challenge`. With the sender's `target_info` the
    /// evidence is an LA report (same platform); without it, a DCAP quote (cross-machine).
    pub async fn xfer_open(
        &self,
        challenge: &[u8; 32],
        target_info: Option<&[u8]>,
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<XferOpened, LogError> {
        let mut body = json!({"challenge": hex::encode(challenge), "account_id": account_id,
                              "session_key": hex::encode(session_key)});
        if let Some(t) = target_info {
            body["target_info"] = json!(hex::encode(t));
        }
        let v = self.post("/perp/log/xfer/open", body).await?;
        Self::shape(v, |v| {
            let eph = hexv(v, "eph_pub")?;
            anyhow::ensure!(eph.len() == 33, "eph pub of {} bytes", eph.len());
            let evidence = if v.get("quote").is_some() {
                XferEvidence::Quote(hexv(v, "quote")?)
            } else {
                let r = hexv(v, "report")?;
                anyhow::ensure!(r.len() == 432, "report of {} bytes", r.len());
                XferEvidence::LaReport(r)
            };
            Ok(XferOpened {
                eph_pub: eph,
                binding_sig: hexv(v, "sig")?,
                evidence,
            })
        })
    }

    /// Sender: admit the receiver's evidence and encode + key this node's certified view for it.
    pub async fn xfer_export(
        &self,
        receiver_eph_pub: &[u8],
        binding_bundle: &[u8],
        evidence: &XferEvidence,
        cert_bundle: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<XferExported, LogError> {
        let mut body = json!({"receiver_eph_pub": hex::encode(receiver_eph_pub),
                              "binding_sig": hex::encode(binding_bundle), "cert_bundle": hex::encode(cert_bundle),
                              "account_id": account_id, "session_key": hex::encode(session_key)});
        match evidence {
            XferEvidence::LaReport(r) => body["la_report"] = json!(hex::encode(r)),
            XferEvidence::Quote(q) => body["quote"] = json!(hex::encode(q)),
        }
        let v = self.post("/perp/log/xfer/export", body).await?;
        Self::shape(v, |v| {
            let header = hexv(v, "header")?;
            anyhow::ensure!(
                header.len() == XFER_HEADER_LEN,
                "header of {} bytes",
                header.len()
            );
            Ok(XferExported {
                header,
                header_sig: hexv(v, "header_sig")?,
            })
        })
    }

    /// Sender: sealed chunk `index` of the open export.
    pub async fn xfer_chunk(
        &self,
        transfer_id: &[u8; 32],
        index: u32,
    ) -> Result<(Vec<u8>, [u8; 16]), LogError> {
        let v = self
            .post(
                "/perp/log/xfer/chunk",
                json!({"transfer_id": hex::encode(transfer_id), "index": index}),
            )
            .await?;
        Self::shape(v, |v| {
            let tag: [u8; 16] = hexv(v, "tag")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("tag is not 16 bytes"))?;
            Ok((hexv(v, "ct")?, tag))
        })
    }

    /// Receiver: stage chunk `index` under the open transfer.
    pub async fn xfer_put(
        &self,
        header: &[u8],
        header_bundle: &[u8],
        index: u32,
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/xfer/put",
            json!({"header": hex::encode(header), "header_sig": hex::encode(header_bundle), "index": index,
                   "ct": hex::encode(ct), "tag": hex::encode(tag)}),
        )
        .await?;
        Ok(())
    }

    /// Receiver: install the staged view under a quorum certificate (sealed before it answers).
    pub async fn xfer_install(&self, cert_bundle: &[u8]) -> Result<(), LogError> {
        self.post(
            "/perp/log/xfer/install",
            json!({"cert_bundle": hex::encode(cert_bundle)}),
        )
        .await?;
        Ok(())
    }

    /// D11.3: this node's enclave-signed head report over a PEER's challenge (a member signature).
    pub async fn head_report(
        &self,
        challenge: &[u8; 32],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<Vec<u8>, LogError> {
        let v = self
            .post(
                "/perp/log/head_report",
                json!({"challenge": hex::encode(challenge), "account_id": account_id, "session_key": hex::encode(session_key)}),
            )
            .await?;
        Self::shape(v, |v| {
            let r = hexv(v, "report")?;
            anyhow::ensure!(
                crate::log_transport::head_report_len_ok(r.len()),
                "head report of {} bytes",
                r.len()
            );
            Ok(r)
        })
    }

    /// D11.3: hand the enclave the members' reports over its last challenge (concatenated). `Ok` also
    /// when the enclave is not amnesic (nothing to do); with no reports, that makes it a cheap probe.
    pub async fn rejoin(
        &self,
        reports: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/rejoin",
            json!({"reports": hex::encode(reports), "account_id": account_id, "session_key": hex::encode(session_key)}),
        )
        .await?;
        Ok(())
    }

    /// Ask this node's enclave for a NACK over another member's batch (`batch` and its member signature
    /// `sig_bundle`): the enclave's signed word that it never applied that batch live and never will.
    /// `Ok` is the [`NACK_LEN`]-byte NACK; a refusal comes back with its code.
    pub async fn nack(
        &self,
        batch: &[u8],
        sig_bundle: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<Vec<u8>, LogError> {
        let v = self
            .post(
                "/perp/log/nack",
                json!({"batch": hex::encode(batch), "sig_bundle": hex::encode(sig_bundle), "account_id": account_id, "session_key": hex::encode(session_key)}),
            )
            .await?;
        Self::shape(v, |v| {
            let n = hexv(v, "nack")?;
            anyhow::ensure!(n.len() == NACK_LEN, "a NACK of {} bytes", n.len());
            Ok(n)
        })
    }

    /// Retire this node's own head batch `batch` with the other members' NACKs over it (concatenated).
    /// On `Ok` the enclave is fenced at that head; the certified state transfer takes it on.
    pub async fn abandon(
        &self,
        batch: &[u8],
        nacks: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/abandon",
            json!({"batch": hex::encode(batch), "nacks": hex::encode(nacks), "account_id": account_id, "session_key": hex::encode(session_key)}),
        )
        .await?;
        Ok(())
    }

    /// Hand the enclave a quorum certificate (`bundle`: the APPLIED share entries) over ITS OWN head. The
    /// enclave builds the digest from its own head and view, so the host names no seq or chain. Withdrawal
    /// signing in log mode requires a certified head, and the enclave forgets it at every start.
    pub async fn note_certified(
        &self,
        bundle: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<(), LogError> {
        self.post(
            "/perp/log/note_certified",
            json!({"bundle": hex::encode(bundle), "account_id": account_id, "session_key": hex::encode(session_key)}),
        )
        .await?;
        Ok(())
    }

    /// The leader's APPLIED share over its own head batch `batch` (`sig`: this node's member signature
    /// entry over it, as commit returned it), signed by the enclave only against `share`, another
    /// member's APPLIED share entry over the same batch and view, and only while the batch is live on
    /// its clock. `Ok` is this node's share entry; a refusal comes back with its code (COSIGN_*).
    pub async fn cosign(
        &self,
        batch: &[u8],
        sig: &[u8],
        share: &[u8],
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<Vec<u8>, LogError> {
        let v = self
            .post(
                "/perp/log/cosign",
                json!({"batch": hex::encode(batch), "sig": hex::encode(sig), "share": hex::encode(share), "account_id": account_id, "session_key": hex::encode(session_key)}),
            )
            .await?;
        Self::shape(v, |v| {
            let c = hexv(v, "cert")?;
            anyhow::ensure!(!c.is_empty(), "a cosign without a share");
            Ok(c)
        })
    }

    /// Inc 11: seed the log (one-way) from the owner-signed 52-byte genesis descriptor.
    pub async fn genesis_seed(&self, descriptor: &[u8], gov_sigs: &[u8]) -> Result<(), LogError> {
        self.post(
            "/perp/log/genesis_seed",
            json!({"descriptor": hex::encode(descriptor), "gov_sigs": hex::encode(gov_sigs)}),
        )
        .await?;
        Ok(())
    }

    /// The sealed signer list's epoch digest, or `None` before the list is bootstrapped.
    pub async fn membership_epoch_digest(&self) -> Result<Option<[u8; 32]>, LogError> {
        let v = self.get("/admin/signerlist/epoch-digest").await?;
        Self::shape(v, |v| {
            anyhow::ensure!(
                v.get("status").and_then(Value::as_str) == Some("ok"),
                "epoch digest status"
            );
            if v.get("bootstrapped").and_then(Value::as_bool) != Some(true) {
                return Ok(None);
            }
            Ok(Some(hex32(v, "epoch_digest")?))
        })
    }

    /// The MRENCLAVE allowlist head: (epoch, digest). In log mode this is the log's replicated
    /// allowlist (E9 writes it; the load installs it). Before any operation the enclave reports the
    /// implicit genesis (epoch 0 and its digest).
    pub async fn allowlist_head(&self) -> Result<(u64, [u8; 32]), LogError> {
        let v = self.get("/admin/mrenclaves/status").await?;
        Self::shape(v, |v| {
            anyhow::ensure!(
                v.get("status").and_then(Value::as_str) == Some("ok"),
                "allowlist status"
            );
            Ok((u64f(v, "allowlist_epoch")?, hex32(v, "allowlist_digest")?))
        })
    }

    /// This enclave's MRENCLAVE (`/version`, served at the root, not under `/v1`).
    pub async fn mrenclave(&self) -> Result<[u8; 32], LogError> {
        let root = self.base_url.strip_suffix("/v1").unwrap_or(&self.base_url);
        let v = self
            .send(self.client.get(format!("{root}/version")))
            .await?;
        Self::shape(v, |v| hex32(v, "mrenclave"))
    }

    /// Whether this enclave settles withdrawal kind 5 (R-f): `/version` `capabilities.wd_settle_kind5`.
    /// An enclave that predates the capability map reports nothing, which is false.
    /// This enclave's `capabilities.deposit_historical`.
    pub async fn deposit_historical(&self) -> Result<bool, LogError> {
        let root = self.base_url.strip_suffix("/v1").unwrap_or(&self.base_url);
        let v = self
            .send(self.client.get(format!("{root}/version")))
            .await?;
        Ok(deposit_historical_capability(&v))
    }

    pub async fn wd_settle_kind5(&self) -> Result<bool, LogError> {
        let root = self.base_url.strip_suffix("/v1").unwrap_or(&self.base_url);
        let v = self
            .send(self.client.get(format!("{root}/version")))
            .await?;
        Ok(wd_settle_kind5_capability(&v))
    }

    /// One `/version` read for the cut preflight's view of an enclave: its MRENCLAVE and whether it
    /// settles kind 6. Used on the STAGED enclave (the free slot) as well as this node's own.
    pub async fn version_kind6(&self) -> Result<([u8; 32], bool), LogError> {
        let root = self.base_url.strip_suffix("/v1").unwrap_or(&self.base_url);
        let v = self
            .send(self.client.get(format!("{root}/version")))
            .await?;
        let kind6 = wd_settle_kind6_capability(&v);
        Self::shape(v, |v| Ok((hex32(v, "mrenclave")?, kind6)))
    }

    /// Both withdrawal-settle capabilities from one `/version` read: (kind 5, kind 6).
    pub async fn wd_settle_caps(&self) -> Result<(bool, bool), LogError> {
        let root = self.base_url.strip_suffix("/v1").unwrap_or(&self.base_url);
        let v = self
            .send(self.client.get(format!("{root}/version")))
            .await?;
        Ok((
            wd_settle_kind5_capability(&v),
            wd_settle_kind6_capability(&v),
        ))
    }

    /// The attested clock: (ledger seq, close time in seconds since the Ripple epoch); (0, 0) when unset.
    pub async fn attested_clock(&self) -> Result<(u64, u64), LogError> {
        let v = self.get("/perp/attested-clock/status").await?;
        Self::shape(v, |v| {
            Ok((
                u64f(v, "attested_ledger_seq")?,
                u64f(v, "attested_close_time_ripple_epoch")?,
            ))
        })
    }

    /// Apply one batch: this node's APPLIED share (empty when the apply signs none) and its view.
    pub async fn apply(
        &self,
        input: &ApplyInput<'_>,
        account_id: &str,
        session_key: &[u8; 32],
    ) -> Result<Applied, LogError> {
        let mut body = json!({
            "batch": hex::encode(input.batch),
            "quote_blob": hex::encode(input.quote_blob),
            "market_id": input.market_id,
            "side_blobs": hex::encode(input.side_blobs),
            "sig_bundle": hex::encode(input.sig_bundle),
            "cert_bundle": hex::encode(input.cert_bundle),
            "cert_view": input.cert_view.map(hex::encode).unwrap_or_default(),
            "account_id": account_id,
            "session_key": hex::encode(session_key),
        });
        // only when there is one: an enclave before the witnessed apply never sees the field
        if let Some(w) = input.witness {
            body["witness"] = json!(hex::encode(w));
        }
        let v = self.post("/perp/log/apply", body).await?;
        Self::shape(v, |v| {
            let share = hexv(v, "cert")?;
            // The enclave reports zeros when it could not compute its view; no view → no share.
            let view = Some(hex32(v, "view")?).filter(|d| *d != [0u8; 32]);
            Ok(Applied {
                share: if view.is_some() { share } else { Vec::new() },
                view,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_kind5_capability_is_true_only_when_the_enclave_says_true() {
        use serde_json::json;
        let cap = super::wd_settle_kind5_capability;
        assert!(cap(
            &json!({"mrenclave":"ef","capabilities":{"wd_settle_kind5":true}})
        ));
        for v in [
            json!({"mrenclave":"ef"}),
            json!({"capabilities":{}}),
            json!({"capabilities":{"wd_settle_kind5":false}}),
            json!({"capabilities":{"wd_settle_kind5":"true"}}),
            json!({"capabilities":{"wd_settle_kind5":1}}),
            json!({"capabilities":true}),
        ] {
            assert!(!cap(&v), "{v}");
        }
    }

    #[test]
    fn the_kind6_capability_is_true_only_when_the_enclave_says_true() {
        use serde_json::json;
        let cap6 = super::wd_settle_kind6_capability;
        assert!(cap6(
            &json!({"capabilities":{"wd_settle_kind5":true,"wd_settle_kind6":true}})
        ));
        for v in [
            // an enclave that settles kind 5 but predates kind 6
            json!({"capabilities":{"wd_settle_kind5":true}}),
            json!({"mrenclave":"ef"}),
            json!({"capabilities":{"wd_settle_kind6":false}}),
            json!({"capabilities":{"wd_settle_kind6":"true"}}),
            json!({"capabilities":{"wd_settle_kind6":1}}),
        ] {
            assert!(!cap6(&v), "{v}");
        }
        // and kind 6 says nothing about kind 5
        assert!(!super::wd_settle_kind5_capability(
            &json!({"capabilities":{"wd_settle_kind6":true}})
        ));
    }

    use super::*;
    use axum::{
        extract::Query,
        http::StatusCode,
        routing::{get, post},
        Json, Router,
    };
    use std::collections::HashMap;

    /// The incremental sealed-state store's codes on a log route: a clean save abort is a retry,
    /// a latched save or a state that does not load halts; none is a bare `Refused`.
    #[test]
    fn the_store_codes_land_in_their_class() {
        for c in [-237, -238] {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Transient(c), "code {c}");
        }
        for c in [-230, -231, -232, -233, -234, -235, -236, -239, -240, -241] {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Halted(c), "code {c}");
        }
        assert_eq!(LogOutcome::from_rc(-229), LogOutcome::Refused(-229));
        assert_eq!(LogOutcome::from_rc(-242), LogOutcome::Refused(-242));
    }

    /// NACK / ABANDON codes are refusals with their code: none is a retry the follower loops on, none
    /// is a halt (a retired batch is skipped like a badly signed copy; the fence after an ABANDON is
    /// read from the head).
    #[test]
    fn the_retire_codes_are_refusals() {
        for c in -253..=-242 {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Refused(c), "code {c}");
        }
        let named = [
            rc::LOG_REFUSED,
            rc::NACK_LIVE,
            rc::NACK_HEAD,
            rc::NACK_SIGNED,
            rc::REFUSALS_FULL,
            rc::ABANDON_NOT_HEAD,
            rc::ABANDON_LIVE,
            rc::ABANDON_SHORT,
            rc::ABANDON_NACK,
            rc::ABANDON_EPOCH,
            rc::ABANDON_DUP,
            rc::INSTALL_PARENT,
        ];
        assert_eq!(named.to_vec(), (-253..=-242).rev().collect::<Vec<i64>>());
        for c in named {
            assert!(
                crate::enclave_store_codes::lookup(c).is_none(),
                "{c} is not a store code"
            );
        }
    }

    /// #282: the cosign codes and ABANDON of a signed head are refusals with their code (the follower
    /// decides per code); the signing horizon (-260) is transient: a certificate lifts it on the apply.
    #[test]
    fn the_cosign_codes_are_refusals_and_the_horizon_is_transient() {
        let named = [
            rc::COSIGN_NOT_HEAD,
            rc::COSIGN_NOT_OWN,
            rc::COSIGN_SELF,
            rc::HORIZON,
            rc::ABANDON_SIGNED,
            rc::COSIGN_STALE,
        ];
        assert_eq!(named.to_vec(), (-262..=-257).rev().collect::<Vec<i64>>());
        assert_eq!(
            LogOutcome::from_rc(rc::WITNESS_SELF),
            LogOutcome::Refused(rc::WITNESS_SELF)
        );
        assert!(crate::enclave_store_codes::lookup(rc::WITNESS_SELF).is_none());
        for c in named {
            let want = if c == rc::HORIZON {
                LogOutcome::Transient(c)
            } else {
                LogOutcome::Refused(c)
            };
            assert_eq!(LogOutcome::from_rc(c), want, "code {c}");
            assert!(
                crate::enclave_store_codes::lookup(c).is_none(),
                "{c} is not a store code"
            );
        }
    }

    #[test]
    fn every_code_lands_in_its_class() {
        assert_eq!(LogOutcome::from_rc(0), LogOutcome::Ok);
        assert_eq!(LogOutcome::from_rc(1), LogOutcome::AlreadyApplied);
        for c in [-60, -61, -67, -68, -70] {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Transient(c), "code {c}");
        }
        for c in [-62, -69, -71, -128, -158, -170, -178] {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Halted(c), "code {c}");
        }
        assert_eq!(LogOutcome::from_rc(-134), LogOutcome::Off);
        assert_eq!(LogOutcome::from_rc(-1000), LogOutcome::NotRun);
        for c in [-63, -64, -65, -66, -72, -1092, -4135] {
            assert_eq!(LogOutcome::from_rc(c), LogOutcome::Refused(c), "code {c}");
        }
    }

    #[test]
    fn a_refusal_needs_both_the_status_and_an_integer_ret() {
        assert!(matches!(
            classify_failure(409, r#"{"ret":-62}"#),
            LogError::Enclave(LogOutcome::Halted(-62))
        ));
        assert!(matches!(
            classify_failure(500, r#"{"ret":-1000}"#),
            LogError::Enclave(LogOutcome::NotRun)
        ));
        assert!(matches!(
            classify_failure(400, r#"{"ret":-62}"#),
            LogError::Http { status: 400, .. }
        ));
        assert!(matches!(
            classify_failure(409, r#"{"ret":"-62"}"#),
            LogError::Http { status: 409, .. }
        ));
        assert!(matches!(
            classify_failure(409, "rc=-62"),
            LogError::Http { status: 409, .. }
        ));
    }

    fn rec(id: u64, user: &str, limit: i64) -> Vec<u8> {
        let mut r = id.to_be_bytes().to_vec();
        let mut u = user.as_bytes().to_vec();
        u.resize(BOOK_USER_ID_LEN, 0);
        r.extend(u);
        r.extend([1u8, 2, 3, 0]);
        r.extend(7u32.to_be_bytes());
        for v in [limit, 5, 1, 3] {
            r.extend(v.to_be_bytes());
        }
        r
    }

    #[test]
    fn book_records_decode_field_by_field() {
        assert_eq!(BOOK_REC_LEN, 84);
        let mut page = rec(7, "rAlice", 2_0000_0000);
        page.extend(rec(9, "rBob", -1));
        let o = decode_book_page(&page, 2).unwrap();
        assert_eq!(o.len(), 2);
        assert_eq!(
            o[0],
            BookOrder {
                order_id: 7,
                user_id: "rAlice".into(),
                side: 1,
                kind: 2,
                tif: 3,
                reduce_only: 0,
                target_position_id: 7,
                limit: 2_0000_0000,
                size: 5,
                filled: 1,
                leverage: 3
            }
        );
        assert_eq!(o[1].limit, -1, "a negative limit round-trips");
        assert!(
            decode_book_page(&page, 1).is_err(),
            "length must be exactly n records"
        );
        assert!(
            decode_book_page(&page[..83], 1).is_err(),
            "a partial record is refused"
        );
        let mut garbage = rec(1, "rA", 1);
        garbage[8 + 5] = b'x';
        assert!(
            decode_book_page(&garbage, 1).is_err(),
            "bytes after the terminator are refused"
        );
        let mut ctrl = rec(1, "rA", 1);
        ctrl[8] = 0x07;
        assert!(
            decode_book_page(&ctrl, 1).is_err(),
            "a non-printable user id is refused"
        );
        assert!(decode_book_page(&[], 0).unwrap().is_empty());
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/v1")
    }

    /// A server that answers one request per connection and then closes it, WITHOUT a `Connection:
    /// close` header (the enclave server's log routes): requests in a row must all succeed, never land on
    /// a connection the server is about to close.
    #[tokio::test]
    async fn requests_in_a_row_survive_a_server_that_closes_every_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let body = r#"{"status":"success","seq":3,"t_batch":9,"term":6,"chain_hash":"abababababababababababababababababababababababababababababababab","fenced":false,"on":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    s.write_all(resp.as_bytes()).await.unwrap();
                    // the close comes a moment after the answer, as it does on the real server
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                });
            }
        });
        let c = LogClient::new(&format!("http://{addr}/v1")).unwrap();
        for i in 0..5 {
            let h = c.head().await;
            assert!(h.is_ok(), "request {i}: {h:?}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn probe_tells_an_enclave_without_the_log_from_an_unreadable_one() {
        let body = |v: Value| {
            Router::new().route("/v1/perp/log/head", get(move || async move { Json(v) }))
        };
        let absent =
            LogClient::new(&serve(body(json!({"status":"error","message":"Not found"}))).await)
                .unwrap();
        assert_eq!(absent.probe().await.unwrap(), Probe::Absent);
        let on = LogClient::new(
            &serve(body(json!({"status":"success","seq":0,"t_batch":0,
            "chain_hash":"00".repeat(32),"term":0,"fenced":false,"on":true})))
            .await,
        )
        .unwrap();
        assert!(matches!(on.probe().await.unwrap(), Probe::Head(h) if h.on));
        // Any other error body is not "absent": the caller cannot tell the mode and must not guess.
        for v in [
            json!({"status":"error","message":"busy"}),
            json!({"message":"Not found"}),
            json!({"status":"success"}),
        ] {
            let c = LogClient::new(&serve(body(v.clone())).await).unwrap();
            assert!(c.probe().await.is_err(), "{v} read as a mode");
        }
    }

    #[tokio::test]
    async fn nack_and_abandon_routes_carry_the_wire_contract() {
        let app = Router::new()
            .route(
                "/v1/perp/log/nack",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["account_id"], "rMe");
                    assert_eq!(b["session_key"], "11".repeat(32));
                    assert_eq!(b["sig_bundle"], "22".repeat(67));
                    match b["batch"].as_str().unwrap() {
                        "aa" => (
                            StatusCode::OK,
                            Json(json!({"status":"success","nack":"cd".repeat(NACK_LEN)})),
                        ),
                        "bb" => (
                            StatusCode::OK,
                            Json(json!({"status":"success","nack":"cd".repeat(NACK_LEN - 1)})),
                        ),
                        _ => (
                            StatusCode::CONFLICT,
                            Json(json!({"status":"error","ret":-244})),
                        ),
                    }
                }),
            )
            .route(
                "/v1/perp/log/abandon",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["account_id"], "rMe");
                    assert_eq!(b["batch"], "aa");
                    if b["nacks"] == "cd".repeat(2 * NACK_LEN) {
                        (StatusCode::OK, Json(json!({"status":"success"})))
                    } else {
                        (
                            StatusCode::CONFLICT,
                            Json(json!({"status":"error","ret":-249})),
                        )
                    }
                }),
            );
        let c = LogClient::new(&serve(app).await).unwrap();
        let sk = [0x11; 32];
        assert_eq!(
            c.nack(&[0xaa], &[0x22; 67], "rMe", &sk).await.unwrap(),
            vec![0xcd; NACK_LEN]
        );
        assert!(
            c.nack(&[0xbb], &[0x22; 67], "rMe", &sk).await.is_err(),
            "a NACK of another length is refused"
        );
        assert!(matches!(
            c.nack(&[0xcc], &[0x22; 67], "rMe", &sk).await,
            Err(LogError::Enclave(LogOutcome::Refused(rc::NACK_HEAD)))
        ));
        c.abandon(&[0xaa], &[0xcd; 2 * NACK_LEN], "rMe", &sk)
            .await
            .unwrap();
        assert!(matches!(
            c.abandon(&[0xaa], &[0xcd; NACK_LEN], "rMe", &sk).await,
            Err(LogError::Enclave(LogOutcome::Refused(rc::ABANDON_SHORT)))
        ));
    }

    #[tokio::test]
    async fn rejoin_and_genesis_routes_carry_the_wire_contract() {
        let app = Router::new()
            .route(
                "/v1/perp/log/rejoin_challenge",
                post(|| async { Json(json!({"status":"success","challenge":"07".repeat(32)})) }),
            )
            .route(
                "/v1/perp/log/head_report",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["account_id"], "rMe");
                    assert_eq!(b["session_key"], "11".repeat(32));
                    let n = if b["challenge"] == "07".repeat(32) { 194 } else if b["challenge"] == "08".repeat(32) { 234 } else if b["challenge"] == "09".repeat(32) { 242 } else { 0 };
                    Json(json!({"status":"success","report":"ab".repeat(n)}))
                }),
            )
            .route(
                "/v1/perp/log/rejoin",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["account_id"], "rMe");
                    if b["reports"] == "" {
                        (StatusCode::OK, Json(json!({"status":"success"})))
                    } else {
                        (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-158})))
                    }
                }),
            )
            .route(
                "/v1/perp/log/genesis_seed",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["descriptor"], "aa".repeat(52));
                    assert_eq!(b["gov_sigs"], "bb".repeat(64));
                    (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-163})))
                }),
            )
            .route(
                "/v1/admin/signerlist/epoch-digest",
                get(|| async { Json(json!({"status":"ok","bootstrapped":true,"epoch":2,"epoch_digest":"cd".repeat(32)})) }),
            )
            .route(
                "/v1/perp/attested-clock/status",
                get(|| async { Json(json!({"status":"ok","attested_ledger_seq":196500,"attested_close_time_ripple_epoch":800,"has_attested_time":true})) }),
            )
            .route(
                "/version",
                get(|| async { Json(json!({"mrenclave":"ef".repeat(32)})) }),
            );
        let c = LogClient::new(&serve(app).await).unwrap();
        let ch = c.rejoin_challenge().await.unwrap();
        assert_eq!(ch, [7; 32]);
        assert_eq!(
            c.head_report(&ch, "rMe", &[0x11; 32]).await.unwrap(),
            vec![0xab; 194]
        );
        // the report that binds the allowlist head (a swapped enclave) is taken as well
        assert_eq!(
            c.head_report(&[8; 32], "rMe", &[0x11; 32]).await.unwrap(),
            vec![0xab; 234]
        );
        // and the report that also carries the reporter's clock
        assert_eq!(
            c.head_report(&[9; 32], "rMe", &[0x11; 32]).await.unwrap(),
            vec![0xab; 242]
        );
        c.rejoin(&[], "rMe", &[0x11; 32]).await.unwrap();
        assert!(matches!(
            c.rejoin(&[1], "rMe", &[0x11; 32]).await,
            Err(LogError::Enclave(LogOutcome::Halted(rc::REJOIN_FORK)))
        ));
        assert!(matches!(
            c.genesis_seed(&[0xaa; 52], &[0xbb; 64]).await,
            Err(LogError::Enclave(LogOutcome::Refused(rc::GENESIS_GOV)))
        ));
        assert_eq!(c.membership_epoch_digest().await.unwrap(), Some([0xcd; 32]));
        assert_eq!(c.attested_clock().await.unwrap(), (196500, 800));
        assert_eq!(
            c.mrenclave().await.unwrap(),
            [0xef; 32],
            "/version at the root, not under /v1"
        );
        assert!(
            !c.wd_settle_kind5().await.unwrap(),
            "no capability map: not capable"
        );

        // the soft "not bootstrapped" state, and a report of the wrong length is refused
        let app = Router::new()
            .route(
                "/v1/admin/signerlist/epoch-digest",
                get(|| async { Json(json!({"status":"ok","bootstrapped":false})) }),
            )
            .route(
                "/v1/perp/log/head_report",
                post(|| async { Json(json!({"status":"success","report":"ab".repeat(161)})) }),
            );
        let c = LogClient::new(&serve(app).await).unwrap();
        assert_eq!(c.membership_epoch_digest().await.unwrap(), None);
        assert!(c.head_report(&[0; 32], "rMe", &[0x11; 32]).await.is_err());
    }

    #[tokio::test]
    async fn an_unseeded_trust_section_reads_as_none() {
        let app = Router::new().route(
            "/v1/perp/log/trust",
            get(|| async { Json(json!({"status":"success","seeded":false,"unl_epoch":0,"digest":"00".repeat(32),"pinned_ledger_seq":0,"quorum_num":0,"quorum_den":0,"proven_ledger":0})) }),
        );
        let c = LogClient::new(&serve(app).await).unwrap();
        assert!(
            c.trust().await.unwrap().is_none(),
            "before genesis there is no section to extend"
        );
    }

    #[tokio::test]
    async fn routes_carry_the_wire_contract_and_typed_refusals() {
        let app = Router::new()
            .route(
                "/v1/perp/log/head",
                get(|| async { Json(json!({"status":"success","seq":3,"t_batch":9,"term":6,"chain_hash":"ab".repeat(32),"fenced":false,"on":true})) }),
            )
            .route(
                "/v1/perp/log/view",
                get(|| async { Json(json!({"status":"success","seq":3,"chain_hash":"ab".repeat(32),"digest":"cd".repeat(32)})) }),
            )
            .route(
                "/v1/perp/log/trust",
                get(|| async { Json(json!({"status":"success","seeded":true,"unl_epoch":4,"digest":"ef".repeat(32),"pinned_ledger_seq":1000,"quorum_num":5,"quorum_den":6,"proven_ledger":1200})) }),
            )
            .route(
                "/v1/perp/log/book",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(q.get("offset").map(String::as_str), Some("2"));
                    assert_eq!(q.get("limit").map(String::as_str), Some("5"));
                    let page = hex::encode(rec(12, "rCarol", 1));
                    Json(json!({"status":"success","page":page,"n":1,"total":3,"last_order_id":12}))
                }),
            )
            .route(
                "/v1/perp/log/begin",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["quote_blob"], "0102");
                    assert_eq!(b["market_id"], 4);
                    assert_eq!(b["term"], 3);
                    (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-134})))
                }),
            )
            .route(
                "/v1/perp/log/cosign",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["batch"], "aa");
                    assert_eq!(b["sig"], "bb");
                    assert_eq!(b["account_id"], "0x11");
                    assert_eq!(b["session_key"], "11".repeat(32));
                    match b["share"].as_str() {
                        Some("e1") => (StatusCode::OK, Json(json!({"status":"success","cert":"c5"}))),
                        Some("e2") => (StatusCode::OK, Json(json!({"status":"success","cert":""}))),
                        _ => (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-262}))),
                    }
                }),
            )
            .route(
                "/v1/perp/log/add",
                post(|| async { (StatusCode::BAD_REQUEST, Json(json!({"status":"error","message":"entry"}))) }),
            )
            .route(
                "/v1/perp/log/commit",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["session_key"], "11".repeat(32));
                    Json(json!({"status":"success","batch":"aa","sig":"bb","cert":"cc","view":"dd".repeat(32)}))
                }),
            )
            .route(
                "/v1/perp/log/apply",
                post(|Json(b): Json<Value>| async move {
                    for k in ["batch", "quote_blob", "side_blobs", "sig_bundle", "cert_bundle", "cert_view", "account_id", "session_key"] {
                        assert!(b.get(k).and_then(Value::as_str).is_some(), "apply body carries {k}");
                    }
                    match b["market_id"].as_u64() {
                        // a catch-up: the certificate goes with the view it signs
                        Some(1) => {
                            assert_eq!(b["cert_bundle"], "0405");
                            assert_eq!(b["cert_view"], "9a".repeat(32));
                            (StatusCode::OK, Json(json!({"status":"success","cert":"","view":"77".repeat(32)})))
                        }
                        // the enclave could not compute its view: zeros, and then no share is used
                        Some(2) => (StatusCode::OK, Json(json!({"status":"success","cert":"cc","view":"00".repeat(32)}))),
                        // the witnessed apply: the other member's share with the view it signs, no certificate
                        Some(3) => {
                            assert_eq!((b["witness"].as_str(), b["cert_bundle"].as_str()), (Some("e1e2"), Some("")));
                            assert_eq!(b["cert_view"], "9a".repeat(32));
                            (StatusCode::OK, Json(json!({"status":"success","cert":"c5","view":"77".repeat(32)})))
                        }
                        _ => {
                            assert_eq!(b["cert_view"], "", "no certificate, no view");
                            assert!(b.get("witness").is_none(), "no witness field without a witness");
                            (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-62})))
                        }
                    }
                }),
            )
            .route(
                "/v1/perp/log/check_applied",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!((b["seq"].as_u64(), b["chain_hash"].as_str()), (Some(7), Some("ee".repeat(32).as_str())));
                    assert_eq!(b["term"].as_u64(), Some(5));
                    assert_eq!(b["view"], "9b".repeat(32));
                    assert_eq!(b["bundle"], "0102");
                    if b["quorum"] == true {
                        (StatusCode::OK, Json(json!({"status":"success"})))
                    } else {
                        (StatusCode::CONFLICT, Json(json!({"status":"error","ret":-67})))
                    }
                }),
            );
        let c = LogClient::new(&serve(app).await).unwrap();
        let h = c.head().await.unwrap();
        assert_eq!(
            (h.seq, h.t_batch, h.term, h.chain_hash, h.fenced, h.on),
            (3, 9, 6, [0xab; 32], false, true)
        );
        assert_eq!(c.view().await.unwrap().digest, [0xcd; 32]);
        let t = c.trust().await.unwrap().expect("seeded");
        assert_eq!(
            (
                t.unl_epoch,
                t.digest,
                t.pinned_ledger_seq,
                t.quorum_num,
                t.quorum_den,
                t.proven_ledger
            ),
            (4, [0xef; 32], 1000, 5, 6, 1200),
            "the trust read carries every field of the section"
        );
        assert!(c
            .check_applied(7, 5, &[0xee; 32], &[0x9b; 32], &[1, 2], true)
            .await
            .is_ok());
        assert!(matches!(
            c.check_applied(7, 5, &[0xee; 32], &[0x9b; 32], &[1, 2], false)
                .await,
            Err(LogError::Enclave(LogOutcome::Transient(-67)))
        ));
        let b = c.book(2, 5).await.unwrap();
        assert_eq!(
            (b.total, b.last_order_id, b.orders[0].user_id.as_str()),
            (3, 12, "rCarol")
        );
        assert!(matches!(
            c.begin(&[1, 2], 4, 3).await,
            Err(LogError::Enclave(LogOutcome::Off))
        ));
        assert!(matches!(
            c.add(&[1], &[]).await,
            Err(LogError::Http { status: 400, .. })
        ));
        let k = [0x11u8; 32];
        let cm = c.commit("0x11", &k).await.unwrap();
        assert_eq!(
            (cm.batch, cm.sig, cm.cert, cm.view),
            (vec![0xaa], vec![0xbb], vec![0xcc], [0xdd; 32])
        );
        assert_eq!(
            c.cosign(&[0xaa], &[0xbb], &[0xe1], "0x11", &k)
                .await
                .unwrap(),
            vec![0xc5]
        );
        assert!(
            matches!(
                c.cosign(&[0xaa], &[0xbb], &[0xe2], "0x11", &k).await,
                Err(LogError::Http { status: 200, .. })
            ),
            "a cosign answer without a share is malformed"
        );
        assert!(matches!(
            c.cosign(&[0xaa], &[0xbb], &[0xe3], "0x11", &k).await,
            Err(LogError::Enclave(LogOutcome::Refused(-262)))
        ));
        let mut input = ApplyInput {
            batch: &[1],
            quote_blob: &[2],
            market_id: 0,
            side_blobs: &[],
            sig_bundle: &[3],
            cert_bundle: &[],
            cert_view: None,
            witness: None,
        };
        assert!(matches!(
            c.apply(&input, "0x11", &k).await,
            Err(LogError::Enclave(LogOutcome::Halted(-62)))
        ));
        let cv = [0x9a; 32];
        input.market_id = 1;
        input.cert_bundle = &[4, 5];
        input.cert_view = Some(&cv);
        assert_eq!(
            c.apply(&input, "0x11", &k).await.unwrap(),
            Applied {
                share: vec![],
                view: Some([0x77; 32])
            }
        );
        input.market_id = 2;
        assert_eq!(
            c.apply(&input, "0x11", &k).await.unwrap(),
            Applied {
                share: vec![],
                view: None
            },
            "no view → no share, even if the enclave returned one"
        );
        input.market_id = 3;
        input.cert_bundle = &[];
        input.witness = Some(&[0xe1, 0xe2]);
        assert_eq!(
            c.apply(&input, "0x11", &k).await.unwrap(),
            Applied {
                share: vec![0xc5],
                view: Some([0x77; 32])
            },
            "a witnessed apply signs a share"
        );
    }

    #[tokio::test]
    async fn a_malformed_success_body_is_not_success() {
        let app = Router::new().route(
            "/v1/perp/log/head",
            get(|| async { Json(json!({"status":"success","seq":1})) }),
        );
        let c = LogClient::new(&serve(app).await).unwrap();
        assert!(matches!(
            c.head().await,
            Err(LogError::Http { status: 200, .. })
        ));
    }

    #[test]
    fn non_loopback_url_is_refused() {
        assert!(LogClient::new("https://10.0.0.5:9088/v1").is_err());
    }

    /// The balance route read page by page: 0, 1, 64, 65 and 8000 positions all come back whole,
    /// through `balance` and `position_size` alike; an enclave that ignores positions_offset (and
    /// so answers the whole list, or 409 past one page) still reads as before.
    #[tokio::test]
    async fn balance_and_position_size_walk_every_page() {
        use crate::balance_pages::tests::serve_fake_enclave;
        use std::sync::atomic::Ordering;
        for (n, pages) in [(0u32, 1u32), (1, 1), (64, 1), (65, 2), (8000, 125)] {
            let (url, calls) = serve_fake_enclave(n, true).await;
            let c = LogClient::new(&url).unwrap();
            let d = c.balance("rAlice").await.unwrap().unwrap();
            let ps = d["positions"].as_array().unwrap();
            assert_eq!(ps.len(), n as usize, "n={n}");
            for (i, p) in ps.iter().enumerate() {
                assert_eq!(p["position_id"], json!(1000 + i as u64), "n={n}");
            }
            assert_eq!(calls.load(Ordering::SeqCst), pages, "n={n}");
            if n > 0 {
                // the last position lives on the last page
                assert_eq!(
                    c.position_size("rAlice", 1000 + n - 1).await.unwrap(),
                    Some(100_000_000),
                    "n={n}"
                );
            }
            assert_eq!(c.position_size("rAlice", 999).await.unwrap(), None);
            assert_eq!(c.balance("rNobody").await.unwrap(), None);
        }
        // an enclave that predates paging
        let (url, calls) = serve_fake_enclave(3, false).await;
        let c = LogClient::new(&url).unwrap();
        assert_eq!(
            c.balance("rAlice").await.unwrap().unwrap()["positions"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            c.position_size("rAlice", 1002).await.unwrap(),
            Some(100_000_000)
        );
        let (url, _) = serve_fake_enclave(65, false).await;
        let c = LogClient::new(&url).unwrap();
        assert!(c.balance("rAlice").await.is_err());
    }

    /// 10d-1d R1: the enclave's balance answer, an unknown account (500 without a code), and an id that
    /// is never put into the query.
    #[tokio::test]
    async fn balance_reads_data_and_an_unknown_account_is_none() {
        let app = Router::new().route(
            "/v1/perp/balance",
            get(
                |axum::extract::Query(q): axum::extract::Query<
                    std::collections::HashMap<String, String>,
                >| async move {
                    if q.get("user_id").map(String::as_str) == Some("rAlice") {
                        (
                            axum::http::StatusCode::OK,
                            Json(json!({"status":"success","data":{"margin":"1.00000000"}})),
                        )
                    } else {
                        (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"status":"error","message":"Failed to get balance"})),
                        )
                    }
                },
            ),
        );
        let c = LogClient::new(&serve(app).await).unwrap();
        assert_eq!(
            c.balance("rAlice").await.unwrap(),
            Some(json!({"margin":"1.00000000"}))
        );
        assert_eq!(c.balance("rNobody").await.unwrap(), None);
        assert!(matches!(
            c.balance("rA&x=1").await,
            Err(LogError::Http { status: 400, .. })
        ));
    }
}
