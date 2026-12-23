//! The attested clock driver — trusted-price part (2), step 3.
//!
//! The enclave cannot tell what time it is. Its wall clock comes from the host, so a
//! signed price quote proves who set a price and never that the price is *current* —
//! signature checking alone only narrows "the operator picks the price" to "the operator
//! picks any real price, from any moment in history". `close_time` in a quorum-signed
//! XRPL ledger header is a time the enclave can verify for itself, because `ledger_hash`
//! binds the whole header and not just the state root.
//!
//! `ecall_perp_attested_clock_advance` has existed since 2026-09-23 with no caller
//! anywhere. This is the caller.
//!
//! **Runs on every node, not only the sequencer**, and that is the point rather than an
//! oversight: each node advances its OWN clock from a header it verified itself. A
//! cluster cosign here would buy nothing (any node can check the same header) and would
//! cost liveness on exactly the path whose stalling halts trading.

use anyhow::{bail, Context, Result};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use tracing::{error, info, warn};

use crate::deposit_spv::ValidationBuffer;
use crate::spv_proof::{build_xclk_blob, HEADER_LEN};

/// What happened to one advance attempt, so a driver can tell a permanent refusal from
/// the ordinary case of polling faster than ledgers close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockOutcome {
    /// The clock moved.
    Advanced,
    /// `-89`: this ledger is not newer than the one already sealed. Expected on every
    /// poll that lands between ledger closes — NOT an error, and must not be logged as
    /// one or the log becomes noise nobody reads.
    AlreadyAtOrAhead,
    /// `-70`/`-71`: no pinned UNL, or its quorum floor is not met. The enclave cannot
    /// check ANY header until an operator pins the validator set, so this is a setup
    /// state, not a transient fault — it will repeat forever until someone acts.
    NoPinnedUnl,
    /// Something is wrong with what we are feeding: the bundle did not parse, the header
    /// did not hash, or the validators' quorum did not verify.
    ///
    /// Two encodings reach us. `-201..-219` carry the CAUSE (the enclave's
    /// `XRPL_SPV_HOST_RC_BASE + XRPL_SPV_ERR_*`), and `-72`/`-73`/`-74` are the old
    /// flattened trio, still returned by any enclave built before 2026-09-27 — including
    /// the one deployed today, since a new code only arrives with an MRENCLAVE bump. Both
    /// are classified, because dropping the old ones would blind this driver against the
    /// enclave that is actually running.
    ///
    /// The BEHAVIOUR is the same for every cause on purpose: retry the next ledger. What
    /// the cause changes is what the log says, and that is the whole point — `-72` cost a
    /// source read to diagnose. [`spv_cause`] names it.
    BadBundle,
    /// `-90`: close_time went backwards. A healthy XRPL never produces this.
    TimeWentBackwards,
    /// `-230..-241`: the advance was checked but its save failed in the enclave's sealed-state
    /// store (`perp_state_manifest.h`); the clock did not move. The log names the code and the
    /// next step ([`crate::enclave_store_codes`]).
    StoreSave,
    /// Anything else, including transport failure.
    Other,
}

/// Classify the enclave's return code. Pure, so the mapping is testable without an
/// enclave — the thing a driver gets wrong is treating every non-zero as a failure and
/// then either spamming or, worse, backing off a path that was never broken.
pub fn classify_clock_rc(rc: i64) -> ClockOutcome {
    match rc {
        0 => ClockOutcome::Advanced,
        -89 => ClockOutcome::AlreadyAtOrAhead,
        -70 | -71 => ClockOutcome::NoPinnedUnl,
        -74..=-72 => ClockOutcome::BadBundle,
        -90 => ClockOutcome::TimeWentBackwards,
        rc if spv_cause(rc).is_some() => ClockOutcome::BadBundle,
        rc if crate::enclave_store_codes::lookup(rc).is_some() => ClockOutcome::StoreSave,
        _ => ClockOutcome::Other,
    }
}

/// The base of the enclave's shared SPV cause band — `XRPL_SPV_HOST_RC_BASE` in
/// `xrpl_spv.h`. Mirrored, and pinned against the enclave by a test below.
pub const SPV_HOST_RC_BASE: i64 = -200;

/// Name the cause behind a `-201..-219` refusal, or `None` if `rc` is not in the band.
///
/// The enclave used to flatten every one of these into `-72`, and on 2026-09-27 that cost
/// a diagnosis: the clock refused 100% of ledgers and the only way to learn that the
/// producer was shipping unframed validations was to read the enclave's parser. An
/// operator will not do that, so the cause now reaches the log.
pub fn spv_cause(rc: i64) -> Option<&'static str> {
    Some(match rc - SPV_HOST_RC_BASE {
        -1 => "a null argument reached the SPV layer",
        -2 => {
            "truncated — a field ran past the end of the blob (an unframed \
               validations section looks exactly like this)"
        }
        -3 => "wrong magic for this transport",
        -4 => "unknown transport version",
        -5 => "trailing bytes after the last field",
        -6 => "a count exceeded its cap",
        -7 => "the header length is not 118",
        -8 => "under quorum — too few distinct valid validations",
        -9 => "a validation signs a different ledger hash",
        -10 => "a validation signature failed to verify",
        -11 => "a signer is not in the pinned UNL (ours may be stale)",
        -12 => "the SHAMap path does not hash to the state root",
        -13 => "the proof binds a key other than the derived keylet",
        -14 => "a non-canonical STAmount",
        -15 => "RLUSD from a non-pinned issuer",
        -16 => "an IOU→fixed-point conversion would overflow",
        -17 => "a required field is missing or malformed",
        -18 => "a variable-length prefix is out of range",
        -19 => "not a Payment, or the destination is not the escrow",
        // The list does not stop at -19. Mirroring only the first nineteen is how an
        // incomplete set looks complete; the cross-repo gate caught it here, in the
        // enclave's own band test, and in a static_assert that named the wrong extreme.
        -20 => "a partial payment — delivered less than the Amount",
        -21 => "the transaction did not succeed in the ledger",
        -22 => "an IOU deposit while XRP-only",
        -23 => "a ledger hash is not in the proven skip list / parent chain",
        -24 => "a ledger entry carries a field the parser does not know, or one twice",
        -99 => "an internal SPV error",
        _ => return None,
    })
}

/// Counters for `/v1/system/status`, so "the clock is advancing" is something an operator
/// READS rather than infers from an absence of errors in a log.
#[derive(Debug, Default)]
pub struct ClockHealth {
    pub advances: AtomicU64,
    pub refusals: AtomicU64,
    /// The last non-zero code, verbatim. `0` means none yet.
    pub last_refusal_rc: AtomicI64,
    /// What the ENCLAVE says its clock is — read back from it, not what we last sent.
    pub attested_ledger_seq: AtomicU64,
    /// Seconds since the Ripple epoch (2000-01-01T00:00:00Z), NOT Unix.
    pub attested_close_time: AtomicU64,
    /// Whether a driver is configured to run here at all. Without this, a node with the
    /// driver switched off is indistinguishable from one whose clock is stuck.
    pub driver_enabled: std::sync::atomic::AtomicBool,
    /// The UNL freshness anchor this enclave holds, last read back (0 = not read yet).
    pub unl_pinned_ledger_seq: AtomicU64,
    /// The XRPL network was reset under this node: the live validated ledger is BELOW the anchor
    /// AND the anchor ledger does not exist on the live chain. Every SPV proof refuses until a new
    /// genesis; no re-pin can fix it (the enclave refuses an anchor regress).
    pub chain_reset: std::sync::atomic::AtomicBool,
    /// #199: this node follows the replicated log. Deposit and withdrawal-settle proofs are then checked
    /// against the log's trust section (E2 re-anchors it), not against the legacy record read above, so
    /// that record's window gates nothing and its due/expired warnings are not raised.
    pub log_mode: std::sync::atomic::AtomicBool,
}

/// Is the live chain's validated ledger below the enclave's anchor? Alone this is only a suspicion
/// (a lagging or misconfigured endpoint looks the same); [`ledger_lookup_says_absent`] confirms it.
pub fn below_anchor(live_validated: u64, pinned: u64) -> bool {
    pinned != 0 && live_validated != 0 && live_validated < pinned
}

/// One endpoint's answer to `ledger {ledger_index: pinned}`: `Some(true)` = that ledger does not
/// exist there (`lgrNotFound`), `Some(false)` = it exists, `None` = no usable answer.
pub fn ledger_lookup_says_absent(j: &serde_json::Value) -> Option<bool> {
    let r = &j["result"];
    if r["error"].as_str() == Some("lgrNotFound") {
        return Some(true);
    }
    if r["ledger"].is_object() || r["ledger_hash"].is_string() {
        return Some(false);
    }
    None
}

/// Ask every endpoint whether the anchor ledger exists. Absent only if at least one endpoint answered
/// and EVERY answer is `lgrNotFound`; one endpoint that has it is enough to say "no reset".
async fn anchor_ledger_absent(
    http: &reqwest::Client,
    urls: &[String],
    pinned: u64,
) -> Option<bool> {
    let body = serde_json::json!({"method": "ledger", "params": [{"ledger_index": pinned}]});
    let mut absent = None;
    for url in urls {
        let Ok(r) = http.post(url).json(&body).send().await else {
            continue;
        };
        let Ok(j) = r.json::<serde_json::Value>().await else {
            continue;
        };
        match ledger_lookup_says_absent(&j) {
            Some(false) => return Some(false),
            Some(true) => absent = Some(true),
            None => {}
        }
    }
    absent
}

/// Check for a reset every this many ticks while the live ledger sits below the anchor.
const RESET_CHECK_EVERY_TICKS: u64 = 30;

/// Mirror of the enclave's `SEALED_PINNED_UNL_MAX_PIN_WINDOW`: an SPV proof more than this many
/// ledgers above the anchor is refused (-81).
pub const UNL_PIN_WINDOW_LEDGERS: u64 = 20_000;
/// Warn this far into the window. Measured in LEDGERS, not hours, so a faster ledger rate
/// cannot silently eat the margin (testnet measured ~3.47 s/ledger => the window is ~19 h).
pub const UNL_PIN_DUE_LEDGERS: u64 = 15_000;

/// How close the freshness anchor is to expiring, judged on the ledger gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorGap {
    /// Not enough information (no attested ledger or no anchor read yet).
    Unknown,
    Fresh(u64),
    /// Past UNL_PIN_DUE_LEDGERS: the owner should re-pin now.
    DueSoon(u64),
    /// Past the window: SPV deposits and withdrawal reconcile refuse (-81) until a re-pin.
    Expired(u64),
}

pub fn anchor_gap(attested_ledger_seq: u64, pinned_ledger_seq: u64) -> AnchorGap {
    if attested_ledger_seq == 0 || pinned_ledger_seq == 0 {
        return AnchorGap::Unknown;
    }
    let gap = attested_ledger_seq.saturating_sub(pinned_ledger_seq);
    if gap > UNL_PIN_WINDOW_LEDGERS {
        AnchorGap::Expired(gap)
    } else if gap > UNL_PIN_DUE_LEDGERS {
        AnchorGap::DueSoon(gap)
    } else {
        AnchorGap::Fresh(gap)
    }
}

/// Seconds between the Unix and Ripple epochs. Named, because getting it wrong is a
/// 30-year error that still looks like a plausible timestamp.
pub const RIPPLE_EPOCH_OFFSET_SECS: u64 = 946_684_800;

/// part-2 Q3/Q4 increment 2 -- how far a batch's attested close-time may LEAD this node's
/// own derived clock before it is forgery rather than gossip-ordering skew. A validator
/// processes a batch slightly AFTER the sequencer matched it, so its own clock is normally
/// at or ahead of the batch's; a small forward tolerance covers this node momentarily
/// lagging the sequencer by a few XRPL ledgers (~4s each).
pub const BATCH_TIME_FWD_TOL_SECS: u64 = 30;

/// How far a batch's attested close-time may TRAIL this node's clock before it is a stale /
/// replayed batch. Generous: honest batches arrive within seconds over gossip.
pub const BATCH_TIME_MAX_LAG_SECS: u64 = 600;

/// part-2 Q3/Q4 increment 2: is the sequencer's batch close-time OUTSIDE the window this
/// validator's OWN attested clock has independently reached? `Some(reason)` = refuse to apply
/// (fail-safe); `None` = within the derived window.
///
/// The "derived, not received" check for TIME: the batch hash only proves a batch is intact
/// (same author on both sides), and `timestamp` is a sequencer field, so a compromised
/// sequencer could stamp a false time to skew funding / liquidation. A time AHEAD of our own
/// derived clock (beyond gossip skew) is one we have NOT reached -- forgery, not skew. A time
/// far BEHIND is stale. A dead own-clock cannot verify anything, so it also refuses.
///
/// LIMIT (named): this BOUNDS the time to a live window; within it the sequencer still chooses
/// the exact value. Exact per-ledger derivation (carry the attested ledger seq + a derived
/// close-time history, check equality) is the stronger follow-up.
pub fn batch_time_divergence(
    batch_ripple: u64,
    my_ripple: u64,
    fwd_tol_secs: u64,
    max_lag_secs: u64,
) -> Option<&'static str> {
    if my_ripple == 0 {
        return Some(
            "own attested clock is not live -- cannot independently verify the batch time",
        );
    }
    if batch_ripple > my_ripple.saturating_add(fwd_tol_secs) {
        return Some("batch close-time is AHEAD of this node's derived attested clock");
    }
    if my_ripple.saturating_sub(batch_ripple) > max_lag_secs {
        return Some("batch close-time is stale relative to this node's attested clock");
    }
    None
}

/// Validator replay-loop decision: must this batch be SKIPPED because its attested
/// close-time is outside the window THIS node's own derived clock has reached (increment
/// 2)? Returns `true` = skip, and RECORDS the skip as a side effect (increments
/// `divergences` + emits the `batch_time_divergences_total` alarm). Pulled out of the
/// inline replay loop so the skip DECISION and the counter increment are provable
/// TOGETHER against a crafted batch time -- the exact wiring a positive-only E2E leaves
/// dark ("is increment 2 actually live, or is the counter never touched?"). The only
/// sliver this does not cover is the loop's one-line `if batch_time_skip(..) { continue }`.
pub fn batch_time_skip(
    batch_timestamp_unix: u64,
    my_ripple: u64,
    divergences: &AtomicU64,
    sequencer_id: &str,
    seq_num: u64,
) -> bool {
    let batch_ripple = batch_timestamp_unix.saturating_sub(RIPPLE_EPOCH_OFFSET_SECS);
    if let Some(reason) = batch_time_divergence(
        batch_ripple,
        my_ripple,
        BATCH_TIME_FWD_TOL_SECS,
        BATCH_TIME_MAX_LAG_SECS,
    ) {
        divergences.fetch_add(1, Ordering::Relaxed);
        error!(
            reason,
            metric = "batch_time_divergences_total",
            sequencer_id,
            seq = seq_num,
            batch_ripple,
            my_ripple,
            "BATCH TIME DIVERGENCE -- skipping replay (fail-safe: the co-sign will \
             not form on a time this node did not derive)"
        );
        return true;
    }
    false
}

pub struct ClockDriverConfig {
    /// SEVERAL endpoints, not one, and no rippled of our own in the path.
    ///
    /// Ruled 2026-10-06 after the audit confirmed the fetch source is untrusted BY
    /// CONSTRUCTION: `xrpl_spv_verify_quorum` computes `ledger_hash` from the raw header and
    /// requires a quorum of DISTINCT pinned-UNL signers over THAT hash, and `close_time` is
    /// read only after that passes — a changed time is a changed hash is a failed quorum. So a
    /// source cannot make the enclave accept a false time; it can only WITHHOLD or serve a
    /// stale-but-validly-signed header, which the monotonic check refuses. That makes this a
    /// LIVENESS decision, and for liveness independent sources beat one shared source.
    ///
    /// A single shared source was rejected for the reason the price-venue ruling gives: it is
    /// the common-mode shape, and worse here, because a stalled clock halts trading on EVERY
    /// node at once rather than moving a median. Our own rippled was additionally ruled out by
    /// arithmetic — 89 GB of database and 13 GB RSS against 18 GB free and 15 GB of RAM
    /// already shared with the enclave.
    ///
    /// This is not a new concession: the pinned-UNL refresh, which is the trust ROOT rather
    /// than a header, has been fed from a public URL and enclave-verified in production since
    /// 2026-09-27.
    pub http_urls: Vec<String>,
    pub ws_urls: Vec<String>,
    /// A ledger closes roughly every 4s; polling much faster only earns `-89`.
    pub interval_secs: u64,
}

impl ClockDriverConfig {
    /// Opt-in via `PERP_ATTESTED_CLOCK=1`, for the same reason the deposit driver is:
    /// until an operator has pinned the UNL, every advance refuses with `-70`, and a
    /// driver running by default would fill every upgraded node's log with a refusal it
    /// cannot fix on its own. The `driver_enabled` flag on [`ClockHealth`] makes the
    /// "off" state visible instead of silent.
    pub fn from_env() -> Option<Self> {
        if std::env::var("PERP_ATTESTED_CLOCK").ok().as_deref() != Some("1") {
            return None;
        }
        Some(Self {
            // Defaults are the endpoints VERIFIED reachable from all three cluster nodes on
            // 2026-10-06, each returning a validated 118-byte header at the same index, with
            // the validations stream open. Not a list copied from documentation: the previous
            // default was `127.0.0.1:5005`, which no node has ever run.
            //
            // Two implementations and two operators: s.altnet is rippled and clio.altnet is
            // Clio, both Ripple; testnet.xrpl-labs.com is a different operator. Said plainly
            // because it bounds what the set buys — against WITHHOLDING there are two
            // independent parties here, not three.
            http_urls: split_urls(
                "XRPL_RPC_URL",
                &[
                    "https://s.altnet.rippletest.net:51234",
                    "https://clio.altnet.rippletest.net:51234",
                    "https://testnet.xrpl-labs.com",
                ],
            ),
            ws_urls: split_urls(
                "XRPL_WS_URL",
                &[
                    "wss://s.altnet.rippletest.net:51233",
                    "wss://clio.altnet.rippletest.net:51233",
                    "wss://testnet.xrpl-labs.com",
                ],
            ),
            interval_secs: std::env::var("PERP_ATTESTED_CLOCK_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
        })
    }
}

/// Install the process-level rustls CryptoProvider, once, idempotently.
///
/// WHY THIS EXISTS AT ALL. rustls 0.23 refuses to choose when more than one provider is
/// compiled in, and both `aws-lc-rs` and `ring` are enabled on it by other crates in this graph
/// (alloy and reqwest between them). Nothing noticed while every websocket URL was
/// `ws://127.0.0.1:6006`, because plaintext needs no provider. The first `wss://` handshake
/// panicked with "Could not automatically determine the process-level CryptoProvider".
///
/// Installing it HERE rather than relying on feature resolution means a future dependency bump
/// cannot quietly change which crypto our TLS runs on. `install_default` returns Err when one
/// is already installed, which is not a failure — it is the idempotent case — so the result is
/// deliberately discarded.
pub fn install_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Must the clock refuse to arm? True exactly when it is on while the trust-root refresh is
/// deliberately off.
///
/// A function rather than two lines inline in `main`, so it can be probed. The clock is
/// checked against the enclave's derived validator set; with nothing refreshing that set one
/// rotated signing key is the whole 5-of-6 margin, and the clock then refuses every ledger —
/// which is what happened the last time it was switched on. Both drivers on, or the clock
/// off, are fine; the pair "clock armed + refresh disabled" is the only configuration with no
/// legitimate reading.
pub fn clock_must_refuse(clock_enabled: bool, unl_refresh_disabled: bool) -> bool {
    clock_enabled && unl_refresh_disabled
}

/// Read a comma-separated endpoint list from `var`, falling back to `defaults`.
///
/// Empty entries are dropped and each is trimmed, so `"a, ,b,"` is two endpoints rather than
/// four — a trailing comma in a systemd drop-in should not produce an endpoint called "".
/// An env var that is set but yields NOTHING usable falls back to the defaults rather than
/// leaving the driver with an empty list, because a clock with no source is a halt and a
/// typo in a config file should not cause one silently.
pub fn split_urls(var: &str, defaults: &[&str]) -> Vec<String> {
    let from_env: Vec<String> = std::env::var(var)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if from_env.is_empty() {
        defaults.iter().map(|s| s.to_string()).collect()
    } else {
        from_env
    }
}

/// Pick the response describing the NEWEST validated ledger among those that parse.
///
/// Not first-that-parses, and the reason is correctness of liveness rather than taste: the
/// validations are buffered only for ledgers we were subscribed for when they closed —
/// rippled serves no validation history — so asking about a ledger an endpoint is lagging on
/// yields a header whose validations we do not have, every tick, for as long as that endpoint
/// lags. Taking the highest index asks about the ledger we are actually buffering.
///
/// Endpoints that fail or return garbage are skipped. One that answers is enough; none is the
/// only failure, and it is the one multiple sources exist to make unlikely.
pub fn newest_parsed(
    responses: &[(String, serde_json::Value)],
) -> Option<(String, [u8; HEADER_LEN], String, u64)> {
    responses
        .iter()
        .filter_map(|(url, j)| {
            header_from_ledger_response(j)
                .ok()
                .map(|(h, hash, idx)| (url.clone(), h, hash, idx))
        })
        .max_by_key(|(_, _, _, idx)| *idx)
}

/// Pull the header and hash out of a `ledger` response taken with `binary: true`.
///
/// Pure and separate from the request so the shape rippled actually returns is pinned by
/// a test rather than by whatever the node happened to send the day this was written.
/// `ledger_data` is used verbatim — re-serialising from JSON fields would put field
/// ordering and rounding in our hands, and the bytes the validators signed are not ours
/// to reconstruct.
pub fn header_from_ledger_response(
    j: &serde_json::Value,
) -> Result<([u8; HEADER_LEN], String, u64)> {
    let result = &j["result"];
    if !result["validated"].as_bool().unwrap_or(false) {
        bail!("ledger response is not for a validated ledger");
    }
    let hex = result["ledger"]["ledger_data"]
        .as_str()
        .context("ledger response has no ledger_data (binary:true not set?)")?;
    let raw = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .context("ledger_data is not hex")?;
    if raw.len() != HEADER_LEN {
        bail!("ledger_data is {} bytes, expected {HEADER_LEN}", raw.len());
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw);

    let ledger_hash = result["ledger_hash"]
        .as_str()
        .context("ledger response has no ledger_hash")?
        .to_string();
    let index = result["ledger_index"]
        .as_u64()
        .or_else(|| result["ledger_index"].as_str().and_then(|s| s.parse().ok()))
        .context("ledger response has no usable ledger_index")?;

    // The sequence the validators signed is at offset 0 of the header they signed. If it
    // disagrees with the index rippled labelled the response with, the two halves of this
    // response are not about the same ledger and the validations we are about to look up
    // by hash would be attached to the wrong header.
    let header_seq = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as u64;
    if header_seq != index {
        bail!("ledger_data says sequence {header_seq} but the response says {index}");
    }
    Ok((header, ledger_hash, index))
}

/// One tick: ask for the latest validated ledger, find the validations we buffered for
/// it, and hand the pair to the enclave.
async fn advance_once(
    http: &reqwest::Client,
    cfg: &ClockDriverConfig,
    perp: &crate::perp_client::PerpClient,
    buffer: &std::sync::Arc<std::sync::Mutex<ValidationBuffer>>,
) -> Result<(u64, i64, String)> {
    let (blob, index) = latest_xclk(http, &cfg.http_urls, buffer).await?;
    advance_with(perp, blob, index).await
}

/// The XCLK proof of the newest validated ledger whose validations this node buffered, and that
/// ledger's sequence. Shared by the clock driver and the #225 E2 producer (the proof of S).
pub async fn latest_xclk(
    http: &reqwest::Client,
    http_urls: &[String],
    buffer: &std::sync::Arc<std::sync::Mutex<ValidationBuffer>>,
) -> Result<(Vec<u8>, u64)> {
    // Ask EVERY endpoint, then take the newest that parses. Sequential rather than joined:
    // the list is short, a tick has seconds to spare, and a sequential loop keeps the failure
    // of one endpoint from needing any care beyond being skipped.
    let body = serde_json::json!({"method": "ledger", "params": [
        {"ledger_index": "validated", "binary": true, "transactions": false}]});
    let mut responses: Vec<(String, serde_json::Value)> = Vec::new();
    for url in http_urls {
        match http.post(url).json(&body).send().await {
            Ok(r) => match r.json::<serde_json::Value>().await {
                Ok(j) => responses.push((url.clone(), j)),
                Err(e) => {
                    tracing::debug!(url = %url, error = %format!("{e:#}"), "clock: body not JSON")
                }
            },
            Err(e) => {
                tracing::debug!(url = %url, error = %format!("{e:#}"), "clock: endpoint unreachable")
            }
        }
    }
    let Some((src, header, ledger_hash, index)) = newest_parsed(&responses) else {
        bail!(
            "no endpoint returned a usable validated ledger ({} tried)",
            http_urls.len()
        );
    };
    tracing::debug!(source = %src, ledger = index, "clock: newest validated header");

    let validations = {
        let b = buffer
            .lock()
            .map_err(|_| anyhow::anyhow!("buffer mutex poisoned"))?;
        b.get(&ledger_hash).cloned()
    };
    let Some(validations) = validations else {
        // Not an error to shout about every tick: we simply were not listening when this
        // ledger was validated, and rippled serves no validation history. The next
        // ledger will have them. Said once per occurrence at debug level by the caller.
        bail!("no buffered validations yet for ledger {index} ({ledger_hash})");
    };

    // The buffered blobs are raw STValidations and the enclave reads a FRAMED section
    // (pubkey33 | sig_len | sig | vbody_len | vbody). Handing over the raw concatenation
    // is what made this driver refuse 100% of ledgers with -72; the builder frames them
    // and derives the count from what it framed, so the two cannot disagree.
    let blob = build_xclk_blob(&header, &validations)?;
    Ok((blob, index))
}

async fn advance_with(
    perp: &crate::perp_client::PerpClient,
    blob: Vec<u8>,
    index: u64,
) -> Result<(u64, i64, String)> {
    // CARRY THE ERROR TEXT, not just a sentinel. When the rc could not be parsed this used to
    // return i64::MIN alone, and the driver then logged
    //   rc=-9223372036854775808 cause="(this enclave does not report a cause)"
    // which blames the enclave for withholding a cause it had in fact sent. The enclave's route
    // answers {"message":"Attested clock refused (rc=-203)"} — so when the rc is missing the
    // failure is NOT a refusal at all but something before it (transport, timeout, a body we
    // did not expect), and that is exactly the case where the text is the only evidence there
    // is. Diagnostics that accuse the wrong component cost more than no diagnostics.
    let (rc, detail) = match perp.attested_clock_advance(&blob).await {
        Ok(_) => (0i64, String::new()),
        Err(e) => {
            let msg = format!("{e:#}");
            match crate::perp_client::rc_from_error(&msg) {
                Some(rc) => (rc, msg),
                None => (i64::MIN, msg),
            }
        }
    };
    Ok((index, rc, detail))
}

/// Below the anchor? Then (throttled) ask whether the anchor ledger exists on the live chain at all.
async fn check_chain_reset(
    http: &reqwest::Client,
    cfg: &ClockDriverConfig,
    perp: &crate::perp_client::PerpClient,
    health: &ClockHealth,
    live: u64,
    tick: u64,
) {
    let mut pinned = health.unl_pinned_ledger_seq.load(Ordering::Relaxed);
    if pinned == 0 || (below_anchor(live, pinned) && tick % RESET_CHECK_EVERY_TICKS == 1) {
        // refresh the anchor before judging: a re-pin since the last read must not look like a reset
        let root = crate::unl_policy::enclave_root_from_v1(perp.base_url());
        if let Ok(rec) = crate::unl_policy::read_record(&root).await {
            pinned = rec.pinned_ledger_seq;
            health
                .unl_pinned_ledger_seq
                .store(pinned, Ordering::Relaxed);
        }
    }
    if !below_anchor(live, pinned) {
        health.chain_reset.store(false, Ordering::Relaxed);
        return;
    }
    if tick % RESET_CHECK_EVERY_TICKS != 1 {
        return;
    }
    match anchor_ledger_absent(http, &cfg.http_urls, pinned).await {
        Some(true) => {
            health.chain_reset.store(true, Ordering::Relaxed);
            error!(
                metric = "xrpl_chain_reset",
                live_validated = live,
                anchor = pinned,
                "XRPL NETWORK RESET: the enclave's UNL anchor ledger does not exist on the live chain and \
                 the live validated ledger is below it. Every SPV proof refuses (deposits, reconcile, the \
                 signed price). A re-pin cannot fix it (the enclave refuses an anchor regress): recovery \
                 is a new genesis on the new chain."
            );
        }
        Some(false) => {
            health.chain_reset.store(false, Ordering::Relaxed);
            warn!(
                metric = "xrpl_below_anchor",
                live_validated = live,
                anchor = pinned,
                "the live validated ledger is below the UNL anchor, but the anchor ledger exists: \
                 an endpoint is lagging or misconfigured, not a reset"
            );
        }
        None => tracing::debug!("chain-reset check: no endpoint answered the anchor lookup"),
    }
}

/// The loop. Never exits: a clock that gives up is a halt nobody asked for.
pub async fn run_attested_clock(
    cfg: ClockDriverConfig,
    perp: crate::perp_client::PerpClient,
    buffer: std::sync::Arc<std::sync::Mutex<ValidationBuffer>>,
    health: std::sync::Arc<ClockHealth>,
) {
    let http = reqwest::Client::new();
    health.driver_enabled.store(true, Ordering::Relaxed);
    info!(
        interval_secs = cfg.interval_secs,
        "attested-clock driver started (every node, not only the sequencer)"
    );
    // A setup-state refusal repeats forever by definition, so it is announced once and
    // then counted. Otherwise the one message an operator needs is buried under itself.
    let mut announced_no_unl = false;
    let mut tick: u64 = 0;

    loop {
        tick = tick.wrapping_add(1);
        let outcome = advance_once(&http, &cfg, &perp, &buffer).await;
        // Reset detection: on any answer that names the live validated ledger, compare it to the anchor.
        if let Ok((index, _, _)) = &outcome {
            check_chain_reset(&http, &cfg, &perp, &health, *index, tick).await;
        }
        match outcome {
            Ok((index, rc, detail)) => match classify_clock_rc(rc) {
                ClockOutcome::Advanced => {
                    health.advances.fetch_add(1, Ordering::Relaxed);
                    announced_no_unl = false;
                    if let Ok(v) = perp.attested_clock_status().await {
                        let seq = v["attested_ledger_seq"].as_u64().unwrap_or(0);
                        let ct = v["attested_close_time_ripple_epoch"].as_u64().unwrap_or(0);
                        health.attested_ledger_seq.store(seq, Ordering::Relaxed);
                        health.attested_close_time.store(ct, Ordering::Relaxed);
                        info!(
                            metric = "attested_clock_advanced_total",
                            ledger = index,
                            attested_seq = seq,
                            close_time_unix = ct + RIPPLE_EPOCH_OFFSET_SECS,
                            "attested clock advanced"
                        );
                        // Every ~100 advances (a few minutes), compare the anchor to the
                        // attested ledger and say so BEFORE deposits start refusing.
                        if health.advances.load(Ordering::Relaxed) % 100 == 1 {
                            let root = crate::unl_policy::enclave_root_from_v1(perp.base_url());
                            if let Ok(rec) = crate::unl_policy::read_record(&root).await {
                                health
                                    .unl_pinned_ledger_seq
                                    .store(rec.pinned_ledger_seq, Ordering::Relaxed);
                                match anchor_gap(seq, rec.pinned_ledger_seq) {
                                    _ if health.log_mode.load(Ordering::Relaxed) => {}
                                    AnchorGap::DueSoon(gap) => warn!(
                                        metric = "unl_anchor_due",
                                        gap,
                                        window = UNL_PIN_WINDOW_LEDGERS,
                                        "UNL freshness anchor is DUE: re-pin now (owner-signed); \
                                         SPV deposits refuse once the gap passes the window"
                                    ),
                                    AnchorGap::Expired(gap) => error!(
                                        metric = "unl_anchor_expired",
                                        gap,
                                        window = UNL_PIN_WINDOW_LEDGERS,
                                        "UNL freshness anchor EXPIRED: SPV deposits and \
                                         withdrawal reconcile refuse (-81) until a re-pin"
                                    ),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                ClockOutcome::AlreadyAtOrAhead => { /* polled between closes; expected */ }
                ClockOutcome::NoPinnedUnl => {
                    health.refusals.fetch_add(1, Ordering::Relaxed);
                    health.last_refusal_rc.store(rc, Ordering::Relaxed);
                    if !announced_no_unl {
                        announced_no_unl = true;
                        error!(
                            metric = "attested_clock_no_pinned_unl",
                            rc,
                            "attested clock CANNOT ADVANCE: this enclave has no pinned UNL \
                             (or its quorum floor is not met). Mark-dependent risk-taking \
                             stays halted until an operator pins the validator set. This \
                             will not fix itself."
                        );
                    }
                }
                other => {
                    health.refusals.fetch_add(1, Ordering::Relaxed);
                    health.last_refusal_rc.store(rc, Ordering::Relaxed);
                    warn!(
                        metric = "attested_clock_refused_total",
                        rc,
                        ledger = index,
                        outcome = ?other,
                        // Empty for an enclave old enough to still flatten to -72/-74.
                        // Saying so beats printing "unknown", which reads like a defect.
                        cause = spv_cause(rc)
                            .map(str::to_string)
                            .or_else(|| crate::enclave_store_codes::hint(rc))
                            .unwrap_or_else(|| if rc == i64::MIN {
                            // NOT the enclave's silence. i64::MIN means we could not find an
                            // rc in the failure at all, which means the call did not reach a
                            // refusal — the detail field below is the only evidence.
                            "(no rc in the failure — this is not an enclave refusal; read detail)"
                        } else {
                            "(this enclave does not report a cause)"
                        }
                        .to_string()),
                        detail = %detail,
                        "attested clock refused"
                    );
                }
            },
            Err(e) => {
                tracing::debug!("attested-clock tick: {e}");
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(cfg.interval_secs)).await;
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_reset_is_below_the_anchor_and_the_anchor_is_gone() {
        use super::{below_anchor, ledger_lookup_says_absent};
        // 2026-11-26: the testnet restarted at ~449 under an anchor of 22 605 235
        assert!(below_anchor(192_722, 22_605_235));
        assert!(
            !below_anchor(22_605_235, 22_605_235),
            "at the anchor is not below it"
        );
        assert!(!below_anchor(22_700_000, 22_605_235));
        assert!(
            !below_anchor(0, 22_605_235),
            "no live reading is not a reset"
        );
        assert!(!below_anchor(449, 0), "no anchor read yet is not a reset");
        let nf = serde_json::json!({"result": {"error": "lgrNotFound", "status": "error"}});
        let have = serde_json::json!({"result": {"ledger": {"ledger_index": "22605235"}, "ledger_hash": "AB", "status": "success"}});
        let busy = serde_json::json!({"result": {"error": "tooBusy", "status": "error"}});
        assert_eq!(ledger_lookup_says_absent(&nf), Some(true));
        assert_eq!(ledger_lookup_says_absent(&have), Some(false));
        assert_eq!(
            ledger_lookup_says_absent(&busy),
            None,
            "another error proves nothing"
        );
        assert_eq!(ledger_lookup_says_absent(&serde_json::json!({})), None);
    }

    async fn rpc_answering(body: serde_json::Value) -> String {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move || {
                let b = body.clone();
                async move { axum::Json(b) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn the_anchor_is_absent_only_if_every_answer_says_so() {
        let nf = serde_json::json!({"result": {"error": "lgrNotFound", "status": "error"}});
        let have =
            serde_json::json!({"result": {"ledger": {}, "ledger_hash": "AB", "status": "success"}});
        let busy = serde_json::json!({"result": {"error": "tooBusy", "status": "error"}});
        let (a, b, c) = (
            rpc_answering(nf.clone()).await,
            rpc_answering(have).await,
            rpc_answering(busy).await,
        );
        let dead = "http://127.0.0.1:9/".to_string();
        let http = reqwest::Client::new();
        let q = |u: Vec<String>| {
            let http = http.clone();
            async move { super::anchor_ledger_absent(&http, &u, 22_605_235).await }
        };
        assert_eq!(
            q(vec![a.clone(), a.clone()]).await,
            Some(true),
            "every endpoint: lgrNotFound → reset"
        );
        assert_eq!(
            q(vec![a.clone(), b.clone()]).await,
            Some(false),
            "one endpoint has it → not a reset"
        );
        assert_eq!(
            q(vec![b, a.clone()]).await,
            Some(false),
            "... in either order"
        );
        assert_eq!(
            q(vec![a.clone(), c.clone(), dead.clone()]).await,
            Some(true),
            "busy / unreachable do not veto"
        );
        assert_eq!(
            q(vec![c, dead]).await,
            None,
            "no usable answer → no verdict"
        );
    }

    #[test]
    fn anchor_gap_is_judged_in_ledgers() {
        use super::{anchor_gap, AnchorGap};
        assert_eq!(anchor_gap(0, 100), AnchorGap::Unknown);
        assert_eq!(anchor_gap(100, 0), AnchorGap::Unknown);
        assert_eq!(
            anchor_gap(22_056_907 + 15_000, 22_056_907),
            AnchorGap::Fresh(15_000)
        );
        assert_eq!(
            anchor_gap(22_056_907 + 15_001, 22_056_907),
            AnchorGap::DueSoon(15_001)
        );
        assert_eq!(
            anchor_gap(22_056_907 + 20_000, 22_056_907),
            AnchorGap::DueSoon(20_000)
        );
        assert_eq!(
            anchor_gap(22_056_907 + 20_001, 22_056_907),
            AnchorGap::Expired(20_001)
        );
        // an attested ledger below the anchor is not a gap
        assert_eq!(anchor_gap(5, 10), AnchorGap::Fresh(0));
    }
    #[test]
    fn batch_time_within_the_derived_window_is_accepted() {
        // a batch 5s behind our clock, equal, and 10s ahead (within the 30s skew tol) all pass.
        assert_eq!(batch_time_divergence(995, 1000, 30, 600), None);
        assert_eq!(batch_time_divergence(1000, 1000, 30, 600), None);
        assert_eq!(batch_time_divergence(1010, 1000, 30, 600), None);
    }

    #[test]
    fn a_batch_time_ahead_of_our_derived_clock_is_divergence_not_skew() {
        // 31s ahead with a 30s tolerance -> a time we have not reached -> refuse.
        assert!(batch_time_divergence(1031, 1000, 30, 600)
            .unwrap()
            .contains("AHEAD"));
    }

    #[test]
    fn a_stale_batch_time_is_divergence() {
        // 601s behind with a 600s lag bound -> stale -> refuse.
        assert!(batch_time_divergence(399, 1000, 30, 600)
            .unwrap()
            .contains("stale"));
    }

    #[test]
    fn a_dead_own_clock_cannot_verify_and_refuses() {
        // my_ripple == 0 -> cannot verify -> refuse regardless of the batch time.
        assert!(batch_time_divergence(1000, 0, 30, 600)
            .unwrap()
            .contains("not live"));
    }

    #[test]
    fn a_crafted_future_batch_time_increments_the_counter_and_signals_skip() {
        // part-2 Q4 (b), the negative test at the decision seam: a batch stamped with a
        // close-time AHEAD of this node's derived clock must (1) be skipped AND (2) bump
        // the divergence counter the status endpoint exposes. Both together -- a dead
        // increment-2 would return false here and leave the counter at 0.
        let div = AtomicU64::new(0);
        let my_ripple = 1_000u64;
        // 100s ahead of our clock, well past the 30s gossip-skew tolerance.
        let crafted_unix = RIPPLE_EPOCH_OFFSET_SECS + my_ripple + 100;
        let skip = batch_time_skip(crafted_unix, my_ripple, &div, "rogue-seq", 42);
        assert!(skip, "a future-dated batch must be skipped");
        assert_eq!(
            div.load(Ordering::Relaxed),
            1,
            "the divergence counter must be bumped"
        );
    }

    #[test]
    fn an_in_window_batch_time_is_not_skipped_and_leaves_the_counter_untouched() {
        let div = AtomicU64::new(0);
        let my_ripple = 1_000u64;
        let honest_unix = RIPPLE_EPOCH_OFFSET_SECS + my_ripple - 5; // 5s behind, in-window
        let skip = batch_time_skip(honest_unix, my_ripple, &div, "elected-seq", 43);
        assert!(!skip, "an in-window batch must replay");
        assert_eq!(
            div.load(Ordering::Relaxed),
            0,
            "no divergence must be recorded"
        );
    }

    #[test]
    fn the_clock_refuses_to_arm_only_when_the_trust_root_is_off() {
        // The whole truth table, because the point is that three of the four are FINE and
        // refusing any of them would be an over-restriction an operator has to work around.
        assert!(
            clock_must_refuse(true, true),
            "armed + refresh off is the one bad pair"
        );
        assert!(
            !clock_must_refuse(true, false),
            "armed + refresh on is the intended state"
        );
        assert!(
            !clock_must_refuse(false, true),
            "clock off: refresh being off is not ours"
        );
        assert!(
            !clock_must_refuse(false, false),
            "neither on: nothing to refuse"
        );
    }

    fn resp(idx: u64, validated: bool, bytes: usize) -> serde_json::Value {
        // ledger_data must carry the sequence at offset 0, because the parser cross-checks it
        // against ledger_index — two halves of one response disagreeing is the defect it
        // exists to catch.
        let mut raw = vec![0u8; bytes];
        if bytes >= 4 {
            raw[..4].copy_from_slice(&(idx as u32).to_be_bytes());
        }
        serde_json::json!({"result": {
            "validated": validated,
            "ledger_index": idx,
            "ledger_hash": format!("{idx:064X}"),
            "ledger": {"ledger_data": hex::encode(&raw)},
        }})
    }

    #[test]
    fn urls_split_on_commas_and_drop_the_empties() {
        std::env::set_var("TEST_URLS_A", " a , ,b, ");
        let v = split_urls("TEST_URLS_A", &["z"]);
        assert_eq!(v, vec!["a".to_string(), "b".to_string()]);
        std::env::remove_var("TEST_URLS_A");
    }

    #[test]
    fn an_unset_or_useless_var_falls_back_to_the_defaults() {
        // A clock with no source is a halt, so a trailing comma in a drop-in must not produce
        // an endpoint called "" and an empty list must not survive.
        std::env::remove_var("TEST_URLS_B");
        assert_eq!(split_urls("TEST_URLS_B", &["d1", "d2"]), vec!["d1", "d2"]);
        std::env::set_var("TEST_URLS_B", " , , ");
        assert_eq!(split_urls("TEST_URLS_B", &["d1"]), vec!["d1"]);
        std::env::remove_var("TEST_URLS_B");
    }

    #[test]
    fn the_newest_parsed_response_wins_not_the_first() {
        // THE POINT, and it is liveness not taste: validations are buffered only for the
        // ledger we were subscribed for when it closed, so taking a lagging endpoint's header
        // asks about a ledger whose validations we do not have — every tick, for as long as
        // that endpoint lags.
        let rs = vec![
            ("lagging".to_string(), resp(100, true, HEADER_LEN)),
            ("fresh".to_string(), resp(103, true, HEADER_LEN)),
            ("middle".to_string(), resp(101, true, HEADER_LEN)),
        ];
        let (src, _, _, idx) = newest_parsed(&rs).expect("one parses");
        assert_eq!(idx, 103);
        assert_eq!(src, "fresh");
    }

    #[test]
    fn unparseable_and_unvalidated_responses_are_skipped_not_fatal() {
        let rs = vec![
            ("garbage".to_string(), serde_json::json!({"result": {}})),
            ("unvalidated".to_string(), resp(999, false, HEADER_LEN)),
            ("short".to_string(), resp(998, true, 10)),
            ("good".to_string(), resp(7, true, HEADER_LEN)),
        ];
        let (src, _, _, idx) = newest_parsed(&rs).expect("the good one survives");
        assert_eq!(
            (src.as_str(), idx),
            ("good", 7),
            "a higher index must NOT win if it did not parse"
        );
    }

    #[test]
    fn no_usable_response_is_none_rather_than_a_guess() {
        let rs = vec![
            ("a".to_string(), serde_json::json!({"result": {}})),
            ("b".to_string(), resp(5, false, HEADER_LEN)),
        ];
        assert!(newest_parsed(&rs).is_none());
    }

    use super::*;

    /// Captured from our own rippled 3.1.3 on testnet, 2026-09-25 — a real response, not
    /// a hand-written one, because a fixture we invented could agree with a producer we
    /// invented and both be wrong about what the node sends.
    const REAL: &str = r#"{"result":{"ledger":{"closed":true,"ledger_data":"014106220163455E948617B432C5B74631AB7C120172A918C5A23CA5B32DE27202D3EA62E3A795500EE4A5EB3F6570C1F9CEA1889D00F8C4462F31820A87A723198F38EF301AE8B243E3FF074286408431A7AA5268500679DF31767F7832DC9775E4E15CB2566699B7583AF6324923543249235C0A00"},"ledger_hash":"B892DB7D9ACDF42C8D88B56E8F9B37871B816BBF0B97019A97BA626372BBEE52","ledger_index":21038626,"status":"success","validated":true}}"#;

    #[test]
    fn a_real_rippled_response_yields_a_118_byte_header() {
        let j: serde_json::Value = serde_json::from_str(REAL).unwrap();
        let (h, hash, idx) = header_from_ledger_response(&j).unwrap();
        assert_eq!(h.len(), HEADER_LEN);
        assert_eq!(idx, 21038626);
        assert_eq!(hash.len(), 64);
        // The two scalars the enclave reads, at the offsets it reads them from. If
        // rippled's serialization ever moved, this is where we find out — not in an
        // anonymous in-enclave refusal.
        assert_eq!(u32::from_be_bytes([h[0], h[1], h[2], h[3]]), 21_038_626);
        let close_time = u32::from_be_bytes([h[112], h[113], h[114], h[115]]) as u64;
        assert_eq!(close_time, 843_653_980);
        assert_eq!(close_time + RIPPLE_EPOCH_OFFSET_SECS, 1_790_338_780);
    }

    #[test]
    fn an_unvalidated_ledger_is_refused() {
        let mut j: serde_json::Value = serde_json::from_str(REAL).unwrap();
        j["result"]["validated"] = serde_json::json!(false);
        assert!(header_from_ledger_response(&j).is_err());
    }

    #[test]
    fn a_header_whose_sequence_disagrees_with_the_response_is_refused() {
        // The failure this catches: validations looked up by the response's hash would be
        // attached to a header about a different ledger.
        let mut j: serde_json::Value = serde_json::from_str(REAL).unwrap();
        j["result"]["ledger_index"] = serde_json::json!(21_038_627u64);
        let e = header_from_ledger_response(&j).unwrap_err().to_string();
        assert!(e.contains("says sequence"), "got: {e}");
    }

    #[test]
    fn a_short_or_unhexy_ledger_data_is_refused() {
        for bad in ["0141", "ZZ41062201", ""] {
            let mut j: serde_json::Value = serde_json::from_str(REAL).unwrap();
            j["result"]["ledger"]["ledger_data"] = serde_json::json!(bad);
            assert!(
                header_from_ledger_response(&j).is_err(),
                "ledger_data {bad:?} must not produce a header"
            );
        }
    }

    /// A clock advance whose save failed in the sealed-state store is named as such, not `Other`.
    #[test]
    fn a_store_save_failure_is_classified() {
        for c in -241..=-230 {
            assert_eq!(classify_clock_rc(c), ClockOutcome::StoreSave, "{c}");
        }
        assert_eq!(classify_clock_rc(-242), ClockOutcome::Other);
        assert_eq!(classify_clock_rc(-229), ClockOutcome::Other);
    }

    #[test]
    fn minus_89_is_not_an_error() {
        // The one that matters for log hygiene: a driver polling faster than ledgers
        // close earns -89 constantly and must not treat it as a fault.
        assert_eq!(classify_clock_rc(-89), ClockOutcome::AlreadyAtOrAhead);
        assert_eq!(classify_clock_rc(0), ClockOutcome::Advanced);
        assert_eq!(classify_clock_rc(-70), ClockOutcome::NoPinnedUnl);
        assert_eq!(classify_clock_rc(-71), ClockOutcome::NoPinnedUnl);
        for bad in [-72, -73, -74] {
            assert_eq!(classify_clock_rc(bad), ClockOutcome::BadBundle);
        }
        assert_eq!(classify_clock_rc(-90), ClockOutcome::TimeWentBackwards);
        assert_eq!(classify_clock_rc(-1), ClockOutcome::Other);
    }

    /// The whole band classifies, and every code in it can be NAMED.
    ///
    /// `-72` used to stand for six different structural refusals, and on 2026-09-27 that
    /// cost a diagnosis: the clock refused every ledger and the cause — unframed
    /// validations, which truncate the section walk — was legible only in the enclave's
    /// source. A code the operator cannot read is a code the operator cannot act on.
    /// Mirrors the enclave's `XRPL_SPV_ERR_*` values. Not contiguous — it runs 1..=22 and
    /// then jumps to 99 — which is exactly why the earlier `1..=19` loop looked complete
    /// and was not. The cross-repo gate asserts this list against the enclave's header.
    const SPV_CAUSE_OFFSETS: [i64; 25] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 99,
    ];

    #[test]
    fn the_whole_spv_cause_band_classifies_and_every_code_has_a_name() {
        let mut names = std::collections::HashSet::new();
        for e in SPV_CAUSE_OFFSETS {
            let rc = SPV_HOST_RC_BASE - e;
            assert_eq!(
                classify_clock_rc(rc),
                ClockOutcome::BadBundle,
                "rc {rc} must classify; an unclassified band member falls to Other and the \
                 driver treats a structural refusal as a transport blip"
            );
            let name = spv_cause(rc).unwrap_or_else(|| panic!("rc {rc} has no cause name"));
            assert!(
                names.insert(name),
                "rc {rc} reuses another cause's text — the band's only job is to tell \
                 causes APART, so two codes sharing a name is the -72 problem again"
            );
        }
        assert_eq!(names.len(), SPV_CAUSE_OFFSETS.len(), "one name per cause");
    }

    /// The band's edges. Without this, widening the range by one would go unnoticed and
    /// `-200` — which the enclave reserves for success, never a refusal — would start
    /// reading as a cause.
    #[test]
    fn the_band_ends_where_the_enclave_says_it_does() {
        assert_eq!(spv_cause(SPV_HOST_RC_BASE), None, "-200 is not a cause");
        assert!(
            spv_cause(SPV_HOST_RC_BASE - 1).is_some(),
            "-201 is the first cause"
        );
        assert!(
            spv_cause(SPV_HOST_RC_BASE - 22).is_some(),
            "-222 is a cause; the band does not end at -219, which is what the first \
             version of this test wrongly asserted"
        );
        assert!(
            spv_cause(SPV_HOST_RC_BASE - 99).is_some(),
            "-299 is the farthest cause"
        );
        // the gaps are gaps, not causes
        for gap in [24i64, 50, 98] {
            assert_eq!(
                spv_cause(SPV_HOST_RC_BASE - gap),
                None,
                "-{} is not a defined cause",
                200 + gap
            );
        }
        // and the band must not reach the ecalls' own codes, or a parse failure would be
        // indistinguishable from -89 "already at or ahead"
        for rc in [-70i64, -71, -72, -89, -90] {
            assert_eq!(spv_cause(rc), None, "rc {rc} is an ecall code, not a cause");
        }
    }
}
