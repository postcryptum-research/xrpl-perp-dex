//! HTTP API server for the trading engine.
//!
//! Public endpoints (user-facing):
//!   POST /v1/orders          — submit order
//!   DELETE /v1/orders/:id    — cancel order
//!   DELETE /v1/orders        — cancel all (requires user_id query param)
//!   GET /v1/orders           — user's open orders (requires user_id query param)
//!   GET /v1/positions        — user's positions (proxied to enclave)
//!   GET /v1/account/balance  — user's balance (proxied to enclave)
//!   GET /v1/markets/:market/orderbook  — order book depth
//!   GET /v1/markets/:market/ticker     — best bid/ask/mid
//!   GET /v1/markets/:market/trades     — recent trades

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/* REQ-20-impl R2 commit 4 — derivation moved to auth::pubkey_to_account_id
 * (centralised helper). Sha256 / Ripemd160 no longer needed here. */

use axum::{
    extract::{Path, Query, State},
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use tracing::{error, warn};

use tokio::sync::broadcast;

use crate::auth;
use crate::rate_limit::RateLimiter;

/// O-L2: per-authenticated-address rate limiter for the balance
/// endpoint. 30 admits per 60-second sliding window matches the
/// X-C1 P2P signing limiter. Lazy-init via OnceLock to keep the
/// constructor `const`-friendly.
fn balance_rate_limiter() -> &'static RateLimiter {
    static RL: std::sync::OnceLock<RateLimiter> = std::sync::OnceLock::new();
    RL.get_or_init(|| RateLimiter::new(std::time::Duration::from_secs(60), 30))
}
use crate::orderbook::{OrderType, TimeInForce};
use crate::perp_client::PerpClient;
use crate::trading::TradingEngine;
use crate::types::{Side, FP8};
use crate::ws::{self, WsEvent};

// ── App state ───────────────────────────────────────────────────

/// Validator replication health — the readable half of the divergence signal.
///
/// The `metric = ...` tracing fields the replay task emits are only as useful as whatever
/// scrapes them, and this repo ships no scraper: `state_hash_mismatches_total` has been
/// emitted into the void since it was added. Counters that nobody can read are not
/// observability, so these are also surfaced on `/v1/system/status`, where an operator
/// with curl can see them.
///
/// Atomics because the validator replay task writes them from a different task than the
/// HTTP handler that reads them.
#[derive(Default)]
pub struct ReplicationHealth {
    /// Batches this node has received from the sequencer.
    pub batches_seen: std::sync::atomic::AtomicU64,
    /// Fill legs replayed into the local enclave successfully.
    pub replays_ok: std::sync::atomic::AtomicU64,
    /// Fill legs that FAILED to replay. Non-zero means this node's enclave state has
    /// diverged from the sequencer's — see `docs/audit/REQ-validator-replica-completeness.md`
    /// in the private enclave repo.
    pub replay_failures: std::sync::atomic::AtomicU64,
    /// Batches skipped because the transport-integrity hash did not match.
    pub state_hash_mismatches: std::sync::atomic::AtomicU64,
    /// Orders this node REFUSED to replay because it could not verify the user actually
    /// placed them. Non-zero means the sequencer is publishing orders it cannot justify —
    /// the loudest signal in this struct, and the one that says the book you are being
    /// asked to agree with is not one you could have derived.
    pub unverified_orders: std::sync::atomic::AtomicU64,
    /// Batches skipped because their attested close-time fell OUTSIDE the window this node's
    /// own derived clock had reached (increment 2) -- a time we did not derive. Non-zero means
    /// a sequencer stamped a time this node refused to fold into state (fail-safe).
    pub batch_time_divergences: std::sync::atomic::AtomicU64,
    /// Highest batch sequence number seen.
    pub last_batch_seq: std::sync::atomic::AtomicU64,
}

pub struct AppState {
    pub engine: TradingEngine,
    pub perp: PerpClient,
    pub ws_tx: broadcast::Sender<WsEvent>,
    pub is_sequencer: Arc<AtomicBool>,
    /// Current mark price (updated by background price feed)
    pub mark_price: Arc<std::sync::atomic::AtomicI64>,
    /// Current funding rate (FP8 raw value)
    pub funding_rate: Arc<std::sync::atomic::AtomicI64>,
    /// Last funding application timestamp
    pub last_funding_time: Arc<std::sync::atomic::AtomicU64>,
    /// XRPL config for withdrawals
    pub xrpl_url: String,
    pub escrow_address: String,
    /// Multisig signers config (None = single-operator fallback)
    pub signers_config: Option<crate::withdrawal::SignersConfig>,
    /// P2P signing relay channel (None = fall back to direct HTTP)
    pub signing_tx: Option<tokio::sync::mpsc::Sender<crate::p2p::SigningRelay>>,
    /// GAP B withdrawal reconcile journal (None = reconcile not enabled). When present,
    /// `process_withdrawal` records each reserved withdrawal here so the reconcile loop can
    /// drive it to finalize or rollback.
    pub withdrawal_journal: Option<crate::withdrawal_reconcile::JournalHandle>,
    /// PostgreSQL for history (optional — trading works without it)
    pub db: Option<crate::db::Db>,
    /// Shard router — routes user_id → shard → enclave. Phase 1: single shard.
    #[allow(dead_code)] // held for Phase 2 routing; shard_id=0 path doesn't read it yet
    pub shard_router: Arc<crate::shard_router::ShardRouter>,
    /// Connected P2P peers (updated by P2P node).
    pub peer_count: Arc<std::sync::atomic::AtomicU32>,
    /// Start time for uptime reporting.
    pub start_time: std::time::Instant,
    /// Validator replication health, readable on /v1/system/status.
    pub replication: Arc<ReplicationHealth>,
    /// The attested clock, as the ENCLAVE reports it — read back, not what we last sent.
    pub attested_clock: Arc<crate::attested_clock::ClockHealth>,
    /// Whether the enclave's derived validator set is being kept current — the trust root
    /// under both the attested clock and SPV deposits.
    pub unl_refresh: Arc<crate::unl_refresh::UnlRefreshHealth>,
    /// Q-BND-3: the figures from the last PUBLISHED reserves commitment, so the public
    /// attestation endpoint can quantify the custody-minus-liabilities gap rather than
    /// only describing it in prose. None until the first publish of this process.
    pub reserves_figures: Option<crate::reserves_publisher::ReservesFiguresCache>,
    /// Maintenance flag surfaced by `/v1/system/status` so frontends can show a banner
    /// without needing a redeploy. Toggled via `PERP_MAINTENANCE` env at startup.
    pub maintenance_mode: Arc<AtomicBool>,
    /// The replicated log on this node: mode, position, halt/divergence, recent alarms.
    pub log_health: Arc<crate::log_node::LogHealth>,
    /// 10d-1c: set once the log runs on this node; then the order routes take owner-signed orders to
    /// the producer and the legacy trading routes are unreachable (crate::log_api).
    pub log_api: crate::log_api::LogApiCell,
    /// The enclave's bounded mark (clamped or not, the unbounded median), for the market data.
    pub mark_clamp: Arc<crate::mark_clamp::MarkClampState>,
    /// The enclave-backed subsystems this node is configured to run, and whether each is running.
    pub subsystems: Arc<crate::subsystems::Subsystems>,
}

// ── Request/Response types ──────────────────────────────────────

#[derive(Deserialize)]
pub struct SubmitOrderRequest {
    pub user_id: String,
    #[allow(dead_code)]
    pub market: Option<String>,
    pub side: String,
    #[serde(rename = "type", default = "default_limit")]
    pub order_type: String,
    pub price: Option<String>,
    pub size: String,
    #[serde(default = "default_leverage")]
    pub leverage: u32,
    #[serde(default = "default_gtc")]
    pub time_in_force: String,
    #[serde(default)]
    pub reduce_only: bool,
    pub client_order_id: Option<String>,
}

fn default_limit() -> String {
    "limit".into()
}
fn default_leverage() -> u32 {
    1
}
fn default_gtc() -> String {
    "gtc".into()
}

#[derive(Serialize)]
struct ApiResponse<T: Serialize> {
    status: String,
    #[serde(flatten)]
    data: T,
}

#[derive(Serialize)]
struct ErrorResponse {
    status: String,
    message: String,
}

#[derive(Deserialize)]
pub struct UserIdQuery {
    pub user_id: Option<String>,
}

#[derive(Deserialize)]
pub struct DepthQuery {
    pub levels: Option<usize>,
}

// ── Helpers ─────────────────────────────────────────────────────

fn ok<T: Serialize>(data: T) -> (StatusCode, Json<ApiResponse<T>>) {
    (
        StatusCode::OK,
        Json(ApiResponse {
            status: "success".into(),
            data,
        }),
    )
}

/// Guard for market-data reads (orderbook / ticker / trades / funding /
/// markets / ws). Only the sequencer holds the authoritative in-memory order
/// book; validators replay order batches but do NOT maintain a queryable book,
/// so a read served by a validator returns stale or empty data. Returning 503
/// here lets the nginx upstream (`proxy_next_upstream`) route the read to the
/// sequencer — same pattern as the write guard in `submit_order`.
///
/// Cluster read-consistency, task #113. Do NOT remove without first
/// replicating the full book to validators (see read-consistency note).
fn require_sequencer_read(state: &AppState) -> Option<axum::response::Response> {
    if !state.is_sequencer.load(Ordering::Relaxed) {
        return Some(
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "this node is not the sequencer",
            )
            .into_response(),
        );
    }
    None
}

fn err(code: StatusCode, msg: &str) -> impl IntoResponse {
    (
        code,
        Json(ErrorResponse {
            status: "error".into(),
            message: msg.into(),
        }),
    )
}

pub(crate) fn parse_side(s: &str) -> Result<Side, String> {
    match s.to_lowercase().as_str() {
        "buy" | "long" => Ok(Side::Long),
        "sell" | "short" => Ok(Side::Short),
        _ => Err(format!("invalid side: {s}")),
    }
}

fn parse_order_type(s: &str) -> Result<OrderType, String> {
    match s.to_lowercase().as_str() {
        "limit" => Ok(OrderType::Limit),
        "market" => Ok(OrderType::Market),
        _ => Err(format!("invalid order type: {s}")),
    }
}

fn parse_tif(s: &str) -> Result<TimeInForce, String> {
    match s.to_lowercase().as_str() {
        "gtc" => Ok(TimeInForce::Gtc),
        "ioc" => Ok(TimeInForce::Ioc),
        "fok" => Ok(TimeInForce::Fok),
        _ => Err(format!("invalid time_in_force: {s}")),
    }
}

// ── Health ──────────────────────────────────────────────────────

// O-L5: `/v1/health` is the public liveness probe — minimal, unauth.
// The operational details (role, peer count, enclave status, uptime)
// moved to `/v1/status` behind auth, so a scanner can no longer
// fingerprint the mesh topology from an unauthenticated request.
async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "network": infer_network(&state.xrpl_url),
    }))
}

async fn detailed_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let role = if state
        .is_sequencer
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        "sequencer"
    } else {
        "validator"
    };
    let peers = state.peer_count.load(std::sync::atomic::Ordering::Relaxed);
    let uptime_secs = state.start_time.elapsed().as_secs();

    // X-L4 cosmetic fix per perp RESP-5 §1: use the centralised
    // loopback_http_client() helper instead of an inline builder. The
    // destination is loopback by construction (PerpClient::new went
    // through ensure_loopback_url) so the security objective is
    // unchanged; this is the centralization-claim cleanup.
    let enclave_ok =
        match crate::http_helpers::loopback_http_client(std::time::Duration::from_secs(3)) {
            Ok(c) => {
                let url = format!("{}/pool/status", state.perp.base_url());
                c.get(&url)
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false)
            }
            Err(_) => false,
        };

    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "role": role,
        "peers": peers,
        "enclave": if enclave_ok { "ok" } else { "error" },
        "uptime_secs": uptime_secs,
    }))
}

// ── System status (frontend-facing config) ──────────────────────

fn infer_network(xrpl_url: &str) -> &'static str {
    let u = xrpl_url.to_lowercase();
    if u.contains("altnet") || u.contains("testnet") {
        "testnet"
    } else if u.contains("devnet") {
        "devnet"
    } else {
        "mainnet"
    }
}

/// The UNL anchors `/v1/system/status` reports: `attested_clock.unl_anchor` (the legacy pinned-UNL
/// record) and the log status, with `log.trust_anchor` classified in log mode.
///
/// Before log mode the legacy record is what SPV deposits are checked against, so its state is reported
/// as is. In log mode deposit and withdrawal-settle proofs are checked against the log's trust section
/// (re-anchored by E2) and the legacy record is no longer renewed; the attested clock still uses its
/// validator keys and quorum, but not its window. So there `unl_anchor` keeps its numbers, its `state`
/// is "superseded" and `superseded_by` names the record that does gate deposits.
fn status_anchors(
    clock: &crate::attested_clock::ClockHealth,
    mut log: crate::log_node::LogStatus,
) -> (serde_json::Value, crate::log_node::LogStatus) {
    use crate::attested_clock::{anchor_gap, AnchorGap, UNL_PIN_WINDOW_LEDGERS};
    let pinned = clock.unl_pinned_ledger_seq.load(Ordering::Relaxed);
    let seq = clock.attested_ledger_seq.load(Ordering::Relaxed);
    let chain_reset = clock.chain_reset.load(Ordering::Relaxed);
    let (st, gap) = match anchor_gap(seq, pinned) {
        AnchorGap::Unknown => ("unknown", 0),
        AnchorGap::Fresh(g) => ("fresh", g),
        AnchorGap::DueSoon(g) => ("due", g),
        AnchorGap::Expired(g) => ("expired", g),
    };
    if log.mode == "follow" {
        log.classify_trust_anchor(seq, chain_reset);
        let unl_anchor = serde_json::json!({"pinned_ledger_seq": pinned, "gap_ledgers": gap,
                                            "state": "superseded", "superseded_by": "log.trust_anchor",
                                            "window_ledgers": UNL_PIN_WINDOW_LEDGERS});
        return (unl_anchor, log);
    }
    // outside log mode the trust section gates nothing: never report one
    log.trust_anchor = None;
    // the network itself was reset under the anchor: no re-pin fixes it (new genesis)
    let st = if chain_reset { "chain_reset" } else { st };
    let unl_anchor = serde_json::json!({"pinned_ledger_seq": pinned, "gap_ledgers": gap, "state": st,
                                        "window_ledgers": UNL_PIN_WINDOW_LEDGERS});
    (unl_anchor, log)
}

async fn system_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let quorum = state.signers_config.as_ref().map(|c| c.quorum);
    let signer_count = state.signers_config.as_ref().map(|c| c.signers.len());

    let (unl_anchor, log) = status_anchors(&state.attested_clock, state.log_health.snapshot());
    Json(serde_json::json!({
        "network": infer_network(&state.xrpl_url),
        "deposit_address": state.escrow_address,
        "is_in_maintenance": state.maintenance_mode.load(Ordering::Relaxed),
        "market": "XRP-USD-PERP",
        "escrow_quorum": quorum,
        "escrow_signer_count": signer_count,
        "version": env!("CARGO_PKG_VERSION"),
        // Validator replication health. `replay_failures > 0` means this node's enclave
        // state has diverged from the sequencer's and it can no longer be said to be
        // independently carrying the book — which matters, because this node co-signs.
        "replication": {
            "batches_seen": state.replication.batches_seen.load(Ordering::Relaxed),
            "replays_ok": state.replication.replays_ok.load(Ordering::Relaxed),
            "replay_failures": state.replication.replay_failures.load(Ordering::Relaxed),
            "state_hash_mismatches": state.replication.state_hash_mismatches.load(Ordering::Relaxed),
            "unverified_orders": state.replication.unverified_orders.load(Ordering::Relaxed),
            "batch_time_divergences": state.replication.batch_time_divergences.load(Ordering::Relaxed),
            "last_batch_seq": state.replication.last_batch_seq.load(Ordering::Relaxed),
        },
        // The attested clock, reported whether or not a driver runs here. A node with the
        // driver switched off must not be indistinguishable from one whose clock is stuck.
        "attested_clock": {
            "driver_enabled": state.attested_clock.driver_enabled.load(Ordering::Relaxed),
            "advances": state.attested_clock.advances.load(Ordering::Relaxed),
            "refusals": state.attested_clock.refusals.load(Ordering::Relaxed),
            "last_refusal_rc": state.attested_clock.last_refusal_rc.load(Ordering::Relaxed),
            "attested_ledger_seq": state.attested_clock.attested_ledger_seq.load(Ordering::Relaxed),
            // Ripple epoch, NAMED — a renderer that assumes Unix is 946684800 seconds wrong.
            "attested_close_time_ripple_epoch": state.attested_clock.attested_close_time.load(Ordering::Relaxed),
            // The legacy pinned-UNL record's anchor against the attested ledger. Before log mode
            // "due" means re-pin now and "expired" means SPV deposits are refusing. In log mode its
            // window gates nothing ("superseded"): see `log.trust_anchor`.
            "unl_anchor": unl_anchor,
        },
        // The trust root both of the above rest on. `enabled: false` is not "healthy" —
        // it means the enclave's derived validator set is ageing with nothing refreshing
        // it, and a 5-of-6 floor spends its whole margin on ONE stale signing key.
        // The replicated log. `diverged: true` means this node's state is not the cluster's: its reads
        // must not be taken as the cluster's.
        "log": log,
        "subsystems": state.subsystems.snapshot(),
        "unl_refresh": {
            "enabled": state.unl_refresh.enabled.load(Ordering::Relaxed),
            "submissions": state.unl_refresh.submissions.load(Ordering::Relaxed),
            "changed_total": state.unl_refresh.changed_total.load(Ordering::Relaxed),
            "failures": state.unl_refresh.failures.load(Ordering::Relaxed),
            "masters_seen": state.unl_refresh.masters_seen.load(Ordering::Relaxed),
        },
    }))
}

// ── Router ──────────────────────────────────────────────────────

pub fn router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin("*".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers(tower_http::cors::Any);

    // Everything that reads or changes trading state. On a node whose replicated state is known not to be
    // the cluster's (diverged from the log, or fenced) these answer 503 instead of that state.
    let trading = Router::new()
        .route("/v1/orders", post(submit_order))
        .route("/v1/orders", get(get_orders))
        .route("/v1/orders", delete(cancel_all_orders))
        .route("/v1/orders/{order_id}", delete(cancel_order))
        .route("/v1/positions/close/{position_id}", post(close_position))
        .route("/v1/account/balance", get(get_balance))
        .route("/v1/account/trades", get(get_user_trade_history))
        .route("/v1/account/funding", get(get_user_funding_history))
        .route("/v1/withdraw", post(withdraw))
        // REQ-20 — POST /v1/deposit-binding. The body carries the binder's
        // PERP_BIND_AUTH_v1 authorisation (crate::bind_auth); the handler checks its
        // shape and forwards exactly the signed fields to the enclave, which supplies
        // the escrow and the time and decides.
        .route("/v1/deposit-binding", post(register_deposit_binding))
        .route("/v1/markets/{market}/orderbook", get(get_orderbook))
        .route("/v1/markets/{market}/ticker", get(get_ticker))
        .route("/v1/markets/{market}/trades", get(get_trades))
        .route("/v1/markets/{market}/funding", get(get_funding))
        .route_layer(axum::middleware::from_fn_with_state(
            state.log_health.clone(),
            refuse_if_state_is_not_the_clusters,
        ));

    Router::new()
        .merge(trading)
        .route("/v1/markets", get(get_markets))
        .route("/v1/openapi.json", get(openapi_spec))
        .route("/v1/attestation/quote", post(attestation_quote))
        .route("/v1/attestation/commitment", get(attestation_commitment))
        .route("/v1/auth/login", post(auth_login))
        .route("/v1/health", get(health))
        .route("/v1/status", get(detailed_status))
        .route("/v1/system/status", get(system_status))
        .layer(axum::middleware::from_fn(auth::auth_middleware))
        // OUTSIDE auth: in log mode an order's authority is its owner's signature (the enclave checks it)
        .layer(axum::middleware::from_fn_with_state(
            state.log_api.clone(),
            crate::log_api::log_mode_gate,
        ))
        .route("/ws", get(ws::ws_handler))
        .layer(cors)
        .with_state(state)
}

/// 503 on every trading route while this node's replicated state is known not to be the cluster's: a
/// diverged or fenced node would otherwise serve balances, positions and a book the cluster does not have.
async fn refuse_if_state_is_not_the_clusters(
    State(health): State<Arc<crate::log_node::LogHealth>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if health.refuses_trading() {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "this node's replicated state is not the cluster's (diverged or fenced); use another node",
        )
        .into_response();
    }
    next.run(request).await
}

/// Serve OpenAPI spec
/// DCAP Remote Attestation — proxy to enclave.
/// Public endpoint (no auth) — anyone can verify the enclave.
/// Returns SGX Quote v3 with Intel ECDSA signature chain.
/// On hardware without DCAP support: returns 503.
async fn attestation_quote(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    // Parse optional user_data from body
    let user_data = if body.is_empty() {
        "0x00".to_string()
    } else {
        match serde_json::from_slice::<serde_json::Value>(&body) {
            Ok(v) => v
                .get("user_data")
                .and_then(|u| u.as_str())
                .unwrap_or("0x00")
                .to_string(),
            Err(_) => "0x00".to_string(),
        }
    };

    // Proxy to enclave attestation-quote endpoint
    let _enclave_url = format!(
        "{}/pool/attestation-quote",
        state
            .perp
            .base_url()
            .replace("/v1", "")
            .replace("/perp", "")
    );

    let client =
        crate::http_helpers::loopback_http_client(std::time::Duration::from_secs(60)).unwrap();

    match client
        .post(format!(
            "{}/v1/pool/attestation-quote",
            state
                .perp
                .base_url()
                .trim_end_matches("/v1")
                .trim_end_matches("/")
        ))
        .json(&serde_json::json!({"user_data": user_data}))
        .send()
        .await
    {
        Ok(resp) => match resp.json::<serde_json::Value>().await {
            Ok(data) => {
                if data.get("status").and_then(|s| s.as_str()) == Some("success") {
                    (StatusCode::OK, Json(data)).into_response()
                } else {
                    (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
                            "status": "error",
                            "message": "DCAP attestation not available on this platform. Use Azure DCsv3 for hardware attestation.",
                            "enclave_response": data
                        }))).into_response()
                }
            }
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "status": "error",
                    "message": format!("Failed to parse enclave response: {}", e)
                })),
            )
                .into_response(),
        },
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "status": "error",
                "message": format!("Failed to reach enclave: {}", e)
            })),
        )
            .into_response(),
    }
}

/// Get latest state commitment info (for on-chain verification).
/// Public endpoint — no auth needed.
async fn attestation_commitment(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let figures = state
        .reserves_figures
        .as_ref()
        .and_then(|c| c.lock().ok().and_then(|g| *g))
        .map(|f| {
            // Checked subtraction: these come from the enclave and the endpoint is
            // public, so a wrap here would publish a fabricated gap. There is no honest
            // number to print if it does not fit, so the field says so instead.
            let rlusd_gap = f.custody_rlusd.checked_sub(f.rlusd_liabilities);
            let xrp_gap = f.custody_xrp.checked_sub(f.xrp_liabilities);
            serde_json::json!({
                "epoch": f.epoch,
                "rlusd_liabilities_fp8": f.rlusd_liabilities,
                "xrp_liabilities_fp8": f.xrp_liabilities,
                "custody_rlusd_fp8": f.custody_rlusd,
                "custody_xrp_fp8": f.custody_xrp,
                "custody_minus_liabilities_rlusd_fp8": rlusd_gap,
                "custody_minus_liabilities_xrp_fp8": xrp_gap,
                "note": "FP8 (1e8 = 1 unit). custody_minus_liabilities is the ceiling on any operational reconciliation of pre-baseline deposits; null means the figure did not fit and nothing honest can be stated.",
                // Every field behind the on-chain snapshotHash (v3), so the hash and the
                // reserves check can be recomputed from this object alone.
                "snapshot": f.snapshot.map(|s| s.to_json()),
                "snapshot_check": "custody_xrp >= xrp_liabilities AND custody_rlusd + surplus_value >= rlusd_liabilities, surplus_value = floor(floor(xrp_surplus * price / 1e8) * haircut / 1e8), xrp_surplus = custody_xrp - xrp_liabilities; price = P, the replicated pin of log batch price_seq, taken at price_time (that batch header's attested-clock time, unix seconds); price 0 = none, then price_seq = price_time = 0 and the surplus counts 0; snapshot_hash = keccak256(\"PERP-RESERVES-SNAP-v3\" || epoch u64 || rlusd_liabilities i64 || xrp_liabilities i64 || custody_rlusd i64 || custody_xrp i64 || leaf_count u32 || excluded_senders_hash 32 || xrp_surplus i64 || price i64 || price_seq u64 || price_time u64 || haircut i64 || surplus_value i64), all big-endian"
            })
        });

    // #131: retargeted Ethereum-Sepolia → Base-Sepolia; V4 → ReservesRegistry.
    //
    // The claim here must track what the system actually proves, in BOTH directions.
    // Until AC-BASE-2″ the custody side was a host-asserted escrow balance, so this
    // endpoint correctly said "not proof-of-reserves". Since the SPV backing gate went
    // live the enclave DERIVES custody itself from a ledger attested by >=80% of the
    // pinned validator UNL — so continuing to call it liabilities-only now UNDERSTATES
    // it. What is still not proven is liability COMPLETENESS; that limit is stated
    // explicitly below rather than left for the reader to infer.
    //
    // The registry address is operator config; it is public (a contract address, not a
    // secret) and the endpoint is useless without it — "how to verify" that omits what
    // to verify against is not a verification path.
    let registry = std::env::var("RESERVES_REGISTRY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    ok(serde_json::json!({
        "network": "base-sepolia",
        "chain_id": crate::commitment::BASE_SEPOLIA_CHAIN_ID,
        "registry": registry,
        "artifact": "proof-of-liabilities (in-TEE, enclave-signed merkle root over sealed state) + SPV-PROVEN custody BASELINE (the XRPL escrow balance the enclave derived itself from a ledger attested by >=80% of the pinned validator UNL; flows since are enclave-tracked - see limits)",
        "description": "ReservesRegistry — periodic, Safe-gated (1-of-1: the Safe's sole owner is the sequencer enclave's own EVM key), monotonic-epoch liabilities root",
        "limits": "Custody is SPV-proven as a BASELINE at one validator-attested ledger - not continuously. Deposits and withdrawals since that ledger are tracked by the enclave's own accounting and are NOT yet independently SPV-proven (per-flow on-chain proofs are a later phase), so the live figure is a proven baseline plus enclave-tracked flows. Re-derive the escrow balance on XRPL for the current on-chain figure. Liabilities are an in-TEE assertion over the enclave's OWN sealed state: a third party can verify that their account is INCLUDED in the published root, not that the root enumerates every liability. The Safe publish gate is 1-of-1 today: the Safe's sole owner is the sequencer enclave's own EVM key, which signs the Safe EIP-712 hash in-enclave, so the gas-paying host key cannot forge a publish. That is key-custody plus a structural publish gate - NOT independent economic validation of the figures, and NOT a second independent signer. A 2-of-3 Safe across the three enclaves is planned (a Safe governance change - add owners, raise the threshold; no contract change) and is gated on full-state replication.",
        "how_to_verify": {
            "1": "Read latestReserves() on the ReservesRegistry (Base-Sepolia)",
            "2": "Verify your account's inclusion via the Q-22 merkle proof against latestRoot",
            "3": "Use /v1/attestation/quote to verify enclave identity (DCAP)",
            "4": "Check the escrow balance on XRPL yourself — the custody figure is the balance the enclave proved against a validator-attested ledger, not a number we assert",
            "5": "Recompute snapshot_hash from last_published_figures.snapshot (layout in snapshot_check) and compare it with latestReserves().snapshotHash; then recompute the reserves check from the same fields"
        },
        /* Q-BND-3: the gap, in numbers.
         *
         * `custody_minus_liabilities` is the ceiling on what an operational
         * reconciliation may legitimately restore — a pre-baseline deposit that was
         * never credited is permanently uncreditable through SPV (the boundary refuses
         * it, correctly, because crediting it would double-count a payment already
         * inside the proven balance), so the remedy is operational and bounded by
         * exactly this number. Stated so that "reconcile no more than the observed gap"
         * is a rule anyone can check rather than one we assert.
         *
         * These are the figures from the last PUBLISHED commitment, not a fresh read:
         * the endpoint must describe what is actually on-chain. A fresher number would
         * invite someone to check it against the registry and find a mismatch we
         * created ourselves. `null` before this process has published once. */
        "last_published_figures": figures,
        "contract_abi": "publishReserves(uint64 epoch, bytes32 root, bytes32 snapshotHash)",
        "basescan": "https://sepolia.basescan.org/",
    })).into_response()
}

async fn openapi_spec() -> impl IntoResponse {
    let spec = serde_json::json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Perp DEX Trading API",
            "description": "Perpetual futures DEX on XRPL with TEE (Intel SGX). Settlement in native XRP on XRPL mainnet.",
            "version": "0.1.0"
        },
        "servers": [
            {"url": "/", "description": "Current server (relative URL)"}
        ],
        "paths": {
            "/v1/orders": {
                "post": {
                    "summary": "Submit order",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/SubmitOrder"},
                                "example": {
                                    "user_id": "rAlice123",
                                    "side": "buy",
                                    "type": "limit",
                                    "price": "0.55000000",
                                    "size": "100.00000000",
                                    "leverage": 5,
                                    "time_in_force": "gtc"
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "Order result with fills"}}
                },
                "get": {
                    "summary": "Get user's open orders",
                    "parameters": [{"name": "user_id", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "List of open orders"}}
                },
                "delete": {
                    "summary": "Cancel all user's orders",
                    "parameters": [{"name": "user_id", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Number cancelled"}}
                }
            },
            "/v1/orders/{order_id}": {
                "delete": {
                    "summary": "Cancel order by ID",
                    "parameters": [{"name": "order_id", "in": "path", "required": true, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "Cancelled order"}}
                }
            },
            "/v1/positions/close/{position_id}": {
                "post": {
                    "summary": "Close a position at current mark price (isolated margin)",
                    "description": "Closes the named open position at the current mark price, realizes PnL, and frees the position's margin. Auth required — caller's X-XRPL-Address must own the position.",
                    "parameters": [{"name": "position_id", "in": "path", "required": true, "schema": {"type": "integer"}}],
                    "responses": {
                        "200": {"description": "Position closed; realized PnL and freed margin returned"},
                        "401": {"description": "Authentication required"},
                        "404": {"description": "Position not found or not owned by caller"},
                        "503": {"description": "Position close temporarily unavailable on this release, or mark price unavailable"}
                    }
                }
            },
            "/v1/account/balance": {
                "get": {
                    "summary": "Get user balance and positions",
                    "parameters": [{"name": "user_id", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Balance, margin, positions, unrealized PnL"}}
                }
            },
            "/v1/markets/{market}/orderbook": {
                "get": {
                    "summary": "Order book depth",
                    "parameters": [
                        {"name": "market", "in": "path", "required": true, "schema": {"type": "string"}, "example": "XRP-USD-PERP"},
                        {"name": "levels", "in": "query", "schema": {"type": "integer", "default": 20}}
                    ],
                    "responses": {"200": {"description": "Bids and asks arrays"}}
                }
            },
            "/v1/markets/{market}/ticker": {
                "get": {
                    "summary": "Best bid/ask/mid price",
                    "parameters": [{"name": "market", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Ticker data"}}
                }
            },
            "/v1/markets/{market}/trades": {
                "get": {
                    "summary": "Recent trades",
                    "parameters": [{"name": "market", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Last 100 trades"}}
                }
            },
            "/v1/markets/{market}/funding": {
                "get": {
                    "summary": "Current funding rate",
                    "parameters": [{"name": "market", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Funding rate, mark price, next funding time"}}
                }
            },
            "/v1/markets": {
                "get": {
                    "summary": "List available markets",
                    "responses": {"200": {"description": "Market details: name, mark price, fees, leverage"}}
                }
            },
            "/v1/attestation/quote": {
                "post": {
                    "summary": "DCAP remote attestation (SGX Quote v3)",
                    "description": "Returns Intel-signed SGX Quote v3. Azure DCsv3 only. Send user_data (hex, up to 64 bytes) as your challenge nonce. The quote's report_data is SHA256(\"xperp/client-attest/v1|\" || user_data zero-padded to 64 bytes) || 32 zero bytes: recompute it to check the quote answers your challenge.",
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"user_data": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "SGX Quote hex"}, "503": {"description": "DCAP not available"}}
                }
            },
            "/v1/attestation/commitment": {
                "get": {
                    "summary": "On-chain reserves commitment info (Base-Sepolia)",
                    "description": "Where and how to verify the published commitment: the ReservesRegistry address, the ABI, and what the artifact does and does NOT prove. Custody is SPV-proven against XRPL; liabilities are an in-TEE assertion you can check your own inclusion in.",
                    "responses": {"200": {"description": "ReservesRegistry address + verification path + stated limits"}}
                }
            },
            "/ws": {
                "get": {
                    "summary": "WebSocket — real-time market data + per-user events",
                    "description": "Upgrade to WebSocket. On connect, subscribed by default to public channels {trades, orderbook, ticker, liquidations}. Send control frames to adjust: {\"action\":\"subscribe|unsubscribe|set\",\"channels\":[...]} where channels may include \"user:<xrpl_address>\" for per-user Fill, OrderUpdate, PositionChanged and Liquidation events. {\"action\":\"ping\"} returns {\"type\":\"pong\"}. Every control frame is ACKed with {\"type\":\"subscribed\",\"channels\":[...]}. Event types: trade, orderbook, ticker, liquidation, fill, order_update, position_changed. No auth required (all data is public). See docs/frontend-api-guide.md for full event schemas.",
                    "responses": {"101": {"description": "Switching Protocols — WebSocket upgrade"}}
                }
            }
        },
        "components": {
            "schemas": {
                "SubmitOrder": {
                    "type": "object",
                    "required": ["user_id", "side", "size"],
                    "properties": {
                        "user_id": {"type": "string", "description": "XRPL r-address or any unique ID"},
                        "side": {"type": "string", "enum": ["buy", "sell", "long", "short"]},
                        "type": {"type": "string", "enum": ["limit", "market"], "default": "limit"},
                        "price": {"type": "string", "description": "FP8 price (required for limit)", "example": "0.55000000"},
                        "size": {"type": "string", "description": "FP8 size in XRP", "example": "100.00000000"},
                        "leverage": {"type": "integer", "default": 1, "minimum": 1, "maximum": 20},
                        "time_in_force": {"type": "string", "enum": ["gtc", "ioc", "fok"], "default": "gtc"},
                        "reduce_only": {"type": "boolean", "default": false, "description": "Not supported yet: true is rejected with 400"},
                        "client_order_id": {"type": "string", "description": "Optional user-defined ID"}
                    }
                }
            }
        }
    });
    (StatusCode::OK, Json(spec))
}

// ── Handlers ────────────────────────────────────────────────────

/* REQ-20 — POST /v1/deposit-binding handler.
 *
 * Body: the binder's PERP_BIND_AUTH_v1 authorisation (crate::bind_auth, docs/frontend-api-guide.md §4a):
 *   {
 *     "sender_addr":   "rXXX",          // the probe's sender (classic address), as signed
 *     "dest_tag":      42,              // the probe's DestinationTag, as signed
 *     "probe_tx_hash": "ABCDEF...32B",  // the probe's tx hash (hex), as signed
 *     "expiry":        800000000,       // ripple-epoch seconds, as signed
 *     "pubkey":        "02.../ED...",   // 33 bytes hex
 *     "sig":           "3045..."        // DER (8..72 bytes) or ed25519 (64), hex
 *     "user_id":       "rXXX"           // optional; must be the key's own address
 *   }
 * The binder is the key's address. The orchestrator checks shape only; the enclave rebuilds the
 * statement from its own escrow and the proven probe, checks the expiry against its attested clock,
 * verifies the signature and returns the DB_* outcome in `result_code` (passed through verbatim). */
async fn register_deposit_binding(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let req = match crate::bind_auth::parse_request(&body) {
        Ok(r) => r,
        Err(m) => return err(StatusCode::BAD_REQUEST, &m).into_response(),
    };
    let probe_hex = hex::encode(req.probe_tx_hash);

    match state.perp.register_deposit_binding(&req).await {
        Ok(v) => {
            // REQ-20-impl R2 commit 3 — on DB_OK (result_code 0), mirror
            // the binding into PG for operator dashboards / audit cross-
            // check. DB_IDEMPOTENT_OK (1) skips the write (ON CONFLICT
            // would handle it but skipping avoids the round-trip). Any
            // negative result_code means the enclave rejected — no
            // mirror write.
            if let Some(0) = v.get("result_code").and_then(|x| x.as_i64()) {
                if let Some(db) = &state.db {
                    // O-R2-2 (RESP PR #22 Info nit): pair «enclave succeeded»
                    // with any «schema-version anomaly» so an operator can
                    // investigate before the row pollutes downstream queries.
                    // Missing bound_at_ms on a DB_OK response means the enclave
                    // returned success but its response schema deviated from
                    // what we wrote against in R1. We still mirror the row
                    // (the binding IS registered enclave-side), but flag it.
                    let bound_at_ms_field = v.get("bound_at_ms").and_then(|x| x.as_u64());
                    let bound_at_ms = match bound_at_ms_field {
                        Some(v) if v > 0 => v,
                        _ => {
                            warn!(
                                user_id = %req.user_id,
                                sender_addr = %req.sender_addr,
                                dest_tag = req.dest_tag,
                                "enclave DB_OK but bound_at_ms missing/zero — possible response-schema drift; mirroring row with bound_at_ms=0"
                            );
                            0
                        }
                    };
                    db.insert_deposit_binding(
                        &req.user_id,
                        &req.sender_addr,
                        req.dest_tag,
                        bound_at_ms,
                        &probe_hex,
                    )
                    .await;
                }
            }
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, &e.to_string()).into_response(),
    }
}

async fn submit_order(
    State(state): State<Arc<AppState>>,
    binding_ext: Option<axum::extract::Extension<crate::auth::OrderSignatureBinding>>,
    Json(req): Json<SubmitOrderRequest>,
) -> impl IntoResponse {
    let signature_binding = binding_ext.map(|e| e.0);
    if !state.is_sequencer.load(Ordering::Relaxed) {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "this node is not the sequencer",
        )
        .into_response();
    }

    let side = match parse_side(&req.side) {
        Ok(s) => s,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e).into_response(),
    };
    let order_type = match parse_order_type(&req.order_type) {
        Ok(t) => t,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e).into_response(),
    };
    let tif = match parse_tif(&req.time_in_force) {
        Ok(t) => t,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e).into_response(),
    };

    let price = match order_type {
        OrderType::Market => FP8::ZERO,
        OrderType::Limit => match req.price.as_deref() {
            Some(p) => match p.parse::<FP8>() {
                Ok(fp) => fp,
                Err(_) => return err(StatusCode::BAD_REQUEST, "invalid price").into_response(),
            },
            None => {
                return err(StatusCode::BAD_REQUEST, "limit order requires price").into_response()
            }
        },
    };

    let size = match req.size.parse::<FP8>() {
        Ok(fp) if fp.raw() > 0 => fp,
        _ => return err(StatusCode::BAD_REQUEST, "invalid or non-positive size").into_response(),
    };

    // Validate leverage (1-20)
    if req.leverage < 1 || req.leverage > 20 {
        return err(StatusCode::BAD_REQUEST, "leverage must be 1-20").into_response();
    }

    if let Some(why) = unsupported_order_flag(&req) {
        return err(StatusCode::BAD_REQUEST, why).into_response();
    }

    // AUDIT Q6 (2026-09-25): an order may not enter the matchable book without a per-order
    // signature a validator can verify for itself. A Bearer session token is a credential
    // the SERVER holds, so an order placed with one is indistinguishable from an order the
    // sequencer manufactured — and a manufactured counter-order fills a genuine user's
    // order at a chosen price, degrading every fill it touches rather than only itself.
    // Owner's ruling (2026-09-25): sign every order. Scope-bounded session-key delegation
    // stays on the table as a later ergonomics fix; a plain session token does not.
    let Some(binding) = signature_binding.clone() else {
        return err(
            StatusCode::UNAUTHORIZED,
            "orders require a per-order XRPL signature (X-XRPL-Address / -PublicKey / \
             -Signature / -Timestamp); a session token authenticates you to this server \
             but cannot prove to any other node that you placed this order",
        )
        .into_response();
    };

    match state
        .engine
        .submit_order(
            crate::trading::OrderAuthorization::ClientSigned(Box::new(binding)),
            req.user_id,
            side,
            order_type,
            price,
            size,
            req.leverage,
            tif,
            req.reduce_only,
            req.client_order_id,
        )
        .await
    {
        Ok(result) => {
            // Record trades in PostgreSQL (fire-and-forget)
            if let Some(db) = &state.db {
                for t in &result.trades {
                    db.insert_trade(
                        t.trade_id,
                        "XRP-USD-PERP",
                        t.maker_order_id,
                        t.taker_order_id,
                        &t.maker_user_id,
                        &t.taker_user_id,
                        t.price,
                        t.size,
                        &format!("{}", t.taker_side),
                        t.timestamp_ms,
                    )
                    .await;
                }
            }

            // Broadcast trade events via WebSocket
            for t in &result.trades {
                let _ = state.ws_tx.send(WsEvent::Trade {
                    trade_id: t.trade_id,
                    price: t.price.to_string(),
                    size: t.size.to_string(),
                    taker_side: format!("{}", t.taker_side),
                    maker_user_id: t.maker_user_id.clone(),
                    taker_user_id: t.taker_user_id.clone(),
                    timestamp_ms: t.timestamp_ms,
                });

                // Per-side Fill events (user-specific)
                // Taker's side matches taker_side; maker is the opposite.
                let taker_side_str = format!("{}", t.taker_side);
                let maker_side_str = match t.taker_side {
                    Side::Long => "short",
                    Side::Short => "long",
                }
                .to_string();
                let _ = state.ws_tx.send(WsEvent::Fill {
                    user_id: t.taker_user_id.clone(),
                    order_id: t.taker_order_id,
                    trade_id: t.trade_id,
                    side: taker_side_str,
                    role: "taker".into(),
                    price: t.price.to_string(),
                    size: t.size.to_string(),
                    timestamp_ms: t.timestamp_ms,
                });
                let _ = state.ws_tx.send(WsEvent::Fill {
                    user_id: t.maker_user_id.clone(),
                    order_id: t.maker_order_id,
                    trade_id: t.trade_id,
                    side: maker_side_str,
                    role: "maker".into(),
                    price: t.price.to_string(),
                    size: t.size.to_string(),
                    timestamp_ms: t.timestamp_ms,
                });

                // Position changed hints — clients re-fetch /v1/account/positions
                let _ = state.ws_tx.send(WsEvent::PositionChanged {
                    user_id: t.taker_user_id.clone(),
                    reason: "fill".into(),
                });
                let _ = state.ws_tx.send(WsEvent::PositionChanged {
                    user_id: t.maker_user_id.clone(),
                    reason: "fill".into(),
                });
            }
            // Broadcast orderbook snapshot after trade
            if !result.trades.is_empty() {
                let (bids, asks) = state.engine.depth(20).await;
                let _ = state.ws_tx.send(WsEvent::Orderbook {
                    bids: bids
                        .iter()
                        .map(|(p, s)| [p.to_string(), s.to_string()])
                        .collect(),
                    asks: asks
                        .iter()
                        .map(|(p, s)| [p.to_string(), s.to_string()])
                        .collect(),
                });
            }

            // Taker order lifecycle update
            let _ = state.ws_tx.send(WsEvent::OrderUpdate {
                user_id: result.order.user_id.clone(),
                order_id: result.order.id,
                status: format!("{:?}", result.order.status).to_lowercase(),
                filled: result.order.filled.to_string(),
                remaining: result.order.remaining().to_string(),
                client_order_id: result.order.client_order_id.clone(),
            });

            // STP cancellations: emit OrderUpdate for each maker order whose
            // remaining size was reduced (or fully cancelled) by self-trade prevention.
            for (maker, _cross) in &result.stp_cancelled {
                let _ = state.ws_tx.send(WsEvent::OrderUpdate {
                    user_id: maker.user_id.clone(),
                    order_id: maker.id,
                    status: format!("{:?}", maker.status).to_lowercase(),
                    filled: maker.filled.to_string(),
                    remaining: maker.remaining().to_string(),
                    client_order_id: maker.client_order_id.clone(),
                });
            }

            // C5.1: persist resting-order changes to PG for failover recovery.
            // O-H4: the first insert requires a signature binding so the
            // row can be re-verified on failover reload. Fill updates for
            // already-persisted makers only touch `filled` — they never
            // overwrite the original binding, so they don't need one.
            if let Some(db) = &state.db {
                if result.order.status == crate::orderbook::OrderStatus::Open
                    && result.order.remaining().raw() > 0
                {
                    match &signature_binding {
                        Some(b) => db.insert_resting_order(&result.order, b).await,
                        None => {
                            warn!(
                                order_id = result.order.id,
                                user = %result.order.user_id,
                                "resting order not persisted: no signature binding (session-token submission); order works in memory but is lost on failover"
                            );
                        }
                    }
                }
                // Maker orders that were fully filled get removed from book.
                for t in &result.trades {
                    match state.engine.get_order(t.maker_order_id).await {
                        Some(maker) => db.update_resting_order_filled(maker.id, maker.filled).await,
                        None => db.delete_resting_order(t.maker_order_id).await,
                    }
                }
                // STP-cancelled maker orders: delete (fully cancelled) or update filled (partial).
                for (maker, _cross) in &result.stp_cancelled {
                    if maker.status == crate::orderbook::OrderStatus::Cancelled {
                        db.delete_resting_order(maker.id).await;
                    } else {
                        db.update_resting_order_filled(maker.id, maker.filled).await;
                    }
                }
            }

            let trades_json: Vec<serde_json::Value> = result
                .trades
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "trade_id": t.trade_id,
                        "price": t.price.to_string(),
                        "size": t.size.to_string(),
                        "maker_user_id": t.maker_user_id,
                        "taker_user_id": t.taker_user_id,
                        "taker_side": format!("{}", t.taker_side),
                    })
                })
                .collect();

            let stp_cancelled_json: Vec<serde_json::Value> = result
                .stp_cancelled
                .iter()
                .map(|(maker, cross)| {
                    serde_json::json!({
                        "order_id": maker.id,
                        "status": format!("{:?}", maker.status).to_lowercase(),
                        "filled": maker.filled.to_string(),
                        "remaining": maker.remaining().to_string(),
                        "cancelled_size": FP8(*cross).to_string(),
                    })
                })
                .collect();

            ok(serde_json::json!({
                "order_id": result.order.id,
                "order_status": format!("{:?}", result.order.status),
                "filled": result.order.filled.to_string(),
                "remaining": result.order.remaining().to_string(),
                "trades": trades_json,
                "failed_fills": result.failed_fills.len(),
                "stp_cancelled": stp_cancelled_json,
            }))
            .into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            // Business rejections (e.g. insufficient margin) are client errors,
            // not server faults — return 400 so the caller sees a clean reason
            // instead of a 500 (#114).
            if msg.contains("insufficient margin") {
                err(StatusCode::BAD_REQUEST, &msg).into_response()
            } else {
                error!("submit_order error: {:#}", e);
                err(StatusCode::INTERNAL_SERVER_ERROR, &msg).into_response()
            }
        }
    }
}

async fn cancel_order(
    State(state): State<Arc<AppState>>,
    Path(order_id): Path<u64>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    // Check ownership BEFORE removing from orderbook (fixes TOCTOU from audit)
    if let Some(user) = request.extensions().get::<auth::AuthenticatedUser>() {
        if let Some(owner) = state.engine.order_owner(order_id).await {
            if owner != user.xrpl_address {
                return err(StatusCode::FORBIDDEN, "cannot cancel another user's order")
                    .into_response();
            }
        }
    }

    match state.engine.cancel_order(order_id).await {
        Ok(order) => {
            // Broadcast order lifecycle update
            let _ = state.ws_tx.send(WsEvent::OrderUpdate {
                user_id: order.user_id.clone(),
                order_id: order.id,
                status: format!("{:?}", order.status).to_lowercase(),
                filled: order.filled.to_string(),
                remaining: order.remaining().to_string(),
                client_order_id: order.client_order_id.clone(),
            });
            // C5.1: remove from persisted resting orders
            if let Some(db) = &state.db {
                db.delete_resting_order(order.id).await;
            }
            ok(serde_json::json!({
                "order_id": order.id,
                "status": format!("{:?}", order.status),
            }))
            .into_response()
        }
        Err(e) => err(StatusCode::NOT_FOUND, &e.to_string()).into_response(),
    }
}

async fn cancel_all_orders(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UserIdQuery>,
) -> impl IntoResponse {
    let user_id = match params.user_id {
        Some(id) => id,
        None => {
            return err(StatusCode::BAD_REQUEST, "user_id query param required").into_response()
        }
    };
    let cancelled = state.engine.cancel_all(&user_id).await;
    // Broadcast order lifecycle updates for each cancelled order
    for order in &cancelled {
        let _ = state.ws_tx.send(WsEvent::OrderUpdate {
            user_id: order.user_id.clone(),
            order_id: order.id,
            status: format!("{:?}", order.status).to_lowercase(),
            filled: order.filled.to_string(),
            remaining: order.remaining().to_string(),
            client_order_id: order.client_order_id.clone(),
        });
        // C5.1: remove from persisted resting orders
        if let Some(db) = &state.db {
            db.delete_resting_order(order.id).await;
        }
    }
    ok(serde_json::json!({
        "cancelled": cancelled.len(),
    }))
    .into_response()
}

/// Position close is temporarily unavailable on this release (see the notice on the endpoint).
/// Kept as a constant rather than deleted so the handler below stays compiled and tested.
const POSITION_CLOSE_ENABLED: bool = false;
const POSITION_CLOSE_UNAVAILABLE: &str =
    "position close is temporarily unavailable; it returns in the next release";

fn position_close_gate() -> Option<&'static str> {
    (!POSITION_CLOSE_ENABLED).then_some(POSITION_CLOSE_UNAVAILABLE)
}

/// Order flags this release accepts on the wire but does not support. Refused up front
/// instead of being stored and ignored.
fn unsupported_order_flag(req: &SubmitOrderRequest) -> Option<&'static str> {
    if req.reduce_only {
        return Some("reduce_only is not supported yet; submit the order without it");
    }
    None
}

/// Close a position by routing a reduce_only IOC order through the CLOB.
/// This ensures price discovery happens on the order book, not at mark price.
async fn close_position(
    State(state): State<Arc<AppState>>,
    Path(position_id): Path<u64>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    if let Some(why) = position_close_gate() {
        return err(StatusCode::SERVICE_UNAVAILABLE, why).into_response();
    }
    let caller = match request.extensions().get::<auth::AuthenticatedUser>() {
        Some(u) => u.xrpl_address.clone(),
        None => return err(StatusCode::UNAUTHORIZED, "authentication required").into_response(),
    };
    // AUDIT Q6: a close is a matchable order, so it needs the same per-order signature as
    // an open. Gating only the open side would leave the manufactured-order hole wide on
    // the other half of the book.
    let Some(close_binding) = request
        .extensions()
        .get::<auth::OrderSignatureBinding>()
        .cloned()
    else {
        return err(
            StatusCode::UNAUTHORIZED,
            "closing a position requires a per-order XRPL signature; a session token \
             authenticates you to this server but cannot prove to any other node that \
             you asked for this close",
        )
        .into_response();
    };

    let balance = match state.perp.get_balance(&caller).await {
        Ok(v) => v,
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to query balance: {e}"),
            )
            .into_response();
        }
    };

    // Find the position and extract side + size for the opposite-side close order.
    let position = balance["data"]["positions"].as_array().and_then(|arr| {
        arr.iter()
            .find(|p| p.get("position_id").and_then(|v| v.as_u64()) == Some(position_id))
    });
    let position = match position {
        Some(p) => p,
        None => {
            return err(
                StatusCode::NOT_FOUND,
                "position not found or not owned by caller",
            )
            .into_response();
        }
    };

    // O-M3: explicit ownership assertion as defense-in-depth against an
    // enclave bug that leaks another user's position into this caller's
    // balance response. The query is already keyed on `caller`, so this
    // should never trip — it becomes a 403 tripwire on the day it does.
    if let Some(pos_user) = position.get("user_id").and_then(|v| v.as_str()) {
        if pos_user != caller {
            error!(
                caller = %caller,
                position_user = %pos_user,
                position_id,
                "O-M3 tripwire: enclave returned position owned by a different user"
            );
            return err(StatusCode::FORBIDDEN, "position ownership mismatch").into_response();
        }
    }

    let pos_side = position["side"].as_str().unwrap_or("long");
    let pos_size_str = position["size"].as_str().unwrap_or("0");
    let pos_size = match pos_size_str.parse::<FP8>() {
        Ok(s) if s.raw() > 0 => s,
        _ => return err(StatusCode::BAD_REQUEST, "invalid position size").into_response(),
    };

    // Close long → sell (short IOC), close short → buy (long IOC)
    let close_side = match pos_side {
        "long" => Side::Short,
        _ => Side::Long,
    };

    match state
        .engine
        .submit_close_order(
            crate::trading::OrderAuthorization::ClientSigned(Box::new(close_binding)),
            caller.clone(),
            close_side,
            pos_size,
            1, // leverage irrelevant for close
            position_id as u32,
        )
        .await
    {
        Ok(result) => {
            if result.trades.is_empty() {
                return err(
                    StatusCode::CONFLICT,
                    "no liquidity to close position — place a limit reduce_only order instead",
                )
                .into_response();
            }

            // Record trades in PG
            if let Some(db) = &state.db {
                for t in &result.trades {
                    db.insert_trade(
                        t.trade_id,
                        "XRP-USD-PERP",
                        t.maker_order_id,
                        t.taker_order_id,
                        &t.maker_user_id,
                        &t.taker_user_id,
                        t.price,
                        t.size,
                        &format!("{}", t.taker_side),
                        t.timestamp_ms,
                    )
                    .await;
                }
            }

            // Notify via WebSocket
            let _ = state.ws_tx.send(WsEvent::PositionChanged {
                user_id: caller.clone(),
                reason: "close".into(),
            });

            let resp = serde_json::json!({
                "status": "success",
                "position_id": position_id,
                "trades": result.trades.len(),
                "fill_price": result.trades.first().map(|t| t.price.to_string()),
            });
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => {
            error!("close_position via CLOB error: {:#}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()).into_response()
        }
    }
}

async fn get_orders(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UserIdQuery>,
) -> impl IntoResponse {
    let user_id = match params.user_id {
        Some(id) => id,
        None => {
            return err(StatusCode::BAD_REQUEST, "user_id query param required").into_response()
        }
    };
    let orders = state.engine.user_orders(&user_id).await;
    let orders_json: Vec<serde_json::Value> = orders
        .iter()
        .map(|o| {
            serde_json::json!({
                "order_id": o.id,
                "side": format!("{}", o.side),
                "type": format!("{:?}", o.order_type),
                "price": o.price.to_string(),
                "size": o.size.to_string(),
                "filled": o.filled.to_string(),
                "remaining": o.remaining().to_string(),
                "status": format!("{:?}", o.status),
            })
        })
        .collect();
    ok(serde_json::json!({ "orders": orders_json })).into_response()
}

async fn get_balance(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<crate::auth::AuthenticatedUser>,
    Query(params): Query<UserIdQuery>,
) -> impl IntoResponse {
    let user_id = match params.user_id {
        Some(id) => id,
        None => {
            return err(StatusCode::BAD_REQUEST, "user_id query param required").into_response()
        }
    };
    // O-L2: cap probes-per-caller to bound the timing channel left
    // by the zero-balance fallback. The fallback is intentional
    // (see SECURITY-REAUDIT-4 O-L2 — privacy-preserving), but a
    // brute-force probe at thousands of qps could still drain the
    // channel given enough time. Rate-limit per authenticated
    // address: same shape as the X-C1 P2P rate limit.
    if !balance_rate_limiter().check_and_record(&caller.xrpl_address) {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "balance probe rate exceeded — try again in a few seconds",
        )
        .into_response();
    }
    match state.perp.get_balance(&user_id).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(_) => {
            // Enclave returns 500 for unknown users — return zero balance instead
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "success",
                    "data": {
                        "margin_balance": "0.00000000",
                        "available_margin": "0.00000000",
                        "used_margin": "0.00000000",
                        "unrealized_pnl": "0.00000000",
                        "positions": []
                    }
                })),
            )
                .into_response()
        }
    }
}

async fn get_user_trade_history(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UserIdQuery>,
) -> impl IntoResponse {
    let user_id = match params.user_id {
        Some(id) => id,
        None => {
            return err(StatusCode::BAD_REQUEST, "user_id query param required").into_response()
        }
    };
    match &state.db {
        Some(db) => {
            let trades = db.get_user_trades(&user_id, 100).await;
            ok(serde_json::json!({ "trades": trades })).into_response()
        }
        None => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "trade history not available (no database)",
        )
        .into_response(),
    }
}

async fn get_user_funding_history(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UserIdQuery>,
) -> impl IntoResponse {
    let user_id = match params.user_id {
        Some(id) => id,
        None => {
            return err(StatusCode::BAD_REQUEST, "user_id query param required").into_response()
        }
    };
    match &state.db {
        Some(db) => {
            let payments = db.get_user_funding(&user_id, 100).await;
            ok(serde_json::json!({ "payments": payments })).into_response()
        }
        None => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "funding history not available (no database)",
        )
        .into_response(),
    }
}

async fn get_orderbook(
    State(state): State<Arc<AppState>>,
    Path(_market): Path<String>,
    Query(params): Query<DepthQuery>,
) -> impl IntoResponse {
    if let Some(resp) = require_sequencer_read(&state) {
        return resp;
    }
    let levels = params.levels.unwrap_or(20).min(100); // cap at 100
    let (bids, asks) = state.engine.depth(levels).await;

    let bids_json: Vec<[String; 2]> = bids
        .iter()
        .map(|(p, s)| [p.to_string(), s.to_string()])
        .collect();
    let asks_json: Vec<[String; 2]> = asks
        .iter()
        .map(|(p, s)| [p.to_string(), s.to_string()])
        .collect();

    ok(serde_json::json!({
        "bids": bids_json,
        "asks": asks_json,
    }))
    .into_response()
}

async fn get_ticker(
    State(state): State<Arc<AppState>>,
    Path(_market): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_sequencer_read(&state) {
        return resp;
    }
    let (bid, ask, mid) = state.engine.ticker().await;
    ok(serde_json::json!({
        "best_bid": bid.map(|p| p.to_string()),
        "best_ask": ask.map(|p| p.to_string()),
        "mid_price": mid.map(|p| p.to_string()),
    }))
    .into_response()
}

async fn get_trades(
    State(state): State<Arc<AppState>>,
    Path(_market): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_sequencer_read(&state) {
        return resp;
    }
    let trades = state.engine.recent_trades().await;
    let trades_json: Vec<serde_json::Value> = trades
        .iter()
        .rev()
        .take(100)
        .map(|t| {
            serde_json::json!({
                "trade_id": t.trade_id,
                "price": t.price.to_string(),
                "size": t.size.to_string(),
                "taker_side": format!("{}", t.taker_side),
                "timestamp_ms": t.timestamp_ms,
            })
        })
        .collect();
    ok(serde_json::json!({ "trades": trades_json })).into_response()
}

async fn get_funding(
    State(state): State<Arc<AppState>>,
    Path(_market): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_sequencer_read(&state) {
        return resp;
    }
    let rate_raw = state.funding_rate.load(Ordering::Relaxed);
    let mark_raw = state.mark_price.load(Ordering::Relaxed);
    let last_ts = state.last_funding_time.load(Ordering::Relaxed);

    ok(serde_json::json!({
        "funding_rate": FP8(rate_raw).to_string(),
        "mark_price": FP8(mark_raw).to_string(),
        "next_funding_time": last_ts + 8 * 3600,
        "interval_hours": 8,
    }))
    .into_response()
}

async fn withdraw(
    State(state): State<Arc<AppState>>,
    Json(req): Json<crate::withdrawal::WithdrawRequest>,
) -> impl IntoResponse {
    // Validate XRPL destination address format
    if !req.destination.starts_with('r') || req.destination.len() < 25 || req.destination.len() > 35
    {
        return err(StatusCode::BAD_REQUEST, "invalid XRPL destination address").into_response();
    }
    // The account's own authorisation of exactly this withdrawal is required: every enclave that
    // signs the Payment verifies it (docs/withdrawal-authorization-v1.md).
    match &req.auth {
        None => {
            return err(
                StatusCode::BAD_REQUEST,
                "withdrawal authorisation required: user_pubkey, user_sig, auth_nonce, max_ledger",
            )
            .into_response()
        }
        Some(a) => {
            if let Err(e) = a.validate_shape() {
                return err(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid withdrawal authorisation: {e:#}"),
                )
                .into_response();
            }
        }
    }

    let signers = match &state.signers_config {
        Some(cfg) => cfg.clone(),
        None => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "multisig signers not configured (--signers-config required for withdrawals)",
            )
            .into_response();
        }
    };

    match crate::withdrawal::process_withdrawal(
        &state.perp,
        &state.xrpl_url,
        &state.escrow_address,
        &signers,
        &req,
        state.signing_tx.as_ref(),
        state.withdrawal_journal.as_ref(),
    )
    .await
    {
        Ok(result) => {
            let code = if result.status == "success" {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (code, Json(serde_json::to_value(result).unwrap())).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()).into_response(),
    }
}

/// POST /v1/auth/login — sign once, get a session token valid for 30 minutes.
/// Requires the same 4 XRPL auth headers. Returns a Bearer token for subsequent requests.
async fn auth_login(headers: axum::http::HeaderMap) -> impl IntoResponse {
    // The login endpoint is exempt from the middleware, so we verify manually here.
    let body_bytes = b"";
    let uri = "/v1/auth/login";
    match auth::verify_request(&headers, "POST", body_bytes, uri) {
        Ok(user) => {
            let token = auth::session_store()
                .create(user.xrpl_address.clone())
                .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "success",
                    "token": token,
                    "expires_in": 1800,
                    "address": user.xrpl_address,
                })),
            )
                .into_response()
        }
        Err(msg) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "status": "error",
                "message": msg,
            })),
        )
            .into_response(),
    }
}

async fn get_markets(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if let Some(resp) = require_sequencer_read(&state) {
        return resp;
    }
    let mark_raw = state.mark_price.load(Ordering::Relaxed);
    let (bid, ask, _) = state.engine.ticker().await;

    ok(serde_json::json!({
        "markets": [{
            "market": "XRP-USD-PERP",
            "base": "XRP",
            "quote": "USD",
            "mark_price": FP8(mark_raw).to_string(),
            "best_bid": bid.map(|p| p.to_string()),
            "best_ask": ask.map(|p| p.to_string()),
            "max_leverage": 20,
            "maintenance_margin": "0.00500000",
            "taker_fee": "0.00050000",
            "funding_interval_hours": 8,
            "status": "active",
            "mark_bound": state.mark_clamp.to_json(),
        }]
    }))
    .into_response()
}

#[cfg(test)]
mod attestation_gap_tests {
    use crate::reserves_publisher::ReservesFigures;

    /// The gap is computed with checked_sub because the endpoint is PUBLIC and the
    /// operands come from the enclave. A wrap would publish a fabricated ceiling for
    /// operational reconciliation — the one number an operator is supposed to be able
    /// to bound their actions by.
    fn gap(f: &ReservesFigures) -> (Option<i64>, Option<i64>) {
        (
            f.custody_rlusd.checked_sub(f.rlusd_liabilities),
            f.custody_xrp.checked_sub(f.xrp_liabilities),
        )
    }

    #[test]
    fn ordinary_gap_is_the_difference() {
        // The live cluster's actual figures: 101.951976 XRP proven against 100.0 owed.
        let f = ReservesFigures {
            rlusd_liabilities: 0,
            xrp_liabilities: 10_000_000_000,
            custody_rlusd: 0,
            custody_xrp: 10_195_197_600,
            epoch: 7,
            snapshot: None,
        };
        assert_eq!(gap(&f), (Some(0), Some(195_197_600)));
    }

    #[test]
    fn a_shortfall_is_reported_as_negative_not_hidden() {
        // Under-custody is exactly what an operator needs to see. Clamping it at zero
        // would turn the most important case into the least visible one.
        let f = ReservesFigures {
            rlusd_liabilities: 500,
            xrp_liabilities: 0,
            custody_rlusd: 200,
            custody_xrp: 0,
            epoch: 1,
            snapshot: None,
        };
        assert_eq!(gap(&f).0, Some(-300));
    }

    #[test]
    fn an_unrepresentable_gap_is_null_rather_than_wrapped() {
        // Corrupt figures must not produce a plausible-looking number. `None` renders as
        // JSON null, which is checkable; a wrapped i64 is a lie with a straight face.
        let f = ReservesFigures {
            rlusd_liabilities: i64::MIN,
            xrp_liabilities: 0,
            custody_rlusd: 1,
            custody_xrp: 0,
            epoch: 1,
            snapshot: None,
        };
        assert_eq!(gap(&f).0, None);
    }
}

#[cfg(test)]
mod interim_gate_tests {
    use super::*;

    fn order(reduce_only: bool) -> SubmitOrderRequest {
        serde_json::from_value(serde_json::json!({
            "user_id": "rTest", "side": "buy", "type": "limit", "price": "1.0",
            "size": "1.0", "leverage": 2, "reduce_only": reduce_only
        }))
        .unwrap()
    }

    #[test]
    fn reduce_only_order_is_refused() {
        assert!(unsupported_order_flag(&order(true)).is_some());
    }

    #[test]
    fn plain_order_passes_the_flag_check() {
        assert!(unsupported_order_flag(&order(false)).is_none());
    }

    #[test]
    fn position_close_is_gated_off() {
        assert!(position_close_gate().is_some());
    }
}

#[cfg(test)]
mod state_gate_tests {
    use super::*;
    use crate::log_node::LogHealth;

    async fn serve(health: Arc<LogHealth>) -> String {
        let app = Router::new()
            .route("/v1/account/balance", get(|| async { "balance" }))
            .route_layer(axum::middleware::from_fn_with_state(
                health,
                refuse_if_state_is_not_the_clusters,
            ))
            .route("/v1/system/status", get(|| async { "status" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    async fn get_code(url: String) -> u16 {
        reqwest::get(url).await.unwrap().status().as_u16()
    }

    #[tokio::test]
    async fn a_diverged_node_refuses_trading_reads_but_still_reports_status() {
        let health = Arc::new(LogHealth::new("follow"));
        let base = serve(health.clone()).await;
        assert_eq!(get_code(format!("{base}/v1/account/balance")).await, 200);
        health.update(|s| {
            s.halted = Some(crate::log_client::rc::DIVERGED);
            s.diverged = true;
        });
        let r = reqwest::get(format!("{base}/v1/account/balance"))
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 503);
        assert!(r.text().await.unwrap().contains("not the cluster's"));
        assert_eq!(get_code(format!("{base}/v1/system/status")).await, 200);
    }

    #[tokio::test]
    async fn a_fenced_node_refuses_trading_too() {
        let health = Arc::new(LogHealth::new("follow"));
        health.update(|s| s.halted = Some(crate::log_client::rc::FENCED));
        let base = serve(health).await;
        assert_eq!(get_code(format!("{base}/v1/account/balance")).await, 503);
    }
}

#[cfg(test)]
mod status_anchor_tests {
    use super::*;
    use crate::attested_clock::ClockHealth;
    use crate::log_node::LogHealth;
    use serde_json::json;

    fn clock(attested: u64, legacy_pin: u64, chain_reset: bool) -> ClockHealth {
        let c = ClockHealth::default();
        c.attested_ledger_seq.store(attested, Ordering::Relaxed);
        c.unl_pinned_ledger_seq.store(legacy_pin, Ordering::Relaxed);
        c.chain_reset.store(chain_reset, Ordering::Relaxed);
        c
    }

    fn section(pin: u64) -> crate::unl_e2::Section {
        crate::unl_e2::Section {
            unl_epoch: 4,
            digest: [0; 32],
            pinned_ledger_seq: pin,
            quorum_num: 5,
            quorum_den: 6,
            proven_ledger: pin,
        }
    }

    fn body(c: &ClockHealth, h: &LogHealth) -> (serde_json::Value, serde_json::Value) {
        let (u, l) = status_anchors(c, h.snapshot());
        (u, serde_json::to_value(l).unwrap())
    }

    /// Pre-log mode: the legacy record is the deposit gate and is reported exactly as before, and the
    /// log section carries no trust anchor.
    #[test]
    fn legacy_mode_reports_the_legacy_record_unchanged() {
        let h = LogHealth::new("legacy");
        for (attested, pin, reset, st, gap) in [
            (355_726 + 1_000, 355_726, false, "fresh", 1_000),
            (355_726 + 15_001, 355_726, false, "due", 15_001),
            (355_726 + 20_001, 355_726, false, "expired", 20_001),
            (355_726 + 20_001, 355_726, true, "chain_reset", 20_001),
            (0, 355_726, false, "unknown", 0),
        ] {
            let (u, l) = body(&clock(attested, pin, reset), &h);
            assert_eq!(
                u,
                json!({"pinned_ledger_seq": pin, "gap_ledgers": gap, "state": st,
                       "window_ledgers": 20_000})
            );
            assert_eq!(
                serde_json::to_string(&u).unwrap(),
                format!(
                    "{{\"gap_ledgers\":{gap},\"pinned_ledger_seq\":{pin},\"state\":\"{st}\",\
                     \"window_ledgers\":20000}}"
                ),
                "byte-identical body"
            );
            assert!(l.get("trust_anchor").is_none(), "{l}");
        }
        // a stray trust read never surfaces outside log mode
        h.record_trust(&section(1));
        let (_, l) = body(&clock(1_000, 1, false), &h);
        assert!(l.get("trust_anchor").is_none(), "{l}");
    }

    #[test]
    fn log_mode_reports_a_fresh_trust_anchor() {
        let h = LogHealth::new("follow");
        h.record_trust(&section(400_000));
        let (_, l) = body(&clock(400_000 + 1_234, 355_726, false), &h);
        let t = &l["trust_anchor"];
        assert_eq!(t["pinned_ledger_seq"], 400_000);
        assert_eq!(t["unl_epoch"], 4);
        assert_eq!(
            (t["quorum_num"].clone(), t["quorum_den"].clone()),
            (json!(5), json!(6))
        );
        assert_eq!(t["gap_ledgers"], 1_234);
        assert_eq!(t["window_ledgers"], 20_000);
        assert_eq!(t["state"], "fresh");
        assert!(t["age_ms"].as_u64().unwrap() < 5_000);
    }

    #[test]
    fn log_mode_reports_an_expired_trust_anchor() {
        let h = LogHealth::new("follow");
        h.record_trust(&section(400_000));
        let (u, l) = body(&clock(400_000 + 20_001, 380_001, false), &h);
        assert_eq!(l["trust_anchor"]["state"], "expired");
        assert_eq!(l["trust_anchor"]["gap_ledgers"], 20_001);
        // due sits between, as for the legacy record
        let (_, l) = body(&clock(400_000 + 15_001, 380_001, false), &h);
        assert_eq!(l["trust_anchor"]["state"], "due");
        // in log mode the legacy record's own gap (here 40 000, past its window) is not a state
        assert_eq!(u["state"], "superseded");
        assert_eq!(u["gap_ledgers"], 40_000);
    }

    /// The live case of #199: the legacy record is past its window while the trust section, which
    /// E2 keeps re-anchoring, is fresh. Nothing in the body may say deposits are refusing.
    #[test]
    fn legacy_record_expired_with_a_fresh_trust_anchor_is_not_reported_as_refusing() {
        let h = LogHealth::new("follow");
        h.record_trust(&section(375_000));
        let (u, l) = body(&clock(375_800, 355_726, false), &h);
        assert_eq!(
            u,
            json!({"pinned_ledger_seq": 355_726, "gap_ledgers": 20_074, "state": "superseded",
                   "superseded_by": "log.trust_anchor", "window_ledgers": 20_000})
        );
        assert_eq!(l["trust_anchor"]["state"], "fresh");
        assert_eq!(l["trust_anchor"]["gap_ledgers"], 800);
        assert!(!serde_json::to_string(&(u, l)).unwrap().contains("expired"));
    }

    #[test]
    fn log_mode_before_the_first_trust_read_is_unknown_not_fresh() {
        let h = LogHealth::new("follow");
        let (_, l) = body(&clock(400_000, 355_726, false), &h);
        assert_eq!(l["trust_anchor"]["state"], "unknown");
        assert_eq!(l["trust_anchor"]["pinned_ledger_seq"], 0);
        assert_eq!(l["trust_anchor"]["age_ms"], u64::MAX);
    }

    #[test]
    fn log_mode_reports_a_network_reset_on_the_trust_anchor() {
        let h = LogHealth::new("follow");
        h.record_trust(&section(400_000));
        let (u, l) = body(&clock(400_100, 355_726, true), &h);
        assert_eq!(l["trust_anchor"]["state"], "chain_reset");
        assert_eq!(u["state"], "superseded");
    }
}
