//! HTTP client for the Perp DEX enclave REST API.
//!
//! Rewrite of `perp_client.py`. All amounts are strings in FP8 format
//! (e.g., "100.50000000").

use anyhow::{bail, Context, Result};
use serde_json::Value;

/// Client for the Perp DEX enclave REST API at `/v1/perp/*`.
///
/// Clone is cheap and shares the connection pool: `reqwest::Client` is reference-counted
/// internally, so background tasks get a handle rather than a second pool.
#[derive(Clone)]
pub struct PerpClient {
    base_url: String,
    client: reqwest::Client,
}

/// Pull the enclave's refusal code out of an error string the handlers format as
/// `(rc=-89)`. Separate from the client so the parsing is testable, and shared rather
/// than re-implemented per driver — `deposit_spv::outcome_from_error` grew its own copy
/// and a second divergent one is how two drivers end up disagreeing about what -89 means.
pub fn rc_from_error(msg: &str) -> Option<i64> {
    // Anchored to the FULL "(rc=" token, not a bare "rc=": every enclave error body emits
    // "(rc=N)" (the C++ handlers all build `"... (rc=" + to_string(rc) + ")"`), and a bare
    // "rc=" would also match inside an unrelated token like "src=" and parse the wrong
    // integer — the whole -69 finalize->R-a routing rests on this being exact.
    let i = msg.find("(rc=")?;
    let rest = &msg[i + 4..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<i64>().ok()
}

impl PerpClient {
    /// Create a new client. TLS verification is relaxed because the
    /// enclave serves a self-signed cert; `ensure_loopback_url` gates
    /// that relaxation on the URL actually being loopback (O-L4).
    pub fn new(base_url: &str) -> Result<Self> {
        crate::http_helpers::ensure_loopback_url(base_url)
            .context("PerpClient requires a loopback enclave URL (O-L4)")?;
        let client = crate::http_helpers::loopback_http_client(std::time::Duration::from_secs(30))
            .context("failed to build reqwest client")?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        })
    }

    /// Get base URL for proxying.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    // ── State management ────────────────────────────────────────

    /// Credit user margin after verified XRPL deposit (native XRP).
    ///
    /// REQ-20-impl R2: `sender_addr` is the XRPL `tx.Account` from the
    /// detected Payment (semantic rename from `user_id` — the enclave
    /// now routes the credit based on `destination_tag` + bindings).
    ///
    /// When `destination_tag` is `Some(t)`, the enclave consults the
    /// `deposit_bindings` map:
    ///   - binding for `(sender_addr, t)` found → credit to bound user_id
    ///   - no binding → credit to `__unclaimed__` (held until the user
    ///     calls `POST /v1/deposit-binding` per REQ-20 §2.5a)
    ///
    /// The HTTP response includes a `credited_user_id` field with the
    /// resolved target; callers may surface it to logs / DB mirror.
    pub async fn deposit(
        &self,
        sender_addr: &str,
        amount: &str,
        xrpl_tx_hash: &str,
        destination_tag: Option<u32>,
        ledger_index: u64,
    ) -> Result<Value> {
        let mut body = serde_json::json!({
            "user_id": sender_addr,
            "amount": amount,
            "xrpl_tx_hash": xrpl_tx_hash,
            // #131 AC-R1/D-2: the deposit's XRPL validated ledger — the enclave
            // refuses a ledger below its monotonic watermark (replay guard).
            "ledger_index": ledger_index,
        });
        if let Some(t) = destination_tag {
            body["dest_tag"] = serde_json::json!(t);
        }
        self.post("/perp/deposit", body).await
    }

    /// Credit user XRP collateral (valued at mark_price × 90% haircut).
    ///
    /// Same REQ-20-impl R2 plumbing as [`deposit`]; XRP-asset variant.
    /// Note: per R1 known limitation L-IMPL-1, XRP-asset bindings are
    /// not yet supported by the enclave's binding-move ecall (it
    /// operates on `margin_balance` only). XRP-asset probes will
    /// surface `DB_INVARIANT_VIOLATION` on binding registration until
    /// follow-up commit adds asset-class indicator to DepositLogEntry.
    pub async fn deposit_xrp(
        &self,
        sender_addr: &str,
        xrp_amount: &str,
        xrpl_tx_hash: &str,
        destination_tag: Option<u32>,
        ledger_index: u64,
    ) -> Result<Value> {
        let mut body = serde_json::json!({
            "user_id": sender_addr,
            "xrp_amount": xrp_amount,
            "xrpl_tx_hash": xrpl_tx_hash,
            // #131 AC-R1/D-2 replay guard — see `deposit`.
            "ledger_index": ledger_index,
        });
        if let Some(t) = destination_tag {
            body["dest_tag"] = serde_json::json!(t);
        }
        self.post("/perp/deposit-xrp", body).await
    }

    /// REQ-20 — forward the binder's PERP_BIND_AUTH_v1 authorisation to the enclave's
    /// `ecall_perp_register_deposit_binding`, exactly as signed. The enclave supplies the escrow
    /// (sealed SignerList) and the time (attested clock), derives the binder from the key and
    /// checks the signed probe against its proven deposit log.
    ///
    /// Returns the JSON response from the enclave server, which carries the structured DB_*
    /// result code in `result_code` and `bound_at_ms` on success.
    pub async fn register_deposit_binding(
        &self,
        req: &crate::bind_auth::BindRequest,
    ) -> Result<Value> {
        self.post(
            "/perp/deposit-binding",
            serde_json::json!({
                "user_id": req.user_id,
                "sender_account_id_hex": hex::encode(req.sender_account_id),
                "dest_tag": req.dest_tag,
                "probe_tx_hash_hex": hex::encode(req.probe_tx_hash),
                "expiry": req.expiry,
                "signer_pubkey_hex": hex::encode(req.pubkey),
                "signature_hex": hex::encode(&req.sig),
            }),
        )
        .await
    }

    /// Atomic margin check + XRPL withdrawal tx signing.
    #[allow(dead_code)]
    /// β4 Thread A (AC-β4-A2): `tx_blob` is the for-signing serialization of the
    /// Payment — the enclave re-derives the signing hash itself and refuses any
    /// non-Payment. A bare hash is no longer accepted here.
    pub async fn withdraw(
        &self,
        user_id: &str,
        amount: &str,
        escrow_account_id: &str,
        session_key: &str,
        tx_blob: &str,
        auth: &crate::withdraw_auth::WithdrawAuth,
    ) -> Result<Value> {
        self.post(
            "/perp/withdraw",
            serde_json::json!({
                "user_id": user_id,
                "amount": amount,
                "escrow_account_id": escrow_account_id,
                "session_key": session_key,
                "tx_blob": tx_blob,
                "user_pubkey": auth.user_pubkey,
                "user_sig": auth.user_sig,
                "auth_nonce": auth.auth_nonce,
                "max_ledger": auth.max_ledger,
            }),
        )
        .await
    }

    /// #131 Tier-1 reserves commit — the sequencer's enclave computes the
    /// proof-of-liabilities root over its sealed state and signs the Gnosis-Safe
    /// EIP-712 tx-hash for `publishReserves`. Returns 500 if custody < liabilities.
    /// `account_id` keeps its `0x` (the enclave requires the 42-char form); the
    /// `session_key` and the two addresses are sent 0x-stripped (canonical, matching
    /// the enclave hex parser + the typed-sign session-key discipline).
    #[allow(dead_code)] // wired by the 3d publisher
    #[allow(clippy::too_many_arguments)]
    /// `excluded_account_ids` (#131 AC-BASE reserves-input attestation): the
    /// operator-capital senders as 20-byte XRPL AccountID hex strings (NOT r-addresses).
    /// The enclave canonically hashes them (sort+dedup) and commits the hash into the v2
    /// snapshot, so the on-chain custody≥liabilities claim discloses the declared
    /// exclusion set (tamper-EVIDENT, not SPV-verified). Empty slice → the enclave's
    /// empty-set sentinel.
    /// #131 P3 — arm the SPV-deposit boundary. No arguments: the enclave copies its own
    /// sealed reserves floor, so there is no value for this side to supply.
    pub async fn arm_spv_deposit_boundary(&self) -> Result<Value> {
        self.post("/perp/deposit-spv/arm", serde_json::json!({}))
            .await
    }

    /// #131 P3 — submit a proven deposit.
    ///
    /// Only the blob goes over the wire. Sender, amount, ledger and transaction identity
    /// come back in the response, derived in-enclave — this side never asserts them,
    /// which is the whole point of the path.
    pub async fn deposit_spv(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/deposit-spv",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// GAP B reconcile — finalize a reserved withdrawal the proof shows LANDED (XDEP
    /// tx-inclusion). Only the blob goes over the wire; the enclave matches the reserved
    /// PendingWithdrawal row by Sequence slot + content (from the DELIVERED amount) and
    /// turns the margin hold into a permanent custody-out. Idempotent: a replayed proof
    /// after the row is gone comes back rc=0. On refusal the enclave code survives in the
    /// error body (-69 content mismatch -> a different tx took the slot, use
    /// rollback_slot_stolen; plus the shared SPV-proof codes), parseable with `rc_from_error`.
    pub async fn withdraw_finalize(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/withdraw/finalize",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// GAP B reconcile — finalize a withdrawal whose ledger is older than any validations this
    /// node holds (XHWF: a recent anchor's quorum, its skip list, then parent links down to the
    /// Payment's ledger). Same rc contract as `withdraw_finalize`; landed-only.
    pub async fn withdraw_finalize_historical(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/withdraw/finalize-historical",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// GAP B reconcile — roll back a reserved withdrawal whose Sequence slot was consumed
    /// by a DIFFERENT transaction (R-a, slot stolen; XDEP tx-inclusion of that other tx).
    /// Restores the held margin and drops the row; the per-escrow high-water STAYS, so the
    /// stolen slot can never be re-signed. rc=0 rolled back; -72 the proof's content MATCHES
    /// the row (that is a finalize, not a rollback), -73 user gone.
    pub async fn withdraw_rollback_slot_stolen(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/withdraw/rollback/slot-stolen",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// GAP B reconcile — roll back a reserved withdrawal that EXPIRED unconsumed (R-b; XSPV
    /// AccountRoot state-inclusion proving the escrow Sequence is still the reserved slot at
    /// a validated ledger PAST the Payment's LastLedgerSequence, so it can never be included).
    /// Restores the held margin and drops the row; the high-water STAYS. rc=0 rolled back;
    /// -73 user gone, -74 the proof's ledger is not yet past LastLedgerSequence (retry later
    /// — an ordinary state, not a fault).
    pub async fn withdraw_rollback_expired(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/withdraw/rollback/expired",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// Trusted-price — feed a quorum-signed XRPL ledger header ('XCLK') so the enclave
    /// can learn the time from something it verifies rather than something we assert.
    pub async fn attested_clock_advance(&self, clock_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/attested-clock/advance",
            serde_json::json!({ "clock_blob": hex::encode(clock_blob) }),
        )
        .await
    }

    /// Read the clock back out of the enclave. The point of having it: "the clock is
    /// advancing" has to be observable, not inferred from an absence of errors.
    pub async fn attested_clock_status(&self) -> Result<Value> {
        self.get("/perp/attested-clock/status").await
    }

    /// Escrow posture — hand the enclave an 'XSPV' blob with the escrow's AccountRoot and
    /// SignerList proofs; it judges and keeps the verdict (see `escrow_posture`).
    pub async fn escrow_posture_verify(&self, proof_blob: &[u8]) -> Result<Value> {
        self.post(
            "/perp/escrow-posture/verify",
            serde_json::json!({ "proof_blob": hex::encode(proof_blob) }),
        )
        .await
    }

    /// Escrow posture — the enclave's current verdict and what its withdrawal gate answers now.
    pub async fn escrow_posture_status(&self) -> Result<Value> {
        self.get("/perp/escrow-posture/status").await
    }

    /// Escrow posture — the governance-role clear of a latched NOT-OK verdict.
    pub async fn escrow_posture_clear(&self, clear_epoch: u64, gov_sigs: &[u8]) -> Result<Value> {
        self.post(
            "/perp/escrow-posture/clear",
            serde_json::json!({ "clear_epoch": clear_epoch, "gov_sigs": hex::encode(gov_sigs) }),
        )
        .await
    }

    /// Trusted-price — which publishers are anchored, and therefore WHICH PRICE PATH IS
    /// LIVE. `threshold` is non-zero exactly when the signed path is compiled in; the
    /// enclave ties the two with a `static_assert` so this cannot drift. Asking rather
    /// than carrying our own copy of the switch is the point: a second knob that has to
    /// agree with a compile-time constant is one that eventually does not.
    pub async fn price_publisher_status(&self) -> Result<Value> {
        self.get("/perp/price-publishers/status").await
    }

    /// Trusted-price — feed a signed quote bundle to the median consumer.
    pub async fn update_price_signed(&self, quote_blob: &[u8], market_id: u32) -> Result<Value> {
        self.post(
            "/perp/price-signed",
            serde_json::json!({ "quote_blob": hex::encode(quote_blob), "market_id": market_id }),
        )
        .await
    }

    /// §6 — ferry validator manifests to the enclave so it can re-derive each validator's
    /// signing key. Permissionless in the enclave (a forged manifest cannot pass ed25519
    /// against the measured master anchor), so no session key and no quorum here either.
    /// The response's `changed` is how many entries actually moved the derived state.
    pub async fn submit_validator_manifests(&self, manifests_hex: &[String]) -> Result<Value> {
        self.post(
            "/admin/unl/submit-manifests",
            serde_json::json!({ "manifests": manifests_hex }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reserves_commit(
        &self,
        account_id: &str,
        session_key: &str,
        epoch: u64,
        safe_address: &str,
        chain_id: u64,
        registry_address: &str,
        safe_nonce: u64,
        excluded_account_ids: &[String],
    ) -> Result<Value> {
        self.post(
            "/perp/reserves-commit",
            serde_json::json!({
                "account_id": account_id,
                "session_key": session_key.trim_start_matches("0x"),
                "epoch": epoch,
                "safe_address": safe_address.trim_start_matches("0x"),
                "chain_id": chain_id,
                "registry_address": registry_address.trim_start_matches("0x"),
                "safe_nonce": safe_nonce,
                "excluded_account_ids": excluded_account_ids,
            }),
        )
        .await
    }

    // #131 R-1: reserves_baseline_sign/_apply removed — the enclave endpoints they called
    // (/perp/reserves-baseline/{sign,apply}) no longer exist. Custody is written only from
    // an SPV-verified balance.

    /// #131 AC-BASE-2″ P2-c ceremony — ask a cosigner's enclave to SPV-verify the ONE
    /// leader proof blob and sign the figure IT derives (no seal). `excluded_account_ids`
    /// MUST be the SAME set the applier will use, or the bound excluded_senders_hash — and
    /// thus the message — diverges and the apply-side bundle verify fails. Returns the
    /// signature JSON `{r,s,v}`.
    pub async fn reserves_spv_cosign(
        &self,
        account_id: &str,
        session_key: &str,
        proof_blob_hex: &str,
        excluded_account_ids: &[String],
    ) -> Result<Value> {
        self.post(
            "/perp/reserves-spv/cosign",
            serde_json::json!({
                "account_id": account_id,
                "session_key": session_key.trim_start_matches("0x"),
                "proof_blob": proof_blob_hex.trim_start_matches("0x"),
                "excluded_account_ids": excluded_account_ids,
            }),
        )
        .await
    }

    /// #131 AC-BASE-2″ P2-c ceremony — the sequencer applies the SPV baseline: re-derive
    /// the figure from the SAME proof, verify the 2-of-3 bundle over it, seed custody +
    /// seal the one-shot. escrow/issuer/balances are pinned/derived in-enclave, NOT params
    /// (unlike the retired scalar apply, which trusted host-supplied balances).
    pub async fn reserves_spv_apply(
        &self,
        proof_blob_hex: &str,
        host_timestamp_ms: u64,
        quorum_bundle_hex: &str,
        source_fingerprints: &[String],
        excluded_account_ids: &[String],
    ) -> Result<Value> {
        self.post(
            "/perp/reserves-spv/apply",
            serde_json::json!({
                "proof_blob": proof_blob_hex.trim_start_matches("0x"),
                "host_timestamp_ms": host_timestamp_ms,
                "quorum_bundle": quorum_bundle_hex.trim_start_matches("0x"),
                "source_fingerprints": source_fingerprints,
                "excluded_account_ids": excluded_account_ids,
            }),
        )
        .await
    }

    /// #131 AC-R1/D-2 C-R2: seed the enclave's deposit replay watermark. Advance-only
    /// (the enclave takes max), so calling it at startup with the persisted last-scanned
    /// ledger high-water makes the sealed watermark durable across a /tmp loss and closes
    /// the β8→β9 migration-boundary window (where the enclave watermark loads as 0).
    pub async fn set_deposit_watermark(&self, ledger_index: u64) -> Result<Value> {
        self.post(
            "/perp/set-deposit-watermark",
            serde_json::json!({ "ledger_index": ledger_index }),
        )
        .await
    }

    /// Query user margin, positions, unrealized PnL: every page of the user's open positions,
    /// merged (`crate::balance_pages`).
    pub async fn get_balance(&self, user_id: &str) -> Result<Value> {
        crate::balance_pages::walk(|off| {
            self.get_owned(crate::balance_pages::balance_path(user_id, off))
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Follower reserve: this node's enclave's in-flight withdrawal rows (all pages) and its
    /// withdrawal high-water. `Ok(None)` when the enclave predates the route (404) — the
    /// caller then falls back to the host journal alone, as before.
    pub async fn list_pending_withdrawals(&self) -> Result<Option<EnclavePending>> {
        let mut out = EnclavePending::default();
        let mut offset: u32 = 0;
        loop {
            let url = format!("{}/perp/withdraw/pending?offset={offset}", self.base_url);
            let resp = self.client.get(&url).send().await?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let v: Value = resp.error_for_status()?.json().await?;
            let page: EnclavePendingPage = serde_json::from_value(v["data"].clone())
                .context("parsing /perp/withdraw/pending")?;
            out.high_water = page.high_water;
            let got = page.returned;
            out.rows.extend(page.rows);
            offset = offset.saturating_add(got);
            if got == 0 || offset >= page.total {
                return Ok(Some(out));
            }
        }
    }

    // ── Position management ─────────────────────────────────────

    /// Open long/short position with margin check.
    pub async fn open_position(
        &self,
        user_id: &str,
        side: &str,
        size: &str,
        price: &str,
        leverage: u32,
    ) -> Result<Value> {
        self.post(
            "/perp/position/open",
            serde_json::json!({
                "user_id": user_id,
                "side": side,
                "size": size,
                "price": price,
                "leverage": leverage,
            }),
        )
        .await
    }

    /// Close position, realize PnL.
    #[allow(dead_code)]
    pub async fn close_position(
        &self,
        user_id: &str,
        position_id: u64,
        close_price: &str,
    ) -> Result<Value> {
        self.post(
            "/perp/position/close",
            serde_json::json!({
                "user_id": user_id,
                "position_id": position_id,
                "close_price": close_price,
            }),
        )
        .await
    }

    // ── Price & risk ────────────────────────────────────────────

    /// Update mark and index price.
    pub async fn update_price(
        &self,
        mark_price: &str,
        index_price: &str,
        timestamp: u64,
    ) -> Result<Value> {
        self.post(
            "/perp/price",
            serde_json::json!({
                "mark_price": mark_price,
                "index_price": index_price,
                "timestamp": timestamp,
            }),
        )
        .await
    }

    /// Scan for liquidatable positions.
    pub async fn check_liquidations(&self) -> Result<Value> {
        self.get("/perp/liquidations/check").await
    }

    /// Force-close undercollateralized position.
    /// F-2: name the position; the enclave settles at its own signed mark (no host price).
    pub async fn liquidate(&self, position_id: u64) -> Result<Value> {
        self.post(
            "/perp/liquidate",
            serde_json::json!({ "position_id": position_id }),
        )
        .await
    }

    /// F-2/F-3: the enclave's own pricing state — mark, index, freshness, the fill band it
    /// enforces and the funding clock. The fill pre-check uses THIS band, never a local copy.
    pub async fn price_status(&self) -> Result<Value> {
        self.get("/perp/price/status").await
    }

    // ── Funding ─────────────────────────────────────────────────

    /// Apply funding rate to all open positions.
    /// F-3: a trigger. The enclave decides whether an interval is due and the rate; the response
    /// is `status: success` (applied, with `funding_rate` + `payments`) or `status: armed` (the
    /// funding clock was started). Not due yet = an error carrying `rc=-121`.
    pub async fn apply_funding(&self) -> Result<Value> {
        self.post("/perp/funding/apply", serde_json::json!({}))
            .await
    }

    /// F-3-R: a follower applies the leader's funding interval. The enclave re-bounds the rate by
    /// its own clamp, checks `interval_start` against its own funding clock and due-ness on its own
    /// attested time; payments use its own mark. `already_applied` is a no-op; rc -121 / -95 are
    /// retryable; rc -122 / -123 / -124 are divergence alarms.
    pub async fn apply_funding_replica(
        &self,
        interval_start: u64,
        funding_rate: &str,
    ) -> Result<Value> {
        self.post(
            "/perp/funding/replica",
            serde_json::json!({ "interval_start": interval_start, "funding_rate": funding_rate }),
        )
        .await
    }

    // ── Shard identity ──────────────────────────────────────────

    /// Set shard_id on the enclave (called once at startup).
    pub async fn set_shard_id(&self, shard_id: u32) -> Result<Value> {
        self.post(
            "/perp/shard/set",
            serde_json::json!({ "shard_id": shard_id }),
        )
        .await
    }

    // ── State persistence ───────────────────────────────────────

    /// Seal perp state to disk.
    pub async fn save_state(&self) -> Result<Value> {
        self.post("/perp/state/save", serde_json::json!({})).await
    }

    /// Unseal perp state from disk.
    pub async fn load_state(&self) -> Result<Value> {
        self.post("/perp/state/load", serde_json::json!({})).await
    }

    // ── Internal ────────────────────────────────────────────────

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let raw = self.client.post(&url).json(&body).send().await?;
        let status = raw.status();
        if !status.is_success() {
            // Keep the enclave's own message. `error_for_status()` throws the BODY away,
            // and the body is where the ecall return code lives — so a refusal that is
            // WORKING AS DESIGNED (e.g. -62, the reserves one-shot) was indistinguishable
            // from a genuine fault. Asserting "refused for the right reason" needs the code.
            let text = raw.text().await.unwrap_or_default();
            bail!("{url} -> HTTP {status}: {}", text.trim());
        }
        Ok(raw.json().await?)
    }

    async fn get_owned(&self, path: String) -> Result<Value> {
        self.get(&path).await
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp: Value = self
            .client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }
}

/// One page of `GET /v1/perp/withdraw/pending` (the enclave's own rows; settlement is by proof).
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct EnclavePendingPage {
    pub total: u32,
    #[serde(default)]
    pub high_water: u32,
    pub returned: u32,
    pub rows: Vec<EnclavePendingRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct EnclavePendingRow {
    pub sequence: u32,
    pub last_ledger_sequence: u32,
    pub amount_drops: u64,
    pub destination_hex: String,
    pub destination_tag: Option<u32>,
    pub user_id: String,
}

/// Every in-flight row this node's enclave holds, plus its withdrawal high-water.
#[derive(Debug, Clone, Default)]
pub struct EnclavePending {
    pub high_water: u32,
    pub rows: Vec<EnclavePendingRow>,
}

#[cfg(test)]
mod tests {
    use super::rc_from_error;

    #[test]
    fn rc_from_error_extracts_the_rc_token() {
        assert_eq!(
            rc_from_error("https://localhost:9088/v1/perp/withdraw/finalize -> HTTP 400 Bad Request: {\"status\":\"error\",\"message\":\"withdrawal finalize refused (rc=-69)\"}"),
            Some(-69)
        );
        assert_eq!(rc_from_error("SPV deposit refused (rc=-85)"), Some(-85));
        assert_eq!(rc_from_error("... (rc=0)"), Some(0));
    }

    #[test]
    fn rc_from_error_is_anchored_and_ignores_bare_rc_substrings() {
        // "src=" contains "rc="; a bare-"rc=" parser would read the 5 here. The "(rc="
        // anchor skips it and finds the real code.
        assert_eq!(rc_from_error("source=5 src=5 (rc=-74)"), Some(-74));
        // No "(rc=" token at all -> no code (e.g. a transport error, "Invalid JSON format").
        assert_eq!(rc_from_error("connection refused"), None);
        assert_eq!(rc_from_error("Invalid JSON format"), None);
        assert_eq!(rc_from_error("ledger src=21680810"), None);
    }

    /// The legacy balance read (`/v1/account/balance` outside log mode, the margin check, the vault
    /// MM) walks every page as well; an enclave that predates paging answers one full page.
    #[tokio::test]
    async fn get_balance_walks_every_page() {
        use crate::balance_pages::tests::serve_fake_enclave;
        use std::sync::atomic::Ordering;
        for (n, paging, calls_want) in [
            (0u32, true, 1u32),
            (1, true, 1),
            (64, true, 1),
            (65, true, 2),
            (8000, true, 125),
            (3, false, 1),
        ] {
            let (url, calls) = serve_fake_enclave(n, paging).await;
            let c = super::PerpClient::new(&url).unwrap();
            let v = c.get_balance("rAlice").await.unwrap();
            let ps = v["data"]["positions"].as_array().unwrap();
            assert_eq!(ps.len(), n as usize, "n={n}");
            assert_eq!(v["status"], "success");
            assert_eq!(calls.load(Ordering::SeqCst), calls_want, "n={n}");
            assert!(c.get_balance("rNobody").await.is_err());
        }
    }
}
