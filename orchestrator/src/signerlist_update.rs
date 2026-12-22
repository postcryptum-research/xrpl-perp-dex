//! Phase 2.2-C — `SignerListSet` governance via libp2p signing relay.
//!
//! Cluster-coordinated subcommand per
//! `docs/multi-operator-architecture.md` §10.3 and §8: runs on one
//! operator's node (whoever initiates the membership change), drives
//! quorum-of-current-signers via the existing libp2p signing relay
//! (the same one withdrawals use, with the Phase 2.2-A SignerListSet
//! policy extension), submits the resulting multi-signed
//! `SignerListSet` to XRPL.
//!
//! Trust model: the leader's only authority is to draft the tx and
//! drive the relay. The signing decision lives in each remote
//! operator's enclave, behind the X-C1 hardened
//! `validate_signing_policy` (constraints in
//! `p2p::validate_signerlist_set_specific`). A malformed or hostile
//! draft is rejected by every honest operator BEFORE a hash hits the
//! enclave.
//!
//! Single-mode: testnet and mainnet operators invoke this identically.
//! No cross-operator SSH; no per-environment branching.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::p2p::{SigningMessage, SigningRelay};
use crate::withdrawal::SignersConfig;
use crate::xrpl_signer;

/// Multisig fee floor — matches the SignerListSet policy validator
/// (`p2p::validate_signerlist_set_specific`). XRPL spec is 12 drops ×
/// (1 + N), but cluster-coordinated SignerListSet always pays the
/// 12 000-drop floor for safety against fee escalator changes.
const FEE_DROPS: u64 = 12_000;

/// Per-operator signing-relay timeout. SignerListSet ceremonies are
/// rare (governance), so wait long enough for any operator to
/// respond — but short enough that a stuck operator doesn't block the
/// initiator forever.
const PER_SIGNER_TIMEOUT: Duration = Duration::from_secs(60);

pub struct AdminState {
    pub xrpl_url: String,
    pub escrow_address: String,
    pub signers_config: SignersConfig,
    pub signing_request_tx: mpsc::Sender<SigningRelay>,
    /// Local enclave HTTP base URL (e.g. https://localhost:9089/v1).
    /// Used by REQ-7.5 sealed-SignerList integration: after the
    /// `SignerListSet` lands on chain we POST to
    /// `<enclave_url>/admin/signerlist/seal-update` so the enclave
    /// can update its sealed copy of the SignerList.
    pub enclave_url: String,
    /// Operator roster authority (model B): every route requires a signed request from an
    /// operator the roster permits that op. Fail-closed when no roster is configured.
    pub authority: std::sync::Arc<crate::operator_roster::RosterAuthority>,
}

/// Build the unsigned SignerListSet tx (no Signers[] yet). The shape
/// matches what `p2p::validate_signerlist_set_specific` accepts —
/// any deviation here will fail the receiver's policy check, which
/// is the desired safety property (single source of truth for the
/// allowed shape lives in the validator, not the constructor).
pub(crate) fn build_unsigned_tx(
    escrow: &str,
    sequence: u32,
    last_ledger_sequence: u32,
    new_quorum: u32,
    new_entries: &[String],
) -> serde_json::Value {
    let signer_entries: Vec<serde_json::Value> = new_entries
        .iter()
        .map(|a| {
            serde_json::json!({
                "SignerEntry": {"Account": a, "SignerWeight": 1}
            })
        })
        .collect();
    serde_json::json!({
        "TransactionType": "SignerListSet",
        "Account": escrow,
        "Fee": FEE_DROPS.to_string(),
        "Sequence": sequence,
        "LastLedgerSequence": last_ledger_sequence,
        "SigningPubKey": "",
        "SignerQuorum": new_quorum,
        "SignerEntries": signer_entries,
    })
}

/// Parse the on-chain `account_objects` response into a current
/// SignerList view. Tolerates either the inline-entry shape XRPL
/// returns (`{"SignerEntry": {...}}`) or a flattened variant some
/// older tooling produces; both round-trip through r-address
/// extraction the same way.
pub(crate) fn parse_signer_list_response(
    resp: &serde_json::Value,
) -> Result<(Vec<(String, u32)>, u32)> {
    let objects = resp
        .pointer("/result/account_objects")
        .and_then(|v| v.as_array())
        .context("response missing result.account_objects")?;
    let signer_list = objects
        .iter()
        .find(|o| o["LedgerEntryType"].as_str() == Some("SignerList"))
        .context("escrow has no SignerList on chain (not yet bootstrapped?)")?;
    let entries_raw = signer_list["SignerEntries"]
        .as_array()
        .context("SignerList object missing SignerEntries array")?;
    let mut entries = Vec::with_capacity(entries_raw.len());
    for (i, e) in entries_raw.iter().enumerate() {
        let acct = e
            .pointer("/SignerEntry/Account")
            .and_then(|v| v.as_str())
            .with_context(|| format!("SignerEntries[{i}] missing SignerEntry.Account"))?;
        // SignerWeight is part of the THRESHOLD, not decoration: {2,1,1} @ quorum 2 is a
        // DIFFERENT (weaker) signer policy than {1,1,1} @ quorum 2 with the same accounts.
        // Carry it so a caller verifying threshold integrity compares the FULL list.
        let weight = e
            .pointer("/SignerEntry/SignerWeight")
            .and_then(|v| v.as_u64())
            .with_context(|| format!("SignerEntries[{i}] missing SignerEntry.SignerWeight"))?
            as u32;
        entries.push((acct.to_string(), weight));
    }
    let quorum = signer_list["SignerQuorum"]
        .as_u64()
        .context("SignerList missing SignerQuorum")? as u32;
    Ok((entries, quorum))
}

pub(crate) async fn fetch_current_signerlist(
    xrpl_url: &str,
    escrow: &str,
) -> Result<(Vec<(String, u32)>, u32)> {
    let client = reqwest::Client::new();
    let resp: serde_json::Value = client
        .post(xrpl_url)
        .json(&serde_json::json!({
            "method": "account_objects",
            "params": [{"account": escrow, "type": "signer_list"}]
        }))
        .send()
        .await
        .context("XRPL account_objects request failed")?
        .json()
        .await
        .context("XRPL account_objects response not JSON")?;
    parse_signer_list_response(&resp)
}

/// Ledgers a governance SignerListSet stays valid for: the relay collects the signatures and the
/// submit polls for several ledgers, so a wider window than a withdrawal's.
pub(crate) const GOVERNANCE_LAST_LEDGER_WINDOW: u64 = 200;

/// LastLedgerSequence for a governance SignerListSet: the enclave refuses to sign one without
/// it, so a signed and unsubmitted blob cannot be kept for later.
pub(crate) async fn governance_last_ledger(xrpl_url: &str) -> Result<u32> {
    let v = crate::unl_policy::own_validated_ledger(xrpl_url)
        .await
        .context("validated ledger for the SignerListSet LastLedgerSequence")?;
    u32::try_from(v.saturating_add(GOVERNANCE_LAST_LEDGER_WINDOW))
        .context("LastLedgerSequence does not fit u32")
}

pub(crate) async fn fetch_account_sequence(xrpl_url: &str, account: &str) -> Result<u32> {
    let client = reqwest::Client::new();
    let resp: serde_json::Value = client
        .post(xrpl_url)
        .json(&serde_json::json!({
            "method": "account_info",
            "params": [{"account": account}]
        }))
        .send()
        .await?
        .json()
        .await?;
    let seq = resp["result"]["account_data"]["Sequence"]
        .as_u64()
        .context("missing Sequence in account_info")?;
    Ok(seq as u32)
}

pub(crate) async fn submit_multisigned(
    xrpl_url: &str,
    tx_json: &serde_json::Value,
) -> Result<String> {
    let client = reqwest::Client::new();
    let resp: serde_json::Value = client
        .post(xrpl_url)
        .json(&serde_json::json!({
            "method": "submit_multisigned",
            "params": [{"tx_json": tx_json}]
        }))
        .send()
        .await
        .context("XRPL submit_multisigned request failed")?
        .json()
        .await
        .context("XRPL submit_multisigned response parse failed")?;
    let engine_result = resp["result"]["engine_result"]
        .as_str()
        .unwrap_or("unknown");
    if engine_result.starts_with("tes") {
        let hash = resp["result"]["tx_json"]["hash"]
            .as_str()
            .or_else(|| resp["result"]["hash"].as_str())
            .unwrap_or("unknown")
            .to_string();
        Ok(hash)
    } else {
        bail!(
            "XRPL: {} — {}",
            engine_result,
            resp["result"]["engine_result_message"]
                .as_str()
                .unwrap_or("")
        )
    }
}

async fn poll_validated_tx(xrpl_url: &str, tx_hash: &str) -> Result<(String, u64)> {
    poll_validated_tx_bounded(xrpl_url, tx_hash, 5, 1500).await
}

/// β3.2b / X-β3.2-4 (Q-β2-6): bounded multi-ledger poll for a submitted tx's
/// on-ledger validation. Returns (validated signed tx_blob hex, ledger_index).
/// The β2 projection uses a LONGER bound than the 5×1.5 s default because a
/// `SignerListSet` may take several XRPL ledgers; on timeout the caller leaves
/// the epoch projection-UNCONFIRMED (safe) and surfaces the error.
pub(crate) async fn poll_validated_tx_bounded(
    xrpl_url: &str,
    tx_hash: &str,
    max_attempts: u32,
    interval_ms: u64,
) -> Result<(String, u64)> {
    let client = reqwest::Client::new();
    let mut last_err = String::new();
    for attempt in 1..=max_attempts {
        if attempt > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
        }
        let resp: serde_json::Value = client
            .post(xrpl_url)
            .json(&serde_json::json!({
                "method": "tx",
                "params": [{"transaction": tx_hash, "binary": true}]
            }))
            .send()
            .await
            .context("XRPL tx poll request failed")?
            .json()
            .await
            .context("XRPL tx poll response parse failed")?;
        if resp["result"]["validated"].as_bool() == Some(true) {
            let tx_blob_hex = resp["result"]["tx"]
                .as_str()
                .or_else(|| resp["result"]["tx_blob"].as_str())
                .map(|s| s.to_lowercase())
                .ok_or_else(|| anyhow::anyhow!("validated tx missing tx blob"))?;
            let ledger_index = resp["result"]["ledger_index"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("validated tx missing ledger_index"))?;
            return Ok((tx_blob_hex, ledger_index));
        }
        last_err = format!(
            "attempt {}: validated={:?}, status={:?}",
            attempt, resp["result"]["validated"], resp["result"]["status"]
        );
    }
    bail!("tx not validated within {max_attempts} attempts: {last_err}")
}

// ── Phase 2.2-D bootstrap-rotate ─────────────────────────────────
//
// Bridges the asymmetry between the chain's initial-SignerListSet
// path (master-signed; XRPL requires it for a fresh account) and
// REQ-7.5 §3.4 step 6(e) (enclave seal-initial requires multisig-
// cosigned envelope). After `escrow-init` lands the master-signed
// SignerListSet and disables master, an operator runs this once on
// any participating node: it re-emits the IDENTICAL SignerListSet
// via XRPL multisig (which is now possible — current SignerList
// authorizes the operators), then POSTs to local enclave's
// `/admin/signerlist/seal-initial` with the multisig-cosigned blob.

#[derive(Debug, Deserialize, Default)]
pub struct SignerlistBootstrapRotateRequest {
    /// Dry-run: build + log the tx but do NOT submit / seal. Returns
    /// the unsigned tx for offline inspection.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Serialize)]
pub struct SignerlistBootstrapRotateResponse {
    pub status: String,
    pub signer_list: Vec<String>,
    pub quorum: u32,
    pub xrpl_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsigned_tx: Option<serde_json::Value>,
    pub message: String,
}

async fn drive_bootstrap_rotate(
    state: &AdminState,
    req: SignerlistBootstrapRotateRequest,
) -> Result<SignerlistBootstrapRotateResponse> {
    // 1. Read current SignerList from XRPL (master-installed at
    //    escrow-init time). This IS the target — we re-emit the
    //    identical SignerEntries + SignerQuorum to produce a
    //    multisig-cosigned envelope.
    let (entry_pairs, quorum) =
        fetch_current_signerlist(&state.xrpl_url, &state.escrow_address).await?;
    // Re-emits an identical SignerList by ACCOUNT (build_unsigned_tx hardcodes weight 1).
    let entries: Vec<String> = entry_pairs.into_iter().map(|(a, _w)| a).collect();
    info!(
        size = entries.len(),
        quorum, "bootstrap-rotate: fetched current on-chain SignerList"
    );

    // 2. Build unsigned tx (identical to current SignerList).
    let sequence = fetch_account_sequence(&state.xrpl_url, &state.escrow_address).await?;
    let last_ledger = governance_last_ledger(&state.xrpl_url).await?;
    let tx_json = build_unsigned_tx(
        &state.escrow_address,
        sequence,
        last_ledger,
        quorum,
        &entries,
    );

    if req.dry_run {
        return Ok(SignerlistBootstrapRotateResponse {
            status: "dry_run".into(),
            signer_list: entries,
            quorum,
            xrpl_tx_hash: None,
            unsigned_tx: Some(tx_json),
            message: "dry-run: bootstrap rotation tx constructed but not submitted".into(),
        });
    }

    // 3. Collect signatures from ALL current operators (best-effort
    //    beyond quorum). REQ-7.5 §3.4 step 6(e) requires the
    //    envelope to contain a signature from THIS node's own pool
    //    keys for seal-initial to succeed locally; collecting from
    //    all-N maximizes the chance that every peer can also seal
    //    against the same envelope. Quorum is the hard floor.
    let mut collected: Vec<serde_json::Value> = Vec::new();
    for current_addr in &entries {
        let Some(signer) = state
            .signers_config
            .signers
            .iter()
            .find(|s| s.xrpl_address == *current_addr)
        else {
            warn!(
                addr = %current_addr,
                "bootstrap-rotate: on-chain signer not in local signers_config — skipping"
            );
            continue;
        };
        let account_id = match xrpl_signer::decode_xrpl_address(&signer.xrpl_address) {
            Ok(id) => id,
            Err(e) => {
                warn!(addr = %signer.xrpl_address, error = %format!("{e:#}"), "decode failed; skipping");
                continue;
            }
        };

        let request_id = format!("slbr-{:016x}", rand::random::<u64>());
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        if state
            .signing_request_tx
            .send(SigningRelay {
                request_id: request_id.clone(),
                unsigned_tx: tx_json.clone(),
                signer_account_id_hex: hex::encode(account_id),
                signer_xrpl_address: signer.xrpl_address.clone(),
                response_tx: resp_tx,
                // β4 Thread A: these operator-driven SignerListSet paths carry no
                // β1 quorum bundle, so the enclave's governance signing path now
                // refuses them — FAIL-CLOSED by design. They are superseded: a
                // membership change goes through the β flow (seal epoch ->
                // project -> confirm), and genesis uses the β1-consent +
                // bootstrap_from_quorum_attestation shape (RESP-β4-threadA-impl.1
                // option 2) instead of a pre-seal pool-key SignerListSet.
                quorum_bundle: None,
                // No withdrawal claim: a SignerListSet spends nobody's balance.
                withdrawal_user_id: None,
                withdrawal_amount_fp8: None,
                withdrawal_auth: None,
            })
            .await
            .is_err()
        {
            bail!("signing relay channel closed — orchestrator shutting down?");
        }

        match tokio::time::timeout(PER_SIGNER_TIMEOUT, resp_rx).await {
            Ok(Ok(SigningMessage::Response {
                der_signature: Some(der),
                compressed_pubkey: Some(pk),
                error: None,
                ..
            })) => {
                info!(
                    signer = %signer.xrpl_address,
                    der_len = der.len() / 2,
                    "bootstrap-rotate: collected signature"
                );
                collected.push(serde_json::json!({
                    "Signer": {
                        "Account": signer.xrpl_address,
                        "SigningPubKey": pk,
                        "TxnSignature": der,
                    }
                }));
            }
            Ok(Ok(SigningMessage::Response { error: Some(e), .. })) => {
                warn!(signer = %signer.xrpl_address, error = %format!("{e:#}"), "remote signer rejected");
            }
            Ok(Ok(_)) => warn!(signer = %signer.xrpl_address, "malformed signing response"),
            Ok(Err(_)) => warn!(signer = %signer.xrpl_address, "signing response channel dropped"),
            Err(_) => warn!(signer = %signer.xrpl_address, "signing relay timeout"),
        }
    }

    if collected.len() < quorum as usize {
        bail!(
            "bootstrap-rotate: collected {} of {} required signatures",
            collected.len(),
            quorum
        );
    }

    // 4. Canonical Signers[] ordering by AccountID bytes.
    collected.sort_by(|a, b| {
        let aa = xrpl_signer::decode_xrpl_address(
            a.pointer("/Signer/Account")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .unwrap_or([0xff; 20]);
        let bb = xrpl_signer::decode_xrpl_address(
            b.pointer("/Signer/Account")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .unwrap_or([0xff; 20]);
        aa.cmp(&bb)
    });

    let mut full_tx = tx_json.clone();
    full_tx["Signers"] = serde_json::Value::Array(collected);

    // 5. Submit.
    let xrpl_hash = submit_multisigned(&state.xrpl_url, &full_tx).await?;
    info!(xrpl_hash = %xrpl_hash, "bootstrap-rotate: SignerListSet submitted");

    // 6. Poll for validation + seal-INITIAL on local enclave.
    let seal_result =
        seal_signerlist_initial_after_landed(state, &xrpl_hash, &entries, quorum).await;
    let seal_message = match &seal_result {
        Ok(()) => "sealed in local enclave at version=1".to_string(),
        Err(e) => format!(
            "WARNING: enclave seal-initial failed: {e} — on-chain tx landed but local enclave is still unbootstrapped; rerun the bootstrap rotation or call /v1/admin/signerlist/seal-initial directly"
        ),
    };

    Ok(SignerlistBootstrapRotateResponse {
        status: "success".into(),
        signer_list: entries,
        quorum,
        xrpl_tx_hash: Some(xrpl_hash),
        unsigned_tx: None,
        message: format!("bootstrap SignerListSet submitted to XRPL — {seal_message}"),
    })
}

async fn seal_signerlist_initial_after_landed(
    state: &AdminState,
    xrpl_hash: &str,
    entries: &[String],
    quorum: u32,
) -> Result<()> {
    let (tx_blob_hex, ledger_index) = poll_validated_tx(&state.xrpl_url, xrpl_hash).await?;

    let signers_json: Vec<serde_json::Value> = entries
        .iter()
        .map(|addr| {
            let acct = xrpl_signer::decode_xrpl_address(addr)
                .map(hex::encode)
                .unwrap_or_default();
            serde_json::json!({"account_id": acct, "weight": 1})
        })
        .collect();

    let escrow_acct_hex = xrpl_signer::decode_xrpl_address(&state.escrow_address)
        .map(hex::encode)
        .context("invalid escrow_address")?;

    let payload = serde_json::json!({
        "escrow_account_id":   escrow_acct_hex,
        "quorum_threshold":    quorum,
        "ledger_index":        ledger_index,
        "tx_hash":             xrpl_hash.to_lowercase(),
        "signed_xrpl_tx_blob": tx_blob_hex,
        "signers":             signers_json,
    });

    let url = format!("{}/admin/signerlist/seal-initial", state.enclave_url);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .context("reqwest client")?;
    let resp: serde_json::Value = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .context("enclave seal-initial HTTP failed")?
        .json()
        .await
        .context("enclave seal-initial response parse failed")?;
    if resp["status"].as_str() != Some("ok") {
        bail!(
            "enclave seal-initial rejected: code={:?} message={:?}",
            resp["code"],
            resp["message"]
        );
    }
    Ok(())
}

pub async fn handle_signerlist_bootstrap_rotate(
    State(state): State<Arc<AdminState>>,
    Json(req): Json<SignerlistBootstrapRotateRequest>,
) -> impl IntoResponse {
    match drive_bootstrap_rotate(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"status": "error", "message": e.to_string()})),
        )
            .into_response(),
    }
}

pub fn router(state: Arc<AdminState>) -> Router {
    let authority = state.authority.clone();
    Router::new()
        .route(
            "/admin/signerlist-bootstrap-rotate",
            post(handle_signerlist_bootstrap_rotate),
        )
        .with_state(state)
        // Model B: these routes drive on-chain SignerListSet — gated by the roster, no longer
        // served to anyone who can reach loopback.
        .layer(axum::middleware::from_fn_with_state(
            authority,
            crate::auth::operator_only,
        ))
}

pub async fn spawn_admin_listener(listen_addr: String, state: Arc<AdminState>) -> Result<()> {
    // Bound through the one place that answers "how is this surface reached"
    // (admin_listen.rs). An absolute path gives a unix socket at mode 0600, where the OS
    // decides who may connect; anything else is a loopback TCP port, which every local
    // process and any SSRF can reach — and which now says so at every start.
    crate::admin_listen::serve_admin(
        "signerlist-admin-listen",
        &listen_addr,
        router(state),
        "signerlist-update",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR_A: &str = "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH";
    const ADDR_B: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
    const ADDR_C: &str = "rNrjh1KGZk2jBR3wPfAQnoidtFFYQKbQn2";
    const ADDR_D: &str = "rwoAC7KZD3UYtzpWSB4jQUt1qvQjhqXTUn";

    #[test]
    fn build_unsigned_tx_shape_matches_validator() {
        // The Phase 2.2-A `validate_signerlist_set_specific` accepts
        // {Account, TransactionType, Sequence, Fee, SigningPubKey,
        // SignerQuorum, SignerEntries[3..=8 with weight=1]}. This test
        // locks the constructor's output against that shape so a future
        // refactor can't drift the two apart silently.
        let entries = vec![ADDR_A.to_string(), ADDR_B.to_string(), ADDR_C.to_string()];
        let tx = build_unsigned_tx(ADDR_D, 42, 500, 2, &entries);
        assert_eq!(tx["TransactionType"], "SignerListSet");
        assert_eq!(tx["Account"], ADDR_D);
        assert_eq!(tx["Fee"], "12000");
        assert_eq!(tx["Sequence"], 42);
        assert_eq!(tx["LastLedgerSequence"], 500);
        assert_eq!(tx["SigningPubKey"], "");
        assert_eq!(tx["SignerQuorum"], 2);
        let entries_arr = tx["SignerEntries"].as_array().expect("array");
        assert_eq!(entries_arr.len(), 3);
        for (i, e) in entries_arr.iter().enumerate() {
            assert_eq!(e["SignerEntry"]["Account"], entries[i]);
            assert_eq!(e["SignerEntry"]["SignerWeight"], 1);
        }
    }

    #[test]
    fn parse_signer_list_extracts_entries_and_quorum() {
        let resp = serde_json::json!({
            "result": {
                "account_objects": [
                    {
                        "LedgerEntryType": "SignerList",
                        "SignerQuorum": 2,
                        "SignerEntries": [
                            {"SignerEntry": {"Account": ADDR_A, "SignerWeight": 1}},
                            {"SignerEntry": {"Account": ADDR_B, "SignerWeight": 1}},
                            {"SignerEntry": {"Account": ADDR_C, "SignerWeight": 1}},
                        ],
                    }
                ]
            }
        });
        let (entries, quorum) = parse_signer_list_response(&resp).expect("parse");
        assert_eq!(entries.len(), 3);
        assert_eq!(quorum, 2);
        assert!(entries.iter().any(|(a, _w)| a == ADDR_A));
        assert!(
            entries.iter().all(|(_a, w)| *w == 1),
            "fixture is uniform weight 1"
        );
    }

    #[test]
    fn parse_signer_list_reads_nonuniform_weights_it_does_not_hardcode_one() {
        // A skewed SignerWeight must survive parsing so the genesis cosign-ready check can
        // reject it; a parser that dropped weights (or hardcoded 1) would hide the gap.
        let resp = serde_json::json!({
            "result": { "account_objects": [ {
                "LedgerEntryType": "SignerList",
                "SignerQuorum": 2,
                "SignerEntries": [
                    {"SignerEntry": {"Account": ADDR_A, "SignerWeight": 2}},
                    {"SignerEntry": {"Account": ADDR_B, "SignerWeight": 1}},
                    {"SignerEntry": {"Account": ADDR_C, "SignerWeight": 1}},
                ],
            } ] }
        });
        let (entries, _quorum) = parse_signer_list_response(&resp).expect("parse");
        let wa = entries.iter().find(|(a, _)| a == ADDR_A).unwrap().1;
        assert_eq!(wa, 2, "the skewed weight must be read, not normalised to 1");
    }

    #[test]
    fn parse_signer_list_skips_non_signerlist_objects() {
        let resp = serde_json::json!({
            "result": {
                "account_objects": [
                    {"LedgerEntryType": "RippleState"},
                    {
                        "LedgerEntryType": "SignerList",
                        "SignerQuorum": 3,
                        "SignerEntries": [
                            {"SignerEntry": {"Account": ADDR_A, "SignerWeight": 1}},
                            {"SignerEntry": {"Account": ADDR_B, "SignerWeight": 1}},
                            {"SignerEntry": {"Account": ADDR_C, "SignerWeight": 1}},
                        ],
                    }
                ]
            }
        });
        let (entries, quorum) = parse_signer_list_response(&resp).expect("parse");
        assert_eq!(entries.len(), 3);
        assert_eq!(quorum, 3);
    }

    #[test]
    fn parse_signer_list_rejects_no_signerlist() {
        let resp = serde_json::json!({
            "result": {
                "account_objects": [
                    {"LedgerEntryType": "RippleState"},
                ]
            }
        });
        let err = parse_signer_list_response(&resp).unwrap_err();
        assert!(format!("{err}").contains("has no SignerList"));
    }

    #[test]
    fn parse_signer_list_rejects_missing_account_objects() {
        let resp = serde_json::json!({"result": {}});
        let err = parse_signer_list_response(&resp).unwrap_err();
        assert!(format!("{err}").contains("missing result.account_objects"));
    }
}
