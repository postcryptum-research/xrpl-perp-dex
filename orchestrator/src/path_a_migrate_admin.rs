//! REQ-8 PRG-2 part 4/4 — POST /admin/migrate-state endpoint.
//!
//! Closes PRG-2 (production transport layer). Operator-driven HTTP
//! admin route on a loopback-only listener that constructs a
//! production `ComposedEnclaveApi<HttpEnclaveApi, LibP2PDelegationCollector>`,
//! drives the migration ceremony state machine to completion, and
//! returns the result.
//!
//! Listener is loopback-only by construction (mirrors
//! path_a_redkg::spawn_admin_listener and signerlist_update). Off by
//! default; gated by CLI flag `--migrate-admin-listen 127.0.0.1:7095`
//! (or whatever port the operator picks).

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::post,
    Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{error, info};

use crate::p2p::PathADelegationRelay;
use crate::path_a_ceremony::{CeremonyDriver, CeremonyParams, CeremonyState};
use crate::path_a_delegation::{ComposedEnclaveApi, LibP2PDelegationCollector};
use crate::path_a_http_client::HttpEnclaveApi;

/// Shared state injected into the admin route. Constructed in main.rs
/// from the libp2p delegation-relay sender + operator-configured
/// defaults (which can be overridden per-request).
pub struct AdminState {
    /// Sender into the p2p run-loop's delegation-collection channel
    /// (wired via `P2PNode::set_path_a_delegation_channel`).
    pub path_a_delegation_tx: mpsc::Sender<PathADelegationRelay>,
    /// Default OLD enclave HTTPS base URL; request body can override.
    pub default_old_api_base: String,
    /// Default NEW enclave HTTPS base URL; request body can override.
    pub default_new_api_base: String,
    /// The enclave THIS orchestrator serves (its `--enclave-url`). NEW may never be this one:
    /// a dry run stops NEW and deletes its sealed files.
    pub own_enclave_base: String,
    /// Operator roster authority (model B): the migrate-state route requires a signed request
    /// from an operator the roster permits. Fail-closed when no roster is configured.
    pub authority: std::sync::Arc<crate::operator_roster::RosterAuthority>,
}

#[derive(Debug, Deserialize)]
pub struct MigrateStateRequest {
    /// 64-char hex of the new MRENCLAVE the operator quorum agreed on.
    pub expected_mrenclave_new: String,
    /// Override default_old_api_base if present.
    #[serde(default)]
    pub old_api_base: Option<String>,
    /// Override default_new_api_base if present.
    #[serde(default)]
    pub new_api_base: Option<String>,
    /// Per-request timeout override for delegation collection (seconds).
    /// Defaults to 30s if omitted (LibP2PDelegationCollector default).
    #[serde(default)]
    pub delegation_timeout_secs: Option<u64>,
    /// REQ-β4.2 (RESP-β4.2 Q-β4.2-2): same route + flag, NOT a separate route
    /// (OPS-AM-2 fidelity — the dry-run must exercise the identical code). When
    /// true, rehearse export → import → durability and STOP before OLD retires
    /// (the point of no return). Defaults to false (a real ceremony).
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// Log mode: the cut `log-cut-preflight` printed. Both or neither; a log-mode OLD refuses an
    /// export without them (the orchestrator checks OLD's head against them first).
    #[serde(default)]
    pub expected_log_seq: Option<u64>,
    #[serde(default)]
    pub expected_log_chain_hash_hex: Option<String>,
    /// The governance bundle authorizing this migration (`sign-patha-migrate-descriptor` per role,
    /// `gov-combine-sigs`). The new enclave refuses to import without it.
    #[serde(default)]
    pub migration_gov_sigs_hex: Option<String>,
    /// Log mode, dry run: NEW computes its view digest in a newer format than OLD (a field the old
    /// view never had). The startup load checks the carried content in OLD's format and refuses
    /// the boot on any mismatch, so NEW's reported digest may then differ from OLD's while the head
    /// (seq, chain hash) and the allowlist head must still be equal. Off by default: a bump that
    /// does not change the view format keeps the byte-equal digest check.
    #[serde(default)]
    pub view_digest_format_change: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct MigrateStateResponse {
    pub status: &'static str,
    pub ceremony_nonce_hex: String,
    pub mrenclave_new_hex: String,
    pub manifest_hash_hex: String,
    /// True if this was a dry-run rehearsal (OLD NOT retired). The operator UI
    /// must show "ready to migrate" only after a dry-run PASS (OPS-AM-5).
    pub dry_run: bool,
    /// Step 5a — what BOOTING the new enclave on the migrated state proved. Present on a
    /// dry-run, and carried in the RESPONSE rather than only the log so a skipped or failed
    /// boot cannot be read as a pass by anyone looking at the one line this returns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_proof: Option<crate::node_deploy::BootProof>,
    /// Why step 5a failed, when it did. `status` alone would not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_failure: Option<String>,
    /// Things a SOUND migration still leaves for the operator to redo. In the response
    /// and not just the log, because a mandatory follow-up nobody is handed is one that
    /// gets forgotten.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub followups: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    status: &'static str,
    message: String,
    /// Final ceremony state when the error fired — operator log gets
    /// "Failed at ImportRequested" instead of just an opaque message.
    state: Option<&'static str>,
}

fn state_label(s: CeremonyState) -> &'static str {
    match s {
        CeremonyState::Idle => "idle",
        CeremonyState::PreparingHandshake => "preparing_handshake",
        CeremonyState::KeypairRequested => "keypair_requested",
        CeremonyState::CollectingDelegation => "collecting_delegation",
        CeremonyState::ExportRequested => "export_requested",
        CeremonyState::ImportRequested => "import_requested",
        CeremonyState::ConfirmationRequested => "confirmation_requested",
        CeremonyState::Succeeded => "succeeded",
        CeremonyState::DryRunComplete => "dry_run_complete",
        CeremonyState::Failed => "failed",
    }
}

async fn handle_migrate_state(
    State(state): State<Arc<AdminState>>,
    Json(req): Json<MigrateStateRequest>,
) -> impl IntoResponse {
    let old_base = req
        .old_api_base
        .unwrap_or_else(|| state.default_old_api_base.clone());
    let new_base = req
        .new_api_base
        .unwrap_or_else(|| state.default_new_api_base.clone());

    info!(
        mrenclave_new = %req.expected_mrenclave_new,
        old_base = %old_base,
        new_base = %new_base,
        "admin: migrate-state ceremony driver invoked"
    );

    let refuse = |message: String| {
        error!(%message, "admin: migrate-state refused before the ceremony started");
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                status: "error",
                message,
                state: None,
            }),
        )
            .into_response()
    };
    let dry_run = req.dry_run.unwrap_or(false);
    let view_format_change = req.view_digest_format_change.unwrap_or(false);
    let expected_log_cut = match crate::path_a_ceremony::LogCut::from_parts(
        req.expected_log_seq,
        req.expected_log_chain_hash_hex.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => return refuse(format!("{e:#}")),
    };
    let migration_gov_sigs =
        match req.migration_gov_sigs_hex.as_deref() {
            None => return refuse(
                "migration_gov_sigs_hex is required: the new enclave imports only a migration the \
             governance key authorized (sign-patha-migrate-descriptor, then gov-combine-sigs)"
                    .to_string(),
            ),
            Some(h) => match hex::decode(h.trim_start_matches("0x")) {
                Ok(b) if !b.is_empty() && b.len() % 64 == 0 => b,
                _ => {
                    return refuse(
                        "migration_gov_sigs_hex must be hex, a non-empty multiple of 64 bytes"
                            .to_string(),
                    )
                }
            },
        };
    let ports = (|| -> anyhow::Result<(u16, u16)> {
        let old_port = crate::node_deploy::port_of_base(&old_base)?;
        let new_port = crate::node_deploy::port_of_base(&new_base)?;
        let own_port = crate::node_deploy::port_of_base(&state.own_enclave_base)?;
        crate::node_deploy::check_migration_ports(old_port, new_port, own_port)?;
        Ok((old_port, new_port))
    })();
    let (old_port, new_port) = match ports {
        Ok(p) => p,
        Err(e) => return refuse(format!("{e:#}")),
    };
    // The dry run's boot check and cleanup act on a slot's unit and accounts dir, so both
    // slots are resolved from the ports BEFORE anything runs. A real run does not touch them.
    let slots = if dry_run {
        let resolved = (|| -> anyhow::Result<_> {
            let old_slot = crate::node_deploy::resolve_slot(old_port)?;
            let new_slot = crate::node_deploy::resolve_slot(new_port)?;
            anyhow::ensure!(
                old_slot != new_slot,
                "OLD and NEW resolve to the same slot {}",
                new_slot.deploy_dir
            );
            Ok((old_slot, new_slot))
        })();
        match resolved {
            Ok(s) => Some(s),
            Err(e) => return refuse(format!("dry run needs both slots resolved: {e:#}")),
        }
    } else {
        None
    };

    let http = match HttpEnclaveApi::new() {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    status: "error",
                    message: format!("HttpEnclaveApi build failed: {e}"),
                    state: None,
                }),
            )
                .into_response();
        }
    };

    let mut delegation = LibP2PDelegationCollector::new(state.path_a_delegation_tx.clone());
    if let Some(secs) = req.delegation_timeout_secs {
        delegation = delegation.with_timeout(Duration::from_secs(secs));
    }

    let api = ComposedEnclaveApi { http, delegation };
    let mut driver = CeremonyDriver::new(api);
    let params = CeremonyParams {
        expected_mrenclave_new: req.expected_mrenclave_new,
        old_api_base: old_base,
        new_api_base: new_base,
        dry_run,
        expected_log_cut,
        migration_gov_sigs,
    };

    match driver.run(&params).await {
        Ok(success) => {
            let mut boot_proof = None;
            let mut boot_failure = None;
            let mut followups: Vec<String> = Vec::new();
            let status: &'static str = if success.dry_run {
                info!(
                    mrenclave_new = %success.mrenclave_new_hex,
                    ceremony_nonce = %success.ceremony_nonce_hex,
                    "admin: export+import+durability rehearsed, OLD NOT retired (point of no \
                     return not crossed). Step 5a next — this is NOT yet a dry-run PASS."
                );
                // STEP 5A, AND IT RUNS BEFORE THE RESET — the ordering is the whole point.
                //
                // The reset below deletes the migrated set so the real ceremony starts clean.
                // Until this commit it ran immediately, which meant the only restart in the
                // rehearsal booted NEW on an EMPTY directory while the runbook claimed the dry
                // run included "BOOT the new enclave on migrated state". The startup load — the
                // place β18 verifies its section stamp, and the place a mismatch refuses to boot
                // by design — was never exercised by the thing gating the ceremony.
                //
                // A dry run is only a PASS if this passes too. On failure the migrated set is
                // deliberately LEFT in place for diagnosis; the next rehearsal's reset clears it.
                let (old_slot, new_slot) = slots.expect("resolved above for every dry run");
                match crate::node_deploy::boot_new_on_migrated_state(
                    new_slot,
                    new_port,
                    old_slot,
                    old_port,
                    params.expected_log_cut.as_ref(),
                )
                .await
                {
                    Ok(proof) => {
                        let verdict = crate::node_deploy::judge_boot_proof(
                            &proof,
                            view_format_change,
                        );
                        boot_proof = Some(proof);
                        match verdict {
                            Err(why) => {
                                error!(reason = %why, "admin: STEP 5A FAILED — the dry run is NOT \
                                    a pass. NEW's migrated set is left in place for diagnosis. \
                                    Do NOT run the real ceremony.");
                                boot_failure = Some(why);
                                "dry-run-boot-failed"
                            }
                            Ok(()) => {
                                info!(
                                    "admin: step 5a PASS — NEW booted on the migrated state \
                                       through the startup load path"
                                );
                                // A sound migration can still leave REQUIRED follow-up.
                                // At WARN and in the response both: a mandatory step that
                                // lives only in someone's memory is not a step.
                                for f in crate::node_deploy::boot_followups(
                                    boot_proof.as_ref().expect("set just above"),
                                ) {
                                    tracing::warn!(followup = %f,
                                        "admin: REQUIRED after promotion");
                                    followups.push(f);
                                }
                                // Part C: reset NEW to empty so the REAL ceremony starts clean.
                                // OLD stayed byte-for-byte inert throughout.
                                match crate::node_deploy::reset_new_side_after_dry_run(new_slot)
                                    .await
                                {
                                    Ok(()) => {
                                        info!(
                                            "admin: DRY-RUN PASS — NEW reset to empty, real \
                                               ceremony is cleared to run"
                                        );
                                        "dry-run-ok"
                                    }
                                    Err(e) => {
                                        error!(error = %format!("{e:#}"), unit = new_slot.unit,
                                            dir = new_slot.deploy_dir, "admin: DRY-RUN PASSED but \
                                            NEW-reset FAILED — operator MUST clear NEW's accounts \
                                            dir + restart NEW before the real ceremony");
                                        "dry-run-ok-reset-failed"
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        // Could not even perform the boot. NOT a pass: an unrun check and a
                        // passed check must never share a status string.
                        error!(error = %format!("{e:#}"), "admin: step 5a could not be RUN — the dry run is not \
                            a pass and NEW's set is left in place");
                        boot_failure = Some(format!("step 5a could not be run: {e:#}"));
                        "dry-run-boot-not-run"
                    }
                }
            } else {
                info!(
                    mrenclave_new = %success.mrenclave_new_hex,
                    ceremony_nonce = %success.ceremony_nonce_hex,
                    "admin: ceremony succeeded — OLD retired, operator runs promotion sequence next"
                );
                "ok"
            };
            (
                StatusCode::OK,
                Json(MigrateStateResponse {
                    status,
                    ceremony_nonce_hex: success.ceremony_nonce_hex,
                    mrenclave_new_hex: success.mrenclave_new_hex,
                    manifest_hash_hex: success.manifest_hash_hex,
                    dry_run: success.dry_run,
                    boot_proof,
                    boot_failure,
                    followups,
                }),
            )
                .into_response()
        }
        Err(e) => {
            let final_state = state_label(driver.state());
            error!(state = %final_state, error = %format!("{e:#}"), "admin: ceremony failed");
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    status: "error",
                    message: format!("{e:#}"),
                    state: Some(final_state),
                }),
            )
                .into_response()
        }
    }
}

pub fn router(state: Arc<AdminState>) -> Router {
    let authority = state.authority.clone();
    Router::new()
        .route("/admin/migrate-state", post(handle_migrate_state))
        .with_state(state)
        // Model B: migrate-state moves sealed state to a new enclave — gated by the roster.
        .layer(axum::middleware::from_fn_with_state(
            authority,
            crate::auth::operator_only,
        ))
}

/// Bind a 127.0.0.1-only admin HTTP listener. Errors if listen_addr
/// resolves to a non-loopback socket — same loopback-only discipline
/// as path_a_redkg / signerlist_update / dkg_coordinate.
pub async fn spawn_admin_listener(
    listen_addr: String,
    state: Arc<AdminState>,
) -> anyhow::Result<()> {
    // Bound through the one place that answers "how is this surface reached"
    // (admin_listen.rs). An absolute path gives a unix socket at mode 0600, where the OS
    // decides who may connect; anything else is a loopback TCP port, which every local
    // process and any SSRF can reach — and which now says so at every start.
    crate::admin_listen::serve_admin(
        "migrate-admin-listen",
        &listen_addr,
        router(state),
        "migrate-state",
    )
    .await
}

// ── tests ────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_label_covers_all_variants() {
        // Belt-and-braces: forces a future CeremonyState variant addition
        // to update this match. If a new state ships unmapped, this test
        // still passes (compiler exhaustiveness check on state_label
        // catches that). Test just sanity-checks every existing variant
        // produces a non-empty label.
        for s in [
            CeremonyState::Idle,
            CeremonyState::PreparingHandshake,
            CeremonyState::KeypairRequested,
            CeremonyState::CollectingDelegation,
            CeremonyState::ExportRequested,
            CeremonyState::ImportRequested,
            CeremonyState::ConfirmationRequested,
            CeremonyState::Succeeded,
            CeremonyState::Failed,
        ] {
            assert!(!state_label(s).is_empty());
        }
    }

    #[tokio::test]
    async fn spawn_admin_listener_rejects_non_loopback() {
        let (tx, _rx) = mpsc::channel(1);
        let state = Arc::new(AdminState {
            path_a_delegation_tx: tx,
            default_old_api_base: "https://localhost:9088".into(),
            default_new_api_base: "https://localhost:9089".into(),
            own_enclave_base: "https://localhost:9088".into(),
            authority: std::sync::Arc::new(crate::operator_roster::RosterAuthority::fail_closed()),
        });
        let err = spawn_admin_listener("0.0.0.0:7095".into(), state)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    #[test]
    fn migrate_state_request_accepts_minimal_body() {
        let body = r#"{"expected_mrenclave_new":"abc"}"#;
        let req: MigrateStateRequest = serde_json::from_str(body).unwrap();
        assert_eq!(req.expected_mrenclave_new, "abc");
        assert!(req.old_api_base.is_none());
        assert!(req.new_api_base.is_none());
        assert!(req.delegation_timeout_secs.is_none());
    }

    #[test]
    fn migrate_state_request_accepts_full_body() {
        let body = r#"{
            "expected_mrenclave_new":"deadbeef",
            "old_api_base":"https://x",
            "new_api_base":"https://y",
            "delegation_timeout_secs":120
        }"#;
        let req: MigrateStateRequest = serde_json::from_str(body).unwrap();
        assert_eq!(req.expected_mrenclave_new, "deadbeef");
        assert_eq!(req.old_api_base.as_deref(), Some("https://x"));
        assert_eq!(req.new_api_base.as_deref(), Some("https://y"));
        assert_eq!(req.delegation_timeout_secs, Some(120));
    }
}
