//! β3.2b — the membership-change admin trigger.
//!
//! The single operator-facing entrypoint that drives the whole β flow end to
//! end on one POST: collect the off-chain quorum's consent for a new signer set
//! and seal it on every node (β1 `run_membership_change`), then produce, submit
//! and confirm the XRPL `SignerListSet` projection of that sealed epoch (β2
//! `run_projection`). Loopback-only admin listener (mirrors the
//! `signerlist_update` admin).
//!
//! It composes the already-audited pieces — `LibP2PMembershipCollector`,
//! `HttpEpochDigestSource`, `LibP2PMembershipApplier` (the p2p apply-broadcast),
//! `LibP2PProjectionSubmitter` — so this module is plumbing, not new logic.
//!
//! Topology note (X-C1): the enclave admin API is loopback-only, so the seal +
//! confirmation are NOT POSTed to remote node enclaves. They ride the p2p
//! apply-broadcast (`LibP2PMembershipApplier`): the driving node broadcasts ONE
//! apply and every node applies it to its OWN localhost enclave + acks. Only the
//! LOCAL epoch-digest read is a direct (loopback) HTTP GET.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::membership_apply::LibP2PMembershipApplier;
use crate::membership_canonical::SignerEntry;
use crate::membership_coordinator::{
    run_genesis_bootstrap, run_membership_change, LibP2PMembershipCollector, NodeSealResult,
};
use crate::membership_http::HttpEpochDigestSource;
use crate::membership_projection::{run_projection, NodeConfirmResult, ProjectionRequest};
use crate::membership_submit::LibP2PProjectionSubmitter;
use crate::p2p::{MembershipApplyRelay, MembershipEpochRelay, MembershipSignerWire, SigningRelay};
use crate::signerlist_update::fetch_account_sequence;
use crate::xrpl_signer::decode_xrpl_address;

/// SignerListSet projection fee floor (matches the policy validator).
const FEE_DROPS: u64 = 12_000;

pub struct MembershipAdminState {
    pub xrpl_url: String,
    /// Escrow as raw 20-byte AccountID (the authority record's key).
    pub escrow: [u8; 20],
    /// Escrow r-address (for the XRPL sequence fetch + the projection Account).
    pub escrow_r_address: String,
    /// Local enclave admin base, e.g. `https://localhost:9089` (epoch-digest GET
    /// is the only direct enclave call — loopback).
    pub enclave_base: String,
    /// Cluster roster size — the number of nodes expected to ack each apply
    /// broadcast (seal, then confirmation). A shortfall is reported so the
    /// operator retries; it is NOT a list of reachable URLs (the enclave admin
    /// API is loopback-only, X-C1 — apply rides the p2p broadcast, not HTTP).
    pub cluster_size: usize,
    /// Drives `LibP2PMembershipCollector` (the β1 consent bundle).
    pub membership_epoch_tx: mpsc::Sender<MembershipEpochRelay>,
    /// Drives `LibP2PMembershipApplier` (the β1 seal + β2 confirm apply-broadcast).
    pub membership_apply_tx: mpsc::Sender<MembershipApplyRelay>,
    /// The XRPL multisig signing relay (the β2 projection signatures).
    pub signing_tx: mpsc::Sender<SigningRelay>,
    /// The CURRENT on-chain signer set authorising the projection — each is
    /// (r-address, 20-byte AccountID hex). The outgoing quorum signs the
    /// SignerListSet (sync-before-spend: still on-chain through the window).
    pub current_signers: Vec<(String, String)>,
    pub current_quorum: u32,
    /// This node's own signing AccountID, if configured. Excluded from the early
    /// attested-newcomer check (a node never attests itself).
    pub local_account_id: Option<[u8; 20]>,
    /// β4 Thread B: drives `LibP2PGovernanceBundleCollector` (the governance +
    /// reproducible-build bundles for a trusted-MRENCLAVE allowlist op).
    pub mrenclave_governance_tx: mpsc::Sender<crate::p2p::MrenclaveGovernanceRelay>,
    /// #131 AC-BASE-2″ P2-c: drives `LibP2PSpvBaselineCollector` (the SPV backing-gate
    /// ceremony — broadcast one proof, collect 2-of-N SPV cosignatures, apply).
    pub spv_baseline_tx: mpsc::Sender<crate::p2p::SpvBaselineRelay>,
    /// #131 AC-BASE-2″ P2-c: the SPV baseline APPLY-broadcast channel. After the bundle is
    /// assembled, the ceremony broadcasts the proof + bundle so EVERY node seals its own
    /// custody floor (the leader-only apply left validators unsealed → they failed to arm -84).
    pub spv_baseline_apply_tx: mpsc::Sender<crate::p2p::SpvBaselineApplyRelay>,
    /// #131 §6: drives `LibP2PUnlPolicyCollector` (quorum fraction + freshness anchor).
    pub unl_policy_tx: mpsc::Sender<crate::p2p::UnlPolicyRelay>,
    /// #131 sweep Finding 2: drives `LibP2PUnlStatusCollector` — the read-only
    /// cross-node status query. Separate channel from the ceremony above because
    /// it proposes nothing and applies nothing.
    pub unl_status_tx: mpsc::Sender<crate::p2p::UnlStatusRelay>,
    /// #131 AC-BASE (a): the operator-capital excluded senders as 20-byte XRPL AccountID
    /// hex (decoded from OPERATOR_CAPITAL_SENDERS — the SAME config the scanner uses),
    /// committed into the baseline marker's excluded_senders_hash.
    pub operator_capital_account_ids: Vec<String>,
    /// The operator roster authority. The `operator_only` layer admits only a request signed by
    /// an operator the roster permits THAT route's op. A fail-closed authority (no roster) refuses
    /// everything — this surface then serves nothing, which on testnet construction is acceptable.
    pub authority: std::sync::Arc<crate::operator_roster::RosterAuthority>,
}

#[derive(Debug, Deserialize)]
pub struct MembershipChangeRequest {
    /// The full proposed new signer set (r-addresses). Equal-weight (1 each),
    /// matching the cluster convention + the projection policy gate.
    pub new_signers: Vec<String>,
    /// The new SignerQuorum.
    pub quorum: u32,
    /// decision (b): the operator-authorized transition descriptor. `op` (1=ADD/2=REMOVE/3=SET);
    /// `new_member_mrenclave_hex` the 32-byte measurement of the member being added (hex, omit or
    /// all-zero for REMOVE/SET); `descriptor_sigs_hex` the concatenated 64-byte ed25519
    /// signature(s) over the in-enclave descriptor digest, produced by the operator's
    /// sign-descriptor subcommand with the governance key. Defaulted so an older client that omits
    /// them produces a consent that FAIL-CLOSES in the enclave (no valid descriptor), never one
    /// that is silently accepted.
    #[serde(default = "default_op_set")]
    pub op: u8,
    #[serde(default)]
    pub new_member_mrenclave_hex: String,
    #[serde(default)]
    pub descriptor_sigs_hex: String,
}

fn default_op_set() -> u8 {
    crate::membership_coordinator::MEMBERSHIP_DESC_OP_SET
}

#[derive(Debug, Serialize)]
pub struct MembershipChangeResponse {
    pub status: String,
    pub proposed_epoch: u64,
    pub message_hash_hex: String,
    pub sealed_nodes: usize,
    pub projection_tx_hash_hex: Option<String>,
    pub projection_ledger_index: Option<u64>,
    pub confirmed_nodes: usize,
    /// WHICH nodes did not apply, and why. Empty on full success.
    pub failed_nodes: Vec<FailedNode>,
    pub message: String,
}

/// Operator-facing record of a node that did NOT apply.
///
/// Every partial-outcome message here tells the operator to "retry the failed
/// nodes". Reporting only a COUNT makes that instruction impossible to follow
/// from the response: the operator is told 2-of-3 and has to go find the third
/// by hand. `NodeSealResult`/`NodeConfirmResult` carry the node and the error
/// all the way to this boundary, where they were dropped -- the same defect as
/// echoing the request instead of the outcome, on the paths that matter most,
/// because a partial apply leaves the cluster's membership split.
#[derive(Debug, Serialize)]
pub struct FailedNode {
    pub node: String,
    pub error: Option<String>,
}

/// True when nothing was applied and every NAMED node gave a definitive enclave refusal
/// (a refused descriptor, or a no-op the enclave reports as unretryable). Then "retry" is the
/// wrong advice: the same request is refused again. A node that merely did not answer is not
/// a refusal, so any timeout keeps the outcome a retryable partial apply. The aggregate
/// shortfall row (`<cluster>`) names no node and is ignored.
fn is_refused_everywhere(results: &[NodeSealResult]) -> bool {
    let named: Vec<&NodeSealResult> = results.iter().filter(|r| r.node != "<cluster>").collect();
    !named.is_empty()
        && named.iter().all(|r| {
            !r.ok
                && r.error.as_deref().is_some_and(|e| {
                    e.contains("the enclave refused:") || e.contains("A RETRY CANNOT SUCCEED")
                })
        })
}

fn failed_seal_nodes(results: &[NodeSealResult]) -> Vec<FailedNode> {
    results
        .iter()
        .filter(|r| !r.ok)
        .map(|r| FailedNode {
            node: r.node.clone(),
            error: r.error.clone(),
        })
        .collect()
}

fn failed_confirm_nodes(results: &[NodeConfirmResult]) -> Vec<FailedNode> {
    results
        .iter()
        .filter(|r| !r.ok)
        .map(|r| FailedNode {
            node: r.node.clone(),
            error: r.error.clone(),
        })
        .collect()
}

/// Build one reqwest client that accepts the enclave's self-signed TLS (the
/// admin routes are loopback/self-signed; the reverse proxy fronts public TLS).
fn admin_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(30))
        .build()
        .context("build membership-admin http client")
}

/// The early attested-newcomer check against this node's LOCAL enclave (loopback).
async fn precheck_newcomers_local(
    state: &MembershipAdminState,
    newcomers: &[[u8; 20]],
) -> Result<()> {
    if newcomers.is_empty() {
        return Ok(());
    }
    let enclave =
        crate::pool_path_a_client::PoolPathAClient::new(&format!("{}/v1", state.enclave_base))?;
    crate::member_attest::precheck_newcomers(
        &enclave,
        &state.escrow,
        newcomers,
        crate::member_attest::now_ts(),
        crate::membership_projection::account_id_to_r_address,
    )
    .await
    .context("membership change: a newcomer is not attested to this node")
}

async fn drive_change(
    state: &MembershipAdminState,
    req: MembershipChangeRequest,
) -> Result<MembershipChangeResponse> {
    if state.cluster_size == 0 {
        bail!("cluster_size is zero — no nodes to apply the membership change to");
    }
    // 1. Decode the proposed r-addresses → the sealed-form signer set.
    let mut new_signers: Vec<SignerEntry> = Vec::with_capacity(req.new_signers.len());
    for addr in &req.new_signers {
        let account_id =
            decode_xrpl_address(addr).with_context(|| format!("invalid r-address {addr}"))?;
        new_signers.push(SignerEntry {
            account_id,
            weight: 1,
        });
    }

    // The only direct enclave call is the LOCAL epoch-digest GET (loopback);
    // seal + confirm ride the p2p apply-broadcast.
    let client = admin_http_client()?;

    // 2. β1: collect the off-chain quorum consent, then apply the SAME sealed
    //    `(statement, bundle)` to every node via the p2p apply-broadcast (the
    //    enclave admin API is loopback-only, X-C1 — each node seals locally).
    let digest_src = HttpEpochDigestSource::new(client, state.enclave_base.clone());
    let collector = LibP2PMembershipCollector::new(state.membership_epoch_tx.clone());
    // D-2 (REQ-β3.2c): hand the applier this node's OUTGOING (M-1) set — its own
    // current on-chain signer set — so the `Seal` payload carries it and every
    // node retains the complete `(authority, attesting, bundle)` tuple for later
    // serving a joining newcomer. Equal-weight (1 each), the cluster convention.
    let attesting_signers: Vec<MembershipSignerWire> = state
        .current_signers
        .iter()
        .map(|(_r_addr, account_id_hex)| MembershipSignerWire {
            account_id_hex: account_id_hex.clone(),
            weight: 1,
        })
        .collect();
    let applier =
        LibP2PMembershipApplier::new(state.membership_apply_tx.clone(), state.cluster_size)
            .with_attesting(attesting_signers, state.current_quorum);
    // decision (b): op must be one of the known transition kinds. This is input hygiene, not the
    // authority check (that is the enclave's) — an unknown op would just fail-close in the enclave
    // anyway, but rejecting it here gives the operator a clear message.
    use crate::membership_coordinator::{
        MEMBERSHIP_DESC_OP_ADD, MEMBERSHIP_DESC_OP_REMOVE, MEMBERSHIP_DESC_OP_SET,
    };
    if req.op != MEMBERSHIP_DESC_OP_ADD
        && req.op != MEMBERSHIP_DESC_OP_REMOVE
        && req.op != MEMBERSHIP_DESC_OP_SET
    {
        anyhow::bail!(
            "membership-change: unknown op {} (expected 1=ADD, 2=REMOVE, 3=SET)",
            req.op
        );
    }
    // decode the operator-provided descriptor. Lenient — a bad member hash or
    // odd-length sigs is not trusted here; the enclave is the gate and will refuse. A missing
    // descriptor ⇒ empty sigs ⇒ the enclave fail-closes (-45).
    let new_member_mrenclave: [u8; 32] = {
        let mut m = [0u8; 32];
        if let Ok(bytes) = hex::decode(req.new_member_mrenclave_hex.trim_start_matches("0x")) {
            if bytes.len() == 32 {
                m.copy_from_slice(&bytes);
            }
        }
        m
    };
    let descriptor_sigs: Vec<u8> =
        hex::decode(req.descriptor_sigs_hex.trim_start_matches("0x")).unwrap_or_default();
    // Early check: every newcomer must be an attested member in THIS node's enclave, or the
    // enclave refuses the consent. Say so before collecting anything.
    {
        let current: Vec<[u8; 20]> = state
            .current_signers
            .iter()
            .filter_map(|(r, _)| decode_xrpl_address(r).ok())
            .collect();
        let proposed: Vec<[u8; 20]> = new_signers.iter().map(|e| e.account_id).collect();
        precheck_newcomers_local(
            state,
            &crate::member_attest::newcomers(&proposed, &current, state.local_account_id.as_ref()),
        )
        .await?;
    }
    let change = run_membership_change(
        state.escrow,
        new_signers.clone(),
        req.quorum,
        req.op,
        new_member_mrenclave,
        descriptor_sigs,
        &digest_src,
        &collector,
        &applier,
    )
    .await
    .context("β1 membership change (collect consent + seal across the cluster)")?;

    let sealed_nodes = change.node_results.iter().filter(|r| r.ok).count();
    if !change.all_sealed() {
        return Ok(MembershipChangeResponse {
            status: "partial_seal".into(),
            proposed_epoch: change.proposed_epoch,
            message_hash_hex: hex::encode(change.message_hash),
            sealed_nodes,
            projection_tx_hash_hex: None,
            projection_ledger_index: None,
            confirmed_nodes: 0,
            failed_nodes: failed_seal_nodes(&change.node_results),
            message: "epoch sealed on a subset of nodes; projection NOT attempted — \
                      retry the failed nodes (idempotent) before projecting"
                .into(),
        });
    }

    // 3. β2: produce + submit + confirm the XRPL SignerListSet projection.
    let sequence = fetch_account_sequence(&state.xrpl_url, &state.escrow_r_address)
        .await
        .context("fetch escrow sequence for the projection")?;
    let last_ledger_sequence =
        crate::signerlist_update::governance_last_ledger(&state.xrpl_url).await?;
    let proj_req = ProjectionRequest {
        escrow: state.escrow,
        sequence,
        last_ledger_sequence,
        fee_drops: FEE_DROPS,
        signers: new_signers,
        quorum: req.quorum,
        // β4 Thread A (AC-β4-A1): forward the SAME β1 bundle that just authorised
        // this epoch — each signer's enclave requires it to cosign the projection.
        quorum_bundle_hex: change.quorum_bundle_hex.clone(),
    };
    let submitter = LibP2PProjectionSubmitter::new(
        state.signing_tx.clone(),
        state.xrpl_url.clone(),
        state.current_signers.clone(),
        state.current_quorum,
    );
    let proj = run_projection(&proj_req, &submitter, &applier)
        .await
        .context("β2 projection (render + submit + confirm across the cluster)")?;

    let confirmed_nodes = proj.node_results.iter().filter(|r| r.ok).count();
    let status = if proj.all_recorded() {
        "ok"
    } else {
        "projection_partial_record"
    };
    Ok(MembershipChangeResponse {
        status: status.into(),
        proposed_epoch: change.proposed_epoch,
        message_hash_hex: hex::encode(change.message_hash),
        sealed_nodes,
        projection_tx_hash_hex: Some(hex::encode(proj.tx_hash)),
        projection_ledger_index: Some(proj.ledger_index),
        confirmed_nodes,
        failed_nodes: failed_confirm_nodes(&proj.node_results),
        message: if proj.all_recorded() {
            "membership changed + projected + confirmed on all nodes".into()
        } else {
            "projection landed but confirmation not recorded on all nodes — \
             retry the failed nodes (ERR_ALREADY_CONFIRMED is idempotent)"
                .into()
        },
    })
}

async fn handle_membership_change(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<MembershipChangeRequest>,
) -> impl IntoResponse {
    info!(
        new_size = req.new_signers.len(),
        quorum = req.quorum,
        "β membership-change requested"
    );
    match drive_change(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "β membership-change failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

// ── β4 Thread A — genesis bootstrap trigger (seal the founding epoch 1) ──────
//
// β3.2 live-wiring for the genesis case (#122): `drive_change` above is
// transitions-only (it reads the CURRENT epoch digest and requires an already
// sealed epoch). A fresh cluster has no epoch 0 to transition from, so genesis
// takes the self-authorising path `run_genesis_bootstrap` →
// `ecall_bootstrap_from_quorum_attestation`: the founding members attest their
// own founding epoch (attesting set == authority set). Composes the SAME
// already-audited pieces (`LibP2PMembershipCollector`, `LibP2PMembershipApplier`
// via `apply_genesis`) — plumbing, not new logic. No XRPL projection: the
// initial `SignerListSet` is already on-chain (escrow-init, master-signed); this
// only seals epoch 1 as each enclave's version=1 baseline so the cluster can
// cosign thereafter.
/// GAP A: does the escrow's ON-CHAIN SignerList (accounts + WEIGHTS + quorum) equal the sealed
/// founding set? Order-independent on the accounts. `false` means the cluster sealed epoch 1
/// internally but is NOT authorised on-chain -- every escrow cosign would fail tefBAD_SIGNATURE,
/// so the genesis must not claim "cosign-ready" until an operator projects the founding signers
/// (a custody SignerListSet).
fn signer_sets_match(
    onchain: &[(String, u32)],
    onchain_quorum: u32,
    founding: &[String],
    founding_quorum: u32,
) -> bool {
    if onchain_quorum != founding_quorum {
        return false;
    }
    // The cluster builds every SignerListSet with uniform SignerWeight 1 (new_signers /
    // genesis_signers above, and signerlist_update's SignerEntry builder), so the sealed founding
    // set is {account: weight 1} per r-address. Comparing accounts + quorum ONLY would ACCEPT an
    // on-chain list with the right accounts and quorum number but skewed weights ({2,1,1} @ quorum
    // 2 is effectively 1-of-signer-0 -- a weaker, DIFFERENT threshold), so compare the FULL list:
    // (account, weight) pairs AND quorum. A non-uniform on-chain weight fails the match.
    let mut a: Vec<(&str, u32)> = onchain.iter().map(|(s, w)| (s.as_str(), *w)).collect();
    a.sort_unstable();
    let mut b: Vec<(&str, u32)> = founding.iter().map(|s| (s.as_str(), 1u32)).collect();
    b.sort_unstable();
    a == b
}

async fn drive_genesis(
    state: &MembershipAdminState,
    req: MembershipChangeRequest,
) -> Result<MembershipChangeResponse> {
    if state.cluster_size == 0 {
        bail!("cluster_size is zero — no nodes to bootstrap");
    }
    // Decode the founding r-addresses → the sealed-form signer set (equal weight).
    let mut genesis_signers: Vec<SignerEntry> = Vec::with_capacity(req.new_signers.len());
    for addr in &req.new_signers {
        let account_id =
            decode_xrpl_address(addr).with_context(|| format!("invalid r-address {addr}"))?;
        genesis_signers.push(SignerEntry {
            account_id,
            weight: 1,
        });
    }

    // Founding-quorum consent (collector) → seal epoch 1 on every node via the
    // p2p apply-broadcast (applier.apply_genesis). Same X-C1 topology as a
    // transition: each node seals its OWN loopback enclave and acks.
    let collector = LibP2PMembershipCollector::new(state.membership_epoch_tx.clone());
    let applier =
        LibP2PMembershipApplier::new(state.membership_apply_tx.clone(), state.cluster_size);
    // (b)/(B) Finding 2: the baked-gov-key genesis descriptor signature(s), produced offline by
    // the operator's sign-descriptor subcommand (op=SET, epoch 1, zero sentinel prev, founding set).
    // Empty/absent → the enclave fail-closes the founding (no gov authority), never a silent accept.
    let genesis_descriptor_sigs: Vec<u8> =
        hex::decode(req.descriptor_sigs_hex.trim_start_matches("0x")).unwrap_or_default();
    // Early check: every founding member other than this node must be an attested member in
    // this node's enclave, or the enclave refuses to found the set.
    {
        let founding: Vec<[u8; 20]> = genesis_signers.iter().map(|e| e.account_id).collect();
        precheck_newcomers_local(
            state,
            &crate::member_attest::newcomers(&founding, &[], state.local_account_id.as_ref()),
        )
        .await?;
    }
    let outcome = run_genesis_bootstrap(
        state.escrow,
        genesis_signers,
        req.quorum,
        genesis_descriptor_sigs,
        &collector,
        &applier,
    )
    .await
    .context("β4 genesis bootstrap (collect founding consent + seal epoch 1 across the cluster)")?;

    let sealed_nodes = outcome.node_results.iter().filter(|r| r.ok).count();

    // GAP A fix (seam, not instance): genesis does NO projection -- the escrow SignerListSet is a
    // custody act. It USED to declare "cluster can now cosign" on the internal BELIEF that the
    // escrow-init on-chain SignerList still matched the founding set; when it does not, the cluster
    // seals epoch 1 but every on-chain escrow tx fails tefBAD_SIGNATURE ("non-signer"). VERIFY FROM
    // CHAIN that the escrow SignerList IS the founding set + quorum before claiming cosign-ready;
    // fail-closed (a fetch error or any mismatch => NOT ready) so the claim can never outrun chain.
    let onchain = crate::signerlist_update::fetch_current_signerlist(
        &state.xrpl_url,
        &state.escrow_r_address,
    )
    .await;
    let cosign_ready = match &onchain {
        Ok((onchain_signers, onchain_quorum)) => signer_sets_match(
            onchain_signers,
            *onchain_quorum,
            &req.new_signers,
            req.quorum,
        ),
        Err(_) => false,
    };

    let status = if !outcome.all_sealed() {
        "partial_seal"
    } else if cosign_ready {
        "ok"
    } else {
        "sealed_not_cosign_ready"
    };
    let message = if !outcome.all_sealed() {
        "genesis sealed on a subset of nodes -- retry the failed nodes (bootstrap is idempotent \
         under the (P) single-successor guard)"
            .to_string()
    } else if cosign_ready {
        format!(
            "genesis epoch {} sealed on all {sealed_nodes} nodes; on-chain SignerList VERIFIED == \
             founding set -- cluster can now cosign",
            outcome.proposed_epoch
        )
    } else {
        let onchain_desc = match &onchain {
            Ok((sgs, q)) => format!(
                "on-chain {{{}}} quorum {}",
                sgs.iter()
                    .map(|(a, w)| format!("{a}=w{w}"))
                    .collect::<Vec<_>>()
                    .join(","),
                q
            ),
            Err(e) => format!("on-chain SignerList unreadable ({e})"),
        };
        format!(
            "genesis epoch {} sealed on all {sealed_nodes} nodes, BUT the escrow on-chain \
             SignerList is NOT the founding set ({}; founding {{{}}} quorum {}) -- the cluster \
             CANNOT cosign on-chain until an operator PROJECTS the founding signers via \
             SignerListSet (a custody act); on-chain escrow txs fail tefBAD_SIGNATURE until then.",
            outcome.proposed_epoch,
            onchain_desc,
            req.new_signers.join(","),
            req.quorum
        )
    };

    Ok(MembershipChangeResponse {
        status: status.into(),
        proposed_epoch: outcome.proposed_epoch,
        message_hash_hex: hex::encode(outcome.message_hash),
        sealed_nodes,
        // Genesis performs NO projection (the SignerListSet is a custody act); cosign-readiness is
        // instead VERIFIED from-chain above.
        projection_tx_hash_hex: None,
        projection_ledger_index: None,
        confirmed_nodes: 0,
        failed_nodes: failed_seal_nodes(&outcome.node_results),
        message,
    })
}

async fn handle_membership_genesis(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<MembershipChangeRequest>,
) -> impl IntoResponse {
    info!(
        size = req.new_signers.len(),
        quorum = req.quorum,
        "β4 genesis bootstrap requested"
    );
    match drive_genesis(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "β4 genesis bootstrap failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

// ── β4 Thread B — trusted-MRENCLAVE allowlist governance trigger ────────────

#[derive(Debug, Deserialize)]
pub struct MrenclaveGovernRequest {
    /// "add" or "remove".
    pub op: String,
    /// 64-char hex of the 32-byte target measurement.
    pub mrenclave: String,
    /// The governance-key descriptor signature(s) over this op, from
    /// `sign-mrenclave-govern-descriptor` (concatenated 64-byte raw ed25519, hex). Defaulted so a
    /// client that omits it gets a clear refusal, never a silently accepted op.
    #[serde(default)]
    pub descriptor_sigs_hex: String,
}

#[derive(Debug, Serialize)]
pub struct MrenclaveGovernResponse {
    pub status: String,
    /// The measurement the cluster ACTUALLY governed, echoed from the outcome rather than
    /// from the request. Reporting the request back confirms what was asked for, not what
    /// happened — an operator who mistyped a measurement would read an identical response.
    /// That is the same shape that let a 1-of-1 Safe look correct for a month.
    pub mrenclave: String,
    pub allowlist_epoch: u64,
    pub repro_signers: usize,
    pub applied_nodes: usize,
    /// WHICH nodes did not apply, and why. Empty on full success.
    pub failed_nodes: Vec<FailedNode>,
    pub message: String,
}

async fn drive_govern(
    state: &MembershipAdminState,
    req: MrenclaveGovernRequest,
) -> Result<MrenclaveGovernResponse> {
    use crate::mrenclave_governance::{
        run_mrenclave_governance, LibP2PGovernanceBundleCollector, OP_ADD, OP_REMOVE,
    };

    let op = match req.op.as_str() {
        "add" => OP_ADD,
        "remove" => OP_REMOVE,
        other => bail!("unknown op {other:?} (expected \"add\" or \"remove\")"),
    };
    let mrenclave_v = hex::decode(&req.mrenclave).context("mrenclave not hex")?;
    if mrenclave_v.len() != 32 {
        bail!("mrenclave must be 32 bytes, got {}", mrenclave_v.len());
    }
    let mut mrenclave = [0u8; 32];
    mrenclave.copy_from_slice(&mrenclave_v);

    // The allowlist head is read from the LOCAL enclave; the collector gathers
    // the operator quorum's signatures over the p2p relay; the applier broadcasts
    // the ONE resulting operation to every node's loopback enclave.
    let client = admin_http_client()?;
    let status_src =
        crate::membership_http::HttpAllowlistStatusSource::new(client, state.enclave_base.clone());
    let collector = LibP2PGovernanceBundleCollector::new(state.mrenclave_governance_tx.clone());
    let applier =
        LibP2PMembershipApplier::new(state.membership_apply_tx.clone(), state.cluster_size);

    let descriptor_sigs = hex::decode(req.descriptor_sigs_hex.trim_start_matches("0x"))
        .context("descriptor_sigs_hex not hex")?;
    let outcome = run_mrenclave_governance(
        op,
        mrenclave,
        state.escrow,
        descriptor_sigs,
        &status_src,
        &collector,
        &applier,
    )
    .await?;

    let applied = outcome.node_results.iter().filter(|r| r.ok).count();
    let refused = is_refused_everywhere(&outcome.node_results);
    Ok(MrenclaveGovernResponse {
        status: if outcome.all_applied() {
            "ok"
        } else if refused {
            "refused"
        } else {
            "partial_apply"
        }
        .into(),
        mrenclave: format!("0x{}", hex::encode(outcome.mrenclave)),
        allowlist_epoch: outcome.allowlist_epoch,
        repro_signers: outcome.repro_signers,
        applied_nodes: applied,
        failed_nodes: failed_seal_nodes(&outcome.node_results),
        // `outcome.op`, not `req.op`: the message must describe what the cluster did.
        message: if outcome.all_applied() {
            format!(
                "op {} on 0x{} applied on all {} nodes",
                outcome.op,
                hex::encode(outcome.mrenclave),
                applied
            )
        } else if refused {
            format!(
                "op {} on 0x{} REFUSED by the enclave on every node; nothing was applied. A retry \
                 of the same request is refused again — read failed_nodes, re-read \
                 mrenclaves/status, and re-sign.",
                outcome.op,
                hex::encode(outcome.mrenclave)
            )
        } else {
            format!(
                "op {} on 0x{} applied on {applied}/{} nodes; retry (enclave ops are idempotent)",
                outcome.op,
                hex::encode(outcome.mrenclave),
                state.cluster_size
            )
        },
    })
}

async fn handle_govern(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<MrenclaveGovernRequest>,
) -> impl IntoResponse {
    info!(op = %req.op, mrenclave = %req.mrenclave, "β4 mrenclave-governance requested");
    match drive_govern(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "β4 mrenclave-governance failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

// ── #131 AC-BASE — baseline ceremony roster ──
//
// The pre-SPV `ReservesBaselineRequest`/`ReservesBaselineResponse` pair lived here
// with no route, no handler and no constructor: the custody baseline is driven by
// `SpvBaselineRequest` below. Removed rather than kept, because their doc comments
// described the C-Q1.1 pre-flight as if this were the path that runs it. It is not
// — `reserves_baseline::{enforce_distinct_endpoints, assert_distinct_sources}` run
// it on the SPV ceremony, which is why deleting this loses no check.

#[derive(Debug, Deserialize)]
pub struct BaselineNodeReq {
    /// 33-byte compressed secp256k1 baseline pubkey, lowercase hex.
    pub pubkey: String,
    /// This node's XRPL endpoint.
    pub endpoint: String,
}

// ── #131 AC-BASE-2″ P2-c — SPV backing-gate ceremony trigger ──

#[derive(Debug, Deserialize)]
pub struct SpvBaselineRequest {
    /// Patched-node JSON-RPC endpoint that produces the SHAMap proof (UNTRUSTED — the
    /// enclave verifies the proof against the validator-signed account_hash).
    pub proof_http_url: String,
    /// Patched-node ws endpoint the leader subscribes to for validations.
    pub proof_ws_url: String,
    /// Escrow classic r-address the proof is built for (the SPV target). The enclave
    /// pins its OWN escrow from the sealed SignerList, so a wrong value here just fails
    /// the SPV inclusion check — it is not a trust surface.
    pub escrow: String,
    /// Minimum full validations to collect for ONE converging ledger before building.
    pub validations_quorum: usize,
    /// Cosignature quorum required (2 on the 3-node cluster).
    pub cosign_quorum: usize,
    /// ws collect window (seconds); default 45.
    #[serde(default)]
    pub collect_secs: Option<u64>,
    /// The ceremony roster — each cosigning node's baseline signing pubkey + an identifier
    /// endpoint (mapped back for the ≥quorum distinct-cosigner assertion).
    pub nodes: Vec<BaselineNodeReq>,
}

#[derive(Debug, Serialize)]
pub struct SpvBaselineResponse {
    pub status: String,
    pub message: String,
    pub enclave: serde_json::Value,
}

async fn drive_reserves_spv_baseline(
    state: &MembershipAdminState,
    req: SpvBaselineRequest,
) -> Result<SpvBaselineResponse> {
    use crate::reserves_baseline::{
        run_reserves_spv_baseline_ceremony, BaselineNode, LibP2PSpvBaselineCollector,
    };
    if req.cosign_quorum == 0 {
        bail!("cosign_quorum must be >= 1");
    }
    if req.validations_quorum == 0 {
        bail!("validations_quorum must be >= 1");
    }
    let roster: Vec<BaselineNode> = req
        .nodes
        .iter()
        .map(|n| BaselineNode {
            compressed_pubkey_hex: n.pubkey.trim_start_matches("0x").to_lowercase(),
            xrpl_endpoint: n.endpoint.clone(),
        })
        .collect();
    let fetch_cfg = crate::spv_proof::SpvFetchConfig {
        http_url: req.proof_http_url.clone(),
        ws_url: req.proof_ws_url.clone(),
        escrow_account: req.escrow.clone(),
        quorum: req.validations_quorum,
        collect_secs: req.collect_secs.unwrap_or(45),
        // our own dedicated xrpld 3.4.1 proof node serves getProofPath — prefer the tiny
        // inclusion path over a full ledger_data state dump over the tunnel.
        prefer_getproofpath: true,
    };
    let collector = LibP2PSpvBaselineCollector::new(state.spv_baseline_tx.clone());
    let res = run_reserves_spv_baseline_ceremony(
        &collector,
        state.spv_baseline_apply_tx.clone(),
        &fetch_cfg,
        &roster,
        req.cosign_quorum,
        &state.operator_capital_account_ids,
    )
    .await?;
    Ok(SpvBaselineResponse {
        status: "ok".into(),
        message: "SPV backing baseline applied — custody seeded from an SPV-proven escrow balance"
            .into(),
        enclave: res,
    })
}

async fn handle_reserves_spv_baseline(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<SpvBaselineRequest>,
) -> impl IntoResponse {
    info!(
        escrow = %req.escrow,
        cosign_quorum = req.cosign_quorum,
        nodes = req.nodes.len(),
        "#131 AC-BASE-2\u{2033} P2-c SPV baseline ceremony requested"
    );
    match drive_reserves_spv_baseline(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "#131 SPV baseline ceremony failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

// ── #131 AC-BASE-2″ §6 — refresh the enclave's DERIVED validator set ──
// Permissionless in the enclave (a forged manifest cannot pass ed25519 against the measured
// master anchor), so this trigger carries no bundle and no signatures: it just moves public
// bytes from the validator list into the enclave, which then verifies them itself.

#[derive(Debug, Deserialize)]
pub struct UnlRefreshRequest {
    /// Validator-list URL. UNTRUSTED transport: we neither verify its publisher signature
    /// nor need several publishers (C-UNL-4 is moot under the measured anchor). A hostile
    /// one can only withhold, which fails closed.
    pub vl_url: String,
}

#[derive(Debug, Serialize)]
pub struct UnlRefreshResponse {
    pub status: String,
    pub submitted: usize,
    /// Entries that actually changed the derived state. 0 is a normal outcome — it means
    /// no validator rotated since the last refresh, and the enclave sealed nothing.
    pub changed: i64,
    pub message: String,
}

async fn handle_unl_refresh(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<UnlRefreshRequest>,
) -> impl IntoResponse {
    info!(vl_url = %req.vl_url, "#131 §6 validator-manifest refresh requested");
    match crate::validator_manifests::refresh_validator_set(&req.vl_url, &state.enclave_base).await
    {
        Ok((submitted, changed)) => (
            StatusCode::OK,
            Json(UnlRefreshResponse {
                status: "ok".into(),
                submitted,
                changed,
                message: format!(
                    "{submitted} manifest(s) submitted; {changed} changed the enclave-derived \
                     validator set (each verified in-enclave against the measured master anchor)"
                ),
            }),
        )
            .into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "#131 §6 validator-manifest refresh failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UnlPolicyRequest {
    /// The freshness anchor to pin. Each cosigner refuses unless this is at or below ITS
    /// OWN validated ledger and within the accept window (Q-UNL-4) — a future ledger is
    /// always refused.
    pub pinned_ledger_seq: u64,
    /// SPV quorum fraction; must be >= 80% (enforced in-enclave, checked here early too).
    pub quorum_num: u32,
    pub quorum_den: u32,
    /// Endorsements required (2 on the 3-node cluster).
    pub cosign_quorum: usize,
    /// The owner's governance descriptor over exactly this policy, from
    /// `sign-unl-policy-descriptor`. Required: the enclave refuses an update without it.
    #[serde(default)]
    pub descriptor_sigs_hex: String,
}

#[derive(Debug, Serialize)]
pub struct UnlPolicyResponse {
    pub status: String,
    pub message: String,
    pub enclave: serde_json::Value,
}

/// #131 sweep Finding 2 — read-only: ask every node what §6 record it holds and
/// report whether they agree.
///
/// Deliberately NOT a gate. Q-FORK-3 ruled the existing split accept-and-document,
/// and halting a cluster we have decided to run forked would be the wrong trade.
/// What was missing is that the accepted anomaly lived only in a ruling document:
/// an operator looking at the cluster could not see it, so the next person to hit
/// it would rediscover it by investigation — which is exactly how the 1-of-1 Safe
/// was found.
async fn handle_unl_cluster_status(
    State(state): State<Arc<MembershipAdminState>>,
) -> impl IntoResponse {
    info!("#131 unl-status: asking every node which §6 record it holds");
    let collector = crate::unl_policy::LibP2PUnlStatusCollector::new(
        state.unl_status_tx.clone(),
        state.cluster_size,
    );
    match collector.collect().await {
        Ok(status) => {
            if !status.in_sync {
                warn!(
                    groups = status.groups.len(),
                    unreadable = status.unreadable,
                    "#131 unl-status: cluster does NOT agree on its UNL record"
                );
            }
            let expected = state.cluster_size;
            let message = if status.responded < expected {
                format!(
                    "{}/{} nodes answered — a node that did not answer is neither agreement \
                     nor disagreement, and is absent from the groups below",
                    status.responded, expected
                )
            } else if status.in_sync {
                format!("all {expected} nodes hold the same UNL record")
            } else {
                format!(
                    "cluster is SPLIT across {} distinct UNL records ({} node(s) could not \
                     read their own) — an indicator, not a gate: see Q-FORK-3",
                    status.groups.len(),
                    status.unreadable
                )
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "expected_nodes": expected,
                    "cluster": status,
                    "message": message,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
        )
            .into_response(),
    }
}

async fn handle_unl_policy(
    State(state): State<Arc<MembershipAdminState>>,
    Json(req): Json<UnlPolicyRequest>,
) -> impl IntoResponse {
    info!(
        pinned_ledger_seq = req.pinned_ledger_seq,
        quorum = format!("{}/{}", req.quorum_num, req.quorum_den),
        "#131 §6 UNL policy ceremony requested"
    );
    let collector = crate::unl_policy::LibP2PUnlPolicyCollector::new(state.unl_policy_tx.clone());
    // #131 §6: the sealed policy record must land on EVERY node, so the apply rides the
    // same audited broadcast the membership seal uses. `cluster_size` is what "every node"
    // means here — a shortfall is reported, not hidden.
    let applier =
        LibP2PMembershipApplier::new(state.membership_apply_tx.clone(), state.cluster_size);
    match crate::unl_policy::run_unl_policy_ceremony(
        &collector,
        &state.enclave_base,
        &hex::encode(state.escrow),
        req.pinned_ledger_seq,
        req.quorum_num,
        req.quorum_den,
        req.cosign_quorum,
        &match hex::decode(req.descriptor_sigs_hex.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(UnlPolicyResponse {
                        status: "error".into(),
                        message: format!("descriptor_sigs_hex is not hex: {e}"),
                        enclave: serde_json::Value::Null,
                    }),
                )
                    .into_response()
            }
        },
        &applier,
    )
    .await
    {
        Ok(res) => (
            StatusCode::OK,
            Json(UnlPolicyResponse {
                status: "ok".into(),
                message: "UNL policy updated (quorum fraction + freshness anchor)".into(),
                enclave: res,
            }),
        )
            .into_response(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "#131 §6 UNL policy ceremony failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"status": "error", "message": format!("{e:#}")})),
            )
                .into_response()
        }
    }
}

pub fn router(state: Arc<MembershipAdminState>) -> Router {
    // The allowlist is lifted out of state before `with_state` consumes it, and the auth layer
    // takes it as its own State — so it still covers the routes even though `with_state` has
    // moved `state`. EVERY route on this surface reaches on-chain custody or the trusted-MRENCLAVE
    // allowlist (membership-change auto-signs a well-formed set; mrenclave-govern admits a
    // measurement), so the layer is a PRECONDITION to serving it, not a hardening pass. Until now
    // this router was `with_state(state)` and nothing else: signed by no one, loopback its only
    // gate — and loopback is reached by any co-located process or an SSRF.
    let authority = state.authority.clone();
    Router::new()
        .route("/admin/membership-change", post(handle_membership_change))
        .route("/admin/membership-genesis", post(handle_membership_genesis))
        .route("/admin/mrenclave-govern", post(handle_govern))
        .route(
            "/admin/reserves-spv-baseline",
            post(handle_reserves_spv_baseline),
        )
        .route("/admin/unl-refresh", post(handle_unl_refresh))
        .route("/admin/unl-policy", post(handle_unl_policy))
        .route("/admin/unl-cluster-status", get(handle_unl_cluster_status))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            authority,
            crate::auth::operator_only,
        ))
}

pub async fn spawn_admin_listener(
    listen_addr: String,
    state: Arc<MembershipAdminState>,
) -> Result<()> {
    // Bound through the one place that answers "how is this surface reached"
    // (admin_listen.rs). An absolute path gives a unix socket at mode 0600, where the OS
    // decides who may connect; anything else is a loopback TCP port, which every local
    // process and any SSRF can reach — and which now says so at every start.
    crate::admin_listen::serve_admin(
        "membership-admin-listen",
        &listen_addr,
        router(state),
        "membership-change",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_sets_match_is_order_independent_and_quorum_sensitive() {
        let onchain = vec![
            ("rB".to_string(), 1u32),
            ("rA".to_string(), 1u32),
            ("rC".to_string(), 1u32),
        ];
        let founding = vec!["rA".to_string(), "rB".to_string(), "rC".to_string()];
        assert!(
            signer_sets_match(&onchain, 2, &founding, 2),
            "same accounts any order, uniform weight 1, same quorum"
        );
        assert!(
            !signer_sets_match(&onchain, 2, &founding, 3),
            "quorum mismatch is not cosign-ready"
        );
        let different = vec!["rA".to_string(), "rB".to_string(), "rZ".to_string()];
        assert!(
            !signer_sets_match(&onchain, 2, &different, 2),
            "a different signer is not cosign-ready"
        );
        let subset = vec!["rA".to_string(), "rB".to_string()];
        assert!(
            !signer_sets_match(&onchain, 2, &subset, 2),
            "a subset is not cosign-ready"
        );
        // GAP A(b): right accounts + right quorum NUMBER but a skewed weight is a weaker,
        // DIFFERENT threshold -- it must NOT be accepted as the uniform founding set.
        let skewed = vec![
            ("rA".to_string(), 2u32),
            ("rB".to_string(), 1u32),
            ("rC".to_string(), 1u32),
        ];
        assert!(
            !signer_sets_match(&skewed, 2, &founding, 2),
            "a skewed weight 2/1/1 is not the uniform founding set"
        );
    }

    fn seal(node: &str, ok: bool, err: Option<&str>) -> NodeSealResult {
        NodeSealResult {
            node: node.into(),
            ok,
            error: err.map(Into::into),
        }
    }

    /// A MembershipAdminState sufficient to STAND UP the router. The auth layer rejects before
    /// any handler runs, so the senders never fire — dummy channels are enough, and that is the
    /// point: the test exercises the layer, not the handlers behind it.
    fn dummy_state(operators: Vec<String>) -> Arc<MembershipAdminState> {
        let (a, _ra) = mpsc::channel(1);
        let (b, _rb) = mpsc::channel(1);
        let (c, _rc) = mpsc::channel(1);
        let (d, _rd) = mpsc::channel(1);
        let (e, _re) = mpsc::channel(1);
        let (f, _rf) = mpsc::channel(1);
        let (g, _rg) = mpsc::channel(1);
        let (h, _rh) = mpsc::channel(1);
        Arc::new(MembershipAdminState {
            xrpl_url: "http://127.0.0.1:1".into(),
            escrow: [0u8; 20],
            escrow_r_address: "rEscrow".into(),
            enclave_base: "http://127.0.0.1:1".into(),
            cluster_size: 3,
            membership_epoch_tx: a,
            membership_apply_tx: b,
            signing_tx: c,
            current_signers: vec![],
            current_quorum: 2,
            local_account_id: None,
            mrenclave_governance_tx: d,
            spv_baseline_tx: e,
            spv_baseline_apply_tx: h,
            unl_policy_tx: f,
            unl_status_tx: g,
            operator_capital_account_ids: vec![],
            authority: authority_of(operators),
        })
    }

    /// Build a roster authority granting each address every op this surface serves, so the tests
    /// exercise the layer (signed/stranger/unsigned/empty), not per-op capability. Empty ⇒
    /// fail-closed.
    fn authority_of(addrs: Vec<String>) -> Arc<crate::operator_roster::RosterAuthority> {
        use crate::operator_roster::{OperatorEntry, Roster, RosterAuthority};
        if addrs.is_empty() {
            return Arc::new(RosterAuthority::fail_closed());
        }
        let ops: Vec<String> = [
            "membership-change",
            "membership-genesis",
            "mrenclave-govern",
            "reserves-spv-baseline",
            "unl-refresh",
            "unl-policy",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let operators = addrs
            .into_iter()
            .enumerate()
            .map(|(i, a)| OperatorEntry {
                handle: format!("op{i}"),
                xrpl_address: a,
                ops: ops.clone(),
            })
            .collect();
        Arc::new(RosterAuthority::new(Roster {
            version: 1,
            cluster_escrow: "rX".into(),
            operators,
            op_thresholds: Default::default(),
        }))
    }

    /// Sign a request the ADMIN canonical way:
    /// SHA-256("xperp/v1/admin|" ‖ method ‖ "|" ‖ uri_path ‖ "|" ‖ body ‖ "|" ‖ timestamp).
    ///
    /// Written out here rather than shared, and that is SAFE in this direction: the REAL
    /// `verify_operator_request` is what accepts or rejects, so a wrong replication makes the
    /// test FAIL, never pass. A fixture can only co-delude when both sides are mine.
    fn operator_headers(
        method: &str,
        uri_path: &str,
        body: &[u8],
    ) -> (reqwest::header::HeaderMap, String) {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
        use sha2::{Digest, Sha256};

        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pubkey = sk.verifying_key().to_sec1_bytes();
        let pubkey_hex = hex::encode(&pubkey);
        let address = crate::auth::pubkey_to_xrpl_address(&pubkey);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let mut h = Sha256::new();
        h.update(b"xperp/v1/admin|");
        h.update(method.as_bytes());
        h.update(b"|");
        h.update(uri_path.as_bytes());
        h.update(b"|");
        h.update(body);
        h.update(b"|");
        h.update(ts.as_bytes());
        let (sig, _): (Signature, _) = sk.sign_prehash(&h.finalize()).unwrap();

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-xrpl-address", address.parse().unwrap());
        headers.insert("x-xrpl-publickey", pubkey_hex.parse().unwrap());
        headers.insert(
            "x-xrpl-signature",
            hex::encode(sig.to_der().as_bytes()).parse().unwrap(),
        );
        headers.insert("x-xrpl-timestamp", ts.parse().unwrap());
        (headers, address)
    }

    async fn serve(operators: Vec<String>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(dummy_state(operators));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// THE LAYER IS WIRED onto the custody-reaching surface, proven over real HTTP against the
    /// real router — not that `operator_only` works in isolation (auth.rs proves that). The
    /// route used is `/admin/membership-change`, the one that chains to on-chain custody.
    #[tokio::test]
    async fn membership_change_refuses_unsigned_and_stranger_but_admits_an_operator() {
        let body = br#"{"probe":true}"#;
        let (headers, operator_addr) = operator_headers("POST", "/admin/membership-change", body);
        let c = reqwest::Client::new();

        // (1) operator configured, request UNSIGNED -> 401
        let base = serve(vec![operator_addr.clone()]).await;
        let unsigned = c
            .post(format!("{base}/admin/membership-change"))
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(unsigned.status().as_u16(), 401, "unsigned must be 401");

        // (2) SIGNED, but the signer is not on the allowlist -> 403
        let base2 = serve(vec!["rSomeoneElseEntirely".to_string()]).await;
        let stranger = c
            .post(format!("{base2}/admin/membership-change"))
            .headers(headers.clone())
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(stranger.status().as_u16(), 403, "a stranger must be 403");

        // (3) SIGNED by an operator -> the layer must NOT be what stops it. The handler then
        // fails on its own (the request body is not a real membership change, and no cluster is
        // reachable), which is some OTHER status — never 401/403.
        let ok = c
            .post(format!("{base}/admin/membership-change"))
            .headers(headers)
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        let s = ok.status().as_u16();
        assert!(
            s != 401 && s != 403,
            "an operator's signed request must get past the layer; got {s}"
        );
    }

    /// Every route on this surface is behind the layer, not just membership-change —
    /// mrenclave-govern admits a MEASUREMENT and must be no weaker.
    #[tokio::test]
    async fn the_layer_covers_mrenclave_govern_and_the_rest() {
        let base = serve(vec!["rOperator".to_string()]).await;
        let c = reqwest::Client::new();
        for route in [
            "/admin/membership-change",
            "/admin/membership-genesis",
            "/admin/mrenclave-govern",
            "/admin/reserves-spv-baseline",
            "/admin/unl-refresh",
            "/admin/unl-policy",
        ] {
            let r = c
                .post(format!("{base}{route}"))
                .body(b"{}".to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status().as_u16(),
                401,
                "{route} answered {} to an unsigned request — it is NOT behind the layer",
                r.status()
            );
        }
    }

    /// An EMPTY allowlist serves nothing, end to end: the surface must not come up open because
    /// its operator set was not populated.
    #[tokio::test]
    async fn an_empty_allowlist_serves_nothing() {
        let body = br#"{"probe":true}"#;
        let (headers, _) = operator_headers("POST", "/admin/membership-change", body);
        let base = serve(vec![]).await;
        let r = reqwest::Client::new()
            .post(format!("{base}/admin/membership-change"))
            .headers(headers)
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 403);
    }

    /// The partial-outcome messages tell the operator to "retry the failed nodes".
    /// This is the assertion that the response can actually answer *which*.
    #[test]
    fn a_partial_apply_names_the_node_that_failed_and_why() {
        let results = [
            seal("node-1", true, None),
            seal("node-2", false, Some("ERR_SEAL_REFUSED")),
            seal("node-3", true, None),
        ];
        let failed = failed_seal_nodes(&results);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].node, "node-2");
        assert_eq!(failed[0].error.as_deref(), Some("ERR_SEAL_REFUSED"));
    }

    /// Live 2026-11-10: a replayed descriptor was refused -19 on all 3 nodes, and the
    /// response said "partial_apply … retry". A retry is refused again; say so.
    #[test]
    fn a_refusal_on_every_node_is_refused_not_retry() {
        let refusal =
            "apply: the enclave refused: the governance descriptor is not authorized (code=-19).";
        let results = [
            seal("node-1", false, Some(refusal)),
            seal("node-2", false, Some(refusal)),
            seal("node-3", false, Some(refusal)),
            seal(
                "<cluster>",
                false,
                Some("only 0 of 3 nodes acked within 45s; retry the change"),
            ),
        ];
        assert!(is_refused_everywhere(&results));
    }

    #[test]
    fn a_timeout_anywhere_keeps_it_a_retryable_partial_apply() {
        let refusal = "apply: the enclave refused: (code=-19)";
        let results = [
            seal("node-1", false, Some(refusal)),
            seal("node-2", false, None),
            seal("node-3", false, Some("connection reset")),
        ];
        assert!(!is_refused_everywhere(&results));
        assert!(!is_refused_everywhere(&[
            seal("node-1", true, None),
            seal("node-2", false, Some(refusal))
        ]));
        assert!(
            !is_refused_everywhere(&[seal("<cluster>", false, Some(refusal))]),
            "no named node, no verdict"
        );
        assert!(is_refused_everywhere(&[seal(
            "node-1",
            false,
            Some("NO-OP … A RETRY CANNOT SUCCEED - it returns code=-3")
        )]));
    }

    #[test]
    fn a_full_success_names_nobody() {
        let results = [seal("node-1", true, None), seal("node-2", true, None)];
        assert!(failed_seal_nodes(&results).is_empty());
    }

    /// A node can fail without reporting a reason; it must still be NAMED, because
    /// the name is the part the operator needs to retry.
    #[test]
    fn a_failure_with_no_error_string_is_still_named() {
        let failed = failed_confirm_nodes(&[NodeConfirmResult {
            node: "node-3".into(),
            ok: false,
            error: None,
        }]);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].node, "node-3");
        assert!(failed[0].error.is_none());
    }

    /// The defect was at the serialization boundary, not in the helper: the fields
    /// were populated all the way here and dropped on the way out. Pin the wire shape.
    #[test]
    fn the_failed_nodes_reach_the_operators_json() {
        let resp = MrenclaveGovernResponse {
            status: "partial_apply".into(),
            mrenclave: "0xab".into(),
            allowlist_epoch: 4,
            repro_signers: 2,
            applied_nodes: 2,
            failed_nodes: failed_seal_nodes(&[seal("node-2", false, Some("boom"))]),
            message: "retry the failed nodes".into(),
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["failed_nodes"][0]["node"], "node-2");
        assert_eq!(v["failed_nodes"][0]["error"], "boom");
    }
}
